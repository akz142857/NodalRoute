//! Materialise an offline full-certificate pin only at an authorised network boundary.
//! No proxy authentication or application request is sent by this probe.
mod salamander;

use base64::{Engine, engine::general_purpose::STANDARD};
use core_model::{CompilationOutput, FailureStage, RouteError, RouteResult};
use futures_util::{TryStreamExt, stream::FuturesUnordered};
use quinn::{AsyncUdpSocket, Endpoint, Runtime, TokioRuntime, crypto::rustls::QuicClientConfig};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use singbox_compiler::source::pending_pin;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

fn error(message: &str) -> RouteError {
    RouteError::new(FailureStage::KernelPreflight, message)
}

const INVALID: &str = "节点证书参数冲突，请检查订阅中的证书、SNI 与上游代理设置。";
const UNAVAILABLE: &str = "无法完成证书验证，请检查网络和节点可用性后重试。";
const MISMATCH: &str = "节点证书校验失败，请向服务商核对指纹、有效期和服务器名称后重试。";

#[derive(Debug)]
struct Pinned {
    digest: [u8; 32],
    allow_ca: bool,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let invalid = || {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        };
        if <[u8; 32]>::from(Sha256::digest(leaf.as_ref())) != self.digest {
            return Err(invalid());
        }
        let (rem, cert) = X509Certificate::from_der(leaf.as_ref()).map_err(|_| invalid())?;
        let at = ASN1Time::from_timestamp(now.as_secs() as i64).map_err(|_| invalid())?;
        if !rem.is_empty() || !cert.validity().is_valid_at(at) {
            return Err(invalid());
        }
        // A full-cert pin from a Hysteria URI must never turn into a CA pin.
        // Clash additionally permits a pinned CA as the sole trust anchor.
        let ca = cert
            .basic_constraints()
            .map_err(|_| invalid())?
            .is_some_and(|ext| ext.value.ca);
        if ca
            && (!self.allow_ca
                || cert.issuer() != cert.subject()
                || cert.verify_signature(None).is_err())
        {
            return Err(invalid());
        }
        let parsed = rustls::server::ParsedCertificate::try_from(leaf)?;
        rustls::client::verify_server_name(&parsed, name)?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("Probe requires TLS 1.3".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(
            msg,
            cert,
            sig,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn address(host: &str, port: u16) -> RouteResult<SocketAddr> {
    let host = net_probe::exit::comparison_host(host).map_err(|_| error(INVALID))?;
    let mut candidates = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|_| error(UNAVAILABLE))?;
    candidates
        .find(|addr| net_probe::exit::comparison_host(&addr.ip().to_string()).is_ok())
        .ok_or_else(|| error(INVALID))
}

async fn probe(node: &Value, pin: &str) -> RouteResult<String> {
    if !matches!(node["type"].as_str(), Some("hysteria2" | "anytls"))
        || node.get("detour").is_some()
        || node["tls"]["enabled"] != true
        || node["tls"]["insecure"] == true
        || node["tls"]["disable_sni"] == true
        || [
            "certificate_path",
            "certificate_public_key_sha256",
            "utls",
            "reality",
        ]
        .iter()
        .any(|k| node["tls"].get(k).is_some())
    {
        return Err(error(INVALID));
    }
    let server = node["server"].as_str().ok_or_else(|| error(INVALID))?;
    let port = node["server_port"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|p| *p > 0)
        .ok_or_else(|| error(INVALID))?;
    let addr = address(server, port).await?;
    probe_at(node, pin, addr).await
}

async fn probe_at(node: &Value, pin: &str, addr: SocketAddr) -> RouteResult<String> {
    let name = node["tls"]["server_name"]
        .as_str()
        .or_else(|| node["server"].as_str())
        .ok_or_else(|| error(INVALID))?;
    let (mode, digest) = pin.split_once(':').ok_or_else(|| error(INVALID))?;
    if !matches!(mode, "clash" | "leaf") {
        return Err(error(INVALID));
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(digest, &mut bytes).map_err(|_| error(INVALID))?;
    let provider = Arc::new(crypto::ring::default_provider());
    let verifier = Pinned {
        digest: bytes,
        allow_ca: mode == "clash",
        provider: provider.clone(),
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| error(INVALID))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    tls.alpn_protocols = match node["tls"]["alpn"].as_array() {
        Some(a) if !a.is_empty() => a
            .iter()
            .map(|v| {
                v.as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 255)
                    .map(|s| s.as_bytes().to_vec())
                    .ok_or_else(|| error(INVALID))
            })
            .collect::<RouteResult<_>>()?,
        _ if node["type"] == "anytls" => Vec::new(),
        _ => vec![b"h3".to_vec()],
    };
    if node["type"] == "anytls" {
        let name = ServerName::try_from(name.to_owned()).map_err(|_| error(INVALID))?;
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|_| error(UNAVAILABLE))?;
        let connection = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, stream)
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    error(MISMATCH)
                } else {
                    error(UNAVAILABLE)
                }
            })?;
        return to_pem(
            connection
                .get_ref()
                .1
                .peer_certificates()
                .ok_or_else(|| error(MISMATCH))?,
        );
    }
    let cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(|_| error(INVALID))?,
    ));
    let udp = std::net::UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .map_err(|_| error(UNAVAILABLE))?;
    let runtime = Arc::new(TokioRuntime);
    let mut socket: Arc<dyn AsyncUdpSocket> = runtime
        .wrap_udp_socket(udp)
        .map_err(|_| error(UNAVAILABLE))?;
    if let Some(obfs) = node.get("obfs") {
        let key = obfs["password"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 1024 && obfs["type"] == "salamander")
            .ok_or_else(|| error(INVALID))?;
        socket = Arc::new(salamander::Socket {
            inner: socket,
            key: key.as_bytes().to_vec(),
        });
    }
    let endpoint = Endpoint::new_with_abstract_socket(Default::default(), None, socket, runtime)
        .map_err(|_| error(UNAVAILABLE))?;
    let connection = endpoint
        .connect_with(cfg, addr, name)
        .map_err(|_| error(INVALID))?
        .await
        .map_err(|e| match e {
            quinn::ConnectionError::TransportError(_) => error(MISMATCH),
            _ => error(UNAVAILABLE),
        })?;
    let peer = connection
        .peer_identity()
        .and_then(|v| v.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| error(MISMATCH))?;
    connection.close(0u32.into(), b"");
    to_pem(&peer)
}

fn to_pem(peer: &[CertificateDer<'_>]) -> RouteResult<String> {
    let leaf = peer
        .first()
        .filter(|c| c.len() <= 65536)
        .ok_or_else(|| error(MISMATCH))?;
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in leaf.chunks(48) {
        STANDARD.encode_string(chunk, &mut pem);
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    Ok(pem)
}

pub fn required(doc: &Value) -> bool {
    doc["outbounds"]
        .as_array()
        .is_some_and(|obs| obs.iter().any(|ob| pending_pin(ob).is_some()))
}

#[derive(Default)]
pub(crate) struct Verified(Vec<(usize, [u8; 32], String)>);

fn binding(ob: &Value) -> [u8; 32] {
    Sha256::digest(ob.to_string().as_bytes()).into()
}

impl Verified {
    pub(crate) async fn prepare(doc: &Value) -> RouteResult<Self> {
        let Some(nodes) = doc["outbounds"].as_array() else {
            return Ok(Self::default());
        };
        let work: Vec<_> = nodes
            .iter()
            .enumerate()
            .filter_map(|(i, node)| pending_pin(node).map(|p| (i, node, p)))
            .take(33)
            .collect();
        if work.len() > 32 {
            return Err(error("待验证证书超过单次上限，当前配置保持不变。"));
        }
        if work.is_empty() {
            return Ok(Self::default());
        }
        if let Some(private) = singbox_compiler::RuntimeProtectedDns::from_value(doc)
            && work.iter().any(|(_, node, _)| {
                [&node["server"], &node["tls"]["server_name"]]
                    .into_iter()
                    .any(|v| v.as_str().is_some_and(|host| private.is_protected(host)))
            })
        {
            return Err(error(INVALID));
        }
        let run = async {
            let mut verified = Vec::with_capacity(work.len());
            for chunk in work.chunks(4) {
                let mut jobs = FuturesUnordered::new();
                for &(i, node, p) in chunk {
                    jobs.push(async move {
                        let pem = probe(node, p).await.map_err(|e| {
                            error(&format!(
                                "{} #{} · {}",
                                if node["type"] == "anytls" {
                                    "AnyTLS"
                                } else {
                                    "Hysteria2"
                                },
                                i + 1,
                                e.message
                            ))
                        })?;
                        Ok::<_, RouteError>((i, binding(node), pem))
                    });
                }
                while let Some(item) = jobs.try_next().await? {
                    verified.push(item);
                }
            }
            Ok(Self(verified))
        };
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .map_err(|_| error(UNAVAILABLE))?
    }

    pub(crate) fn apply(self, mut output: CompilationOutput) -> RouteResult<CompilationOutput> {
        let changed = !self.0.is_empty();
        for (i, key, pem) in self.0 {
            let node = output
                .compiled_json
                .get_mut("outbounds")
                .and_then(|xs| xs.get_mut(i))
                .ok_or_else(|| error(INVALID))?;
            if binding(node) != key {
                return Err(error(INVALID));
            }
            node["tls"]["certificate"] = Value::String(pem);
        }
        if required(&output.compiled_json) {
            return Err(error(INVALID));
        }
        if changed {
            output.compiled_pretty =
                serde_json::to_string_pretty(&output.compiled_json).map_err(|_| error(INVALID))?;
            output.sha256 = hex::encode(Sha256::digest(output.compiled_pretty.as_bytes()));
        }
        Ok(output)
    }
}

pub async fn resolve(output: CompilationOutput) -> RouteResult<CompilationOutput> {
    Verified::prepare(&output.compiled_json)
        .await?
        .apply(output)
}

/// A valid digest on an older runtime file proves integrity, not that
/// the old translator honoured the subscription's pins. Require the same
/// endpoint, TLS settings and a single canonical certificate for each pin.
pub(crate) fn rollback_matches(template: &Value, saved: &Value) -> bool {
    use rustls::pki_types::pem::PemObject;
    let restored: std::collections::HashMap<_, _> = saved["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|node| Some((node["tag"].as_str()?, node)))
        .collect();
    template["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .all(|node| {
            let Some(pin) = pending_pin(node) else {
                return true;
            };
            let Some(&old) = restored.get(node["tag"].as_str().unwrap_or_default()) else {
                return false;
            };
            let Some(pem) = old["tls"]["certificate"].as_str() else {
                return false;
            };
            let Ok(der) = CertificateDer::from_pem_slice(pem.as_bytes()) else {
                return false;
            };
            let Ok(expected_pem) = to_pem(std::slice::from_ref(&der)) else {
                return false;
            };
            let mut expected = node["tls"].clone();
            expected["certificate"] = Value::String(expected_pem);
            pin.split_once(':')
                .is_some_and(|(_, hash)| hash == hex::encode(Sha256::digest(der.as_ref())))
                && ["type", "server", "server_port", "detour"]
                    .iter()
                    .all(|key| old[key] == node[key])
                && old["tls"] == expected
        })
}

/// Passive refreshes cannot contact proxy endpoints. Check the rest of the
/// graph with non-forwarding stand-ins in the temporary check file only.
/// The stored template keeps its pins and activation always does a full check.
pub(crate) fn offline_check(mut output: CompilationOutput) -> RouteResult<CompilationOutput> {
    if !required(&output.compiled_json) {
        return Ok(output);
    }
    if let Some(nodes) = output.compiled_json["outbounds"].as_array_mut() {
        for node in nodes.iter_mut().filter(|o| pending_pin(o).is_some()) {
            *node = serde_json::json!({"type":"block","tag":node["tag"]});
        }
    }
    output.compiled_pretty =
        serde_json::to_string_pretty(&output.compiled_json).map_err(|_| error(INVALID))?;
    output.sha256 = hex::encode(Sha256::digest(output.compiled_pretty.as_bytes()));
    Ok(output)
}

#[cfg(test)]
mod tests;
