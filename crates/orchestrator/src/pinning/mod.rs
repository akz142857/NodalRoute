//! Materialise an offline full-certificate pin only at an authorised network boundary.
//! No proxy authentication or application request is sent by this probe.
mod isolation;
mod salamander;

use base64::{Engine, engine::general_purpose::STANDARD};
use core_model::{CompilationOutput, FailureStage, RouteError, RouteResult};
use futures_util::{StreamExt, stream};
use quinn::{AsyncUdpSocket, Endpoint, Runtime, TokioRuntime, crypto::rustls::QuicClientConfig};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use singbox_compiler::source::pending_pin;
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

fn error(message: &str) -> RouteError {
    RouteError::new(FailureStage::KernelPreflight, message)
}

const INVALID: &str = "节点证书参数冲突，请检查订阅中的证书、SNI 与上游代理设置。";
const UNAVAILABLE: &str = "无法完成证书验证，请检查网络和节点可用性后重试。";
const MISMATCH: &str = "证书指纹与订阅不符，请更新订阅或联系服务商。";
const NAME: &str = "证书与服务器名称不符，请核对 SNI。";
const EXPIRED: &str = "证书已过期，请联系服务商更新证书。";
const EARLY: &str = "证书尚未生效，请检查系统时间。";
const BAD_CERT: &str = "节点证书格式或签名无效，请联系服务商。";
const HANDSHAKE: &str = "安全握手失败，请检查节点协议和网络设置。";
const TIMEOUT: &str = "证书验证超时，请检查网络后重试。";

fn pin_mode(kind: &Value, pin: &str) -> RouteResult<(bool, bool, [u8; 32])> {
    let (mode, digest) = pin.split_once(':').ok_or_else(|| error(INVALID))?;
    let pin_only = mode.ends_with("-spki");
    let base = mode.strip_suffix("-spki").unwrap_or(mode);
    if !matches!(base, "clash" | "leaf") || (pin_only && kind != "hysteria2") {
        return Err(error(INVALID));
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(digest, &mut bytes).map_err(|_| error(INVALID))?;
    Ok((base == "clash", pin_only, bytes))
}

#[derive(Debug)]
struct Pinned {
    digest: [u8; 32],
    allow_ca: bool,
    pin_only: bool,
    reason: Arc<OnceLock<&'static str>>,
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
        let invalid = |reason| {
            let _ = self.reason.set(reason);
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        };
        if <[u8; 32]>::from(Sha256::digest(leaf.as_ref())) != self.digest {
            return Err(invalid(MISMATCH));
        }
        let (rem, cert) =
            X509Certificate::from_der(leaf.as_ref()).map_err(|_| invalid(BAD_CERT))?;
        let at = ASN1Time::from_timestamp(now.as_secs() as i64).map_err(|_| invalid(BAD_CERT))?;
        if at > cert.validity().not_after {
            return Err(invalid(EXPIRED));
        }
        if at < cert.validity().not_before {
            return Err(invalid(EARLY));
        }
        if !rem.is_empty() {
            return Err(invalid(BAD_CERT));
        }
        // A full-cert pin from a Hysteria URI must never turn into a CA pin.
        // Clash additionally permits a pinned CA as the sole trust anchor.
        let ca = cert
            .basic_constraints()
            .map_err(|_| invalid(BAD_CERT))?
            .is_some_and(|ext| ext.value.ca);
        if ca
            && (!self.allow_ca
                || cert.issuer() != cert.subject()
                || cert.verify_signature(None).is_err())
        {
            return Err(invalid(BAD_CERT));
        }
        let parsed =
            rustls::server::ParsedCertificate::try_from(leaf).map_err(|_| invalid(BAD_CERT))?;
        // Keep sending the requested SNI even when the exact pin authenticates the peer.
        if !self.pin_only {
            rustls::client::verify_server_name(&parsed, name).map_err(|_| invalid(NAME))?;
        }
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
        .inspect_err(|_| {
            let _ = self.reason.set(BAD_CERT);
        })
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
    let (allow_ca, pin_only, digest) = pin_mode(&node["type"], pin)?;
    let reason = Arc::new(OnceLock::new());
    let provider = Arc::new(crypto::ring::default_provider());
    let verifier = Pinned {
        digest,
        allow_ca,
        pin_only,
        reason: reason.clone(),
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
                if let Some(why) = reason.get() {
                    error(why)
                } else if e.kind() == std::io::ErrorKind::InvalidData {
                    error(HANDSHAKE)
                } else {
                    error(UNAVAILABLE)
                }
            })?;
        return to_pem(
            connection
                .get_ref()
                .1
                .peer_certificates()
                .ok_or_else(|| error(BAD_CERT))?,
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
        .map_err(|e| {
            error(reason.get().copied().unwrap_or(match e {
                quinn::ConnectionError::TransportError(_) => HANDSHAKE,
                quinn::ConnectionError::TimedOut => TIMEOUT,
                _ => UNAVAILABLE,
            }))
        })?;
    let peer = connection
        .peer_identity()
        .and_then(|v| v.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| error(BAD_CERT))?;
    connection.close(0u32.into(), b"");
    to_pem(&peer)
}

fn to_pem(peer: &[CertificateDer<'_>]) -> RouteResult<String> {
    let leaf = peer
        .first()
        .filter(|c| c.len() <= 65536)
        .ok_or_else(|| error(BAD_CERT))?;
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
pub(crate) struct Verified(Vec<(usize, [u8; 32], RouteResult<String>)>);

pub(crate) struct Resolved {
    pub output: CompilationOutput,
    pub isolated: Vec<String>,
    // Keep canonical DER evidence in the digest-protected recovery file. A
    // public key alone cannot prove which full certificate was authenticated.
    proofs: Vec<(usize, String)>,
}

impl Resolved {
    pub fn into_archive(self) -> Value {
        let mut doc = self.output.compiled_json;
        for (index, pem) in self.proofs {
            let tls = &mut doc["outbounds"][index]["tls"];
            tls.as_object_mut()
                .unwrap()
                .remove("certificate_public_key_sha256");
            tls["certificate"] = Value::String(pem);
        }
        doc
    }
}

// sing-box's PEM trust store still checks the name. Its public key pin is
// SHA-256 over SubjectPublicKeyInfo, not the subscription's full DER hash.
fn install_key(node: &mut Value, pem: &str) -> RouteResult<()> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|_| error(BAD_CERT))?;
    let (rest, cert) = X509Certificate::from_der(der.as_ref()).map_err(|_| error(BAD_CERT))?;
    let at = ASN1Time::from_timestamp(UnixTime::now().as_secs() as i64)
        .map_err(|_| error(BAD_CERT))?;
    if at > cert.validity().not_after {
        return Err(error(EXPIRED));
    }
    if at < cert.validity().not_before {
        return Err(error(EARLY));
    }
    if !rest.is_empty() {
        return Err(error(BAD_CERT));
    }
    let key = STANDARD.encode(Sha256::digest(cert.public_key().raw));
    let tls = node["tls"].as_object_mut().ok_or_else(|| error(INVALID))?;
    tls.remove("certificate");
    tls.insert(
        "certificate_public_key_sha256".into(),
        serde_json::json!([key]),
    );
    Ok(())
}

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
        // Bound both individual stalls and the whole activation. Completion order
        // must never change the node numbers reported to the user.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut jobs = Vec::with_capacity(work.len());
        for (i, node, p) in work {
            jobs.push(async move {
                let end = deadline.min(tokio::time::Instant::now() + Duration::from_secs(4));
                let result = tokio::time::timeout_at(end, probe(node, p))
                    .await
                    .unwrap_or_else(|_| Err(error(TIMEOUT)));
                (i, binding(node), result)
            });
        }
        let mut results = stream::iter(jobs)
            .buffer_unordered(4)
            .collect::<Vec<_>>()
            .await;
        results.sort_by_key(|r| r.0);
        // Configuration conflicts and unsafe destinations remain hard errors.
        for (i, _, result) in &results {
            if let Err(e) = result
                && e.message == INVALID
            {
                return Err(error(&label(&nodes[*i], *i, INVALID)));
            }
        }
        Ok(Self(results))
    }

    pub(crate) fn failed_tags<'a>(&self, doc: &'a Value) -> Vec<&'a str> {
        self.0
            .iter()
            .filter(|(_, _, result)| result.is_err())
            .filter_map(|(i, _, _)| doc["outbounds"][*i]["tag"].as_str())
            .collect()
    }

    pub(crate) fn apply(self, mut output: CompilationOutput) -> RouteResult<Resolved> {
        let changed = !self.0.is_empty();
        let mut isolated = Vec::new();
        let mut failed = std::collections::HashSet::new();
        let mut proofs = Vec::new();
        for (i, key, result) in self.0 {
            let node = output
                .compiled_json
                .get_mut("outbounds")
                .and_then(|xs| xs.get_mut(i))
                .ok_or_else(|| error(INVALID))?;
            if binding(node) != key {
                return Err(error(INVALID));
            }
            let pin = pending_pin(node).ok_or_else(|| error(INVALID))?;
            let (_, pin_only, _) = pin_mode(&node["type"], pin)?;
            let outcome = match result {
                Ok(pem) if pin_only => install_key(node, &pem).map(|()| Some(pem)),
                Ok(pem) => {
                    node["tls"]["certificate"] = Value::String(pem);
                    Ok(None)
                }
                Err(e) => Err(e),
            };
            match outcome {
                Ok(Some(pem)) => proofs.push((i, pem)),
                Ok(None) => {}
                Err(e) if e.message == INVALID => return Err(e),
                Err(e) => {
                    let message = label(node, i, &e.message);
                    output.warnings.push(format!("已隔离 {message}"));
                    isolated.push(message);
                    failed.insert(
                        node["tag"]
                            .as_str()
                            .ok_or_else(|| error(INVALID))?
                            .to_owned(),
                    );
                }
            }
        }
        if !failed.is_empty() {
            isolation::exclude(&mut output.compiled_json, &failed)
                .map_err(|why| error(&format!("{} {}", isolated[0], why)))?;
        }
        if required(&output.compiled_json) {
            return Err(error(INVALID));
        }
        if changed {
            output.compiled_pretty =
                serde_json::to_string_pretty(&output.compiled_json).map_err(|_| error(INVALID))?;
            output.sha256 = hex::encode(Sha256::digest(output.compiled_pretty.as_bytes()));
        }
        Ok(Resolved {
            output,
            isolated,
            proofs,
        })
    }
}

fn label(node: &Value, i: usize, reason: &str) -> String {
    let kind = if node["type"] == "anytls" {
        "AnyTLS"
    } else {
        "Hysteria2"
    };
    format!("{kind} #{} · {reason}", i + 1)
}

pub async fn resolve(output: CompilationOutput) -> RouteResult<CompilationOutput> {
    Verified::prepare(&output.compiled_json)
        .await?
        .apply(output)
        .map(|r| r.output)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeafHandshakeVerification {
    pub name_matched: bool,
    pub pin_only: bool,
}

/// Verifies a self-hosted Hysteria2 outbound against an SSH-fetched 64-char hex leaf SHA-256
/// using the existing QUIC (+ Salamander) TLS 1.3 verifier. Never sends proxy credentials.
pub(crate) async fn verify_leaf_handshake(
    node: &Value,
    expected_sha256_hex: &str,
) -> RouteResult<LeafHandshakeVerification> {
    if node["type"] != "hysteria2" {
        return Err(error("仅支持对 Hysteria2 节点进行叶证书指纹握手核验。"));
    }
    if node.get("detour").is_some()
        || node["tls"]["enabled"] == false
        || node["tls"]["disable_sni"] == true
        || [
            "certificate_path",
            "certificate_public_key_sha256",
            "utls",
            "reality",
        ]
        .iter()
        .any(|k| node["tls"].get(*k).is_some())
    {
        return Err(error(INVALID));
    }
    let mut clean = node.clone();
    if let Some(map) = clean.as_object_mut()
        && map.get("obfs").is_some_and(Value::is_null)
    {
        map.remove("obfs");
    }
    if let Some(tls) = clean.as_object_mut().and_then(|map| {
        map.entry("tls".to_string())
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
    }) {
        tls.insert("enabled".to_string(), Value::Bool(true));
        tls.remove("insecure");
        tls.remove("certificate");
        tls.remove("certificate_public_key_sha256");
    }
    let strict_pin = format!("leaf:{expected_sha256_hex}");
    match tokio::time::timeout(Duration::from_secs(6), probe(&clean, &strict_pin)).await {
        Ok(Ok(_pem)) => Ok(LeafHandshakeVerification {
            name_matched: true,
            pin_only: false,
        }),
        Ok(Err(e)) if e.message == NAME => {
            let spki_pin = format!("leaf-spki:{expected_sha256_hex}");
            tokio::time::timeout(Duration::from_secs(6), probe(&clean, &spki_pin))
                .await
                .map_err(|_| error(TIMEOUT))??;
            Ok(LeafHandshakeVerification {
                name_matched: false,
                pin_only: true,
            })
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(error(TIMEOUT)),
    }
}

/// A valid digest on an older runtime file proves integrity, not that
/// the old translator honoured the subscription's pins. Require the same
/// endpoint, TLS settings and a single canonical certificate for each pin.
pub(crate) fn restore(template: &Value, mut saved: Value) -> Option<Value> {
    let positions: std::collections::HashMap<_, _> = saved["outbounds"]
        .as_array()?
        .iter()
        .enumerate()
        .filter_map(|(i, node)| Some((node["tag"].as_str()?.to_owned(), i)))
        .collect();
    for node in template["outbounds"].as_array()? {
        let Some(pin) = pending_pin(node) else {
            continue;
        };
        let (allow_ca, pin_only, digest) = pin_mode(&node["type"], pin).ok()?;
        let old = &mut saved["outbounds"][*positions.get(node["tag"].as_str()?)?];
        if *old == serde_json::json!({"type":"block","tag":node["tag"]}) {
            continue;
        }
        let pem = old["tls"]["certificate"].as_str()?;
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).ok()?;
        let canonical = to_pem(std::slice::from_ref(&der)).ok()?;
        let mut expected = node["tls"].clone();
        expected["certificate"] = Value::String(canonical.clone());
        if ["type", "server", "server_port", "detour"]
            .iter()
            .any(|key| old[key] != node[key])
            || old["tls"] != expected
            || <[u8; 32]>::from(Sha256::digest(der.as_ref())) != digest
        {
            return None;
        }
        if pin_only {
            let verifier = Pinned {
                allow_ca,
                pin_only,
                digest,
                provider: Arc::new(crypto::ring::default_provider()),
                reason: Default::default(),
            };
            let name = ServerName::try_from(
                node["tls"]["server_name"]
                    .as_str()
                    .or_else(|| node["server"].as_str())?,
            )
            .ok()?;
            verifier
                .verify_server_cert(&der, &[], &name, &[], UnixTime::now())
                .ok()?;
            install_key(old, &canonical).ok()?;
        }
    }
    Some(saved)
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
