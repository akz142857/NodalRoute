//! Single outbound for the in-memory iOS tunnel. Never inherit desktop runtime
//! settings, source routing, listeners, DNS or executable overrides.
use crate::{
    detect_source_kind, diff_and_guard, override_engine, service_routing, source, uri_parser,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use core_model::SourceKind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub const MAX_BYTES: usize = 256 * 1024;
const MAX_NODES: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    Invalid,
    Unsupported,
    Limit,
    Selection,
    NoSupportedProtocol,
    NoCompatibleOptions,
    NoStandaloneNodes,
}

use ImportError::*;
type Result<T> = std::result::Result<T, ImportError>;

#[derive(Serialize)]
pub struct CompiledNode {
    pub names: Vec<String>,
    pub protocols: Vec<String>,
    // Only for in-memory matching. Never expose these credential-derived
    // values in diagnostics, the UI, or the shared extension payload.
    pub identities: Vec<String>,
    pub protocol_name: String,
    pub method: String,
    pub config: String,
}

// Check raw fields before translation. In particular a translator dropping a
// plugin, transport, rule or unsupported node must never produce a usable list.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    outbounds: Vec<NativeNode>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeNode {
    r#type: String,
    tag: Option<String>,
    server: String,
    server_port: u16,
    method: Option<String>,
    password: Option<String>,
    uuid: Option<String>,
    security: Option<String>,
    alter_id: Option<u32>,
    tls: Option<Tls>,
    flow: Option<String>,
    transport: Option<Transport>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tls {
    #[serde(default)]
    insecure: bool,
    enabled: bool,
    server_name: Option<String>,
    utls: Option<Fingerprint>,
    reality: Option<Reality>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fingerprint {
    enabled: bool,
    fingerprint: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reality {
    enabled: bool,
    public_key: String,
    short_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transport {
    r#type: String,
    path: Option<String>,
    headers: Option<Headers>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Headers {
    #[serde(rename = "Host")]
    host: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct ClashReality {
    public_key: String,
    short_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClashWs {
    path: Option<String>,
    headers: Option<Headers>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Clash {
    proxies: Vec<ClashNode>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClashNode {
    name: String,
    r#type: String,
    server: String,
    port: u16,
    cipher: Option<String>,
    #[serde(rename = "alterId")]
    alter_id: Option<u16>,
    password: Option<String>,
    uuid: Option<String>,
    tls: Option<bool>,
    #[serde(alias = "servername")]
    sni: Option<String>,
    network: Option<String>,
    flow: Option<String>,
    #[serde(rename = "reality-opts")]
    reality: Option<ClashReality>,
    #[serde(rename = "client-fingerprint")]
    fingerprint: Option<String>,
    #[serde(rename = "ws-opts")]
    ws: Option<ClashWs>,
    #[serde(default, rename = "skip-cert-verify")]
    insecure: bool,
    #[serde(default = "enabled")]
    udp: bool,
}

fn enabled() -> bool {
    true
}

fn source_count(raw: &str, kind: SourceKind) -> Result<usize> {
    let count = match kind {
        SourceKind::SingBoxJson => {
            let catalog: Catalog = serde_json::from_str(raw).map_err(|_| Unsupported)?;
            if catalog.outbounds.iter().any(|n| n.server_port == 0) {
                return Err(Invalid);
            }
            if catalog.outbounds.iter().any(|n| {
                !matches!(
                    n.r#type.as_str(),
                    "shadowsocks" | "trojan" | "vless" | "vmess" | "hysteria2"
                )
            }) {
                return Err(Unsupported);
            }
            catalog.outbounds.len()
        }
        SourceKind::ClashYaml => {
            override_engine::check_yaml_alias_budget(raw).map_err(|_| Limit)?;
            let catalog: Clash = serde_yaml_ng::from_str(raw).map_err(|_| Unsupported)?;
            for n in &catalog.proxies {
                if n.name.trim().is_empty() || n.server.is_empty() || n.port == 0 {
                    return Err(Invalid);
                }
                if n.insecure
                    || n.alter_id.is_some_and(|v| n.r#type != "vmess" || v != 0)
                    || !n.udp
                    || n.network
                        .as_deref()
                        .is_some_and(|t| !matches!(t, "tcp" | "ws"))
                    || n.sni.as_deref().is_some_and(|host| !valid_host(host))
                {
                    return Err(Unsupported);
                }
                if n.r#type != "vless"
                    && (n.flow.is_some() || n.reality.is_some() || n.fingerprint.is_some())
                    || n.r#type == "ss" && n.network.as_deref() == Some("ws")
                    || n.flow.as_deref().is_some_and(|f| f != "xtls-rprx-vision")
                    || n.fingerprint
                        .as_deref()
                        .is_some_and(|f| !valid_fingerprint(f) || n.reality.is_none())
                    || n.reality
                        .as_ref()
                        .is_some_and(|r| !valid_reality(&r.public_key, r.short_id.as_deref()))
                    || n.ws.as_ref().is_some_and(|ws| {
                        n.network.as_deref() != Some("ws")
                            || !valid_ws(ws.path.as_deref(), ws.headers.as_ref())
                    })
                {
                    return Err(Unsupported);
                }
                match n.r#type.as_str() {
                    "ss" if n.tls.is_none()
                        && n.sni.is_none()
                        && n.uuid.is_none()
                        && n.cipher.is_some()
                        && n.password.is_some() => {}
                    "vmess"
                        if n.tls == Some(true)
                            && n.cipher.as_deref().unwrap_or("auto") == "auto"
                            && n.password.is_none()
                            && n.uuid.is_some() => {}
                    "hysteria2"
                        if n.tls != Some(false)
                            && n.cipher.is_none()
                            && n.uuid.is_none()
                            && n.network.is_none()
                            && n.password.is_some() => {}
                    "trojan"
                        if n.tls != Some(false)
                            && n.cipher.is_none()
                            && n.uuid.is_none()
                            && n.password.is_some() => {}
                    "vless"
                        if n.tls == Some(true)
                            && n.cipher.is_none()
                            && n.password.is_none()
                            && n.uuid.is_some() => {}
                    _ => return Err(Unsupported),
                }
            }
            catalog.proxies.len()
        }
        SourceKind::UriList => {
            let mut count = 0;
            for link in links(raw) {
                check_link(link.split('#').next().ok_or(Invalid)?)?;
                count += 1;
            }
            count
        }
    };
    match count {
        0 => Err(Invalid),
        1..=MAX_NODES => Ok(count),
        _ => Err(Limit),
    }
}

// Permit only parameters that the shared parser maps without losing semantics.
fn check_link(link: &str) -> Result<()> {
    let (scheme, rest) = link.split_once("://").ok_or(Invalid)?;
    let scheme = scheme.to_ascii_lowercase();
    let scheme = scheme.as_str();
    if scheme == "ss" && !rest.contains('?') {
        return Ok(());
    }
    if matches!(scheme, "hy2" | "hysteria2") {
        let (_, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (mut has_sni, mut has_verify) = (false, false);
        for part in query.split('&').filter(|s| !s.is_empty()) {
            match part.split_once('=').ok_or(Invalid)? {
                ("sni", host) if !has_sni && valid_host(host) => has_sni = true,
                ("insecure" | "allowInsecure", "0" | "false") if !has_verify => has_verify = true,
                _ => return Err(Unsupported),
            }
        }
        return Ok(());
    }
    if scheme == "vmess" {
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
        let body = [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|engine| engine.decode(rest).ok())
            .ok_or(Invalid)?;
        let row: Value = serde_json::from_slice(&body).map_err(|_| Invalid)?;
        let fields = row.as_object().ok_or(Invalid)?;
        if row["tls"] != "tls"
            || fields.iter().any(|(key, value)| match key.as_str() {
                "v" => value != "2" && value != 2,
                "add" | "id" | "ps" | "sni" | "host" => !value.is_string(),
                "port" => !value.is_string() && !value.is_u64(),
                "aid" => value != "0" && value != 0,
                "tls" => false,
                "net" => value != "tcp" && value != "ws",
                "type" => value != "none" && value != "",
                "scy" => value != "auto" && value != "",
                "path" => !value.is_string() || (row["net"] != "ws" && value != ""),
                "alpn" | "fp" => value != "",
                _ => true,
            })
        {
            return Err(Unsupported);
        }
        return Ok(());
    }
    if !matches!(scheme, "vless" | "trojan") {
        return Err(Unsupported);
    }
    let (authority, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (user, _) = authority.rsplit_once('@').ok_or(Invalid)?;
    if scheme == "vless" && user.contains(':') {
        return Err(Invalid);
    }
    let mut seen = std::collections::HashSet::new();
    let mut ws = false;
    let mut reality = false;
    for part in query.split('&').filter(|s| !s.is_empty()) {
        let (key, val) = part.split_once('=').ok_or(Invalid)?;
        if !seen.insert(key) {
            return Err(Invalid);
        }
        match (key, val) {
            ("type", "tcp")
            | ("headerType", "none")
            | ("security", "tls")
            | ("allowInsecure", "0" | "false") => (),
            ("encryption", "none") if scheme == "vless" => (),
            ("type", "ws") => ws = true,
            ("path" | "host", value) if !value.is_empty() => (),
            ("security", "reality") if scheme == "vless" => reality = true,
            ("flow", "xtls-rprx-vision") if scheme == "vless" => (),
            ("pbk", key) if source::is_valid_reality_public_key(key) => (),
            ("sid", id) if source::is_valid_reality_short_id(id) => (),
            ("fp", fp) if valid_fingerprint(fp) => (),
            ("sni", name) if valid_host(name) => (),
            _ => return Err(Unsupported),
        }
    }
    if scheme == "vless" && !seen.contains("security")
        || !ws && (seen.contains("path") || seen.contains("host"))
        || !reality && ["fp", "sid", "pbk"].iter().any(|k| seen.contains(k))
        || reality && (!seen.contains("pbk") || !seen.contains("sni"))
    {
        return Err(Unsupported);
    }
    Ok(())
}

fn valid_fingerprint(name: &str) -> bool {
    matches!(name, "chrome" | "firefox" | "safari" | "ios" | "edge")
}

fn valid_reality(key: &str, id: Option<&str>) -> bool {
    source::is_valid_reality_public_key(key) && id.is_none_or(source::is_valid_reality_short_id)
}

fn valid_ws(path: Option<&str>, headers: Option<&Headers>) -> bool {
    path.is_none_or(|p| {
        p.starts_with('/')
            && !p.starts_with("//")
            && p.len() <= 1024
            && !p.contains(['#', '?', '\\'])
            && !p.contains(char::is_control)
            && !p.contains(char::is_whitespace)
    }) && headers.is_none_or(|h| valid_host(&h.host))
}

fn valid_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return !ip.is_unspecified() && !ip.is_multicast();
    }
    host.len() <= 253
        && host.bytes().any(|b| b.is_ascii_alphabetic())
        && host.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn validate(node: &mut Value) -> Result<()> {
    source::validate_node(node).map_err(|_| Invalid)?;
    let n: NativeNode = serde_json::from_value(node.clone()).map_err(|_| Unsupported)?;
    if n.r#type == "vmess" {
        if n.alter_id.unwrap_or(0) != 0
            || n.security.as_deref().unwrap_or("auto") != "auto"
            || node.get("alter_id").is_some_and(Value::is_null)
            || node.get("security").is_some_and(Value::is_null)
        {
            return Err(Unsupported);
        }
        // The mobile client only supports AEAD with automatic security.
        node.as_object_mut().ok_or(Invalid)?.remove("alter_id");
        node.as_object_mut().ok_or(Invalid)?.remove("security");
    } else if node.get("security").is_some() || node.get("alter_id").is_some() {
        return Err(Unsupported);
    }
    if n.tag
        .as_ref()
        .is_some_and(|name| name.len() > 160 || name.contains(char::is_control))
        || !valid_host(&n.server)
        || n.password
            .as_ref()
            .is_some_and(|p| p.len() > 1024 || p.contains(char::is_control))
    {
        return Err(Invalid);
    }
    if n.transport
        .as_ref()
        .is_some_and(|ws| ws.r#type != "ws" || !valid_ws(ws.path.as_deref(), ws.headers.as_ref()))
        || node.get("transport").is_some_and(Value::is_null)
        || node.get("flow").is_some_and(Value::is_null)
        || n.transport.is_some() && matches!(n.r#type.as_str(), "shadowsocks" | "hysteria2")
        || n.flow.as_deref().is_some_and(|f| {
            n.r#type != "vless" || f != "xtls-rprx-vision" || n.transport.is_some()
        })
    {
        return Err(Unsupported);
    }
    match n.r#type.as_str() {
        "shadowsocks" if node.get("tls").is_none() && node.get("uuid").is_none() => (),
        "trojan" | "vless" | "vmess" | "hysteria2" if node.get("method").is_none() => {
            let tls = n.tls.ok_or(Unsupported)?;
            if tls.insecure
                || !tls.enabled
                || tls
                    .server_name
                    .as_deref()
                    .is_some_and(|host| !valid_host(host))
                || node["tls"].get("server_name").is_some_and(Value::is_null)
            {
                return Err(Unsupported);
            }
            // The restricted Go profile requires verified TLS implicitly.
            if let Some(tls) = node["tls"].as_object_mut() {
                tls.remove("insecure");
            }
            if let Some(r) = &tls.reality {
                if n.r#type != "vless"
                    || n.transport.is_some()
                    || !r.enabled
                    || !valid_reality(&r.public_key, r.short_id.as_deref())
                    || tls
                        .server_name
                        .as_deref()
                        .is_none_or(|h| h.parse::<IpAddr>().is_ok())
                    || !tls
                        .utls
                        .as_ref()
                        .is_some_and(|u| u.enabled && valid_fingerprint(&u.fingerprint))
                {
                    return Err(Unsupported);
                }
            } else if node["tls"].get("utls").is_some() || node["tls"].get("reality").is_some() {
                return Err(Unsupported);
            }
            if matches!(n.r#type.as_str(), "vless" | "vmess") {
                let id = n.uuid.ok_or(Invalid)?;
                if node.get("password").is_some()
                    || id.len() != 36
                    || uuid::Uuid::try_parse(&id).map_err(|_| Invalid)?.is_nil()
                {
                    return Err(Invalid);
                }
            } else if node.get("uuid").is_some() {
                return Err(Unsupported);
            }
            return Ok(());
        }
        _ => return Err(Unsupported),
    }
    let key_size = match n.method.as_deref().ok_or(Invalid)? {
        "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" => return Ok(()),
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
        _ => return Err(Unsupported),
    };
    if STANDARD
        .decode(n.password.ok_or(Invalid)?)
        .map_err(|_| Invalid)?
        .len()
        != key_size
    {
        return Err(Invalid);
    }
    Ok(())
}

// Decode exactly one subscription envelope before both validation and parsing.
// In particular a wrapped YAML document still passes every mobile field check.
fn unpack(raw: &str) -> Result<std::borrow::Cow<'_, str>> {
    if raw.len() > MAX_BYTES {
        return Err(Limit);
    }
    let raw = raw.trim().trim_start_matches('\u{feff}').trim();
    if !raw.contains([':', '{', '[']) {
        let decoded = uri_parser::decode_base64_flexible(raw).ok_or(Invalid)?;
        if !decoded.contains(':') {
            return Err(Invalid);
        }
        return Ok(decoded.into());
    }
    Ok(raw.into())
}

fn links(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter_map(|line| {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty()
            || line.starts_with(['#', ';'])
            || line.starts_with("//")
            || ["status=", "remarks=", "max="]
                .iter()
                .any(|key| source::without_prefix(line, key).is_some())
        {
            return None;
        }
        Some(source::without_prefix(line, "shadowrocket://add/").unwrap_or(line))
    })
}

fn other_protocol(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "vmess"
            | "hysteria"
            | "hysteria2"
            | "hy2"
            | "tuic"
            | "anytls"
            | "ssr"
            | "socks5"
            | "wireguard"
    )
}

#[derive(Serialize, Default)]
pub struct Extraction {
    pub source: String,
    pub skipped: usize,
    pub clash: bool,
    pub singbox: bool,
    pub options: usize,
    pub malformed: usize,
}

impl Extraction {
    // Never relax a node's security or transport settings to make it fit.
    // Keep either the complete source entry or none of it.
    fn accept(&mut self, protocol: &str, single: &str, review: bool) -> Result<bool> {
        let kind = protocol.to_ascii_lowercase();
        let known = matches!(
            kind.as_str(),
            "ss" | "shadowsocks" | "trojan" | "vless" | "vmess" | "hysteria2" | "hy2"
        );
        if review && kind.is_empty() {
            self.malformed += 1;
        } else if !known {
            if !review && !other_protocol(&kind) {
                return Err(Unsupported);
            }
        } else {
            match validated_catalog(single) {
                Ok(nodes) if nodes.len() == 1 => return Ok(true),
                Err(Limit) => return Err(Limit),
                _ if !review && !other_protocol(&kind) => return Err(Unsupported),
                Err(Invalid) => self.malformed += 1,
                _ => self.options += 1,
            }
        }
        self.skipped += 1;
        Ok(false)
    }
}

// Preserve the stricter extractor for callers without a partial-review UI.
pub fn extract_subscription(raw: &str) -> Result<Extraction> {
    extract(raw, false)
}

// Only the HTTPS preview may offer a partial list. Saving requires explicit
// approval of this candidate. Background refresh can only request review.
pub fn review_subscription(raw: &str) -> Result<Extraction> {
    extract(raw, true)
}

fn extract(raw: &str, review: bool) -> Result<Extraction> {
    let unpacked = unpack(raw)?;
    let raw = unpacked.trim().trim_start_matches('\u{feff}').trim();
    if raw.len() > MAX_BYTES {
        return Err(Limit);
    }
    let mut result = Extraction::default();
    let source = match detect_source_kind(raw).map_err(|_| Invalid)? {
        SourceKind::UriList => {
            let mut kept = Vec::new();
            for (i, line) in links(raw).enumerate() {
                if i >= MAX_NODES {
                    return Err(Limit);
                }
                let (scheme, rest) = line.split_once("://").ok_or(Invalid)?;
                if rest.is_empty()
                    || scheme.is_empty()
                    || !scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
                {
                    return Err(Invalid);
                }
                // A nested download URL is not a node and is never followed.
                if matches!(
                    scheme.to_ascii_lowercase().as_str(),
                    "http" | "https" | "file"
                ) {
                    return Err(Unsupported);
                }
                if result.accept(scheme, line, review)? {
                    kept.push(line);
                }
            }
            kept.join("\n")
        }
        SourceKind::ClashYaml => {
            #[derive(Deserialize, Serialize)]
            struct Nodes {
                #[serde(default)]
                proxies: Vec<serde_yaml_ng::Value>,
            }
            override_engine::check_yaml_alias_budget(raw).map_err(|_| Limit)?;
            let doc: Nodes = serde_yaml_ng::from_str(raw).map_err(|_| Invalid)?;
            if doc.proxies.len() > MAX_NODES {
                return Err(Limit);
            }
            let mut kept = Nodes { proxies: vec![] };
            result.clash = true;
            for mut row in doc.proxies {
                if row["type"].as_str() == Some("hy2") {
                    row["type"] = serde_yaml_ng::Value::String("hysteria2".into());
                }
                let single = serde_yaml_ng::to_string(&Nodes {
                    proxies: vec![row.clone()],
                })
                .map_err(|_| Invalid)?;
                if result.accept(row["type"].as_str().unwrap_or(""), &single, review)? {
                    kept.proxies.push(row);
                }
            }
            if kept.proxies.is_empty() {
                String::new()
            } else {
                serde_yaml_ng::to_string(&kept).map_err(|_| Invalid)?
            }
        }
        SourceKind::SingBoxJson if review => {
            // RawValue preserves duplicate fields for the strict decoder to
            // reject. Never deserialize an entire runtime into a lossy map.
            #[derive(Deserialize)]
            struct Document<'a> {
                #[serde(borrow, default)]
                outbounds: Vec<&'a serde_json::value::RawValue>,
            }
            #[derive(Deserialize)]
            struct Kind {
                r#type: String,
            }
            let doc: Document = serde_json::from_str(raw).map_err(|_| Invalid)?;
            if doc.outbounds.len() > MAX_NODES {
                return Err(Limit);
            }
            result.singbox = true;
            let mut kept = Vec::new();
            for row in doc.outbounds {
                let kind = serde_json::from_str::<Kind>(row.get())
                    .map(|k| k.r#type)
                    .unwrap_or_default();
                let single = format!(r#"{{"outbounds":[{}]}}"#, row.get());
                if result.accept(&kind, &single, true)? {
                    kept.push(row.get());
                }
            }
            if kept.is_empty() {
                String::new()
            } else {
                format!(r#"{{"outbounds":[{}]}}"#, kept.join(","))
            }
        }
        SourceKind::SingBoxJson => return Err(Unsupported),
    };
    if source.is_empty() {
        return Err(if !review {
            Unsupported
        } else if result.options + result.malformed > 0 {
            NoCompatibleOptions
        } else if result.skipped > 0 {
            NoSupportedProtocol
        } else {
            NoStandaloneNodes
        });
    }
    if result.skipped == 0 && !result.clash && !result.singbox {
        return Err(Unsupported);
    }
    compile_node(&source, 0)?;
    result.source = source;
    Ok(result)
}

fn method(node: &Value) -> Result<&str> {
    Ok(match node["type"].as_str() {
        Some("hysteria2") => "QUIC · TLS",
        _ if node["transport"]["type"] == "ws" => "WSS",
        _ if node["tls"]["reality"]["enabled"] == true && node["flow"].is_string() => {
            "Reality · Vision"
        }
        _ if node["tls"]["reality"]["enabled"] == true => "Reality",
        _ if node["flow"].is_string() => "TLS · Vision",
        Some("trojan" | "vless" | "vmess") => "TLS",
        _ => node["method"].as_str().ok_or(Invalid)?,
    })
}

fn validated_catalog(raw: &str) -> Result<Vec<Value>> {
    let unpacked = unpack(raw)?;
    let raw = unpacked.as_ref();
    if raw.len() > MAX_BYTES {
        return Err(Limit);
    }
    let raw = raw.trim().trim_start_matches('\u{feff}').trim();
    let kind = detect_source_kind(raw).map_err(|_| Invalid)?;
    let wrapped;
    let raw = if kind == SourceKind::SingBoxJson && serde_json::from_str::<NativeNode>(raw).is_ok()
    {
        wrapped = format!(r#"{{"outbounds":[{raw}]}}"#);
        &wrapped
    } else {
        raw
    };
    let count = source_count(raw, kind)?;
    let mut nodes = service_routing::parse_source_outbounds(raw, kind).map_err(|_| Invalid)?;
    if kind != SourceKind::SingBoxJson {
        // Only generated groups can reach this point.
        nodes.retain(|n| !matches!(n["type"].as_str(), Some("selector" | "direct")));
    }
    if nodes.len() != count {
        return Err(Unsupported);
    }
    source::validate_graph(&nodes).map_err(|_| Invalid)?;
    for (i, node) in nodes.iter_mut().enumerate() {
        validate(node)?;
        let name = node["tag"].as_str().unwrap_or_default().trim();
        // URI parser fallback tags embed the endpoint and physical line number.
        let host = node["server"].as_str().ok_or(Invalid)?;
        let prefix = match node["type"].as_str() {
            Some("trojan") => "trojan",
            Some("vless") => "vless",
            Some("hysteria2") => "hy2",
            Some("vmess") => "vmess",
            _ => "ss",
        };
        let generated =
            kind == SourceKind::UriList && name.starts_with(&format!("{prefix}-{host}-"));
        node["tag"] = Value::String(if name.is_empty() || generated {
            format!("{} {}", prefix.to_uppercase(), i + 1)
        } else {
            name.to_owned()
        });
    }
    Ok(nodes)
}

/// App-private input for editing only. Includes secrets, never deliver this
/// catalog to the tunnel, diagnostics or a UI list.
pub fn editable_catalog(raw: &str) -> Result<Vec<u8>> {
    let nodes = validated_catalog(raw)?;
    let bytes = serde_json::to_vec(&nodes).map_err(|_| Invalid)?;
    if bytes.len() > MAX_BYTES {
        return Err(Limit);
    }
    Ok(bytes)
}

pub fn compile_node(raw: &str, selected: usize) -> Result<CompiledNode> {
    let mut nodes = validated_catalog(raw)?;
    let count = nodes.len();
    let mut names = Vec::with_capacity(count);
    let mut identities = Vec::with_capacity(count);
    let mut protocols = Vec::with_capacity(count);
    for node in &mut nodes {
        names.push(node["tag"].as_str().ok_or(Invalid)?.to_owned());
        let prefix = match node["type"].as_str() {
            Some("trojan") => "Trojan",
            Some("vless") => "VLESS",
            Some("hysteria2") => "Hysteria2",
            Some("vmess") => "VMess",
            _ => "SS",
        };
        protocols.push(format!("{prefix} · {}", method(node)?));
        node["tag"] = json!("probe");
        let bytes = serde_json::to_vec(&node).map_err(|_| Invalid)?;
        identities.push(hex::encode(Sha256::digest(bytes)));
    }
    let node = nodes.get(selected).ok_or(Selection)?;
    let mut profile: Value =
        serde_json::from_str(include_str!("ios_profile.json")).map_err(|_| Invalid)?;
    profile["outbounds"] = json!([node]);
    diff_and_guard::verify_referential_integrity(&profile).map_err(|_| Invalid)?;
    Ok(CompiledNode {
        names,
        identities,
        protocol_name: node["type"].as_str().ok_or(Invalid)?.to_owned(),
        method: method(node)?.to_owned(),
        protocols,
        config: profile.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "ss://aes-128-gcm:p%40ss@node.test:8443#Example";
    const NODE: &str = r#"{"type":"shadowsocks","tag":"Example","server":"node.test","server_port":8443,"method":"aes-128-gcm","password":"p@ss"}"#;
    const YAML: &str = "proxies:\n  - {name: Example, type: ss, server: node.test, port: 8443, cipher: aes-128-gcm, password: 'p@ss', udp: true}";

    #[test]
    fn editable_round_trip_preserves_outbound_identity_without_exposing_fallback_hosts() {
        let input = "ss://aes-128-gcm:synthetic@first.test:443\ntrojan://synthetic@second.test:443?security=tls&type=ws&host=edge.test&path=%2Fws#Two";
        let before = compile_node(input, 1).unwrap();
        let entries: Value = serde_json::from_slice(&editable_catalog(input).unwrap()).unwrap();
        assert_eq!(entries[0]["tag"], "SS 1");
        assert_eq!(entries[1]["transport"]["headers"]["Host"], "edge.test");
        let saved = json!({"outbounds": entries}).to_string();
        let after = compile_node(&saved, 1).unwrap();
        assert_eq!(before.identities, after.identities);
        assert_eq!(before.config, after.config);
        assert_eq!(before.names, after.names);
        assert!(editable_catalog(&format!("{input}\nvmess://bad")).is_err());
    }

    #[test]
    fn equivalent_sources_compile_to_one_restricted_outbound() {
        let expected = compile_node(LINK, 0).unwrap();
        assert_eq!(
            compile_node("# First\nss://aes-128-gcm:test@node.test:443", 0)
                .unwrap()
                .names,
            ["SS 1"]
        );
        for raw in [
            NODE.to_string(),
            format!(r#"{{"outbounds":[{NODE}]}}"#),
            YAML.to_string(),
            STANDARD.encode(LINK),
            format!(
                "ss://{}#Example",
                STANDARD.encode("aes-128-gcm:p@ss@node.test:8443")
            ),
        ] {
            let node = compile_node(&raw, 0).unwrap();
            assert_eq!(node.names, ["Example"]);
            assert_eq!(node.config, expected.config);
        }
        let doc: Value = serde_json::from_str(&expected.config).unwrap();
        assert_eq!(doc["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(doc["inbounds"][0]["type"], "tun");
        assert_eq!(doc["inbounds"][0]["auto_route"], false);
        assert_eq!(doc["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(doc["outbounds"][0]["password"], "p@ss");
        assert_eq!(doc["route"]["rules"][2]["action"], "reject");
        assert_eq!(doc["log"], json!({"disabled":true}));
        for key in ["experimental", "dns", "services", "endpoints"] {
            assert!(doc.get(key).is_none());
        }
    }

    #[test]
    fn selects_only_requested_node_and_never_falls_back() {
        let raw = format!("{LINK}\nss://aes-256-gcm:next@[2001:db8::1]:444#Second");
        let node = compile_node(&raw, 1).unwrap();
        assert_eq!(node.names, ["Example", "Second"]);
        assert_eq!(node.method, "aes-256-gcm");
        assert!(!node.config.contains("node.test") && !node.config.contains("p@ss"));
        assert_eq!(compile_node(&raw, 2).err(), Some(Selection));
        assert!(compile_node(&format!("{LINK}\nss://none:bad@bad.test:22"), 0).is_err());
    }

    #[test]
    fn rejects_desktop_settings_transport_loss_and_partial_lists() {
        for field in [
            "route",
            "log",
            "experimental",
            "inbounds",
            "dns",
            "services",
            "outbounds",
        ] {
            let raw = format!(r#"{{"outbounds":[{NODE}],"{field}":[]}}"#);
            assert!(compile_node(&raw, 0).is_err(), "{field}");
        }
        for raw in [
            NODE.replace("8443", r#"8443,"detour":"direct""#),
            NODE.replace("8443", r#"8443,"server_port":443"#),
            NODE.replace("node.test", "https://node.test"),
            NODE.replace("8443", "0"),
            format!("{YAML}\nrules: [MATCH,DIRECT]"),
            YAML.replace("udp: true", "plugin: obfs"),
            YAML.replace("udp: true", "udp: false"),
            format!("{LINK}\nanytls://pass@node.test:443"),
            STANDARD.encode("ss://aes-128-gcm:p@node.test:1/?plugin=obfs"),
            "ss://2022-blake3-aes-128-gcm:AAAA@node.test:443".to_string(),
            "https://example.test/subscription".to_string(),
        ] {
            assert!(compile_node(&raw, 0).is_err());
        }
    }

    #[test]
    fn wrapped_catalogs_metadata_and_verified_tls() {
        for text in [YAML, NODE, LINK] {
            let wrapped = STANDARD.encode(format!("\u{feff}{text}"));
            assert_eq!(
                compile_node(&wrapped, 0).unwrap().config,
                compile_node(text, 0).unwrap().config
            );
            assert!(compile_node(&STANDARD.encode(wrapped), 0).is_err());
        }
        let raw = format!(
            "remarks=Sample\nmax=5\nstatus=active\nshadowrocket://add/{LINK}\nTROJAN://pass@two.test:443?security=tls&headerType=none#Two"
        );
        let result = compile_node(&STANDARD.encode(raw), 1).unwrap();
        assert_eq!(result.protocols, ["SS · aes-128-gcm", "Trojan · TLS"]);
        let y = "proxies:\n - {name: Two, type: trojan, server: two.test, port: 443, password: pass, skip-cert-verify: false}";
        let j = r#"{"type":"trojan","tag":"Two","server":"two.test","server_port":443,"password":"pass","tls":{"enabled":true,"insecure":false}}"#;
        for text in [y, j] {
            assert!(compile_node(text, 0).is_ok(), "{text}");
            assert!(compile_node(&text.replace("false", "true"), 0).is_err());
        }
    }

    #[test]
    fn extraction_is_explicit_bounded_and_never_weakens_a_node() {
        let mixed = format!("{LINK}\nvmess://example");
        let full = format!(
            "mode: rule\n{YAML}\n  - {{name: Two, type: hy2}}\nrules: [MATCH,DIRECT]\nproxy-providers: {{unused: {{url: 'https://other.test'}}}}"
        );
        for raw in [&mixed, &full] {
            assert!(compile_node(raw, 0).is_err());
            let draft = extract_subscription(&STANDARD.encode(raw)).unwrap();
            assert_eq!(draft.skipped, 1);
            assert_eq!(compile_node(&draft.source, 0).unwrap().names, ["Example"]);
            assert!(!draft.source.contains("other.test") && !draft.source.contains("DIRECT"));
        }
        for invalid in [
            format!("{mixed}\ntrojan://pass@two.test:443?allowInsecure=1"),
            format!("{mixed}\nhttp://other.test/"),
            format!("{mixed}\nunknown://test"),
            format!("{mixed}\n{}", "vmess://example\n".repeat(MAX_NODES)),
            full.replace("udp: true", "plugin: obfs"),
            full.replace("udp: true", "skip-cert-verify: true"),
            full.replace("udp: true", "server: other.test"),
            full.replace("udp: true", "dialer-proxy: chain"),
            "vmess://example".into(),
        ] {
            assert!(extract_subscription(&invalid).is_err());
        }
    }

    #[test]
    fn mixed_review_is_bounded_and_preserves_each_nodes_security_requirements() {
        let unsafe_links = "trojan://synthetic@two.test:443?allowInsecure=1\nvless://727ff9c2-60fc-41be-ab31-d8cb08595425@three.test:443?security=tls&type=grpc";
        let mixed = STANDARD.encode(format!("{LINK}\n{unsafe_links}\ntuic://dummy"));
        assert!(compile_node(&mixed, 0).is_err());
        assert!(extract_subscription(&mixed).is_err());
        let result = review_subscription(&mixed).unwrap();
        assert_eq!(result.source, LINK);
        assert_eq!(
            (result.skipped, result.options, result.malformed),
            (3, 2, 0)
        );
        assert_eq!(
            review_subscription(unsafe_links).err(),
            Some(NoCompatibleOptions)
        );
        assert_eq!(
            review_subscription("tuic://dummy\nanytls://dummy").err(),
            Some(NoSupportedProtocol)
        );
        assert!(review_subscription(&format!("{LINK}\nhttps://other.test")).is_err());
        assert_eq!(
            review_subscription(&format!("{LINK}\n{}", "tuic://dummy\n".repeat(MAX_NODES))).err(),
            Some(Limit)
        );
    }

    #[test]
    fn clash_review_supports_verified_vmess_and_hysteria2() {
        let vmess = "  - {name: Two, type: vmess, server: two.test, port: 443, uuid: '727ff9c2-60fc-41be-ab31-d8cb08595425', alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /ws}}";
        let hy = "  - {name: Three, type: hysteria2, server: three.test, port: 443, password: synthetic, sni: three.test}";
        let good = format!("{YAML}\n{vmess}\n{hy}");
        assert_eq!(compile_node(&good, 1).unwrap().protocol_name, "vmess");
        assert_eq!(compile_node(&good, 2).unwrap().protocol_name, "hysteria2");
        let full = format!(
            "mode: rule\n{}\n{}\n{}\nrules: [MATCH,DIRECT]",
            good.replace("hysteria2", "hy2"),
            vmess.replace("alterId: 0", "alterId: 1"),
            hy.replace("sni: three.test", "skip-cert-verify: true")
        );
        let result = review_subscription(&full).unwrap();
        assert!(result.clash && !result.singbox);
        assert_eq!(result.skipped, 2);
        assert_eq!(
            compile_node(&result.source, 0).unwrap().names,
            ["Example", "Two", "Three"]
        );
        assert!(!result.source.contains("DIRECT"));
    }

    #[test]
    fn singbox_review_rejects_ambiguous_fields_and_omits_runtime() {
        let duplicate = NODE.replace("8443", r#"443,"server_port":8443"#);
        let mixed = format!(
            r#"{{"outbounds":[{NODE},{duplicate},null,{{"type":"direct"}},{{"type":"selector","tag":"group"}}],"route":{{"final":"group"}}}}"#
        );
        assert!(compile_node(&mixed, 0).is_err());
        let result = review_subscription(&mixed).unwrap();
        assert!(result.singbox && !result.clash);
        assert_eq!(result.skipped, 4);
        assert_eq!(result.malformed, 1);
        assert_eq!(result.source, format!(r#"{{"outbounds":[{NODE}]}}"#));
        let only_runtime = format!(r#"{{"outbounds":[{NODE}],"dns":{{}}}}"#);
        let result = review_subscription(&only_runtime).unwrap();
        assert!(result.singbox && result.skipped == 0);
        assert_eq!(
            review_subscription(r#"{"outbounds":[]}"#).err(),
            Some(NoStandaloneNodes)
        );
    }

    #[test]
    fn bounded_before_translation() {
        assert_eq!(
            compile_node(&"x".repeat(MAX_BYTES + 1), 0).err(),
            Some(Limit)
        );
        assert_eq!(
            compile_node(&format!("{LINK}\n").repeat(MAX_NODES + 1), 0).err(),
            Some(Limit)
        );
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    const ID: &str = "727ff9c2-60fc-41be-ab31-d8cb08595425";

    #[test]
    fn tls_nodes_share_the_same_profile_across_formats() {
        for (proto, field, value) in [("trojan", "password", "test"), ("vless", "uuid", ID)] {
            let uri = format!(
                "{proto}://{value}@node.test:443?security=tls&type=tcp&sni=site.test#Example"
            );
            let link = compile_node(&uri, 0).unwrap();
            let native = json!({"type":proto,"server":"node.test","server_port":443,"tag":"Example",
                field:value,"tls":{"enabled":true,"server_name":"site.test"}});
            let yaml = format!(
                "proxies:\n  - {{name: Example, type: {proto}, server: node.test, port: 443, {field}: '{value}', tls: true, sni: site.test}}"
            );
            assert_eq!(
                compile_node(&native.to_string(), 0).unwrap().config,
                link.config
            );
            assert_eq!(compile_node(&yaml, 0).unwrap().config, link.config);
            for bad in [
                "type=ws",
                "allowInsecure=1",
                "security=none",
                "security=reality",
                "flow=unsupported",
                "sni=other.test",
                "fp=chrome",
            ] {
                assert!(compile_node(&uri.replace("#Example", &format!("&{bad}")), 0).is_err());
            }
            assert!(compile_node(&yaml.replace("tls: true", "tls: false"), 0).is_err());
            assert!(
                compile_node(
                    &native
                        .to_string()
                        .replace("\"enabled\":true", "\"enabled\":true,\"insecure\":true"),
                    0
                )
                .is_err()
            );
        }
    }

    #[test]
    fn mixed_catalog_rejects_invalid_credentials_and_plaintext() {
        for bad in [
            format!("vless://{ID}@node.test:443"),
            "vless://user@node.test:443?security=tls".into(),
            "trojan://pass@node.test:443?security=none".into(),
            "trojan://pass@node.test:443?security=tls&flow=xtls-rprx-vision".into(),
        ] {
            assert!(
                compile_node(&format!("ss://aes-128-gcm:test@one.test:443\n{bad}"), 0).is_err()
            );
        }
        let raw = format!(
            "ss://aes-128-gcm:test@one.test:443\ntrojan://pass@two.test:443\nvless://{ID}@third.test:443?encryption=none&security=tls"
        );
        let selected = compile_node(&raw, 2).unwrap();
        assert_eq!(selected.names, ["SS 1", "TROJAN 2", "VLESS 3"]);
        assert!(selected.config.contains(ID) && !selected.config.contains("two.test"));
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    const ID: &str = "727ff9c2-60fc-41be-ab31-d8cb08595425";

    #[test]
    fn hysteria_tls_subset() {
        let c = compile_node("hy2://synthetic@node.test:443?sni=peer.test#One", 0).unwrap();
        assert_eq!(c.protocol_name, "hysteria2");
        for query in [
            "insecure=0&sni=peer.test",
            "sni=peer.test&allowInsecure=false",
        ] {
            let link = format!("hy2://synthetic@node.test:443?{query}#One");
            assert_eq!(compile_node(&link, 0).unwrap().config, c.config);
        }
        for query in [
            "insecure=1",
            "allowInsecure=true",
            "insecure=0&allowInsecure=1",
            "sni=a.test&sni=b.test",
            "obfs=salamander",
        ] {
            assert!(compile_node(&format!("hy2://synthetic@node.test:443?{query}"), 0).is_err());
        }
    }

    #[test]
    fn vmess_tls_subset() {
        let mut doc = json!({"v":"2","ps":"Node","add":"node.test","port":"443","aid":"0","tls":"tls","id":ID,"net":"ws","path":"/ws","host":"edge.test"});
        let uri = |d: &Value| format!("vmess://{}", STANDARD.encode(d.to_string()));
        let c = compile_node(&uri(&doc), 0).unwrap();
        assert_eq!(c.protocol_name, "vmess");
        assert_eq!(c.method, "WSS");
        assert!(c.config.contains("edge.test"));
        for (key, val) in [
            ("aid", "1"),
            ("scy", "none"),
            ("tls", ""),
            ("net", "grpc"),
            ("allowInsecure", "1"),
        ] {
            let mut bad = doc.clone();
            bad[key] = json!(val);
            assert!(compile_node(&uri(&bad), 0).is_err());
        }
        doc["net"] = json!("tcp");
        doc["path"] = json!("");
        assert_eq!(compile_node(&uri(&doc), 0).unwrap().method, "TLS");
    }

    #[test]
    fn reality_vision_formats_and_conflicts() {
        let key = URL_SAFE_NO_PAD.encode([7; 32]);
        let uri = format!(
            "vless://{ID}@node.test:443?security=reality&pbk={key}&sid=ab12&sni=peer.test&fp=chrome&flow=xtls-rprx-vision"
        );
        let yaml = format!(
            "proxies:\n  - {{name: Example, type: vless, server: node.test, port: 443, uuid: '{ID}', tls: true, servername: peer.test, flow: xtls-rprx-vision, client-fingerprint: chrome, reality-opts: {{public-key: '{key}', short-id: 'ab12'}}}}"
        );
        let node = compile_node(&uri, 0).unwrap();
        assert_eq!(node.method, "Reality · Vision");
        assert_eq!(
            compile_node(&uri.replace("&fp=chrome", ""), 0)
                .unwrap()
                .config,
            node.config
        );
        assert_eq!(compile_node(&yaml, 0).unwrap().config, node.config);
        let doc: Value = serde_json::from_str(&node.config).unwrap();
        assert_eq!(
            compile_node(&doc["outbounds"][0].to_string(), 0)
                .unwrap()
                .config,
            node.config
        );
        for bad in [
            uri.replace("ab12", "abc"),
            uri.replace("ab12", "0123456789abcdef01"),
            uri.replace(&key, "AAAA"),
            uri.replace("&sni=peer.test", ""),
            format!("{uri}&type=ws"),
            uri.replace("reality", "tls"),
            uri.replace("chrome", "invalid"),
            uri.replace("chrome", "android"),
            uri.replace("security=reality", "security=tls")
                .replace(&format!("&pbk={key}&sid=ab12"), "")
                .replace("&fp=chrome", "")
                + "&type=ws",
        ] {
            assert!(compile_node(&bad, 0).is_err());
        }
    }

    #[test]
    fn matching_ignores_position_and_label_but_preserves_connection_settings() {
        let a = "trojan://test@node.test:443?security=tls&type=ws&path=%2Fa#One";
        let b = "ss://aes-128-gcm:example@second.test:443#Two";
        let old = compile_node(&format!("{a}\n{b}"), 0).unwrap();
        let new = compile_node(&format!("{b}\n{a}").replace("One", "Renamed"), 1).unwrap();
        assert_eq!(old.identities[0], new.identities[1]);
        assert_eq!(old.identities[1], new.identities[0]);
        assert_eq!(old.config, new.config);
        for change in [
            a.replace("test@", "changed@"),
            a.replace("%2Fa", "%2Fb"),
            a.replace("node.test", "other.test"),
        ] {
            assert_ne!(
                old.identities[0],
                compile_node(&change, 0).unwrap().identities[0]
            );
        }
    }

    #[test]
    fn websocket_host_and_path_survive_translation() {
        let uri = "trojan://test@node.test:443?security=tls&type=ws&host=site.test&path=%2Fsocket&sni=site.test";
        let yaml = "proxies:\n  - {name: Example, type: trojan, server: node.test, port: 443, password: test, tls: true, sni: site.test, network: ws, ws-opts: {path: /socket, headers: {Host: site.test}}}";
        let node = compile_node(uri, 0).unwrap();
        assert_eq!(node.method, "WSS");
        assert_eq!(node.config, compile_node(yaml, 0).unwrap().config);
        let doc: Value = serde_json::from_str(&node.config).unwrap();
        assert_eq!(
            doc["outbounds"][0]["transport"],
            json!({"type":"ws","path":"/socket","headers":{"Host":"site.test"}})
        );
        for bad in [
            uri.replace("%2Fsocket", "%2Fbad%0D%0Afoo"),
            uri.replace("%2Fsocket", "%2Fsocket%3Fed%3D42"),
            uri.replace("type=ws", "type=tcp"),
            yaml.replace("Host:", "Authorization:"),
            yaml.replace("network: ws", "network: tcp"),
        ] {
            assert!(compile_node(&bad, 0).is_err());
        }
    }
}
