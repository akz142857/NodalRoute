//! Canonical proxy node IR, single `sing-box` 1.12–1.14 outbound emitter,
//! and shared route rule matcher used by Clash YAML, URI, and Shadowrocket frontends.

use std::collections::BTreeMap;
use std::net::IpAddr;

/// Canonical proxy node intermediate representation shared across Clash YAML,
/// URI subscriptions, and Shadowrocket `.conf` frontends.
#[derive(Debug, Clone)]
pub struct ProxyNode {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub detour: Option<String>,
    pub protocol: ProxyProtocol,
}

#[derive(Debug, Clone)]
pub enum ProxyProtocol {
    Vless {
        uuid: String,
        flow: Option<String>,
        packet_encoding: Option<String>,
        tls: Option<TlsConfig>,
        transport: Option<TransportConfig>,
    },
    Vmess {
        uuid: String,
        security: String,
        alter_id: u64,
        tls: Option<TlsConfig>,
        transport: Option<TransportConfig>,
    },
    Trojan {
        password: String,
        tls: TlsConfig,
        transport: Option<TransportConfig>,
    },
    Shadowsocks {
        method: String,
        password: String,
        udp_over_tcp: bool,
        plugin: Option<String>,
        plugin_opts: Option<String>,
    },
    Hysteria2 {
        password: String,
        up_mbps: Option<u64>,
        down_mbps: Option<u64>,
        server_ports: Vec<String>,
        obfs_type: Option<String>,
        obfs_password: Option<String>,
        tls: TlsConfig,
    },
    Hysteria {
        auth_str: Option<String>,
        up_mbps: u64,
        down_mbps: u64,
        obfs: Option<String>,
        tls: TlsConfig,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion_control: String,
        udp_relay_mode: Option<String>,
        zero_rtt_handshake: bool,
        tls: TlsConfig,
    },
    AnyTls {
        password: String,
        tls: TlsConfig,
    },
    Socks {
        username: Option<String>,
        password: Option<String>,
    },
    Http {
        username: Option<String>,
        password: Option<String>,
        tls: Option<TlsConfig>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct TlsConfig {
    pub server_name: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub certificate: Option<String>,
    pub certificate_path: Option<String>,
    pub utls_fingerprint: Option<String>,
    pub reality: Option<RealityConfig>,
}

#[derive(Debug, Clone)]
pub struct RealityConfig {
    pub public_key: String,
    pub short_id: Option<String>,
}

#[derive(Debug, Clone)]
pub enum TransportConfig {
    Ws {
        path: Option<String>,
        headers: BTreeMap<String, String>,
    },
    Grpc {
        service_name: Option<String>,
    },
    HttpUpgrade {
        path: Option<String>,
        host: Option<String>,
        headers: BTreeMap<String, String>,
    },
    Http {
        path: Option<String>,
        hosts: Vec<String>,
    },
}

/// Normalizes VLESS flow values for sing-box (e.g. `xtls-rprx-vision-udp443` -> `xtls-rprx-vision`).
pub fn normalize_vless_flow(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("xtls-rprx-vision-udp443") {
        return Some("xtls-rprx-vision".to_string());
    }
    Some(trimmed.to_string())
}

/// Parses Hysteria2 port-hopping ranges (`10000-20000,30000`) into sing-box `start:end` strings.
pub fn parse_server_ports(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split([',', ';']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((a, b)) = trimmed.split_once('-').or_else(|| trimmed.split_once(':')) {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                && start <= end
            {
                out.push(format!("{start}:{end}"));
            }
        } else if let Ok(port) = trimmed.parse::<u16>() {
            out.push(format!("{port}:{port}"));
        }
    }
    out
}

/// Parses a bandwidth string such as `"100 Mbps"` or `"50"` into Mbps.
pub fn parse_mbps(raw: &str) -> Option<u64> {
    let digits: String = raw
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u64>().ok()
}

/// Normalizes Shadowsocks SIP003 plugin names to sing-box built-in plugin identifiers.
pub fn normalize_ss_plugin(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "obfs-local" | "simple-obfs" | "obfs" => Some("obfs-local"),
        "v2ray-plugin" | "v2ray" => Some("v2ray-plugin"),
        _ => None,
    }
}

/// Parses Shadowrocket `obfsParam` (either a plain hostname or a JSON header object) into headers.
pub fn parse_obfs_param_headers(raw: &str, headers: &mut BTreeMap<String, String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed.starts_with('{')
        && let Ok(serde_json::Value::Object(map)) = serde_json::from_str(trimmed)
    {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                let val = s.trim();
                if !val.is_empty() {
                    headers.entry(k).or_insert_with(|| val.to_string());
                }
            }
        }
        return;
    }
    headers
        .entry("Host".to_string())
        .or_insert_with(|| trimmed.to_string());
}

/// Validates and normalizes an IP or CIDR string (bare IPs receive `/32` or `/128`).
pub fn normalize_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_str.trim().parse().ok()?;
        let prefix: u8 = prefix_str.trim().parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        return Some(format!("{ip}/{prefix}"));
    }
    let ip: IpAddr = trimmed.parse().ok()?;
    let prefix = if ip.is_ipv4() { 32 } else { 128 };
    Some(format!("{ip}/{prefix}"))
}

/// Parses a `start-end` port range into sing-box `start:end` format.
pub fn parse_port_range(raw: &str) -> Option<String> {
    let (a, b) = raw.split_once('-')?;
    if b.contains('-') {
        return None;
    }
    let start: u16 = a.trim().parse().ok()?;
    let end: u16 = b.trim().parse().ok()?;
    if start > end {
        return None;
    }
    Some(format!("{start}:{end}"))
}

/// Extracts a safe, redacted URL label for user-facing warnings (never leaks userinfo, tokens,
/// query strings, or random secret path segments).
pub fn redact_url_for_warning(raw: &str) -> String {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return "***".to_string();
    };
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
        return "***".to_string();
    }
    let origin = parsed.origin().ascii_serialization();
    let filename = parsed
        .path_segments()
        .and_then(|mut s| s.next_back())
        .filter(|seg| {
            !seg.is_empty()
                && seg.len() <= 48
                && seg.contains('.')
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        });
    match filename {
        Some(name) => format!("{origin}/.../{name}"),
        None => format!("{origin}/***"),
    }
}

pub(crate) mod singbox_emitter {
    use std::collections::{BTreeSet, HashMap};

    use serde_json::{Map, Value, json};

    use crate::ir::{ProxyNode, ProxyProtocol, TlsConfig, TransportConfig, normalize_vless_flow};

    /// Emits a `sing-box` 1.12/1.13+ outbound JSON object from a canonical [`ProxyNode`].
    pub fn emit_proxy_node(node: &ProxyNode) -> Value {
        let mut ob = match &node.protocol {
            ProxyProtocol::Vless {
                uuid,
                flow,
                packet_encoding,
                tls,
                transport,
            } => {
                let mut obj = json!({
                    "type": "vless",
                    "tag": node.tag,
                    "server": node.server,
                    "server_port": node.server_port,
                    "uuid": uuid
                });
                if let Some(f) = flow.as_deref().and_then(normalize_vless_flow) {
                    obj["flow"] = Value::String(f);
                }
                if let Some(pe) = packet_encoding.as_deref().filter(|s| !s.is_empty()) {
                    obj["packet_encoding"] = Value::String(pe.to_string());
                }
                if let Some(t) = tls {
                    obj["tls"] = emit_tls(t);
                }
                if let Some(tr) = transport {
                    obj["transport"] = emit_transport(tr);
                }
                obj
            }
            ProxyProtocol::Vmess {
                uuid,
                security,
                alter_id,
                tls,
                transport,
            } => {
                let mut obj = json!({
                    "type": "vmess",
                    "tag": node.tag,
                    "server": node.server,
                    "server_port": node.server_port,
                    "uuid": uuid,
                    "security": if security.is_empty() { "auto" } else { security.as_str() },
                    "alter_id": alter_id
                });
                if let Some(t) = tls {
                    obj["tls"] = emit_tls(t);
                }
                if let Some(tr) = transport {
                    obj["transport"] = emit_transport(tr);
                }
                obj
            }
            ProxyProtocol::Trojan {
                password,
                tls,
                transport,
            } => {
                let mut obj = json!({
                    "type": "trojan",
                    "tag": node.tag,
                    "server": node.server,
                    "server_port": node.server_port,
                    "password": password,
                    "tls": emit_tls(tls)
                });
                if let Some(tr) = transport {
                    obj["transport"] = emit_transport(tr);
                }
                obj
            }
            ProxyProtocol::Shadowsocks {
                method,
                password,
                udp_over_tcp,
                plugin,
                plugin_opts,
            } => {
                let mut obj = json!({
                    "type": "shadowsocks",
                    "tag": node.tag,
                    "server": node.server,
                    "server_port": node.server_port,
                    "method": method,
                    "password": password
                });
                if *udp_over_tcp {
                    obj["udp_over_tcp"] = Value::Bool(true);
                }
                if let Some(p) = plugin.as_deref().filter(|s| !s.is_empty()) {
                    obj["plugin"] = Value::String(p.to_string());
                    if let Some(opts) = plugin_opts.as_deref().filter(|s| !s.is_empty()) {
                        obj["plugin_opts"] = Value::String(opts.to_string());
                    }
                }
                obj
            }
            ProxyProtocol::Hysteria2 {
                password,
                up_mbps,
                down_mbps,
                server_ports,
                obfs_type,
                obfs_password,
                tls,
            } => {
                let mut obj = json!({
                    "type": "hysteria2",
                    "tag": node.tag,
                    "server": node.server,
                    "server_port": node.server_port,
                    "password": password,
                    "tls": emit_tls(tls)
                });
                if let Some(up) = up_mbps {
                    obj["up_mbps"] = json!(up);
                }
                if let Some(down) = down_mbps {
                    obj["down_mbps"] = json!(down);
                }
                if !server_ports.is_empty() {
                    obj["server_ports"] = json!(server_ports);
                }
                if let Some(ot) = obfs_type
                    .as_deref()
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                {
                    let mut o = json!({ "type": ot });
                    if let Some(pw) = obfs_password.as_deref().filter(|s| !s.is_empty()) {
                        o["password"] = Value::String(pw.to_string());
                    }
                    obj["obfs"] = o;
                }
                obj
            }
            ProxyProtocol::Hysteria {
                auth_str,
                up_mbps,
                down_mbps,
                obfs,
                tls,
            } => {
                let mut obj = json!({
                    "type": "hysteria",
                    "tag": node.tag,
                    "server": node.server,
                    "server_port": node.server_port,
                    "up_mbps": up_mbps,
                    "down_mbps": down_mbps,
                    "tls": emit_tls(tls)
                });
                if let Some(a) = auth_str.as_deref().filter(|s| !s.is_empty()) {
                    obj["auth_str"] = Value::String(a.to_string());
                }
                if let Some(o) = obfs
                    .as_deref()
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                {
                    obj["obfs"] = Value::String(o.to_string());
                }
                obj
            }
            ProxyProtocol::Tuic {
                uuid,
                password,
                congestion_control,
                udp_relay_mode,
                zero_rtt_handshake,
                tls,
            } => {
                let mut obj = json!({
                    "type": "tuic",
                    "tag": node.tag,
                    "server": node.server,
                    "server_port": node.server_port,
                    "uuid": uuid,
                    "password": password,
                    "congestion_control": if congestion_control.is_empty() {
                        "bbr"
                    } else {
                        congestion_control.as_str()
                    },
                    "tls": emit_tls(tls)
                });
                if let Some(mode) = udp_relay_mode.as_deref().filter(|s| !s.is_empty()) {
                    obj["udp_relay_mode"] = Value::String(mode.to_string());
                }
                if *zero_rtt_handshake {
                    obj["zero_rtt_handshake"] = Value::Bool(true);
                }
                obj
            }
            ProxyProtocol::AnyTls { password, tls } => json!({
                "type": "anytls",
                "tag": node.tag,
                "server": node.server,
                "server_port": node.server_port,
                "password": password,
                "tls": emit_tls(tls)
            }),
            ProxyProtocol::Socks { username, password } => {
                let mut obj = json!({
                    "type": "socks",
                    "tag": node.tag,
                    "server": node.server,
                    "server_port": node.server_port
                });
                if let Some(u) = username.as_deref().filter(|s| !s.is_empty()) {
                    obj["username"] = Value::String(u.to_string());
                }
                if let Some(p) = password.as_deref().filter(|s| !s.is_empty()) {
                    obj["password"] = Value::String(p.to_string());
                }
                obj
            }
            ProxyProtocol::Http {
                username,
                password,
                tls,
            } => {
                let mut obj = json!({
                    "type": "http",
                    "tag": node.tag,
                    "server": node.server,
                    "server_port": node.server_port
                });
                if let Some(u) = username.as_deref().filter(|s| !s.is_empty()) {
                    obj["username"] = Value::String(u.to_string());
                }
                if let Some(p) = password.as_deref().filter(|s| !s.is_empty()) {
                    obj["password"] = Value::String(p.to_string());
                }
                if let Some(t) = tls {
                    obj["tls"] = emit_tls(t);
                }
                obj
            }
        };

        if let Some(detour) = node
            .detour
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case("DIRECT"))
        {
            ob["detour"] = Value::String(detour.to_string());
        }

        ob
    }

    pub fn emit_tls(cfg: &TlsConfig) -> Value {
        let mut tls = Map::new();
        tls.insert("enabled".to_string(), Value::Bool(true));

        if let Some(sni) = cfg.server_name.as_deref().filter(|s| !s.is_empty()) {
            tls.insert("server_name".to_string(), Value::String(sni.to_string()));
        }
        if let Some(cert) = cfg.certificate.as_deref().filter(|s| !s.is_empty()) {
            tls.insert("certificate".to_string(), Value::String(cert.to_string()));
        } else if let Some(path) = cfg.certificate_path.as_deref().filter(|s| !s.is_empty()) {
            tls.insert(
                "certificate_path".to_string(),
                Value::String(path.to_string()),
            );
        }
        if cfg.insecure {
            tls.insert("insecure".to_string(), Value::Bool(true));
        }
        if !cfg.alpn.is_empty() {
            tls.insert(
                "alpn".to_string(),
                Value::Array(cfg.alpn.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(fp) = cfg.utls_fingerprint.as_deref().filter(|s| !s.is_empty()) {
            tls.insert(
                "utls".to_string(),
                json!({ "enabled": true, "fingerprint": fp }),
            );
        } else if cfg.reality.is_some() {
            // sing-box requires uTLS whenever Reality is enabled.
            tls.insert(
                "utls".to_string(),
                json!({ "enabled": true, "fingerprint": "chrome" }),
            );
        }
        if let Some(ref reality) = cfg.reality {
            let mut r = json!({
                "enabled": true,
                "public_key": reality.public_key
            });
            if let Some(sid) = reality.short_id.as_deref().filter(|s| !s.is_empty()) {
                r["short_id"] = Value::String(sid.to_string());
            }
            tls.insert("reality".to_string(), r);
        }
        Value::Object(tls)
    }

    pub fn emit_transport(cfg: &TransportConfig) -> Value {
        match cfg {
            TransportConfig::Ws { path, headers } => {
                let mut ws = json!({ "type": "ws" });
                if let Some(p) = path.as_deref().filter(|s| !s.is_empty()) {
                    ws["path"] = Value::String(p.to_string());
                }
                if !headers.is_empty() {
                    ws["headers"] = json!(headers);
                }
                ws
            }
            TransportConfig::Grpc { service_name } => {
                let mut grpc = json!({ "type": "grpc" });
                if let Some(svc) = service_name.as_deref().filter(|s| !s.is_empty()) {
                    grpc["service_name"] = Value::String(svc.to_string());
                }
                grpc
            }
            TransportConfig::HttpUpgrade {
                path,
                host,
                headers,
            } => {
                let mut hu = json!({ "type": "httpupgrade" });
                if let Some(p) = path.as_deref().filter(|s| !s.is_empty()) {
                    hu["path"] = Value::String(p.to_string());
                }
                if let Some(h) = host.as_deref().filter(|s| !s.is_empty()) {
                    hu["host"] = Value::String(h.to_string());
                }
                if !headers.is_empty() {
                    hu["headers"] = json!(headers);
                }
                hu
            }
            TransportConfig::Http { path, hosts } => {
                let mut http = json!({ "type": "http" });
                if let Some(p) = path.as_deref().filter(|s| !s.is_empty()) {
                    http["path"] = Value::String(p.to_string());
                }
                if !hosts.is_empty() {
                    http["host"] = json!(hosts);
                }
                http
            }
        }
    }

    /// Validates every outbound `detour` target for existence and DAG acyclicity (Invariant I6),
    /// resolving case-insensitive matches when provided and stripping dangling or cyclic edges.
    pub fn sanitize_detours(
        outbounds: &mut [Value],
        known_tags: &BTreeSet<String>,
        canonical_lower: Option<&HashMap<String, String>>,
        warnings: &mut Vec<String>,
    ) {
        let mut detour_map: HashMap<String, String> = HashMap::new();
        for ob in outbounds.iter_mut() {
            let own_tag = ob
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let Some(raw_detour) = ob.get("detour").and_then(Value::as_str).map(str::to_string) else {
                continue;
            };
            let resolved = if known_tags.contains(&raw_detour) {
                Some(raw_detour.clone())
            } else {
                canonical_lower.and_then(|m| m.get(&raw_detour.to_ascii_lowercase()).cloned())
            };
            let Some(detour) = resolved.filter(|d| d != &own_tag) else {
                warnings.push(format!(
                    "Removed invalid dialer-proxy/detour '{raw_detour}' on outbound '{own_tag}'"
                ));
                if let Some(map) = ob.as_object_mut() {
                    map.remove("detour");
                }
                continue;
            };
            let mut cur = detour.as_str();
            let mut creates_cycle = false;
            for _ in 0..=detour_map.len() {
                if cur == own_tag {
                    creates_cycle = true;
                    break;
                }
                match detour_map.get(cur) {
                    Some(next) => cur = next.as_str(),
                    None => break,
                }
            }
            if creates_cycle {
                warnings.push(format!(
                    "Removed cyclic dialer-proxy/detour '{detour}' on outbound '{own_tag}'"
                ));
                if let Some(map) = ob.as_object_mut() {
                    map.remove("detour");
                }
            } else {
                ob["detour"] = Value::String(detour.clone());
                detour_map.insert(own_tag, detour);
            }
        }
    }
}

pub(crate) mod rule_emitter {
    use std::collections::BTreeMap;

    use regex::Regex;
    use serde_json::{Map, Value, json};

    use crate::ir::{normalize_cidr, parse_port_range};

    /// Outcome of populating a sing-box route rule matcher shared across Clash and Shadowrocket.
    pub(crate) enum CommonMatchOutcome {
        /// Matcher fields were inserted into `obj`.
        Matched,
        /// Matcher type was recognized, but the payload was invalid or unsupported (optional warning).
        Skip(Option<String>),
        /// Matcher type is frontend-specific (e.g. `RULE-SET`, `DOMAIN-SET`, `AND`/`OR`/`NOT`).
        Unhandled,
    }

    /// Registers a remote binary `.srs` rule-set in `rule_sets` if not already present,
    /// routing downloads through `default_proxy` whenever a proxy outbound exists.
    pub(crate) fn ensure_remote_srs_rule_set(
        rule_sets: &mut BTreeMap<String, Value>,
        tag: &str,
        url: String,
        default_proxy: &str,
    ) {
        rule_sets.entry(tag.to_string()).or_insert_with(|| {
            let mut rs = json!({
                "tag": tag,
                "type": "remote",
                "format": "binary",
                "url": url
            });
            if default_proxy != "direct" {
                rs["http_client"] = json!({ "detour": default_proxy });
            }
            rs
        });
    }

    /// Validates and normalizes a domain name for sing-box `domain` / `domain_suffix` matchers.
    pub(crate) fn sanitize_domain(raw: &str) -> Option<String> {
        let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if trimmed.is_empty()
            || trimmed.len() > 253
            || trimmed.contains([' ', '\t', '/', ':', '*', '?', '\\'])
        {
            return None;
        }
        Some(trimmed)
    }

    /// Converts a `*` / `?` wildcard domain pattern into a validated RE2-compatible regular expression.
    pub(crate) fn wildcard_to_regex(pattern: &str) -> Option<String> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() || trimmed.contains([' ', '\t', '/']) {
            return None;
        }
        let mut out = String::with_capacity(trimmed.len() + 8);
        out.push('^');
        for ch in trimmed.chars() {
            match ch {
                '*' => out.push_str(".*"),
                '?' => out.push('.'),
                '.' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                    out.push('\\');
                    out.push(ch);
                }
                _ => out.push(ch),
            }
        }
        out.push('$');
        Regex::new(&out).ok()?;
        Some(out)
    }

    /// Populates sing-box route matcher fields shared across Clash YAML and Shadowrocket `.conf`.
    pub(crate) fn populate_common_rule_matcher(
        kind: &str,
        payload: &str,
        default_proxy: &str,
        rule_sets: &mut BTreeMap<String, Value>,
        obj: &mut Map<String, Value>,
    ) -> CommonMatchOutcome {
        match kind {
            "DOMAIN" | "HOST" => {
                let Some(d) = sanitize_domain(payload) else {
                    return CommonMatchOutcome::Skip(None);
                };
                obj.insert("domain".to_string(), json!([d]));
                CommonMatchOutcome::Matched
            }
            "DOMAIN-SUFFIX" | "HOST-SUFFIX" => {
                let Some(d) = sanitize_domain(payload.trim_start_matches('.')) else {
                    return CommonMatchOutcome::Skip(None);
                };
                obj.insert("domain_suffix".to_string(), json!([d]));
                CommonMatchOutcome::Matched
            }
            "DOMAIN-KEYWORD" | "HOST-KEYWORD" => {
                let kw = payload.trim().to_ascii_lowercase();
                if kw.is_empty() {
                    return CommonMatchOutcome::Skip(None);
                }
                obj.insert("domain_keyword".to_string(), json!([kw]));
                CommonMatchOutcome::Matched
            }
            "DOMAIN-REGEX" => {
                if Regex::new(payload).is_err() {
                    return CommonMatchOutcome::Skip(Some(
                        "Skipped DOMAIN-REGEX rule with pattern incompatible with RE2".to_string(),
                    ));
                }
                obj.insert("domain_regex".to_string(), json!([payload]));
                CommonMatchOutcome::Matched
            }
            "DOMAIN-WILDCARD" | "HOST-WILDCARD" => {
                let Some(re) = wildcard_to_regex(payload) else {
                    return CommonMatchOutcome::Skip(None);
                };
                obj.insert("domain_regex".to_string(), json!([re]));
                CommonMatchOutcome::Matched
            }
            "IP-CIDR" | "IP-CIDR6" | "DEST-IP-CIDR" => {
                let Some(cidr) = normalize_cidr(payload) else {
                    return CommonMatchOutcome::Skip(Some(format!(
                        "Skipped invalid {kind} entry '{payload}'"
                    )));
                };
                obj.insert("ip_cidr".to_string(), json!([cidr]));
                CommonMatchOutcome::Matched
            }
            "SRC-IP" | "SRC-IP-CIDR" => {
                let Some(cidr) = normalize_cidr(payload) else {
                    return CommonMatchOutcome::Skip(Some(format!(
                        "Skipped invalid {kind} entry '{payload}'"
                    )));
                };
                obj.insert("source_ip_cidr".to_string(), json!([cidr]));
                CommonMatchOutcome::Matched
            }
            "DST-PORT" | "DEST-PORT" => {
                if let Some(range) = parse_port_range(payload) {
                    obj.insert("port_range".to_string(), json!([range]));
                    CommonMatchOutcome::Matched
                } else if let Ok(p) = payload.parse::<u16>() {
                    obj.insert("port".to_string(), json!([p]));
                    CommonMatchOutcome::Matched
                } else {
                    CommonMatchOutcome::Skip(Some(format!("Skipped invalid {kind} value '{payload}'")))
                }
            }
            "SRC-PORT" => {
                if let Some(range) = parse_port_range(payload) {
                    obj.insert("source_port_range".to_string(), json!([range]));
                    CommonMatchOutcome::Matched
                } else if let Ok(p) = payload.parse::<u16>() {
                    obj.insert("source_port".to_string(), json!([p]));
                    CommonMatchOutcome::Matched
                } else {
                    CommonMatchOutcome::Skip(Some(format!("Skipped invalid SRC-PORT value '{payload}'")))
                }
            }
            "PROCESS-NAME" => {
                obj.insert("process_name".to_string(), json!([payload]));
                CommonMatchOutcome::Matched
            }
            "PROCESS-PATH" => {
                obj.insert("process_path".to_string(), json!([payload]));
                CommonMatchOutcome::Matched
            }
            "NETWORK" => {
                let net = payload.trim().to_ascii_lowercase();
                if !matches!(net.as_str(), "tcp" | "udp") {
                    return CommonMatchOutcome::Skip(None);
                }
                obj.insert("network".to_string(), json!([net]));
                CommonMatchOutcome::Matched
            }
            "PROTOCOL" => {
                let proto = payload.trim().to_ascii_lowercase();
                if !matches!(
                    proto.as_str(),
                    "http" | "tls" | "quic" | "dns" | "ssh" | "rdp" | "bittorrent" | "stun"
                ) {
                    return CommonMatchOutcome::Skip(Some(format!(
                        "Skipped unsupported PROTOCOL '{payload}'"
                    )));
                }
                obj.insert("protocol".to_string(), json!([proto]));
                CommonMatchOutcome::Matched
            }
            "GEOIP" => {
                let code = payload.trim().to_ascii_lowercase();
                if matches!(code.as_str(), "lan" | "private") {
                    obj.insert("ip_is_private".to_string(), Value::Bool(true));
                } else {
                    let tag = format!("geoip-{code}");
                    ensure_remote_srs_rule_set(
                        rule_sets,
                        &tag,
                        format!(
                            "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs"
                        ),
                        default_proxy,
                    );
                    obj.insert("rule_set".to_string(), json!([tag]));
                }
                CommonMatchOutcome::Matched
            }
            "GEOSITE" => {
                let site = payload.trim().to_ascii_lowercase();
                let tag = format!("geosite-{site}");
                ensure_remote_srs_rule_set(
                    rule_sets,
                    &tag,
                    format!(
                        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs"
                    ),
                    default_proxy,
                );
                obj.insert("rule_set".to_string(), json!([tag]));
                CommonMatchOutcome::Matched
            }
            _ => CommonMatchOutcome::Unhandled,
        }
    }
}
