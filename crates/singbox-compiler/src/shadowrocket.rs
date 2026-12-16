//! Shadowrocket `.conf`, `[Proxy]`, `[Proxy Group]`, `[Rule]`, `[Host]`,
//! and `.list` / `DOMAIN-SET` translator & override engine.

use std::collections::BTreeMap;
use std::net::IpAddr;

pub use conf::{
    ShadowrocketTranslationReport, apply_shadowrocket_rules_override,
    apply_shadowrocket_rules_override_with_cache, translate_shadowrocket_conf,
    translate_shadowrocket_conf_with_cache,
};
pub use ruleset::{
    ShadowrocketRemoteRuleSet, cached_rule_set_filename, convert_text_rule_set_to_singbox_source,
    extract_remote_text_rule_set_urls, rule_set_tag_for_url,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    None,
    General,
    Proxy,
    ProxyGroup,
    Rule,
    Host,
    Other,
}

pub(crate) fn is_comment(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with(';')
        || trimmed.starts_with("//")
}

pub(crate) fn parse_section_header(trimmed: &str) -> Option<Section> {
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return None;
    }
    let inner = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
    if inner.is_empty() {
        return None;
    }
    match inner.as_str() {
        "general" => Some(Section::General),
        "proxy" => Some(Section::Proxy),
        "proxy group" | "proxy-group" | "proxy_group" => Some(Section::ProxyGroup),
        "rule" | "rules" => Some(Section::Rule),
        "host" | "hosts" => Some(Section::Host),
        "url rewrite" | "header rewrite" | "body rewrite" | "mitm" | "script" | "replica"
        | "ssid setting" | "panel" | "rewrite" | "map local" => Some(Section::Other),
        _ => None,
    }
}

/// Detects whether raw text is a Shadowrocket / Surge INI `.conf` document.
pub fn looks_like_shadowrocket_conf(raw: &str) -> bool {
    let clean = raw.trim_start_matches('\u{feff}');
    let trimmed = clean.trim();
    if trimmed.is_empty() || trimmed.starts_with('{') {
        return false;
    }

    let mut has_core_section = false;
    let mut section_count = 0usize;
    for line in clean.lines() {
        if line.starts_with([' ', '\t']) {
            continue;
        }
        let l = line.trim();
        if let Some(sec) = parse_section_header(l) {
            section_count += 1;
            if matches!(
                sec,
                Section::General | Section::Proxy | Section::ProxyGroup | Section::Rule
            ) {
                has_core_section = true;
            }
        }
    }

    has_core_section || section_count >= 2
}

/// Detects whether raw text is a Shadowrocket `.conf` or standalone `[Rule]` / `.list` rule snippet.
pub fn looks_like_shadowrocket_rules(raw: &str) -> bool {
    if looks_like_shadowrocket_conf(raw) {
        return true;
    }
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() || trimmed.starts_with('{') {
        return false;
    }
    const RULE_PREFIXES: &[&str] = &[
        "DOMAIN,",
        "DOMAIN-SUFFIX,",
        "DOMAIN-KEYWORD,",
        "DOMAIN-REGEX,",
        "DOMAIN-WILDCARD,",
        "DOMAIN-SET,",
        "HOST,",
        "HOST-SUFFIX,",
        "HOST-KEYWORD,",
        "HOST-WILDCARD,",
        "RULE-SET,",
        "IP-CIDR,",
        "IP-CIDR6,",
        "DEST-IP-CIDR,",
        "SRC-IP,",
        "SRC-IP-CIDR,",
        "GEOIP,",
        "GEOSITE,",
        "DST-PORT,",
        "DEST-PORT,",
        "SRC-PORT,",
        "PROCESS-NAME,",
        "PROCESS-PATH,",
        "NETWORK,",
        "PROTOCOL,",
        "USER-AGENT,",
        "URL-REGEX,",
        "AND,",
        "OR,",
        "NOT,",
        "FINAL,",
        "MATCH,",
    ];
    for line in raw.trim_start_matches('\u{feff}').lines() {
        if line.starts_with([' ', '\t']) {
            continue;
        }
        let l = line.trim();
        if is_comment(l) {
            continue;
        }
        let upper = l.to_ascii_uppercase();
        if RULE_PREFIXES.iter().any(|p| upper.starts_with(p)) {
            return true;
        }
    }
    false
}

/// Splits a comma-separated line while respecting quotes (`"..."`, `'...'`), nested `(...)`, and `{...}`.
pub(crate) fn split_csv_quoted(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quote: Option<char> = None;
    let mut paren_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if let Some(q) = in_quote {
            if ch == '\\' {
                current.push(ch);
                escaped = true;
            } else if ch == q {
                current.push(ch);
                in_quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_quote = Some(ch);
                current.push(ch);
            }
            '(' => {
                paren_depth += 1;
                current.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                current.push(ch);
            }
            '{' => {
                brace_depth += 1;
                current.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if paren_depth == 0 && brace_depth == 0 => {
                parts.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let tail = current.trim();
    if !tail.is_empty() || !parts.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

pub(crate) fn unquote(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

pub(crate) fn extract_plain_ip(raw: &str) -> Option<String> {
    let token = raw.trim().split('#').next()?.trim();
    if token.is_empty() || token.contains("://") {
        return None;
    }
    if let Ok(ip) = token.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Some(stripped) = token.strip_prefix('[')
        && let Some((host, _)) = stripped.split_once(']')
        && let Ok(ip) = host.parse::<IpAddr>()
    {
        return Some(ip.to_string());
    }
    let host = token.split(':').next()?;
    host.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// Parses `[Host]` section lines (`example.com = 1.2.3.4, 1.2.3.5`) into a domain -> IPs map.
pub(crate) fn parse_hosts_section(lines: &[String]) -> BTreeMap<String, Vec<String>> {
    let mut hosts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines {
        let trimmed = line.trim();
        if is_comment(trimmed) {
            continue;
        }
        let Some((raw_domain, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let domain = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || domain.contains('*') || domain.contains(' ') {
            continue;
        }
        let val = raw_val.split('#').next().unwrap_or("").trim();
        if val.is_empty() || val.to_ascii_lowercase().starts_with("server:") {
            continue;
        }
        let ips: Vec<String> = val
            .split(',')
            .filter_map(|part| part.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string()))
            .collect();
        if !ips.is_empty() {
            hosts.entry(domain).or_default().extend(ips);
        }
    }
    for ips in hosts.values_mut() {
        let mut seen = std::collections::HashSet::new();
        ips.retain(|ip| seen.insert(ip.clone()));
    }
    hosts
}

pub(crate) fn strip_inline_comment(line: &str) -> &str {
    let mut in_quote: Option<char> = None;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match in_quote {
            Some(q) if b == q as u8 => in_quote = None,
            Some(_) => {}
            None => {
                if b == b'"' || b == b'\'' {
                    in_quote = Some(b as char);
                } else if (b == b'#'
                    || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/'))
                    && i > 0
                    && bytes[i - 1].is_ascii_whitespace()
                {
                    return line[..i].trim();
                }
            }
        }
    }
    line.trim()
}

mod proxy {
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    use regex::Regex;
    use serde_json::{Value, json};

    use crate::ir::{
        ProxyNode, ProxyProtocol, RealityConfig, TlsConfig, TransportConfig, normalize_ss_plugin,
        normalize_vless_flow, parse_mbps, parse_obfs_param_headers, parse_server_ports,
        redact_url_for_warning,
    };
    use crate::shadowrocket::{split_csv_quoted, unquote};

    pub(crate) enum ParsedProxyLine {
        Node(ProxyNode),
        BuiltinAlias { name: String, target: String },
        Warn(String),
        Ignore,
    }

    pub(crate) struct ParsedGroup {
        pub name: String,
        pub is_urltest: bool,
        pub explicit_members: Vec<String>,
        pub regex_filter: Option<String>,
        pub include_all_proxies: bool,
        pub url: Option<String>,
        pub interval: Option<String>,
        pub tolerance: Option<u64>,
    }

    pub(crate) fn looks_like_proxy_uri(trimmed: &str) -> bool {
        let lower = trimmed.to_ascii_lowercase();
        const PREFIXES: &[&str] = &[
            "vless://",
            "vmess://",
            "ss://",
            "ssr://",
            "trojan://",
            "trojan-go://",
            "hy2://",
            "hysteria2://",
            "hysteria://",
            "tuic://",
            "anytls://",
            "socks://",
            "socks5://",
            "socks5h://",
            "http://",
            "https://",
            "snell://",
            "wg://",
            "wireguard://",
            "shadowrocket://add/",
        ];
        PREFIXES.iter().any(|p| lower.starts_with(p))
    }

    pub(crate) fn parse_proxy_ini_line(line: &str, index: usize) -> ParsedProxyLine {
        let Some((raw_name, raw_rhs)) = line.split_once('=') else {
            return ParsedProxyLine::Ignore;
        };
        let name = raw_name.trim().to_string();
        if name.is_empty() {
            return ParsedProxyLine::Ignore;
        }

        let parts = split_csv_quoted(raw_rhs);
        if parts.is_empty() {
            return ParsedProxyLine::Ignore;
        }

        let proto = parts[0].trim().to_ascii_lowercase();
        if proto == "direct" {
            return ParsedProxyLine::BuiltinAlias {
                name,
                target: "direct".to_string(),
            };
        }
        if proto.starts_with("reject") {
            return ParsedProxyLine::BuiltinAlias {
                name,
                target: "reject".to_string(),
            };
        }

        if parts.len() < 3 {
            return ParsedProxyLine::Warn(format!(
                "[Proxy] line {index} ('{name}'): incomplete proxy definition"
            ));
        }

        let server = unquote(&parts[1]).trim().to_string();
        let Ok(server_port) = unquote(&parts[2]).trim().parse::<u16>() else {
            return ParsedProxyLine::Warn(format!(
                "[Proxy] line {index} ('{name}'): invalid server port '{}'",
                parts[2]
            ));
        };
        if server.is_empty() || server_port == 0 {
            return ParsedProxyLine::Warn(format!(
                "[Proxy] line {index} ('{name}'): missing server or port"
            ));
        }

        let mut kv: HashMap<String, String> = HashMap::new();
        let mut positional: Vec<String> = Vec::new();
        for item in &parts[3..] {
            if let Some((k, v)) = item.split_once('=') {
                kv.insert(
                    k.trim().to_ascii_lowercase(),
                    unquote(v).trim().to_string(),
                );
            } else {
                let val = unquote(item).trim();
                if !val.is_empty() {
                    positional.push(val.to_string());
                }
            }
        }

        let detour = kv_get(&kv, &["underlying-proxy", "detour", "dialer-proxy"]);

        let protocol = match proto.as_str() {
            "ss" | "shadowsocks" => {
                let method = kv_get(&kv, &["encrypt-method", "cipher", "method"])
                    .or_else(|| positional.first().cloned())
                    .unwrap_or_else(|| "aes-256-gcm".to_string());
                let password = kv_get(&kv, &["password"])
                    .or_else(|| positional.get(1).cloned())
                    .unwrap_or_default();
                let (plugin, plugin_opts) = extract_ss_plugin(&kv);
                ProxyProtocol::Shadowsocks {
                    method,
                    password,
                    udp_over_tcp: kv_bool(&kv, &["uot", "udp-over-tcp"]),
                    plugin,
                    plugin_opts,
                }
            }
            "vmess" => {
                let uuid = kv_get(&kv, &["username", "uuid"]).unwrap_or_default();
                if uuid.is_empty() {
                    return ParsedProxyLine::Warn(format!(
                        "[Proxy] '{name}': vmess missing username/uuid"
                    ));
                }
                let tls_on = kv_bool(&kv, &["tls"]);
                ProxyProtocol::Vmess {
                    uuid,
                    security: kv_get(&kv, &["encrypt-method", "cipher", "security"])
                        .unwrap_or_else(|| "auto".to_string()),
                    alter_id: kv_get(&kv, &["alterid", "alter-id", "aid"])
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0),
                    tls: tls_on.then(|| build_conf_tls(&kv, false)),
                    transport: build_conf_transport(&kv),
                }
            }
            "vless" => {
                let uuid = kv_get(&kv, &["username", "uuid"]).unwrap_or_default();
                if uuid.is_empty() {
                    return ParsedProxyLine::Warn(format!(
                        "[Proxy] '{name}': vless missing username/uuid"
                    ));
                }
                let has_pbk = kv_get(
                    &kv,
                    &["reality-base64-pubkey", "pbk", "public-key", "publickey"],
                )
                .is_some();
                let tls_on = kv_bool(&kv, &["tls"]) || has_pbk;
                let flow = kv_get(&kv, &["flow"])
                    .and_then(|f| normalize_vless_flow(&f))
                    .or_else(|| {
                        (kv_get(&kv, &["xtls"]).as_deref() == Some("2"))
                            .then(|| "xtls-rprx-vision".to_string())
                    });
                ProxyProtocol::Vless {
                    uuid,
                    flow,
                    packet_encoding: kv_get(&kv, &["packet-encoding", "packet_encoding"]),
                    tls: tls_on.then(|| build_conf_tls(&kv, has_pbk)),
                    transport: build_conf_transport(&kv),
                }
            }
            "trojan" | "trojan-go" => {
                let password = kv_get(&kv, &["password"])
                    .or_else(|| positional.first().cloned())
                    .unwrap_or_default();
                if password.is_empty() {
                    return ParsedProxyLine::Warn(format!(
                        "[Proxy] '{name}': trojan missing password"
                    ));
                }
                ProxyProtocol::Trojan {
                    password,
                    tls: build_conf_tls(&kv, false),
                    transport: build_conf_transport(&kv),
                }
            }
            "hysteria2" | "hy2" => {
                let password = kv_get(&kv, &["password", "auth"])
                    .or_else(|| positional.first().cloned())
                    .unwrap_or_default();
                ProxyProtocol::Hysteria2 {
                    password,
                    up_mbps: kv_get(&kv, &["up", "up-mbps", "upmbps"]).and_then(|s| parse_mbps(&s)),
                    down_mbps: kv_get(&kv, &["down", "down-mbps", "downmbps"])
                        .and_then(|s| parse_mbps(&s)),
                    server_ports: kv_get(&kv, &["mport", "ports"])
                        .map(|s| parse_server_ports(&s))
                        .unwrap_or_default(),
                    obfs_type: kv_get(&kv, &["obfs"]),
                    obfs_password: kv_get(&kv, &["obfs-password", "obfs-param", "obfsparam"]),
                    tls: build_conf_tls(&kv, false),
                }
            }
            "hysteria" => ProxyProtocol::Hysteria {
                auth_str: kv_get(&kv, &["auth", "auth-str", "password"]),
                up_mbps: kv_get(&kv, &["up", "up-mbps", "upmbps"])
                    .and_then(|s| parse_mbps(&s))
                    .unwrap_or(50),
                down_mbps: kv_get(&kv, &["down", "down-mbps", "downmbps"])
                    .and_then(|s| parse_mbps(&s))
                    .unwrap_or(100),
                obfs: kv_get(&kv, &["obfs", "obfs-param", "obfsparam"]),
                tls: build_conf_tls(&kv, false),
            },
            "tuic" | "tuic-v5" => {
                let uuid = kv_get(&kv, &["uuid", "username"]).unwrap_or_default();
                let password = kv_get(&kv, &["password", "token"]).unwrap_or_default();
                if uuid.is_empty() {
                    return ParsedProxyLine::Warn(format!("[Proxy] '{name}': tuic missing uuid"));
                }
                ProxyProtocol::Tuic {
                    uuid,
                    password,
                    congestion_control: kv_get(&kv, &["congestion-controller", "congestion-control"])
                        .unwrap_or_else(|| "bbr".to_string()),
                    udp_relay_mode: kv_get(&kv, &["udp-relay-mode"]),
                    zero_rtt_handshake: kv_bool(&kv, &["reduce-rtt", "zero-rtt-handshake"]),
                    tls: build_conf_tls(&kv, false),
                }
            }
            "anytls" => {
                let password = kv_get(&kv, &["password"])
                    .or_else(|| positional.first().cloned())
                    .unwrap_or_default();
                ProxyProtocol::AnyTls {
                    password,
                    tls: build_conf_tls(&kv, false),
                }
            }
            "socks5" | "socks" | "socks5-tls" => ProxyProtocol::Socks {
                username: kv_get(&kv, &["username"]).or_else(|| positional.first().cloned()),
                password: kv_get(&kv, &["password"]).or_else(|| positional.get(1).cloned()),
            },
            "http" | "https" => {
                let tls_on = proto == "https" || kv_bool(&kv, &["tls"]);
                ProxyProtocol::Http {
                    username: kv_get(&kv, &["username"]).or_else(|| positional.first().cloned()),
                    password: kv_get(&kv, &["password"]).or_else(|| positional.get(1).cloned()),
                    tls: tls_on.then(|| build_conf_tls(&kv, false)),
                }
            }
            other => {
                return ParsedProxyLine::Warn(format!(
                    "[Proxy] '{name}': unsupported protocol '{other}' was skipped"
                ));
            }
        };

        ParsedProxyLine::Node(ProxyNode {
            tag: name,
            server,
            server_port,
            detour,
            protocol,
        })
    }

    pub(crate) fn allocate_unique_tag(
        raw_tag: &str,
        known_tags: &mut BTreeSet<String>,
        tag_counts: &mut HashMap<String, usize>,
        warnings: &mut Vec<String>,
    ) -> String {
        let base = if raw_tag.eq_ignore_ascii_case("direct") {
            format!("{raw_tag}-node")
        } else {
            raw_tag.to_string()
        };
        if !known_tags.contains(&base) {
            tag_counts.insert(base.clone(), 1);
            known_tags.insert(base.clone());
            return base;
        }
        let count = tag_counts.entry(base.clone()).or_insert(1);
        loop {
            *count += 1;
            let cand = format!("{base} #{count}");
            if !known_tags.contains(&cand) {
                warnings.push(format!(
                    "Duplicate proxy tag renamed to '{cand}' to satisfy sing-box uniqueness"
                ));
                known_tags.insert(cand.clone());
                return cand;
            }
        }
    }

    pub(crate) fn parse_group_spec(line: &str, warnings: &mut Vec<String>) -> Option<ParsedGroup> {
        let (raw_name, raw_rhs) = line.split_once('=')?;
        let name = raw_name.trim().to_string();
        if name.is_empty() {
            return None;
        }

        let parts = split_csv_quoted(raw_rhs);
        if parts.is_empty() {
            return None;
        }

        let group_type = parts[0].trim().to_ascii_lowercase();
        let is_urltest = match group_type.as_str() {
            "select" | "ssid" => false,
            "url-test" | "fallback" | "load-balance" | "smart" => true,
            _ => return None,
        };

        let mut explicit_members = Vec::new();
        let mut regex_filter = None;
        let mut include_all_proxies = false;
        let mut url = None;
        let mut interval = None;
        let mut tolerance = None;

        for token in &parts[1..] {
            if let Some((raw_k, raw_v)) = token.split_once('=') {
                let k = raw_k.trim().to_ascii_lowercase();
                let v = unquote(raw_v).trim();
                match k.as_str() {
                    "policy-regex-filter" | "filter" => {
                        if !v.is_empty() {
                            regex_filter = Some(v.to_string());
                        }
                    }
                    "include-all-proxies" => {
                        include_all_proxies =
                            matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
                    }
                    "url" => {
                        if !v.is_empty() {
                            url = Some(v.to_string());
                        }
                    }
                    "interval" => {
                        if let Ok(secs) = v.parse::<u32>() {
                            interval = Some(format!("{}s", secs.max(60)));
                        } else if !v.is_empty() {
                            interval = Some(v.to_string());
                        }
                    }
                    "tolerance" => {
                        tolerance = v.parse::<u64>().ok();
                    }
                    "policy-path" => {
                        let redacted = redact_url_for_warning(v);
                        warnings.push(format!(
                            "[Proxy Group] '{name}' uses remote policy-path '{redacted}', which is not fetched offline"
                        ));
                    }
                    _ => {}
                }
            } else {
                let member = unquote(token).trim();
                if !member.is_empty() {
                    explicit_members.push(member.to_string());
                }
            }
        }

        Some(ParsedGroup {
            name,
            is_urltest,
            explicit_members,
            regex_filter,
            include_all_proxies,
            url,
            interval,
            tolerance,
        })
    }

    pub(crate) fn resolve_group_members(
        spec: &ParsedGroup,
        proxy_tags: &[String],
        known_tags: &BTreeSet<String>,
        canonical_lower: &HashMap<String, String>,
        builtin_aliases: &HashMap<String, String>,
        warnings: &mut Vec<String>,
    ) -> Vec<String> {
        let mut members: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();

        let push_member = |tag: String, out: &mut Vec<String>, seen_set: &mut BTreeSet<String>| {
            if tag != spec.name && seen_set.insert(tag.clone()) {
                out.push(tag);
            }
        };

        for raw in &spec.explicit_members {
            let lower = raw.to_ascii_lowercase();
            if lower == "direct" {
                push_member("direct".to_string(), &mut members, &mut seen);
                continue;
            }
            if lower.starts_with("reject") {
                continue;
            }
            if known_tags.contains(raw) {
                push_member(raw.clone(), &mut members, &mut seen);
            } else if let Some(canon) = canonical_lower.get(&lower) {
                push_member(canon.clone(), &mut members, &mut seen);
            } else if let Some(alias) = builtin_aliases.get(&lower)
                && alias == "direct"
            {
                push_member("direct".to_string(), &mut members, &mut seen);
            }
        }

        if let Some(ref pat) = spec.regex_filter {
            match Regex::new(pat) {
                Ok(re) => {
                    for tag in proxy_tags {
                        if re.is_match(tag) {
                            push_member(tag.clone(), &mut members, &mut seen);
                        }
                    }
                }
                Err(_) => warnings.push(format!(
                    "[Proxy Group] '{}' has invalid regex filter '{}'",
                    spec.name, pat
                )),
            }
        } else if spec.include_all_proxies {
            for tag in proxy_tags {
                push_member(tag.clone(), &mut members, &mut seen);
            }
        }

        if members.is_empty() {
            members.push("direct".to_string());
        }
        members
    }

    pub(crate) fn emit_group_outbound(spec: &ParsedGroup, members: Vec<String>) -> Value {
        if spec.is_urltest {
            let mut obj = json!({
                "type": "urltest",
                "tag": spec.name,
                "outbounds": members
            });
            if let Some(ref u) = spec.url {
                obj["url"] = Value::String(u.clone());
            }
            if let Some(ref iv) = spec.interval {
                obj["interval"] = Value::String(iv.clone());
            }
            if let Some(tol) = spec.tolerance {
                obj["tolerance"] = json!(tol);
            }
            obj
        } else {
            json!({
                "type": "selector",
                "tag": spec.name,
                "outbounds": members
            })
        }
    }

    fn extract_ss_plugin(kv: &HashMap<String, String>) -> (Option<String>, Option<String>) {
        if let Some(raw_plugin) = kv_get(kv, &["plugin"])
            && let Some(plugin) = normalize_ss_plugin(&raw_plugin)
        {
            return (Some(plugin.to_string()), kv_get(kv, &["plugin-opts"]));
        }
        if let Some(obfs) = kv_get(kv, &["obfs"]) {
            let lower = obfs.to_ascii_lowercase();
            if matches!(lower.as_str(), "http" | "tls") {
                let mut opts = vec![format!("obfs={lower}")];
                if let Some(host) = kv_get(kv, &["obfs-host", "obfsparam"]) {
                    opts.push(format!("obfs-host={host}"));
                }
                if let Some(uri) = kv_get(kv, &["obfs-uri", "path"]) {
                    opts.push(format!("obfs-uri={uri}"));
                }
                return (Some("obfs-local".to_string()), Some(opts.join(";")));
            }
            if matches!(lower.as_str(), "ws" | "wss" | "websocket") {
                let mut opts = vec!["mode=websocket".to_string()];
                if lower == "wss" || kv_bool(kv, &["tls"]) {
                    opts.push("tls".to_string());
                }
                if let Some(host) = kv_get(kv, &["obfs-host", "obfsparam"]) {
                    opts.push(format!("host={host}"));
                }
                if let Some(path) = kv_get(kv, &["obfs-uri", "path", "ws-path"]) {
                    opts.push(format!("path={path}"));
                }
                return (Some("v2ray-plugin".to_string()), Some(opts.join(";")));
            }
        }
        (None, None)
    }

    fn build_conf_tls(kv: &HashMap<String, String>, reality_hint: bool) -> TlsConfig {
        let alpn = kv_get(kv, &["alpn"])
            .map(|s| {
                s.split([',', ';'])
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let reality = kv_get(
            kv,
            &["reality-base64-pubkey", "pbk", "public-key", "publickey"],
        )
        .map(|public_key| RealityConfig {
            public_key,
            short_id: kv_get(kv, &["reality-hex-shortid", "sid", "short-id", "shortid"]),
        });

        let utls_fp = kv_get(kv, &["client-fingerprint", "utls", "fingerprint", "fp"]).or_else(|| {
            if reality_hint || reality.is_some() {
                Some("chrome".to_string())
            } else {
                None
            }
        });

        TlsConfig {
            server_name: kv_get(kv, &["sni", "peer", "servername"]),
            insecure: kv_bool(kv, &["skip-cert-verify", "allowinsecure", "insecure"]),
            alpn,
            certificate: None,
            certificate_path: None,
            utls_fingerprint: utls_fp,
            reality,
        }
    }

    fn build_conf_transport(kv: &HashMap<String, String>) -> Option<TransportConfig> {
        let kind = if kv_bool(kv, &["ws"]) {
            "ws".to_string()
        } else {
            kv_get(kv, &["obfs", "network", "type"])
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default()
        };

        match kind.as_str() {
            "ws" | "websocket" => {
                let mut headers = BTreeMap::new();
                if let Some(raw_headers) = kv_get(kv, &["ws-headers"]) {
                    for pair in raw_headers.split('|') {
                        if let Some((k, v)) = pair.split_once(':') {
                            let key = k.trim();
                            let val = v.trim();
                            if !key.is_empty() && !val.is_empty() {
                                headers.insert(key.to_string(), val.to_string());
                            }
                        }
                    }
                }
                if let Some(obfs_param) = kv_get(kv, &["obfs-host", "obfsparam", "host"]) {
                    parse_obfs_param_headers(&obfs_param, &mut headers);
                }
                Some(TransportConfig::Ws {
                    path: kv_get(kv, &["ws-path", "path", "obfs-uri"]),
                    headers,
                })
            }
            "grpc" => Some(TransportConfig::Grpc {
                service_name: kv_get(kv, &["grpc-service-name", "servicename", "path"]),
            }),
            "httpupgrade" => {
                let mut headers = BTreeMap::new();
                let host = kv_get(kv, &["host", "obfs-host"]);
                if let Some(ref h) = host {
                    headers.insert("Host".to_string(), h.clone());
                }
                Some(TransportConfig::HttpUpgrade {
                    path: kv_get(kv, &["path", "ws-path"]),
                    host,
                    headers,
                })
            }
            "h2" | "http" => {
                let hosts = kv_get(kv, &["host", "obfs-host"])
                    .map(|s| {
                        s.split(',')
                            .map(str::trim)
                            .filter(|x| !x.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                Some(TransportConfig::Http {
                    path: kv_get(kv, &["path"]),
                    hosts,
                })
            }
            _ => None,
        }
    }

    fn kv_get(kv: &HashMap<String, String>, keys: &[&str]) -> Option<String> {
        for k in keys {
            if let Some(v) = kv.get(*k) {
                let t = v.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
        None
    }

    fn kv_bool(kv: &HashMap<String, String>, keys: &[&str]) -> bool {
        kv_get(kv, keys).is_some_and(|v| {
            matches!(
                v.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
    }
}

pub mod ruleset {
    use std::collections::{BTreeSet, HashSet};

    use regex::Regex;
    use serde_json::{Map, Value, json};
    use sha2::{Digest, Sha256};

    use crate::ir::{normalize_cidr, parse_port_range};
    use crate::rule_emitter::{sanitize_domain, wildcard_to_regex};
    use crate::shadowrocket::{
        Section, is_comment, parse_section_header, split_csv_quoted, strip_inline_comment, unquote,
    };

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ShadowrocketRemoteRuleSet {
        pub url: String,
        pub is_domain_set: bool,
    }

    /// Returns whether a URL path (ignoring query/fragment) points to a native sing-box binary `.srs`.
    pub(crate) fn is_srs_url(url: &str) -> bool {
        url.split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .ends_with(".srs")
    }

    /// Extracts all unique remote HTTP(S) text rule-set URLs (`RULE-SET` / `DOMAIN-SET`, excluding `.srs`)
    /// from a Shadowrocket `.conf` or standalone rule override snippet.
    pub fn extract_remote_text_rule_set_urls(raw: &str) -> Vec<ShadowrocketRemoteRuleSet> {
        let clean = raw.trim_start_matches('\u{feff}');
        let has_sections = clean
            .lines()
            .any(|l| parse_section_header(l.trim()).is_some());

        let mut section = Section::None;
        let mut seen = HashSet::new();
        let mut results = Vec::new();

        for raw_line in clean.lines() {
            let trimmed = raw_line.trim();
            if let Some(sec) = parse_section_header(trimmed) {
                section = sec;
                continue;
            }
            if has_sections && section != Section::Rule {
                continue;
            }
            if is_comment(trimmed) {
                continue;
            }
            let line = strip_inline_comment(trimmed);
            let parts = split_csv_quoted(line);
            if parts.len() < 2 {
                continue;
            }
            let kind = parts[0].trim().to_ascii_uppercase();
            let is_domain_set = match kind.as_str() {
                "RULE-SET" => false,
                "DOMAIN-SET" => true,
                _ => continue,
            };
            let payload = unquote(&parts[1]).trim();
            if !(payload.starts_with("http://") || payload.starts_with("https://")) {
                continue;
            }
            if is_srs_url(payload) {
                continue;
            }
            if seen.insert(payload.to_string()) {
                results.push(ShadowrocketRemoteRuleSet {
                    url: payload.to_string(),
                    is_domain_set,
                });
            }
        }

        results
    }

    /// Returns the deterministic local cache filename (`sr-<sha256>.json`) for a remote rule-set URL.
    pub fn cached_rule_set_filename(url: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(url.as_bytes());
        let digest = hex::encode(hasher.finalize());
        format!("sr-{digest}.json")
    }

    /// Generates a deterministic, safe sing-box `rule_set` tag for a remote rule-set URL.
    /// Only uses the filename stem when the URL ends with a recognized rule-set extension so opaque
    /// tokenized URL paths are never surfaced in tags.
    pub fn rule_set_tag_for_url(url: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(url.as_bytes());
        let digest = hex::encode(hasher.finalize());
        let short = &digest[..6];

        const SAFE_EXTS: &[&str] = &[
            ".list", ".txt", ".conf", ".yaml", ".yml", ".json", ".rules", ".domain", ".srs",
        ];

        let stem = url::Url::parse(url)
            .ok()
            .and_then(|u| {
                u.path_segments()
                    .and_then(|mut segs| segs.next_back())
                    .map(str::to_string)
            })
            .and_then(|seg| {
                let lower = seg.to_ascii_lowercase();
                let ext = SAFE_EXTS.iter().find(|e| lower.ends_with(*e))?;
                let base = &seg[..seg.len().saturating_sub(ext.len())];
                let cleaned: String = base
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect();
                let trimmed = cleaned.trim_matches('-');
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.chars().take(24).collect::<String>())
                }
            });

        match stem {
            Some(s) => format!("sr-{s}-{short}"),
            None => format!("sr-ruleset-{short}"),
        }
    }

    /// Converts a Shadowrocket `.list`, `DOMAIN-SET`, or Clash `payload:` text rule-set into a
    /// `sing-box` `version: 3` headless source JSON document.
    /// Returns `Some((json_doc, rule_entry_count))` if at least one valid matcher was extracted.
    pub fn convert_text_rule_set_to_singbox_source(raw: &str) -> Option<(Value, usize)> {
        let mut collector = HeadlessCollector::default();
        let clean = raw.trim_start_matches('\u{feff}');

        for raw_line in clean.lines() {
            let trimmed = raw_line.trim();
            if is_comment(trimmed) {
                continue;
            }
            // Skip Clash YAML rule-provider header line (`payload:`)
            if trimmed.eq_ignore_ascii_case("payload:") {
                continue;
            }
            // Strip optional YAML list prefix (`- ...`) and surrounding quotes
            let stripped = trimmed
                .strip_prefix("- ")
                .or_else(|| trimmed.strip_prefix("-\t"))
                .map(str::trim)
                .unwrap_or(trimmed);
            let unquoted = unquote(stripped);
            let line = strip_inline_comment(unquoted);
            if is_comment(line) {
                continue;
            }

            if line.contains(',') {
                collector.ingest_directive(line);
            } else {
                collector.ingest_bare(line);
            }
        }

        collector.into_source_json()
    }

    #[derive(Default)]
    struct HeadlessCollector {
        domain: BTreeSet<String>,
        domain_suffix: BTreeSet<String>,
        domain_keyword: BTreeSet<String>,
        domain_regex: BTreeSet<String>,
        ip_cidr: BTreeSet<String>,
        source_ip_cidr: BTreeSet<String>,
        port: BTreeSet<u16>,
        port_range: BTreeSet<String>,
        source_port: BTreeSet<u16>,
        source_port_range: BTreeSet<String>,
        process_name: BTreeSet<String>,
        process_path: BTreeSet<String>,
        network: BTreeSet<String>,
        protocol: BTreeSet<String>,
        logical_rules: Vec<Value>,
    }

    impl HeadlessCollector {
        fn ingest_directive(&mut self, line: &str) {
            let parts = split_csv_quoted(line);
            if parts.len() < 2 {
                return;
            }
            let kind = parts[0].trim().to_ascii_uppercase();
            let payload = unquote(&parts[1]).trim();
            if payload.is_empty() {
                return;
            }

            match kind.as_str() {
                "DOMAIN" | "HOST" => {
                    if let Some(d) = sanitize_domain(payload) {
                        self.domain.insert(d);
                    }
                }
                "DOMAIN-SUFFIX" | "HOST-SUFFIX" => {
                    if let Some(d) = sanitize_domain(payload.trim_start_matches('.')) {
                        self.domain_suffix.insert(d);
                    }
                }
                "DOMAIN-KEYWORD" | "HOST-KEYWORD" => {
                    let kw = payload.to_ascii_lowercase();
                    if !kw.is_empty() {
                        self.domain_keyword.insert(kw);
                    }
                }
                "DOMAIN-REGEX" => {
                    if Regex::new(payload).is_ok() {
                        self.domain_regex.insert(payload.to_string());
                    }
                }
                "DOMAIN-WILDCARD" | "HOST-WILDCARD" => {
                    if let Some(re) = wildcard_to_regex(payload) {
                        self.domain_regex.insert(re);
                    }
                }
                "IP-CIDR" | "IP-CIDR6" | "DEST-IP-CIDR" => {
                    if let Some(cidr) = normalize_cidr(payload) {
                        self.ip_cidr.insert(cidr);
                    }
                }
                "SRC-IP" | "SRC-IP-CIDR" => {
                    if let Some(cidr) = normalize_cidr(payload) {
                        self.source_ip_cidr.insert(cidr);
                    }
                }
                "DST-PORT" | "DEST-PORT" => {
                    if let Some(range) = parse_port_range(payload) {
                        self.port_range.insert(range);
                    } else if let Ok(p) = payload.parse::<u16>() {
                        self.port.insert(p);
                    }
                }
                "SRC-PORT" => {
                    if let Some(range) = parse_port_range(payload) {
                        self.source_port_range.insert(range);
                    } else if let Ok(p) = payload.parse::<u16>() {
                        self.source_port.insert(p);
                    }
                }
                "PROCESS-NAME" => {
                    self.process_name.insert(payload.to_string());
                }
                "PROCESS-PATH" => {
                    self.process_path.insert(payload.to_string());
                }
                "NETWORK" => {
                    let net = payload.to_ascii_lowercase();
                    if matches!(net.as_str(), "tcp" | "udp") {
                        self.network.insert(net);
                    }
                }
                "PROTOCOL" => {
                    let proto = payload.to_ascii_lowercase();
                    if matches!(
                        proto.as_str(),
                        "http" | "tls" | "quic" | "dns" | "ssh" | "rdp" | "bittorrent" | "stun"
                    ) {
                        self.protocol.insert(proto);
                    }
                }
                "AND" | "OR" | "NOT" => {
                    if let Some(logical) = parse_headless_logical_rule(&kind, payload) {
                        self.logical_rules.push(logical);
                    }
                }
                _ => {}
            }
        }

        fn ingest_bare(&mut self, token: &str) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                return;
            }
            if let Some(cidr) = normalize_cidr(trimmed) {
                self.ip_cidr.insert(cidr);
                return;
            }
            if let Some(suffix) = trimmed
                .strip_prefix("+.")
                .or_else(|| trimmed.strip_prefix('.'))
            {
                if let Some(d) = sanitize_domain(suffix) {
                    self.domain_suffix.insert(d);
                }
                return;
            }
            if trimmed.contains('*') || trimmed.contains('?') {
                if let Some(re) = wildcard_to_regex(trimmed) {
                    self.domain_regex.insert(re);
                }
                return;
            }
            if let Some(d) = sanitize_domain(trimmed) {
                self.domain.insert(d);
            }
        }

        fn into_source_json(self) -> Option<(Value, usize)> {
            let mut rules: Vec<Value> = Vec::new();
            let mut count = 0usize;

            macro_rules! push_str_set {
                ($key:expr, $set:expr) => {
                    if !$set.is_empty() {
                        count += $set.len();
                        let arr: Vec<Value> = $set.into_iter().map(Value::String).collect();
                        rules.push(json!({ $key: arr }));
                    }
                };
            }

            push_str_set!("domain", self.domain);
            push_str_set!("domain_suffix", self.domain_suffix);
            push_str_set!("domain_keyword", self.domain_keyword);
            push_str_set!("domain_regex", self.domain_regex);
            push_str_set!("ip_cidr", self.ip_cidr);
            push_str_set!("source_ip_cidr", self.source_ip_cidr);
            if !self.port.is_empty() {
                count += self.port.len();
                let arr: Vec<Value> = self.port.into_iter().map(|p| json!(p)).collect();
                rules.push(json!({ "port": arr }));
            }
            push_str_set!("port_range", self.port_range);
            if !self.source_port.is_empty() {
                count += self.source_port.len();
                let arr: Vec<Value> = self.source_port.into_iter().map(|p| json!(p)).collect();
                rules.push(json!({ "source_port": arr }));
            }
            push_str_set!("source_port_range", self.source_port_range);
            push_str_set!("process_name", self.process_name);
            push_str_set!("process_path", self.process_path);
            push_str_set!("network", self.network);
            push_str_set!("protocol", self.protocol);

            count += self.logical_rules.len();
            rules.extend(self.logical_rules);

            if count == 0 {
                return None;
            }

            Some((
                json!({
                    "version": 3,
                    "rules": rules
                }),
                count,
            ))
        }
    }

    const MAX_LOGICAL_DEPTH: usize = 8;

    /// Parses a Shadowrocket `AND` / `OR` / `NOT` expression such as `((DOMAIN,a.com),(DST-PORT,443))`
    /// into a sing-box headless logical rule object.
    pub(crate) fn parse_headless_logical_rule(kind: &str, expr: &str) -> Option<Value> {
        parse_headless_logical_rule_depth(kind, expr, 0)
    }

    fn parse_headless_logical_rule_depth(kind: &str, expr: &str, depth: usize) -> Option<Value> {
        if depth >= MAX_LOGICAL_DEPTH {
            return None;
        }
        let trimmed = expr.trim();
        let inner = trimmed.strip_prefix('(')?.strip_suffix(')')?.trim();
        let sub_exprs = split_csv_quoted(inner);
        if sub_exprs.is_empty() {
            return None;
        }

        let mut sub_rules = Vec::new();
        for raw_sub in sub_exprs {
            let sub = raw_sub.trim();
            let sub_inner = sub.strip_prefix('(')?.strip_suffix(')')?.trim();
            if let Some(rule) = parse_single_headless_condition(sub_inner, depth + 1) {
                sub_rules.push(rule);
            } else {
                return None;
            }
        }

        if sub_rules.is_empty() {
            return None;
        }

        match kind {
            "AND" => Some(json!({
                "type": "logical",
                "mode": "and",
                "rules": sub_rules
            })),
            "OR" => Some(json!({
                "type": "logical",
                "mode": "or",
                "rules": sub_rules
            })),
            "NOT" => Some(json!({
                "type": "logical",
                "mode": "and",
                "invert": true,
                "rules": sub_rules
            })),
            _ => None,
        }
    }

    fn parse_single_headless_condition(cond: &str, depth: usize) -> Option<Value> {
        let parts = split_csv_quoted(cond);
        if parts.len() < 2 {
            return None;
        }
        let kind = parts[0].trim().to_ascii_uppercase();
        let payload = unquote(&parts[1]).trim();
        if payload.is_empty() {
            return None;
        }

        if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
            return parse_headless_logical_rule_depth(&kind, payload, depth);
        }

        let mut obj = Map::new();
        match kind.as_str() {
            "DOMAIN" | "HOST" => {
                obj.insert("domain".to_string(), json!([sanitize_domain(payload)?]));
            }
            "DOMAIN-SUFFIX" | "HOST-SUFFIX" => {
                obj.insert(
                    "domain_suffix".to_string(),
                    json!([sanitize_domain(payload.trim_start_matches('.'))?]),
                );
            }
            "DOMAIN-KEYWORD" | "HOST-KEYWORD" => {
                obj.insert(
                    "domain_keyword".to_string(),
                    json!([payload.to_ascii_lowercase()]),
                );
            }
            "DOMAIN-REGEX" => {
                Regex::new(payload).ok()?;
                obj.insert("domain_regex".to_string(), json!([payload]));
            }
            "DOMAIN-WILDCARD" | "HOST-WILDCARD" => {
                obj.insert(
                    "domain_regex".to_string(),
                    json!([wildcard_to_regex(payload)?]),
                );
            }
            "IP-CIDR" | "IP-CIDR6" | "DEST-IP-CIDR" => {
                obj.insert("ip_cidr".to_string(), json!([normalize_cidr(payload)?]));
            }
            "SRC-IP" | "SRC-IP-CIDR" => {
                obj.insert(
                    "source_ip_cidr".to_string(),
                    json!([normalize_cidr(payload)?]),
                );
            }
            "DST-PORT" | "DEST-PORT" => {
                if let Some(range) = parse_port_range(payload) {
                    obj.insert("port_range".to_string(), json!([range]));
                } else {
                    obj.insert("port".to_string(), json!([payload.parse::<u16>().ok()?]));
                }
            }
            "SRC-PORT" => {
                if let Some(range) = parse_port_range(payload) {
                    obj.insert("source_port_range".to_string(), json!([range]));
                } else {
                    obj.insert(
                        "source_port".to_string(),
                        json!([payload.parse::<u16>().ok()?]),
                    );
                }
            }
            "PROCESS-NAME" => {
                obj.insert("process_name".to_string(), json!([payload]));
            }
            "PROCESS-PATH" => {
                obj.insert("process_path".to_string(), json!([payload]));
            }
            "NETWORK" => {
                let net = payload.to_ascii_lowercase();
                if !matches!(net.as_str(), "tcp" | "udp") {
                    return None;
                }
                obj.insert("network".to_string(), json!([net]));
            }
            "PROTOCOL" => {
                let proto = payload.to_ascii_lowercase();
                if !matches!(
                    proto.as_str(),
                    "http" | "tls" | "quic" | "dns" | "ssh" | "rdp" | "bittorrent" | "stun"
                ) {
                    return None;
                }
                obj.insert("protocol".to_string(), json!([proto]));
            }
            _ => return None,
        }
        Some(Value::Object(obj))
    }
}

pub mod conf {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::path::Path;

    use core_model::{FailureStage, ProvenanceOrigin, RouteError, RouteResult};
    use serde_json::{Map, Value, json};

    use crate::ir::redact_url_for_warning;
    use crate::rule_emitter::{
        CommonMatchOutcome, ensure_remote_srs_rule_set, populate_common_rule_matcher,
    };
    use crate::shadowrocket::proxy::{
        ParsedGroup, ParsedProxyLine, allocate_unique_tag, emit_group_outbound, looks_like_proxy_uri,
        parse_group_spec, parse_proxy_ini_line, resolve_group_members,
    };
    use crate::shadowrocket::ruleset::{
        cached_rule_set_filename, is_srs_url, parse_headless_logical_rule, rule_set_tag_for_url,
    };
    use crate::shadowrocket::{
        Section, extract_plain_ip, is_comment, parse_hosts_section, parse_section_header,
        split_csv_quoted, strip_inline_comment, unquote,
    };
    use crate::singbox_emitter::{emit_proxy_node, sanitize_detours};
    use crate::uri_parser::parse_single_uri;

    #[derive(Debug, Default)]
    pub struct ShadowrocketTranslationReport {
        pub warnings: Vec<String>,
        pub proxy_count: usize,
        pub group_count: usize,
        pub rule_count: usize,
    }

    /// Translates a Shadowrocket `.conf` profile into `sing-box` 1.12/1.13+ JSON without a local
    /// rule-set cache directory.
    pub fn translate_shadowrocket_conf(
        raw: &str,
    ) -> RouteResult<(Value, ShadowrocketTranslationReport)> {
        translate_shadowrocket_conf_with_cache(raw, None)
    }

    /// Translates a Shadowrocket `.conf` profile into `sing-box` 1.12/1.13+ JSON, resolving cached
    /// local `.list` / `DOMAIN-SET` rule-sets from `rule_set_cache_dir` (offline disk lookup only).
    pub fn translate_shadowrocket_conf_with_cache(
        raw: &str,
        rule_set_cache_dir: Option<&Path>,
    ) -> RouteResult<(Value, ShadowrocketTranslationReport)> {
        let clean = raw.trim_start_matches('\u{feff}');
        let sections = split_sections(clean);

        let has_any_content = !sections.general.is_empty()
            || !sections.proxies.is_empty()
            || !sections.groups.is_empty()
            || !sections.rules.is_empty()
            || !sections.hosts.is_empty();
        if !has_any_content {
            return Err(RouteError::new(
                FailureStage::ParseSource,
                "Shadowrocket .conf document is empty or has no recognized sections",
            ));
        }

        let mut report = ShadowrocketTranslationReport::default();

        // 1. [General]
        let general = parse_general_section(&sections.general);

        // 2. [Proxy]
        let mut outbounds: Vec<Value> = Vec::new();
        let mut proxy_tags: Vec<String> = Vec::new();
        let mut known_tags: BTreeSet<String> = BTreeSet::new();
        let mut canonical_lower: HashMap<String, String> = HashMap::new();
        let mut tag_counts: HashMap<String, usize> = HashMap::new();
        let mut builtin_aliases: HashMap<String, String> = HashMap::new();

        known_tags.insert("direct".to_string());
        canonical_lower.insert("direct".to_string(), "direct".to_string());

        for (idx, line) in sections.proxies.iter().enumerate() {
            let trimmed = line.trim();
            if is_comment(trimmed) {
                continue;
            }
            if looks_like_proxy_uri(trimmed) {
                match parse_single_uri(trimmed, idx + 1) {
                    Ok(Some(mut node)) => {
                        let unique = allocate_unique_tag(
                            &node.tag,
                            &mut known_tags,
                            &mut tag_counts,
                            &mut report.warnings,
                        );
                        canonical_lower
                            .entry(unique.to_ascii_lowercase())
                            .or_insert_with(|| unique.clone());
                        node.tag = unique.clone();
                        proxy_tags.push(unique);
                        outbounds.push(emit_proxy_node(&node));
                        report.proxy_count += 1;
                    }
                    Ok(None) => {}
                    Err(msg) => report.warnings.push(msg),
                }
                continue;
            }

            let clean_line = strip_inline_comment(trimmed);
            match parse_proxy_ini_line(clean_line, idx + 1) {
                ParsedProxyLine::Node(mut node) => {
                    let unique = allocate_unique_tag(
                        &node.tag,
                        &mut known_tags,
                        &mut tag_counts,
                        &mut report.warnings,
                    );
                    canonical_lower
                        .entry(unique.to_ascii_lowercase())
                        .or_insert_with(|| unique.clone());
                    node.tag = unique.clone();
                    proxy_tags.push(unique);
                    outbounds.push(emit_proxy_node(&node));
                    report.proxy_count += 1;
                }
                ParsedProxyLine::BuiltinAlias { name, target } => {
                    builtin_aliases.insert(name.to_ascii_lowercase(), target);
                }
                ParsedProxyLine::Warn(msg) => report.warnings.push(msg),
                ParsedProxyLine::Ignore => {}
            }
        }

        // 3. [Proxy Group] — two-pass registration so nested groups resolve accurately
        let mut parsed_groups: Vec<ParsedGroup> = Vec::new();
        let mut group_names_seen: BTreeSet<String> = BTreeSet::new();

        for line in &sections.groups {
            let trimmed = strip_inline_comment(line.trim());
            if is_comment(trimmed) {
                continue;
            }
            match parse_group_spec(trimmed, &mut report.warnings) {
                Some(spec) => {
                    if known_tags.contains(&spec.name) || !group_names_seen.insert(spec.name.clone()) {
                        report.warnings.push(format!(
                            "Duplicate proxy-group tag '{}' skipped to preserve uniqueness",
                            spec.name
                        ));
                        continue;
                    }
                    parsed_groups.push(spec);
                }
                None => report.warnings.push(format!(
                    "Skipped invalid [Proxy Group] entry '{}'",
                    trimmed.split('=').next().unwrap_or(trimmed).trim()
                )),
            }
        }
        for name in &group_names_seen {
            known_tags.insert(name.clone());
            canonical_lower
                .entry(name.to_ascii_lowercase())
                .or_insert_with(|| name.clone());
        }

        let mut primary_group_tag: Option<String> = None;
        for spec in parsed_groups {
            let members = resolve_group_members(
                &spec,
                &proxy_tags,
                &known_tags,
                &canonical_lower,
                &builtin_aliases,
                &mut report.warnings,
            );
            let group_ob = emit_group_outbound(&spec, members);
            if primary_group_tag.is_none() {
                primary_group_tag = Some(spec.name.clone());
            }
            outbounds.push(group_ob);
            report.group_count += 1;
        }

        // Synthesize a `Proxy` selector when proxies exist without explicit [Proxy Group] entries
        if primary_group_tag.is_none() && !proxy_tags.is_empty() {
            let selector_tag = allocate_unique_tag(
                "Proxy",
                &mut known_tags,
                &mut tag_counts,
                &mut report.warnings,
            );
            canonical_lower
                .entry(selector_tag.to_ascii_lowercase())
                .or_insert_with(|| selector_tag.clone());
            outbounds.insert(
                0,
                json!({
                    "type": "selector",
                    "tag": selector_tag,
                    "outbounds": proxy_tags
                }),
            );
            primary_group_tag = Some(selector_tag);
            report.group_count += 1;
        }

        if report.proxy_count == 0 && report.group_count == 0 {
            report.warnings.push(
                "No proxy nodes found in Shadowrocket .conf; to combine these rules with your nodes, add this file as a Shadowrocket Rules override layer".to_string(),
            );
        }

        outbounds.push(json!({ "type": "direct", "tag": "direct" }));
        let default_proxy_tag = primary_group_tag.unwrap_or_else(|| "direct".to_string());

        // Validate outbound `detour` targets & enforce acyclic DAG (Invariant I6)
        sanitize_detours(
            &mut outbounds,
            &known_tags,
            Some(&canonical_lower),
            &mut report.warnings,
        );

        // 4. [Rule]
        let mut route_rules: Vec<Value> = vec![
            json!({ "action": "sniff" }),
            json!({ "protocol": "dns", "action": "hijack-dns" }),
            json!({ "ip_is_private": true, "outbound": "direct" }),
        ];
        let mut rule_sets: BTreeMap<String, Value> = BTreeMap::new();
        let mut warned_missing_policies: BTreeSet<String> = BTreeSet::new();
        let mut final_target = PolicyTarget::Outbound(default_proxy_tag.clone());

        {
            let mut ctx = RuleCtx {
                default_proxy: &default_proxy_tag,
                known_tags: &known_tags,
                canonical_lower: &canonical_lower,
                builtin_aliases: &builtin_aliases,
                rule_sets: &mut rule_sets,
                warnings: &mut report.warnings,
                warned_missing_policies: &mut warned_missing_policies,
                rule_set_cache_dir,
            };
            for raw_line in &sections.rules {
                let trimmed = strip_inline_comment(raw_line.trim());
                if is_comment(trimmed) {
                    continue;
                }
                report.rule_count += 1;
                match translate_rule_line(trimmed, &mut ctx) {
                    RuleOutcome::Rule(val) => route_rules.push(val),
                    RuleOutcome::Final(target) => final_target = target,
                    RuleOutcome::Skip => {}
                }
            }
        }

        let final_outbound = match final_target {
            PolicyTarget::Outbound(tag) if known_tags.contains(&tag) => tag,
            PolicyTarget::Outbound(other) => {
                report.warnings.push(format!(
                    "FINAL policy '{other}' not found in outbounds; fell back to '{default_proxy_tag}'"
                ));
                default_proxy_tag.clone()
            }
            PolicyTarget::Reject => {
                route_rules.push(json!({ "action": "reject" }));
                default_proxy_tag.clone()
            }
        };

        // 5. [Host] + DNS block (route remote DNS through the rule-mode exit, matching clash_translator)
        let hosts = parse_hosts_section(&sections.hosts);
        let dns_proxy = crate::dns_target(&outbounds, Some(&final_outbound));
        let dns_block = build_dns_block(&general, dns_proxy.as_deref(), &rule_sets, &hosts);

        let mut route_obj = Map::new();
        if !rule_sets.is_empty() {
            route_obj.insert(
                "rule_set".to_string(),
                Value::Array(rule_sets.into_values().collect()),
            );
        }
        route_obj.insert("rules".to_string(), Value::Array(route_rules));
        route_obj.insert("final".to_string(), Value::String(final_outbound));
        route_obj.insert("auto_detect_interface".to_string(), Value::Bool(true));
        route_obj.insert(
            "default_domain_resolver".to_string(),
            Value::String("local-dns".to_string()),
        );

        let doc = json!({
            "log": {
                "level": general.log_level,
                "timestamp": true
            },
            "dns": dns_block,
            "inbounds": [
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": 7890
                }
            ],
            "outbounds": outbounds,
            "route": Value::Object(route_obj),
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "default_mode": "rule"
                },
                "cache_file": {
                    "enabled": true
                }
            }
        });

        Ok((doc, report))
    }

    /// Applies a Shadowrocket `.conf` or standalone `[Rule]` snippet as an override layer onto an
    /// existing compiled `sing-box` document without a local rule-set cache directory.
    pub fn apply_shadowrocket_rules_override(
        doc: &mut Value,
        raw: &str,
        origin: &ProvenanceOrigin,
        injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
    ) -> RouteResult<Vec<String>> {
        apply_shadowrocket_rules_override_with_cache(doc, raw, origin, injected_rules, None)
    }

    /// Applies a Shadowrocket `.conf` or standalone `[Rule]` snippet as an override layer onto an
    /// existing compiled `sing-box` document, resolving cached local rule-sets from `rule_set_cache_dir`.
    pub fn apply_shadowrocket_rules_override_with_cache(
        doc: &mut Value,
        raw: &str,
        origin: &ProvenanceOrigin,
        injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
        rule_set_cache_dir: Option<&Path>,
    ) -> RouteResult<Vec<String>> {
        let clean = raw.trim_start_matches('\u{feff}');
        if clean.trim().is_empty() {
            return Ok(Vec::new());
        }

        let Some(root_map) = doc.as_object() else {
            return Err(RouteError::new(
                FailureStage::CompileOverride,
                "Root configuration must be a JSON object",
            ));
        };

        let mut known_tags: BTreeSet<String> = BTreeSet::new();
        let mut canonical_lower: HashMap<String, String> = HashMap::new();
        let mut first_group: Option<String> = None;
        let mut named_proxy_group: Option<String> = None;

        if let Some(obs) = root_map.get("outbounds").and_then(Value::as_array) {
            for ob in obs {
                let Some(tag) = ob.get("tag").and_then(Value::as_str) else {
                    continue;
                };
                known_tags.insert(tag.to_string());
                canonical_lower
                    .entry(tag.to_ascii_lowercase())
                    .or_insert_with(|| tag.to_string());
                let ty = ob.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(ty, "selector" | "urltest") {
                    if first_group.is_none() {
                        first_group = Some(tag.to_string());
                    }
                    if named_proxy_group.is_none() && tag.eq_ignore_ascii_case("proxy") {
                        named_proxy_group = Some(tag.to_string());
                    }
                }
            }
        }

        let default_proxy = named_proxy_group
            .or(first_group)
            .or_else(|| {
                root_map
                    .get("route")
                    .and_then(|r| r.get("final"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "direct".to_string());

        let mut rule_sets: BTreeMap<String, Value> = BTreeMap::new();
        if let Some(existing) = doc.pointer("/route/rule_set").and_then(Value::as_array) {
            for rs in existing {
                if let Some(tag) = rs.get("tag").and_then(Value::as_str) {
                    rule_sets.insert(tag.to_string(), rs.clone());
                }
            }
        }

        let has_sections = clean
            .lines()
            .any(|l| parse_section_header(l.trim()).is_some());
        let (rule_lines, host_lines) = if has_sections {
            let secs = split_sections(clean);
            (secs.rules, secs.hosts)
        } else {
            (clean.lines().map(str::to_string).collect(), Vec::new())
        };

        let builtin_aliases: HashMap<String, String> = HashMap::new();
        let mut warnings = Vec::new();
        let mut warned_missing_policies: BTreeSet<String> = BTreeSet::new();
        let mut new_rules: Vec<Value> = Vec::new();
        let mut final_override: Option<PolicyTarget> = None;

        {
            let mut ctx = RuleCtx {
                default_proxy: &default_proxy,
                known_tags: &known_tags,
                canonical_lower: &canonical_lower,
                builtin_aliases: &builtin_aliases,
                rule_sets: &mut rule_sets,
                warnings: &mut warnings,
                warned_missing_policies: &mut warned_missing_policies,
                rule_set_cache_dir,
            };
            for raw_line in &rule_lines {
                let trimmed = strip_inline_comment(raw_line.trim());
                if is_comment(trimmed) {
                    continue;
                }
                match translate_rule_line(trimmed, &mut ctx) {
                    RuleOutcome::Rule(val) => new_rules.push(val),
                    RuleOutcome::Final(target) => final_override = Some(target),
                    RuleOutcome::Skip => {}
                }
            }
        }

        let route = doc
            .as_object_mut()
            .ok_or_else(|| {
                RouteError::new(
                    FailureStage::CompileOverride,
                    "Root configuration must be a JSON object",
                )
            })?
            .entry("route".to_string())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| {
                RouteError::new(
                    FailureStage::CompileOverride,
                    "route section must be a JSON object",
                )
            })?;

        if !rule_sets.is_empty() {
            route.insert(
                "rule_set".to_string(),
                Value::Array(rule_sets.into_values().collect()),
            );
        }

        let rules_arr = route
            .entry("rules".to_string())
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| {
                RouteError::new(
                    FailureStage::CompileOverride,
                    "route.rules must be a JSON array",
                )
            })?;

        if !new_rules.is_empty() {
            // Start after the last `clash_mode` switch so opt-in reject rules
            // (ads shield, QUIC reject, app blocks) inserted before `ip_is_private`
            // / `clash_mode` never pull user overrides ahead of LAN bypass or mode
            // switches, then skip any immediately following preamble rules.
            let base_idx = rules_arr
                .iter()
                .rposition(|r| r.get("clash_mode").is_some())
                .map_or(0, |i| i + 1);
            let insert_idx = base_idx
                + rules_arr[base_idx..]
                    .iter()
                    .take_while(|r| is_preserved_preamble_rule(r))
                    .count();

            for (offset, rule) in new_rules.into_iter().enumerate() {
                injected_rules.push((rule.to_string(), origin.clone()));
                rules_arr.insert(insert_idx + offset, rule);
            }
        }

        if let Some(target) = final_override {
            match target {
                PolicyTarget::Outbound(tag) if known_tags.contains(&tag) => {
                    route.insert("final".to_string(), Value::String(tag));
                }
                PolicyTarget::Outbound(other) => {
                    warnings.push(format!(
                        "FINAL policy '{other}' not found in outbounds; kept existing route.final"
                    ));
                }
                PolicyTarget::Reject => {
                    let catch_all = json!({ "action": "reject" });
                    injected_rules.push((catch_all.to_string(), origin.clone()));
                    rules_arr.push(catch_all);
                }
            }
        }

        let hosts = parse_hosts_section(&host_lines);
        if !hosts.is_empty() {
            merge_hosts_into_dns(doc, &hosts);
        }

        Ok(warnings)
    }

    fn is_preserved_preamble_rule(rule: &Value) -> bool {
        matches!(
            rule.get("action").and_then(Value::as_str),
            Some("sniff" | "hijack-dns")
        ) || rule.get("protocol").and_then(Value::as_str) == Some("dns")
            || rule.get("ip_is_private").and_then(Value::as_bool) == Some(true)
            || rule.get("clash_mode").is_some()
            || (rule.get("protocol").and_then(Value::as_str) == Some("quic")
                && rule.get("action").and_then(Value::as_str) == Some("reject"))
            || rule
                .get("ip_cidr")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some("100.64.0.0/10")))
    }

    // ---------- Section Splitting & General ----------

    #[derive(Default)]
    struct ConfSections {
        general: Vec<String>,
        proxies: Vec<String>,
        groups: Vec<String>,
        rules: Vec<String>,
        hosts: Vec<String>,
    }

    fn split_sections(raw: &str) -> ConfSections {
        let mut out = ConfSections::default();
        let mut current = Section::None;
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(sec) = parse_section_header(trimmed) {
                current = sec;
                continue;
            }
            match current {
                Section::General => out.general.push(line.to_string()),
                Section::Proxy => out.proxies.push(line.to_string()),
                Section::ProxyGroup => out.groups.push(line.to_string()),
                Section::Rule => out.rules.push(line.to_string()),
                Section::Host => out.hosts.push(line.to_string()),
                Section::None | Section::Other => {}
            }
        }
        out
    }

    struct GeneralSettings {
        log_level: String,
        local_dns_ip: String,
        ipv6: bool,
    }

    fn parse_general_section(lines: &[String]) -> GeneralSettings {
        let mut settings = GeneralSettings {
            log_level: "info".to_string(),
            local_dns_ip: "223.5.5.5".to_string(),
            ipv6: true,
        };

        for line in lines {
            let trimmed = strip_inline_comment(line.trim());
            if is_comment(trimmed) {
                continue;
            }
            let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = raw_k.trim().to_ascii_lowercase();
            let val = raw_v.trim();
            match key.as_str() {
                "dns-server" => {
                    for entry in val.split(',') {
                        if let Some(ip) = extract_plain_ip(entry) {
                            settings.local_dns_ip = ip;
                            break;
                        }
                    }
                }
                "ipv6" => {
                    settings.ipv6 = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
                }
                "loglevel" | "log-level" => {
                    settings.log_level = match val.to_ascii_lowercase().as_str() {
                        "verbose" | "debug" => "debug",
                        "warning" | "warn" => "warn",
                        "error" => "error",
                        _ => "info",
                    }
                    .to_string();
                }
                _ => {}
            }
        }

        settings
    }

    // ---------- [Rule] Translation ----------

    enum PolicyTarget {
        Outbound(String),
        Reject,
    }

    enum RuleOutcome {
        Rule(Value),
        Final(PolicyTarget),
        Skip,
    }

    struct RuleCtx<'a> {
        default_proxy: &'a str,
        known_tags: &'a BTreeSet<String>,
        canonical_lower: &'a HashMap<String, String>,
        builtin_aliases: &'a HashMap<String, String>,
        rule_sets: &'a mut BTreeMap<String, Value>,
        warnings: &'a mut Vec<String>,
        warned_missing_policies: &'a mut BTreeSet<String>,
        rule_set_cache_dir: Option<&'a Path>,
    }

    impl RuleCtx<'_> {
        fn resolve_policy(&mut self, raw: &str) -> PolicyTarget {
            let policy = raw.trim();
            let lower = policy.to_ascii_lowercase();
            if lower == "direct" {
                return PolicyTarget::Outbound("direct".to_string());
            }
            if lower.starts_with("reject") {
                return PolicyTarget::Reject;
            }
            if self.known_tags.contains(policy) {
                return PolicyTarget::Outbound(policy.to_string());
            }
            if let Some(canon) = self.canonical_lower.get(&lower) {
                return PolicyTarget::Outbound(canon.clone());
            }
            if let Some(alias) = self.builtin_aliases.get(&lower) {
                if alias == "reject" {
                    return PolicyTarget::Reject;
                }
                return PolicyTarget::Outbound(alias.clone());
            }
            if lower == "proxy" {
                return PolicyTarget::Outbound(self.default_proxy.to_string());
            }
            if self.warned_missing_policies.insert(policy.to_string()) {
                self.warnings.push(format!(
                    "Policy '{policy}' not found in profile outbounds; routed via '{}'",
                    self.default_proxy
                ));
            }
            PolicyTarget::Outbound(self.default_proxy.to_string())
        }
    }

    fn translate_rule_line(line: &str, ctx: &mut RuleCtx<'_>) -> RuleOutcome {
        let parts = split_csv_quoted(line);
        if parts.len() < 2 {
            return RuleOutcome::Skip;
        }

        let kind = parts[0].trim().to_ascii_uppercase();
        if matches!(kind.as_str(), "FINAL" | "MATCH") {
            let target = ctx.resolve_policy(unquote(&parts[1]));
            return RuleOutcome::Final(target);
        }

        // For DOMAIN-REGEX, regexes may contain commas (e.g. `{1,3}` or literal `,`);
        // split policy from the right after peeling trailing flags (`no-resolve`, `src`).
        let (payload, policy_raw) = if kind == "DOMAIN-REGEX" {
            let Some((_, rest)) = line.split_once(',') else {
                return RuleOutcome::Skip;
            };
            let mut head = rest.trim();
            while let Some((before, last)) = head.rsplit_once(',') {
                let token = last.trim();
                if token.eq_ignore_ascii_case("no-resolve") || token.eq_ignore_ascii_case("src") {
                    head = before.trim();
                } else {
                    break;
                }
            }
            let Some((pat, tgt)) = head.rsplit_once(',') else {
                return RuleOutcome::Skip;
            };
            (unquote(pat).trim(), unquote(tgt).trim())
        } else {
            if parts.len() < 3 {
                return RuleOutcome::Skip;
            }
            (unquote(&parts[1]).trim(), unquote(&parts[2]).trim())
        };
        if payload.is_empty() || policy_raw.is_empty() {
            return RuleOutcome::Skip;
        }

        if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
            let Some(mut logical) = parse_headless_logical_rule(&kind, payload) else {
                ctx.warnings.push(format!(
                    "Skipped unsupported {kind} rule with unparseable sub-conditions"
                ));
                return RuleOutcome::Skip;
            };
            match ctx.resolve_policy(policy_raw) {
                PolicyTarget::Reject => {
                    logical["action"] = Value::String("reject".to_string());
                }
                PolicyTarget::Outbound(tag) => {
                    logical["outbound"] = Value::String(tag);
                }
            }
            return RuleOutcome::Rule(logical);
        }

        let mut obj = Map::new();
        match populate_common_rule_matcher(&kind, payload, ctx.default_proxy, ctx.rule_sets, &mut obj)
        {
            CommonMatchOutcome::Matched => {}
            CommonMatchOutcome::Skip(warn) => {
                if let Some(w) = warn {
                    ctx.warnings.push(w);
                }
                return RuleOutcome::Skip;
            }
            CommonMatchOutcome::Unhandled => match kind.as_str() {
                "RULE-SET" | "DOMAIN-SET" => {
                    if payload.starts_with("http://") || payload.starts_with("https://") {
                        let tag = rule_set_tag_for_url(payload);
                        if is_srs_url(payload) {
                            ensure_remote_srs_rule_set(
                                ctx.rule_sets,
                                &tag,
                                payload.to_string(),
                                ctx.default_proxy,
                            );
                            obj.insert("rule_set".to_string(), json!([tag]));
                        } else {
                            let filename = cached_rule_set_filename(payload);
                            if let Some(cache_path) = ctx
                                .rule_set_cache_dir
                                .map(|d| d.join(filename))
                                .filter(|p| p.is_file())
                            {
                                ctx.rule_sets.entry(tag.clone()).or_insert_with(|| {
                                    json!({
                                        "tag": tag,
                                        "type": "local",
                                        "format": "source",
                                        "path": cache_path.to_string_lossy().to_string()
                                    })
                                });
                                obj.insert("rule_set".to_string(), json!([tag]));
                            } else {
                                let redacted = redact_url_for_warning(payload);
                                ctx.warnings.push(format!(
                                    "Skipped {kind} '{redacted}': remote text rule-set is not synced locally yet; click Sync Rule-Sets to fetch and convert it"
                                ));
                                return RuleOutcome::Skip;
                            }
                        }
                    } else if ctx.rule_sets.contains_key(payload) {
                        obj.insert("rule_set".to_string(), json!([payload]));
                    } else {
                        ctx.warnings.push(format!(
                            "Skipped {kind} '{payload}': rule-set is neither a known tag nor a synced URL"
                        ));
                        return RuleOutcome::Skip;
                    }
                }
                other => {
                    ctx.warnings.push(format!(
                        "Skipped unsupported Shadowrocket rule type '{other}'"
                    ));
                    return RuleOutcome::Skip;
                }
            },
        }

        match ctx.resolve_policy(policy_raw) {
            PolicyTarget::Reject => {
                obj.insert("action".to_string(), Value::String("reject".to_string()));
            }
            PolicyTarget::Outbound(tag) => {
                obj.insert("outbound".to_string(), Value::String(tag));
            }
        }

        RuleOutcome::Rule(Value::Object(obj))
    }

    // ---------- DNS & Hosts Helpers ----------

    fn build_dns_block(
        general: &GeneralSettings,
        default_proxy: Option<&str>,
        rule_sets: &BTreeMap<String, Value>,
        hosts: &BTreeMap<String, Vec<String>>,
    ) -> Value {
        let mut remote_server = json!({
            "tag": "remote-dns",
            "type": "https",
            "server": "1.1.1.1"
        });
        if let Some(proxy) = default_proxy
            && proxy != "direct"
        {
            remote_server["detour"] = Value::String(proxy.to_string());
        }

        let mut servers = vec![
            remote_server,
            json!({
                "tag": "local-dns",
                "type": "udp",
                "server": general.local_dns_ip
            }),
        ];
        let mut dns_rules = Vec::new();

        if !hosts.is_empty() {
            let mut predefined = Map::new();
            let mut domains = Vec::with_capacity(hosts.len());
            for (domain, ips) in hosts {
                domains.push(Value::String(domain.clone()));
                predefined.insert(domain.clone(), json!(ips));
            }
            servers.push(json!({
                "tag": "hosts-dns",
                "type": "hosts",
                "predefined": Value::Object(predefined)
            }));
            dns_rules.push(json!({
                "domain": domains,
                "server": "hosts-dns"
            }));
        }

        if rule_sets.contains_key("geosite-cn") {
            dns_rules.push(json!({
                "rule_set": ["geosite-cn"],
                "server": "local-dns"
            }));
        }

        json!({
            "servers": servers,
            "rules": dns_rules,
            "final": "remote-dns",
            "strategy": if general.ipv6 { "prefer_ipv4" } else { "ipv4_only" }
        })
    }

    fn merge_hosts_into_dns(doc: &mut Value, hosts: &BTreeMap<String, Vec<String>>) {
        let Some(dns_obj) = doc.get_mut("dns").and_then(Value::as_object_mut) else {
            return;
        };
        let servers = dns_obj
            .entry("servers".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(servers_arr) = servers.as_array_mut() else {
            return;
        };

        let mut all_host_domains: BTreeSet<String> = hosts.keys().cloned().collect();
        if let Some(existing) = servers_arr
            .iter_mut()
            .find(|s| s.get("tag").and_then(Value::as_str) == Some("hosts-dns"))
        {
            if let Some(existing_obj) = existing.as_object_mut() {
                let predefined = existing_obj
                    .entry("predefined".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(map) = predefined.as_object_mut() {
                    for k in map.keys() {
                        all_host_domains.insert(k.clone());
                    }
                    for (domain, ips) in hosts {
                        map.insert(domain.clone(), json!(ips));
                    }
                }
            }
        } else {
            let mut predefined = Map::new();
            for (domain, ips) in hosts {
                predefined.insert(domain.clone(), json!(ips));
            }
            servers_arr.push(json!({
                "tag": "hosts-dns",
                "type": "hosts",
                "predefined": Value::Object(predefined)
            }));
        }

        let dns_rules = dns_obj
            .entry("rules".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = dns_rules.as_array_mut() {
            let domain_vals: Vec<Value> = all_host_domains.into_iter().map(Value::String).collect();
            if let Some(existing_rule) = arr
                .iter_mut()
                .find(|r| r.get("server").and_then(Value::as_str) == Some("hosts-dns"))
            {
                existing_rule["domain"] = Value::Array(domain_vals);
            } else {
                arr.insert(
                    0,
                    json!({
                        "domain": domain_vals,
                        "server": "hosts-dns"
                    }),
                );
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::diff_and_guard::verify_referential_integrity;
        use crate::shadowrocket::{
            convert_text_rule_set_to_singbox_source, extract_remote_text_rule_set_urls,
            looks_like_shadowrocket_conf, looks_like_shadowrocket_rules,
        };

        #[test]
        fn translates_full_shadowrocket_conf_and_passes_referential_integrity() {
            let conf = r#"
[General]
dns-server = 119.29.29.29, 223.5.5.5
ipv6 = false
loglevel = warning

[Proxy]
HK-1 = vless, hk.example.com, 443, username=11111111-2222-3333-4444-555555555555, tls=true, sni=cdn.example.com, pbk=PUBKEY123, sid=abcd, flow=xtls-rprx-vision-udp443
US-1 = hysteria2, us.example.com, 8443, password=secret, mport=10000-20000, sni=us.example.com
vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@jp.example.com:443?security=tls&sni=jp.example.com#JP-URI

[Proxy Group]
Proxy = select, Auto, HK-1, US-1, JP-URI, DIRECT
Auto = url-test, policy-regex-filter=^(HK|JP), url=http://www.gstatic.com/generate_204, interval=300, tolerance=50

[Rule]
DOMAIN-SUFFIX,openai.com,Proxy
OR,((DST-PORT,123),(DST-PORT,456)),DIRECT
GEOIP,CN,DIRECT
FINAL,Proxy

[Host]
nas.local = 192.168.1.50
"#;
            assert!(looks_like_shadowrocket_conf(conf));
            let (doc, report) = translate_shadowrocket_conf(conf).unwrap();
            assert_eq!(report.proxy_count, 3);
            assert_eq!(report.group_count, 2);
            assert!(verify_referential_integrity(&doc).is_ok());

            let obs = doc["outbounds"].as_array().unwrap();
            let hk = obs.iter().find(|o| o["tag"] == "HK-1").unwrap();
            assert_eq!(hk["flow"], "xtls-rprx-vision");
            assert_eq!(hk["tls"]["utls"]["fingerprint"], "chrome");
            assert_eq!(hk["tls"]["reality"]["public_key"], "PUBKEY123");

            let us = obs.iter().find(|o| o["tag"] == "US-1").unwrap();
            assert_eq!(us["server_ports"][0], "10000:20000");

            let auto_group = obs.iter().find(|o| o["tag"] == "Auto").unwrap();
            assert_eq!(auto_group["type"], "urltest");
            assert_eq!(auto_group["outbounds"], json!(["HK-1", "JP-URI"]));

            assert_eq!(doc["dns"]["strategy"], "ipv4_only");
            assert_eq!(doc["dns"]["servers"][1]["server"], "119.29.29.29");
            assert!(
                doc["dns"]["servers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["tag"] == "hosts-dns" && s["predefined"]["nas.local"][0] == "192.168.1.50")
            );
        }

        #[test]
        fn resolves_cached_remote_list_and_redacts_uncached_urls_in_warnings() {
            let dir = std::env::temp_dir().join(format!(
                "nodal-sr-test-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();

            let synced_url = "https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/OpenAI.list";
            let secret_url = "https://user:pass@private.example.com/secret-token-xyz/rules.list?token=supersecret";
            let rules_snippet = format!(
                "[Rule]\nRULE-SET,{synced_url},PROXY\nRULE-SET,{secret_url},PROXY\nFINAL,PROXY\n"
            );
            assert!(looks_like_shadowrocket_rules(&rules_snippet));

            let extracted = extract_remote_text_rule_set_urls(&rules_snippet);
            assert_eq!(extracted.len(), 2);

            let (source_json, count) = convert_text_rule_set_to_singbox_source(
                r#"
# OpenAI rule list
DOMAIN,chatgpt.com
DOMAIN-SUFFIX,openai.com
DOMAIN-REGEX,^foo\.bar$
DOMAIN-REGEX,(?!bad-lookahead)foo
IP-CIDR,23.98.142.176/32,no-resolve
.oaistatic.com
"#,
            )
            .unwrap();
            assert_eq!(count, 5);
            assert_eq!(source_json["version"], 3);
            let cache_file = dir.join(cached_rule_set_filename(synced_url));
            std::fs::write(cache_file, serde_json::to_string_pretty(&source_json).unwrap()).unwrap();

            let mut base_doc = json!({
                "dns": { "servers": [{ "tag": "local-dns", "type": "udp", "server": "223.5.5.5" }], "rules": [] },
                "outbounds": [
                    { "type": "selector", "tag": "MyNodes", "outbounds": ["direct"] },
                    { "type": "direct", "tag": "direct" }
                ],
                "route": {
                    "rules": [
                        { "action": "sniff" },
                        { "protocol": "dns", "action": "hijack-dns" },
                        { "ip_is_private": true, "outbound": "direct" },
                        { "clash_mode": "direct", "outbound": "direct" },
                        { "clash_mode": "global", "outbound": "MyNodes" },
                        { "domain": ["sub-default.example"], "outbound": "direct" }
                    ],
                    "final": "MyNodes"
                }
            });

            let mut injected = Vec::new();
            let origin = ProvenanceOrigin::GlobalOverride {
                layer_id: "ov-1".into(),
                name: "Synlence".into(),
            };
            let warnings = apply_shadowrocket_rules_override_with_cache(
                &mut base_doc,
                &rules_snippet,
                &origin,
                &mut injected,
                Some(&dir),
            )
            .unwrap();

            let expected_tag = rule_set_tag_for_url(synced_url);
            assert!(expected_tag.starts_with("sr-openai-"));
            assert_eq!(base_doc["route"]["rule_set"][0]["tag"], expected_tag);
            assert_eq!(base_doc["route"]["rule_set"][0]["type"], "local");
            assert_eq!(base_doc["route"]["rule_set"][0]["format"], "source");
            assert_eq!(base_doc["route"]["rules"][5]["rule_set"][0], expected_tag);
            assert_eq!(base_doc["route"]["rules"][5]["outbound"], "MyNodes");
            assert_eq!(base_doc["route"]["rules"][6]["domain"][0], "sub-default.example");

            assert_eq!(warnings.len(), 1);
            assert!(!warnings[0].contains("user:pass"));
            assert!(!warnings[0].contains("supersecret"));
            assert!(!warnings[0].contains("secret-token-xyz"));
            assert!(warnings[0].contains("https://private.example.com/.../rules.list"));

            assert!(verify_referential_integrity(&base_doc).is_ok());
            let _ = std::fs::remove_dir_all(dir);
        }

        #[test]
        fn shadowrocket_edge_cases_preamble_depth_regex_and_yaml_detection() {
            // 1. Indented YAML array `[Rule]` must NOT trigger Shadowrocket detection
            assert!(!looks_like_shadowrocket_conf("proxies: []\ntags:\n  [Rule]\n"));

            // 2. Deeply nested logical rules must return None safely without stack overflow
            let mut deep = "(DOMAIN,a.com)".to_string();
            for _ in 0..40 {
                deep = format!("(AND,({deep}))");
            }
            let deep_rule = format!("AND,{deep},DIRECT");
            let conf = format!(
                "[Proxy]\nHK = ss, 198.51.100.1, 8388, encrypt-method=aes-256-gcm, password=secret\n\
                 [Rule]\n\
                 DOMAIN-REGEX,^api-[0-9]{{1,3}}\\.example\\.com$,DIRECT,no-resolve\n\
                 {deep_rule}\n\
                 FINAL,PROXY\n"
            );
            let (doc_tr, report) = translate_shadowrocket_conf(&conf).unwrap();
            let rules = doc_tr["route"]["rules"].as_array().unwrap();
            // 3. DOMAIN-REGEX with `{1,3}` quantifier comma must be preserved intact (I28)
            assert!(
                rules.iter().any(|r| {
                    r["domain_regex"] == json!(["^api-[0-9]{1,3}\\.example\\.com$"])
                        && r["outbound"] == "direct"
                }),
                "expected intact DOMAIN-REGEX with quantifier comma, got {rules:?}"
            );
            assert!(report.warnings.iter().any(|w| w.contains("unsupported AND")));

            // 4. ShadowrocketRules override MUST land after clash_mode / ip_is_private / Tailscale
            //    even when block_ads_telemetry or app Block rules sit ahead of ip_is_private
            let mut doc = json!({
                "outbounds": [
                    { "type": "selector", "tag": "Proxy", "outbounds": ["direct"] },
                    { "type": "direct", "tag": "direct" }
                ],
                "route": {
                    "rules": [
                        { "action": "sniff" },
                        { "protocol": "dns", "action": "hijack-dns" },
                        { "domain_suffix": ["doubleclick.net"], "action": "reject" },
                        { "process_name": ["AdHelper"], "action": "reject" },
                        { "ip_is_private": true, "outbound": "direct" },
                        { "clash_mode": "direct", "outbound": "direct" },
                        { "ip_cidr": ["100.64.0.0/10"], "outbound": "direct" },
                        { "clash_mode": "global", "outbound": "Proxy" },
                        { "domain": ["sub.example"], "outbound": "direct" }
                    ],
                    "final": "Proxy"
                }
            });
            let mut injected = Vec::new();
            let origin = ProvenanceOrigin::GlobalOverride {
                layer_id: "ov-p0".into(),
                name: "SR".into(),
            };
            apply_shadowrocket_rules_override_with_cache(
                &mut doc,
                "DOMAIN,custom.example,PROXY\n",
                &origin,
                &mut injected,
                None,
            )
            .unwrap();
            let final_rules = doc["route"]["rules"].as_array().unwrap();
            let custom_idx = final_rules
                .iter()
                .position(|r| r["domain"] == json!(["custom.example"]))
                .unwrap();
            let global_idx = final_rules
                .iter()
                .position(|r| r["clash_mode"] == "global")
                .unwrap();
            let sub_idx = final_rules
                .iter()
                .position(|r| r["domain"] == json!(["sub.example"]))
                .unwrap();
            assert!(custom_idx > global_idx && custom_idx < sub_idx);

            // 5. Profile override applied after Global override takes precedence (consistent with `+rules`)
            let profile_origin = ProvenanceOrigin::ProfileOverride {
                layer_id: "ov-p1".into(),
                name: "SR-Profile".into(),
            };
            apply_shadowrocket_rules_override_with_cache(
                &mut doc,
                "DOMAIN,profile.example,DIRECT\nFINAL,DIRECT\n",
                &profile_origin,
                &mut injected,
                None,
            )
            .unwrap();
            let layered_rules = doc["route"]["rules"].as_array().unwrap();
            let prof_idx = layered_rules
                .iter()
                .position(|r| r["domain"] == json!(["profile.example"]))
                .unwrap();
            let glob_idx_after = layered_rules
                .iter()
                .position(|r| r["domain"] == json!(["custom.example"]))
                .unwrap();
            assert!(prof_idx > global_idx && prof_idx < glob_idx_after);
            assert_eq!(doc["route"]["final"], "direct");
        }
    }
}
