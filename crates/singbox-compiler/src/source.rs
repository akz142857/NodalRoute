//! Offline input recognition shared by CLI, import, backup and refresh.
use base64::Engine;
use core_model::{FailureStage, RouteError, RouteResult, SourceKind};
use serde_json::Value;
use url::Url;

pub const MAX_INPUT: usize = 16 * 1024 * 1024;
pub const MAX_LINES: usize = 200_000;
pub const MAX_ISSUES: usize = 64;
pub(crate) fn invalid(reason: impl Into<String>) -> RouteError {
    RouteError::new(FailureStage::ParseSource, reason)
}

pub fn check_size(raw: &str) -> RouteResult<()> {
    if raw.len() > MAX_INPUT {
        return Err(invalid("Input exceeds 16 MiB"));
    }
    if raw.trim().is_empty() {
        return Err(invalid("Empty input"));
    }
    let bytes = raw.as_bytes();
    let mut lines = 1usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return Err(invalid("Invalid text encoding"));
        }
        if b == b'\n' {
            if i + 1 < bytes.len() {
                lines += 1;
                if lines > MAX_LINES {
                    return Err(invalid("Input exceeds 200000 lines"));
                }
            }
        } else if b == 0xEF
            && i + 2 < bytes.len()
            && bytes[i + 1] == 0xBF
            && bytes[i + 2] == 0xBD
        {
            return Err(invalid("Invalid text encoding"));
        }
        i += 1;
    }
    Ok(())
}

/// ASCII case-insensitive prefix strip that is safe across arbitrary UTF-8 boundaries (I54).
pub fn without_prefix<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let n = prefix.len();
    input
        .as_bytes()
        .get(..n)?
        .eq_ignore_ascii_case(prefix.as_bytes())
        .then(|| &input[n..])
}

pub fn is_http_url(input: &str) -> bool {
    !input.contains(['\r', '\n'])
        && (without_prefix(input, "http://").is_some()
            || without_prefix(input, "https://").is_some())
}

pub fn is_wrapped(input: &str) -> bool {
    let input = input.trim();
    without_prefix(input, "sub://").is_some()
        || without_prefix(input, "shadowrocket://add/sub://").is_some()
}

// Based on the sub:// decoder and flexible base64 input handling from
// NodalRoute #8 (Old Ma). Persist only the canonical, remark-free wrapper.
pub fn unwrap_subscription(input: &str) -> RouteResult<(String, Url)> {
    if input.len() > 65536 || input.contains(['\r', '\n']) {
        return Err(invalid("Invalid subscription URL length"));
    }
    let trimmed = input.trim();
    let input = without_prefix(trimmed, "shadowrocket://add/").unwrap_or(trimmed);
    let data = without_prefix(input, "sub://")
        .ok_or_else(|| invalid("Expected sub://"))?
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    let decoded_data = crate::uri_parser::percent_decode_cow(data);
    let decoded = crate::uri_parser::decode_base64_flexible(&decoded_data)
        .ok_or_else(|| invalid("Invalid sub:// Base64"))?;
    let inner = decoded.trim();
    if decoded.chars().any(char::is_control) || without_prefix(inner, "https://").is_none() {
        return Err(invalid("sub:// requires a public HTTPS subscription"));
    }
    let mut url = Url::parse(inner).map_err(|_| invalid("Invalid sub:// URL"))?;
    if !url.has_host() || !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("sub:// URL cannot contain credentials"));
    }
    url.set_fragment(None);
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(url.as_str());
    if encoded.len() + 6 > 65536 {
        return Err(invalid("Invalid subscription URL length"));
    }
    Ok((format!("sub://{encoded}"), url))
}

#[inline]
fn is_conf_section(head: &str) -> bool {
    const SECTIONS: &[&str] = &[
        "general",
        "proxy",
        "proxy group",
        "proxy-group",
        "host",
        "hosts",
        "rule",
        "rules",
        "mitm",
        "script",
        "url rewrite",
    ];
    SECTIONS.iter().any(|s| head.eq_ignore_ascii_case(s))
}

#[inline]
fn has_uri_scheme(s: &str) -> bool {
    if without_prefix(s, r"vless\://").is_some() {
        return true;
    }
    let Some((scheme, _)) = s.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'+'))
}

#[inline]
fn is_rule_line(s: &str) -> bool {
    s.starts_with("rules:")
        || s.starts_with("payload:")
        || s.split_once(',').is_some_and(|(k, _)| {
            !k.is_empty()
                && k.bytes()
                    .all(|c| c.is_ascii_alphabetic() || c == b'-' || c.is_ascii_digit())
        })
}

/// Fast Base64 URI-list sniff without allocating/decoding 16 MiB twice.
fn looks_like_base64_uri_list(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut non_ws = 0usize;
    let mut sample = [0u8; 512];
    let mut sample_len = 0usize;
    for &b in bytes {
        if b.is_ascii_whitespace() {
            continue;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')) {
            return false;
        }
        non_ws += 1;
        if sample_len < sample.len() {
            sample[sample_len] = b;
            sample_len += 1;
        }
    }
    if non_ws < 4 {
        return false;
    }
    if non_ws <= sample.len() {
        let s = std::str::from_utf8(&sample[..sample_len]).unwrap_or("");
        return crate::uri_parser::decode_base64_flexible(s).is_some_and(|d| d.contains("://"));
    }
    // Decode only the aligned 512-byte prefix (384 decoded bytes) first.
    let prefix_len = sample_len & !3;
    let prefix = std::str::from_utf8(&sample[..prefix_len]).unwrap_or("");
    if let Some(decoded) = crate::uri_parser::decode_base64_flexible(prefix) {
        if decoded.contains("://") {
            return true;
        }
        // Leading comments/metadata before first URI: fall back to full decode.
        if decoded.lines().all(|l| {
            let t = l.trim();
            t.is_empty()
                || t.starts_with(['#', ';'])
                || t.starts_with("//")
                || without_prefix(t, "status=").is_some()
                || without_prefix(t, "remarks=").is_some()
                || without_prefix(t, "max=").is_some()
        }) {
            return crate::uri_parser::decode_base64_flexible(text)
                .is_some_and(|d| d.contains("://"));
        }
    }
    false
}

pub fn detect_source_kind(raw: &str) -> RouteResult<SourceKind> {
    check_size(raw)?;
    let text = raw.trim().trim_start_matches('\u{feff}').trim();
    if text.starts_with('{') {
        return Ok(SourceKind::SingBoxJson);
    }
    let mut yaml = false;
    let mut uri = false;
    let mut rules = false;
    for line in text.lines() {
        let indented = line.starts_with([' ', '\t']);
        let s = line.trim();
        if s.is_empty() || s.starts_with(['#', ';']) || s.starts_with("//") {
            continue;
        }
        if !indented
            && let Some(rest) = s.strip_prefix('[')
            && let Some((head, _)) = rest.split_once(']')
            && head.len() < 32
            && is_conf_section(head.trim())
        {
            return Err(invalid(
                "Shadowrocket .conf is not supported. Use a subscription or node list.",
            ));
        }
        if !yaml
            && !indented
            && (s.starts_with("proxies:")
                || s.starts_with("proxy-groups:")
                || s.starts_with("proxy-providers:"))
        {
            yaml = true;
            if uri {
                return Err(invalid("Mixed input formats"));
            }
            continue;
        }
        // Inside a YAML document, indented lines (such as `url: https://...` or
        // `- https://1.1.1.1/dns-query`) are YAML values, never standalone URI lines (I54).
        if yaml {
            if !indented && has_uri_scheme(s) {
                return Err(invalid("Mixed input formats"));
            }
            continue;
        }
        if has_uri_scheme(s) {
            uri = true;
            continue;
        }
        if !rules && is_rule_line(s) {
            rules = true;
        }
    }
    if yaml {
        return Ok(SourceKind::ClashYaml);
    }
    if rules {
        return Err(invalid("Rule lists cannot be imported as subscriptions"));
    }
    if uri || looks_like_base64_uri_list(text) {
        return Ok(SourceKind::UriList);
    }
    Err(invalid(
        "Unknown profile format. Use Clash YAML, sing-box JSON or node links.",
    ))
}

/// Deliberately invalid as a PEM trust store until the orchestrator has
/// authenticated the peer's DER. Offline compilation must never emit a
/// usable unpinned outbound, even when handed to an older sing-box.
pub const PIN_PREFIX: &str = "nodalroute-cert-sha256:";

pub(crate) fn certificate_pin(
    value: &str,
    allow_ca: bool,
    pin_only: bool,
) -> Result<String, &'static str> {
    let text = value.trim();
    let bad = "invalid certificate SHA-256 fingerprint";
    if text.len() != 64 && !(text.len() == 95 && text.split(':').all(|v| v.len() == 2)) {
        return Err(bad);
    }
    let hex = text.replace(':', "");
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad);
    }
    let mode = match (allow_ca, pin_only) {
        (true, true) => "clash-spki",
        (true, false) => "clash",
        (false, true) => "leaf-spki",
        (false, false) => "leaf",
    };
    Ok(format!("{PIN_PREFIX}{mode}:{}", hex.to_ascii_lowercase()))
}

pub fn pending_pin(ob: &Value) -> Option<&str> {
    ob.get("tls")?
        .get("certificate")?
        .as_str()?
        .strip_prefix(PIN_PREFIX)
}

// Only allocate this snapshot when an override could modify a translated node.
// Chain settings are applied first. The final graph check rejects duplicate tags.
pub(crate) fn tls_policy(
    doc: &Value,
    kind: SourceKind,
) -> std::collections::BTreeMap<String, Value> {
    doc["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|ob| {
            let tag = ob["tag"].as_str().unwrap_or_default();
            if pending_pin(ob).is_some() {
                Some((tag.to_owned(), ob.clone()))
            } else if kind != SourceKind::SingBoxJson && ob["type"] == "anytls" {
                Some((tag.to_owned(), ob["tls"].clone()))
            } else {
                None
            }
        })
        .collect()
}

pub fn proxy_count(doc: &Value) -> usize {
    doc["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|ob| {
            ob["type"].as_str().is_some_and(|ty| {
                !matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest")
            })
        })
        .count()
}

pub(crate) fn is_valid_utls_fingerprint(fp: &str) -> bool {
    matches!(
        fp,
        "chrome"
            | "firefox"
            | "edge"
            | "safari"
            | "ios"
            | "android"
            | "360"
            | "qq"
            | "random"
            | "randomized"
    )
}

pub(crate) fn is_valid_reality_public_key(key: &str) -> bool {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(key)
        .ok()
        .is_some_and(|v| v.len() == 32 && v.iter().any(|&b| b != 0))
}

pub(crate) fn is_valid_reality_short_id(sid: &str) -> bool {
    sid.len() <= 16 && sid.len().is_multiple_of(2) && sid.bytes().all(|b| b.is_ascii_hexdigit())
}

// Shared semantic checks, independent of the source syntax.
pub(crate) fn validate_node(ob: &mut Value) -> Result<bool, &'static str> {
    if ob["server_port"]
        .as_u64()
        .is_none_or(|p| p == 0 || p > 65535)
        || ob["server"].as_str().is_none_or(|s| s.trim().is_empty())
    {
        return Err("invalid host or port");
    }
    match ob["type"].as_str() {
        Some("trojan" | "hysteria2" | "anytls" | "shadowsocks") => {
            if ob["password"].as_str().is_none_or(str::is_empty) {
                return Err("missing password");
            }
            if ob["type"] == "shadowsocks" && ob["method"].as_str().is_none_or(str::is_empty) {
                return Err("missing cipher");
            }
        }
        Some("vless" | "vmess" | "tuic") if ob["uuid"].as_str().is_none_or(str::is_empty) => {
            return Err("missing uuid");
        }
        _ => {}
    }
    if ob["type"] == "vless"
        && ob
            .get("flow")
            .is_some_and(|f| f != "xtls-rprx-vision" || ob["tls"]["enabled"] != true)
    {
        return Err("invalid VLESS flow or TLS");
    }
    let Some(tls) = ob.get_mut("tls") else {
        return Ok(false);
    };
    if let Some(fp) = tls.pointer("/utls/fingerprint").and_then(Value::as_str)
        && !is_valid_utls_fingerprint(fp)
    {
        return Err("unsupported uTLS fingerprint");
    }
    if let Some(r) = tls.get("reality")
        && r["enabled"] != false
    {
        if tls["enabled"] != true || tls["insecure"] == true {
            return Err("insecure conflicts with Reality");
        }
        let key = r["public_key"].as_str().unwrap_or_default();
        if !is_valid_reality_public_key(key) {
            return Err("invalid Reality public key");
        }
        if r.get("short_id")
            .and_then(Value::as_str)
            .is_some_and(|s| !is_valid_reality_short_id(s))
        {
            return Err("invalid Reality short ID");
        }
        if tls.get("utls").is_none() {
            tls["utls"] = serde_json::json!({"enabled":true,"fingerprint":"chrome"});
            return Ok(true);
        }
    }
    Ok(false)
}

// A selector may reach its own upstream via another group. Validate both
// edge types together, iteratively, so deeply nested input cannot overflow.
pub fn validate_graph(outbounds: &[Value]) -> RouteResult<()> {
    use std::collections::HashMap;
    let mut index = HashMap::with_capacity(outbounds.len());
    let mut tagged = 0usize;
    for (i, o) in outbounds.iter().enumerate() {
        if let Some(tag) = o["tag"].as_str() {
            tagged += 1;
            index.insert(tag, i);
        }
    }
    if index.len() != tagged {
        return Err(invalid("Duplicate outbound tag"));
    }
    let mut edges = vec![Vec::new(); outbounds.len()];
    let mut degree = vec![0usize; outbounds.len()];
    for (i, ob) in outbounds.iter().enumerate() {
        let members = ob["outbounds"].as_array();
        if matches!(ob["type"].as_str(), Some("selector" | "urltest"))
            && members.is_none_or(Vec::is_empty)
        {
            return Err(invalid("Empty outbound group"));
        }
        for node in members.into_iter().flatten().chain(ob.get("detour")) {
            let j = *node.as_str().and_then(|n| index.get(n)).ok_or_else(|| {
                invalid(format!(
                    "Outbound {}: missing group member or detour",
                    i + 1
                ))
            })?;
            edges[i].push(j);
            degree[j] += 1;
        }
    }
    let mut stack: Vec<_> = degree
        .iter()
        .enumerate()
        .filter_map(|(i, n)| (*n == 0).then_some(i))
        .collect();
    let mut seen = 0;
    while let Some(i) = stack.pop() {
        seen += 1;
        for &j in &edges[i] {
            degree[j] -= 1;
            if degree[j] == 0 {
                stack.push(j)
            }
        }
    }
    if seen < outbounds.len() {
        return Err(invalid("Cyclic group or dialer-proxy detour"));
    }
    Ok(())
}
