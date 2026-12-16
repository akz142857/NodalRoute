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
    if raw.as_bytes().contains(&0) || raw.contains('\u{fffd}') {
        return Err(invalid("Invalid text encoding"));
    }
    if raw.lines().take(MAX_LINES + 1).count() > MAX_LINES {
        return Err(invalid("Input exceeds 200000 lines"));
    }
    Ok(())
}

pub(crate) fn without_prefix<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    input
        .get(..prefix.len())?
        .eq_ignore_ascii_case(prefix)
        .then(|| &input[prefix.len()..])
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
    let input = without_prefix(input.trim(), "shadowrocket://add/").unwrap_or(input.trim());
    let data = without_prefix(input, "sub://")
        .ok_or_else(|| invalid("Expected sub://"))?
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    let decoded =
        crate::uri_parser::decode_base64_flexible(&crate::uri_parser::percent_decode(data))
            .ok_or_else(|| invalid("Invalid sub:// Base64"))?;
    if decoded.chars().any(char::is_control)
        || !decoded.trim().to_ascii_lowercase().starts_with("https://")
    {
        return Err(invalid("sub:// requires a public HTTPS subscription"));
    }
    let mut url = Url::parse(decoded.trim()).map_err(|_| invalid("Invalid sub:// URL"))?;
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
        let s = line.trim();
        if s.is_empty() || s.starts_with(['#', ';']) || s.starts_with("//") {
            continue;
        }
        if s.starts_with('[')
            && let Some((head, _)) = s.split_once(']')
            && head.len() < 100
        {
            match format!("{}]", head.to_ascii_lowercase()).as_str() {
                "[general]" | "[proxy]" | "[proxy group]" | "[proxy-group]" | "[host]"
                | "[hosts]" | "[rule]" | "[rules]" | "[mitm]" | "[script]" | "[url rewrite]" => {
                    return Err(invalid(
                        "Shadowrocket .conf is not supported. Use a subscription or node list.",
                    ));
                }
                _ => {}
            }
        }
        if s.starts_with("proxies:")
            || s.starts_with("proxy-groups:")
            || s.starts_with("proxy-providers:")
        {
            yaml = true
        }
        if yaml && !s.contains("://") {
            continue;
        }
        if s.starts_with("rules:")
            || s.starts_with("payload:")
            || s.split_once(',').is_some_and(|(k, _)| {
                k.bytes()
                    .all(|c| c.is_ascii_alphabetic() || c == b'-' || c.is_ascii_digit())
            })
        {
            rules = true
        }
        if s.split_once("://").is_some_and(|(k, _)| {
            k.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'+'))
        }) {
            uri = true
        }
    }
    if yaml && uri {
        return Err(invalid("Mixed input formats"));
    }
    if yaml {
        return Ok(SourceKind::ClashYaml);
    }
    if rules {
        return Err(invalid("Rule lists cannot be imported as subscriptions"));
    }
    if uri || crate::uri_parser::decode_base64_flexible(text).is_some_and(|d| d.contains("://")) {
        return Ok(SourceKind::UriList);
    }
    Err(invalid(
        "Unknown profile format. Use Clash YAML, sing-box JSON or node links.",
    ))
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

// Shared semantic checks, independent of the source syntax.
pub(crate) fn validate_node(ob: &mut Value) -> Result<bool, &'static str> {
    if ob["server_port"]
        .as_u64()
        .is_none_or(|p| p == 0 || p > 65535)
        || ob["server"].as_str().is_none_or(|s| s.trim().is_empty())
    {
        return Err("invalid host or port");
    }
    if matches!(
        ob["type"].as_str(),
        Some("trojan" | "hysteria2" | "shadowsocks")
    ) && ob["password"].as_str().is_none_or(str::is_empty)
    {
        return Err("missing password");
    }
    if ob["type"] == "vless"
        && ob
            .get("flow")
            .is_some_and(|f| f != "xtls-rprx-vision" || ob["tls"]["enabled"] != true)
    {
        return Err("invalid VLESS flow or TLS");
    }
    if ob.get("tls").is_none() {
        return Ok(false);
    }
    let tls = &mut ob["tls"];
    if let Some(fp) = tls.pointer("/utls/fingerprint").and_then(Value::as_str)
        && !matches!(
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
    {
        return Err("unsupported uTLS fingerprint");
    }
    if let Some(r) = tls.get("reality") {
        if tls["insecure"] == true {
            return Err("insecure conflicts with Reality");
        }
        let key = r["public_key"].as_str().unwrap_or_default();
        if base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key)
            .ok()
            .is_none_or(|v| v.len() != 32 || v.iter().all(|b| *b == 0))
        {
            return Err("invalid Reality public key");
        }
        if r.get("short_id").and_then(Value::as_str).is_some_and(|s| {
            s.len() > 16 || s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit())
        }) {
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
    let index: HashMap<_, _> = outbounds
        .iter()
        .enumerate()
        .filter_map(|(i, o)| Some((o["tag"].as_str()?, i)))
        .collect();
    if index.len() != outbounds.iter().filter(|o| o["tag"].is_string()).count() {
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
