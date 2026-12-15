use base64::Engine;
use core_model::{FailureStage, RouteError, RouteResult};
use serde_json::{Value, json};
use url::Url;

/// Parses a plain or Base64-encoded list of node URIs (`vless://`, `hy2://`, `hysteria2://`, `ss://`, `trojan://`, `socks5://`)
/// into a complete `sing-box` 1.13+ JSON skeleton.
pub fn parse_uri_subscription(raw: &str) -> RouteResult<(Value, Vec<String>)> {
    let decoded = maybe_decode_base64(raw);
    let mut outbounds = Vec::new();
    let mut tags = Vec::new();
    let mut warnings = Vec::new();

    for (idx, line) in decoded.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_single_uri(trimmed, idx + 1) {
            Ok(Some(ob)) => {
                if let Some(tag) = ob.get("tag").and_then(|v| v.as_str()) {
                    tags.push(tag.to_string());
                }
                outbounds.push(ob);
            }
            Ok(None) => {}
            Err(w) => warnings.push(w),
        }
    }

    if outbounds.is_empty() {
        return Err(RouteError::new(
            FailureStage::ParseSource,
            "No supported proxy nodes found in URI subscription",
        ));
    }

    let mut all_outbounds = vec![json!({
        "type": "selector",
        "tag": "Proxy",
        "outbounds": tags
    })];
    all_outbounds.extend(outbounds);
    all_outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let doc = json!({
        "log": { "level": "info", "timestamp": true },
        "dns": {
            "servers": [
                { "tag": "remote-dns", "type": "https", "server": "1.1.1.1", "detour": "Proxy" },
                { "tag": "local-dns", "type": "udp", "server": "223.5.5.5" }
            ],
            "final": "remote-dns",
            "strategy": "prefer_ipv4"
        },
        "inbounds": [
            { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890 }
        ],
        "outbounds": all_outbounds,
        "route": {
            "rules": [
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" },
                { "ip_is_private": true, "outbound": "direct" }
            ],
            "final": "Proxy",
            "auto_detect_interface": true,
            "default_domain_resolver": "local-dns"
        },
        "experimental": {
            "clash_api": { "external_controller": "127.0.0.1:9090", "default_mode": "rule" },
            "cache_file": { "enabled": true, "store_rdrc": true }
        }
    });

    Ok((doc, warnings))
}

fn maybe_decode_base64(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        return trimmed.to_string();
    }
    let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&clean) {
        if let Ok(s) = String::from_utf8(bytes) {
            return s;
        }
    }
    if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&clean) {
        if let Ok(s) = String::from_utf8(bytes) {
            return s;
        }
    }
    trimmed.to_string()
}

fn parse_single_uri(uri_str: &str, index: usize) -> Result<Option<Value>, String> {
    let url = Url::parse(uri_str).map_err(|e| format!("Line {index}: invalid URI ({e})"))?;
    let scheme = url.scheme().to_lowercase();
    let host = url
        .host_str()
        .ok_or_else(|| format!("Line {index}: missing host"))?
        .to_string();
    let port = url
        .port()
        .ok_or_else(|| format!("Line {index}: missing port"))?;
    let tag = if url.fragment().is_some_and(|f| !f.is_empty()) {
        url_decode(url.fragment().unwrap())
    } else {
        format!("{scheme}-{host}-{port}-{index}")
    };

    let query: std::collections::HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    match scheme.as_str() {
        "vless" => {
            let uuid = url.username().to_string();
            let mut ob = json!({
                "type": "vless",
                "tag": tag,
                "server": host,
                "server_port": port,
                "uuid": uuid
            });
            if let Some(flow) = query.get("flow").filter(|v| !v.is_empty()) {
                ob["flow"] = Value::String(flow.clone());
            }
            let sec = query.get("security").map(|s| s.as_str()).unwrap_or("");
            if sec == "tls" || sec == "reality" {
                let mut tls = json!({ "enabled": true });
                if let Some(sni) = query.get("sni").filter(|v| !v.is_empty()) {
                    tls["server_name"] = Value::String(sni.clone());
                }
                if let Some(fp) = query.get("fp").filter(|v| !v.is_empty()) {
                    tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
                }
                if sec == "reality" {
                    if let Some(pbk) = query.get("pbk") {
                        let mut r = json!({ "enabled": true, "public_key": pbk });
                        if let Some(sid) = query.get("sid") {
                            r["short_id"] = Value::String(sid.clone());
                        }
                        tls["reality"] = r;
                    }
                }
                ob["tls"] = tls;
            }
            Ok(Some(ob))
        }
        "hy2" | "hysteria2" => {
            let password = url_decode(url.username());
            let mut ob = json!({
                "type": "hysteria2",
                "tag": tag,
                "server": host,
                "server_port": port,
                "password": password,
                "tls": { "enabled": true }
            });
            if let Some(sni) = query.get("sni").filter(|v| !v.is_empty()) {
                ob["tls"]["server_name"] = Value::String(sni.clone());
            }
            if query.get("insecure").map(|v| v.as_str()) == Some("1") {
                ob["tls"]["insecure"] = Value::Bool(true);
            }
            Ok(Some(ob))
        }
        "trojan" => {
            let password = url_decode(url.username());
            let mut ob = json!({
                "type": "trojan",
                "tag": tag,
                "server": host,
                "server_port": port,
                "password": password,
                "tls": { "enabled": true }
            });
            if let Some(sni) = query.get("sni").filter(|v| !v.is_empty()) {
                ob["tls"]["server_name"] = Value::String(sni.clone());
            }
            Ok(Some(ob))
        }
        "socks" | "socks5" => Ok(Some(json!({
            "type": "socks",
            "tag": tag,
            "server": host,
            "server_port": port
        }))),
        other => Err(format!("Line {index}: unsupported URI scheme '{other}'")),
    }
}

fn url_decode(input: &str) -> String {
    url::form_urlencoded::parse(input.as_bytes())
        .map(|(k, v)| {
            if v.is_empty() {
                k.into_owned()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}
