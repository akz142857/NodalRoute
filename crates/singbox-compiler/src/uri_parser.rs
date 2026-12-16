use std::collections::{HashMap, HashSet};

use base64::Engine;
use core_model::{FailureStage, RouteError, RouteResult};
use serde_json::{Value, json};
use url::Url;

/// Parses a plain or Base64-encoded list of node URIs
/// (`vless://`, `vmess://`, `hy2://`, `hysteria2://`, `ss://`, `trojan://`, `tuic://`, `socks5://`)
/// into a complete `sing-box` 1.13+ JSON skeleton with deduplicated outbound tags (Invariant I1).
pub fn parse_uri_subscription(raw: &str) -> RouteResult<(Value, Vec<String>)> {
    let decoded = maybe_decode_base64(raw);
    let mut outbounds = Vec::new();
    let mut tags = Vec::new();
    let mut used_tags = HashSet::new();
    let mut tag_counts: HashMap<String, usize> = HashMap::new();
    let mut warnings = Vec::new();

    for (idx, line) in decoded.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_single_uri(trimmed, idx + 1) {
            Ok(Some(mut ob)) => {
                if let Some(raw_tag) = ob
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                {
                    let base = if raw_tag.eq_ignore_ascii_case("Proxy")
                        || raw_tag.eq_ignore_ascii_case("direct")
                    {
                        format!("{raw_tag}-node")
                    } else {
                        raw_tag
                    };
                    let count = tag_counts.entry(base.clone()).or_insert(0);
                    let unique = loop {
                        *count += 1;
                        let name = if *count == 1 {
                            base.clone()
                        } else {
                            format!("{base} #{count}")
                        };
                        if used_tags.insert(name.clone()) {
                            break name;
                        }
                    };
                    if unique != base {
                        warnings.push(format!(
                            "Duplicate URI node tag renamed to '{unique}' to preserve uniqueness"
                        ));
                    }
                    ob["tag"] = Value::String(unique.clone());
                    tags.push(unique);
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
            "cache_file": { "enabled": true }
        }
    });

    Ok((doc, warnings))
}

fn maybe_decode_base64(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        return trimmed.to_string();
    }
    decode_base64_flexible(trimmed).unwrap_or_else(|| trimmed.to_string())
}

fn decode_base64_flexible(input: &str) -> Option<String> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return None;
    }
    let engines = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for eng in engines {
        if let Ok(bytes) = eng.decode(&clean)
            && let Ok(s) = String::from_utf8(bytes)
        {
            return Some(s);
        }
    }
    None
}

fn parse_single_uri(uri_str: &str, index: usize) -> Result<Option<Value>, String> {
    let lower = uri_str.to_ascii_lowercase();
    if lower.starts_with("vmess://") {
        return parse_vmess_uri(&uri_str["vmess://".len()..], index).map(Some);
    }
    if lower.starts_with("ss://") {
        return parse_ss_uri(&uri_str["ss://".len()..], index).map(Some);
    }

    let url = Url::parse(uri_str).map_err(|e| format!("Line {index}: invalid URI ({e})"))?;
    let scheme = url.scheme().to_lowercase();
    let host = url
        .host_str()
        .ok_or_else(|| format!("Line {index}: missing host"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url
        .port()
        .ok_or_else(|| format!("Line {index}: missing port"))?;
    let tag = if let Some(frag) = url.fragment().filter(|f| !f.is_empty()) {
        percent_decode(frag)
    } else {
        format!("{scheme}-{host}-{port}-{index}")
    };

    let query: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    match scheme.as_str() {
        "vless" => {
            let uuid = percent_decode(url.username());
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
                if query_is_true(&query, "insecure") || query_is_true(&query, "allowInsecure") {
                    tls["insecure"] = Value::Bool(true);
                }
                if let Some(fp) = query.get("fp").filter(|v| !v.is_empty()) {
                    tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
                }
                if sec == "reality"
                    && let Some(pbk) = query.get("pbk").filter(|v| !v.is_empty())
                {
                    let mut r = json!({ "enabled": true, "public_key": pbk });
                    if let Some(sid) = query.get("sid").filter(|v| !v.is_empty()) {
                        r["short_id"] = Value::String(sid.clone());
                    }
                    tls["reality"] = r;
                }
                ob["tls"] = tls;
            }
            if let Some(tr) = build_uri_transport(&query) {
                ob["transport"] = tr;
            }
            Ok(Some(ob))
        }
        "hy2" | "hysteria2" => {
            let password = match url.password() {
                Some(pw) => format!("{}:{}", percent_decode(url.username()), percent_decode(pw)),
                None => percent_decode(url.username()),
            };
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
            if query_is_true(&query, "insecure")
                || query_is_true(&query, "allowInsecure")
                || query.get("pinSHA256").is_some_and(|v| !v.trim().is_empty())
            {
                ob["tls"]["insecure"] = Value::Bool(true);
            }
            if let Some(obfs) = query.get("obfs").filter(|v| !v.is_empty()) {
                let mut o = json!({ "type": obfs });
                if let Some(pw) = query.get("obfs-password").filter(|v| !v.is_empty()) {
                    o["password"] = Value::String(pw.clone());
                }
                ob["obfs"] = o;
            }
            Ok(Some(ob))
        }
        "trojan" => {
            let password = match url.password() {
                Some(pw) => format!("{}:{}", percent_decode(url.username()), percent_decode(pw)),
                None => percent_decode(url.username()),
            };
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
            if query_is_true(&query, "insecure") || query_is_true(&query, "allowInsecure") {
                ob["tls"]["insecure"] = Value::Bool(true);
            }
            if let Some(tr) = build_uri_transport(&query) {
                ob["transport"] = tr;
            }
            Ok(Some(ob))
        }
        "tuic" => {
            let uuid = percent_decode(url.username());
            let password = url.password().map(percent_decode).unwrap_or_default();
            let cc = query
                .get("congestion_control")
                .cloned()
                .unwrap_or_else(|| "bbr".to_string());
            let mut ob = json!({
                "type": "tuic",
                "tag": tag,
                "server": host,
                "server_port": port,
                "uuid": uuid,
                "password": password,
                "congestion_control": cc,
                "tls": { "enabled": true }
            });
            if let Some(sni) = query.get("sni").filter(|v| !v.is_empty()) {
                ob["tls"]["server_name"] = Value::String(sni.clone());
            }
            if query_is_true(&query, "allow_insecure") || query_is_true(&query, "insecure") {
                ob["tls"]["insecure"] = Value::Bool(true);
            }
            Ok(Some(ob))
        }
        "socks" | "socks5" => {
            let mut ob = json!({
                "type": "socks",
                "tag": tag,
                "server": host,
                "server_port": port
            });
            if !url.username().is_empty() {
                ob["username"] = Value::String(percent_decode(url.username()));
            }
            if let Some(pw) = url.password() {
                ob["password"] = Value::String(percent_decode(pw));
            }
            Ok(Some(ob))
        }
        other => Err(format!("Line {index}: unsupported URI scheme '{other}'")),
    }
}

fn parse_ss_uri(rest: &str, index: usize) -> Result<Value, String> {
    let (without_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(percent_decode(b))),
        None => (rest, None),
    };
    let (main_part, _query) = without_frag.split_once('?').unwrap_or((without_frag, ""));

    let (method, password, host, port) =
        if let Some((userinfo, hostport)) = main_part.rsplit_once('@') {
            let decoded_user = if userinfo.contains(':') {
                percent_decode(userinfo)
            } else {
                decode_base64_flexible(userinfo)
                    .ok_or_else(|| format!("Line {index}: invalid base64 userinfo in ss://"))?
            };
            let (m, pw) = decoded_user
                .split_once(':')
                .ok_or_else(|| format!("Line {index}: ss:// userinfo missing method:password"))?;
            let (h, p) = split_host_port(hostport)
                .ok_or_else(|| format!("Line {index}: invalid ss:// host:port"))?;
            (m.to_string(), pw.to_string(), h, p)
        } else {
            // Legacy format: ss://BASE64(method:password@host:port)
            let decoded = decode_base64_flexible(main_part)
                .ok_or_else(|| format!("Line {index}: invalid legacy base64 ss:// URI"))?;
            let (userinfo, hostport) = decoded
                .rsplit_once('@')
                .ok_or_else(|| format!("Line {index}: legacy ss:// missing '@'"))?;
            let (m, pw) = userinfo
                .split_once(':')
                .ok_or_else(|| format!("Line {index}: legacy ss:// missing method:password"))?;
            let (h, p) = split_host_port(hostport)
                .ok_or_else(|| format!("Line {index}: invalid legacy ss:// host:port"))?;
            (m.to_string(), pw.to_string(), h, p)
        };

    let tag = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("ss-{host}-{port}-{index}"));

    Ok(json!({
        "type": "shadowsocks",
        "tag": tag,
        "server": host,
        "server_port": port,
        "method": method,
        "password": password
    }))
}

fn parse_vmess_uri(rest: &str, index: usize) -> Result<Value, String> {
    let payload = rest.split_once('#').map_or(rest, |(a, _)| a);
    let decoded = decode_base64_flexible(payload)
        .ok_or_else(|| format!("Line {index}: invalid base64 vmess:// payload"))?;
    let v: Value = serde_json::from_str(&decoded)
        .map_err(|e| format!("Line {index}: invalid vmess:// JSON ({e})"))?;

    let host = v
        .get("add")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Line {index}: vmess:// missing 'add'"))?;
    let port = v
        .get("port")
        .and_then(|x| {
            x.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| x.as_str().and_then(|s| s.parse::<u16>().ok()))
        })
        .ok_or_else(|| format!("Line {index}: vmess:// missing valid 'port'"))?;
    let uuid = v
        .get("id")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Line {index}: vmess:// missing 'id'"))?;
    let aid = v
        .get("aid")
        .and_then(|x| {
            x.as_u64()
                .or_else(|| x.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .unwrap_or(0);
    let security = v
        .get("scy")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    let tag = v
        .get("ps")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("vmess-{host}-{port}-{index}"));

    let mut ob = json!({
        "type": "vmess",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": security,
        "alter_id": aid
    });

    if v.get("tls").and_then(|x| x.as_str()) == Some("tls") {
        let mut tls = json!({ "enabled": true });
        if let Some(sni) = v
            .get("sni")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                v.get("host")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
            })
        {
            tls["server_name"] = Value::String(sni.to_string());
        }
        ob["tls"] = tls;
    }

    if let Some(net) = v.get("net").and_then(|x| x.as_str()) {
        match net.to_lowercase().as_str() {
            "ws" => {
                let mut ws = json!({ "type": "ws" });
                if let Some(path) = v
                    .get("path")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                {
                    ws["path"] = Value::String(path.to_string());
                }
                if let Some(h) = v
                    .get("host")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                {
                    ws["headers"] = json!({ "Host": h });
                }
                ob["transport"] = ws;
            }
            "grpc" => {
                let mut grpc = json!({ "type": "grpc" });
                if let Some(path) = v
                    .get("path")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                {
                    grpc["service_name"] = Value::String(path.to_string());
                }
                ob["transport"] = grpc;
            }
            _ => {}
        }
    }

    Ok(ob)
}

fn build_uri_transport(query: &HashMap<String, String>) -> Option<Value> {
    let t = query.get("type")?.to_lowercase();
    match t.as_str() {
        "ws" => {
            let mut ws = json!({ "type": "ws" });
            if let Some(path) = query.get("path").filter(|v| !v.is_empty()) {
                ws["path"] = Value::String(path.clone());
            }
            if let Some(host) = query.get("host").filter(|v| !v.is_empty()) {
                ws["headers"] = json!({ "Host": host });
            }
            Some(ws)
        }
        "grpc" => {
            let mut grpc = json!({ "type": "grpc" });
            if let Some(svc) = query.get("serviceName").filter(|v| !v.is_empty()) {
                grpc["service_name"] = Value::String(svc.clone());
            }
            Some(grpc)
        }
        "httpupgrade" => {
            let mut hu = json!({ "type": "httpupgrade" });
            if let Some(path) = query.get("path").filter(|v| !v.is_empty()) {
                hu["path"] = Value::String(path.clone());
            }
            if let Some(host) = query.get("host").filter(|v| !v.is_empty()) {
                hu["host"] = Value::String(host.clone());
            }
            Some(hu)
        }
        _ => None,
    }
}

fn query_is_true(query: &HashMap<String, String>, key: &str) -> bool {
    query
        .get(key)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn split_host_port(hostport: &str) -> Option<(String, u16)> {
    let trimmed = hostport.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((h.to_string(), p.parse::<u16>().ok()?));
    }
    let (h, p) = trimmed.rsplit_once(':')?;
    if h.is_empty() {
        return None;
    }
    Some((h.to_string(), p.parse::<u16>().ok()?))
}

/// Strict RFC 3986 percent-decoding that preserves literal `+` characters.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_numbered_names_cannot_collide_with_generated_suffixes() {
        let raw = ["A", "A%20%232", "A", "A%20%233"]
            .map(|name| format!("socks5://127.0.0.1:8000#{name}"))
            .join("\n");
        let (doc, _) = parse_uri_subscription(&raw).unwrap();
        crate::diff_and_guard::verify_referential_integrity(&doc).unwrap();
        assert_eq!(
            doc["outbounds"][0]["outbounds"].as_array().unwrap().len(),
            4
        );
    }
}
