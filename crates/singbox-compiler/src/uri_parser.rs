use std::collections::{HashMap, HashSet};

use crate::source::{self, MAX_ISSUES, invalid};
use base64::Engine;
use core_model::RouteResult;
use serde_json::{Value, json};
use url::Url;

/// Parses a plain or Base64-encoded list of node URIs
/// (`vless://`, `vmess://`, `hy2://`, `hysteria2://`, `ss://`, `trojan://`, `tuic://`, `socks5://`)
/// into a complete `sing-box` 1.13+ JSON skeleton with deduplicated outbound tags (Invariant I1).
pub fn parse_uri_subscription(raw: &str) -> RouteResult<(Value, Vec<String>)> {
    let review = scan(raw, false)?;
    if review.blocked + review.unsupported > 0 {
        return Err(invalid(review.issues.join(" · ")));
    }
    let outbounds = review.outbounds;
    let tags: Vec<_> = outbounds.iter().map(|ob| ob["tag"].clone()).collect();
    let warnings = review.warnings;
    let mut all_outbounds = vec![json!({
        "type": "selector",
        "tag": "Proxy",
        "outbounds": tags
    })];
    all_outbounds.extend(outbounds);
    all_outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let mut doc = json!({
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

    doc["outbounds"] = Value::Array(all_outbounds);
    Ok((doc, warnings))
}

/// Clean text is private. Only counts and bounded diagnostics may cross IPC.
#[derive(Default)]
pub struct UriReview {
    pub clean: String,
    pub blocked: usize,
    pub unsupported: usize,
    pub issues: Vec<String>,
    pub warnings: Vec<String>,
    outbounds: Vec<Value>,
}

pub fn review_uri_list(raw: &str) -> RouteResult<UriReview> {
    scan(raw, true)
}

fn scan(raw: &str, keep_text: bool) -> RouteResult<UriReview> {
    source::check_size(raw)?;
    let raw = raw.trim().trim_start_matches('\u{feff}');
    let decoded;
    let text = if raw.contains("://") {
        raw
    } else {
        decoded =
            decode_base64_flexible(raw).ok_or_else(|| invalid("Invalid Base64 subscription"))?;
        source::check_size(&decoded)?;
        if source::detect_source_kind(&decoded)? != core_model::SourceKind::UriList {
            return Err(invalid("Expected a node list"));
        }
        &decoded
    };
    let mut result = UriReview::default();
    let mut used: HashSet<String> = ["direct".into(), "Proxy".into()].into();
    let mut counts = HashMap::new();
    for (idx, line) in text.lines().enumerate() {
        let n = idx + 1;
        let text = line.trim().trim_start_matches('\u{feff}');
        if text.is_empty() || text.starts_with(['#', ';']) || text.starts_with("//") {
            continue;
        }
        if text.len() > 65536 {
            return Err(invalid(format!("Line {n}: link exceeds 64 KiB")));
        }
        // Metadata only, never global configuration (NodalRoute #8).
        if ["status=", "remarks=", "max="]
            .iter()
            .any(|prefix| source::without_prefix(text, prefix).is_some())
        {
            continue;
        }
        let link = source::without_prefix(text, "shadowrocket://add/").unwrap_or(text);
        if link.contains(['\r', '\n']) {
            return Err(invalid(format!("Line {n}: invalid node link")));
        }
        let scheme = link
            .split_once("://")
            .map(|v| v.0.to_ascii_lowercase())
            .unwrap_or_default();
        let mut unsupported = false;
        let parsed = match scheme.as_str() {
            "hysteria" | "anytls" | "http" | "https" => {
                unsupported = true;
                Err(format!(
                    "Line {n}: unsupported {}",
                    match scheme.as_str() {
                        "hysteria" => "Hysteria v1",
                        "anytls" => "AnyTLS",
                        _ => "HTTP share",
                    }
                ))
            }
            "vmess" | "vless" | "trojan" | "ss" | "socks" | "socks5" | "tuic" | "hy2"
            | "hysteria2" => parse_single_uri(link, n),
            _ => Err(format!("Line {n}: invalid or unknown node link")),
        };
        let checked = parsed.and_then(|ob| {
            let mut ob = ob.ok_or_else(|| format!("Line {n}: invalid node"))?;
            let injected =
                source::validate_node(&mut ob).map_err(|msg| format!("Line {n}: {msg}"))?;
            Ok((ob, injected))
        });
        match checked {
            Ok((mut ob, injected)) => {
                let tag = ob["tag"].as_str().unwrap_or_default();
                let base =
                    if tag.eq_ignore_ascii_case("direct") || tag.eq_ignore_ascii_case("Proxy") {
                        format!("{tag}-node")
                    } else {
                        tag.to_owned()
                    };
                let count = counts.entry(base.clone()).or_insert(0usize);
                let unique = loop {
                    *count += 1;
                    let name = if *count == 1 {
                        base.clone()
                    } else {
                        format!("{base} #{count}")
                    };
                    if used.insert(name.clone()) {
                        break name;
                    }
                };
                if unique != base && result.warnings.len() < MAX_ISSUES {
                    result
                        .warnings
                        .push(format!("Line {n}: Duplicate URI node tag renamed"));
                }
                if injected && result.warnings.len() < MAX_ISSUES {
                    result
                        .warnings
                        .push(format!("Line {n}: Reality defaults to chrome (uTLS)"));
                }
                if ob["tls"]["insecure"] == true && result.warnings.len() < MAX_ISSUES {
                    result.warnings.push(format!(
                        "Line {n}: certificate verification disabled by source"
                    ));
                }
                ob["tag"] = unique.into();
                result.outbounds.push(ob);
                if keep_text {
                    result.clean.push_str(link);
                    result.clean.push('\n');
                }
            }
            Err(reason) => {
                if unsupported || reason.ends_with("unsupported Shadowrocket VMess variant") {
                    result.unsupported += 1
                } else {
                    result.blocked += 1
                }
                if result.issues.len() < MAX_ISSUES {
                    result.issues.push(reason)
                }
            }
        }
    }
    if result.outbounds.is_empty() {
        return Err(invalid(format!(
            "No supported proxy nodes. {}",
            result.issues.join(" · ")
        )));
    }
    Ok(result)
}

// Adapted from Old Ma's query parser (#8). Preserve literal plus signs and
// reject conflicting aliases instead of allowing last-value-wins.
fn parse_query_params(raw: &str, n: usize) -> Result<HashMap<String, String>, String> {
    let mut query = HashMap::new();
    for pair in raw.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k).trim().to_ascii_lowercase();
        let key = match key.as_str() {
            "peer" | "servername" | "server-name" => "sni",
            "publickey" | "public-key" => "pbk",
            "transport" | "net" => "type",
            "dialer-proxy" | "detour" => {
                return Err(format!("Line {n}: unsupported upstream chain"));
            }
            "shortid" | "short-id" => "sid",
            "client-fingerprint" => "fp",
            "network" => "type",
            "allowinsecure" | "allow_insecure" | "skip-cert-verify" => "insecure",
            "pinsha256" | "pin-sha256" | "fingerprint" | "certsha256" => {
                return Err(format!(
                    "Line {n}: certificate pinSHA256/fingerprint unsupported"
                ));
            }
            "plugin" | "plugin-opts" => return Err(format!("Line {n}: unsupported plugin")),
            k => k,
        };
        let value = percent_decode(v);
        if query
            .insert(key.to_owned(), value.clone())
            .is_some_and(|v| v != value)
        {
            return Err(format!(
                "Line {n}: conflicting query aliases (SNI or transport)"
            ));
        }
    }
    Ok(query)
}

pub(crate) fn decode_base64_flexible(input: &str) -> Option<String> {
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
    let raw = uri_str
        .split('#')
        .next()
        .unwrap_or_default()
        .split_once('?')
        .map_or("", |(_, v)| v);
    let query = parse_query_params(raw, index)?;
    let ty = query
        .get("type")
        .map(String::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let sec = query.get("security").map(String::as_str).unwrap_or("");
    let sec = if sec.is_empty() && query.contains_key("pbk") {
        "reality"
    } else if sec.is_empty() && query_is_true(&query, "tls") {
        "tls"
    } else {
        sec
    };
    let tls = query.get("tls").map(|s| s.to_ascii_lowercase());
    let wants_tls = tls
        .as_deref()
        .is_some_and(|v| !matches!(v, "false" | "0" | "no" | "none"))
        || !matches!(sec, "" | "none");
    if tls
        .as_deref()
        .is_some_and(|v| matches!(v, "false" | "0" | "no" | "none"))
        && !matches!(sec, "" | "none")
    {
        return Err(format!("Line {index}: conflicting TLS flags"));
    }
    if ty != "tcp"
        && !(matches!(ty.as_str(), "ws" | "grpc" | "httpupgrade")
            && (lower.starts_with("vless://") || lower.starts_with("trojan://")))
    {
        return Err(format!("Line {index}: unsupported transport type"));
    }
    if lower.starts_with("socks") && (wants_tls || query.contains_key("sni")) {
        return Err(format!("Line {index}: SOCKS TLS unsupported"));
    }
    if lower.starts_with("ss://") && (wants_tls || query.contains_key("obfs")) {
        return Err(format!("Line {index}: unsupported SS security"));
    }
    if (sec == "reality"
        && (!lower.starts_with("vless://") || query.get("pbk").is_none_or(String::is_empty)))
        || (sec != "reality" && (query.contains_key("pbk") || query.contains_key("sid")))
    {
        return Err(format!(
            "Line {index}: missing or conflicting Reality public key (pbk)"
        ));
    }
    if !matches!(sec, "" | "none" | "tls" | "reality")
        || (lower.starts_with("vless://")
            && (wants_tls && !matches!(sec, "tls" | "reality")
                || query
                    .get("encryption")
                    .is_some_and(|s| s != "none" && !s.is_empty())))
        || (["trojan://", "hy2://", "hysteria2://", "tuic://"]
            .iter()
            .any(|p| lower.starts_with(p))
            && (sec == "none" || tls.is_some() && !wants_tls))
    {
        return Err(format!("Line {index}: unsupported or conflicting security"));
    }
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
        .or_else(|| matches!(scheme.as_str(), "hy2" | "hysteria2").then_some(443))
        .ok_or_else(|| format!("Line {index}: missing port"))?;
    let tag = if let Some(frag) = url.fragment().filter(|f| !f.is_empty()) {
        percent_decode(frag)
    } else {
        format!("{scheme}-{host}-{port}-{index}")
    };

    if !scheme.starts_with("socks") && url.username().is_empty() {
        return Err(format!("Line {index}: missing authentication"));
    }
    if matches!(scheme.as_str(), "hy2" | "hysteria2")
        && (query.contains_key("obfs") || query.contains_key("obfs-password"))
        && (query.get("obfs").is_none_or(|v| v != "salamander")
            || query.get("obfs-password").is_none_or(String::is_empty))
    {
        return Err(format!("Line {index}: invalid Hysteria2 obfs"));
    }
    let mut result = match scheme.as_str() {
        "vless" => {
            let uuid = percent_decode(url.username());
            let mut ob = json!({
                "type": "vless",
                "tag": tag,
                "server": host,
                "server_port": port,
                "uuid": uuid
            });
            if query.get("xtls").is_some_and(|v| v == "2") {
                if query.get("flow").is_some_and(|v| v != "xtls-rprx-vision") {
                    return Err(format!("Line {index}: conflicting Vision flow"));
                }
                ob["flow"] = "xtls-rprx-vision".into();
            } else if let Some(flow) = query.get("flow").filter(|v| !v.is_empty()) {
                ob["flow"] = Value::String(flow.clone());
            }

            if sec == "tls" || sec == "reality" {
                let mut tls = json!({ "enabled": true });
                if let Some(sni) = query.get("sni").filter(|v| !v.is_empty()) {
                    tls["server_name"] = Value::String(sni.clone());
                }
                if query_is_true(&query, "insecure") {
                    tls["insecure"] = Value::Bool(true);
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
            if matches!(sec, "" | "none")
                && ["fp", "sni", "alpn"]
                    .iter()
                    .any(|k| query.get(*k).is_some_and(|s| !s.is_empty()))
            {
                return Err(format!("Line {index}: TLS parameters without TLS"));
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
            if query_is_true(&query, "insecure") {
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
            if query_is_true(&query, "insecure") {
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
            if query_is_true(&query, "insecure") {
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
        _ => Err(format!("Line {index}: unsupported URI scheme")),
    }?;
    if let Some(tls) = result.as_mut().and_then(|ob| ob.get_mut("tls")) {
        if let Some(alpn) = query.get("alpn").filter(|s| !s.is_empty()) {
            let names: Vec<_> = alpn.split(',').map(str::trim).collect();
            if names.iter().any(|s| s.is_empty() || s.len() > 255) {
                return Err(format!("Line {index}: invalid ALPN"));
            }
            tls["alpn"] = json!(names);
        }
        if let Some(fp) = query.get("fp").filter(|v| !v.is_empty()) {
            tls["utls"] = json!({"enabled":true,"fingerprint":fp});
        }
    }
    Ok(result)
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
        .ok_or_else(|| format!("Line {index}: unsupported Shadowrocket VMess variant"))?;
    if !decoded.trim().starts_with('{') {
        return Err(format!(
            "Line {index}: unsupported Shadowrocket VMess variant"
        ));
    }
    let v: Value =
        serde_json::from_str(&decoded).map_err(|_| format!("Line {index}: invalid VMess JSON"))?;
    if v.get("tls")
        .is_some_and(|v| v != "tls" && v != "none" && v != "")
    {
        return Err(format!("Line {index}: unsupported VMess TLS"));
    }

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

    if v.get("net").is_some_and(|v| !v.is_string())
        || v.get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| !matches!(t, "" | "none"))
    {
        return Err(format!("Line {index}: unsupported VMess transport"));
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
            "" | "tcp" => {}
            _ => return Err(format!("Line {index}: unsupported VMess transport")),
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
            if let Some(svc) = query.get("servicename").filter(|v| !v.is_empty()) {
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
pub(crate) fn percent_decode(input: &str) -> String {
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
