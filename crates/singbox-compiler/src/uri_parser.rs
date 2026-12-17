use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use crate::source::{self, MAX_ISSUES, invalid};
use base64::Engine;
use core_model::RouteResult;
use serde_json::{Map, Value, json};

/// Parses a plain or Base64-encoded list of node URIs
/// (`vless://`, `vmess://`, `hy2://`, `hysteria2://`, `ss://`, `trojan://`, `anytls://`, `tuic://`, `socks5://`)
/// into a complete `sing-box` 1.13+ JSON skeleton with deduplicated outbound tags (Invariant I1).
pub fn parse_uri_subscription(raw: &str) -> RouteResult<(Value, Vec<String>)> {
    let review = scan(raw, false)?;
    if review.blocked + review.unsupported > 0 {
        return Err(invalid(review.issues.join(" · ")));
    }
    let outbounds = review.outbounds;
    let mut tags = Vec::with_capacity(outbounds.len());
    for ob in &outbounds {
        tags.push(ob["tag"].clone());
    }
    let warnings = review.warnings;
    let mut all_outbounds = Vec::with_capacity(outbounds.len() + 2);
    all_outbounds.push(json!({
        "type": "selector",
        "tag": "Proxy",
        "outbounds": tags
    }));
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
    let approx_lines = text.len() / 96 + 8;
    let mut result = UriReview {
        clean: if keep_text {
            String::with_capacity(text.len())
        } else {
            String::new()
        },
        outbounds: Vec::with_capacity(approx_lines.min(16384)),
        ..Default::default()
    };
    let mut used: HashSet<String> = HashSet::with_capacity(approx_lines.min(16384) + 2);
    used.insert("direct".into());
    used.insert("Proxy".into());
    let mut counts: HashMap<String, usize> = HashMap::new();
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
        if source::without_prefix(text, "status=").is_some()
            || source::without_prefix(text, "remarks=").is_some()
            || source::without_prefix(text, "max=").is_some()
        {
            continue;
        }
        let link = source::without_prefix(text, "shadowrocket://add/").unwrap_or(text);
        // Some chat clients escape the scheme delimiter in pasted links.
        let normalized;
        let link = if let Some(rest) = source::without_prefix(link, r"vless\://") {
            normalized = format!("vless://{rest}");
            normalized.as_str()
        } else {
            link
        };
        if link.contains(['\r', '\n']) {
            return Err(invalid(format!("Line {n}: invalid node link")));
        }
        let Some((raw_scheme, rest)) = link.split_once("://") else {
            result.blocked += 1;
            if result.issues.len() < MAX_ISSUES {
                result
                    .issues
                    .push(format!("Line {n}: invalid or unknown node link"));
            }
            continue;
        };
        let mut unsupported = false;
        let parsed = if raw_scheme.eq_ignore_ascii_case("hysteria") {
            unsupported = true;
            Err(format!("Line {n}: unsupported Hysteria v1"))
        } else if raw_scheme.eq_ignore_ascii_case("anytls") {
            parse_typed_uri(Scheme::AnyTls, rest, n)
        } else if raw_scheme.eq_ignore_ascii_case("http")
            || raw_scheme.eq_ignore_ascii_case("https")
        {
            unsupported = true;
            Err(format!("Line {n}: unsupported HTTP share"))
        } else if raw_scheme.eq_ignore_ascii_case("vmess") {
            // Classify Shadowrocket VMess variants before general query checks.
            parse_vmess_uri(rest, n)
        } else if raw_scheme.eq_ignore_ascii_case("vless") {
            parse_vless_uri(rest, n)
        } else if raw_scheme.eq_ignore_ascii_case("trojan") {
            parse_typed_uri(Scheme::Trojan, rest, n)
        } else if raw_scheme.eq_ignore_ascii_case("hy2")
            || raw_scheme.eq_ignore_ascii_case("hysteria2")
        {
            parse_typed_uri(Scheme::Hysteria2, rest, n)
        } else if raw_scheme.eq_ignore_ascii_case("tuic") {
            parse_typed_uri(Scheme::Tuic, rest, n)
        } else if raw_scheme.eq_ignore_ascii_case("socks")
            || raw_scheme.eq_ignore_ascii_case("socks5")
        {
            parse_typed_uri(Scheme::Socks, rest, n)
        } else if raw_scheme.eq_ignore_ascii_case("ss") {
            parse_ss_uri_checked(rest, n)
        } else {
            Err(format!("Line {n}: invalid or unknown node link"))
        };

        match parsed {
            Ok((mut ob, injected)) => {
                let raw_tag = ob["tag"].as_str().unwrap_or_default();
                let needs_reserved_suffix = raw_tag.eq_ignore_ascii_case("direct")
                    || raw_tag.eq_ignore_ascii_case("Proxy");
                let unique = if !needs_reserved_suffix && !used.contains(raw_tag) {
                    let name = raw_tag.to_owned();
                    used.insert(name.clone());
                    name
                } else {
                    let base = if needs_reserved_suffix {
                        format!("{raw_tag}-node")
                    } else {
                        raw_tag.to_owned()
                    };
                    let count = counts.entry(base.clone()).or_insert(1usize);
                    let picked = loop {
                        let cand = if *count == 1 && !used.contains(&base) {
                            base.clone()
                        } else {
                            *count += 1;
                            format!("{base} #{count}")
                        };
                        if used.insert(cand.clone()) {
                            break cand;
                        }
                    };
                    if picked != base && result.warnings.len() < MAX_ISSUES {
                        result
                            .warnings
                            .push(format!("Line {n}: Duplicate URI node tag renamed"));
                    }
                    picked
                };
                if injected && result.warnings.len() < MAX_ISSUES {
                    result
                        .warnings
                        .push(format!("Line {n}: Reality defaults to chrome (uTLS)"));
                }
                if ob
                    .get("tls")
                    .and_then(|t| t.get("insecure"))
                    .and_then(Value::as_bool)
                    == Some(true)
                    && result.warnings.len() < MAX_ISSUES
                {
                    result.warnings.push(format!(
                        "Line {n}: certificate verification disabled by source"
                    ));
                }
                ob["tag"] = Value::String(unique);
                result.outbounds.push(ob);
                if keep_text {
                    result.clean.push_str(link);
                    result.clean.push('\n');
                }
            }
            Err(reason) => {
                if unsupported || reason.ends_with("unsupported Shadowrocket VMess variant") {
                    result.unsupported += 1;
                } else {
                    result.blocked += 1;
                }
                if result.issues.len() < MAX_ISSUES {
                    result.issues.push(reason);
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

#[derive(Copy, Clone, PartialEq, Eq)]
enum Scheme {
    Vless,
    Trojan,
    Hysteria2,
    AnyTls,
    Tuic,
    Socks,
}

impl Scheme {
    fn tag_prefix(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Hysteria2 => "hy2",
            Self::AnyTls => "anytls",
            Self::Tuic => "tuic",
            Self::Socks => "socks5",
        }
    }
}

/// Zero-HashMap, stack-allocated query parameter bag (adapted from Old Ma's parser in #8).
/// Rejects conflicting non-empty aliases (I59) while preserving literal `+`.
#[derive(Default)]
struct UriParams<'a> {
    sni: Option<Cow<'a, str>>,
    pbk: Option<Cow<'a, str>>,
    sid: Option<Cow<'a, str>>,
    fp: Option<Cow<'a, str>>,
    pin: Option<Cow<'a, str>>,
    alpn: Option<Cow<'a, str>>,
    flow: Option<Cow<'a, str>>,
    security: Option<Cow<'a, str>>,
    tls: Option<Cow<'a, str>>,
    ty: Option<Cow<'a, str>>,
    insecure: Option<Cow<'a, str>>,
    obfs: Option<Cow<'a, str>>,
    obfs_password: Option<Cow<'a, str>>,
    path: Option<Cow<'a, str>>,
    host: Option<Cow<'a, str>>,
    service_name: Option<Cow<'a, str>>,
    congestion_control: Option<Cow<'a, str>>,
    encryption: Option<Cow<'a, str>>,
    xtls: Option<Cow<'a, str>>,
    remarks: Option<Cow<'a, str>>,
}

#[inline]
fn set_param<'a>(
    slot: &mut Option<Cow<'a, str>>,
    value: Cow<'a, str>,
    n: usize,
) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    if let Some(prev) = slot.as_ref() {
        if prev.as_ref() != value.as_ref() {
            return Err(format!(
                "Line {n}: conflicting query aliases (SNI or transport)"
            ));
        }
        return Ok(());
    }
    *slot = Some(value);
    Ok(())
}

fn parse_query_params(raw: &str, n: usize, vless: bool) -> Result<UriParams<'_>, String> {
    let mut p = UriParams::default();
    if raw.is_empty() {
        return Ok(p);
    }
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k_dec = percent_decode_cow(k);
        let key = k_dec.trim();
        let val = percent_decode_cow(v);
        if key.eq_ignore_ascii_case("sni")
            || key.eq_ignore_ascii_case("peer")
            || key.eq_ignore_ascii_case("servername")
            || key.eq_ignore_ascii_case("server-name")
        {
            let val = if vless && val.contains(r"\.") {
                Cow::Owned(val.replace(r"\.", "."))
            } else {
                val
            };
            set_param(&mut p.sni, val, n)?;
        } else if vless && key.eq_ignore_ascii_case("remarks") {
            set_param(&mut p.remarks, val, n)?;
        } else if key.eq_ignore_ascii_case("pbk")
            || key.eq_ignore_ascii_case("publickey")
            || key.eq_ignore_ascii_case("public-key")
        {
            set_param(&mut p.pbk, val, n)?;
        } else if key.eq_ignore_ascii_case("sid")
            || key.eq_ignore_ascii_case("shortid")
            || key.eq_ignore_ascii_case("short-id")
        {
            set_param(&mut p.sid, val, n)?;
        } else if key.eq_ignore_ascii_case("fp")
            || key.eq_ignore_ascii_case("client-fingerprint")
            || (vless
                && key.eq_ignore_ascii_case("fingerprint")
                && source::is_valid_utls_fingerprint(&val))
        {
            set_param(&mut p.fp, val, n)?;
        } else if key.eq_ignore_ascii_case("type")
            || key.eq_ignore_ascii_case("transport")
            || key.eq_ignore_ascii_case("net")
            || key.eq_ignore_ascii_case("network")
        {
            set_param(&mut p.ty, val, n)?;
        } else if key.eq_ignore_ascii_case("insecure")
            || key.eq_ignore_ascii_case("allowinsecure")
            || key.eq_ignore_ascii_case("allow_insecure")
            || key.eq_ignore_ascii_case("skip-cert-verify")
        {
            set_param(&mut p.insecure, val, n)?;
        } else if key.eq_ignore_ascii_case("alpn") {
            set_param(&mut p.alpn, val, n)?;
        } else if key.eq_ignore_ascii_case("flow") {
            set_param(&mut p.flow, val, n)?;
        } else if key.eq_ignore_ascii_case("security") {
            set_param(&mut p.security, val, n)?;
        } else if key.eq_ignore_ascii_case("tls") {
            set_param(&mut p.tls, val, n)?;
        } else if key.eq_ignore_ascii_case("obfs") {
            set_param(&mut p.obfs, val, n)?;
        } else if key.eq_ignore_ascii_case("obfs-password") {
            set_param(&mut p.obfs_password, val, n)?;
        } else if key.eq_ignore_ascii_case("path") {
            set_param(&mut p.path, val, n)?;
        } else if key.eq_ignore_ascii_case("host") {
            let val = if vless && val.contains(r"\.") {
                Cow::Owned(val.replace(r"\.", "."))
            } else {
                val
            };
            set_param(&mut p.host, val, n)?;
        } else if key.eq_ignore_ascii_case("servicename") {
            set_param(&mut p.service_name, val, n)?;
        } else if key.eq_ignore_ascii_case("congestion_control") {
            set_param(&mut p.congestion_control, val, n)?;
        } else if key.eq_ignore_ascii_case("encryption") {
            set_param(&mut p.encryption, val, n)?;
        } else if key.eq_ignore_ascii_case("xtls") {
            set_param(&mut p.xtls, val, n)?;
        } else if key.eq_ignore_ascii_case("dialer-proxy") || key.eq_ignore_ascii_case("detour") {
            return Err(format!("Line {n}: unsupported upstream chain"));
        } else if key.eq_ignore_ascii_case("pinsha256")
            || key.eq_ignore_ascii_case("pin-sha256")
            || key.eq_ignore_ascii_case("fingerprint")
            || key.eq_ignore_ascii_case("certsha256")
        {
            if val.is_empty() {
                return Err(format!("Line {n}: empty certificate pin"));
            }
            set_param(&mut p.pin, val, n)?;
        } else if key.eq_ignore_ascii_case("plugin") || key.eq_ignore_ascii_case("plugin-opts") {
            return Err(format!("Line {n}: unsupported plugin"));
        }
    }
    Ok(p)
}

#[inline]
fn str_is_true(v: Option<&str>) -> bool {
    v.is_some_and(|s| {
        s.eq_ignore_ascii_case("1") || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    })
}

#[inline]
fn str_is_false(v: &str) -> bool {
    v.eq_ignore_ascii_case("0")
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("none")
}

/// Fast, strict RFC 3986 authority parser (avoids `url::Url::parse` allocations in hot loops).
struct Authority<'a> {
    username: &'a str,
    password: Option<&'a str>,
    host: &'a str,
    port: u16,
    query: &'a str,
    fragment: Option<&'a str>,
}

fn parse_authority<'a>(
    rest: &'a str,
    default_port: Option<u16>,
    index: usize,
) -> Result<Authority<'a>, String> {
    let (before_frag, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, (!b.is_empty()).then_some(b)),
        None => (rest, None),
    };
    let (before_query, query) = before_frag.split_once('?').unwrap_or((before_frag, ""));
    let authority = before_query
        .split_once('/')
        .map_or(before_query, |(a, _)| a);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (username, password) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((user, pw)) => (user, Some(pw)),
            None => (u, None),
        },
        None => ("", None),
    };
    let (host, port) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let Some((h, tail)) = after_bracket.split_once(']') else {
            return Err(format!("Line {index}: invalid URI"));
        };
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("Line {index}: invalid port"))?
        } else if tail.is_empty() {
            default_port.ok_or_else(|| format!("Line {index}: missing port"))?
        } else {
            return Err(format!("Line {index}: invalid URI"));
        };
        (h, port)
    } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("Line {index}: invalid port"))?;
        (h, port)
    } else {
        let port = default_port.ok_or_else(|| format!("Line {index}: missing port"))?;
        (hostport, port)
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b <= 0x20 || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@' | b'[' | b']'))
    {
        return Err(format!("Line {index}: missing host"));
    }
    Ok(Authority {
        username,
        password,
        host,
        port,
        query,
        fragment,
    })
}

fn parse_vless_uri(rest: &str, index: usize) -> Result<(Value, bool), String> {
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(end);
    if authority.contains('@') {
        return parse_typed_uri(Scheme::Vless, rest, index);
    }
    // Shadowrocket packs [none]:UUID@host:port into Base64. Decode only
    // the authority so it cannot inject a new query, fragment or node.
    let invalid = || format!("Line {index}: invalid encoded VLESS authority");
    let decoded = decode_base64_flexible(&percent_decode_cow(
        authority.strip_suffix('/').unwrap_or(authority),
    ))
    .ok_or_else(invalid)?;
    if decoded.contains(['?', '#', '/', '\\']) || decoded.chars().any(char::is_control) {
        return Err(invalid());
    }
    let (user, endpoint) = decoded.split_once('@').ok_or_else(invalid)?;
    let id = match user.split_once(':') {
        Some((method, id)) if method.is_empty() || method.eq_ignore_ascii_case("none") => id,
        None => user,
        _ => return Err(format!("Line {index}: unsupported VLESS encryption")),
    };
    if !matches!(id.len(), 32 | 36) || endpoint.contains('@') {
        return Err(invalid());
    }
    let id = uuid::Uuid::try_parse(id).map_err(|_| invalid())?;
    parse_typed_uri(Scheme::Vless, &format!("{id}@{endpoint}{suffix}"), index)
}

fn parse_typed_uri(scheme: Scheme, rest: &str, index: usize) -> Result<(Value, bool), String> {
    let default_port = matches!(scheme, Scheme::Hysteria2 | Scheme::AnyTls).then_some(443);
    let auth = parse_authority(rest, default_port, index)?;
    let q = parse_query_params(auth.query, index, scheme == Scheme::Vless)?;

    if q.pin.is_some() && (!matches!(scheme, Scheme::Hysteria2 | Scheme::AnyTls) || q.fp.is_some())
    {
        return Err(format!(
            "Line {index}: unsupported or conflicting certificate pin"
        ));
    }
    if scheme == Scheme::AnyTls
        && (q.obfs.is_some() || q.obfs_password.is_some() || q.flow.is_some() || q.xtls.is_some())
    {
        return Err(format!("Line {index}: unsupported AnyTLS options"));
    }
    let sec_raw = q.security.as_deref().unwrap_or("");
    let sec = if sec_raw.is_empty() {
        if q.pbk.is_some() {
            "reality"
        } else if str_is_true(q.tls.as_deref()) {
            "tls"
        } else {
            ""
        }
    } else if sec_raw.eq_ignore_ascii_case("tls") {
        "tls"
    } else if sec_raw.eq_ignore_ascii_case("reality") {
        "reality"
    } else if sec_raw.eq_ignore_ascii_case("none") {
        "none"
    } else {
        return Err(format!("Line {index}: unsupported or conflicting security"));
    };

    let tls_flag_false = q.tls.as_deref().is_some_and(str_is_false);
    let wants_tls = q.tls.as_deref().is_some_and(|v| !str_is_false(v))
        || !matches!(sec, "" | "none");
    if tls_flag_false && !matches!(sec, "" | "none") {
        return Err(format!("Line {index}: conflicting TLS flags"));
    }

    let mut ty = q.ty.as_deref().unwrap_or("tcp");
    if scheme == Scheme::Vless
        && let Some(obfs) = q.obfs.as_deref()
    {
        let transport = match obfs.to_ascii_lowercase().as_str() {
            "none" | "tcp" => "tcp",
            "h2" => "h2",
            "ws" | "websocket" => "ws",
            "grpc" => "grpc",
            _ => return Err(format!("Line {index}: unsupported VLESS obfs")),
        };
        if q.ty.is_some() && !ty.eq_ignore_ascii_case(transport) {
            return Err(format!("Line {index}: conflicting VLESS transports"));
        }
        ty = transport;
    }
    let h2 = scheme == Scheme::Vless && ty.eq_ignore_ascii_case("h2");
    if h2
        && (!matches!(sec, "tls" | "reality") || q.flow.is_some() || q.xtls.as_deref() == Some("2"))
    {
        return Err(format!(
            "Line {index}: VLESS H2 requires TLS without Vision"
        ));
    }
    if !ty.eq_ignore_ascii_case("tcp")
        && !h2
        && !(matches!(scheme, Scheme::Vless | Scheme::Trojan)
            && (ty.eq_ignore_ascii_case("ws")
                || ty.eq_ignore_ascii_case("grpc")
                || ty.eq_ignore_ascii_case("httpupgrade")))
    {
        return Err(format!("Line {index}: unsupported transport type"));
    }

    if scheme == Scheme::Socks && (wants_tls || q.sni.is_some()) {
        return Err(format!("Line {index}: SOCKS TLS unsupported"));
    }
    if (sec == "reality" && (scheme != Scheme::Vless || q.pbk.is_none()))
        || (sec != "reality" && (q.pbk.is_some() || q.sid.is_some()))
    {
        return Err(format!(
            "Line {index}: missing or conflicting Reality public key (pbk)"
        ));
    }
    if (scheme == Scheme::Vless
        && ((wants_tls && !matches!(sec, "tls" | "reality"))
            || q.encryption
                .as_deref()
                .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))))
        || (matches!(
            scheme,
            Scheme::Trojan | Scheme::AnyTls | Scheme::Hysteria2 | Scheme::Tuic
        ) && (sec == "none" || tls_flag_false))
    {
        return Err(format!("Line {index}: unsupported or conflicting security"));
    }
    if scheme != Scheme::Socks && auth.username.is_empty() {
        return Err(format!("Line {index}: missing authentication"));
    }
    if scheme == Scheme::Hysteria2
        && (q.obfs.is_some() || q.obfs_password.is_some())
        && (!q
            .obfs
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("salamander"))
            || q.obfs_password.is_none())
    {
        return Err(format!("Line {index}: invalid Hysteria2 obfs"));
    }

    let tag = match (auth.fragment, q.remarks.as_deref()) {
        (Some(frag), _) => percent_decode_cow(frag).into_owned(),
        (None, Some(remarks)) => remarks.to_owned(),
        _ => format!(
            "{}-{}-{}-{index}",
            scheme.tag_prefix(),
            auth.host,
            auth.port
        ),
    };

    let mut ob = Map::with_capacity(8);
    let mut injected_utls = false;
    let has_tls = match scheme {
        Scheme::Vless => {
            let uuid = percent_decode_cow(auth.username).into_owned();
            if uuid.is_empty() {
                return Err(format!("Line {index}: missing uuid"));
            }
            ob.insert("type".into(), Value::String("vless".into()));
            ob.insert("tag".into(), Value::String(tag));
            ob.insert("server".into(), Value::String(auth.host.into()));
            ob.insert("server_port".into(), Value::from(auth.port));
            ob.insert("uuid".into(), Value::String(uuid));
            let flow = if q.xtls.as_deref() == Some("2") {
                if q.flow.as_deref().is_some_and(|v| v != "xtls-rprx-vision") {
                    return Err(format!("Line {index}: conflicting Vision flow"));
                }
                Some("xtls-rprx-vision")
            } else {
                q.flow.as_deref()
            };
            if let Some(f) = flow {
                if f != "xtls-rprx-vision" || !matches!(sec, "tls" | "reality") {
                    return Err(format!("Line {index}: invalid VLESS flow or TLS"));
                }
                ob.insert("flow".into(), Value::String(f.into()));
            }
            if matches!(sec, "" | "none") && (q.fp.is_some() || q.sni.is_some() || q.alpn.is_some())
            {
                return Err(format!("Line {index}: TLS parameters without TLS"));
            }
            if let Some(tr) = build_uri_transport(ty, &q) {
                ob.insert("transport".into(), tr);
            }
            matches!(sec, "tls" | "reality")
        }
        Scheme::Hysteria2 => {
            let password = decode_user_pass(auth.username, auth.password);
            if password.is_empty() {
                return Err(format!("Line {index}: missing password"));
            }
            ob.insert("type".into(), Value::String("hysteria2".into()));
            ob.insert("tag".into(), Value::String(tag));
            ob.insert("server".into(), Value::String(auth.host.into()));
            ob.insert("server_port".into(), Value::from(auth.port));
            ob.insert("password".into(), Value::String(password));
            if let Some(pw) = q.obfs_password.as_deref() {
                let mut o = Map::with_capacity(2);
                o.insert("type".into(), Value::String("salamander".into()));
                o.insert("password".into(), Value::String(pw.into()));
                ob.insert("obfs".into(), Value::Object(o));
            }
            true
        }
        Scheme::Trojan | Scheme::AnyTls => {
            let password = decode_user_pass(auth.username, auth.password);
            if password.is_empty() {
                return Err(format!("Line {index}: missing password"));
            }
            ob.insert("type".into(), Value::String(scheme.tag_prefix().into()));
            ob.insert("tag".into(), Value::String(tag));
            ob.insert("server".into(), Value::String(auth.host.into()));
            ob.insert("server_port".into(), Value::from(auth.port));
            ob.insert("password".into(), Value::String(password));
            if let Some(tr) = build_uri_transport(ty, &q) {
                ob.insert("transport".into(), tr);
            }
            true
        }
        Scheme::Tuic => {
            let uuid = percent_decode_cow(auth.username).into_owned();
            if uuid.is_empty() {
                return Err(format!("Line {index}: missing uuid"));
            }
            let password = auth
                .password
                .map(|pw| percent_decode_cow(pw).into_owned())
                .unwrap_or_default();
            let cc = q
                .congestion_control
                .as_deref()
                .unwrap_or("bbr")
                .to_owned();
            ob.insert("type".into(), Value::String("tuic".into()));
            ob.insert("tag".into(), Value::String(tag));
            ob.insert("server".into(), Value::String(auth.host.into()));
            ob.insert("server_port".into(), Value::from(auth.port));
            ob.insert("uuid".into(), Value::String(uuid));
            ob.insert("password".into(), Value::String(password));
            ob.insert("congestion_control".into(), Value::String(cc));
            true
        }
        Scheme::Socks => {
            ob.insert("type".into(), Value::String("socks".into()));
            ob.insert("tag".into(), Value::String(tag));
            ob.insert("server".into(), Value::String(auth.host.into()));
            ob.insert("server_port".into(), Value::from(auth.port));
            if !auth.username.is_empty() {
                ob.insert(
                    "username".into(),
                    Value::String(percent_decode_cow(auth.username).into_owned()),
                );
            }
            if let Some(pw) = auth.password {
                ob.insert(
                    "password".into(),
                    Value::String(percent_decode_cow(pw).into_owned()),
                );
            }
            false
        }
    };

    if has_tls {
        let insecure = str_is_true(q.insecure.as_deref());
        let mut tls = Map::with_capacity(5);
        tls.insert("enabled".into(), Value::Bool(true));
        if let Some(sni) = q.sni.as_deref() {
            tls.insert("server_name".into(), Value::String(sni.into()));
        }
        if let Some(pin) = q.pin.as_deref() {
            let certificate =
                source::certificate_pin(pin, false, scheme == Scheme::Hysteria2 && insecure)
                    .map_err(|e| format!("Line {index}: {e}"))?;
            tls.insert("certificate".into(), Value::String(certificate));
        } else if insecure && scheme != Scheme::AnyTls {
            tls.insert("insecure".into(), Value::Bool(true));
        }
        if let Some(alpn) = q.alpn.as_deref() {
            let mut names = Vec::new();
            for part in alpn.split(',') {
                let s = part.trim();
                if s.is_empty() || s.len() > 255 {
                    return Err(format!("Line {index}: invalid ALPN"));
                }
                names.push(Value::String(s.into()));
            }
            tls.insert("alpn".into(), Value::Array(names));
        }
        if let Some(fp) = q.fp.as_deref() {
            if !source::is_valid_utls_fingerprint(fp) {
                return Err(format!("Line {index}: unsupported uTLS fingerprint"));
            }
            let mut utls = Map::with_capacity(2);
            utls.insert("enabled".into(), Value::Bool(true));
            utls.insert("fingerprint".into(), Value::String(fp.into()));
            tls.insert("utls".into(), Value::Object(utls));
        }
        if sec == "reality" {
            if insecure {
                return Err(format!("Line {index}: insecure conflicts with Reality"));
            }
            let pbk = q.pbk.as_deref().unwrap_or_default();
            if !source::is_valid_reality_public_key(pbk) {
                return Err(format!("Line {index}: invalid Reality public key"));
            }
            let mut r = Map::with_capacity(3);
            r.insert("enabled".into(), Value::Bool(true));
            r.insert("public_key".into(), Value::String(pbk.into()));
            if let Some(sid) = q.sid.as_deref() {
                if !source::is_valid_reality_short_id(sid) {
                    return Err(format!("Line {index}: invalid Reality short ID"));
                }
                r.insert("short_id".into(), Value::String(sid.into()));
            }
            tls.insert("reality".into(), Value::Object(r));
            if !tls.contains_key("utls") {
                let mut utls = Map::with_capacity(2);
                utls.insert("enabled".into(), Value::Bool(true));
                utls.insert("fingerprint".into(), Value::String("chrome".into()));
                tls.insert("utls".into(), Value::Object(utls));
                injected_utls = true;
            }
        }
        ob.insert("tls".into(), Value::Object(tls));
    }

    Ok((Value::Object(ob), injected_utls))
}

#[inline]
fn decode_user_pass(user: &str, pass: Option<&str>) -> String {
    match pass {
        Some(pw) => format!("{}:{}", percent_decode_cow(user), percent_decode_cow(pw)),
        None => percent_decode_cow(user).into_owned(),
    }
}

fn parse_ss_uri_checked(rest: &str, index: usize) -> Result<(Value, bool), String> {
    let (without_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, (!b.is_empty()).then(|| percent_decode_cow(b).into_owned())),
        None => (rest, None),
    };
    let (main_part, raw_query) = without_frag.split_once('?').unwrap_or((without_frag, ""));
    if !raw_query.is_empty() {
        let q = parse_query_params(raw_query, index, false)?;
        let wants_tls = q.tls.as_deref().is_some_and(|v| !str_is_false(v))
            || q.security
                .as_deref()
                .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
        if wants_tls || q.pin.is_some() || q.obfs.is_some() || q.pbk.is_some() || q.sid.is_some() {
            return Err(format!("Line {index}: unsupported SS security"));
        }
        if q.ty
            .as_deref()
            .is_some_and(|t| !t.eq_ignore_ascii_case("tcp"))
        {
            return Err(format!("Line {index}: unsupported transport type"));
        }
    }

    let (method, password, host, port) =
        if let Some((userinfo, hostport)) = main_part.rsplit_once('@') {
            let decoded_user = if userinfo.contains(':') {
                percent_decode_cow(userinfo)
            } else {
                Cow::Owned(
                    decode_base64_flexible(userinfo)
                        .ok_or_else(|| format!("Line {index}: invalid base64 userinfo in ss://"))?,
                )
            };
            let (m, pw) = decoded_user
                .split_once(':')
                .ok_or_else(|| format!("Line {index}: ss:// userinfo missing method:password"))?;
            let (h, p) = split_host_port(hostport)
                .ok_or_else(|| format!("Line {index}: invalid ss:// host:port"))?;
            (m.to_string(), pw.to_string(), h, p)
        } else {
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

    if port == 0 || host.trim().is_empty() {
        return Err(format!("Line {index}: invalid host or port"));
    }
    if method.is_empty() || password.is_empty() {
        return Err(format!("Line {index}: missing password"));
    }
    let tag = frag.unwrap_or_else(|| format!("ss-{host}-{port}-{index}"));
    let mut ob = Map::with_capacity(6);
    ob.insert("type".into(), Value::String("shadowsocks".into()));
    ob.insert("tag".into(), Value::String(tag));
    ob.insert("server".into(), Value::String(host));
    ob.insert("server_port".into(), Value::from(port));
    ob.insert("method".into(), Value::String(method));
    ob.insert("password".into(), Value::String(password));
    Ok((Value::Object(ob), false))
}

fn parse_vmess_uri(rest: &str, index: usize) -> Result<(Value, bool), String> {
    let payload = rest.split_once('#').map_or(rest, |(a, _)| a);
    if payload.contains('?') {
        return Err(format!(
            "Line {index}: unsupported Shadowrocket VMess variant"
        ));
    }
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
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("Line {index}: vmess:// missing 'add'"))?;
    let port = v
        .get("port")
        .and_then(|x| {
            x.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| x.as_str().and_then(|s| s.parse::<u16>().ok()))
        })
        .filter(|&p| p > 0)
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
        if let Some(alpn) = v.get("alpn").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let names: Vec<_> = alpn.split(',').map(str::trim).collect();
            if names.iter().any(|s| s.is_empty() || s.len() > 255) {
                return Err(format!("Line {index}: invalid ALPN"));
            }
            tls["alpn"] = json!(names);
        }
        if let Some(fp) = v.get("fp").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            if !source::is_valid_utls_fingerprint(fp) {
                return Err(format!("Line {index}: unsupported uTLS fingerprint"));
            }
            tls["utls"] = json!({"enabled": true, "fingerprint": fp});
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
        if net.eq_ignore_ascii_case("ws") {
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
        } else if net.eq_ignore_ascii_case("grpc") {
            let mut grpc = json!({ "type": "grpc" });
            if let Some(path) = v
                .get("path")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
            {
                grpc["service_name"] = Value::String(path.to_string());
            }
            ob["transport"] = grpc;
        } else if net.eq_ignore_ascii_case("httpupgrade") {
            let mut hu = json!({ "type": "httpupgrade" });
            if let Some(path) = v
                .get("path")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
            {
                hu["path"] = Value::String(path.to_string());
            }
            if let Some(h) = v
                .get("host")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
            {
                hu["host"] = Value::String(h.to_string());
            }
            ob["transport"] = hu;
        } else if !net.is_empty() && !net.eq_ignore_ascii_case("tcp") {
            return Err(format!("Line {index}: unsupported VMess transport"));
        }
    }

    Ok((ob, false))
}

fn build_uri_transport(ty: &str, q: &UriParams<'_>) -> Option<Value> {
    if ty.eq_ignore_ascii_case("h2") {
        let mut http = json!({"type":"http"});
        if let Some(path) = q.path.as_deref() {
            http["path"] = Value::String(path.into());
        }
        if let Some(host) = q.host.as_deref() {
            http["host"] = json!([host]);
        }
        Some(http)
    } else if ty.eq_ignore_ascii_case("ws") {
        let mut ws = Map::with_capacity(3);
        ws.insert("type".into(), Value::String("ws".into()));
        if let Some(path) = q.path.as_deref() {
            ws.insert("path".into(), Value::String(path.into()));
        }
        if let Some(host) = q.host.as_deref() {
            let mut h = Map::with_capacity(1);
            h.insert("Host".into(), Value::String(host.into()));
            ws.insert("headers".into(), Value::Object(h));
        }
        Some(Value::Object(ws))
    } else if ty.eq_ignore_ascii_case("grpc") {
        let mut grpc = Map::with_capacity(2);
        grpc.insert("type".into(), Value::String("grpc".into()));
        if let Some(svc) = q.service_name.as_deref() {
            grpc.insert("service_name".into(), Value::String(svc.into()));
        }
        Some(Value::Object(grpc))
    } else if ty.eq_ignore_ascii_case("httpupgrade") {
        let mut hu = Map::with_capacity(3);
        hu.insert("type".into(), Value::String("httpupgrade".into()));
        if let Some(path) = q.path.as_deref() {
            hu.insert("path".into(), Value::String(path.into()));
        }
        if let Some(host) = q.host.as_deref() {
            hu.insert("host".into(), Value::String(host.into()));
        }
        Some(Value::Object(hu))
    } else {
        None
    }
}

pub(crate) fn decode_base64_flexible(input: &str) -> Option<String> {
    let cleaned_owned: Vec<u8>;
    let bytes: &[u8] = if input.bytes().any(|b| b.is_ascii_whitespace()) {
        cleaned_owned = input
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        &cleaned_owned
    } else {
        input.as_bytes()
    };
    if bytes.is_empty() {
        return None;
    }
    let url_safe = bytes.iter().any(|&b| b == b'-' || b == b'_');
    let padded = bytes.ends_with(b"=") && bytes.len().is_multiple_of(4);
    let primary = match (url_safe, padded) {
        (false, true) => &base64::engine::general_purpose::STANDARD,
        (false, false) => &base64::engine::general_purpose::STANDARD_NO_PAD,
        (true, true) => &base64::engine::general_purpose::URL_SAFE,
        (true, false) => &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    };
    if let Ok(decoded) = primary.decode(bytes) {
        return String::from_utf8(decoded).ok();
    }
    let fallbacks = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for eng in fallbacks {
        if let Ok(decoded) = eng.decode(bytes) {
            return String::from_utf8(decoded).ok();
        }
    }
    None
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

/// Strict RFC 3986 percent-decoding that preserves literal `+` characters and avoids
/// allocation when no `%` escape is present.
pub(crate) fn percent_decode_cow(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') {
        return Cow::Borrowed(input);
    }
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
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

#[inline]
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
