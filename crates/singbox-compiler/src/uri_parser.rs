use std::collections::{BTreeMap, HashMap, HashSet};

use base64::Engine;
use core_model::{FailureStage, RouteError, RouteResult};
use serde_json::{Value, json};
use url::Url;

use crate::ir::{
    ProxyNode, ProxyProtocol, RealityConfig, TlsConfig, TransportConfig, normalize_ss_plugin,
    normalize_vless_flow, parse_mbps, parse_obfs_param_headers, parse_server_ports,
};
use crate::singbox_emitter::emit_proxy_node;

/// Resolves a subscription URL, unwrapping Shadowrocket's `sub://` and `shadowrocket://add/sub://`
/// wrappers into a validated `http://` or `https://` URL plus an optional remark label.
pub fn decode_subscription_url(raw: &str) -> RouteResult<(String, Option<String>)> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            "Subscription URL is empty",
        ));
    }

    let unwrapped = strip_prefix_ignore_ascii_case(trimmed, "shadowrocket://add/").unwrap_or(trimmed);

    if let Some(sub_rest) = strip_prefix_ignore_ascii_case(unwrapped, "sub://") {
        let (before_frag, frag) = match sub_rest.split_once('#') {
            Some((a, b)) => (a, Some(percent_decode(b))),
            None => (sub_rest, None),
        };
        let (payload, query_str) = before_frag.split_once('?').unwrap_or((before_frag, ""));
        let query = parse_query_params(query_str);
        let remark = frag
            .filter(|s| !s.trim().is_empty())
            .or_else(|| q_get(&query, &["remark", "remarks"]));

        let decoded_url = decode_base64_flexible(&percent_decode(payload))
            .ok_or_else(|| {
                RouteError::new(
                    FailureStage::SubscriptionFetch,
                    "Invalid Base64 payload in Shadowrocket sub:// URL",
                )
            })?
            .trim()
            .to_string();

        let parsed = Url::parse(&decoded_url).map_err(|e| {
            RouteError::new(
                FailureStage::SubscriptionFetch,
                "Decoded Shadowrocket sub:// link is not a valid URL",
            )
            .with_detail(e.to_string())
        })?;
        if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
            return Err(RouteError::new(
                FailureStage::SubscriptionFetch,
                format!(
                    "Decoded sub:// URL uses unsupported scheme '{}'; only http/https allowed",
                    parsed.scheme()
                ),
            ));
        }
        return Ok((decoded_url, remark));
    }

    let parsed = Url::parse(unwrapped).map_err(|e| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            "Invalid subscription URL format",
        )
        .with_detail(e.to_string())
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            format!(
                "Unsupported URL scheme '{}'; only http/https/sub:// allowed",
                parsed.scheme()
            ),
        ));
    }
    if !parsed.has_host() {
        return Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            "Subscription URL is missing a host",
        ));
    }
    Ok((unwrapped.to_string(), None))
}

/// Parses a plain or Base64-encoded list of node URIs (including Shadowrocket share formats)
/// via the canonical [`ProxyNode`] IR into a `sing-box` 1.13+ JSON skeleton with deduplicated tags
/// (Invariant I1).
pub fn parse_uri_subscription(raw: &str) -> RouteResult<(Value, Vec<String>)> {
    let decoded = maybe_decode_base64(raw);
    let mut outbounds = Vec::new();
    let mut tags = Vec::new();
    let mut used_tags = HashSet::new();
    let mut tag_counts: HashMap<String, usize> = HashMap::new();
    let mut warnings = Vec::new();

    for (idx, line) in decoded.lines().enumerate() {
        let trimmed = line.trim().trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
            || is_shadowrocket_metadata_line(trimmed)
        {
            continue;
        }
        match parse_single_uri(trimmed, idx + 1) {
            Ok(Some(mut node)) => {
                let base = if node.tag.eq_ignore_ascii_case("Proxy")
                    || node.tag.eq_ignore_ascii_case("direct")
                {
                    format!("{}-node", node.tag)
                } else {
                    node.tag.clone()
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
                node.tag = unique.clone();
                tags.push(unique);
                outbounds.push(emit_proxy_node(&node));
            }
            Ok(None) => {}
            Err(w) => warnings.push(w),
        }
    }

    if outbounds.is_empty() {
        let mut err = RouteError::new(
            FailureStage::ParseSource,
            "No supported proxy nodes found in URI subscription",
        );
        if !warnings.is_empty() {
            err = err.with_detail(warnings[..warnings.len().min(5)].join("\n"));
        }
        return Err(err);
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

fn is_shadowrocket_metadata_line(trimmed: &str) -> bool {
    let upper = trimmed.to_ascii_uppercase();
    upper.starts_with("STATUS=") || upper.starts_with("REMARKS=") || upper.starts_with("MAX=")
}

fn maybe_decode_base64(raw: &str) -> String {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.contains("://") {
        return trimmed.to_string();
    }
    decode_base64_flexible(trimmed).unwrap_or_else(|| trimmed.to_string())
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

pub(crate) fn parse_single_uri(uri_str: &str, index: usize) -> Result<Option<ProxyNode>, String> {
    let trimmed = uri_str.trim();
    let normalized = strip_prefix_ignore_ascii_case(trimmed, "shadowrocket://add/").unwrap_or(trimmed);
    let Some((raw_scheme, rest)) = normalized.split_once("://") else {
        return Err(format!("Line {index}: invalid URI (missing scheme)"));
    };
    let scheme = raw_scheme.trim().to_ascii_lowercase();

    match scheme.as_str() {
        "vmess" => parse_vmess_uri(rest, index).map(Some),
        "vless" => parse_vless_uri(rest, index).map(Some),
        "ss" => parse_ss_uri(rest, index).map(Some),
        "trojan" | "trojan-go" => parse_trojan_uri(rest, index).map(Some),
        "hy2" | "hysteria2" => parse_hysteria2_uri(rest, index).map(Some),
        "hysteria" => parse_hysteria1_uri(rest, index).map(Some),
        "tuic" => parse_tuic_uri(rest, index).map(Some),
        "anytls" => parse_anytls_uri(rest, index).map(Some),
        "socks" | "socks5" | "socks5h" => parse_socks_uri(&scheme, rest, index).map(Some),
        "http" | "https" => parse_http_uri(&scheme, rest, index).map(Some),
        "ssr" => Err(format!(
            "Line {index}: ShadowsocksR (ssr://) is not supported by sing-box and was skipped"
        )),
        "snell" => Err(format!(
            "Line {index}: Snell (snell://) is not supported by sing-box and was skipped"
        )),
        "wg" | "wireguard" => Err(format!(
            "Line {index}: WireGuard URI ({scheme}://) is not supported in URI import and was skipped"
        )),
        other => Err(format!("Line {index}: unsupported URI scheme '{other}'")),
    }
}

fn split_uri_parts(rest: &str) -> (&str, HashMap<String, String>, Option<String>) {
    let (without_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(percent_decode(b))),
        None => (rest, None),
    };
    let (main_part, query_str) = without_frag.split_once('?').unwrap_or((without_frag, ""));
    (main_part, parse_query_params(query_str), frag)
}

fn resolve_tag(
    frag: Option<String>,
    query: &HashMap<String, String>,
    fallback: String,
) -> String {
    frag.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| q_get(query, &["remarks", "remark", "ps"]))
        .unwrap_or(fallback)
}

fn parse_vless_uri(rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);
    let decoded_main;
    let authority = if main_part.contains('@') {
        main_part
    } else if let Some(dec) = decode_base64_flexible(&percent_decode(main_part))
        && dec.contains('@')
    {
        decoded_main = dec;
        decoded_main.as_str()
    } else {
        return Err(format!("Line {index}: invalid vless:// URI (missing '@')"));
    };

    let (raw_user, raw_hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| format!("Line {index}: vless:// missing '@'"))?;
    let user_decoded = percent_decode(raw_user);
    let uuid = match user_decoded.split_once(':') {
        Some((prefix, id))
            if prefix.eq_ignore_ascii_case("auto") || prefix.eq_ignore_ascii_case("none") =>
        {
            id.to_string()
        }
        _ => user_decoded,
    };
    if uuid.is_empty() {
        return Err(format!("Line {index}: vless:// missing uuid"));
    }

    let (server, server_port) = split_host_port_with_default(raw_hostport, Some(443))
        .ok_or_else(|| format!("Line {index}: invalid vless:// host:port"))?;
    let tag = resolve_tag(frag, &query, format!("vless-{server}-{server_port}-{index}"));
    let flow = q_get(&query, &["flow"])
        .and_then(|f| normalize_vless_flow(&f))
        .or_else(|| {
            (q_get(&query, &["xtls"]).as_deref() == Some("2"))
                .then(|| "xtls-rprx-vision".to_string())
        });

    let sec = q_get(&query, &["security"])
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let has_pbk = q_get(&query, &["pbk", "publickey", "public-key"]).is_some();
    let tls_on = sec == "tls" || sec == "reality" || q_bool(&query, &["tls"]) || has_pbk;

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Vless {
            uuid,
            flow,
            packet_encoding: q_get(&query, &["packetencoding", "packet_encoding", "packet-encoding"]),
            tls: tls_on.then(|| build_uri_tls(&query, has_pbk)),
            transport: build_uri_transport(&query),
        },
    })
}

fn parse_trojan_uri(rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);
    let (raw_user, raw_hostport) = main_part
        .rsplit_once('@')
        .ok_or_else(|| format!("Line {index}: trojan:// missing '@'"))?;
    let password = percent_decode(raw_user);
    if password.is_empty() {
        return Err(format!("Line {index}: trojan:// missing password"));
    }
    let (server, server_port) = split_host_port_with_default(raw_hostport, Some(443))
        .ok_or_else(|| format!("Line {index}: invalid trojan:// host:port"))?;
    let tag = resolve_tag(frag, &query, format!("trojan-{server}-{server_port}-{index}"));

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Trojan {
            password,
            tls: build_uri_tls(&query, false),
            transport: build_uri_transport(&query),
        },
    })
}

fn parse_hysteria2_uri(rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);
    let (raw_user, raw_hostport) = main_part
        .rsplit_once('@')
        .ok_or_else(|| format!("Line {index}: hysteria2:// missing '@'"))?;
    let password = percent_decode(raw_user);
    let (server, server_port) = split_host_port_with_default(raw_hostport, Some(443))
        .ok_or_else(|| format!("Line {index}: invalid hysteria2:// host:port"))?;
    let tag = resolve_tag(frag, &query, format!("hy2-{server}-{server_port}-{index}"));

    let mut tls = build_uri_tls(&query, false);
    if q_get(&query, &["pinsha256"]).is_some() {
        tls.insecure = true;
    }

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Hysteria2 {
            password,
            up_mbps: q_get(&query, &["upmbps", "up", "up_mbps"]).and_then(|s| parse_mbps(&s)),
            down_mbps: q_get(&query, &["downmbps", "down", "down_mbps"])
                .and_then(|s| parse_mbps(&s)),
            server_ports: q_get(&query, &["mport", "ports"])
                .map(|s| parse_server_ports(&s))
                .unwrap_or_default(),
            obfs_type: q_get(&query, &["obfs"]),
            obfs_password: q_get(&query, &["obfs-password", "obfsparam", "obfs_password"]),
            tls,
        },
    })
}

fn parse_hysteria1_uri(rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);
    let (user_opt, raw_hostport) = match main_part.rsplit_once('@') {
        Some((u, hp)) => (Some(percent_decode(u)), hp),
        None => (None, main_part),
    };
    let (server, server_port) = split_host_port_with_default(raw_hostport, Some(443))
        .ok_or_else(|| format!("Line {index}: invalid hysteria:// host:port"))?;
    let tag = resolve_tag(
        frag,
        &query,
        format!("hysteria-{server}-{server_port}-{index}"),
    );

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Hysteria {
            auth_str: q_get(&query, &["auth", "auth_str"])
                .or(user_opt)
                .filter(|s| !s.is_empty()),
            up_mbps: q_get(&query, &["upmbps", "up"])
                .and_then(|s| parse_mbps(&s))
                .unwrap_or(50),
            down_mbps: q_get(&query, &["downmbps", "down"])
                .and_then(|s| parse_mbps(&s))
                .unwrap_or(100),
            obfs: q_get(&query, &["obfsparam"]),
            tls: build_uri_tls(&query, false),
        },
    })
}

fn parse_tuic_uri(rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);
    let (raw_user, raw_hostport) = main_part
        .rsplit_once('@')
        .ok_or_else(|| format!("Line {index}: tuic:// missing '@'"))?;
    let decoded_user = percent_decode(raw_user);
    let (uuid, password) = match decoded_user.split_once(':') {
        Some((u, p)) => (u.to_string(), p.to_string()),
        None => (decoded_user, String::new()),
    };
    if uuid.is_empty() {
        return Err(format!("Line {index}: tuic:// missing uuid"));
    }
    let (server, server_port) = split_host_port_with_default(raw_hostport, Some(443))
        .ok_or_else(|| format!("Line {index}: invalid tuic:// host:port"))?;
    let tag = resolve_tag(frag, &query, format!("tuic-{server}-{server_port}-{index}"));

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Tuic {
            uuid,
            password,
            congestion_control: q_get(&query, &["congestion_control", "congestion-controller"])
                .unwrap_or_else(|| "bbr".to_string()),
            udp_relay_mode: q_get(&query, &["udp_relay_mode", "udp-relay-mode"]),
            zero_rtt_handshake: q_bool(&query, &["reduce_rtt", "reduce-rtt", "zero_rtt_handshake"]),
            tls: build_uri_tls(&query, false),
        },
    })
}

fn parse_anytls_uri(rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);
    let (raw_user, raw_hostport) = main_part
        .rsplit_once('@')
        .ok_or_else(|| format!("Line {index}: anytls:// missing '@'"))?;
    let password = percent_decode(raw_user);
    if password.is_empty() {
        return Err(format!("Line {index}: anytls:// missing password"));
    }
    let (server, server_port) = split_host_port_with_default(raw_hostport, Some(443))
        .ok_or_else(|| format!("Line {index}: invalid anytls:// host:port"))?;
    let tag = resolve_tag(
        frag,
        &query,
        format!("anytls-{server}-{server_port}-{index}"),
    );

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::AnyTls {
            password,
            tls: build_uri_tls(&query, false),
        },
    })
}

fn parse_socks_uri(scheme: &str, rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);
    let (username, password, server, server_port) =
        parse_shadowrocket_or_plain_authority(main_part, None)
            .ok_or_else(|| format!("Line {index}: invalid {scheme}:// URI"))?;
    let tag = resolve_tag(
        frag,
        &query,
        format!("{scheme}-{server}-{server_port}-{index}"),
    );

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Socks {
            username: username.filter(|s| !s.is_empty()),
            password: password.filter(|s| !s.is_empty()),
        },
    })
}

fn parse_http_uri(scheme: &str, rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);
    let without_trailing_slash = main_part.trim_end_matches('/');
    if without_trailing_slash.contains('/') && without_trailing_slash.contains(':') {
        return Err(format!(
            "Line {index}: '{scheme}://' contains a URL path and is not a proxy node"
        ));
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (username, password, server, server_port) =
        parse_shadowrocket_or_plain_authority(main_part, Some(default_port))
            .ok_or_else(|| format!("Line {index}: invalid {scheme}:// proxy URI"))?;
    let tag = resolve_tag(
        frag,
        &query,
        format!("{scheme}-{server}-{server_port}-{index}"),
    );
    let tls_on = scheme == "https" || q_bool(&query, &["tls"]);

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Http {
            username: username.filter(|s| !s.is_empty()),
            password: password.filter(|s| !s.is_empty()),
            tls: tls_on.then(|| build_uri_tls(&query, false)),
        },
    })
}

fn parse_shadowrocket_or_plain_authority(
    main_part: &str,
    default_port: Option<u16>,
) -> Option<(Option<String>, Option<String>, String, u16)> {
    let trimmed = main_part.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.contains('@')
        && !trimmed.contains(':')
        && let Some(decoded) = decode_base64_flexible(&percent_decode(trimmed))
        && decoded.contains(':')
    {
        return parse_plain_authority(&decoded, default_port);
    }
    parse_plain_authority(trimmed, default_port)
}

fn parse_plain_authority(
    authority: &str,
    default_port: Option<u16>,
) -> Option<(Option<String>, Option<String>, String, u16)> {
    if let Some((raw_user, raw_hostport)) = authority.rsplit_once('@') {
        let p_user = percent_decode(raw_user);
        let decoded_user = if p_user.contains(':') {
            p_user
        } else if let Some(b64) = decode_base64_flexible(&p_user)
            && b64.contains(':')
        {
            b64
        } else {
            p_user
        };
        let (u, p) = match decoded_user.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(decoded_user), None),
        };
        let (host, port) = split_host_port_with_default(raw_hostport, default_port)?;
        Some((u, p, host, port))
    } else {
        let (host, port) = split_host_port_with_default(authority, default_port)?;
        Some((None, None, host, port))
    }
}

fn parse_ss_uri(rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);
    let (method, password, server, server_port) =
        if let Some((userinfo, hostport)) = main_part.rsplit_once('@') {
            let p_user = percent_decode(userinfo);
            let decoded_user = if p_user.contains(':') {
                p_user
            } else {
                decode_base64_flexible(&p_user)
                    .ok_or_else(|| format!("Line {index}: invalid base64 userinfo in ss://"))?
            };
            let (m, pw) = decoded_user
                .split_once(':')
                .ok_or_else(|| format!("Line {index}: ss:// userinfo missing method:password"))?;
            let (h, p) = split_host_port(hostport)
                .ok_or_else(|| format!("Line {index}: invalid ss:// host:port"))?;
            (m.to_string(), pw.to_string(), h, p)
        } else {
            let decoded = decode_base64_flexible(&percent_decode(main_part))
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

    let (plugin, plugin_opts) = if let Some(plugin_raw) = q_get(&query, &["plugin"]) {
        let (pname, popts) = plugin_raw
            .split_once(';')
            .unwrap_or((plugin_raw.as_str(), ""));
        match normalize_ss_plugin(pname) {
            Some(p) => (
                Some(p.to_string()),
                (!popts.trim().is_empty()).then(|| popts.trim().to_string()),
            ),
            None => (None, None),
        }
    } else if let Some(obfs) = q_get(&query, &["obfs"]) {
        let lower = obfs.to_ascii_lowercase();
        if matches!(lower.as_str(), "http" | "tls") {
            let mut opts = vec![format!("obfs={lower}")];
            if let Some(h) = q_get(&query, &["obfsparam", "obfs-host", "host"]) {
                opts.push(format!("obfs-host={h}"));
            }
            if let Some(p) = q_get(&query, &["path", "obfs-uri"]) {
                opts.push(format!("obfs-uri={p}"));
            }
            (Some("obfs-local".to_string()), Some(opts.join(";")))
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    let tag = resolve_tag(frag, &query, format!("ss-{server}-{server_port}-{index}"));
    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Shadowsocks {
            method,
            password,
            udp_over_tcp: q_bool(&query, &["uot", "udp-over-tcp"]),
            plugin,
            plugin_opts,
        },
    })
}

fn parse_vmess_uri(rest: &str, index: usize) -> Result<ProxyNode, String> {
    let (main_part, query, frag) = split_uri_parts(rest);

    if query.is_empty()
        && !main_part.contains('@')
        && let Some(decoded) = decode_base64_flexible(&percent_decode(main_part))
        && decoded.trim_start().starts_with('{')
    {
        return parse_vmess_json(&decoded, frag, index);
    }

    let decoded_main;
    let authority = if main_part.contains('@') {
        main_part
    } else if let Some(dec) = decode_base64_flexible(&percent_decode(main_part)) {
        if dec.trim_start().starts_with('{') {
            return parse_vmess_json(&dec, frag, index);
        }
        decoded_main = dec;
        decoded_main.as_str()
    } else {
        return Err(format!("Line {index}: invalid base64 vmess:// payload"));
    };

    let (raw_user, raw_hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| format!("Line {index}: invalid vmess:// URI (missing '@')"))?;
    let decoded_user = percent_decode(raw_user);
    let (security, uuid) = match decoded_user.split_once(':') {
        Some((m, id)) => (
            if m.trim().is_empty() {
                "auto".to_string()
            } else {
                m.trim().to_string()
            },
            id.trim().to_string(),
        ),
        None => (
            q_get(&query, &["encryption", "cipher", "scy", "method"])
                .unwrap_or_else(|| "auto".to_string()),
            decoded_user.trim().to_string(),
        ),
    };
    if uuid.is_empty() {
        return Err(format!("Line {index}: vmess:// missing uuid"));
    }

    let (server, server_port) = split_host_port(raw_hostport)
        .ok_or_else(|| format!("Line {index}: invalid vmess:// host:port"))?;
    let alter_id = q_get(&query, &["alterid", "alter-id", "aid"])
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let tag = resolve_tag(frag, &query, format!("vmess-{server}-{server_port}-{index}"));
    let tls_on = q_bool(&query, &["tls"])
        || q_get(&query, &["security"]).is_some_and(|s| s.eq_ignore_ascii_case("tls"));

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Vmess {
            uuid,
            security,
            alter_id,
            tls: tls_on.then(|| build_uri_tls(&query, false)),
            transport: build_uri_transport(&query),
        },
    })
}

fn parse_vmess_json(decoded: &str, frag: Option<String>, index: usize) -> Result<ProxyNode, String> {
    let v: Value = serde_json::from_str(decoded)
        .map_err(|e| format!("Line {index}: invalid vmess:// JSON ({e})"))?;

    let server = v
        .get("add")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Line {index}: vmess:// missing 'add'"))?
        .to_string();
    let server_port = v
        .get("port")
        .and_then(|x| {
            x.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| x.as_str().and_then(|s| s.trim().parse::<u16>().ok()))
        })
        .ok_or_else(|| format!("Line {index}: vmess:// missing valid 'port'"))?;
    let uuid = v
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Line {index}: vmess:// missing 'id'"))?
        .to_string();
    let alter_id = v
        .get("aid")
        .or_else(|| v.get("alterId"))
        .and_then(|x| {
            x.as_u64()
                .or_else(|| x.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        })
        .unwrap_or(0);
    let security = v
        .get("scy")
        .or_else(|| v.get("cipher"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_string();
    let tag = v
        .get("ps")
        .or_else(|| v.get("remarks"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| frag.filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| format!("vmess-{server}-{server_port}-{index}"));

    let tls_enabled = match v.get("tls") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) != 0,
        Some(Value::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "tls" | "1" | "true")
        }
        _ => false,
    };
    let tls = tls_enabled.then(|| {
        let server_name = v
            .get("sni")
            .or_else(|| v.get("peer"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                v.get("host")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_string);
        let insecure = ["insecure", "allowInsecure", "skip-cert-verify"]
            .iter()
            .any(|k| match v.get(*k) {
                Some(Value::Bool(b)) => *b,
                Some(Value::Number(n)) => n.as_u64().unwrap_or(0) != 0,
                Some(Value::String(s)) => {
                    matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                }
                _ => false,
            });
        let alpn = v
            .get("alpn")
            .and_then(Value::as_str)
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        TlsConfig {
            server_name,
            insecure,
            alpn,
            utls_fingerprint: v
                .get("fp")
                .or_else(|| v.get("fingerprint"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            ..Default::default()
        }
    });

    let net = v
        .get("net")
        .or_else(|| v.get("obfs"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    let header_type = v
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let path_str = v
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let host_str = v
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let transport = match (net.as_deref(), header_type.as_str()) {
        (Some("ws" | "websocket"), _) => {
            let mut headers = BTreeMap::new();
            if let Some(h) = host_str {
                headers.insert("Host".to_string(), h);
            }
            if let Some(op) = v.get("obfsParam").and_then(Value::as_str) {
                parse_obfs_param_headers(op, &mut headers);
            }
            Some(TransportConfig::Ws {
                path: path_str,
                headers,
            })
        }
        (Some("grpc"), _) => Some(TransportConfig::Grpc {
            service_name: path_str,
        }),
        (Some("httpupgrade"), _) => Some(TransportConfig::HttpUpgrade {
            path: path_str,
            host: host_str,
            headers: BTreeMap::new(),
        }),
        (Some("h2" | "http"), _) | (Some("tcp"), "http") => Some(TransportConfig::Http {
            path: path_str,
            hosts: host_str
                .map(|h| {
                    h.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
        }),
        _ => None,
    };

    Ok(ProxyNode {
        tag,
        server,
        server_port,
        detour: None,
        protocol: ProxyProtocol::Vmess {
            uuid,
            security,
            alter_id,
            tls,
            transport,
        },
    })
}

fn build_uri_tls(query: &HashMap<String, String>, include_reality: bool) -> TlsConfig {
    let alpn = q_get(query, &["alpn"])
        .map(|raw| {
            raw.split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let reality = if include_reality {
        q_get(query, &["pbk", "publickey", "public-key"]).map(|public_key| RealityConfig {
            public_key,
            short_id: q_get(query, &["sid", "shortid", "short-id"]),
        })
    } else {
        None
    };

    TlsConfig {
        server_name: q_get(query, &["sni", "peer", "servername"]),
        insecure: q_bool(
            query,
            &["insecure", "allowinsecure", "allow_insecure", "skip-cert-verify"],
        ),
        alpn,
        utls_fingerprint: q_get(query, &["fp", "fingerprint", "client-fingerprint"]),
        reality,
        ..Default::default()
    }
}

fn build_uri_transport(query: &HashMap<String, String>) -> Option<TransportConfig> {
    let raw_kind = q_get(query, &["type", "obfs", "net"])
        .map(|s| s.to_ascii_lowercase())
        .or_else(|| q_bool(query, &["ws"]).then(|| "ws".to_string()))?;

    match raw_kind.as_str() {
        "ws" | "websocket" => {
            let mut headers = BTreeMap::new();
            if let Some(host) = q_get(query, &["host", "wshost", "ws-host"]) {
                headers.insert("Host".to_string(), host);
            }
            if let Some(op) = q_get(query, &["obfsparam", "obfs-param"]) {
                parse_obfs_param_headers(&op, &mut headers);
            }
            Some(TransportConfig::Ws {
                path: q_get(query, &["path", "wspath", "ws-path"]),
                headers,
            })
        }
        "grpc" => Some(TransportConfig::Grpc {
            service_name: q_get(
                query,
                &[
                    "servicename",
                    "service-name",
                    "grpc-service-name",
                    "path",
                    "obfsparam",
                ],
            ),
        }),
        "httpupgrade" => Some(TransportConfig::HttpUpgrade {
            path: q_get(query, &["path"]),
            host: q_get(query, &["host", "obfsparam"]),
            headers: BTreeMap::new(),
        }),
        "h2" | "http" => Some(TransportConfig::Http {
            path: q_get(query, &["path"]),
            hosts: q_get(query, &["host", "obfsparam"])
                .map(|h| {
                    h.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
        }),
        _ => None,
    }
}

fn parse_query_params(raw_query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw_query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k).trim().to_ascii_lowercase();
        if !key.is_empty() {
            map.insert(key, percent_decode(v));
        }
    }
    map
}

fn q_get(query: &HashMap<String, String>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|&k| {
        query
            .get(k)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    })
}

fn q_bool(query: &HashMap<String, String>, keys: &[&str]) -> bool {
    keys.iter().any(|&k| {
        query
            .get(k)
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    })
}

fn split_host_port(hostport: &str) -> Option<(String, u16)> {
    split_host_port_with_default(hostport, None)
}

fn split_host_port_with_default(hostport: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let trimmed = hostport.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once("]:") {
            return Some((h.to_string(), p.parse::<u16>().ok()?));
        }
        if let Some(h) = rest.strip_suffix(']')
            && let Some(port) = default_port
            && !h.is_empty()
        {
            return Some((h.to_string(), port));
        }
        return None;
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.is_empty() {
            return None;
        }
        return Some((h.to_string(), p.parse::<u16>().ok()?));
    }
    Some((trimmed.to_string(), default_port?))
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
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

    #[test]
    fn parses_shadowrocket_native_uris_via_canonical_ir() {
        let sr_vmess = base64::engine::general_purpose::STANDARD
            .encode("auto:11111111-2222-3333-4444-555555555555@vm.example.com:443");
        let sr_vless = base64::engine::general_purpose::STANDARD
            .encode("auto:22222222-2222-3333-4444-555555555555@vl.example.com:443");
        let sr_socks =
            base64::engine::general_purpose::STANDARD.encode("user1:pass1@198.51.100.10:1080");
        let sr_https =
            base64::engine::general_purpose::STANDARD.encode(":@proxy.example.com:443");

        let lines = [
            "STATUS=↑:10GB,↓:20GB,TOT:100GB".to_string(),
            "REMARKS=MyAirport".to_string(),
            format!(
                "vmess://{sr_vmess}?remarks=SR-VMess&obfs=websocket&obfsParam=%7B%22Host%22%3A%22cdn.example.com%22%7D&path=/ws&tls=1&peer=sni.example.com&alterId=0&allowInsecure=1"
            ),
            format!(
                "shadowrocket://add/vless://{sr_vless}?remarks=SR-VLESS&tls=1&peer=apple.com&xtls=2&pbk=pubKey123&sid=01ab"
            ),
            "ss://aes-256-gcm%3Amysecret@ss.example.com:8388?obfs=http&obfsParam=bing.com&remarks=SR-SS".to_string(),
            "trojan://tjpass@tj.example.com:443?peer=tj.example.com&allowInsecure=1&obfs=websocket&path=/t&obfsParam=ws.tj.example.com#SR-Trojan".to_string(),
            "hy2://hypass@hy.example.com:443?peer=hy.example.com&mport=10000-20000&obfs=salamander&obfs-password=obfspw#SR-HY2".to_string(),
            "anytls://anypass@any.example.com:443?peer=any.example.com&insecure=1#SR-AnyTLS".to_string(),
            format!("socks://{sr_socks}?remarks=SR-Socks"),
            format!("https://{sr_https}?remarks=SR-HTTPS&peer=proxy.example.com"),
        ]
        .join("\n");

        let encoded = base64::engine::general_purpose::STANDARD.encode(lines);
        let (doc, warnings) = parse_uri_subscription(&encoded).unwrap();
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        crate::diff_and_guard::verify_referential_integrity(&doc).unwrap();

        let outbounds = doc["outbounds"].as_array().unwrap();
        assert_eq!(
            outbounds.iter().find(|o| o["tag"] == "SR-VMess").unwrap()["transport"]["headers"]["Host"],
            "cdn.example.com"
        );
        let vl = outbounds.iter().find(|o| o["tag"] == "SR-VLESS").unwrap();
        assert_eq!(vl["flow"], "xtls-rprx-vision");
        assert_eq!(vl["tls"]["utls"]["fingerprint"], "chrome");
        let ss = outbounds.iter().find(|o| o["tag"] == "SR-SS").unwrap();
        assert_eq!(ss["plugin"], "obfs-local");
        assert_eq!(
            outbounds.iter().find(|o| o["tag"] == "SR-HY2").unwrap()["server_ports"][0],
            "10000:20000"
        );
        assert_eq!(
            outbounds.iter().find(|o| o["tag"] == "SR-AnyTLS").unwrap()["type"],
            "anytls"
        );
        assert_eq!(
            outbounds.iter().find(|o| o["tag"] == "SR-Socks").unwrap()["username"],
            "user1"
        );
        let https = outbounds.iter().find(|o| o["tag"] == "SR-HTTPS").unwrap();
        assert!(https.get("username").is_none());
        assert_eq!(https["tls"]["server_name"], "proxy.example.com");
    }

    #[test]
    fn decodes_shadowrocket_sub_and_add_links() {
        let target = "https://sub.example.com/api/v1/client/subscribe?token=abc123";
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target);
        let (url1, remark1) =
            decode_subscription_url(&format!("sub://{b64}?remark=My%20Airport")).unwrap();
        assert_eq!(url1, target);
        assert_eq!(remark1.as_deref(), Some("My Airport"));

        let (url2, remark2) =
            decode_subscription_url(&format!("shadowrocket://add/sub://{b64}#BackupSub")).unwrap();
        assert_eq!(url2, target);
        assert_eq!(remark2.as_deref(), Some("BackupSub"));
    }
}
