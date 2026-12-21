use crate::source::{invalid, validate_node};
use std::collections::{BTreeMap, HashMap, HashSet};

use core_model::{FailureStage, RouteError, RouteResult};
use serde_json::{Map, Value, json};
use serde_yaml_ng::Value as YamlValue;

#[derive(Debug, Default)]
pub struct ClashTranslationReport {
    pub warnings: Vec<String>,
    pub proxy_count: usize,
    pub group_count: usize,
    pub rule_count: usize,
}

/// Translates a Clash / Mihomo YAML document into modern `sing-box` 1.12/1.13+ JSON
/// while enforcing referential integrity (every outbound and rule_set reference resolves).
pub fn translate_clash_yaml(yaml_text: &str) -> RouteResult<(Value, ClashTranslationReport)> {
    crate::override_engine::check_yaml_alias_budget(yaml_text)?;
    let root: YamlValue = serde_yaml_ng::from_str(yaml_text).map_err(|e| {
        RouteError::new(FailureStage::ParseSource, "Failed to parse Clash YAML")
            .with_detail(format!("Line {}", e.location().map_or(0, |v| v.line())))
    })?;

    let mapping = root.as_mapping().ok_or_else(|| {
        RouteError::new(FailureStage::ParseSource, "Clash YAML root must be a map")
    })?;

    let mut report = ClashTranslationReport::default();

    let log_level = get_str(mapping, "log-level").unwrap_or_else(|| "info".to_string());
    let mixed_port = get_u16(mapping, "mixed-port").unwrap_or(7890);
    let allow_lan = get_bool(mapping, "allow-lan").unwrap_or(false);
    let listen_addr = if allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let mode = get_str(mapping, "mode").unwrap_or_else(|| "rule".to_string());

    // 1. Outbounds: proxies (deduplicated) + proxy-groups + direct
    let raw_proxies = mapping.get("proxies").and_then(|v| v.as_sequence());
    let est_proxies = raw_proxies.map_or(0, Vec::len);
    let mut warned_anytls = false;
    let mut outbounds: Vec<Value> = Vec::with_capacity(est_proxies + 16);
    let mut known_tags: HashSet<String> = HashSet::with_capacity(est_proxies + 16);
    let mut tag_counts: HashMap<String, usize> = HashMap::new();

    known_tags.insert("direct".to_string());

    if let Some(proxies) = raw_proxies {
        for (i, p) in proxies.iter().enumerate() {
            let n = i + 1;
            if let Some(p_map) = p.as_mapping() {
                match translate_proxy(p_map) {
                    Ok(Some(mut ob)) => {
                        if validate_node(&mut ob).map_err(|e| invalid(format!("Proxy {n}: {e}")))?
                            && report.warnings.len() < crate::source::MAX_ISSUES
                        {
                            report
                                .warnings
                                .push(format!("Proxy {n}: Reality defaults to chrome (uTLS)"));
                        }
                        if ob["type"] == "anytls"
                            && get_bool(p_map, "skip-cert-verify") == Some(true)
                            && report.warnings.len() < crate::source::MAX_ISSUES
                            && !warned_anytls
                        {
                            report
                                .warnings
                                .push("Proxy TLS verification enforced for AnyTLS".into());
                            warned_anytls = true;
                        }
                        if let Some(raw_tag) = ob.get("tag").and_then(|v| v.as_str()) {
                            if !known_tags.contains(raw_tag) {
                                known_tags.insert(raw_tag.to_owned());
                            } else {
                                let raw_owned = raw_tag.to_owned();
                                let count = tag_counts.entry(raw_owned.clone()).or_insert(1);
                                let unique_tag = loop {
                                    *count += 1;
                                    let cand = format!("{raw_owned} #{count}");
                                    if !known_tags.contains(&cand) {
                                        if report.warnings.len() < crate::source::MAX_ISSUES {
                                            report.warnings.push(format!(
                                                "Proxy {n}: Duplicate or reserved proxy tag renamed"
                                            ));
                                        }
                                        break cand;
                                    }
                                };
                                ob["tag"] = Value::String(unique_tag.clone());
                                known_tags.insert(unique_tag);
                            }
                        }
                        if ob
                            .get("tls")
                            .and_then(|t| t.get("insecure"))
                            .and_then(Value::as_bool)
                            == Some(true)
                            && report.warnings.len() < crate::source::MAX_ISSUES
                        {
                            report.warnings.push(format!(
                                "Proxy {n}: certificate verification disabled by source"
                            ));
                        }
                        outbounds.push(ob);
                        report.proxy_count += 1;
                    }
                    Ok(None) => return Err(invalid(format!("Proxy {n}: invalid entry"))),
                    Err(msg) => return Err(invalid(format!("Proxy {n}: {msg}"))),
                }
            } else {
                return Err(invalid(format!("Proxy {n}: invalid entry")));
            }
        }
    }
    let first = outbounds
        .first()
        .and_then(|v| v["tag"].as_str())
        .ok_or_else(|| invalid("No supported proxy nodes"))?
        .to_owned();
    let mut primary_group_tag = None;
    if let Some(groups) = mapping.get("proxy-groups") {
        let groups = groups
            .as_sequence()
            .ok_or_else(|| invalid("Invalid proxy-groups"))?;
        for group in groups {
            let g = group.as_mapping().ok_or_else(|| invalid("Invalid group"))?;
            let name = get_str(g, "name")
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| invalid("Missing group name"))?;
            if !known_tags.insert(name.clone()) {
                return Err(invalid("Duplicate group name"));
            }
            primary_group_tag.get_or_insert(name);
            let ob = translate_group(g)
                .map_err(|_| invalid("Empty or unsupported proxy group"))?
                .ok_or_else(|| invalid("Invalid proxy group"))?;
            outbounds.push(ob);
            report.group_count += 1;
        }
    }
    // Clash permits its built-in REJECT as a selectable member. A route
    // action cannot serve as a selector target, so keep a real block outbound.
    if outbounds.iter().any(|ob| {
        ob["outbounds"]
            .as_array()
            .is_some_and(|xs| xs.iter().any(|m| m == "REJECT"))
    }) {
        if !known_tags.insert("REJECT".into()) {
            return Err(invalid("Ambiguous REJECT group reference"));
        }
        outbounds.push(json!({"type":"block", "tag":"REJECT"}));
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    let default_proxy_tag = primary_group_tag.unwrap_or(first);
    crate::source::validate_graph(&outbounds)?;

    // 2. Pre-register explicit rule-providers (sing-box native .srs only; warn on incompatible .mrs/yaml/text)
    let mut rule_sets: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(rp_map) = mapping.get("rule-providers").and_then(|v| v.as_mapping()) {
        for (k, v) in rp_map {
            let Some(tag) = k.as_str() else { continue };
            if let Some(rp) = v.as_mapping()
                && let Some(url) = get_str(rp, "url")
            {
                let format = get_str(rp, "format")
                    .unwrap_or_else(|| "yaml".to_string())
                    .to_lowercase();
                let path = url
                    .split(['?', '#'])
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if format == "srs" || path.ends_with(".srs") {
                    let mut rs = json!({
                        "tag": tag,
                        "type": "remote",
                        "format": "binary",
                        "url": url
                    });
                    if default_proxy_tag != "direct" {
                        rs["http_client"] = json!({ "detour": default_proxy_tag });
                    }
                    // Clash uses seconds. Keep the same 5-minute minimum as
                    // subscription refresh and reject overflowing durations.
                    if let Some(raw) = get_str(rp, "interval") {
                        match raw.trim().parse::<u32>() {
                            Ok(secs) if secs >= 300 => {
                                rs["update_interval"] = json!(format!("{secs}s"))
                            }
                            _ => report.warnings.push(
                                "规则集的刷新间隔无效或短于 5 分钟，使用内核默认间隔".to_string(),
                            ),
                        }
                    }
                    rule_sets.entry(tag.to_string()).or_insert(rs);
                } else if format == "mrs" || path.ends_with(".mrs") {
                    report.warnings.push("rule-provider uses Mihomo binary .mrs format, which is incompatible with sing-box .srs and was skipped".to_string());
                } else {
                    report.warnings.push("Unsupported rule-provider format; only sing-box .srs providers map automatically".to_string());
                }
            }
        }
    }

    // 3. Rules
    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": "direct" }),
    ];

    let mut final_outbound = default_proxy_tag.clone();

    if mapping.get("rules").is_some_and(|v| !v.is_sequence()) {
        return Err(invalid("Invalid rules list"));
    }
    if let Some(rules_seq) = mapping.get("rules").and_then(|v| v.as_sequence()) {
        for r in rules_seq {
            let Some(rule_str) = r.as_str() else {
                return Err(invalid("Invalid rule"));
            };
            report.rule_count += 1;
            match translate_rule(rule_str, &default_proxy_tag, &mut rule_sets) {
                RuleTranslation::Rule(val) => route_rules.push(val),
                RuleTranslation::Final(target) => {
                    final_outbound = target;
                    break;
                }
                RuleTranslation::Skip(warn) => {
                    if warn.is_some() {
                        if rule_str
                            .split(',')
                            .any(|s| s.trim().to_ascii_uppercase().starts_with("REJECT"))
                            || !rule_str
                                .trim()
                                .to_ascii_uppercase()
                                .starts_with("RULE-SET,")
                        {
                            return Err(invalid(format!(
                                "Rule {}: unsupported or malformed rule",
                                report.rule_count
                            )));
                        }
                        report.warnings.push(format!(
                            "Rule {}: missing compatible .srs provider",
                            report.rule_count
                        ));
                    }
                }
            }
        }
    }

    if !known_tags.contains(&final_outbound)
        || route_rules.iter().any(|r| {
            r["outbound"]
                .as_str()
                .is_some_and(|t| !known_tags.contains(t))
        })
    {
        return Err(invalid("Missing rule or MATCH outbound target"));
    }
    let sanitized_rules = route_rules;
    report.warnings.truncate(crate::source::MAX_ISSUES);

    // 4. DNS translation (modern sing-box 1.12/1.13+ typed servers + nameserver-policy)
    let dns_proxy = super::dns_target(&outbounds, Some(&final_outbound));
    let dns_block = translate_dns(mapping, dns_proxy.as_deref(), &mut rule_sets);

    let mut route_obj = Map::new();
    if !rule_sets.is_empty() {
        route_obj.insert(
            "rule_set".to_string(),
            Value::Array(rule_sets.into_values().collect()),
        );
    }
    route_obj.insert("rules".to_string(), Value::Array(sanitized_rules));
    route_obj.insert("final".to_string(), Value::String(final_outbound));
    route_obj.insert("auto_detect_interface".to_string(), Value::Bool(true));
    route_obj.insert(
        "default_domain_resolver".to_string(),
        Value::String("local-dns".to_string()),
    );

    let mut result = json!({
        "log": {
            "level": log_level,
            "timestamp": true
        },
        "dns": dns_block,
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": listen_addr,
                "listen_port": mixed_port
            }
        ],

        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "default_mode": mode
            },
            "cache_file": {
                "enabled": true
            }
        }
    });

    result["outbounds"] = Value::Array(outbounds);
    result["route"] = Value::Object(route_obj);
    Ok((result, report))
}

fn is_present_nonempty(p: &serde_yaml_ng::Mapping, k: &str) -> bool {
    match p.get(k) {
        None | Some(YamlValue::Null) => false,
        Some(YamlValue::String(s)) => !s.trim().is_empty(),
        Some(_) => true,
    }
}

fn translate_proxy(p: &serde_yaml_ng::Mapping) -> Result<Option<Value>, String> {
    let name = get_str(p, "name").ok_or_else(|| "Proxy missing name".to_string())?;
    let p_type_raw = get_str_ref(p, "type").ok_or_else(|| "Proxy missing type".to_string())?;
    let p_type = p_type_raw.to_ascii_lowercase();
    if p_type == "hysteria" {
        return Err("Hysteria v1 is unsupported".into());
    }
    let server = get_str(p, "server").ok_or_else(|| "Proxy missing server".to_string())?;
    let port = get_u16(p, "port").ok_or_else(|| "Proxy missing port".to_string())?;

    if name.trim().is_empty() {
        return Err("missing name".into());
    }

    let tls_present = p.get("tls").is_some_and(|v| !v.is_null());
    let tls_bool = get_bool(p, "tls");
    if tls_present && tls_bool.is_none() {
        return Err("invalid TLS flag".into());
    }
    if p_type == "ss" && tls_bool == Some(true) {
        return Err("SS TLS unsupported".into());
    }
    if p_type == "hysteria2"
        && (is_present_nonempty(p, "obfs") || is_present_nonempty(p, "obfs-password"))
        && (!get_str_ref(p, "obfs").is_some_and(|v| v.eq_ignore_ascii_case("salamander"))
            || get_str_ref(p, "obfs-password").is_none_or(str::is_empty))
    {
        return Err("invalid Hysteria2 obfs".into());
    }
    if is_present_nonempty(p, "plugin") || is_present_nonempty(p, "plugin-opts") {
        return Err("unsupported plugin".into());
    }
    if get_str_ref(p, "ca-str").is_some_and(|s| s.starts_with(crate::source::PIN_PREFIX))
        || (p_type == "anytls" && is_present_nonempty(p, "ca"))
    {
        return Err("invalid certificate source".into());
    }
    let mut pin = None;
    for (k, v) in p {
        let Some(key) = k.as_str() else { continue };
        if !(key.eq_ignore_ascii_case("fingerprint")
            || key.eq_ignore_ascii_case("pinSHA256")
            || key.eq_ignore_ascii_case("pin-sha256")
            || key.eq_ignore_ascii_case("certsha256"))
            || v.is_null()
            || v.as_str().is_some_and(|v| v.trim().is_empty())
        {
            continue;
        }
        if !matches!(p_type.as_str(), "hysteria2" | "anytls")
            || pin.is_some()
            || ["ca", "ca-str", "client-fingerprint"]
                .iter()
                .any(|k| is_present_nonempty(p, k))
        {
            return Err("unsupported or conflicting certificate pin".into());
        }
        pin = Some(crate::source::certificate_pin(
            v.as_str().ok_or("invalid certificate pin")?,
            key.eq_ignore_ascii_case("fingerprint"),
            p_type == "hysteria2" && get_bool(p, "skip-cert-verify") == Some(true),
        )?);
    }
    if let Some(alpn_val) = p.get("alpn")
        && !alpn_val.is_null()
        && alpn_val.as_sequence().is_none_or(|items| {
            items
                .iter()
                .any(|item| item.as_str().is_none_or(str::is_empty))
        })
    {
        return Err("invalid TLS ALPN".into());
    }
    if p_type == "socks5" && tls_bool == Some(true) {
        return Err("SOCKS TLS unsupported".into());
    }
    if is_present_nonempty(p, "transport")
        || is_present_nonempty(p, "xhttp-opts")
        || is_present_nonempty(p, "kcp-opts")
        || is_present_nonempty(p, "quic-opts")
    {
        return Err("unsupported transport".into());
    }
    let transport = if is_present_nonempty(p, "network") {
        let net = get_str_ref(p, "network").ok_or_else(|| "unsupported transport network".to_string())?;
        if net.eq_ignore_ascii_case("tcp") {
            None
        } else if matches!(p_type.as_str(), "vmess" | "vless" | "trojan") {
            let built = build_transport(p, net)
                .ok_or_else(|| "unsupported transport network".to_string())?;
            Some(built)
        } else {
            return Err("unsupported transport network".into());
        }
    } else {
        None
    };
    let reality_val = p.get("reality-opts").filter(|v| !v.is_null());
    if let Some(r_val) = reality_val
        && (p_type != "vless"
            || tls_bool == Some(false)
            || r_val
                .as_mapping()
                .and_then(|m| get_str_ref(m, "public-key"))
                .is_none_or(str::is_empty))
    {
        return Err("missing Reality public key or conflicting TLS setting".into());
    }
    if tls_bool == Some(false)
        && matches!(p_type.as_str(), "trojan" | "hysteria2" | "tuic" | "anytls")
    {
        return Err("conflicting TLS setting".into());
    }
    let sni_a = get_str_ref(p, "sni").filter(|s| !s.is_empty());
    let sni_b = get_str_ref(p, "servername").filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (sni_a, sni_b)
        && a != b
    {
        return Err("conflicting SNI".into());
    }
    let dialer = match p.get("dialer-proxy") {
        None | Some(YamlValue::Null) => None,
        Some(YamlValue::String(s)) if s.trim().is_empty() => None,
        Some(YamlValue::String(s)) => Some(s.trim()),
        Some(_) => return Err("invalid dialer-proxy".into()),
    };
    let mut outbound = match p_type.as_str() {
        "vless" => {
            let uuid = get_str(p, "uuid").ok_or_else(|| "VLESS missing uuid".to_string())?;
            let mut obj = json!({
                "type": "vless",
                "tag": name,
                "server": server,
                "server_port": port,
                "uuid": uuid
            });
            if let Some(flow) = get_str_ref(p, "flow")
                && !flow.is_empty()
            {
                obj["flow"] = Value::String(flow.to_owned());
            }
            if let Some(pe) = get_str_ref(p, "packet-encoding") {
                obj["packet_encoding"] = Value::String(pe.to_owned());
            }
            if let Some(tls) = build_tls_force(p, tls_bool.unwrap_or(reality_val.is_some())) {
                obj["tls"] = tls;
            }
            if let Some(tr) = transport {
                obj["transport"] = tr;
            }
            obj
        }
        "anytls" => {
            let password = get_str(p, "password")
                .filter(|s| !s.is_empty())
                .ok_or("AnyTLS missing password")?;
            let mut tls = build_tls_force(p, true).unwrap();
            // Keep all nodes, including providers that request insecure TLS.
            // Such nodes must still pass the normal certificate checks.
            tls.as_object_mut().unwrap().remove("insecure");
            if let Some(pin) = pin {
                tls["certificate"] = Value::String(pin);
            }
            let mut obj = json!({"type":"anytls","tag":name,"server":server,"server_port":port,"password":password,"tls":tls});
            for (key, out) in [
                ("idle-session-check-interval", "idle_session_check_interval"),
                ("idle-session-timeout", "idle_session_timeout"),
                ("min-idle-session", "min_idle_session"),
            ] {
                if let Some(v) = p.get(key).filter(|v| !v.is_null()) {
                    let count = v
                        .as_u64()
                        .or_else(|| v.as_str()?.parse().ok())
                        .ok_or("invalid AnyTLS session option")?;
                    if key == "min-idle-session" {
                        if count > 16 {
                            return Err("AnyTLS idle session limit exceeded".into());
                        }
                        obj[out] = json!(count);
                    } else if count > 0 {
                        if count > 86400 {
                            return Err("invalid AnyTLS session duration".into());
                        }
                        obj[out] = json!(format!("{count}s"));
                    }
                }
            }
            obj
        }
        "hysteria2" => {
            let password =
                get_str(p, "password").ok_or_else(|| "Hysteria2 missing password".to_string())?;
            let mut obj = json!({
                "type": "hysteria2",
                "tag": name,
                "server": server,
                "server_port": port,
                "password": password
            });
            if let Some(up) = get_u64_mbps(p, "up") {
                obj["up_mbps"] = json!(up);
            }
            if let Some(down) = get_u64_mbps(p, "down") {
                obj["down_mbps"] = json!(down);
            }
            if let Some(obfs) = get_str_ref(p, "obfs").filter(|s| !s.is_empty()) {
                let mut o = json!({ "type": obfs.to_ascii_lowercase() });
                if let Some(pw) = get_str_ref(p, "obfs-password") {
                    o["password"] = Value::String(pw.to_owned());
                }
                obj["obfs"] = o;
            }
            if let Some(tls) = build_tls_force(p, true) {
                obj["tls"] = tls;
            }
            if let Some(pin) = pin {
                obj["tls"].as_object_mut().unwrap().remove("insecure");
                obj["tls"]["certificate"] = Value::String(pin);
            }
            obj
        }
        "socks5" => {
            let mut obj = json!({
                "type": "socks",
                "tag": name,
                "server": server,
                "server_port": port
            });
            if let Some(u) = get_str(p, "username") {
                obj["username"] = Value::String(u);
            }
            if let Some(pw) = get_str(p, "password") {
                obj["password"] = Value::String(pw);
            }
            obj
        }
        "http" => {
            let mut obj = json!({
                "type": "http",
                "tag": name,
                "server": server,
                "server_port": port
            });
            if let Some(u) = get_str(p, "username") {
                obj["username"] = Value::String(u);
            }
            if let Some(pw) = get_str(p, "password") {
                obj["password"] = Value::String(pw);
            }
            if tls_bool.unwrap_or(false)
                && let Some(tls) = build_tls_force(p, true)
            {
                obj["tls"] = tls;
            }
            obj
        }
        "ss" => {
            let method = get_str(p, "cipher").ok_or_else(|| "SS missing cipher".to_string())?;
            let password =
                get_str(p, "password").ok_or_else(|| "SS missing password".to_string())?;
            let mut obj = json!({
                "type": "shadowsocks",
                "tag": name,
                "server": server,
                "server_port": port,
                "method": method,
                "password": password
            });
            if get_bool(p, "udp-over-tcp").unwrap_or(false) {
                obj["udp_over_tcp"] = Value::Bool(true);
            }
            obj
        }
        "trojan" => {
            let password =
                get_str(p, "password").ok_or_else(|| "Trojan missing password".to_string())?;
            let mut obj = json!({
                "type": "trojan",
                "tag": name,
                "server": server,
                "server_port": port,
                "password": password
            });
            if let Some(tls) = build_tls_force(p, true) {
                obj["tls"] = tls;
            }
            if let Some(tr) = transport {
                obj["transport"] = tr;
            }
            obj
        }
        "vmess" => {
            let uuid = get_str(p, "uuid").ok_or_else(|| "VMess missing uuid".to_string())?;
            let security = get_str_ref(p, "cipher").unwrap_or("auto");
            let mut obj = json!({
                "type": "vmess",
                "tag": name,
                "server": server,
                "server_port": port,
                "uuid": uuid,
                "security": security,
                "alter_id": get_u16(p, "alterId").unwrap_or(0)
            });
            if let Some(tls) = build_tls_force(p, tls_bool.unwrap_or(false)) {
                obj["tls"] = tls;
            }
            if let Some(tr) = transport {
                obj["transport"] = tr;
            }
            obj
        }
        "tuic" => {
            let uuid = get_str(p, "uuid").ok_or_else(|| "TUIC missing uuid".to_string())?;
            let password =
                get_str(p, "password").ok_or_else(|| "TUIC missing password".to_string())?;
            let mut obj = json!({
                "type": "tuic",
                "tag": name,
                "server": server,
                "server_port": port,
                "uuid": uuid,
                "password": password,
                "congestion_control": get_str_ref(p, "congestion-controller").unwrap_or("bbr")
            });
            if let Some(tls) = build_tls_force(p, true) {
                obj["tls"] = tls;
            }
            obj
        }
        _ => {
            return Err("Unsupported proxy protocol".into());
        }
    };

    if let Some(dialer) = dialer
        && !dialer.eq_ignore_ascii_case("DIRECT")
    {
        outbound["detour"] = Value::String(dialer.to_owned());
    }

    Ok(Some(outbound))
}

fn build_tls_force(p: &serde_yaml_ng::Mapping, enabled: bool) -> Option<Value> {
    if !enabled {
        return None;
    }
    let mut tls = Map::with_capacity(6);
    tls.insert("enabled".to_string(), Value::Bool(true));

    if let Some(sni) = get_str_ref(p, "servername")
        .filter(|s| !s.is_empty())
        .or_else(|| get_str_ref(p, "sni").filter(|s| !s.is_empty()))
    {
        tls.insert("server_name".to_string(), Value::String(sni.to_owned()));
    }
    if let Some(ca_str) = get_str_ref(p, "ca-str")
        && !ca_str.trim().is_empty()
    {
        tls.insert("certificate".to_string(), Value::String(ca_str.to_owned()));
    }
    if get_bool(p, "skip-cert-verify").unwrap_or(false) {
        tls.insert("insecure".to_string(), Value::Bool(true));
    }
    if let Some(alpn) = p.get("alpn").and_then(|v| v.as_sequence()) {
        let items: Vec<Value> = alpn
            .iter()
            .filter_map(|x| x.as_str().map(|s| Value::String(s.to_string())))
            .collect();
        if !items.is_empty() {
            tls.insert("alpn".to_string(), Value::Array(items));
        }
    }
    if let Some(fp) = get_str_ref(p, "client-fingerprint").filter(|s| !s.is_empty()) {
        tls.insert(
            "utls".to_string(),
            json!({ "enabled": true, "fingerprint": fp }),
        );
    }
    if let Some(reality) = p.get("reality-opts").and_then(|v| v.as_mapping())
        && let Some(pk) = get_str_ref(reality, "public-key")
    {
        let mut r = json!({ "enabled": true, "public_key": pk });
        if let Some(sid) = get_str_ref(reality, "short-id").filter(|s| !s.is_empty()) {
            r["short_id"] = Value::String(sid.to_owned());
        }
        tls.insert("reality".to_string(), r);
    }
    Some(Value::Object(tls))
}

fn build_transport(p: &serde_yaml_ng::Mapping, net: &str) -> Option<Value> {
    if net.eq_ignore_ascii_case("ws") {
        let mut obj = json!({ "type": "ws" });
        if let Some(ws) = p.get("ws-opts").and_then(|v| v.as_mapping()) {
            if let Some(path) = get_str_ref(ws, "path") {
                obj["path"] = Value::String(path.to_owned());
            }
            if let Some(headers) = ws.get("headers").and_then(|v| v.as_mapping())
                && let Ok(json_h) = serde_json::to_value(headers)
            {
                obj["headers"] = json_h;
            }
        }
        Some(obj)
    } else if net.eq_ignore_ascii_case("grpc") {
        let mut obj = json!({ "type": "grpc" });
        if let Some(grpc) = p.get("grpc-opts").and_then(|v| v.as_mapping())
            && let Some(svc) = get_str_ref(grpc, "grpc-service-name")
        {
            obj["service_name"] = Value::String(svc.to_owned());
        }
        Some(obj)
    } else if net.eq_ignore_ascii_case("httpupgrade") {
        let mut obj = json!({ "type": "httpupgrade" });
        if let Some(ws) = p.get("ws-opts").and_then(|v| v.as_mapping()) {
            if let Some(path) = get_str_ref(ws, "path") {
                obj["path"] = Value::String(path.to_owned());
            }
            if let Some(headers) = ws.get("headers").and_then(|v| v.as_mapping())
                && let Ok(json_h) = serde_json::to_value(headers)
            {
                obj["headers"] = json_h;
            }
        }
        Some(obj)
    } else if net.eq_ignore_ascii_case("h2") || net.eq_ignore_ascii_case("http") {
        let mut obj = json!({ "type": "http" });
        if let Some(h2) = p
            .get("h2-opts")
            .or_else(|| p.get("http-opts"))
            .and_then(|v| v.as_mapping())
        {
            if let Some(path) = get_str_ref(h2, "path") {
                obj["path"] = Value::String(path.to_owned());
            }
            if let Some(hosts) = h2.get("host").and_then(|v| v.as_sequence()) {
                let items: Vec<Value> = hosts
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| Value::String(s.to_string())))
                    .collect();
                if !items.is_empty() {
                    obj["host"] = Value::Array(items);
                }
            }
        }
        Some(obj)
    } else {
        None
    }
}

fn translate_group(g: &serde_yaml_ng::Mapping) -> Result<Option<Value>, String> {
    let name = get_str(g, "name").ok_or_else(|| "Proxy group missing name".to_string())?;
    let g_type = get_str(g, "type")
        .ok_or_else(|| "Group missing type".to_string())?
        .to_lowercase();

    if g.get("proxies")
        .and_then(YamlValue::as_sequence)
        .is_none_or(|items| items.iter().any(|v| v.as_str().is_none()))
    {
        return Err("Invalid group reference".into());
    }
    let members: Vec<Value> = g
        .get("proxies")
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str())
                .map(|s| {
                    if s.eq_ignore_ascii_case("DIRECT") {
                        "direct".to_string()
                    } else {
                        s.to_string()
                    }
                })
                .map(Value::String)
                .collect()
        })
        .unwrap_or_default();

    if members.is_empty() {
        return Err("Empty group".into());
    }

    let ob = match g_type.as_str() {
        "select" | "fallback" => json!({
            "type": "selector",
            "tag": name,
            "outbounds": members
        }),
        "url-test" | "load-balance" => {
            let mut obj = json!({
                "type": "urltest",
                "tag": name,
                "outbounds": members
            });
            if let Some(url) = get_str(g, "url") {
                obj["url"] = Value::String(url);
            }
            if let Some(interval) = get_u16(g, "interval") {
                obj["interval"] = Value::String(format!("{interval}s"));
            }
            if let Some(tolerance) = get_u16(g, "tolerance") {
                obj["tolerance"] = json!(tolerance);
            }
            obj
        }
        other => return Err(format!("Unsupported group type '{other}' for '{name}'")),
    };

    Ok(Some(ob))
}

enum RuleTranslation {
    Rule(Value),
    Final(String),
    Skip(Option<String>),
}

fn parse_port_range(raw: &str) -> Option<String> {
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

fn translate_rule(
    rule_str: &str,
    default_proxy: &str,
    rule_sets: &mut BTreeMap<String, Value>,
) -> RuleTranslation {
    let trimmed = rule_str.trim();
    if trimmed.is_empty() {
        return RuleTranslation::Skip(None);
    }
    let Some((raw_type, rest)) = trimmed.split_once(',') else {
        return RuleTranslation::Skip(Some(format!("Skipped malformed rule: {rule_str}")));
    };
    let r_type = raw_type.trim().to_ascii_uppercase();
    if matches!(r_type.as_str(), "MATCH" | "FINAL") {
        let target = rest
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("");
        if matches!(
            target.to_ascii_uppercase().as_str(),
            "REJECT" | "REJECT-DROP"
        ) {
            return RuleTranslation::Skip(Some("unsupported final reject".into()));
        }
        return RuleTranslation::Final(map_target(target));
    }

    // Only flatten the non-nested Clash form. Reject unsupported clauses
    // atomically, since dropping just one would broaden a route or a reject.
    if r_type == "AND" {
        let malformed = || RuleTranslation::Skip(Some("Invalid logical rule".into()));
        let Some((body, target)) = rest.rsplit_once(',') else {
            return malformed();
        };
        let target = target.trim();
        let Some(mut parts) = body
            .trim()
            .strip_prefix('(')
            .and_then(|v| v.strip_suffix(')'))
        else {
            return malformed();
        };
        let mut rules = Vec::new();
        loop {
            let Some((term, tail)) = parts
                .trim_start()
                .strip_prefix('(')
                .and_then(|v| v.split_once(')'))
            else {
                return malformed();
            };
            let Some((kind, value)) = term.split_once(',') else {
                return malformed();
            };
            if !matches!(
                kind.trim().to_ascii_uppercase().as_str(),
                "NETWORK"
                    | "DST-PORT"
                    | "SRC-PORT"
                    | "GEOIP"
                    | "DOMAIN"
                    | "DOMAIN-SUFFIX"
                    | "DOMAIN-KEYWORD"
                    | "IP-CIDR"
                    | "IP-CIDR6"
                    | "PROCESS-NAME"
            ) || value.trim().is_empty()
                || value.contains(['(', ','])
                || rules.len() >= 64
            {
                return malformed();
            }
            let RuleTranslation::Rule(mut sub) =
                translate_rule(&format!("{term},DIRECT"), default_proxy, rule_sets)
            else {
                return malformed();
            };
            sub.as_object_mut().unwrap().remove("outbound");
            rules.push(sub);
            if tail.trim().is_empty() {
                break;
            }
            let Some(next) = tail.trim_start().strip_prefix(',') else {
                return malformed();
            };
            parts = next;
        }
        if rules.len() < 2 || target.is_empty() {
            return malformed();
        }
        let mut rule = json!({"type":"logical","mode":"and","rules":rules});
        if target.eq_ignore_ascii_case("REJECT") || target.eq_ignore_ascii_case("REJECT-DROP") {
            rule["action"] = json!("reject");
        } else {
            rule["outbound"] = json!(map_target(target));
        }
        return RuleTranslation::Rule(rule);
    }

    // For DOMAIN-REGEX, regexes may contain commas (e.g. `{1,3}`); split target from the right,
    // peeling optional trailing Clash flags (`no-resolve`, `src`).
    let (payload, raw_target) = if r_type == "DOMAIN-REGEX" {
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
            return RuleTranslation::Skip(Some(format!("Skipped malformed rule: {rule_str}")));
        };
        (pat.trim(), tgt.trim())
    } else {
        let mut parts = rest.split(',').map(str::trim);
        let Some(p) = parts.next() else {
            return RuleTranslation::Skip(Some(format!("Skipped malformed rule: {rule_str}")));
        };
        let Some(t) = parts.next() else {
            return RuleTranslation::Skip(Some(format!("Skipped malformed rule: {rule_str}")));
        };
        (p, t)
    };
    let is_reject =
        raw_target.eq_ignore_ascii_case("REJECT") || raw_target.eq_ignore_ascii_case("REJECT-DROP");
    let outbound = map_target(raw_target);

    let mut obj = Map::new();
    match r_type.as_str() {
        "DOMAIN" => {
            obj.insert("domain".to_string(), json!([payload]));
        }
        "DOMAIN-SUFFIX" => {
            obj.insert("domain_suffix".to_string(), json!([payload]));
        }
        "DOMAIN-KEYWORD" => {
            obj.insert("domain_keyword".to_string(), json!([payload]));
        }
        "DOMAIN-REGEX" => {
            obj.insert("domain_regex".to_string(), json!([payload]));
        }
        "IP-CIDR" | "IP-CIDR6" => {
            obj.insert("ip_cidr".to_string(), json!([payload]));
        }
        "SRC-IP-CIDR" => {
            obj.insert("source_ip_cidr".to_string(), json!([payload]));
        }
        "NETWORK" => {
            if !matches!(payload.to_ascii_lowercase().as_str(), "udp" | "tcp") {
                return RuleTranslation::Skip(Some("Invalid network rule".into()));
            }
            obj.insert("network".to_string(), json!([payload.to_lowercase()]));
        }
        "DST-PORT" | "SRC-PORT" => {
            let mut ports = Vec::new();
            let mut ranges = Vec::new();
            for item in payload.split('/') {
                if let Some(range) = parse_port_range(item.trim()) {
                    ranges.push(range);
                } else if let Ok(port) = item.trim().parse::<u16>() {
                    ports.push(port);
                } else {
                    return RuleTranslation::Skip(Some("Invalid port rule".into()));
                }
            }
            let prefix = if r_type == "DST-PORT" { "" } else { "source_" };
            if !ports.is_empty() {
                obj.insert(format!("{prefix}port"), json!(ports));
            }
            if !ranges.is_empty() {
                obj.insert(format!("{prefix}port_range"), json!(ranges));
            }
        }
        "PROCESS-NAME" => {
            obj.insert("process_name".to_string(), json!([payload]));
        }
        "PROCESS-PATH" => {
            obj.insert("process_path".to_string(), json!([payload]));
        }
        "GEOIP" => {
            let code = payload.to_lowercase();
            if code == "lan" || code == "private" {
                obj.insert("ip_is_private".to_string(), Value::Bool(true));
            } else {
                if !code
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return RuleTranslation::Skip(Some("Invalid GeoIP code".into()));
                }
                let tag = format!("geoip-{code}");
                rule_sets.entry(tag.clone()).or_insert_with(|| {
                    let mut rs = json!({
                        "tag": tag,
                        "type": "remote",
                        "format": "binary",
                        "url": format!("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs")
                    });
                    if default_proxy != "direct" {
                        rs["http_client"] = json!({ "detour": default_proxy });
                    }
                    rs
                });
                obj.insert("rule_set".to_string(), json!([tag]));
            }
        }
        "GEOSITE" => {
            let site = payload.to_lowercase();
            let valid_part = |s: &str| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'!'))
            };
            let valid_site = match site.split_once('@') {
                Some((base, attr)) => !attr.contains('@') && valid_part(base) && valid_part(attr),
                None => valid_part(&site),
            };
            if !valid_site {
                return RuleTranslation::Skip(Some("Invalid GeoSite code".into()));
            }
            let tag = format!("geosite-{site}");
            rule_sets.entry(tag.clone()).or_insert_with(|| {
                let mut rs = json!({
                    "tag": tag,
                    "type": "remote",
                    "format": "binary",
                    "url": format!("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs")
                });
                if default_proxy != "direct" {
                    rs["http_client"] = json!({ "detour": default_proxy });
                }
                rs
            });
            obj.insert("rule_set".to_string(), json!([tag]));
        }
        "RULE-SET" => {
            if rule_sets.contains_key(payload) {
                obj.insert("rule_set".to_string(), json!([payload]));
            } else {
                return RuleTranslation::Skip(Some(format!(
                    "Skipped RULE-SET '{payload}' because no compatible .srs provider was defined"
                )));
            }
        }
        other => {
            return RuleTranslation::Skip(Some(format!(
                "Skipped unsupported Clash rule type '{other}': {rule_str}"
            )));
        }
    }

    if is_reject {
        obj.insert("action".to_string(), Value::String("reject".to_string()));
    } else {
        obj.insert("outbound".to_string(), Value::String(outbound));
    }

    RuleTranslation::Rule(Value::Object(obj))
}

fn translate_dns(
    mapping: &serde_yaml_ng::Mapping,
    default_proxy: Option<&str>,
    rule_sets: &mut BTreeMap<String, Value>,
) -> Value {
    let mut servers = vec![
        json!({
            "tag": "remote-dns",
            "type": "https",
            "server": "1.1.1.1"
        }),
        json!({
            "tag": "local-dns",
            "type": "udp",
            "server": "223.5.5.5"
        }),
    ];

    if let Some(tag) = default_proxy {
        servers[0]["detour"] = json!(tag);
    }
    let mut dns_rules = Vec::new();

    if let Some(dns_map) = mapping.get("dns").and_then(|v| v.as_mapping()) {
        if let Some(first_local) = dns_map
            .get("direct-nameserver")
            .or_else(|| dns_map.get("default-nameserver"))
            .and_then(|v| v.as_sequence())
            .and_then(|s| s.first())
            .and_then(|v| v.as_str())
            && let Some(ip) = extract_plain_ip(first_local)
        {
            servers[1]["server"] = Value::String(ip);
        }

        // Translate common `nameserver-policy` keys (e.g. `geosite:cn`, `+.example.com`),
        // respecting whether each policy points to a local/direct DNS or a remote/proxy DNS.
        if let Some(policy) = dns_map
            .get("nameserver-policy")
            .and_then(|v| v.as_mapping())
        {
            for (k, v) in policy {
                let Some(key_str) = k.as_str() else { continue };
                let target_server = if is_local_dns_policy_value(v) {
                    "local-dns"
                } else {
                    "remote-dns"
                };
                if let Some(site) = key_str.strip_prefix("geosite:") {
                    let tag = format!("geosite-{}", site.to_lowercase());
                    if rule_sets.contains_key(&tag) {
                        dns_rules.push(json!({
                            "rule_set": [tag],
                            "server": target_server
                        }));
                    }
                } else if let Some(suffix) = key_str.strip_prefix("+.") {
                    dns_rules.push(json!({
                        "domain_suffix": [suffix],
                        "server": target_server
                    }));
                } else if !key_str.contains(':') && !key_str.contains('*') {
                    dns_rules.push(json!({
                        "domain": [key_str],
                        "server": target_server
                    }));
                }
            }
        }
    }

    if rule_sets.contains_key("geosite-cn")
        && !dns_rules
            .iter()
            .any(|r| r.pointer("/rule_set/0").and_then(|v| v.as_str()) == Some("geosite-cn"))
    {
        dns_rules.push(json!({
            "rule_set": ["geosite-cn"],
            "server": "local-dns"
        }));
    }

    json!({
        "servers": servers,
        "rules": dns_rules,
        "final": "remote-dns",
        "strategy": "prefer_ipv4"
    })
}

fn is_local_dns_policy_value(v: &YamlValue) -> bool {
    let first = match v {
        YamlValue::String(s) => s.as_str(),
        YamlValue::Sequence(seq) => seq.iter().find_map(|x| x.as_str()).unwrap_or(""),
        _ => return false,
    };
    let lower = first.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if lower.contains("#direct") {
        return true;
    }
    if lower.contains('#') {
        // Explicit non-direct detour fragment like `#Proxy` or `#AI-Exit`
        return false;
    }
    if lower == "system"
        || lower.starts_with("dhcp://")
        || lower.contains("223.5.5.5")
        || lower.contains("223.6.6.6")
        || lower.contains("119.29.29.29")
        || lower.contains("114.114.114.114")
        || lower.contains("180.76.76.76")
        || lower.contains("alidns")
        || lower.contains("dnspod")
        || lower.contains("doh.pub")
        || lower.contains("360.cn")
    {
        return true;
    }
    let stripped = lower
        .split_once("://")
        .map_or(lower.as_str(), |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or_default();
    let host = if let Some(rest) = stripped.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else if stripped.matches(':').count() == 1 {
        stripped.split(':').next().unwrap_or_default()
    } else {
        stripped
    };
    host.parse::<std::net::IpAddr>().is_ok_and(|ip| match ip.to_canonical() {
        std::net::IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(v) => {
            v.is_unique_local() || v.is_loopback() || v.is_unicast_link_local()
        }
    })
}

fn extract_plain_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim().split('#').next()?.trim();
    if trimmed.contains("://") {
        return None;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next()?
    } else if trimmed.matches(':').count() == 1 {
        trimmed.split(':').next()?
    } else {
        trimmed
    };
    host.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
}

fn map_target(raw: &str) -> String {
    if raw.eq_ignore_ascii_case("DIRECT") {
        "direct".to_string()
    } else {
        raw.to_string()
    }
}

fn get_str_ref<'a>(m: &'a serde_yaml_ng::Mapping, k: &str) -> Option<&'a str> {
    m.get(k).and_then(YamlValue::as_str)
}

fn get_str(m: &serde_yaml_ng::Mapping, k: &str) -> Option<String> {
    m.get(k).and_then(|v| match v {
        YamlValue::String(s) => Some(s.clone()),
        YamlValue::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

fn get_u16(m: &serde_yaml_ng::Mapping, k: &str) -> Option<u16> {
    m.get(k).and_then(|v| match v {
        YamlValue::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        YamlValue::String(s) => s.parse::<u16>().ok(),
        _ => None,
    })
}

fn get_u64_mbps(m: &serde_yaml_ng::Mapping, k: &str) -> Option<u64> {
    let s = get_str(m, k)?;
    let trimmed = s.trim();
    let digit_len = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    let val = trimmed[..digit_len].parse::<u64>().ok()?;
    let unit = trimmed[digit_len..].trim().to_ascii_lowercase();
    if unit.starts_with("gbps") || unit == "g" {
        val.checked_mul(1000)
    } else if unit.starts_with("kbps") || unit == "k" {
        Some((val / 1000).max(u64::from(val > 0)))
    } else {
        Some(val)
    }
}

fn get_bool(m: &serde_yaml_ng::Mapping, k: &str) -> Option<bool> {
    m.get(k).and_then(|v| match v {
        YamlValue::Bool(b) => Some(*b),
        YamlValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        YamlValue::Number(n) => n.as_u64().map(|x| x != 0),
        _ => None,
    })
}
