use std::collections::{BTreeMap, BTreeSet, HashMap};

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
    let root: YamlValue = serde_yaml_ng::from_str(yaml_text).map_err(|e| {
        RouteError::new(FailureStage::ParseSource, "Failed to parse Clash YAML")
            .with_detail(e.to_string())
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
    let mut outbounds: Vec<Value> = Vec::new();
    let mut known_tags: BTreeSet<String> = BTreeSet::new();
    let mut tag_counts: HashMap<String, usize> = HashMap::new();

    known_tags.insert("direct".to_string());

    if let Some(proxies) = mapping.get("proxies").and_then(|v| v.as_sequence()) {
        for p in proxies {
            if let Some(p_map) = p.as_mapping() {
                match translate_proxy(p_map) {
                    Ok(Some(mut ob)) => {
                        if let Some(raw_tag) = ob
                            .get("tag")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                        {
                            let unique_tag = if !known_tags.contains(&raw_tag) {
                                tag_counts.insert(raw_tag.clone(), 1);
                                raw_tag
                            } else {
                                let count = tag_counts.entry(raw_tag.clone()).or_insert(1);
                                loop {
                                    *count += 1;
                                    let cand = format!("{raw_tag} #{count}");
                                    if !known_tags.contains(&cand) {
                                        report.warnings.push(format!(
                                            "Duplicate or reserved proxy tag renamed to '{cand}' to satisfy sing-box uniqueness"
                                        ));
                                        break cand;
                                    }
                                }
                            };
                            ob["tag"] = Value::String(unique_tag.clone());
                            known_tags.insert(unique_tag);
                        }
                        outbounds.push(ob);
                        report.proxy_count += 1;
                    }
                    Ok(None) => {}
                    Err(msg) => report.warnings.push(msg),
                }
            }
        }
    }

    // Two-pass group translation so nested group references resolve accurately
    let raw_groups: Vec<&serde_yaml_ng::Mapping> = mapping
        .get("proxy-groups")
        .and_then(|v| v.as_sequence())
        .map(|seq| seq.iter().filter_map(|v| v.as_mapping()).collect())
        .unwrap_or_default();

    let mut group_names_seen: BTreeSet<String> = BTreeSet::new();
    let mut valid_groups: Vec<&serde_yaml_ng::Mapping> = Vec::new();
    for g in raw_groups {
        if let Some(name) = get_str(g, "name") {
            if known_tags.contains(&name) || !group_names_seen.insert(name.clone()) {
                report.warnings.push(format!(
                    "Duplicate proxy-group tag '{name}' skipped to satisfy sing-box tag uniqueness"
                ));
                continue;
            }
            valid_groups.push(g);
        }
    }
    for name in &group_names_seen {
        known_tags.insert(name.clone());
    }

    let mut primary_group_tag: Option<String> = None;
    let mut removed_groups: BTreeSet<String> = BTreeSet::new();
    for g_map in valid_groups {
        match translate_group(g_map, &known_tags) {
            Ok(Some(ob)) => {
                if let Some(tag) = ob.get("tag").and_then(|v| v.as_str())
                    && primary_group_tag.is_none()
                {
                    primary_group_tag = Some(tag.to_string());
                }
                outbounds.push(ob);
                report.group_count += 1;
            }
            Ok(None) => {}
            Err(msg) => {
                if let Some(name) = get_str(g_map, "name") {
                    known_tags.remove(&name);
                    removed_groups.insert(name);
                }
                report.warnings.push(msg);
            }
        }
    }

    // Prune any earlier group's references to groups that failed translation (Invariant I1/I28)
    if !removed_groups.is_empty() {
        for ob in &mut outbounds {
            if let Some(members) = ob.get_mut("outbounds").and_then(Value::as_array_mut) {
                members.retain(|m| {
                    m.as_str()
                        .is_some_and(|tag| !removed_groups.contains(tag) && known_tags.contains(tag))
                });
                if members.is_empty() {
                    members.push(Value::String("direct".to_string()));
                }
            }
        }
    }

    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    let default_proxy_tag = primary_group_tag.unwrap_or_else(|| "direct".to_string());

    // Referential integrity & DAG acyclicity for `dialer-proxy` -> `detour`
    let mut detour_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for ob in &mut outbounds {
        let own_tag = ob
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(detour) = ob
            .get("detour")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        {
            if detour == own_tag || !known_tags.contains(&detour) {
                report.warnings.push(format!(
                    "Removed invalid dialer-proxy/detour '{detour}' on outbound '{own_tag}'"
                ));
                if let Some(map) = ob.as_object_mut() {
                    map.remove("detour");
                }
            } else {
                // Check cycle via detour_map before accepting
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
                    report.warnings.push(format!(
                        "Removed cyclic dialer-proxy/detour '{detour}' on outbound '{own_tag}'"
                    ));
                    if let Some(map) = ob.as_object_mut() {
                        map.remove("detour");
                    }
                } else {
                    detour_map.insert(own_tag, detour);
                }
            }
        }
    }

    // 2. Pre-register explicit rule-providers (sing-box native .srs only; warn on incompatible .mrs/yaml/text)
    let mut rule_sets: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(rp_map) = mapping
        .get("rule-providers")
        .and_then(|v| v.as_mapping())
    {
        for (k, v) in rp_map {
            let Some(tag) = k.as_str() else { continue };
            if let Some(rp) = v.as_mapping()
                && let Some(url) = get_str(rp, "url") {
                    let format = get_str(rp, "format")
                        .unwrap_or_else(|| "yaml".to_string())
                        .to_lowercase();
                    let path = url.split(['?', '#']).next().unwrap_or_default().to_ascii_lowercase();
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
                                Ok(secs) if secs >= 300 => rs["update_interval"] = json!(format!("{secs}s")),
                                _ => report.warnings.push(format!(
                                    "规则集 {tag} 的刷新间隔无效或短于 5 分钟，使用内核默认间隔"
                                )),
                            }
                        }
                        rule_sets.entry(tag.to_string()).or_insert(rs);
                    } else if format == "mrs" || path.ends_with(".mrs") {
                        report.warnings.push(format!(
                            "rule-provider '{tag}' uses Mihomo binary .mrs format, which is incompatible with sing-box .srs and was skipped"
                        ));
                    } else {
                        report.warnings.push(format!(
                            "rule-provider '{tag}' uses '{format}' format; only sing-box .srs providers map automatically"
                        ));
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

    if let Some(rules_seq) = mapping
        .get(YamlValue::from("rules"))
        .and_then(|v| v.as_sequence())
    {
        for r in rules_seq {
            let Some(rule_str) = r.as_str() else {
                continue;
            };
            report.rule_count += 1;
            match translate_rule(rule_str, &default_proxy_tag, &mut rule_sets) {
                RuleTranslation::Rule(val) => route_rules.push(val),
                RuleTranslation::Final(target) => final_outbound = target,
                RuleTranslation::Skip(warn) => {
                    if let Some(w) = warn {
                        report.warnings.push(w);
                    }
                }
            }
        }
    }

    // Referential integrity: guarantee final_outbound and every rule outbound exist
    if !known_tags.contains(&final_outbound) {
        report.warnings.push(format!(
            "MATCH target '{final_outbound}' not found; fell back to '{default_proxy_tag}'"
        ));
        final_outbound = default_proxy_tag.clone();
    }

    let sanitized_rules: Vec<Value> = route_rules
        .into_iter()
        .map(|mut r| {
            if let Some(ob) = r.get("outbound").and_then(|v| v.as_str())
                && !known_tags.contains(ob) {
                    r.as_object_mut().unwrap().insert(
                        "outbound".to_string(),
                        Value::String(default_proxy_tag.clone()),
                    );
                }
            r
        })
        .collect();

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

    let result = json!({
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
        "outbounds": outbounds,
        "route": Value::Object(route_obj),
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

    Ok((result, report))
}

fn translate_proxy(p: &serde_yaml_ng::Mapping) -> Result<Option<Value>, String> {
    let name = get_str(p, "name").ok_or_else(|| "Proxy missing name".to_string())?;
    let p_type = get_str(p, "type")
        .ok_or_else(|| format!("Proxy '{name}' missing type"))?
        .to_lowercase();
    let server = get_str(p, "server").ok_or_else(|| format!("Proxy '{name}' missing server"))?;
    let port = get_u16(p, "port").ok_or_else(|| format!("Proxy '{name}' missing port"))?;

    let mut outbound = match p_type.as_str() {
        "vless" => {
            let uuid = get_str(p, "uuid").ok_or_else(|| format!("VLESS '{name}' missing uuid"))?;
            let mut obj = json!({
                "type": "vless",
                "tag": name,
                "server": server,
                "server_port": port,
                "uuid": uuid
            });
            if let Some(flow) = get_str(p, "flow")
                && !flow.is_empty() {
                    obj["flow"] = Value::String(flow);
                }
            if let Some(pe) = get_str(p, "packet-encoding") {
                obj["packet_encoding"] = Value::String(pe);
            }
            if let Some(tls) = build_tls(p) {
                obj["tls"] = tls;
            }
            if let Some(transport) = build_transport(p) {
                obj["transport"] = transport;
            }
            obj
        }
        "hysteria2" => {
            let password = get_str(p, "password")
                .ok_or_else(|| format!("Hysteria2 '{name}' missing password"))?;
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
            if let Some(obfs) = get_str(p, "obfs") {
                let mut o = json!({ "type": obfs });
                if let Some(pw) = get_str(p, "obfs-password") {
                    o["password"] = Value::String(pw);
                }
                obj["obfs"] = o;
            }
            if let Some(tls) = build_tls_force(p, true) {
                obj["tls"] = tls;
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
            if get_bool(p, "tls").unwrap_or(false)
                && let Some(tls) = build_tls(p) {
                    obj["tls"] = tls;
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
            if get_bool(p, "tls").unwrap_or(false)
                && let Some(tls) = build_tls(p) {
                    obj["tls"] = tls;
                }
            obj
        }
        "ss" => {
            let method = get_str(p, "cipher").ok_or_else(|| format!("SS '{name}' missing cipher"))?;
            let password =
                get_str(p, "password").ok_or_else(|| format!("SS '{name}' missing password"))?;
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
                get_str(p, "password").ok_or_else(|| format!("Trojan '{name}' missing password"))?;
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
            if let Some(transport) = build_transport(p) {
                obj["transport"] = transport;
            }
            obj
        }
        "vmess" => {
            let uuid = get_str(p, "uuid").ok_or_else(|| format!("VMess '{name}' missing uuid"))?;
            let security = get_str(p, "cipher").unwrap_or_else(|| "auto".to_string());
            let mut obj = json!({
                "type": "vmess",
                "tag": name,
                "server": server,
                "server_port": port,
                "uuid": uuid,
                "security": security,
                "alter_id": get_u16(p, "alterId").unwrap_or(0)
            });
            if let Some(tls) = build_tls(p) {
                obj["tls"] = tls;
            }
            if let Some(transport) = build_transport(p) {
                obj["transport"] = transport;
            }
            obj
        }
        "tuic" => {
            let uuid = get_str(p, "uuid").ok_or_else(|| format!("TUIC '{name}' missing uuid"))?;
            let password =
                get_str(p, "password").ok_or_else(|| format!("TUIC '{name}' missing password"))?;
            let mut obj = json!({
                "type": "tuic",
                "tag": name,
                "server": server,
                "server_port": port,
                "uuid": uuid,
                "password": password,
                "congestion_control": get_str(p, "congestion-controller").unwrap_or_else(|| "bbr".to_string())
            });
            if let Some(tls) = build_tls_force(p, true) {
                obj["tls"] = tls;
            }
            obj
        }
        other => {
            return Err(format!("Unsupported proxy protocol '{other}' for '{name}'"));
        }
    };

    if let Some(dialer) = get_str(p, "dialer-proxy")
        && !dialer.trim().is_empty()
        && !dialer.trim().eq_ignore_ascii_case("DIRECT")
    {
        outbound["detour"] = Value::String(dialer.trim().to_string());
    }

    Ok(Some(outbound))
}

fn build_tls(p: &serde_yaml_ng::Mapping) -> Option<Value> {
    build_tls_force(p, get_bool(p, "tls").unwrap_or(false))
}

fn build_tls_force(p: &serde_yaml_ng::Mapping, enabled: bool) -> Option<Value> {
    if !enabled {
        return None;
    }
    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));

    if let Some(sni) = get_str(p, "servername").or_else(|| get_str(p, "sni")) {
        tls.insert("server_name".to_string(), Value::String(sni));
    }
    let has_custom_ca = if let Some(ca_str) = get_str(p, "ca-str")
        && !ca_str.trim().is_empty()
    {
        tls.insert("certificate".to_string(), Value::String(ca_str));
        true
    } else if let Some(ca_path) = get_str(p, "ca")
        && !ca_path.trim().is_empty()
    {
        tls.insert("certificate_path".to_string(), Value::String(ca_path));
        true
    } else {
        false
    };
    let has_cert_fingerprint = get_str(p, "fingerprint")
        .is_some_and(|fp| !fp.trim().is_empty());
    // Clash Meta / Mihomo uses `fingerprint` (full X.509 cert SHA-256) to pin self-signed certs
    // even when `skip-cert-verify: false`. sing-box 1.14 does not yet support full-cert
    // `certificate_sha256` (only SPKI `certificate_public_key_sha256`), so enable `insecure`
    // unless a custom CA certificate was provided.
    if get_bool(p, "skip-cert-verify").unwrap_or(false)
        || (has_cert_fingerprint && !has_custom_ca)
    {
        tls.insert("insecure".to_string(), Value::Bool(true));
    }
    if let Some(alpn) = p.get(YamlValue::from("alpn")).and_then(|v| v.as_sequence()) {
        let items: Vec<Value> = alpn
            .iter()
            .filter_map(|x| x.as_str().map(|s| Value::String(s.to_string())))
            .collect();
        if !items.is_empty() {
            tls.insert("alpn".to_string(), Value::Array(items));
        }
    }
    if let Some(fp) = get_str(p, "client-fingerprint") {
        tls.insert("utls".to_string(), json!({ "enabled": true, "fingerprint": fp }));
    }
    if let Some(reality) = p
        .get(YamlValue::from("reality-opts"))
        .and_then(|v| v.as_mapping())
        && let Some(pk) = get_str(reality, "public-key") {
            let mut r = json!({ "enabled": true, "public_key": pk });
            if let Some(sid) = get_str(reality, "short-id") {
                r["short_id"] = Value::String(sid);
            }
            tls.insert("reality".to_string(), r);
        }
    Some(Value::Object(tls))
}

fn build_transport(p: &serde_yaml_ng::Mapping) -> Option<Value> {
    let net = get_str(p, "network")?.to_lowercase();
    match net.as_str() {
        "ws" => {
            let mut obj = json!({ "type": "ws" });
            if let Some(ws) = p.get(YamlValue::from("ws-opts")).and_then(|v| v.as_mapping()) {
                if let Some(path) = get_str(ws, "path") {
                    obj["path"] = Value::String(path);
                }
                if let Some(headers) = ws.get(YamlValue::from("headers")).and_then(|v| v.as_mapping())
                    && let Ok(json_h) = serde_json::to_value(headers) {
                        obj["headers"] = json_h;
                    }
            }
            Some(obj)
        }
        "grpc" => {
            let mut obj = json!({ "type": "grpc" });
            if let Some(grpc) = p.get(YamlValue::from("grpc-opts")).and_then(|v| v.as_mapping())
                && let Some(svc) = get_str(grpc, "grpc-service-name") {
                    obj["service_name"] = Value::String(svc);
                }
            Some(obj)
        }
        "httpupgrade" => {
            let mut obj = json!({ "type": "httpupgrade" });
            if let Some(ws) = p.get(YamlValue::from("ws-opts")).and_then(|v| v.as_mapping()) {
                if let Some(path) = get_str(ws, "path") {
                    obj["path"] = Value::String(path);
                }
                if let Some(headers) = ws.get(YamlValue::from("headers")).and_then(|v| v.as_mapping())
                    && let Ok(json_h) = serde_json::to_value(headers) {
                        obj["headers"] = json_h;
                    }
            }
            Some(obj)
        }
        "h2" | "http" => {
            let mut obj = json!({ "type": "http" });
            if let Some(h2) = p
                .get(YamlValue::from("h2-opts"))
                .or_else(|| p.get(YamlValue::from("http-opts")))
                .and_then(|v| v.as_mapping())
            {
                if let Some(path) = get_str(h2, "path") {
                    obj["path"] = Value::String(path);
                }
                if let Some(hosts) = h2.get(YamlValue::from("host")).and_then(|v| v.as_sequence()) {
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
        }
        _ => None,
    }
}

fn translate_group(
    g: &serde_yaml_ng::Mapping,
    known_tags: &BTreeSet<String>,
) -> Result<Option<Value>, String> {
    let name = get_str(g, "name").ok_or_else(|| "Proxy group missing name".to_string())?;
    let g_type = get_str(g, "type")
        .ok_or_else(|| format!("Group '{name}' missing type"))?
        .to_lowercase();

    let mut members: Vec<Value> = g
        .get(YamlValue::from("proxies"))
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
                .filter(|s| s != &name && known_tags.contains(s))
                .map(Value::String)
                .collect()
        })
        .unwrap_or_default();

    if members.is_empty() {
        members.push(Value::String("direct".to_string()));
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
    if r_type == "MATCH" {
        let target = rest
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_proxy);
        return RuleTranslation::Final(map_target(target));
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
    let is_reject = raw_target.eq_ignore_ascii_case("REJECT")
        || raw_target.eq_ignore_ascii_case("REJECT-DROP");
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
            obj.insert("network".to_string(), json!([payload.to_lowercase()]));
        }
        "DST-PORT" => {
            if let Some(range) = parse_port_range(payload) {
                obj.insert("port_range".to_string(), json!([range]));
            } else if let Ok(p) = payload.parse::<u16>() {
                obj.insert("port".to_string(), json!([p]));
            } else {
                return RuleTranslation::Skip(Some(format!("Invalid DST-PORT rule: {rule_str}")));
            }
        }
        "SRC-PORT" => {
            if let Some(range) = parse_port_range(payload) {
                obj.insert("source_port_range".to_string(), json!([range]));
            } else if let Ok(p) = payload.parse::<u16>() {
                obj.insert("source_port".to_string(), json!([p]));
            } else {
                return RuleTranslation::Skip(Some(format!("Invalid SRC-PORT rule: {rule_str}")));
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

    if let Some(dns_map) = mapping.get(YamlValue::from("dns")).and_then(|v| v.as_mapping()) {
        if let Some(first_local) = dns_map
            .get(YamlValue::from("direct-nameserver"))
            .or_else(|| dns_map.get(YamlValue::from("default-nameserver")))
            .and_then(|v| v.as_sequence())
            .and_then(|s| s.first())
            .and_then(|v| v.as_str())
            && let Some(ip) = extract_plain_ip(first_local) {
                servers[1]["server"] = Value::String(ip);
            }

        // Translate common `nameserver-policy` keys (e.g. `geosite:cn`, `+.example.com`),
        // respecting whether each policy points to a local/direct DNS or a remote/proxy DNS.
        if let Some(policy) = dns_map
            .get(YamlValue::from("nameserver-policy"))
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
    lower == "system"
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
        || lower.starts_with("10.")
        || lower.starts_with("192.168.")
        || lower.starts_with("127.")
        || lower.starts_with("100.100.100.100")
}

fn extract_plain_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim().split('#').next()?.trim();
    if trimmed.contains("://") {
        return None;
    }
    let host = trimmed.split(':').next()?;
    if host.parse::<std::net::IpAddr>().is_ok() {
        Some(host.to_string())
    } else {
        None
    }
}

fn map_target(raw: &str) -> String {
    if raw.eq_ignore_ascii_case("DIRECT") {
        "direct".to_string()
    } else {
        raw.to_string()
    }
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
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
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
