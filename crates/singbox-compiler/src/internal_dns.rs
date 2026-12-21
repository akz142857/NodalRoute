use core_model::profile::{InternalDnsResolver, InternalDnsSettings};
use core_model::{FailureStage, ProvenanceOrigin, RouteError, RouteResult};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};

const TAG: &str = "nodalroute-internal-dns";

pub(super) fn invalid(message: &str) -> RouteError {
    RouteError::new(FailureStage::SchemaGuard, message)
}

pub(super) fn normalize(raw: &str) -> Option<String> {
    if raw.contains('%') || raw.chars().any(char::is_whitespace) {
        return None;
    }
    let url::Host::Domain(domain) = url::Host::parse(raw).ok()? else {
        return None;
    };
    let name = domain.strip_suffix('.').unwrap_or(&domain);
    if name.len() > 253
        || name.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(name.to_owned())
}

fn suffixes(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(|c: char| c.is_whitespace() || matches!(c, ',' | '，' | ';' | '；'))
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.strip_prefix("*.")
                .or_else(|| s.strip_prefix("+."))
                .or_else(|| s.strip_prefix('.'))
                .unwrap_or(s)
        })
}

/// Also protect saved and temporarily disabled scenes from active public probes.
pub fn is_private_dns_name(settings: &InternalDnsSettings, host: &str) -> bool {
    let Some(host) = normalize(host.trim()) else {
        return false;
    };
    std::iter::once((&settings.suffixes, &settings.additional))
        .chain(settings.saved.iter().map(|s| (&s.suffixes, &s.additional)))
        .flat_map(|(first, extra)| std::iter::once(first).chain(extra.iter().map(|s| &s.suffixes)))
        .flat_map(|s| suffixes(s))
        .filter_map(normalize)
        .any(|s| {
            host == s
                || host
                    .strip_suffix(&s)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

pub fn is_protected_dns_name(settings: &core_model::AppSettings, host: &str) -> bool {
    let Some(host) = normalize(host.trim()) else {
        return false;
    };
    let matches =
        |name: &str| host == name || host.strip_suffix(name).is_some_and(|p| p.ends_with('.'));
    matches("ts.net")
        || settings
            .tailscale
            .magic_dns_suffix
            .as_deref()
            .and_then(|s| normalize(s.trim().trim_matches('.')))
            .is_some_and(|s| matches(&s))
        || settings
            .dns_override
            .custom_hosts
            .iter()
            .any(|e| normalize(e.domain.trim()).as_ref() == Some(&host))
        || is_private_dns_name(&settings.dns_override.internal, &host)
}

/// Precompiled index of protected domains from a running sing-box config's `dns.rules`.
/// Skips parsing `outbounds`, `route`, `inbounds`, etc., and answers membership in O(labels).
#[derive(Debug, Default, Clone)]
pub struct RuntimeProtectedDns {
    domains: HashSet<String>,
    suffixes: HashSet<String>,
}

#[derive(Deserialize)]
struct RuntimeDnsOnly {
    #[serde(default)]
    dns: Option<Value>,
}

impl RuntimeProtectedDns {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return None;
        }
        let parsed: RuntimeDnsOnly = serde_json::from_slice(bytes).ok()?;
        let mut out = Self::default();
        if let Some(dns) = parsed.dns {
            out.collect_rules(&dns);
        }
        Some(out)
    }

    pub fn from_value(doc: &Value) -> Option<Self> {
        if !doc.is_object() {
            return None;
        }
        let mut out = Self::default();
        out.collect_rules(&doc["dns"]);
        Some(out)
    }

    fn collect_rules(&mut self, dns: &Value) {
        // Public comparison probes must not disclose split-horizon zones.
        let local: HashSet<_> = dns["servers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| super::split_dns::local_resolver(s) && s["tag"] != "remote-dns")
            .filter_map(|s| s["tag"].as_str())
            .collect();
        for rule in dns["rules"].as_array().into_iter().flatten() {
            let server = rule["server"].as_str().unwrap_or_default();
            let protected_action = server == "hosts-dns"
                || server == "tailscale-magic-dns"
                || server.starts_with(TAG)
                || rule["action"] == "reject"
                || (local.contains(server) && rule["invert"] != true);
            if !protected_action {
                continue;
            }
            self.collect_rule_names(rule, rule["invert"] == true);
        }
    }

    fn collect_rule_names(&mut self, rule: &Value, inherited_invert: bool) {
        if inherited_invert || rule["invert"] == true {
            return;
        }
        if let Some(nested) = rule["rules"].as_array() {
            for sub in nested {
                self.collect_rule_names(sub, false);
            }
            return;
        }
        for (field, target) in [
            ("domain", &mut self.domains),
            ("domain_suffix", &mut self.suffixes),
        ] {
            let value = &rule[field];
            let list = value
                .as_array()
                .map_or(std::slice::from_ref(value), Vec::as_slice);
            for raw in list.iter().filter_map(Value::as_str) {
                let trimmed = raw.trim().trim_start_matches('.');
                if let Some(name) = normalize(trimmed) {
                    target.insert(name);
                } else {
                    let fallback = trimmed.trim_end_matches('.');
                    if !fallback.is_empty() {
                        target.insert(fallback.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    pub fn is_protected(&self, host: &str) -> bool {
        if self.domains.is_empty() && self.suffixes.is_empty() {
            return false;
        }
        let Some(host) = normalize(host.trim()) else {
            return false;
        };
        if self.domains.contains(&host) || self.suffixes.contains(&host) {
            return true;
        }
        if !self.suffixes.is_empty() {
            for (idx, b) in host.bytes().enumerate() {
                if b == b'.' && self.suffixes.contains(&host[idx + 1..]) {
                    return true;
                }
            }
        }
        false
    }
}

/// Saved preferences may be newer than the running core. Public probes must
/// honor both versions until the old process has actually retired.
pub fn protected_in_runtime(doc: &Value, host: &str) -> bool {
    RuntimeProtectedDns::from_value(doc).is_some_and(|index| index.is_protected(host))
}

// None means that a private suffix belongs only to an inactive scene.
// It must not fall through to a more general (or public) upstream.
type Policy = BTreeMap<String, Option<SocketAddr>>;

fn scene(server: &str, domains: &str, extra: &[InternalDnsResolver]) -> RouteResult<Policy> {
    let mut policy = Policy::new();
    for (raw, names) in std::iter::once((server, domains)).chain(
        extra
            .iter()
            .map(|r| (r.server.as_str(), r.suffixes.as_str())),
    ) {
        // Literal addresses avoid recursive bootstrap via public DNS.
        let raw = raw.trim();
        let server = raw
            .parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, 53))
            .or_else(|_| raw.parse::<SocketAddr>())
            .map_err(|_| invalid("请填写内网 DNS 的 IP 地址，可附加端口。"))?;
        if server.port() == 0 || server.ip().is_unspecified() || server.ip().is_multicast() {
            return Err(invalid("内网 DNS 需要有效的单播地址和非零端口。"));
        }
        let mut names = suffixes(names).peekable();
        if names.peek().is_none() {
            return Err(invalid("请至少填写一个内网域名后缀。"));
        }
        for name in names {
            let name = normalize(name).ok_or_else(|| {
                invalid("内网域名后缀无效，请填写类似 corp.example 的域名，多个域名用逗号分隔。")
            })?;
            if policy
                .insert(name, Some(server))
                .is_some_and(|prior| prior != Some(server))
            {
                return Err(invalid("同一场景中，一个域名后缀只能指定一个 DNS 地址。"));
            }
        }
    }
    Ok(policy)
}

fn parse(s: &InternalDnsSettings) -> RouteResult<Policy> {
    let mut policy = scene(&s.server, &s.suffixes, &s.additional)?;
    if !s.saved.is_empty() && s.name.trim().is_empty() {
        return Err(invalid("请为每个 DNS 场景设置不同的名称。"));
    }
    let mut names = HashSet::from([s.name.trim().to_lowercase()]);
    for saved in &s.saved {
        if saved.name.trim().is_empty() || !names.insert(saved.name.trim().to_lowercase()) {
            return Err(invalid("请为每个 DNS 场景设置不同的名称。"));
        }
        for name in scene(&saved.server, &saved.suffixes, &saved.additional)?.into_keys() {
            policy.entry(name).or_insert(None);
        }
    }
    Ok(policy)
}

pub fn validate_internal_dns(settings: &InternalDnsSettings) -> RouteResult<()> {
    if settings.enabled {
        parse(settings)?;
    }
    Ok(())
}

// Dialing a proxy or a DNS server bypasses normal DNS rules. Pin its
// bootstrap to the same literal private upstream, never to the profile's
// default resolver or to a detour that would receive the private name.
fn pin_bootstrap(
    entries: &mut [Value],
    policy: &Policy,
    upstreams: &BTreeMap<SocketAddr, String>,
) -> RouteResult<()> {
    for entry in entries {
        let Some(host) = entry["server"].as_str().and_then(normalize) else {
            continue;
        };
        let mut suffix = host.as_str();
        loop {
            if let Some(addr) = policy.get(suffix) {
                let Some(addr) = addr else {
                    return Err(invalid(
                        "代理或解析器属于未启用的内网 DNS 场景，请先切换场景。",
                    ));
                };
                if entry["detour"].as_str().is_some_and(|v| !v.is_empty()) {
                    return Err(invalid(
                        "内网代理或解析器经过其他代理时无法保证本地解析，请改用 IP 地址。",
                    ));
                }
                entry["domain_resolver"] = json!({"server":upstreams[addr],"disable_cache":true});
                break;
            }
            let Some((_, parent)) = suffix.split_once('.') else {
                break;
            };
            suffix = parent;
        }
    }
    Ok(())
}

pub(super) fn apply(
    doc: &mut Value,
    settings: &InternalDnsSettings,
    injected: &mut Vec<(String, ProvenanceOrigin)>,
) -> RouteResult<()> {
    if !settings.enabled {
        return Ok(());
    }
    let policy = parse(settings)?;
    let mut ordered = policy.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|(s, _)| std::cmp::Reverse(s.matches('.').count()));
    let mut groups: Vec<(Option<SocketAddr>, Vec<&String>)> = vec![];
    for (name, &dest) in ordered {
        match groups.last_mut() {
            Some((prior, names)) if *prior == dest => names.push(name),
            _ => groups.push((dest, vec![name])),
        }
    }
    let servers = doc
        .pointer_mut("/dns/servers")
        .and_then(Value::as_array_mut)
        .filter(|servers| !servers.is_empty())
        .ok_or_else(|| invalid("当前配置没有默认 DNS。请先设置常规 DNS，再使用内网分流。"))?;
    let mut upstreams = BTreeMap::new();
    let mut dns_rules = Vec::new();
    let mut route_rules = Vec::new();
    let mut direct = Vec::new();
    for (dest, names) in groups {
        if let Some(addr) = dest {
            let n = upstreams.len();
            if let std::collections::btree_map::Entry::Vacant(slot) = upstreams.entry(addr) {
                let tag = if n == 0 {
                    TAG.to_owned()
                } else {
                    format!("{TAG}-{}", n + 1)
                };
                if servers.iter().any(|s| s["tag"] == tag) {
                    return Err(invalid("内网 DNS 与已有服务器名称冲突，请检查配置。"));
                }
                servers.push(
                    json!({"type":"udp","tag":tag,"server":addr.ip(),"server_port":addr.port()}),
                );
                direct.push(json!({"type":"direct", "tag":format!("{tag}-direct"),"domain_resolver":{"server":tag, "disable_cache":true}}));
                slot.insert(tag);
            }
            dns_rules.push(
                json!({"domain_suffix":names, "server":upstreams[&addr], "disable_cache":true}),
            );
            route_rules
                .push(json!({"domain_suffix":names,"action":"resolve","disable_cache":true}));
            route_rules.push(json!({"domain_suffix":names,"action":"route","outbound":format!("{}-direct",upstreams[&addr])}));
        } else {
            dns_rules.push(json!({"domain_suffix":names,"action":"reject"}));
            route_rules.push(json!({"domain_suffix":names,"action":"reject"}));
        }
    }
    pin_bootstrap(servers, &policy, &upstreams)?;
    let hosts = servers
        .iter()
        .any(|s| s["tag"] == "hosts-dns" && s["type"] == "hosts");
    let magic = servers.iter().any(|s| {
        s["tag"] == "tailscale-magic-dns"
            && s["type"] == "udp"
            && s["server"] == "100.100.100.100"
            && s.get("detour").is_none()
    });
    let rules = doc["dns"]
        .as_object_mut()
        .unwrap()
        .entry("rules")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| invalid("当前配置的 DNS 规则格式无效。"))?;
    let pos = rules
        .iter()
        .take_while(|r| {
            (hosts && r["server"] == "hosts-dns") || (magic && r["server"] == "tailscale-magic-dns")
        })
        .count();
    rules.splice(pos..pos, dns_rules);

    // Resolve before global routing to keep private names off proxy-side DNS.
    // Re-run the managed DNS rules so Hosts, MagicDNS and inactive child domains
    // keep exactly the same precedence for CONNECT requests as for DNS packets.
    if let Some(outbounds) = doc.get_mut("outbounds").and_then(Value::as_array_mut) {
        pin_bootstrap(outbounds, &policy, &upstreams)?;
        if outbounds
            .iter()
            .any(|o| direct.iter().any(|d| d["tag"] == o["tag"]))
        {
            return Err(invalid("内网直连与已有出站名称冲突，请检查配置。"));
        }
        outbounds.extend(direct);
        if doc["route"].is_null() {
            doc["route"] = json!({});
        }
        let rules = doc["route"]
            .as_object_mut()
            .and_then(|r| r.entry("rules").or_insert_with(|| json!([])).as_array_mut())
            .ok_or_else(|| invalid("当前配置的路由规则格式无效。"))?;
        let pos = rules
            .iter()
            .take_while(|r| super::is_route_preamble(r) || r["action"] == "reject")
            .count();
        injected.extend(
            route_rules
                .iter()
                .map(|r| (r.to_string(), ProvenanceOrigin::RuntimeInjected)),
        );
        rules.splice(pos..pos, route_rules);
    }
    // Namespace the kernel's persistent FakeIP state, never flush the OS cache.
    if doc
        .pointer("/experimental/cache_file")
        .is_some_and(Value::is_object)
    {
        struct HashWriter(Sha256);
        impl std::io::Write for HashWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.update(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut w = HashWriter(Sha256::new());
        w.0.update(settings.name.trim().as_bytes());
        w.0.update(b":");
        let _ = serde_json::to_writer(&mut w, &doc["dns"]);
        let digest = hex::encode(w.0.finalize());
        if let Some(cache) = doc
            .pointer_mut("/experimental/cache_file")
            .and_then(Value::as_object_mut)
        {
            cache.insert("cache_id".into(), json!(digest));
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_dns_is_opt_in_and_never_the_default() {
        let mut cfg = InternalDnsSettings::default();
        let mut doc = json!({"dns":{"servers":[{"tag":"main"},{"type":"hosts","tag":"hosts-dns"},{"type":"udp","server":"100.100.100.100","tag":"tailscale-magic-dns"}],"rules":[
            {"server":"hosts-dns"},{"server":"tailscale-magic-dns"},
            {"clash_mode":"global","server":"main"},{"server":"fakeip-dns"}]}});
        let original = doc.clone();
        apply(&mut doc, &cfg, &mut vec![]).unwrap();
        assert_eq!(doc, original);
        cfg.enabled = true;
        cfg.server = "[fd00::53]:5353".into();
        cfg.suffixes = "*.Corp.Example.,corp.example，lan".into();
        apply(&mut doc, &cfg, &mut vec![]).unwrap();
        assert_eq!(doc["dns"]["servers"][0]["tag"], "main");
        assert_eq!(doc["dns"]["servers"][3]["server"], "fd00::53");
        assert_eq!(doc["dns"]["servers"][3]["server_port"], 5353);
        assert_eq!(
            doc["dns"]["rules"][2],
            json!({"domain_suffix":["corp.example","lan"],"server":TAG,"disable_cache":true})
        );
        assert!(apply(&mut doc, &cfg, &mut vec![]).is_err());
        assert!(apply(&mut json!({"dns":{"servers":[]}}), &cfg, &mut vec![]).is_err());
        for invalid in ["", "*", ".", "a..b", "https://corp.example", "10.0.0.1"] {
            cfg.suffixes = invalid.to_string();
            assert!(validate_internal_dns(&cfg).is_err());
        }
        cfg.suffixes = "corp.example".into();
        for invalid in ["", "0.0.0.0", "10.1.2.3:0", "resolver.example"] {
            cfg.server = invalid.to_string();
            assert!(validate_internal_dns(&cfg).is_err());
        }
    }

    #[test]
    fn legacy_scene_is_preserved_and_domain_matching_is_label_aware() {
        let mut legacy: InternalDnsSettings = serde_json::from_value(json!({
            "enabled":true,"server":"10.0.0.53","suffixes":"*.Bücher.Example., example.org"
        }))
        .unwrap();
        assert!(legacy.saved.is_empty() && legacy.additional.is_empty());
        let rules = parse(&legacy).unwrap();
        assert_eq!(rules["xn--bcher-kva.example"].unwrap().port(), 53);
        assert!(is_private_dns_name(&legacy, "a.XN--BCHER-KVA.EXAMPLE."));
        assert!(is_private_dns_name(&legacy, "bücher.example"));
        assert!(!is_private_dns_name(&legacy, "notexample.org"));
        assert!(!is_private_dns_name(&legacy, "example.org.other.invalid"));
        legacy.additional.push(InternalDnsResolver {
            server: "127.0.0.2".into(),
            suffixes: "xn--bcher-kva.example".into(),
        });
        assert!(parse(&legacy).is_err());
    }

    #[test]
    fn scene_change_isolates_fakeip_and_blocks_more_specific_inactive_names() {
        let mut settings: InternalDnsSettings=serde_json::from_value(json!({
            "enabled":true, "name":"Work", "server":"10.0.0.53","suffixes":"corp.invalid",
            "saved":[{"name":"Home","server":"127.0.0.1","suffixes":"corp.invalid, home.corp.invalid",
                "additional":[{"server":"127.0.0.2","suffixes":"home.arpa"}]}]
        })).unwrap();
        let input = json!({"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"clash_mode":"global","outbound":"proxy"}]},
            "dns":{"servers":[{"tag":"main"},{"type":"udp","tag":"hosts-dns","server":"192.0.2.1"}],
                "rules":[{"server":"hosts-dns"}]},
            "experimental":{"cache_file":{"enabled":true,"store_fakeip":true}}});
        let mut first = input.clone();
        apply(&mut first, &settings, &mut vec![]).unwrap();
        assert_eq!(first["dns"]["rules"][0]["action"], "reject");
        assert_eq!(first["route"]["rules"][0]["action"], "reject");
        assert_eq!(first["dns"]["rules"][1]["server"], TAG);
        assert_eq!(first["route"]["rules"][1]["action"], "resolve");
        assert_eq!(
            first["route"]["rules"][2]["outbound"],
            format!("{TAG}-direct")
        );
        let trace = crate::rule_lab::simulate_rule_lab_in_mode(
            &first,
            &[],
            &core_model::RuleLabInput {
                target: "git.corp.invalid".into(),
                port: Some(443),
                network: "tcp".into(),
                process_name: None,
            },
            core_model::RoutingMode::Global,
        );
        assert_eq!(trace.dns_server.as_deref(), Some(TAG));
        assert_eq!(trace.final_outbound, format!("{TAG}-direct"));
        let mut second = input;
        settings.name = "Remote".into();
        apply(&mut second, &settings, &mut vec![]).unwrap();
        assert_ne!(
            first["experimental"]["cache_file"]["cache_id"],
            second["experimental"]["cache_file"]["cache_id"]
        );
        settings.name = " home ".into();
        assert!(validate_internal_dns(&settings).is_err());
        settings.enabled = false;
        assert!(is_private_dns_name(&settings, "router.home.arpa"));
    }

    #[test]
    fn private_proxy_and_resolver_bootstrap_do_not_use_public_default() {
        let settings: InternalDnsSettings = serde_json::from_value(json!({
            "enabled":true,"server":"10.2.0.53","suffixes":"corp.invalid",
            "additional":[{"server":"10.2.0.54","suffixes":"private.corp.invalid"}]
        }))
        .unwrap();
        let mut doc = json!({"dns":{"servers":[{"type":"https","tag":"main","server":"dns.corp.invalid"}]},
            "outbounds":[{"type":"http","tag":"proxy","server":"proxy.private.corp.invalid","server_port":1234}],
            "route":{"default_domain_resolver":"public"}});
        let mut invalid = doc.clone();
        invalid["outbounds"][0]["detour"] = json!("other");
        assert!(apply(&mut invalid, &settings, &mut vec![]).is_err());
        apply(&mut doc, &settings, &mut vec![]).unwrap();
        let inner = &doc["outbounds"][0]["domain_resolver"]["server"];
        let outer = &doc["dns"]["servers"][0]["domain_resolver"]["server"];
        assert_eq!(inner, TAG);
        assert_eq!(outer, &format!("{TAG}-2"));
    }

    #[test]
    fn runtime_protected_dns_index_matches_value_and_rejects_non_objects() {
        let doc = json!({
            "dns": {
                "rules": [
                    {"domain_suffix": [".Corp.Example", "old.example.org"], "server": "nodalroute-internal-dns"},
                    {"domain": ["printer.example.org"], "server": "hosts-dns"},
                    {"domain_suffix": "inactive.example.org", "action": "reject"},
                    {"domain_suffix": "public.example.org", "server": "remote-dns"}
                ]
            },
            "outbounds": [{"tag": "proxy", "type": "direct"}]
        });
        let bytes = serde_json::to_vec(&doc).unwrap();
        let index = RuntimeProtectedDns::from_bytes(&bytes).unwrap();
        for host in [
            "api.corp.example",
            "corp.example",
            "vpn.old.example.org",
            "printer.example.org",
            "sub.printer.example.org",
            "foo.inactive.example.org",
            "public.example.org",
            "notold.example.org",
            "www.apple.com",
        ] {
            assert_eq!(
                index.is_protected(host),
                protected_in_runtime(&doc, host),
                "mismatch on {host}"
            );
        }
        assert!(index.is_protected("api.corp.example"));
        assert!(!index.is_protected("sub.printer.example.org"));
        assert!(!index.is_protected("public.example.org"));
        assert!(RuntimeProtectedDns::from_bytes(b"[]").is_none());
        assert!(RuntimeProtectedDns::from_bytes(b"null").is_none());
        assert!(RuntimeProtectedDns::from_bytes(b"{invalid").is_none());
    }
}
