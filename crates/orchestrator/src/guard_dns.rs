//! A session-local DNS rule set changes no selectors, routes or PF allowances.
//! The two answers to the reserved probe are local even during a failed reload.
use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::IpAddr;

const SET: &str = "nr-protected-dns";
const CHECK: &str = "nodalroute-guard.invalid";

pub(super) fn path(dir: &Path, secret: &str) -> PathBuf {
    let id = hex::encode(&Sha256::digest(secret.as_bytes())[..16]);
    dir.join(format!("{id}.tun-dns.json"))
}

fn flag(enabled: bool) -> Value {
    // A disabled set matches no DNS name, including root.
    json!({"version":3,"rules":[{"domain_regex":if enabled {".*"} else {"a^"}}]})
}

fn unavailable() -> RouteError {
    RouteError::new(
        FailureStage::TunStart,
        "无法核验防漂移 DNS 规则，请重新开启 TUN 后重试。",
    )
}

fn eligible_transport(s: &Value) -> bool {
    matches!(
        s["type"].as_str(),
        Some("https" | "tls" | "tcp" | "udp" | "h3" | "quic")
    ) && !s["tag"].as_str().is_some_and(|t| {
        t.starts_with("nodalroute-internal-dns")
            || t == "tailscale-magic-dns"
            || t == "nr-lan-system"
    })
}

fn public_ip(s: &Value) -> bool {
    eligible_transport(s)
        && s["server"]
            .as_str()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_some_and(|ip| !net_probe::is_bogon_ip(ip.to_canonical()))
}

fn resolver_tag(s: &Value) -> Option<&str> {
    s["domain_resolver"]
        .as_str()
        .or_else(|| s["domain_resolver"]["server"].as_str())
}

fn public_domain(s: &Value, public_ips: &HashSet<&str>) -> bool {
    if !eligible_transport(s) {
        return false;
    }
    let Some(host) = s["server"].as_str() else {
        return false;
    };
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let trimmed = host.trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || !trimmed.contains('.')
        || trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".lan")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".home.arpa")
        || trimmed.ends_with(".ts.net")
    {
        return false;
    }
    resolver_tag(s).is_some_and(|tag| public_ips.contains(tag))
}

fn needs_guard(servers: &[Value], global: &str) -> bool {
    let public_ips: HashSet<&str> = servers
        .iter()
        .filter(|s| public_ip(s))
        .filter_map(|s| s["tag"].as_str())
        .collect();
    let guarded_ips: HashSet<&str> = servers
        .iter()
        .filter(|s| public_ip(s) && s["detour"] != global)
        .filter_map(|s| s["tag"].as_str())
        .collect();
    !guarded_ips.is_empty()
        || servers.iter().any(|s| {
            public_domain(s, &public_ips)
                && (s["detour"] != global
                    || resolver_tag(s).is_some_and(|tag| guarded_ips.contains(tag)))
        })
}

fn clone_guarded_server(
    server: &Value,
    tag: &str,
    global: &str,
    targets: &HashMap<String, String>,
) -> Value {
    let mut via = server.clone();
    // Keep subscription zones on the same resolver. A standard DNS
    // endpoint can use TCP even with a TCP-only protected transport.
    if server["type"] == "udp" && server["server_port"].as_u64().unwrap_or(53) == 53 {
        // The built-in AliDNS endpoint also serves DoH on the same
        // address. Avoid plaintext DNS interception at the proxy exit.
        if server["server"] == "223.5.5.5" {
            via["type"] = json!("https");
            via["server_port"] = json!(443);
            via["path"] = json!("/dns-query");
        } else {
            via["type"] = json!("tcp");
        }
    }
    via["detour"] = json!(global);
    via["tag"] = json!(tag);
    // Remap domain_resolver onto the guarded bootstrap server so resolving a
    // domain-named DoH/DoT server never emits direct packets under PF.
    if let Some(resolver) = via.get_mut("domain_resolver") {
        if let Some(name) = resolver.as_str() {
            if let Some(mapped) = targets.get(name) {
                *resolver = json!(mapped);
            }
        } else if let Some(name) = resolver["server"].as_str()
            && let Some(mapped) = targets.get(name)
        {
            resolver["server"] = json!(mapped);
        }
    }
    // Direct dialer options are incompatible with a detour.
    via.as_object_mut().unwrap().retain(|k, _| {
        matches!(
            k.as_str(),
            "tag"
                | "type"
                | "server"
                | "server_port"
                | "detour"
                | "domain_resolver"
                | "tls"
                | "path"
                | "headers"
                | "method"
                | "client_subnet"
        )
    });
    via
}

// Keep each rule at its existing priority. An earlier reject, hosts response,
// MagicDNS or private split zone must never fall through to public DNS.
fn wrap_rule(rule: &Value, guard: Value, server_override: Option<&str>) -> Value {
    let mut test = rule.clone();
    let fields = test.as_object_mut().unwrap();
    let mut action = json!({});
    if let Some(tag) = server_override {
        fields.remove("server");
        action["server"] = json!(tag);
    } else if let Some(server) = fields.remove("server") {
        action["server"] = server;
    }
    for key in [
        "action",
        "tag",
        "strategy",
        "disable_cache",
        "rewrite_ttl",
        "client_subnet",
        "timeout",
    ] {
        if let Some(v) = fields.remove(key) {
            action[key] = v;
        }
    }
    let mut checks = vec![guard];
    if !fields.is_empty() {
        checks.push(test);
    }
    action["type"] = json!("logical");
    action["mode"] = json!("and");
    action["rules"] = json!(checks);
    action
}

pub(super) fn install(doc: &mut Value, file: &Path, limit_doh: bool) -> RouteResult<bool> {
    let Some(global) = link_monitor::LinkPaths::from_config(doc).global else {
        return Ok(false);
    };
    let Some(servers) = doc["dns"]["servers"].as_array() else {
        return Ok(false);
    };
    let default = doc["dns"]["final"]
        .as_str()
        .or_else(|| servers.first()?["tag"].as_str());
    let public_ips: HashSet<&str> = servers
        .iter()
        .filter(|s| public_ip(s))
        .filter_map(|s| s["tag"].as_str())
        .collect();
    let mut extra = vec![];
    let mut targets = HashMap::new();
    // Pass 1: IP-literal public resolvers (including bootstrap resolvers).
    for server in servers.iter().filter(|s| public_ip(s)) {
        let Some(name) = server["tag"].as_str() else {
            continue;
        };
        if server["detour"] == global {
            continue;
        }
        let tag = format!("{SET}-{}", extra.len());
        if servers.iter().any(|s| s["tag"] == tag) {
            return Err(unavailable());
        }
        extra.push(clone_guarded_server(server, &tag, &global, &targets));
        targets.insert(name.to_owned(), tag);
    }
    // Pass 2: domain-named public resolvers backed by a public IP bootstrap.
    for server in servers.iter().filter(|s| public_domain(s, &public_ips)) {
        let Some(name) = server["tag"].as_str() else {
            continue;
        };
        let needs_bootstrap_remap = resolver_tag(server).is_some_and(|r| targets.contains_key(r));
        if server["detour"] == global && !needs_bootstrap_remap {
            continue;
        }
        let tag = format!("{SET}-{}", extra.len());
        if servers.iter().any(|s| s["tag"] == tag) {
            return Err(unavailable());
        }
        extra.push(clone_guarded_server(server, &tag, &global, &targets));
        targets.insert(name.to_owned(), tag);
    }
    if targets.is_empty() {
        return Ok(false);
    }
    // An upstream 1.14+ DoH transport renews its HTTP pool on deadline.
    // Limit only generated, protected IP-based HTTPS actions. Do not override
    // subscription timeouts, evaluate twice, or add a fallback resolver.
    let doh: HashSet<&str> = extra
        .iter()
        .filter(|s| s["type"] == "https" && public_ip(s))
        .filter_map(|s| s["tag"].as_str())
        .collect();
    let guarded_action = |mut action: Value, tag: &str| {
        if limit_doh
            && doc["dns"]["timeout"].is_null()
            && action["timeout"].is_null()
            && doh.contains(tag)
        {
            action["timeout"] = json!("5s");
        }
        action
    };
    let mut out = Vec::new();
    for (enabled, ip) in [(true, "192.0.2.2"), (false, "192.0.2.3")] {
        let mut test = json!({"domain":CHECK,"query_type":"A","action":"predefined",
            "answer":[format!("{CHECK}. 0 IN A {ip}")]});
        if enabled {
            test = json!({"type":"logical","mode":"and","rules":[{"domain":CHECK,"query_type":"A"},{"rule_set":SET}],
                "action":"predefined","answer":test["answer"]});
        }
        out.push(test);
    }
    for rule in doc["dns"]["rules"].as_array().into_iter().flatten() {
        let action = rule["action"].as_str();
        if matches!(action, None | Some("route" | "evaluate"))
            && let Some(tag) = rule["server"].as_str().and_then(|name| targets.get(name))
        {
            let guarded = wrap_rule(rule, json!({"rule_set": SET}), Some(tag));
            out.push(guarded_action(guarded, tag));
            if action == Some("evaluate") {
                // Evaluate is non-terminal: gate the original rule on the
                // inverse of SET so protected sessions never double-evaluate
                // or dial the unguarded upstream.
                out.push(wrap_rule(
                    rule,
                    json!({"rule_set": SET, "invert": true}),
                    None,
                ));
                continue;
            }
        }
        out.push(rule.clone());
    }
    if let Some(tag) = default.and_then(|s| targets.get(s)) {
        out.push(guarded_action(json!({"rule_set":SET,"server":tag}), tag));
    }
    if doc["route"]["rule_set"].is_null() {
        doc["route"]["rule_set"] = json!([]);
    }
    let sets = doc["route"]["rule_set"]
        .as_array_mut()
        .ok_or_else(unavailable)?;
    if sets.iter().any(|s| s["tag"] == SET) {
        return Err(unavailable());
    }
    sets.push(json!({"tag":SET,"type":"local","format":"source","path":file}));
    if doc["dns"]["servers"].as_array().unwrap().len() == 1
        && doc["route"]["default_domain_resolver"].is_null()
    {
        doc["route"]["default_domain_resolver"] = doc["dns"]["servers"][0]["tag"].clone();
    }
    doc["dns"]["servers"].as_array_mut().unwrap().extend(extra);
    doc["dns"]["rules"] = json!(out);
    vault::save_json_atomic(file, &flag(false))?;
    Ok(true)
}

fn registered(doc: &Value, file: &Path) -> bool {
    doc["route"]["rule_set"].as_array().is_some_and(|sets| {
        sets.iter().any(|s| {
            s["tag"] == SET
                && s["type"] == "local"
                && s["format"] == "source"
                && s["path"].as_str() == file.to_str()
        })
    })
}

// An upgrade can attach to an old launchd process. Changing the saved TUN
// config would invalidate its pinned fingerprint. Require one fresh TUN start.
pub(super) fn check_stage(doc: &Value, file: &Path, global: &str) -> RouteResult<()> {
    let needed = tun_provider::dns::supports_default_dns(doc)
        && doc["dns"]["servers"]
            .as_array()
            .is_some_and(|list| needs_guard(list, global));
    if !doc.is_object() || (needed && (!file.is_file() || !registered(doc, file))) {
        return Err(unavailable());
    }
    Ok(())
}

// Recover a crash during the authorization sheet or after PF release. Never
// follow a path supplied by the profile or change another controller's set.
pub(super) async fn reconcile(doc: &Value, file: &Path) -> RouteResult<()> {
    if !registered(doc, file) {
        return Ok(());
    }
    let enabled = tun_provider::kill_switch::installed();
    if vault::load_json_or_default::<Value>(file)? != flag(enabled) {
        switch(file, enabled).await?;
    }
    Ok(())
}

async fn confirmed(enabled: bool) -> bool {
    let expected = if enabled { "192.0.2.2" } else { "192.0.2.3" };
    for ms in [50, 100, 200, 400, 800] {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
        let output = tokio::process::Command::new("/usr/bin/dig")
            .env("HOME", "/var/empty")
            .args([
                "-b",
                "172.19.0.1",
                "@172.19.0.2",
                "nodalroute-guard.invalid.",
                "A",
                "+short",
                "+tries=1",
                "+time=1",
            ])
            .kill_on_drop(true)
            .output()
            .await;
        if output.is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == expected
        }) {
            return true;
        }
    }
    false
}

pub(super) async fn switch(file: &Path, enabled: bool) -> RouteResult<()> {
    vault::save_json_atomic(file, &flag(enabled))?;
    if !confirmed(enabled).await {
        return Err(unavailable());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> Value {
        json!({
            "outbounds":[{"type":"selector","tag":"GLOBAL","outbounds":["proxy"]},
                {"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1}],
            "route":{"rules":[{"action":"hijack-dns"},{"clash_mode":"global","outbound":"GLOBAL"}]},
            "dns":{"servers":[
                {"tag":"local-dns","type":"udp","server":"223.5.5.5"},
                {"tag":"remote-dns","type":"https","server":"1.1.1.1","detour":"proxy"},
                {"tag":"tailscale-magic-dns","type":"udp","server":"100.100.100.100"},
                {"tag":"office","type":"udp","server":"10.1.1.1"}],
                "rules":[{"domain_suffix":"ts.net","server":"tailscale-magic-dns"},
                    {"domain_suffix":"office.cn","server":"office"},
                    {"domain_suffix":"cn","server":"local-dns","disable_cache":true}],
                "final":"remote-dns"}
        })
    }
    #[test]
    fn old_or_missing_guard_requires_a_new_session() {
        let dir = tempfile::tempdir().unwrap();
        let file = path(dir.path(), "one");
        let mut doc = profile();
        doc["inbounds"] = json!([{"type":"tun","tag":"tun-in","auto_route":true,
            "address":[core_model::profile::TUN_IPV4]}]);
        assert!(check_stage(&doc, &file, "GLOBAL").is_err());
        install(&mut doc, &file, false).unwrap();
        check_stage(&doc, &file, "GLOBAL").unwrap();
        let other = path(dir.path(), "two");
        vault::save_json_atomic(&other, &flag(false)).unwrap();
        assert!(check_stage(&doc, &other, "GLOBAL").is_err());
        std::fs::remove_file(&file).unwrap();
        assert!(check_stage(&doc, &file, "GLOBAL").is_err());
    }

    #[test]
    fn guard_preserves_private_zones_and_original_rule_order() {
        let dir = tempfile::tempdir().unwrap();
        let file = path(dir.path(), "test");
        let mut doc = profile();
        let original = doc.clone();
        assert!(install(&mut doc, &file, false).unwrap());
        let rules = &doc["dns"]["rules"];
        assert_eq!(rules[2], original["dns"]["rules"][0]);
        assert_eq!(rules[3], original["dns"]["rules"][1]);
        assert_eq!(
            rules[4]["rules"],
            json!([{"rule_set":SET},{"domain_suffix":"cn"}])
        );
        assert_eq!(rules[4]["disable_cache"], true);
        assert_eq!(rules[5], original["dns"]["rules"][2]);
        assert_eq!(rules[6]["server"], doc["dns"]["servers"][5]["tag"]);
        for (n, transport, addr) in [(4, "https", "223.5.5.5"), (5, "https", "1.1.1.1")] {
            let s = &doc["dns"]["servers"][n];
            assert_eq!(s["type"], transport);
            assert_eq!(s["server"], addr);
            assert_eq!(s["detour"], "GLOBAL");
        }
        assert_eq!(doc["dns"]["servers"][4]["server_port"], 443);
        assert_eq!(doc["dns"]["servers"][4]["path"], "/dns-query");
        assert_eq!(doc["dns"]["servers"][0], original["dns"]["servers"][0]);
        assert_eq!(doc["route"]["rules"], original["route"]["rules"]);
        assert_eq!(doc["outbounds"], original["outbounds"]);
        assert_eq!(
            vault::load_json_or_default::<Value>(&file).unwrap(),
            flag(false)
        );
        assert!(install(&mut doc, &file, false).is_err());
    }

    #[test]
    fn upstream_deadline_only_applies_to_protected_doh_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let mut doc = profile();
        doc["dns"]["rules"][2]["timeout"] = json!("8s");
        let before = doc.clone();
        install(&mut doc, &path(dir.path(), "managed"), true).unwrap();
        let rules = &doc["dns"]["rules"];
        assert_eq!(rules[4]["timeout"], "8s");
        assert_eq!(rules[5], before["dns"]["rules"][2]);
        assert_eq!(
            rules[6],
            json!({"rule_set":SET,"server":"nr-protected-dns-1","timeout":"5s"})
        );
        assert_eq!(doc["outbounds"], before["outbounds"]);
        let mut explicit = before;
        explicit["dns"]["timeout"] = json!("2s");
        install(&mut explicit, &path(dir.path(), "explicit"), true).unwrap();
        assert!(explicit["dns"]["rules"][6].get("timeout").is_none());
    }

    #[test]
    fn unrelated_resolver_never_switches_to_a_different_provider() {
        let dir = tempfile::tempdir().unwrap();
        let mut doc = profile();
        doc["dns"]["servers"][0]["server"] = json!("9.9.9.9");
        install(&mut doc, &path(dir.path(), "test"), true).unwrap();
        let guarded = &doc["dns"]["servers"][4];
        assert_eq!(guarded["type"], "tcp");
        assert!(doc["dns"]["rules"][4].get("timeout").is_none());
        assert_eq!(guarded["server"], "9.9.9.9");
        assert_eq!(guarded["detour"], "GLOBAL");
    }

    #[test]
    fn evaluate_rules_from_lan_dns_are_guarded_and_mutually_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let file = path(dir.path(), "lan");
        let mut doc = profile();
        doc["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tag":"nr-lan-system","type":"udp","server":"192.168.1.1","server_port":53}));
        doc["dns"]["rules"].as_array_mut().unwrap().push(json!({
            "type": "logical",
            "mode": "and",
            "rules": [{"clash_mode": "global"}, {"query_type": ["A", "AAAA"]}],
            "action": "evaluate",
            "server": "remote-dns",
            "tag": "nr-lan-upstream"
        }));
        assert!(install(&mut doc, &file, true).unwrap());
        let rules = doc["dns"]["rules"].as_array().unwrap();
        let evals: Vec<_> = rules
            .iter()
            .filter(|r| r["action"] == "evaluate" && r["tag"] == "nr-lan-upstream")
            .collect();
        assert_eq!(evals.len(), 2);
        assert_eq!(evals[0]["timeout"], "5s");
        assert!(evals[1].get("timeout").is_none());
        // First evaluate routes through the guarded GLOBAL server when SET is active.
        assert_eq!(evals[0]["server"], "nr-protected-dns-1");
        assert_eq!(evals[0]["rules"][0], json!({"rule_set": SET}));
        assert!(evals[0]["rules"][1].get("tag").is_none());
        // Second evaluate gates the original server on !SET so it never double-evaluates.
        assert_eq!(evals[1]["server"], "remote-dns");
        assert_eq!(
            evals[1]["rules"][0],
            json!({"rule_set": SET, "invert": true})
        );
        assert!(evals[1]["rules"][1].get("tag").is_none());
    }

    #[test]
    fn domain_named_public_resolvers_remap_bootstrap_and_keep_default_dns_support() {
        let dir = tempfile::tempdir().unwrap();
        let file = path(dir.path(), "doh");
        let mut doc = json!({
            "inbounds": [{"type":"tun","tag":"tun-in","auto_route":true,
                "address":[core_model::profile::TUN_IPV4]}],
            "outbounds": [
                {"type":"selector","tag":"GLOBAL","outbounds":["proxy"]},
                {"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1}
            ],
            "route": {"rules": [{"action":"hijack-dns"}, {"clash_mode":"global","outbound":"GLOBAL"}]},
            "dns": {
                "servers": [
                    {"tag":"bootstrap-dns","type":"udp","server":"223.5.5.5"},
                    {"tag":"local-dns","type":"https","server":"dns.alidns.com","path":"/dns-query","domain_resolver":"bootstrap-dns"},
                    {"tag":"remote-dns","type":"https","server":"dns.google","path":"/dns-query","domain_resolver":"bootstrap-dns","detour":"proxy"},
                    {"tag":"office-bootstrap","type":"udp","server":"10.1.1.1"},
                    {"tag":"office-doh","type":"https","server":"doh.corp.example","domain_resolver":"office-bootstrap"}
                ],
                "rules": [
                    {"domain_suffix":"corp.example","server":"office-doh"},
                    {"domain_suffix":"cn","server":"local-dns"}
                ],
                "final": "remote-dns"
            }
        });
        assert!(tun_provider::dns::supports_default_dns(&doc));
        assert!(check_stage(&doc, &file, "GLOBAL").is_err());
        assert!(install(&mut doc, &file, false).unwrap());
        assert!(tun_provider::dns::supports_default_dns(&doc));
        check_stage(&doc, &file, "GLOBAL").unwrap();
        let servers = doc["dns"]["servers"].as_array().unwrap();
        // bootstrap-dns -> nr-protected-dns-0 (223.5.5.5 DoH via GLOBAL)
        // local-dns -> nr-protected-dns-1 (dns.alidns.com via GLOBAL, domain_resolver: nr-protected-dns-0)
        // remote-dns -> nr-protected-dns-2 (dns.google via GLOBAL, domain_resolver: nr-protected-dns-0)
        // office-doh must NOT be cloned because its bootstrap is private (10.1.1.1).
        assert_eq!(servers.len(), 8);
        assert_eq!(servers[5]["tag"], "nr-protected-dns-0");
        assert_eq!(servers[5]["server"], "223.5.5.5");
        assert_eq!(servers[5]["detour"], "GLOBAL");
        assert_eq!(servers[6]["tag"], "nr-protected-dns-1");
        assert_eq!(servers[6]["server"], "dns.alidns.com");
        assert_eq!(servers[6]["detour"], "GLOBAL");
        assert_eq!(servers[6]["domain_resolver"], "nr-protected-dns-0");
        assert_eq!(servers[7]["tag"], "nr-protected-dns-2");
        assert_eq!(servers[7]["server"], "dns.google");
        assert_eq!(servers[7]["detour"], "GLOBAL");
        assert_eq!(servers[7]["domain_resolver"], "nr-protected-dns-0");
        let rules = doc["dns"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap(), &json!({"rule_set": SET, "server": "nr-protected-dns-2"}));
    }

    #[test]
    #[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
    fn real_dns_reload_preserves_magic_and_split_dns() {
        use std::process::Command;
        let bin = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = path(dir.path(), "test");
        let config = dir.path().join("loopback.json");
        let mut doc = profile();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        doc["inbounds"] = json!([{"type":"direct","network":"tcp","listen":"127.0.0.1","listen_port":port,
            "override_address":"127.0.0.1","override_port":53}]);
        install(&mut doc, &file, true).unwrap();
        vault::save_json_atomic(&config, &doc).unwrap();
        assert!(
            Command::new(&bin)
                .args(["check", "-c"])
                .arg(&config)
                .status()
                .unwrap()
                .success()
        );
        // Run the same routing program entirely offline. Distinct local answers
        // identify the selected DNS server without sending a packet upstream.
        for (i, s) in doc["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            let ip = format!("192.0.2.{}", i + 10);
            *s = json!({"type":"hosts","tag":s["tag"],"predefined":{
                "service.cn":ip,"host.office.cn":ip,"node.ts.net":ip,"example.org":ip}});
        }
        doc["dns"]["disable_cache"] = json!(true);
        vault::save_json_atomic(&config, &doc).unwrap();
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let _child = Child(
            Command::new(bin)
                .args(["run", "-c"])
                .arg(&config)
                .spawn()
                .unwrap(),
        );
        let query = |host: &str| {
            let out = Command::new("/usr/bin/dig")
                .env("HOME", "/var/empty")
                .args([
                    "+tcp",
                    "+short",
                    "+tries=1",
                    "+time=1",
                    "@127.0.0.1",
                    "-p",
                    &port.to_string(),
                    host,
                    "A",
                ])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        for enabled in [false, true, false] {
            vault::save_json_atomic(&file, &flag(enabled)).unwrap();
            let expected = if enabled { "192.0.2.2" } else { "192.0.2.3" };
            for _ in 0..25 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                if query(CHECK) == expected {
                    break;
                }
            }
            assert_eq!(query(CHECK), expected);
            assert_eq!(
                query("service.cn"),
                if enabled { "192.0.2.14" } else { "192.0.2.10" }
            );
            assert_eq!(
                query("example.org"),
                if enabled { "192.0.2.15" } else { "192.0.2.11" }
            );
            assert_eq!(query("host.office.cn"), "192.0.2.13");
            assert_eq!(query("node.ts.net"), "192.0.2.12");
        }
    }
}
