//! Global mode receives hostnames from CONNECT, SOCKS and FakeIP, while
//! ordinary TUN traffic usually already has a destination address.
use core_model::ProvenanceOrigin;
use ipnet::IpNet;
use serde_json::{Value, json};
use std::sync::LazyLock;

// sing-box matches ip_is_private if *any* answer is private, but a direct
// dial may try *all* answers. Exclude sets containing even one non-LAN IP.
// Generate the complement as CIDRs once, without enumerating addresses.
static LAN: LazyLock<Value> = LazyLock::new(|| conditions(false));
static LAN_AND_CGNAT: LazyLock<Value> = LazyLock::new(|| conditions(true));

fn conditions(bypass_cgnat: bool) -> Value {
    let mut ranges = vec![
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ];
    if bypass_cgnat {
        ranges.push("100.64.0.0/10");
    }
    let lan: Vec<IpNet> = ranges.iter().map(|s| s.parse().unwrap()).collect();
    let mut other = Vec::new();
    let mut pending = vec![
        "0.0.0.0/0".parse::<IpNet>().unwrap(),
        "::/0".parse().unwrap(),
    ];
    while let Some(net) = pending.pop() {
        if lan.contains(&net) {
            continue;
        }
        if lan.iter().any(|subnet| net.contains(subnet)) {
            pending.extend(net.subnets(net.prefix_len() + 1).unwrap());
        } else {
            other.push(net.to_string());
        }
    }
    json!([{"clash_mode":"global"}, {"ip_cidr":ranges}, {"ip_cidr":other,"invert":true}])
}

/// Recognize only this exact exception in static public endpoint checks.
pub fn is_global_lan_rule(rule: &Value) -> bool {
    rule["type"] == "logical"
        && rule["mode"] == "and"
        && (rule["rules"] == *LAN || rule["rules"] == *LAN_AND_CGNAT)
        && rule["outbound"].is_string()
        && rule.as_object().is_some_and(|r| r.len() == 4)
}

pub(super) fn install(
    doc: &mut Value,
    bypass_cgnat: bool,
    injected: &mut Vec<(String, ProvenanceOrigin)>,
) {
    // Native profiles may delegate names entirely to the proxy. Without a
    // resolver, a resolve action would silently disclose them to the OS.
    if !doc["dns"]["servers"]
        .as_array()
        .is_some_and(|servers| servers.iter().any(|server| server["type"] != "fakeip"))
    {
        return;
    }
    let Some(direct) = doc["outbounds"]
        .as_array()
        .and_then(|outs| {
            outs.iter()
                .find(|o| o["type"] == "direct" && o["detour"].is_null() && o["tag"].is_string())
        })
        .map(|o| o["tag"].clone())
    else {
        return;
    };
    let Some(rules) = doc
        .pointer_mut("/route/rules")
        .and_then(Value::as_array_mut)
    else {
        return;
    };

    // Keep explicit routing, rejects and DNS hijacking ahead of this fallback.
    // Do not broaden a native conditional Global rule to all destinations.
    let Some(at) = rules.iter().position(|r| {
        r["clash_mode"] == "global"
            && r["outbound"].is_string()
            && r["outbound"] != direct
            && (r["action"].is_null() || r["action"] == "route")
            && r.as_object().is_some_and(|obj| {
                obj.keys()
                    .all(|k| matches!(k.as_str(), "clash_mode" | "outbound" | "action"))
            })
    }) else {
        return;
    };
    if rules[..at].iter().any(is_global_lan_rule) {
        return;
    }
    // No server override: use the effective DNS policy (including Hosts,
    // split DNS and the Global remote resolver). Literal IPs skip resolve.
    let conditions = if bypass_cgnat { &*LAN_AND_CGNAT } else { &*LAN };
    let additions = [
        json!({"clash_mode":"global","action":"resolve"}),
        json!({"type":"logical","mode":"and","rules":conditions,"outbound":direct}),
    ];
    injected.extend(
        additions
            .iter()
            .map(|r| (r.to_string(), ProvenanceOrigin::RuntimeInjected)),
    );
    rules.splice(at..at, additions);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::{RoutingMode, RuleLabInput};

    #[test]
    fn lan_bypass_is_global_only_and_respects_cgnat_setting() {
        for cgnat in [false, true] {
            let mut doc = json!({
                "dns":{"servers":[{"type":"local","tag":"dns"}]},
                "outbounds":[{"type":"direct","tag":"lan"}],
                "route":{"rules":[
                    {"clash_mode":"global","domain":"pinned.invalid","outbound":"pinned"},
                    {"clash_mode":"global","outbound":"proxy"}
                ],"final":"other"}
            });
            let mut injected = vec![];
            install(&mut doc, cgnat, &mut injected);
            install(&mut doc, cgnat, &mut injected);
            assert_eq!(injected.len(), 2);
            let trace = crate::rule_lab::predictor(&doc);
            let route = |target: &str, mode| {
                trace(
                    &RuleLabInput {
                        target: target.into(),
                        port: Some(443),
                        network: "tcp".into(),
                        process_name: None,
                    },
                    mode,
                )
            };
            for ip in [
                "192.168.10.96",
                "10.0.0.2",
                "172.31.255.254",
                "169.254.1.3",
                "::1",
                "fd00::1",
                "fe80::1",
            ] {
                assert_eq!(route(ip, RoutingMode::Global).final_outbound, "lan", "{ip}");
                assert_eq!(route(ip, RoutingMode::Rule).final_outbound, "other", "{ip}");
            }
            for ip in [
                "172.32.0.1",
                "192.169.0.1",
                "198.18.0.1",
                "2001:db8::1",
                "::",
            ] {
                assert_eq!(
                    route(ip, RoutingMode::Global).final_outbound,
                    "proxy",
                    "{ip}"
                );
            }
            assert_eq!(
                route("100.64.0.1", RoutingMode::Global).final_outbound,
                if cgnat { "lan" } else { "proxy" }
            );
            let pinned = route("pinned.invalid", RoutingMode::Global);
            assert_eq!(pinned.final_outbound, "pinned");
            assert!(pinned.notes.is_empty());
            assert!(!route("lan.invalid", RoutingMode::Global).notes.is_empty());
        }
    }
}
