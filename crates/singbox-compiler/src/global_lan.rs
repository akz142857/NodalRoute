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

pub(super) fn address_conditions(bypass_cgnat: bool) -> &'static Value {
    if bypass_cgnat { &LAN_AND_CGNAT } else { &LAN }
}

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

fn is_global_mode_condition(value: &Value) -> bool {
    value == &json!({"clash_mode": "global"})
        || (value["type"] == "logical"
            && value["mode"] == "or"
            && value.as_object().is_some_and(|m| m.len() == 3)
            && value["rules"].as_array().is_some_and(|rules| {
                !rules.is_empty()
                    && rules[0] == json!({"clash_mode": "global"})
                    && rules[1..].iter().all(|r| {
                        r.as_object().is_some_and(|m| m.len() == 1)
                            && r["clash_mode"]
                                .as_str()
                                .is_some_and(|m| m.starts_with("nr-"))
                    })
            }))
}

fn has_lan_conditions(rule: &Value) -> bool {
    rule["type"] == "logical"
        && rule["mode"] == "and"
        && rule["rules"].as_array().is_some_and(|rules| {
            rules.len() == 3
                && is_global_mode_condition(&rules[0])
                && (rules[1..] == LAN.as_array().unwrap()[1..]
                    || rules[1..] == LAN_AND_CGNAT.as_array().unwrap()[1..])
        })
}

/// Recognize only this exact exception in static public endpoint checks,
/// including after Exit Protection's Confirm-mode expansion of `clash_mode`.
pub fn is_global_lan_rule(rule: &Value) -> bool {
    has_lan_conditions(rule)
        && rule["outbound"].is_string()
        && rule.as_object().is_some_and(|r| r.len() == 4)
}

/// Recognize the action-stripped predicate nested inside an Exit Protection guard.
pub fn is_global_lan_predicate(rule: &Value) -> bool {
    has_lan_conditions(rule) && rule.as_object().is_some_and(|r| r.len() == 3)
}

// A previous DNS owner may have handed an application synthetic addresses.
// With no mapping there is no trustworthy hostname to recover. Fail quickly
// instead of forwarding an unroutable benchmark address to a remote exit.
static STALE_FAKEIP: LazyLock<Value> =
    LazyLock::new(|| json!({"clash_mode":"global","ip_cidr":"198.18.0.0/15","action":"reject"}));

pub fn is_stale_fakeip_guard(rule: &Value) -> bool {
    rule == &*STALE_FAKEIP
        || (rule["type"] == "logical"
            && rule["mode"] == "and"
            && rule["action"] == "reject"
            && rule.as_object().is_some_and(|r| r.len() == 4)
            && rule["rules"].as_array().is_some_and(|rules| {
                rules.len() == 2
                    && is_global_mode_condition(&rules[0])
                    && rules[1] == json!({"ip_cidr": "198.18.0.0/15"})
            }))
}

pub(super) fn install(
    doc: &mut Value,
    bypass_cgnat: bool,
    injected: &mut Vec<(String, ProvenanceOrigin)>,
) {
    // Native profiles may delegate names entirely to the proxy. Without a
    // resolver, a resolve action would silently disclose them to the OS.
    let Some(servers) = doc["dns"]["servers"].as_array() else {
        return;
    };
    if servers.iter().all(|server| server["type"] == "fakeip") {
        return;
    }
    let fakeip_enabled = servers.iter().any(|server| server["type"] == "fakeip");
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
    let conditions = address_conditions(bypass_cgnat);
    let mut additions = vec![
        json!({"clash_mode":"global","action":"resolve"}),
        json!({"type":"logical","mode":"and","rules":conditions,"outbound":direct}),
    ];
    if !fakeip_enabled {
        additions.push(STALE_FAKEIP.clone());
    }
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
            assert_eq!(injected.len(), 3);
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
            for ip in ["172.32.0.1", "192.169.0.1", "2001:db8::1", "::"] {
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
            for ip in ["198.18.0.191", "198.19.255.254"] {
                assert_eq!(
                    route(ip, RoutingMode::Global).final_outbound,
                    "action:reject"
                );
                assert_eq!(route(ip, RoutingMode::Rule).final_outbound, "other");
            }
            let pinned = route("pinned.invalid", RoutingMode::Global);
            assert_eq!(pinned.final_outbound, "pinned");
            assert!(pinned.notes.is_empty());
            assert!(!route("lan.invalid", RoutingMode::Global).notes.is_empty());
        }
    }

    #[test]
    fn recognizers_handle_exit_protection_block_and_confirm_expansions() {
        let base = json!({
            "dns":{"servers":[{"type":"local","tag":"dns"}]},
            "outbounds":[
                {"type":"direct","tag":"direct"},
                {"type":"http","tag":"proxy","server":"127.0.0.1","server_port":1080}
            ],
            "route":{"rules":[
                {"clash_mode":"global","outbound":"proxy"}
            ],"final":"proxy"}
        });
        for (mode, nonce) in [
            (crate::exit_protection::Mode::Block, None),
            (crate::exit_protection::Mode::Confirm, Some("testnonce")),
        ] {
            let mut doc = base.clone();
            install(&mut doc, false, &mut vec![]);
            let policy = crate::exit_protection::Policy {
                mode,
                ..Default::default()
            };
            crate::exit_protection::install(&mut doc, &policy, nonce).unwrap();
            let rules = doc["route"]["rules"].as_array().unwrap();
            assert!(rules.iter().any(is_global_lan_rule), "{mode:?}");
            assert!(rules.iter().any(is_stale_fakeip_guard), "{mode:?}");
            assert!(
                rules.iter().any(|r| {
                    r["action"] == "reject"
                        && r["rules"]
                            .as_array()
                            .is_some_and(|subs| subs.iter().any(is_global_lan_predicate))
                }),
                "{mode:?}"
            );
        }
    }
}
