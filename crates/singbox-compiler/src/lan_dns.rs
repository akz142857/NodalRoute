//! Resolve names missing from the global DNS view without mirroring all public
//! queries to the LAN. DNS evaluation is available starting in sing-box 1.14.
use serde_json::{Value, json};
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug)]
pub enum LanDns {
    System,
    // Managed TUN owns the system default. Never call it recursively.
    Underlay(SocketAddr),
    HostsOnly,
}

const HOSTS: &str = "nr-lan-hosts";
pub(super) const LOCAL: &str = "nr-lan-system";
const REMOTE: &str = "nr-lan-upstream";

fn incompatible(rule: &Value) -> bool {
    // sing-box rejects mixing legacy response filtering with evaluate. Leave
    // existing multi-step DNS programs (and their response slots) untouched.
    matches!(rule["action"].as_str(), Some("evaluate" | "respond"))
        || [
            "ip_cidr",
            "ip_is_private",
            "rule_set_ip_cidr_accept_empty",
            "strategy",
            "match_response",
        ]
        .iter()
        .any(|k| rule.get(k).is_some())
        || rule["rules"]
            .as_array()
            .is_some_and(|list| list.iter().any(incompatible))
}

pub(super) fn install(doc: &mut Value, resolver: LanDns, cgnat: bool) {
    if !doc["route"]["rules"]
        .as_array()
        .is_some_and(|r| r.iter().any(crate::is_global_lan_rule))
    {
        return;
    }
    let dns = &doc["dns"];
    let (Some(servers), Some(rules)) = (dns["servers"].as_array(), dns["rules"].as_array()) else {
        return;
    };
    if rules.iter().any(incompatible)
        || servers
            .iter()
            .any(|s| matches!(s["tag"].as_str(), Some(HOSTS | LOCAL | REMOTE)))
    {
        return;
    }
    // Insert directly before the ordinary Global fallback. Retain its exact
    // split-DNS exclusions, and never widen a conditional user rule.
    let at = rules.iter().position(|r| {
        r["server"].is_string()
            && matches!(r["action"].as_str(), None | Some("route"))
            && ((r["clash_mode"]
                .as_str()
                .is_some_and(|m| m.eq_ignore_ascii_case("global"))
                && r["invert"] != true
                && r.as_object().is_some_and(|m| {
                    m.keys().all(|k| {
                        matches!(
                            k.as_str(),
                            "clash_mode"
                                | "server"
                                | "action"
                                | "disable_cache"
                                | "rewrite_ttl"
                                | "client_subnet"
                        )
                    })
                }))
                || super::split_dns::is_generated_global(r))
    });
    let (index, condition, upstream) = if let Some(i) = at {
        let cond = if super::split_dns::is_generated_global(&rules[i]) {
            let mut c = rules[i].clone();
            c.as_object_mut().unwrap().remove("server");
            c
        } else {
            json!({"clash_mode": "global"})
        };
        (i, cond, rules[i]["server"].as_str().unwrap())
    } else {
        let Some(tag) = dns["final"]
            .as_str()
            .or_else(|| servers.first()?["tag"].as_str())
        else {
            return;
        };
        (rules.len(), json!({"clash_mode":"global"}), tag)
    };
    if !servers.iter().any(|s| {
        s["tag"] == upstream
            && matches!(
                s["type"].as_str(),
                Some("udp" | "tcp" | "https" | "tls" | "quic" | "h3")
            )
    }) {
        return;
    }
    let query =
        json!({"type":"logical","mode":"and","rules":[condition,{"query_type":["A","AAAA"]}]});
    let mut local_hosts = query.clone();
    local_hosts["action"] = json!("evaluate");
    local_hosts["server"] = json!(HOSTS);
    let lan = super::global_lan::address_conditions(cgnat);
    // Respond only if there is a LAN address and no address in the
    // complement. One private address in a mixed answer is insufficient.
    let private_only = json!({"type":"logical","mode":"and","rules":[
        {"match_response":true,"ip_cidr":lan[1]["ip_cidr"]},
        {"match_response":true,"ip_cidr":lan[2]["ip_cidr"],"invert":true}
    ],"action":"respond"});
    // Split-horizon test zones can have a public wildcard as well as
    // an internal address. A whole label only selects the resolver to
    // try first, never the outbound. Don't match e.g. contest or the
    // public .dev TLD.
    let candidate = json!({"domain_regex":[
        r"(?i)(^|\.)(test|dev|staging|intranet|internal|corp)\.[^.]+\.[^.]+\.?$",
        r"(?i)(^|\.)(lan|internal|home\.arpa)\.?$"
    ]});
    // The generated Global fallback excludes explicit split-DNS zones.
    // Some Clash profiles send whole company suffixes to a public local-dns
    // server. Give hosts and the OS a chance to supply a private test address
    // at that rule's original priority. Never override a private DNS server.
    let public_local = servers.iter().any(|s| {
        s["tag"] == "local-dns"
            && s["detour"].is_null()
            && matches!(
                s["type"].as_str(),
                Some("udp" | "tcp" | "https" | "tls" | "quic" | "h3")
            )
            && s["server"]
                .as_str()
                .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
                .is_some_and(|ip| match ip.to_canonical() {
                    std::net::IpAddr::V4(v) => !(v.is_private()
                        || v.is_loopback()
                        || v.is_link_local()
                        || v.is_unspecified()
                        || v.is_multicast()
                        || (v.octets()[0] == 100 && v.octets()[1] & 0xc0 == 64)),
                    std::net::IpAddr::V6(v) => v.segments()[0] & 0xe000 == 0x2000,
                })
    });
    let mut split_checks = Vec::new();
    if public_local {
        for (pos, rule) in rules.iter().enumerate() {
            if rule["server"] != "local-dns" {
                continue;
            }
            let Some(zone) = super::split_dns::explicit_zone(rule) else {
                continue;
            };
            let mut checks = Vec::new();
            for server in [HOSTS, LOCAL] {
                if server == LOCAL && matches!(resolver, LanDns::HostsOnly) {
                    continue;
                }
                let mut eval = json!({"type":"logical","mode":"and","rules":[
                    {"clash_mode":"global"},{"query_type":["A","AAAA"]},candidate,zone
                ],"action":"evaluate","server":server});
                if server == LOCAL {
                    eval["timeout"] = json!("2s");
                }
                checks.push(eval);
                checks.push(private_only.clone());
            }
            split_checks.push((pos, checks));
        }
    }
    let mut added = vec![local_hosts, private_only.clone()];
    let mut extra = vec![json!({"type":"hosts","tag":HOSTS})];
    if !matches!(resolver, LanDns::HostsOnly) {
        let local = match resolver {
            LanDns::System => json!({"type":"local","tag":LOCAL}),
            LanDns::Underlay(addr) => {
                json!({"type":"udp","tag":LOCAL,"server":addr.ip(),"server_port":addr.port()})
            }
            LanDns::HostsOnly => unreachable!(),
        };
        extra.push(local);
        let mut remote = query.clone();
        remote["server"] = json!(upstream);
        remote["action"] = json!("evaluate");
        remote["tag"] = json!(REMOTE);
        added.extend([
            json!({"type":"logical","mode":"and","rules":[query,candidate],
                "action":"evaluate","server":LOCAL,"timeout":"2s"}),
            private_only.clone(),
            remote,
            // A positive response is final, including a mixed or stale FakeIP
            // answer. The global routing guard makes the final decision.
            json!({"match_response":REMOTE,"ip_cidr":["0.0.0.0/0","::/0"],"action":"respond"}),
            // AAAA NODATA is common for public IPv4-only sites. Do not forward
            // it, transport failures, refusals or SERVFAIL to the OS resolver.
            json!({"type":"logical","mode":"and","rules":[
                {"domain_regex":candidate["domain_regex"],"invert":true},
                {"type":"logical","mode":"or","rules":[
                    {"match_response":REMOTE,"response_rcode":"NXDOMAIN"},
                    {"match_response":REMOTE,"response_rcode":"NOERROR","query_type":"A"}
                ]}
            ],"action":"evaluate","server":LOCAL,"timeout":"2s"}),
            // The untagged slot is reserved for the local answer. Never
            // substitute a public, mixed, empty or synthetic fallback result.
            private_only,
            json!({"match_response":REMOTE,"action":"respond"}),
        ]);
    }
    // A single original DNS server may also be an implicit bootstrap
    // resolver. Keep that selection valid when the server count grows.
    if servers.len() == 1 && doc["route"]["default_domain_resolver"].is_null() {
        doc["route"]["default_domain_resolver"] = json!(upstream);
    }
    let dns = &mut doc["dns"];
    dns["servers"].as_array_mut().unwrap().extend(extra);
    let rules = dns["rules"].as_array_mut().unwrap();
    let count = added.len();
    rules.splice(index..index, added);
    for (pos, checks) in split_checks.into_iter().rev() {
        let at = if pos >= index { pos + count } else { pos };
        rules.splice(at..at, checks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserve_existing_response_programs_legacy_filters_and_tag_ownership() {
        let mut base = json!({
            "dns":{"servers":[{"tag":"office","type":"udp","server":"192.0.2.53"}],"rules":[]},
            "route":{"rules":[{"clash_mode":"global","outbound":"proxy"}]},
            "outbounds":[{"type":"direct","tag":"direct"}]
        });
        crate::global_lan::install(&mut base, false, &mut vec![]);
        for rule in [
            json!({"action":"evaluate","server":"office"}),
            json!({"ip_is_private":true,"server":"office"}),
            json!({"type":"logical","mode":"and","rules":[{"ip_cidr":"10.0.0.0/8"}],"server":"office"}),
            json!({"domain_suffix":"internal","strategy":"ipv4_only","server":"office"}),
        ] {
            let mut doc = base.clone();
            doc["dns"]["rules"] = json!([rule]);
            let before = doc.clone();
            install(&mut doc, LanDns::System, false);
            assert_eq!(doc, before);
        }
        let mut conflict = base.clone();
        conflict["dns"]["servers"][0]["tag"] = json!(LOCAL);
        let before = conflict.clone();
        install(&mut conflict, LanDns::System, false);
        assert_eq!(conflict, before);
        install(&mut base, LanDns::System, false);
        assert_eq!(base["route"]["default_domain_resolver"], "office");
        let once = base.clone();
        install(&mut base, LanDns::System, false);
        assert_eq!(base, once);

        // Official sing-box 1.11+ global DNS rule with explicit action:"route"
        // must be matched so LAN DNS rules are inserted BEFORE it, not as dead code.
        let mut with_action = json!({
            "dns": {
                "servers": [
                    {"tag": "local-dns", "type": "local"},
                    {"tag": "remote-dns", "type": "udp", "server": "192.0.2.53"}
                ],
                "rules": [
                    {"clash_mode": "global", "action": "route", "server": "remote-dns"}
                ],
                "final": "local-dns"
            },
            "route": {"rules": [{"clash_mode": "global", "outbound": "proxy"}]},
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        crate::global_lan::install(&mut with_action, false, &mut vec![]);
        install(&mut with_action, LanDns::System, false);
        let rules = with_action["dns"]["rules"].as_array().unwrap();
        let hosts_idx = rules.iter().position(|r| r["server"] == HOSTS).unwrap();
        let global_idx = rules
            .iter()
            .position(|r| r["clash_mode"] == "global" && r["action"] == "route")
            .unwrap();
        assert!(
            hosts_idx < global_idx,
            "LAN DNS must precede global route rule"
        );
        assert!(
            rules
                .iter()
                .any(|r| r["server"] == "remote-dns" && r["action"] == "evaluate"),
            "LAN DNS must evaluate against global rule's remote-dns, not dns.final"
        );
    }
}
