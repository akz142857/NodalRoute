use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::OnceLock;

use core_model::CompilationOutput;

use core_model::{RoutingMode, RuleLabInput, RuleLabTrace, RuleProvenance};
use regex::Regex;
use serde_json::Value;

// The index and the exact immutable document it describes have the same
// lifetime. No path-based invalidation, retained global cache or duplicate JSON.
pub struct RuleLabPreview {
    output: CompilationOutput,
    suffixes: OnceLock<SuffixIndex>,
}

type SuffixIndex = HashMap<(bool, usize), HashSet<String>>;

impl RuleLabPreview {
    pub fn new(output: CompilationOutput) -> Self {
        Self {
            output,
            suffixes: OnceLock::new(),
        }
    }

    pub fn output(&self) -> &CompilationOutput {
        &self.output
    }

    pub fn simulate(&self, input: &RuleLabInput, mode: RoutingMode) -> RuleLabTrace {
        let doc = &self.output.compiled_json;
        let index = self.suffixes.get_or_init(|| index_suffixes(doc));
        simulate(doc, &self.output.provenance, input, mode, Some(index))
    }
}

fn index_suffixes(doc: &Value) -> SuffixIndex {
    // Each preview gets a bounded budget. Small, nested, malformed or
    // over-budget lists use the reference matcher, never a partial index.
    let mut left = 32_768;
    let mut remaining_bytes = 1024 * 1024;
    let mut index = HashMap::new();
    for (dns, section) in [(true, "dns"), (false, "route")] {
        let Some(rules) = doc[section]["rules"].as_array() else {
            continue;
        };
        for (idx, rule) in rules.iter().enumerate() {
            let Some(names) = rule["domain_suffix"].as_array() else {
                continue;
            };
            if !(128..=left).contains(&names.len())
                || !names
                    .iter()
                    .all(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 253))
            {
                continue;
            }
            let size: usize = names.iter().filter_map(Value::as_str).map(str::len).sum();
            if size > remaining_bytes {
                continue;
            }
            remaining_bytes -= size;
            left -= names.len();
            let keys = names
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
                .collect();
            index.insert((dns, idx), keys);
        }
    }
    index
}

fn indexed_suffix(mut target: &str, names: &HashSet<String>) -> bool {
    loop {
        if names.contains(target) {
            return true;
        }
        let Some((_, tail)) = target.split_once('.') else {
            return false;
        };
        target = tail;
    }
}

/// Pure-Rust simulator for `sing-box` `dns.rules` and `route.rules`.
/// Models the supported match fields. Destination alternatives and port alternatives
/// are OR groups, combined with other matchers using AND.
pub fn simulate_rule_lab(
    compiled: &Value,
    provenance: &[RuleProvenance],
    input: &RuleLabInput,
) -> RuleLabTrace {
    simulate_rule_lab_in_mode(compiled, provenance, input, RoutingMode::Rule)
}

pub fn simulate_rule_lab_in_mode(
    compiled: &Value,
    provenance: &[RuleProvenance],
    input: &RuleLabInput,
    mode: RoutingMode,
) -> RuleLabTrace {
    simulate(compiled, provenance, input, mode, None)
}

fn simulate(
    compiled: &Value,
    provenance: &[RuleProvenance],
    input: &RuleLabInput,
    mode: RoutingMode,
    index: Option<&SuffixIndex>,
) -> RuleLabTrace {
    let mut notes = Vec::new();
    let raw = input.target.trim().trim_end_matches('.');
    let target_ip = raw.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    let target = crate::internal_dns::normalize(raw).unwrap_or_else(|| raw.to_ascii_lowercase());

    let mut matched_dns_rule = None;
    let mut dns_server = compiled
        .pointer("/dns/final")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    if target_ip.is_none() {
        if let Some(dns_rules) = compiled.pointer("/dns/rules").and_then(|v| v.as_array()) {
            for (idx, rule) in dns_rules.iter().enumerate() {
                let hit = rule_matches(
                    rule,
                    &target,
                    None,
                    input,
                    mode,
                    index.and_then(|i| i.get(&(true, idx))),
                );
                if hit.is_none() {
                    dns_server = None;
                    notes.push("DNS match requires runtime evidence.".into());
                    break;
                }
                if hit == Some(true) {
                    matched_dns_rule = Some(rule.to_string());
                    if rule["action"] == "reject" {
                        dns_server = Some("action:reject".into());
                    } else if let Some(srv) = rule.get("server").and_then(|v| v.as_str()) {
                        dns_server = Some(srv.to_string());
                    }
                    break;
                }
            }
        }
    } else {
        dns_server = None;
        notes.push("Target is a literal IP; DNS resolution skipped.".to_string());
    }

    let mut matched_route_rule = None;
    let mut rule_origin = None;
    let mut final_outbound = compiled
        .pointer("/route/final")
        .and_then(|v| v.as_str())
        .or_else(|| compiled.pointer("/outbounds/0/tag").and_then(Value::as_str))
        .unwrap_or("unknown")
        .to_string();

    if let Some(route_rules) = compiled.pointer("/route/rules").and_then(|v| v.as_array()) {
        for (idx, rule) in route_rules.iter().enumerate() {
            // Both sniff and resolve continue to the next rule, e.g. a private direct route.
            if matches!(
                rule.get("action").and_then(Value::as_str),
                Some("sniff" | "resolve")
            ) && rule.get("outbound").is_none()
            {
                continue;
            }
            let hit = rule_matches(
                rule,
                &target,
                target_ip,
                input,
                mode,
                index.and_then(|i| i.get(&(false, idx))),
            );
            if hit.is_none() {
                notes.push(format!("Rule #{idx} requires runtime evidence."));
                final_outbound = "unknown".into();
                rule_origin = provenance.get(idx).map(|p| p.origin.clone());
                matched_route_rule = Some(rule.to_string());
                break;
            }
            if hit == Some(true) {
                matched_route_rule = Some(rule.to_string());
                rule_origin = provenance.get(idx).map(|p| p.origin.clone());
                let action = rule.get("action").and_then(|v| v.as_str());
                let outbound = rule.get("outbound").and_then(|v| v.as_str());
                if let Some(ob) = outbound
                    && matches!(action, None | Some("route"))
                {
                    final_outbound = ob.to_string();
                } else if let Some(act) = action {
                    final_outbound = format!("action:{act}");
                }
                break;
            }
        }
    }

    let resolution_chain = if final_outbound == "unknown" {
        vec![]
    } else {
        resolve_outbound_chain(compiled, &final_outbound)
    };

    RuleLabTrace {
        query: input.clone(),
        matched_dns_rule,
        dns_server,
        matched_route_rule,
        rule_origin,
        final_outbound,
        resolution_chain,
        notes,
    }
}

#[inline]
pub(crate) fn ends_with_domain_suffix(target: &str, suffix: &str) -> bool {
    let s = suffix.trim_start_matches('.');
    let Some(offset) = target.len().checked_sub(s.len()) else {
        return false;
    };
    (offset == 0 || target.as_bytes()[offset - 1] == b'.')
        && target.as_bytes()[offset..].eq_ignore_ascii_case(s.as_bytes())
}

fn value_as_string_list(v: &Value) -> Vec<&str> {
    if let Some(s) = v.as_str() {
        vec![s]
    } else if let Some(arr) = v.as_array() {
        arr.iter().filter_map(|x| x.as_str()).collect()
    } else {
        Vec::new()
    }
}

fn value_as_u16_list(v: &Value) -> Vec<u16> {
    if let Some(n) = v.as_u64().and_then(|x| u16::try_from(x).ok()) {
        vec![n]
    } else if let Some(arr) = v.as_array() {
        arr.iter()
            .filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok()))
            .collect()
    } else {
        Vec::new()
    }
}

fn rule_matches(
    rule: &Value,
    target: &str,
    target_ip: Option<IpAddr>,
    input: &RuleLabInput,
    mode: RoutingMode,
    indexed: Option<&HashSet<String>>,
) -> Option<bool> {
    let map = rule.as_object()?;
    let inverted = map.get("invert").and_then(Value::as_bool) == Some(true);
    if map.get("type").and_then(Value::as_str) == Some("logical") {
        let rules = map.get("rules")?.as_array()?.iter();
        let and = match map.get("mode")?.as_str()? {
            "and" => true,
            "or" => false,
            _ => return None,
        };
        if rules.len() == 0 {
            return None;
        }
        let mut result = Some(and);
        for r in rules {
            match rule_matches(r, target, target_ip, input, mode, None) {
                Some(v) if v != and => return Some(v != inverted),
                None => result = None,
                _ => {}
            }
        }
        return result.map(|v| v != inverted);
    }

    let mut has_condition = false;
    let mut matched = true;
    let mut uncertain = false;

    if let Some(v) = map.get("clash_mode") {
        has_condition = true;
        let name = match mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        };
        matched &= v.as_str()?.eq_ignore_ascii_case(name);
    }
    if let Some(v) = map.get("protocol") {
        has_condition = true;
        let protos = value_as_string_list(v);
        let proto_ok = protos
            .iter()
            .any(|p| p.eq_ignore_ascii_case("dns") && input.port == Some(53));
        if !proto_ok && protos.iter().any(|p| !p.eq_ignore_ascii_case("dns")) {
            uncertain = true;
        } else {
            matched &= proto_ok;
        }
    }

    if matched && let Some(v) = map.get("network") {
        has_condition = true;
        let nets = value_as_string_list(v);
        matched &= nets.iter().any(|n| n.eq_ignore_ascii_case(&input.network));
    }

    if matched {
        let mut destination_fields = [
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "ip_cidr",
            "ip_is_private",
        ]
        .into_iter()
        .filter_map(|key| {
            let value = map.get(key)?;
            (key != "ip_is_private" || value.as_bool() == Some(true)).then_some((key, value))
        })
        .peekable();
        if destination_fields.peek().is_some() {
            has_condition = true;
            let mut invalid_regex = false;
            matched = destination_fields.any(|(key, value)| match key {
                "domain" => value_as_string_list(value)
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(target)),
                "domain_suffix" => match indexed {
                    Some(names) => indexed_suffix(target, names),
                    None => value_as_string_list(value)
                        .iter()
                        .any(|s| ends_with_domain_suffix(target, s)),
                },
                "domain_keyword" => value_as_string_list(value)
                    .iter()
                    .any(|k| target.contains(&k.to_ascii_lowercase())),
                "domain_regex" => value_as_string_list(value)
                    .iter()
                    .any(|p| match Regex::new(p) {
                        Ok(re) => re.is_match(target),
                        Err(_) => {
                            invalid_regex = true;
                            false
                        }
                    }),
                "ip_cidr" => target_ip.is_some_and(|ip| {
                    value_as_string_list(value)
                        .iter()
                        .any(|c| cidr_contains(c, ip))
                }),
                _ => target_ip.is_some_and(is_private_ip),
            });
            if invalid_regex && !matched {
                uncertain = true;
                matched = true;
            }
        }
    }

    let port = map.get("port");
    let range = map.get("port_range");
    if matched && (port.is_some() || range.is_some()) {
        has_condition = true;
        uncertain |= input.port.is_none();
        matched = input.port.is_none_or(|candidate| {
            port.is_some_and(|value| value_as_u16_list(value).contains(&candidate))
                || range.is_some_and(|value| {
                    value_as_string_list(value)
                        .iter()
                        .any(|r| port_in_range(r, candidate))
                })
        });
    }

    if matched && let Some(v) = map.get("process_name") {
        has_condition = true;
        let procs = value_as_string_list(v);
        uncertain |= input.process_name.is_none();
        matched &= input.process_name.as_deref().is_none_or(|qp| {
            let base = qp.rsplit('/').next().unwrap_or(qp);
            procs
                .iter()
                .any(|p| p.eq_ignore_ascii_case(qp) || p.eq_ignore_ascii_case(base))
        });
    }

    if matched && let Some(v) = map.get("process_path") {
        has_condition = true;
        if let Some(path) = input.process_name.as_deref().filter(|p| p.starts_with('/')) {
            matched &= value_as_string_list(v)
                .iter()
                .any(|p| p.eq_ignore_ascii_case(path));
        } else {
            uncertain = true;
        }
    }

    if matched && uncertain {
        return None;
    }
    // Unknown is preserved through logical negation. Never infer a binary rule set from a TLD.
    if matched
        && map.keys().any(|key| {
            !matches!(
                key.as_str(),
                "type"
                    | "action"
                    | "outbound"
                    | "server"
                    | "invert"
                    | "clash_mode"
                    | "domain"
                    | "domain_suffix"
                    | "domain_keyword"
                    | "domain_regex"
                    | "ip_cidr"
                    | "ip_is_private"
                    | "protocol"
                    | "network"
                    | "port"
                    | "port_range"
                    | "process_name"
                    | "process_path"
                    | "strategy"
                    | "rewrite_ttl"
                    | "disable_cache"
                    | "client_subnet"
                    | "method"
                    | "no_drop"
            )
        })
    {
        return None;
    }
    Some(has_condition && (matched != inverted))
}

fn port_in_range(range: &str, port: u16) -> bool {
    let Some((start_s, end_s)) = range.split_once(':') else {
        return range.parse::<u16>().ok() == Some(port);
    };
    let start = if start_s.is_empty() {
        0
    } else if let Ok(v) = start_s.parse::<u16>() {
        v
    } else {
        return false;
    };
    let end = if end_s.is_empty() {
        u16::MAX
    } else if let Ok(v) = end_s.parse::<u16>() {
        v
    } else {
        return false;
    };
    port >= start && port <= end
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return cidr.parse::<IpAddr>().ok() == Some(ip);
    };
    let Ok(net_ip) = net_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    match (net_ip, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn resolve_outbound_chain(compiled: &Value, start: &str) -> Vec<String> {
    let mut chain = vec![start.to_string()];
    let Some(outbounds) = compiled.get("outbounds").and_then(|v| v.as_array()) else {
        return chain;
    };

    let mut current = start.to_string();
    for _ in 0..8 {
        let Some(ob) = outbounds
            .iter()
            .find(|o| o.get("tag").and_then(|v| v.as_str()) == Some(current.as_str()))
        else {
            break;
        };
        let next = ob
            .get("default")
            .and_then(|v| v.as_str())
            .filter(|tag| !tag.is_empty())
            .or_else(|| {
                ob.get("outbounds")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
            })
            .or_else(|| ob.get("detour").and_then(|v| v.as_str()));
        if let Some(n) = next {
            if chain.contains(&n.to_string()) {
                break;
            }
            chain.push(n.to_string());
            current = n.to_string();
        } else {
            break;
        }
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn matches_alternatives_within_logical_rules() {
        let config = json!({
            "route": {
                "final": "direct",
                "rules": [{
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        {"domain": "another.example", "domain_suffix": "corp.example"},
                        {"port": 443, "port_range": ["8000:8999"]}
                    ],
                    "action": "route",
                    "outbound": "Proxy"
                }]
            }
        });
        let mut input = RuleLabInput {
            target: "api.corp.example".into(),
            port: Some(8443),
            network: "tcp".into(),
            process_name: None,
        };
        assert_eq!(
            simulate_rule_lab(&config, &[], &input).final_outbound,
            "Proxy"
        );
        input.port = Some(22);
        assert_eq!(
            simulate_rule_lab(&config, &[], &input).final_outbound,
            "direct"
        );
    }
}

#[test]
fn modes_respect_order_and_binary_matches_are_not_guesses() {
    let config = serde_json::json!({"route":{"final":"proxy", "rules":[
        {"clash_mode":"direct", "outbound":"direct"},
        {"type":"logical","mode":"and","invert":true,"rules":[{"rule_set":["geosite-cn"]}],"outbound":"example"}
    ]}});
    for target in ["test.cn", "test.example"] {
        let input = RuleLabInput {
            target: target.to_string(),
            port: Some(443),
            network: "tcp".into(),
            process_name: None,
        };
        assert_eq!(
            simulate_rule_lab_in_mode(&config, &[], &input, RoutingMode::Direct).final_outbound,
            "direct"
        );
        assert_eq!(
            simulate_rule_lab(&config, &[], &input).final_outbound,
            "unknown"
        );
    }
}

#[test]
fn rejected_scene_does_not_report_public_dns_fallback() {
    let config = serde_json::json!({"dns":{"final":"public","rules":[{"domain_suffix":["xn--bcher-kva.example"],"action":"reject"}]},"outbounds":[{"tag":"first"}]});
    let mut input = RuleLabInput {
        target: "Bücher.example".into(),
        port: Some(443),
        network: "tcp".into(),
        process_name: None,
    };
    let trace = simulate_rule_lab(&config, &[], &input);
    assert_eq!(trace.dns_server.as_deref(), Some("action:reject"));
    assert_eq!(trace.final_outbound, "first");
    input.target = "[::1]".into();
    assert!(simulate_rule_lab(&config, &[], &input).dns_server.is_none());
}

#[cfg(test)]
mod prepared_tests {
    use super::*;
    use serde_json::json;

    fn query(host: &str) -> RuleLabInput {
        RuleLabInput {
            target: host.into(),
            port: None,
            network: "tcp".into(),
            process_name: None,
        }
    }

    #[test]
    fn omitted_inputs_and_invalid_regex_are_unknown_even_under_negation() {
        for mut condition in [
            json!({"port":22}),
            json!({"process_name":"ssh"}),
            json!({"process_path":"/usr/bin/ssh"}),
            json!({"domain_regex":"["}),
            json!({"protocol":"tls"}),
        ] {
            condition["invert"] = json!(true);
            condition["outbound"] = json!("proxy");
            let doc = json!({"route":{"rules":[condition],"final":"direct"}});
            assert_eq!(
                simulate_rule_lab(&doc, &[], &query("a.example")).final_outbound,
                "unknown"
            );
        }
        let doc = json!({"route":{"rules":[{"process_name":"ssh","domain":"a.example","outbound":"proxy"}],"final":"direct"}});
        assert_eq!(
            simulate_rule_lab(&doc, &[], &query("b.example")).final_outbound,
            "direct"
        );
    }

    #[test]
    fn suffix_index_preserves_full_trace_and_never_partially_indexes_a_rule() {
        let zones: Vec<_> = (0..200).map(|i| format!(".Site{i}.EXAMPLE")).collect();
        let doc = json!({"dns":{"rules":[{"domain_suffix":zones,"server":"corp"}]},
            "route":{"rules":[{"domain_suffix":zones,"invert":true,"outbound":"other"}],"final":"direct"}});
        let index = index_suffixes(&doc);
        assert_eq!(index.len(), 2);
        for host in [
            "site0.example.",
            "a.Site199.Example",
            "notsite199.example",
            "other.example",
            "site2.example.foo",
            "bücher.example",
            "[::1]",
        ] {
            let q = query(host);
            let reference = simulate_rule_lab(&doc, &[], &q);
            let actual = simulate(&doc, &[], &q, RoutingMode::Rule, Some(&index));
            assert_eq!(
                serde_json::to_value(reference).unwrap(),
                serde_json::to_value(actual).unwrap(),
                "{host}"
            );
        }
        let mut too_many = vec!["test"; 32769];
        too_many[32768] = "tail.example";
        let large = json!({"route":{"rules":[{"domain_suffix":too_many,"outbound":"match"}]}});
        let index = index_suffixes(&large);
        assert!(index.is_empty());
        assert_eq!(
            simulate(
                &large,
                &[],
                &query("tail.example"),
                RoutingMode::Rule,
                Some(&index)
            )
            .final_outbound,
            "match"
        );
    }
}
