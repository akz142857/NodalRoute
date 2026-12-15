use std::net::IpAddr;

use core_model::{RuleLabInput, RuleLabTrace, RuleProvenance};
use regex::Regex;
use serde_json::Value;

/// Pure-Rust simulator for `sing-box` `dns.rules` and `route.rules`.
/// Models the supported match fields. Destination alternatives and port alternatives
/// are OR groups, combined with other matchers using AND.
pub fn simulate_rule_lab(
    compiled: &Value,
    provenance: &[RuleProvenance],
    input: &RuleLabInput,
) -> RuleLabTrace {
    let mut notes = Vec::new();
    let target = input.target.trim().to_ascii_lowercase();
    let target_ip: Option<IpAddr> = target.parse().ok();

    let mut matched_dns_rule = None;
    let mut dns_server = compiled
        .pointer("/dns/final")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    if target_ip.is_none() {
        if let Some(dns_rules) = compiled.pointer("/dns/rules").and_then(|v| v.as_array()) {
            for rule in dns_rules {
                if rule_matches(rule, &target, None, input, &mut notes) {
                    matched_dns_rule = Some(rule.to_string());
                    if let Some(srv) = rule.get("server").and_then(|v| v.as_str()) {
                        dns_server = Some(srv.to_string());
                    }
                    break;
                }
            }
        }
    } else {
        notes.push("Target is a literal IP; DNS resolution skipped.".to_string());
    }

    let mut matched_route_rule = None;
    let mut rule_origin = None;
    let mut final_outbound = compiled
        .pointer("/route/final")
        .and_then(|v| v.as_str())
        .unwrap_or("direct")
        .to_string();

    if let Some(route_rules) = compiled.pointer("/route/rules").and_then(|v| v.as_array()) {
        for (idx, rule) in route_rules.iter().enumerate() {
            // Non-terminal sniff action passes through to subsequent rules
            if rule.get("action").and_then(|v| v.as_str()) == Some("sniff")
                && rule.get("outbound").is_none()
            {
                continue;
            }
            if rule_matches(rule, &target, target_ip, input, &mut notes) {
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

    let resolution_chain = resolve_outbound_chain(compiled, &final_outbound);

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
fn ends_with_domain_suffix(target: &str, suffix: &str) -> bool {
    let s = suffix.trim_start_matches('.');
    if target.len() < s.len() || !target.ends_with(s) {
        return false;
    }
    target.len() == s.len() || target.as_bytes()[target.len() - s.len() - 1] == b'.'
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
    notes: &mut Vec<String>,
) -> bool {
    let Some(map) = rule.as_object() else {
        return false;
    };

    let inverted = map.get("invert").and_then(Value::as_bool) == Some(true);
    if map.get("type").and_then(Value::as_str) == Some("logical") {
        let Some(rules) = map
            .get("rules")
            .and_then(Value::as_array)
            .filter(|rules| !rules.is_empty())
        else {
            return false;
        };
        let mut matches = rules
            .iter()
            .map(|rule| rule_matches(rule, target, target_ip, input, notes));
        return match map.get("mode").and_then(Value::as_str) {
            Some("and") => matches.all(|matched| matched) != inverted,
            Some("or") => matches.any(|matched| matched) != inverted,
            _ => false,
        };
    }

    let mut has_condition = false;
    let mut matched = true;

    if let Some(v) = map.get("protocol") {
        has_condition = true;
        let protos = value_as_string_list(v);
        let proto_ok = protos.iter().any(|p| {
            p.eq_ignore_ascii_case("dns") && input.port == Some(53)
        });
        matched &= proto_ok;
    }

    if matched && let Some(v) = map.get("network") {
        has_condition = true;
        let nets = value_as_string_list(v);
        matched &= nets
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&input.network));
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
            matched = destination_fields.any(|(key, value)| match key {
                "domain" => value_as_string_list(value)
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(target)),
                "domain_suffix" => value_as_string_list(value)
                    .iter()
                    .any(|s| ends_with_domain_suffix(target, &s.to_ascii_lowercase())),
                "domain_keyword" => value_as_string_list(value)
                    .iter()
                    .any(|k| target.contains(&k.to_ascii_lowercase())),
                "domain_regex" => value_as_string_list(value)
                    .iter()
                    .any(|p| Regex::new(p).is_ok_and(|re| re.is_match(target))),
                "ip_cidr" => target_ip.is_some_and(|ip| {
                    value_as_string_list(value)
                        .iter()
                        .any(|c| cidr_contains(c, ip))
                }),
                _ => target_ip.is_some_and(is_private_ip),
            });
        }
    }

    let port = map.get("port");
    let range = map.get("port_range");
    if matched && (port.is_some() || range.is_some()) {
        has_condition = true;
        matched = input.port.is_some_and(|candidate| {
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
        matched &= input.process_name.as_deref().is_some_and(|qp| {
            let base = qp.rsplit('/').next().unwrap_or(qp);
            procs
                .iter()
                .any(|p| p.eq_ignore_ascii_case(qp) || p.eq_ignore_ascii_case(base))
        });
    }

    if matched && let Some(v) = map.get("process_path") {
        has_condition = true;
        let paths = value_as_string_list(v);
        matched &= input
            .process_name
            .as_deref()
            .is_some_and(|qp| paths.iter().any(|p| p.eq_ignore_ascii_case(qp)));
    }

    if matched && let Some(v) = map.get("rule_set") {
        has_condition = true;
        let tags = value_as_string_list(v);
        let rs_hit = tags.contains(&"geosite-cn") && target.ends_with(".cn");
        if rs_hit {
            notes.push("Matched '.cn' TLD heuristic for rule_set 'geosite-cn'.".to_string());
        } else if !tags.is_empty() {
            let note = format!(
                "Binary rule_set [{}] cannot be fully evaluated offline; heuristic did not match.",
                tags.join(", ")
            );
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
        matched &= rs_hit;
    }

    has_condition && (matched != inverted)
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
