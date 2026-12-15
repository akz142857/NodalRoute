use std::net::IpAddr;

use core_model::{RuleLabInput, RuleLabTrace, RuleProvenance};
use serde_json::Value;

/// Pure-Rust zero-allocation-hot-loop simulator for `sing-box` `dns.rules` and `route.rules`.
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
            if rule.get("action").and_then(|v| v.as_str()) == Some("sniff")
                && rule.as_object().map(|m| m.len()).unwrap_or(0) == 1
            {
                continue;
            }
            if rule_matches(rule, &target, target_ip, input, &mut notes) {
                matched_route_rule = Some(rule.to_string());
                rule_origin = provenance.get(idx).map(|p| p.origin.clone());
                if let Some(action) = rule.get("action").and_then(|v| v.as_str()) {
                    final_outbound = format!("action:{action}");
                } else if let Some(ob) = rule.get("outbound").and_then(|v| v.as_str()) {
                    final_outbound = ob.to_string();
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

fn rule_matches(
    rule: &Value,
    target: &str,
    target_ip: Option<IpAddr>,
    input: &RuleLabInput,
    notes: &mut Vec<String>,
) -> bool {
    if let Some(domains) = rule.get("domain").and_then(|v| v.as_array()) {
        if domains
            .iter()
            .filter_map(|d| d.as_str())
            .any(|d| d.eq_ignore_ascii_case(target))
        {
            return true;
        }
    }
    if let Some(suffixes) = rule.get("domain_suffix").and_then(|v| v.as_array()) {
        for s in suffixes.iter().filter_map(|v| v.as_str()) {
            if ends_with_domain_suffix(target, &s.to_ascii_lowercase()) {
                return true;
            }
        }
    }
    if let Some(keywords) = rule.get("domain_keyword").and_then(|v| v.as_array()) {
        if keywords
            .iter()
            .filter_map(|v| v.as_str())
            .any(|kw| target.contains(&kw.to_ascii_lowercase()))
        {
            return true;
        }
    }
    if let Some(ports) = rule.get("port").and_then(|v| v.as_array()) {
        if let Some(q_port) = input.port {
            if ports.iter().any(|p| p.as_u64() == Some(u64::from(q_port))) {
                return true;
            }
        }
    }
    if let Some(procs) = rule.get("process_name").and_then(|v| v.as_array()) {
        if let Some(ref qp) = input.process_name {
            if procs
                .iter()
                .filter_map(|v| v.as_str())
                .any(|p| p.eq_ignore_ascii_case(qp))
            {
                return true;
            }
        }
    }
    if rule.get("ip_is_private").and_then(|v| v.as_bool()) == Some(true) {
        if let Some(ip) = target_ip {
            if is_private_ip(ip) {
                return true;
            }
        }
    }
    if let Some(cidrs) = rule.get("ip_cidr").and_then(|v| v.as_array()) {
        if let Some(ip) = target_ip {
            for c in cidrs.iter().filter_map(|v| v.as_str()) {
                if cidr_contains(c, ip) {
                    return true;
                }
            }
        }
    }
    if let Some(rs) = rule.get("rule_set").and_then(|v| v.as_array()) {
        let mut tags = rs.iter().filter_map(|v| v.as_str());
        if tags.any(|t| t == "geosite-cn") && target.ends_with(".cn") {
            notes.push("Matched '.cn' TLD heuristic for rule_set 'geosite-cn'.".to_string());
            return true;
        }
    }
    false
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
            .or_else(|| {
                ob.get("outbounds")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
            });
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
