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
    index: OnceLock<CompiledRuleIndex>,
}

enum CompiledRuleNode {
    Leaf(CompiledRuleMeta),
    Logical(Vec<Option<CompiledRuleNode>>),
}

struct CompiledRuleMeta {
    domains: Option<HashSet<String>>,
    suffixes: Option<HashSet<String>>,
    keywords: Option<Vec<String>>,
    regexes: Option<(Vec<Regex>, bool)>,
    cidrs: Option<Vec<ipnet::IpNet>>,
}

struct CompiledRuleIndex {
    rules: HashMap<(bool, usize), CompiledRuleNode>,
    outbounds: HashMap<String, usize>,
}

impl RuleLabPreview {
    pub fn new(output: CompilationOutput) -> Self {
        Self {
            output,
            index: OnceLock::new(),
        }
    }

    pub fn output(&self) -> &CompilationOutput {
        &self.output
    }

    pub fn simulate(&self, input: &RuleLabInput, mode: RoutingMode) -> RuleLabTrace {
        let doc = &self.output.compiled_json;
        let index = self.index.get_or_init(|| compile_rule_index(doc));
        simulate(doc, &self.output.provenance, input, mode, Some(index))
    }
}

fn normalize_rule_domain(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('.');
    if !trimmed.is_ascii()
        && let Some(norm) = crate::internal_dns::normalize(trimmed)
    {
        return norm;
    }
    trimmed.to_ascii_lowercase()
}

fn compile_rule_node(
    rule: &Value,
    left: &mut usize,
    remaining_bytes: &mut usize,
    depth: u8,
) -> Option<CompiledRuleNode> {
    if depth > 16 {
        return None;
    }
    let map = rule.as_object()?;
    if map.get("type").and_then(Value::as_str) == Some("logical") {
        let sub_rules = map.get("rules").and_then(Value::as_array)?;
        let children: Vec<Option<CompiledRuleNode>> = sub_rules
            .iter()
            .map(|sub| compile_rule_node(sub, left, remaining_bytes, depth + 1))
            .collect();
        return children
            .iter()
            .any(Option::is_some)
            .then_some(CompiledRuleNode::Logical(children));
    }

    let domains = map.get("domain").and_then(Value::as_array).and_then(|arr| {
        if !(8..=*left).contains(&arr.len())
            || !arr
                .iter()
                .all(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 253))
        {
            return None;
        }
        let size: usize = arr.iter().filter_map(Value::as_str).map(str::len).sum();
        if size > *remaining_bytes {
            return None;
        }
        *remaining_bytes -= size;
        *left -= arr.len();
        Some(
            arr.iter()
                .filter_map(Value::as_str)
                .map(normalize_rule_domain)
                .collect(),
        )
    });

    let suffixes = map
        .get("domain_suffix")
        .and_then(Value::as_array)
        .and_then(|arr| {
            if !(16..=*left).contains(&arr.len())
                || !arr
                    .iter()
                    .all(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 253))
            {
                return None;
            }
            let size: usize = arr.iter().filter_map(Value::as_str).map(str::len).sum();
            if size > *remaining_bytes {
                return None;
            }
            *remaining_bytes -= size;
            *left -= arr.len();
            Some(
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(normalize_rule_domain)
                    .collect(),
            )
        });

    let keywords = map.get("domain_keyword").map(|v| {
        str_values(v)
            .map(|k| {
                if !k.is_ascii()
                    && let Some(norm) = crate::internal_dns::normalize(k)
                {
                    norm
                } else {
                    k.to_ascii_lowercase()
                }
            })
            .collect::<Vec<_>>()
    });

    let regexes = map.get("domain_regex").map(|v| {
        let mut compiled = Vec::new();
        let mut invalid = false;
        for pat in str_values(v) {
            match Regex::new(pat) {
                Ok(re) => compiled.push(re),
                Err(_) => invalid = true,
            }
        }
        (compiled, invalid)
    });

    let cidrs = map.get("ip_cidr").map(|v| {
        str_values(v)
            .filter_map(|c| {
                c.parse::<ipnet::IpNet>()
                    .ok()
                    .or_else(|| c.parse::<IpAddr>().ok().map(ipnet::IpNet::from))
            })
            .collect::<Vec<_>>()
    });

    if domains.is_some()
        || suffixes.is_some()
        || keywords.is_some()
        || regexes.is_some()
        || cidrs.is_some()
    {
        Some(CompiledRuleNode::Leaf(CompiledRuleMeta {
            domains,
            suffixes,
            keywords,
            regexes,
            cidrs,
        }))
    } else {
        None
    }
}

fn compile_rule_index(doc: &Value) -> CompiledRuleIndex {
    // Each preview gets a bounded budget for large domain/suffix tables.
    // Over-budget lists fall back to the reference matcher, never a partial index.
    let mut left = 32_768usize;
    let mut remaining_bytes = 1024 * 1024usize;
    let mut rules = HashMap::new();
    for (dns, section) in [(true, "dns"), (false, "route")] {
        let Some(section_rules) = doc[section]["rules"].as_array() else {
            continue;
        };
        for (idx, rule) in section_rules.iter().enumerate() {
            if let Some(node) = compile_rule_node(rule, &mut left, &mut remaining_bytes, 0) {
                rules.insert((dns, idx), node);
            }
        }
    }

    let mut outbounds = HashMap::new();
    if let Some(obs) = doc.get("outbounds").and_then(Value::as_array) {
        for (i, ob) in obs.iter().enumerate() {
            if let Some(tag) = ob.get("tag").and_then(Value::as_str) {
                outbounds.entry(tag.to_string()).or_insert(i);
            }
        }
    }

    CompiledRuleIndex { rules, outbounds }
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

pub fn predictor(doc: &Value) -> impl Fn(&RuleLabInput, RoutingMode) -> RuleLabTrace + '_ {
    let index = compile_rule_index(doc);
    move |input, mode| simulate(doc, &[], input, mode, Some(&index))
}

fn simulate(
    compiled: &Value,
    provenance: &[RuleProvenance],
    input: &RuleLabInput,
    mode: RoutingMode,
    index: Option<&CompiledRuleIndex>,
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
                // This optional filter has no resolver of its own. Report the
                // downstream resolver conditionally, never a measured DNS hit.
                if rule["action"] == "reject" && rule["rule_set"][0] == crate::ads::TAG
                    && rule.as_object().is_some_and(|r| r.len() == 2)
                    && rule["rule_set"].as_array().is_some_and(|r| r.len() == 1)
                    && compiled["route"]["rule_set"].as_array().is_some_and(|sets|
                        sets.iter().any(|s|s["tag"]==crate::ads::TAG && s["url"]==crate::ads::URL))
                {
                    notes.push("DNS prediction applies only if the live ad filter allows this domain.".into());
                    continue;
                }
                // A matching evaluate requires a live response and stops
                // this simulation. Before that, no response is available.
                if rule["action"] == "respond"
                    || (rule["action"] == "evaluate" && rule["server"] == crate::lan_dns::LOCAL)
                {
                    continue;
                }
                let hit = rule_matches(
                    rule,
                    &target,
                    None,
                    input,
                    mode,
                    index.and_then(|i| i.rules.get(&(true, idx))),
                );
                if hit.is_none() || (hit == Some(true) && rule["action"] == "evaluate") {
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
            if mode == RoutingMode::Global && target_ip.is_none() && crate::is_global_lan_rule(rule) {
                notes.push("Global mode routes private-only DNS answers directly.".into());
            }
            // Sniff, resolve and route-options modify metadata and continue to the next rule.
            if matches!(
                rule.get("action").and_then(Value::as_str),
                Some("sniff" | "resolve" | "route-options")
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
                index.and_then(|i| i.rules.get(&(false, idx))),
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
        resolve_outbound_chain(compiled, &final_outbound, index.map(|i| &i.outbounds))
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

fn str_values(v: &Value) -> impl Iterator<Item = &str> {
    let single = v.as_str().into_iter();
    let multi = v
        .as_array()
        .into_iter()
        .flat_map(|arr| arr.iter().filter_map(Value::as_str));
    single.chain(multi)
}

fn u16_values(v: &Value) -> impl Iterator<Item = u16> + '_ {
    let single = v.as_u64().and_then(|x| u16::try_from(x).ok()).into_iter();
    let multi = v
        .as_array()
        .into_iter()
        .flat_map(|arr| arr.iter().filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok())));
    single.chain(multi)
}

fn eq_domain_rule(target: &str, rule_domain: &str) -> bool {
    if rule_domain.is_ascii() {
        rule_domain.eq_ignore_ascii_case(target)
    } else {
        normalize_rule_domain(rule_domain) == target
    }
}

fn contains_keyword_rule(target: &str, keyword: &str) -> bool {
    if keyword.is_ascii() {
        let kb = keyword.as_bytes();
        if kb.is_empty() {
            return true;
        }
        target
            .as_bytes()
            .windows(kb.len())
            .any(|w| w.eq_ignore_ascii_case(kb))
    } else {
        target.contains(&normalize_rule_domain(keyword))
    }
}

fn rule_matches(
    rule: &Value,
    target: &str,
    target_ip: Option<IpAddr>,
    input: &RuleLabInput,
    mode: RoutingMode,
    indexed: Option<&CompiledRuleNode>,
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
        let child_nodes = match indexed {
            Some(CompiledRuleNode::Logical(children)) => Some(children.as_slice()),
            _ => None,
        };
        let mut result = Some(and);
        for (i, r) in rules.enumerate() {
            let sub_idx = child_nodes.and_then(|c| c.get(i)).and_then(Option::as_ref);
            match rule_matches(r, target, target_ip, input, mode, sub_idx) {
                Some(v) if v != and => return Some(v != inverted),
                None => result = None,
                _ => {}
            }
        }
        return result.map(|v| v != inverted);
    }
    let indexed = match indexed {
        Some(CompiledRuleNode::Leaf(meta)) => Some(meta),
        _ => None,
    };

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
    if matched && let Some(v) = map.get("query_type") {
        has_condition = true;
        // Standard hostname lookups query A/AAAA records; non-address record types
        // (e.g. HTTPS/SVCB/MX/TXT) do not match a plain hostname trace.
        matched &= str_values(v)
            .any(|q| q.eq_ignore_ascii_case("A") || q.eq_ignore_ascii_case("AAAA"))
            || u16_values(v).any(|q| q == 1 || q == 28);
    }
    if matched && let Some(v) = map.get("protocol") {
        has_condition = true;
        let is_tcp = input.network.eq_ignore_ascii_case("tcp");
        let has_dns = str_values(v).any(|p| p.eq_ignore_ascii_case("dns"));
        // QUIC runs exclusively over UDP (RFC 9000) and can never match a TCP flow.
        let has_other = str_values(v).any(|p| {
            !(p.eq_ignore_ascii_case("dns") || (is_tcp && p.eq_ignore_ascii_case("quic")))
        });
        if has_dns && input.port == Some(53) {
            matched = true;
        } else if (has_dns && input.port.is_none()) || has_other {
            uncertain = true;
        } else {
            matched = false;
        }
    }

    if matched && let Some(v) = map.get("network") {
        has_condition = true;
        matched &= str_values(v).any(|n| n.eq_ignore_ascii_case(&input.network));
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
                "domain" => match indexed.and_then(|m| m.domains.as_ref()) {
                    Some(names) => names.contains(target),
                    None => str_values(value).any(|d| eq_domain_rule(target, d)),
                },
                "domain_suffix" => match indexed.and_then(|m| m.suffixes.as_ref()) {
                    Some(names) => indexed_suffix(target, names),
                    None => str_values(value).any(|s| ends_with_domain_suffix(target, s)),
                },
                "domain_keyword" => match indexed.and_then(|m| m.keywords.as_ref()) {
                    Some(kws) => kws.iter().any(|k| target.contains(k.as_str())),
                    None => str_values(value).any(|k| contains_keyword_rule(target, k)),
                },
                "domain_regex" => match indexed.and_then(|m| m.regexes.as_ref()) {
                    Some((res, has_invalid)) => {
                        if *has_invalid {
                            invalid_regex = true;
                        }
                        res.iter().any(|re| re.is_match(target))
                    }
                    None => str_values(value).any(|p| match Regex::new(p) {
                        Ok(re) => re.is_match(target),
                        Err(_) => {
                            invalid_regex = true;
                            false
                        }
                    }),
                },
                "ip_cidr" => target_ip.is_some_and(|ip| {
                    match indexed.and_then(|m| m.cidrs.as_ref()) {
                        Some(nets) => nets.iter().any(|net| net.contains(&ip)),
                        None => str_values(value).any(|c| cidr_contains(c, ip)),
                    }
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
            port.is_some_and(|value| u16_values(value).any(|p| p == candidate))
                || range.is_some_and(|value| str_values(value).any(|r| port_in_range(r, candidate)))
        });
    }

    if matched && let Some(v) = map.get("process_name") {
        has_condition = true;
        uncertain |= input.process_name.is_none();
        matched &= input.process_name.as_deref().is_none_or(|qp| {
            let base = qp.rsplit(['/', '\\']).next().unwrap_or(qp);
            str_values(v).any(|p| p.eq_ignore_ascii_case(qp) || p.eq_ignore_ascii_case(base))
        });
    }

    if matched && let Some(v) = map.get("process_path") {
        has_condition = true;
        if let Some(path) = input
            .process_name
            .as_deref()
            .filter(|p| p.starts_with('/') || p.contains('\\'))
        {
            matched &= str_values(v).any(|p| p.eq_ignore_ascii_case(path));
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
                    | "query_type"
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
                    | "override_address"
                    | "override_port"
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
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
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

fn resolve_outbound_chain(
    compiled: &Value,
    start: &str,
    outbound_index: Option<&HashMap<String, usize>>,
) -> Vec<String> {
    let mut chain = vec![start.to_string()];
    let Some(outbounds) = compiled.get("outbounds").and_then(|v| v.as_array()) else {
        return chain;
    };

    let mut current: &str = start;
    for _ in 0..8 {
        let ob = if let Some(idx_map) = outbound_index {
            idx_map.get(current).and_then(|&i| outbounds.get(i))
        } else {
            outbounds
                .iter()
                .find(|o| o.get("tag").and_then(|v| v.as_str()) == Some(current))
        };
        let Some(ob) = ob else {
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
            if chain.iter().any(|existing| existing == n) {
                break;
            }
            chain.push(n.to_string());
            current = n;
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
        let index = compile_rule_index(&doc);
        assert_eq!(index.rules.len(), 2);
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
        let index = compile_rule_index(&large);
        assert!(index.rules.is_empty());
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

    #[test]
    fn fakeip_query_type_unicode_regex_and_ipv6_private_work() {
        let doc = json!({
            "dns": {
                "rules": [
                    {"query_type": ["A", "AAAA"], "server": "fakeip-dns"}
                ],
                "final": "remote-dns"
            },
            "route": {
                "rules": [
                    {"domain": ["bücher.example"], "outbound": "idn-proxy"},
                    {"domain_regex": ["^api-[0-9]{1,3}\\.svc\\.example$"], "outbound": "regex-proxy"},
                    {"ip_is_private": true, "outbound": "direct"}
                ],
                "final": "proxy"
            }
        });
        let lab = RuleLabPreview::new(CompilationOutput {
            generated_global: None,
            isolated_chain_tags: Default::default(),
            compiled_json: doc,
            compiled_pretty: String::new(),
            sha256: String::new(),
            provenance: vec![],
            diff_from_previous: vec![],
            warnings: vec![],
        });
        let t1 = lab.simulate(&query("api-42.svc.example"), RoutingMode::Rule);
        assert_eq!(t1.dns_server.as_deref(), Some("fakeip-dns"));
        assert_eq!(t1.final_outbound, "regex-proxy");

        let t2 = lab.simulate(&query("Bücher.example"), RoutingMode::Rule);
        assert_eq!(t2.final_outbound, "idn-proxy");

        let t3 = lab.simulate(&query("fe80::1"), RoutingMode::Rule);
        assert_eq!(t3.final_outbound, "direct");
        let t4 = lab.simulate(&query("100.64.0.5"), RoutingMode::Rule);
        assert_eq!(t4.final_outbound, "direct");
    }

    #[test]
    fn quic_protocol_rule_never_matches_tcp_but_stays_uncertain_for_udp() {
        let doc = json!({
            "route": {
                "rules": [
                    {"protocol": "quic", "action": "reject"},
                    {"domain": ["api.openai.com"], "outbound": "proxy"}
                ],
                "final": "direct"
            }
        });
        let tcp_trace = simulate_rule_lab(&doc, &[], &query("api.openai.com"));
        assert_eq!(tcp_trace.final_outbound, "proxy");

        let mut udp_query = query("api.openai.com");
        udp_query.network = "udp".into();
        let udp_trace = simulate_rule_lab(&doc, &[], &udp_query);
        assert_eq!(udp_trace.final_outbound, "unknown");
    }
}
