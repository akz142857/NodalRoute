use core_model::ChainProxyRule;
use serde_json::Value;
use std::collections::HashMap;

// Each tag has at most one outgoing detour. A shortcut points to a reachable
// descendant and is safe to follow when looking for a sink. Replacing an
// existing edge can invalidate arbitrary shortcuts, so start a new epoch.
struct Detours {
    next: Vec<Option<usize>>,
    shortcut: Vec<(usize, usize)>,
    epoch: usize,
}

impl Detours {
    fn new(next: Vec<Option<usize>>) -> Self {
        Self {
            shortcut: vec![(0, 0); next.len()],
            next,
            epoch: 1,
        }
    }

    fn link(&mut self, from: usize, to: usize) -> bool {
        let replacing = self.next[from].is_some();
        let mut cursor = to;
        for _ in 0..self.next.len() {
            if cursor == from {
                return false;
            }
            let Some(next) = self.next[cursor] else {
                if replacing {
                    self.epoch += 1;
                }
                self.next[from] = Some(to);
                self.shortcut[from] = (self.epoch, cursor);
                if cursor != to {
                    self.shortcut[to] = (self.epoch, cursor);
                }
                return true;
            };
            let (epoch, jump) = self.shortcut[cursor];
            // An internal 'from' could be skipped by a jump. Walk real edges
            // for replacements. For insertions 'from' is itself a sink.
            cursor = if !replacing && epoch == self.epoch {
                jump
            } else {
                next
            };
        }
        false // already-cyclic input
    }
}

fn reaches_node(
    outbounds: &[Value],
    by_tag: &HashMap<String, usize>,
    start_idx: usize,
    target_idx: usize,
) -> bool {
    let mut stack = vec![start_idx];
    let mut visited = vec![false; outbounds.len()];
    while let Some(cur) = stack.pop() {
        if cur == target_idx {
            return true;
        }
        if visited[cur] {
            continue;
        }
        visited[cur] = true;
        if let Some(members) = outbounds[cur].get("outbounds").and_then(Value::as_array) {
            for m in members.iter().filter_map(Value::as_str) {
                if let Some(&idx) = by_tag.get(m) {
                    stack.push(idx);
                }
            }
        }
        if let Some(detour) = outbounds[cur].get("detour").and_then(Value::as_str)
            && let Some(&idx) = by_tag.get(detour)
        {
            stack.push(idx);
        }
    }
    false
}

pub(super) fn apply(outbounds: &mut [Value], rules: &[ChainProxyRule]) {
    let mut by_tag = HashMap::with_capacity(outbounds.len());
    for (i, ob) in outbounds.iter().enumerate() {
        if let Some(tag) = ob.get("tag").and_then(Value::as_str) {
            by_tag.entry(tag.to_owned()).or_insert(i);
        }
    }
    let mut next = vec![None; outbounds.len()];
    for ob in outbounds.iter() {
        if let Some(tag) = ob.get("tag").and_then(Value::as_str)
            && let Some(target) = ob.get("detour").and_then(Value::as_str)
        {
            next[by_tag[tag]] = by_tag.get(target).copied();
        }
    }
    let mut graph = Detours::new(next);
    for rule in rules.iter().filter(|r| r.enabled) {
        let landing = rule.landing_tag.trim();
        let transit = rule.transit_tag.trim();
        if landing.is_empty() || transit.is_empty() || transit == "direct" {
            continue;
        }
        let (Some(&from), Some(&to)) = (by_tag.get(landing), by_tag.get(transit)) else {
            continue;
        };
        let transit_ty = outbounds[to].get("type").and_then(Value::as_str);
        if matches!(transit_ty, None | Some("direct" | "block" | "dns")) {
            continue;
        }
        if matches!(transit_ty, Some("selector" | "urltest"))
            && reaches_node(outbounds, &by_tag, to, from)
        {
            continue;
        }
        let ob = &mut outbounds[from];
        if let Some(ty) = ob.get("type").and_then(Value::as_str)
            && !matches!(ty, "selector" | "urltest" | "direct" | "block" | "dns")
            && graph.link(from, to)
        {
            ob["detour"] = Value::String(transit.to_string());
        }
    }
}

pub(super) fn check_result(doc: &Value, rules: &[ChainProxyRule], warnings: &mut Vec<String>) {
    if !rules.iter().any(|r| r.enabled) {
        return;
    }
    let nodes: HashMap<_, _> = doc["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|ob| Some((ob["tag"].as_str()?, ob["detour"].as_str())))
        .collect();
    for rule in rules.iter().filter(|r| r.enabled) {
        let landing = rule.landing_tag.trim();
        let transit = rule.transit_tag.trim();
        let reason = if !nodes.contains_key(landing) || !nodes.contains_key(transit) {
            "当前配置找不到对应节点"
        } else if nodes[landing] != Some(transit) {
            "请检查节点类型、循环引用和覆写规则"
        } else {
            continue;
        };
        warnings.push(format!(
            "链式代理未应用（{transit} → {landing}），{reason}。"
        ));
    }
}

const ROUTE_REF: &str = "独立路由或默认出口";
pub type ChainReferences<'a> = HashMap<&'a str, std::collections::BTreeSet<&'static str>>;

/// Collect just the names of consumers. Never expose the enclosing config to IPC.
pub fn chain_references(doc: &Value) -> ChainReferences<'_> {
    fn collect<'a>(value: &'a Value, label: &'static str, refs: &mut ChainReferences<'a>) {
        match value {
            Value::Array(items) => {
                for item in items {
                    collect(item, label, refs);
                }
            }
            Value::Object(fields) => {
                for (key, item) in fields {
                    if matches!(
                        key.as_str(),
                        "outbound" | "outbounds" | "detour" | "download_detour" | "final"
                    ) {
                        for tag in std::iter::once(item)
                            .chain(item.as_array().into_iter().flatten())
                            .filter_map(Value::as_str)
                        {
                            refs.entry(tag).or_default().insert(label);
                        }
                    }
                    collect(item, label, refs);
                }
            }
            _ => {}
        }
    }
    let mut refs = ChainReferences::new();
    if let Some(tag) = doc["route"]["final"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| doc["outbounds"].as_array()?.first()?["tag"].as_str())
    {
        refs.entry(tag).or_default().insert(ROUTE_REF);
    }
    if let Some(route) = doc["route"].as_object() {
        for (key, value) in route {
            let label = if key == "rule_set" {
                "rule_set"
            } else {
                ROUTE_REF
            };
            collect(value, label, &mut refs);
        }
    }
    for key in [
        "dns",
        "endpoints",
        "services",
        "inbounds",
        "experimental",
        "ntp",
        "certificate",
        "http_clients",
    ] {
        collect(&doc[key], key, &mut refs);
    }
    refs
}

fn node<'a>(doc: &'a Value, tag: &str) -> Option<&'a Value> {
    doc["outbounds"]
        .as_array()?
        .iter()
        .find(|n| n["tag"] == tag)
}

pub(super) fn applied(doc: &Value, landing: &str, transit: &str) -> bool {
    let eligible = |name: &str| {
        !name.is_empty()
            && name.trim() == name
            && node(doc, name).is_some_and(|n| {
                !matches!(
                    n["type"].as_str(),
                    None | Some("" | "direct" | "dns" | "block")
                )
            })
    };
    eligible(landing)
        && eligible(transit)
        && transit != "direct"
        && node(doc, landing).is_some_and(|n| {
            n["detour"] == transit && !matches!(n["type"].as_str(), Some("selector" | "urltest"))
        })
}

/// Only a top-level selector may be switched. Follow reverse edges through
/// other dialers and nested groups, even for members not selected right now.
/// An empty landing checks the selector alone (unchanged native detour).
pub fn chain_consumers(doc: &Value, landing: &str, group: &str) -> Vec<String> {
    let refs = chain_references(doc);
    let parents = outbound_parents(doc);
    chain_consumers_indexed(doc, landing, group, &parents, &refs)
}

pub(super) fn outbound_parents(doc: &Value) -> HashMap<&str, Vec<&str>> {
    let mut parents: HashMap<&str, Vec<&str>> = HashMap::new();
    for ob in doc["outbounds"].as_array().into_iter().flatten() {
        for edge in ob["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(ob.get("detour"))
        {
            if let Some(tag) = edge.as_str() {
                parents
                    .entry(tag)
                    .or_default()
                    .push(ob["tag"].as_str().unwrap_or("未命名节点"));
            }
        }
    }
    parents
}

pub(super) fn chain_consumers_indexed(
    doc: &Value,
    landing: &str,
    group: &str,
    parents: &HashMap<&str, Vec<&str>>,
    refs: &ChainReferences<'_>,
) -> Vec<String> {
    use std::collections::{BTreeSet, HashSet};
    let mut conflicts = BTreeSet::new();
    if group.is_empty()
        || node(doc, group).is_none_or(|n| {
            n["type"] != "selector"
                || (!landing.is_empty()
                    && !n["outbounds"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == landing)))
        })
    {
        conflicts.insert("目标组不包含该落地".to_owned());
    }
    let mut pending = vec![group];
    if !landing.is_empty() {
        pending.push(landing);
        conflicts.extend(
            refs.get(landing)
                .into_iter()
                .flatten()
                .map(|s| (*s).to_owned()),
        );
    }
    // Ordinary routing into the explicitly selected group is intentional.
    for &label in refs.get(group).into_iter().flatten() {
        if label != ROUTE_REF {
            conflicts.insert(label.to_owned());
        }
    }
    let mut seen = HashSet::new();
    while let Some(tag) = pending.pop() {
        if !seen.insert(tag) {
            continue;
        }
        for &parent in parents.get(tag).into_iter().flatten() {
            if parent != group {
                conflicts.insert(parent.to_owned());
            }
            pending.push(parent);
        }
    }
    conflicts.into_iter().collect()
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_vertex_graphs_and_four_successive_edits_match_plain_walk() {
        fn check(graph: &Detours, depth: usize) {
            if depth == 0 {
                return;
            }
            for u in 0..3 {
                for v in 0..3 {
                    let mut expected = graph.next.clone();
                    let mut seen = [false; 3];
                    seen[u] = true;
                    let mut cursor = Some(v);
                    while let Some(x) = cursor {
                        if seen[x] {
                            break;
                        }
                        seen[x] = true;
                        cursor = expected[x];
                    }
                    if cursor.is_none() {
                        expected[u] = Some(v);
                    }
                    let mut actual = Detours {
                        next: graph.next.clone(),
                        shortcut: graph.shortcut.clone(),
                        epoch: graph.epoch,
                    };
                    assert_eq!(actual.link(u, v), cursor.is_none());
                    assert_eq!(actual.next, expected);
                    check(&actual, depth - 1);
                }
            }
        }
        for mut mask in 0..64 {
            let next = (0..3)
                .map(|_| {
                    let digit = mask % 4;
                    mask /= 4;
                    (digit < 3).then_some(digit)
                })
                .collect();
            check(&Detours::new(next), 4);
        }
    }
}
