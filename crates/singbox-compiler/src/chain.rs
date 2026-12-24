use core_model::profile::ScopedChain;
use core_model::{ChainProxyRule, RouteResult};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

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

pub fn isolated_tag(existing: &HashSet<String>, landing: &str, transit: &str) -> String {
    let base = format!("{transit} → {landing}");
    if !existing.contains(&base) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base} ({n})");
        if !existing.contains(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

fn matches_landing_template(candidate: &Value, landing: &Value) -> bool {
    let (Some(c), Some(l)) = (candidate.as_object(), landing.as_object()) else {
        return false;
    };
    let same_key = |k: &String| k == "tag" || k == "detour";
    c.iter()
        .filter(|(k, _)| !same_key(k))
        .all(|(k, v)| l.get(k) == Some(v))
        && l.iter()
            .filter(|(k, _)| !same_key(k))
            .all(|(k, v)| c.get(k) == Some(v))
}

/// Finds the compiled isolated clone tag for `(group, landing, transit)` inside `doc`.
pub fn find_isolated_tag(doc: &Value, group: &str, landing: &str, transit: &str) -> Option<String> {
    let base = format!("{transit} → {landing}");
    let prefix = format!("{base} (");
    let landing_ob = node(doc, landing)?;
    let members = node(doc, group)?["outbounds"].as_array()?;
    // Clones are always appended last; scanning in reverse avoids matching a
    // pre-existing user outbound with the same display name and detour.
    for tag in members.iter().rev().filter_map(Value::as_str) {
        let matches_name = if tag == base {
            true
        } else if let Some(rest) = tag.strip_prefix(&prefix).and_then(|s| s.strip_suffix(')')) {
            rest.parse::<usize>()
                .ok()
                .is_some_and(|n| n >= 2 && n.to_string() == rest)
        } else {
            false
        };
        if matches_name
            && tag != landing
            && node(doc, tag).is_some_and(|ob| {
                ob["detour"].as_str() == Some(transit)
                    && !matches!(
                        ob["type"].as_str(),
                        None | Some("" | "direct" | "block" | "dns" | "selector" | "urltest")
                    )
                    && matches_landing_template(ob, landing_ob)
            })
        {
            return Some(tag.to_owned());
        }
    }
    None
}

/// Validates that an isolated chain (`transit → landing` cloned into `group`)
/// is acyclic and references valid outbounds without mutating `landing`.
pub fn validate_isolated(doc: &Value, landing: &str, transit: &str, group: &str) -> RouteResult<()> {
    let outbounds = doc["outbounds"]
        .as_array()
        .ok_or_else(|| crate::source::invalid("当前配置缺少出站节点"))?;
    let mut by_tag = HashMap::with_capacity(outbounds.len());
    for (i, ob) in outbounds.iter().enumerate() {
        if let Some(tag) = ob.get("tag").and_then(Value::as_str) {
            by_tag.entry(tag.to_owned()).or_insert(i);
        }
    }
    for tag in [landing, transit, group] {
        if tag.is_empty() || tag.trim() != tag || !by_tag.contains_key(tag) {
            return Err(crate::source::invalid("当前配置中缺少节点或策略组，请刷新后重试"));
        }
    }
    if landing == transit {
        return Err(crate::source::invalid("中转节点和落地节点不能相同"));
    }
    let landing_idx = by_tag[landing];
    let transit_idx = by_tag[transit];
    let group_idx = by_tag[group];
    let landing_ty = outbounds[landing_idx].get("type").and_then(Value::as_str);
    if matches!(
        landing_ty,
        None | Some("" | "direct" | "block" | "dns" | "selector" | "urltest")
    ) {
        return Err(crate::source::invalid("落地必须是独立代理节点"));
    }
    if crate::source::pending_pin(&outbounds[landing_idx]).is_some() {
        return Err(crate::source::invalid(
            "该落地节点启用了证书固定，暂不支持作为链式代理落地节点",
        ));
    }
    if outbounds[landing_idx]
        .get("domain_resolver")
        .and_then(Value::as_str)
        == Some("nodalroute-internal-dns")
    {
        return Err(crate::source::invalid(
            "该落地节点绑定了内网 DNS 解析，暂不支持作为链式代理落地节点",
        ));
    }
    let transit_ty = outbounds[transit_idx].get("type").and_then(Value::as_str);
    if transit == "direct" || matches!(transit_ty, None | Some("" | "direct" | "block" | "dns")) {
        return Err(crate::source::invalid("中转节点类型不受支持"));
    }
    if outbounds[group_idx].get("type").and_then(Value::as_str) != Some("selector") {
        return Err(crate::source::invalid("目标策略组必须是可手动切换的选择组"));
    }
    if reaches_node(outbounds, &by_tag, transit_idx, group_idx) {
        return Err(crate::source::invalid("中转节点与目标策略组形成循环，请更换节点或策略组"));
    }
    Ok(())
}

/// Applies all enabled `isolated == true` profile chains by cloning each landing
/// outbound with `detour = transit_tag` and appending it only to `entry.group`.
/// Returns a deterministic map of `landing_tag -> cloned_tag`.
pub(super) fn apply_isolated(
    doc: &mut Value,
    local: &BTreeMap<String, ScopedChain>,
) -> RouteResult<BTreeMap<String, String>> {
    let mut created = BTreeMap::new();
    let has_any = local
        .values()
        .any(|e| e.isolated && e.rule.as_ref().is_some_and(|r| r.enabled));
    if !has_any {
        return Ok(created);
    }
    let mut existing: HashSet<String> = ["outbounds", "endpoints"]
        .into_iter()
        .flat_map(|k| doc[k].as_array().into_iter().flatten())
        .filter_map(|ob| ob.get("tag").and_then(Value::as_str).map(str::to_owned))
        .collect();
    for (landing_key, entry) in local {
        if !entry.isolated {
            continue;
        }
        let Some(rule) = entry.rule.as_ref().filter(|r| r.enabled) else {
            continue;
        };
        if rule.landing_tag != *landing_key {
            return Err(crate::source::invalid("链式代理规则与落地节点不匹配"));
        }
        validate_isolated(doc, &rule.landing_tag, &rule.transit_tag, &entry.group)?;
        let clone_tag = isolated_tag(&existing, &rule.landing_tag, &rule.transit_tag);
        existing.insert(clone_tag.clone());
        let outbounds = doc["outbounds"]
            .as_array_mut()
            .ok_or_else(|| crate::source::invalid("当前配置缺少出站节点"))?;
        let mut cloned = outbounds
            .iter()
            .find(|ob| ob.get("tag").and_then(Value::as_str) == Some(rule.landing_tag.as_str()))
            .cloned()
            .ok_or_else(|| crate::source::invalid("当前配置中缺少落地节点"))?;
        cloned["tag"] = Value::String(clone_tag.clone());
        cloned["detour"] = Value::String(rule.transit_tag.clone());
        outbounds.push(cloned);
        let group_ob = outbounds
            .iter_mut()
            .find(|ob| ob.get("tag").and_then(Value::as_str) == Some(entry.group.as_str()))
            .ok_or_else(|| crate::source::invalid("当前配置中缺少目标策略组"))?;
        let members = group_ob
            .get_mut("outbounds")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| crate::source::invalid("目标策略组缺少成员列表"))?;
        if !members.iter().any(|m| m.as_str() == Some(clone_tag.as_str())) {
            members.push(Value::String(clone_tag.clone()));
        }
        created.insert(rule.landing_tag.clone(), clone_tag);
    }
    Ok(created)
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
