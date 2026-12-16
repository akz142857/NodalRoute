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

fn group_contains(outbounds: &[Value], by_tag: &HashMap<String, usize>, group_idx: usize, target: &str) -> bool {
    let mut stack = vec![group_idx];
    let mut visited = vec![false; outbounds.len()];
    while let Some(cur) = stack.pop() {
        if visited[cur] {
            continue;
        }
        visited[cur] = true;
        if let Some(members) = outbounds[cur].get("outbounds").and_then(Value::as_array) {
            for m in members.iter().filter_map(Value::as_str) {
                if m == target {
                    return true;
                }
                if let Some(&idx) = by_tag.get(m)
                    && matches!(
                        outbounds[idx].get("type").and_then(Value::as_str),
                        Some("selector" | "urltest")
                    )
                {
                    stack.push(idx);
                }
            }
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
            && group_contains(outbounds, &by_tag, to, landing)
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
            "链式代理未应用（{landing} → {transit}），{reason}。"
        ));
    }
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
