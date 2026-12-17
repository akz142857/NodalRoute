//! A failed peer can never forward, even via a cached selection. Preserve
//! indices for recovery evidence and remove the peer from all group menus.
use crate::refresh::{direct_paths, tags};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

fn fixed_route(value: &Value, failed: &HashSet<String>) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, v)| {
            (matches!(
                key.as_str(),
                "outbound"
                    | "final"
                    | "detour"
                    | "download_detour"
                    | "external_ui_download_detour"
            ) && v.as_str().is_some_and(|tag| failed.contains(tag)))
                || fixed_route(v, failed)
        }),
        Value::Array(items) => items.iter().any(|v| fixed_route(v, failed)),
        _ => false,
    }
}

/// Tags that can reach at least one healthy concrete proxy outbound after `failed` is excluded.
fn proxy_reachable(nodes: &HashMap<&str, &Value>, failed: &HashSet<String>) -> HashSet<String> {
    let mut parents: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut reachable = HashSet::new();
    let mut stack = Vec::new();
    for (&tag, ob) in nodes {
        if failed.contains(tag) {
            continue;
        }
        match ob["type"].as_str() {
            Some("direct" | "block" | "dns") => {}
            Some("selector" | "urltest") => {
                for member in ob["outbounds"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    if !failed.contains(member) {
                        parents.entry(member).or_default().push(tag);
                    }
                }
            }
            Some(_) if reachable.insert(tag.to_owned()) => {
                stack.push(tag);
            }
            _ => {}
        }
    }
    while let Some(cur) = stack.pop() {
        for &parent in parents.get(cur).into_iter().flatten() {
            if reachable.insert(parent.to_owned()) {
                stack.push(parent);
            }
        }
    }
    reachable
}

pub(super) fn exclude(doc: &mut Value, failed: &HashSet<String>) -> Result<(), &'static str> {
    let invalid = "隔离后没有可用代理或策略组为空，请更换配置。";
    let required = "当前路由依赖异常节点，请更换节点后重试。";
    let layout = singbox_compiler::selection::Layout::from_config(doc);
    // The generated GLOBAL selector wraps the original fixed mode route.
    if layout.follow.as_ref().is_some_and(|tag| failed.contains(tag))
        || fixed_route(doc, failed)
        || (doc["route"]["final"].as_str().is_none()
            && doc["outbounds"][0]["tag"]
                .as_str()
                .is_some_and(|n| failed.contains(n)))
    {
        return Err(required);
    }
    let nodes = tags(doc);
    let direct: HashSet<String> = direct_paths(&nodes, true)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let proxies = proxy_reachable(&nodes, failed);
    let obs = doc["outbounds"].as_array_mut().ok_or(invalid)?;
    for node in &mut *obs {
        if node["tag"].as_str().is_some_and(|tag| failed.contains(tag)) {
            *node = json!({"type":"block","tag":node["tag"]});
            continue;
        }
        if !matches!(node["type"].as_str(), Some("selector" | "urltest")) {
            continue;
        }
        let selector = node["type"] == "selector";
        // Preserve the generated auto selector's implicit default. Its
        // concrete proxies are validated by Layout before isolation.
        let internal = node["tag"]
            .as_str()
            .is_some_and(|tag| layout.is_internal(tag));
        let default_lost = node["default"]
            .as_str()
            .or_else(|| node["outbounds"][0].as_str())
            .is_some_and(|n| failed.contains(n));
        let members = node["outbounds"].as_array_mut().ok_or(invalid)?;
        let before = members.len();
        members.retain(|v| !v.as_str().is_some_and(|n| failed.contains(n)));
        if before == members.len() {
            continue;
        }
        let mut viable = members
            .iter()
            .filter_map(Value::as_str)
            .filter(|n| proxies.contains(*n));
        if selector && default_lost && !internal {
            let next = viable
                .find(|n| !direct.contains(*n))
                .ok_or(required)?
                .to_owned();
            node["default"] = Value::String(next);
        } else if viable.next().is_none() {
            return Err(invalid);
        }
    }
    singbox_compiler::source::validate_graph(obs).map_err(|_| invalid)?;
    if singbox_compiler::source::proxy_count(doc) == 0
        || direct_paths(&tags(doc), true)
            .iter()
            .any(|n| !direct.contains(*n))
    {
        return Err(invalid);
    }
    Ok(())
}
