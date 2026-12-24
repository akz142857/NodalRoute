//! sing-box only accepts PUT on selectors. Preserve the public tag, default
//! route and original URLTest settings, including its own probe schedule.
use crate::exit_protection::{Outbounds, PathKind};
use core_model::{ProvenanceOrigin, ProxiesSnapshot, RouteResult};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

pub const AUTO: &str = "GLOBAL · Auto";
const URL_TEST: &str = " · URLTest";

fn members(ob: &Value) -> impl Iterator<Item = &str> + Clone {
    ob["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

// Only extend our own unconditional mode rule. In particular an explicit
// GLOBAL, a user-authored mode rule or a conditional override owns its scope.
fn global(
    doc: &Value,
    injected: &[(String, ProvenanceOrigin)],
    isolated_tags: &HashSet<String>,
) -> Option<(usize, usize, Value, Value)> {
    let mut rules = doc["route"]["rules"]
        .as_array()?
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r["clash_mode"] == "global"
                && r["action"] != "resolve"
                && !crate::is_stale_fakeip_guard(r)
        });
    let (index, rule) = rules.next()?;
    let default = rule["outbound"].as_str()?;
    if rules.next().is_some() || rule != &json!({"clash_mode":"global", "outbound":default}) {
        return None;
    }
    let signature = rule.to_string();
    let origin = injected
        .iter()
        .position(|(s, p)| s == &signature && *p == ProvenanceOrigin::RuntimeInjected)?;
    let obs = doc["outbounds"].as_array()?;
    if obs
        .iter()
        .chain(doc["endpoints"].as_array().into_iter().flatten())
        .any(|o| o["tag"] == "GLOBAL" || o["tag"] == AUTO)
    {
        return None;
    }
    let original = obs.iter().find(|o| o["tag"] == default)?;
    let mut paths = Outbounds::new(doc);
    if paths.kind(default) != PathKind::Proxy {
        return None;
    }
    // Never derive choices from another policy's private members, a detour,
    // DNS, rule-set downloads or dedicated routes. Retain the original group
    // so its cached choice is still followed on first use.
    let allowed: HashSet<_> = members(original).collect();
    // Never introduce another consumer of an already scoped landing.
    // Isolated chain clones are appended only to their chosen group and excluded
    // from GLOBAL below, so they must not destabilize GLOBAL topology on reload.
    if !original["detour"].is_null()
        || obs.iter().any(|o| {
            !o["detour"].is_null()
                && !o["tag"]
                    .as_str()
                    .is_some_and(|t| isolated_tags.contains(t))
                && o["tag"].as_str().is_some_and(|n| allowed.contains(n))
        })
    {
        return None;
    }
    let grouped: HashSet<_> = obs.iter().flat_map(members).collect();
    let transits: HashSet<_> = obs
        .iter()
        .filter(|o| {
            !o["tag"]
                .as_str()
                .is_some_and(|t| isolated_tags.contains(t))
        })
        .filter_map(|o| o["detour"].as_str())
        .collect();
    let refs = crate::chain_references(doc);
    let mut nodes = Vec::new();
    for ob in obs {
        let Some(tag) = ob["tag"].as_str() else {
            continue;
        };
        if matches!(ob["type"].as_str(), Some("selector" | "urltest"))
            || !ob["detour"].is_null()
            || transits.contains(tag)
            || paths.kind(tag) != PathKind::Proxy
            || (tag != default
                && !allowed.contains(tag)
                && (grouped.contains(tag) || refs.contains_key(tag) || tag.starts_with(['.', '_'])))
        {
            continue;
        }
        nodes.push(tag);
    }
    if nodes.len() < 2 {
        return None;
    }
    // A native URLTest would actively dial the subscription on every startup,
    // even in Rule/Direct. The orchestrator probes this private selector only
    // while the user actually has Global > Automatic selected.
    let auto = json!({"type":"selector","tag":AUTO,"outbounds":nodes});
    let choices: Vec<_> = [AUTO, default]
        .into_iter()
        .chain(nodes.into_iter().filter(|&tag| tag != default))
        .collect();
    let parent = json!({"type":"selector","tag":"GLOBAL","default":default,"outbounds":choices});
    Some((index, origin, auto, parent))
}

pub(super) fn install(
    doc: &mut Value,
    injected: &mut [(String, ProvenanceOrigin)],
    isolated_tags: &HashSet<String>,
) -> RouteResult<Option<(usize, String)>> {
    let global = global(doc, injected, isolated_tags);
    let mut rewritten = None;
    let mut tags: HashSet<String> = ["outbounds", "endpoints"]
        .into_iter()
        .flat_map(|k| doc[k].as_array().into_iter().flatten())
        .filter_map(|ob| ob["tag"].as_str().map(str::to_owned))
        .collect();
    let Some(obs) = doc["outbounds"].as_array_mut() else {
        return Ok(None);
    };
    // A profile may already contain a selector pair with the exact same
    // names and members as our generated pair. Spell out its implicit first
    // choice so that even a recovered TUN can distinguish the user's selector
    // from the private child (which always omits "default").
    if tags.contains("GLOBAL")
        && tags.contains(AUTO)
        && let Some(owned) = obs
            .iter_mut()
            .find(|o| o["tag"] == AUTO && o["type"] == "selector")
        && owned["default"].is_null()
        && owned["outbounds"][0].is_string()
    {
        owned["default"] = owned["outbounds"][0].clone();
    }
    let mut children = Vec::new();
    for ob in obs.iter_mut().filter(|o| o["type"] == "urltest") {
        let Some(name) = ob["tag"].as_str() else {
            continue;
        };
        let base = format!("{name}{URL_TEST}");
        let mut tag = base.clone();
        let mut i = 1;
        while !tags.insert(tag.clone()) {
            i += 1;
            tag = format!("{base} {i}");
        }
        let choices: Vec<_> = std::iter::once(tag.as_str()).chain(members(ob)).collect();
        let mut selector = json!({"type":"selector","tag":name,"outbounds":choices,"default":tag});
        if let Some(interrupt) = ob.get("interrupt_exist_connections") {
            selector["interrupt_exist_connections"] = interrupt.clone();
        }
        let mut child = std::mem::replace(ob, selector);
        child["tag"] = Value::String(tag);
        children.push(child);
    }
    if children.is_empty() && global.is_none() {
        return Ok(None);
    }
    obs.extend(children);
    if let Some((index, origin, auto, parent)) = global {
        obs.extend([auto, parent]);
        let rule = &mut doc["route"]["rules"][index];
        rewritten = Some((index, rule["outbound"].as_str().unwrap().to_owned()));
        rule["outbound"] = json!("GLOBAL");
        injected[origin].0 = rule.to_string();
    }
    crate::source::validate_graph(doc["outbounds"].as_array().unwrap())?;
    Ok(rewritten)
}

/// Reconstruct presentation from the *applied* graph, also after TUN recovery.
/// Never infer switchability from a display name or the virtual GLOBAL/Fallback.
#[derive(Default)]
pub struct Layout {
    automatic: HashMap<String, String>,
    internal: HashSet<String>,
    pub follow: Option<String>,
    pub global_candidates: Vec<String>,
}

impl Layout {
    pub fn from_config(doc: &Value) -> Self {
        let mut layout = Self::default();
        let obs: HashMap<_, _> = doc["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| Some((o["tag"].as_str()?, o)))
            .collect();
        let mut paths = Outbounds::new(doc);
        for (&tag, &ob) in &obs {
            if ob["type"] != "selector" {
                continue;
            }
            let mut choices = members(ob);
            let Some(first) = choices.next() else {
                continue;
            };
            let Some(child) = obs.get(first) else {
                continue;
            };
            if tag == "GLOBAL"
                && first == AUTO
                && child["type"] == "selector"
                && child["default"].is_null()
                && let Some(default) = choices.next()
                && ob["default"] == default
                && members(child).filter(|&n| n != default).eq(choices.clone())
                // Certificate isolation can leave one healthy candidate.
                && members(child).next().is_some()
                && paths.kind(tag) == PathKind::Proxy
                && members(child).all(|n| {
                    obs.get(n)
                        .is_some_and(|o| o["detour"].is_null() && o["outbounds"].is_null())
                })
                && !obs.iter().any(|(&name, o)| {
                    name != "GLOBAL"
                        && (members(o).any(|n| n == AUTO || n == "GLOBAL")
                            || o["detour"] == AUTO
                            || o["detour"] == "GLOBAL")
                })
            {
                layout.follow = Some(default.to_owned());
                layout.global_candidates = members(child).map(str::to_owned).collect();
            } else if child["type"] != "urltest"
                || !first.starts_with(&format!("{tag}{URL_TEST}"))
                || ob["default"] != first
                || !members(child).eq(choices)
            {
                continue;
            }
            layout.internal.insert(first.to_owned());
            layout.automatic.insert(tag.to_owned(), first.to_owned());
        }
        layout
    }

    pub fn is_internal(&self, tag: &str) -> bool {
        self.internal.contains(tag) || crate::service_routing::is_generated_alias(tag)
    }

    pub fn has_automatic(&self, tag: &str) -> bool {
        self.automatic.contains_key(tag)
    }

    /// A stopped profile has no live selections. Validate a proposed chain
    /// against the original graph. Recompilation derives the new global scope
    /// *after* applying the detour. Never do this for an active controller.
    pub fn restore_offline_topology(&self, doc: &mut Value) {
        if let Some(default) = &self.follow {
            if let Some(rules) = doc["route"]["rules"].as_array_mut() {
                for rule in rules {
                    if rule["clash_mode"] == "global" && rule["outbound"] == "GLOBAL" {
                        rule["outbound"] = json!(default);
                    }
                }
            }
            if let Some(obs) = doc["outbounds"].as_array_mut() {
                obs.retain(|n| n["tag"] != "GLOBAL" && n["tag"] != AUTO);
            }
        }
    }

    pub fn project(&self, ps: &mut ProxiesSnapshot) {
        if self.automatic.is_empty() {
            return;
        }
        let current: HashMap<_, _> = ps
            .groups
            .iter()
            .filter_map(|g| Some((g.name.clone(), g.now.clone()?)))
            .collect();
        ps.groups.retain(|g| !self.is_internal(&g.name));
        for group in &mut ps.groups {
            if !group.is_selector() {
                continue;
            }
            let Some(auto) = self.automatic.get(&group.name) else {
                continue;
            };
            if !group.all.contains(auto) {
                continue;
            }
            group.automatic = Some(auto.clone());
            if group.name == "GLOBAL" {
                group.follow = self.follow.clone();
            }
            let mut now = group.now.as_ref();
            for _ in 0..32 {
                let Some(next) = now.and_then(|s| current.get(s)) else {
                    break;
                };
                now = Some(next);
            }
            group.effective = now.filter(|s| !self.is_internal(s)).cloned();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_protection::predict;
    use core_model::{AppSettings, SourceKind};

    fn compile(raw: &str, kind: SourceKind) -> Value {
        crate::compile_profile("scope", raw, kind, &[], &AppSettings::default(), None, None)
            .unwrap()
            .compiled_json
    }

    fn find<'a>(doc: &'a Value, tag: &str) -> &'a Value {
        doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == tag)
            .unwrap()
    }

    #[test]
    fn clash_only_extends_global_and_preserves_scoped_exits_and_dns() {
        let raw = r#"
proxies:
  - { name: SG, type: socks5, server: 127.0.0.1, port: 10001 }
  - { name: US, type: socks5, server: 127.0.0.1, port: 10002 }
  - { name: Residential, type: socks5, server: 127.0.0.1, port: 10003 }
  - { name: Dedicated, type: socks5, server: 127.0.0.1, port: 10004 }
proxy-groups:
  - { name: Manual-Exit, type: select, proxies: [SG, US] }
  - { name: AI-Exit, type: select, proxies: [SG, US, Dedicated] }
rules:
  - DOMAIN-SUFFIX,openai.com,AI-Exit
  - MATCH,Manual-Exit
"#;
        let doc = compile(raw, SourceKind::ClashYaml);
        let layout = Layout::from_config(&doc);
        assert_eq!(layout.follow.as_deref(), Some("Manual-Exit"));
        assert_eq!(
            find(&doc, "GLOBAL")["outbounds"],
            json!([AUTO, "Manual-Exit", "SG", "US", "Residential"])
        );
        assert_eq!(find(&doc, AUTO)["type"], "selector");
        assert_eq!(
            find(&doc, "AI-Exit")["outbounds"],
            json!(["SG", "US", "Dedicated"])
        );
        assert_eq!(doc["route"]["final"], "Manual-Exit");
        assert!(!doc["dns"].to_string().contains("GLOBAL"));
        let mut original = doc.clone();
        layout.restore_offline_topology(&mut original);
        assert_eq!(predict(&doc), predict(&original));
        for (a, b) in doc["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .zip(original["route"]["rules"].as_array().unwrap())
        {
            if a["clash_mode"] == "global" && a["outbound"].is_string() {
                assert_eq!(a["outbound"], "GLOBAL");
                assert_eq!(b["outbound"], "Manual-Exit");
            } else {
                assert_eq!(a, b);
            }
        }
    }

    #[test]
    fn auto_keeps_original_members_parameters_and_all_incoming_references() {
        let raw = json!({
            "outbounds":[
                {"type":"urltest","tag":"Auto","url":"https://check.invalid","interval":"1m","tolerance":57,"interrupt_exist_connections":true,"outbounds":["A","B"]},
                {"type":"selector","tag":"GLOBAL","outbounds":["Auto","B"]},
                {"type":"http","tag":"A"}, {"type":"socks","tag":"B"}, {"type":"socks","tag":"Auto · URLTest"}
            ],
            "route":{"final":"Auto","rules":[{"clash_mode":"global","outbound":"GLOBAL"}]}
        });
        let doc = compile(&raw.to_string(), SourceKind::SingBoxJson);
        let parent = find(&doc, "Auto");
        let tag = parent["default"].as_str().unwrap();
        assert_ne!(tag, "Auto · URLTest");
        assert_eq!(parent["outbounds"], json!([tag, "A", "B"]));
        assert_eq!(parent["interrupt_exist_connections"], true);
        assert_eq!(doc["route"]["final"], "Auto");
        assert_eq!(find(&doc, "GLOBAL"), &raw["outbounds"][1]);
        let mut original = raw["outbounds"][0].clone();
        original["tag"] = json!(tag);
        assert_eq!(find(&doc, tag), &original);
        assert!(Layout::from_config(&doc).is_internal(tag));
        // Compare equally configured modes, including the existing injected
        // direct rule which was absent from the native fixture.
        let mut before = raw;
        crate::ensure_clash_mode_rules(&mut before, &mut Vec::new());
        assert_eq!(predict(&doc), predict(&before));
    }

    #[test]
    fn explicit_global_pair_is_never_owned_by_the_automatic_worker() {
        let source = json!({
            "outbounds":[
                {"type":"selector","tag":"GLOBAL","default":"Manual",
                    "outbounds":[AUTO,"Manual","A","B"]},
                {"type":"selector","tag":AUTO,"outbounds":["A","B"]},
                {"type":"selector","tag":"Manual","outbounds":["A","B"]},
                {"type":"http","tag":"A"}, {"type":"socks","tag":"B"}
            ],
            "route":{"final":"Manual","rules":[{"clash_mode":"global","outbound":"GLOBAL"}]}
        });
        for default in [Value::Null, json!("B")] {
            let mut raw = source.clone();
            if !default.is_null() {
                raw["outbounds"][1]["default"] = default.clone();
            }
            let doc = compile(&raw.to_string(), SourceKind::SingBoxJson);
            let layout = Layout::from_config(&doc);
            assert!(!layout.is_internal(AUTO));
            assert!(layout.follow.is_none());
            assert_eq!(find(&doc, "GLOBAL"), &raw["outbounds"][0]);
            assert_eq!(find(&doc, AUTO)["default"], default.as_str().unwrap_or("A"));
        }
    }

    #[test]
    fn no_global_expansion_for_explicit_modes_mixed_paths_or_scoped_chains() {
        let raw = json!({
            "outbounds":[
                {"type":"selector","tag":"Primary","outbounds":["A","B"]},
                {"type":"http","tag":"A"}, {"type":"socks","tag":"B"},
                {"type":"socks","tag":"C"}, {"type":"direct","tag":"direct"}
            ],"route":{"final":"Primary","rules":[]}
        });
        for (path, replacement) in [
            (
                "/route/rules",
                json!([{"clash_mode":"global","outbound":"Primary"}]),
            ),
            (
                "/route/rules",
                json!([{"clash_mode":"global","domain":["site.invalid"],"outbound":"A"}]),
            ),
            ("/outbounds/0/outbounds", json!(["A", "B", "direct"])),
            (
                "/outbounds/1",
                json!({"type":"http","tag":"A","detour":"C"}),
            ),
        ] {
            let mut variant = raw.clone();
            *variant.pointer_mut(path).unwrap() = replacement;
            let doc = compile(&variant.to_string(), SourceKind::SingBoxJson);
            assert!(
                !doc["outbounds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|o| o["tag"] == "GLOBAL"),
                "{path}"
            );
        }
    }
}
