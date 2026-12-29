//! Single-profile chain changes with optional GLOBAL follow. A PUT acknowledgement is
//! never evidence of the final selection. Recovery records confer no authority.
use super::*;
use core_model::profile::ScopedChain;
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;

#[cfg(test)]
mod tests;

type Selections = BTreeMap<String, String>;

#[derive(Clone, Serialize, Deserialize)]
pub struct Draft {
    landing: String,
    transit: String,
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Draft,
    Apply,
    Disable,
    Remove,
    Acknowledge,
}

#[derive(Deserialize)]
pub struct Change {
    profile: String,
    version: String,
    group: String,
    landing: String,
    transit: String,
    action: Action,
    #[serde(default)]
    isolated: bool,
    #[serde(default)]
    reload_tun: bool,
    #[serde(default)]
    follow_global: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    profile: String,
    group: String,
    landing: String,
    before: Option<ScopedChain>,
    after: Option<ScopedChain>,
    previous: String,
    expected: String,
    // A second choice is only authorized for an explicit GLOBAL follow request.
    // Keep the original selection through a partial write or restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_global: Option<String>,
    version: String,
    #[serde(default)]
    isolated: bool,
    #[serde(default)]
    old_clone_tag: Option<String>,
    #[serde(default)]
    new_clone_tag: Option<String>,
}

#[derive(Serialize)]
struct RuleItem {
    id: String,
    enabled: bool,
    landing_tag: String,
    transit_tag: String,
    group: String,
    isolated: bool,
    applied_tag: Option<String>,
    active_in_group: bool,
    active_in_config: bool,
    loaded_in_runtime: bool,
    fallback: Option<Fallback>,
}

/// Where the kernel moves the group when the selected clone goes away. A stored
/// selection that no longer exists is replaced by `default`, then the first member.
#[derive(Serialize)]
struct Fallback {
    tag: String,
    proxy_only: bool,
}

fn fallback(doc: &Value, group: &str) -> Option<Fallback> {
    let group = node(doc, group)?;
    let tag = group["default"]
        .as_str()
        .filter(|tag| !tag.is_empty())
        .or_else(|| group["outbounds"][0].as_str())?;
    Some(Fallback {
        tag: tag.to_owned(),
        proxy_only: singbox_compiler::exit_protection::is_proxy_only(doc, tag),
    })
}

#[derive(Serialize)]
pub struct Preview {
    version: String,
    outbounds: Vec<Value>,
    rules: Vec<RuleItem>,
    repair_only: bool,
    offline_removals: Vec<String>,
    draft: Option<Draft>,
    recovery: Option<Value>,
    selections: Selections,
    running: bool,
    tun: bool,
    tun_live: bool,
    tun_needs_reload: bool,
    kill_switch: bool,
    routing_mode: RoutingMode,
    global_follow: Option<String>,
    global_selection: Option<String>,
}

#[derive(Serialize)]
pub struct Outcome {
    status: &'static str,
    snapshot: RuntimeSnapshot,
    verification: Option<Verification>,
}

fn invalid(reason: &str) -> RouteError {
    RouteError::new(FailureStage::SchemaGuard, reason)
}

pub(super) fn stale() -> RouteError {
    invalid("配置、内核或线路已变化，请刷新链式代理预览并重新确认。")
}

fn journal(paths: &VaultPaths) -> PathBuf {
    paths.root.join("chain-recovery.json")
}
pub(super) fn recovery_profile(paths: &VaultPaths) -> RouteResult<Option<String>> {
    Ok(vault::load_json_or_default::<Option<Record>>(&journal(paths))?.map(|r| r.profile))
}
pub(super) fn pending(paths: &VaultPaths) -> bool {
    crate::local_ai::pending(paths) || !matches!(recovery_profile(paths), Ok(None))
}

fn read_doc(path: &Path) -> RouteResult<Value> {
    serde_json::from_slice(&std::fs::read(path).map_err(|_| stale())?).map_err(|_| stale())
}

pub(super) fn ensure_deletable(paths: &VaultPaths, id: &str) -> RouteResult<()> {
    if recovery_profile(paths)?.as_deref() == Some(id) {
        return Err(invalid("请先在链式代理中核对并确认该订阅的恢复记录。"));
    }
    Ok(())
}

fn node<'a>(doc: &'a Value, tag: &str) -> Option<&'a Value> {
    doc["outbounds"]
        .as_array()?
        .iter()
        .find(|n| n["tag"] == tag)
}

fn validate_pair(doc: &Value, landing: &str, transit: &str) -> RouteResult<()> {
    let mut nodes = doc["outbounds"].as_array().ok_or_else(stale)?.clone();
    for tag in [landing, transit] {
        if tag.is_empty()
            || tag.trim() != tag
            || node(doc, tag).is_none_or(|n| {
                matches!(
                    n["type"].as_str(),
                    None | Some("" | "direct" | "block" | "dns")
                )
            })
        {
            return Err(invalid("当前配置中缺少节点，请核对名称"));
        }
    }
    if transit == "direct"
        || matches!(
            node(doc, landing).unwrap()["type"].as_str(),
            Some("selector" | "urltest")
        )
    {
        return Err(invalid("落地必须是独立代理节点"));
    }
    nodes.iter_mut().find(|n| n["tag"] == landing).unwrap()["detour"] = json!(transit);
    singbox_compiler::source::validate_graph(&nodes)
        .map_err(|_| invalid("中转与落地形成循环，请更换节点。"))
}

fn scope(doc: &Value, landing: &str, group: &str, changing: bool) -> RouteResult<()> {
    if node(doc, group).is_none_or(|g| {
        g["type"] != "selector"
            || !g["outbounds"]
                .as_array()
                .is_some_and(|a| a.iter().any(|m| m == landing))
    }) {
        return Err(invalid("请明确选择包含该落地的目标策略组。"));
    }
    let conflicts =
        singbox_compiler::chain_consumers(doc, if changing { landing } else { "" }, group);
    if !conflicts.is_empty() {
        return Err(invalid(&format!(
            "链路还影响 {}，请拆分独立落地或取消。",
            conflicts.join("、")
        )));
    }
    Ok(())
}

async fn live_proxies(
    api: &ClashApiClient,
) -> RouteResult<(Selections, BTreeMap<String, Vec<String>>)> {
    let groups = tokio::time::timeout(Duration::from_secs(2), api.get_proxies())
        .await
        .map_err(|_| invalid("回读策略组超时，请检查内核。"))??
        .groups;
    let mut result = Selections::new();
    let mut members = BTreeMap::new();
    for g in groups.into_iter().filter(|g| g.is_selector()) {
        let current = g.now.filter(|s| g.all.contains(s)).ok_or_else(stale)?;
        if result.insert(g.name.clone(), current).is_some() {
            return Err(stale());
        }
        members.insert(g.name, g.all);
    }
    Ok((result, members))
}

async fn selections(api: &ClashApiClient) -> RouteResult<Selections> {
    Ok(live_proxies(api).await?.0)
}

// A subscription or raw edit can replace the endpoint behind an unchanged tag.
// Compare the actual clone (or in-place landing) and the complete relay graph.
fn tun_rule_loaded(
    configured: &HashMap<&str, &Value>,
    loaded: &HashMap<&str, &Value>,
    tun_members: &BTreeMap<String, Vec<String>>,
    group: &str,
    transit: &str,
    applied_tag: Option<&str>,
) -> bool {
    let Some(tag) = applied_tag else {
        return false;
    };
    if (!group.is_empty()
        && !tun_members
            .get(group)
            .is_some_and(|m| m.iter().any(|item| item == tag)))
        || !loaded.get(tag).is_some_and(|n| n["detour"] == transit)
    {
        return false;
    }
    let mut pending = vec![tag];
    let mut seen = std::collections::HashSet::new();
    while let Some(name) = pending.pop() {
        if !seen.insert(name) {
            continue;
        }
        let Some(node) = configured.get(name) else {
            return false;
        };
        if loaded.get(name) != Some(node) {
            return false;
        }
        if let Some(next) = node["detour"].as_str().filter(|s| !s.is_empty()) {
            pending.push(next);
        }
        if let Some(members) = node["outbounds"].as_array() {
            pending.extend(members.iter().filter_map(Value::as_str));
        }
    }
    true
}

fn tun_chains_stale(doc: &Value, tun_doc: Option<&Value>, rules: &[RuleItem]) -> bool {
    if rules
        .iter()
        .any(|r| r.enabled && r.active_in_config && !r.loaded_in_runtime)
    {
        return true;
    }
    let Some(tun_obs) = tun_doc.and_then(|d| d["outbounds"].as_array()) else {
        return false;
    };
    fn non_empty_detour(n: &Value) -> Option<&str> {
        n["detour"].as_str().filter(|s| !s.is_empty())
    }
    let doc_tags: BTreeMap<&str, Option<&str>> = doc["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| Some((n["tag"].as_str()?, non_empty_detour(n))))
        .collect();
    for ob in tun_obs {
        let Some(tag) = ob["tag"].as_str() else {
            continue;
        };
        let tun_detour = non_empty_detour(ob);
        if let Some(&doc_detour) = doc_tags.get(tag) {
            if tun_detour != doc_detour {
                return true;
            }
        } else if tun_detour.is_some()
            && !singbox_compiler::service_routing::is_generated_alias(tag)
        {
            return true;
        }
    }
    false
}

async fn checked_selections(api: &ClashApiClient, mode: RoutingMode) -> RouteResult<Selections> {
    let expected = match mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    };
    let (groups, live) = tokio::try_join!(selections(api), async {
        tokio::time::timeout(Duration::from_secs(2), api.current_mode())
            .await
            .map_err(|_| stale())?
    })?;
    if !live.eq_ignore_ascii_case(expected) {
        return Err(stale());
    }
    Ok(groups)
}

struct Context {
    preview: Preview,
    doc: Value,
    isolated_tags: BTreeMap<String, String>,
    paths: VaultPaths,
    settings: AppSettings,
    api: Option<ClashApiClient>,
    tun_api: Option<ClashApiClient>,
}

impl Orchestrator {
    async fn chain_context(&self, id: &str) -> RouteResult<Context> {
        let (
            stamp,
            paths,
            settings,
            api,
            tun,
            tun_api,
            routing_mode,
            instance,
            raw,
            kind,
            tun_rebuild,
            overrides,
        ) = {
            let g = self.data.read().await;
            let k = g.active_kernel.as_ref().filter(|k| k.profile_id == id);
            let tun = match &g.snapshot.tun {
                TunState::Disabled => false,
                TunState::Active {
                    profile_id: Some(pid),
                    ..
                } => pid == id,
                _ => true,
            };
            let tun_api = match &g.snapshot.tun {
                TunState::Active {
                    profile_id: Some(pid),
                    ..
                } if pid == id && g.snapshot.tun_issue.is_none() => g.exit.tun_client.clone(),
                _ => None,
            };
            let profile = g.profile(id)?;
            let raw = std::fs::read_to_string(g.paths.profile_raw_path(id)).map_err(|_| stale())?;
            (
                refresh::stamp(&g, id)?,
                g.paths.clone(),
                g.state.settings.clone(),
                k.map(|k| k.api_client.clone()),
                tun,
                tun_api,
                g.snapshot.routing_mode,
                g.snapshot.instance_id.clone(),
                raw,
                profile.source_kind,
                profile.refresh_notice.as_deref() == Some("tun_rebuild"),
                g.state.overrides.clone(),
            )
        };
        #[cfg(target_os = "macos")]
        let kill_switch = tun_provider::kill_switch::installed();
        #[cfg(not(target_os = "macos"))]
        let kill_switch = false;
        let record: Option<Record> = vault::load_json_or_default(&journal(&paths))?;
        let draft: Option<Draft> =
            vault::load_json_or_default(&paths.profile_dir(id).join("chain-draft.json"))?;
        let raw_rules = settings.effective_chains(id);
        let profile = id.to_owned();
        let mut current = settings.clone();
        let (mut doc, isolated_tags, repair_only) = tokio::task::spawn_blocking(move || {
            // Keep a repair path when a new override invalidates a previously saved binding.
            let compile = |s: &AppSettings| {
                singbox_compiler::compile_profile(&profile, &raw, kind, &overrides, s, None, None)
            };
            match compile(&current) {
                Err(_) if current.profile_chains.remove(&profile).is_some() => {
                    let out = compile(&current)?;
                    Ok::<_, RouteError>((out.compiled_json, out.isolated_chain_tags, true))
                }
                result => {
                    let out = result?;
                    Ok((out.compiled_json, out.isolated_chain_tags, false))
                }
            }
        })
        .await
        .map_err(|_| stale())??;
        let layout = singbox_compiler::selection::Layout::from_config(&doc);
        let (selected, tun_members, tun_live, tun_doc) = if let Some(api) = &api {
            (selections(api).await?, BTreeMap::new(), false, None)
        } else if let Some(tapi) = &tun_api {
            match live_proxies(tapi).await {
                Ok((sel, members)) => {
                    let tdoc = read_doc(&paths.run_dir.join(format!("{id}.tun.json"))).ok();
                    (sel, members, true, tdoc)
                }
                Err(_) => (Selections::new(), BTreeMap::new(), false, None),
            }
        } else {
            if !tun {
                layout.restore_offline_topology(&mut doc);
            }
            (Selections::new(), BTreeMap::new(), false, None)
        };
        let owner = if let Some(r) = &record {
            Some(self.data.read().await.profile(&r.profile)?.name.clone())
        } else {
            None
        };
        let recovery = record.as_ref().map(|r| {
            let actual = settings
                .profile_chains
                .get(&r.profile)
                .and_then(|m| m.get(&r.landing));
            let state = if actual == r.before.as_ref() {
                "before"
            } else if actual == r.after.as_ref() {
                "after"
            } else {
                "changed"
            };
            json!({
                "profile": r.profile, "profile_name": owner, "group": r.group, "landing": r.landing,
                "previous": r.previous, "expected": r.expected, "state": state, "isolated": r.isolated,
                "current": if r.profile==id {selected.get(&r.group)} else {None},
                "previous_global": r.previous_global,
                "current_global": if r.profile==id {selected.get("GLOBAL")} else {None},
                "before": r.before, "after": r.after,
            })
        });
        let version = hex::encode(Sha256::digest(
            serde_json::to_vec(&(
                &stamp,
                instance,
                &doc,
                repair_only,
                &selected,
                tun_live,
                tun_rebuild,
                &tun_doc,
                &record,
                &draft,
            ))
            .map_err(|_| stale())?,
        ));
        let mut clone_tags = std::collections::HashSet::new();
        let configured = if tun_live {
            refresh::tags(&doc)
        } else {
            HashMap::new()
        };
        let loaded = tun_doc.as_ref().map(refresh::tags).unwrap_or_default();
        let rules: Vec<RuleItem> = raw_rules
            .into_iter()
            .map(|r| {
                let local = settings
                    .profile_chains
                    .get(id)
                    .and_then(|m| m.get(r.landing_tag.trim()));
                let group = local.map(|e| e.group.clone()).unwrap_or_default();
                let isolated = local.is_some_and(|e| e.isolated);
                let applied_tag = if !r.enabled || repair_only {
                    None
                } else if isolated {
                    isolated_tags.get(r.landing_tag.trim()).cloned()
                } else if node(&doc, r.landing_tag.trim())
                    .is_some_and(|n| n["detour"].as_str() == Some(r.transit_tag.trim()))
                {
                    Some(r.landing_tag.clone())
                } else {
                    None
                };
                if isolated && let Some(tag) = &applied_tag {
                    clone_tags.insert(tag.clone());
                }
                let active_in_config = applied_tag.is_some();
                let loaded_in_runtime = if api.is_some() {
                    active_in_config
                } else if tun_live && !tun_rebuild {
                    tun_rule_loaded(
                        &configured,
                        &loaded,
                        &tun_members,
                        &group,
                        r.transit_tag.trim(),
                        applied_tag.as_deref(),
                    )
                } else {
                    false
                };
                let active_in_group = loaded_in_runtime
                    && applied_tag
                        .as_ref()
                        .is_some_and(|tag| !group.is_empty() && selected.get(&group) == Some(tag));
                let fallback = (isolated && active_in_group)
                    .then(|| fallback(&doc, &group))
                    .flatten();
                RuleItem {
                    id: r.id,
                    enabled: r.enabled,
                    landing_tag: r.landing_tag,
                    transit_tag: r.transit_tag,
                    group,
                    isolated,
                    applied_tag,
                    active_in_group,
                    active_in_config,
                    loaded_in_runtime,
                    fallback,
                }
            })
            .collect();
        let tun_needs_reload =
            tun_live && (tun_rebuild || tun_chains_stale(&doc, tun_doc.as_ref(), &rules));
        let global_follow = layout.follow.clone();
        let global_selection = selected.get("GLOBAL").cloned();
        let refs = singbox_compiler::chain_references(&doc);
        // Keep reverse dependencies for conflict checks, but never offer an
        // implementation selector as a relay or a scoped chain target.
        let outbounds = doc["outbounds"].as_array().into_iter().flatten().filter_map(|n| {
            let tag = n["tag"].as_str()?;
            if layout.is_internal(tag) { return None; }
            let kind = if tag == "GLOBAL" && layout.follow.is_some() {
                Some("")
            } else if layout.has_automatic(tag) {
                Some("urltest")
            } else {
                n["type"].as_str()
            };
            Some(json!({
                "refs":refs.get(tag),
                "tag":tag, "type":kind, "detour":n["detour"].as_str(),
                "chain_clone": clone_tags.contains(tag),
                "outbounds":n["outbounds"].as_array().into_iter().flatten()
                    .filter_map(Value::as_str).filter(|n| !layout.is_internal(n)).collect::<Vec<_>>(),
            }))
        }).collect();
        // A disabled or isolated binding can outlive its selector or either endpoint.
        // Its exact profile-local record remains removable while fully stopped.
        let offline_removals = settings
            .profile_chains
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|(landing, entry)| {
                let rule = entry.rule.as_ref()?;
                (api.is_none()
                    && !tun
                    && recovery.is_none()
                    && (repair_only || !rule.enabled || entry.isolated))
                    .then(|| landing.clone())
            })
            .collect();
        let preview = Preview {
            version,
            outbounds,
            rules,
            repair_only,
            offline_removals,
            draft,
            recovery,
            selections: selected,
            running: api.is_some(),
            tun,
            tun_live,
            tun_needs_reload,
            kill_switch,
            routing_mode,
            global_follow,
            global_selection,
        };
        Ok(Context {
            preview,
            doc,
            isolated_tags,
            paths,
            settings,
            api,
            tun_api: tun_live.then_some(tun_api).flatten(),
        })
    }

    pub async fn chain_preview(&self, profile: &str) -> RouteResult<Preview> {
        // Read-only previews never wait on the controller under the writer lock.
        // The write path reproduces and compares the complete version under lock.
        Ok(self.chain_context(profile).await?.preview)
    }
}

pub(super) struct Reload<'a> {
    record: &'a Record,
    undo: bool,
    expected: &'a Selections,
}

impl Reload<'_> {
    pub(super) fn stage(&self, s: &mut AppSettings) {
        let r = self.record;
        let value = if self.undo { &r.before } else { &r.after };
        let map = s.profile_chains.entry(r.profile.clone()).or_default();
        if let Some(entry) = value {
            map.insert(r.landing.clone(), entry.clone());
        } else {
            map.remove(&r.landing);
        }
        if map.is_empty() {
            s.profile_chains.remove(&r.profile);
        }
    }

    // Called after sing-box check and before the old process is stopped.
    pub(super) async fn commit(&self, app: &Orchestrator, path: &Path) -> RouteResult<()> {
        let r = self.record;
        let (mut old, api) = {
            let g = app.data.read().await;
            let k = g
                .active_kernel
                .as_ref()
                .filter(|k| k.profile_id == r.profile)
                .ok_or_else(stale)?;
            (read_doc(&k.config_path)?, k.api_client.clone())
        };
        let mut new = read_doc(path)?;
        let (old_entry, new_entry, old_tag, new_tag) = if self.undo {
            (
                r.after.as_ref(),
                r.before.as_ref(),
                r.new_clone_tag.as_deref(),
                r.old_clone_tag.as_deref(),
            )
        } else {
            (
                r.before.as_ref(),
                r.after.as_ref(),
                r.old_clone_tag.as_deref(),
                r.new_clone_tag.as_deref(),
            )
        };
        let old_isolated = old_entry.is_some_and(|e| e.isolated);
        let new_isolated = new_entry.is_some_and(|e| e.isolated);
        if r.isolated || old_isolated || new_isolated {
            if let Some(e) = new_entry
                && e.isolated
                && let Some(rule) = e.rule.as_ref().filter(|x| x.enabled)
            {
                let exists = match new_tag {
                    Some(tag) => {
                        node(&new, &e.group).is_some_and(|g| {
                            g["outbounds"]
                                .as_array()
                                .is_some_and(|a| a.iter().any(|m| m.as_str() == Some(tag)))
                        }) && node(&new, tag)
                            .is_some_and(|n| n["detour"].as_str() == Some(rule.transit_tag.as_str()))
                    }
                    None => singbox_compiler::find_isolated_tag(
                        &new,
                        &e.group,
                        &r.landing,
                        &rule.transit_tag,
                    )
                    .is_some(),
                };
                if !exists {
                    return Err(stale());
                }
            }
            let strip_isolated =
                |doc: &mut Value, entry: Option<&ScopedChain>, known_tag: Option<&str>| -> RouteResult<()> {
                    let Some(e) = entry.filter(|e| e.isolated) else {
                        return Ok(());
                    };
                    let Some(rule) = e.rule.as_ref().filter(|x| x.enabled) else {
                        return Ok(());
                    };
                    let clone_tag = match known_tag {
                        Some(tag) => tag.to_owned(),
                        None => singbox_compiler::find_isolated_tag(
                            doc,
                            &e.group,
                            &r.landing,
                            &rule.transit_tag,
                        )
                        .ok_or_else(stale)?,
                    };
                    if let Some(obs) = doc["outbounds"].as_array_mut() {
                        obs.retain(|n| n["tag"].as_str() != Some(clone_tag.as_str()));
                        if let Some(group_ob) = obs
                            .iter_mut()
                            .find(|n| n["tag"].as_str() == Some(e.group.as_str()))
                            && let Some(members) = group_ob["outbounds"].as_array_mut()
                        {
                            members.retain(|m| m.as_str() != Some(clone_tag.as_str()));
                        }
                    }
                    Ok(())
                };
            strip_isolated(&mut old, old_entry, old_tag)?;
            strip_isolated(&mut new, new_entry, new_tag)?;
            let has_legacy_global = app
                .data
                .read()
                .await
                .state
                .settings
                .chain_proxies
                .iter()
                .any(|c| c.enabled && c.landing_tag.trim() == r.landing);
            let touches_in_place = old_entry
                .is_some_and(|e| !e.isolated && e.rule.as_ref().is_some_and(|x| x.enabled))
                || new_entry
                    .is_some_and(|e| !e.isolated && e.rule.as_ref().is_some_and(|x| x.enabled))
                || (has_legacy_global && (old_entry.is_none() || new_entry.is_none()));
            if touches_in_place {
                if old_isolated != new_isolated
                    && singbox_compiler::selection::Layout::from_config(&old).follow
                        != singbox_compiler::selection::Layout::from_config(&new).follow
                {
                    return Err(invalid(
                        "请先停用旧的直接绑定规则或停止内核，再切换为独立链式节点。",
                    ));
                }
                for doc in [&mut old, &mut new] {
                    let ob = doc["outbounds"]
                        .as_array_mut()
                        .and_then(|a| a.iter_mut().find(|n| n["tag"] == r.landing))
                        .and_then(Value::as_object_mut)
                        .ok_or_else(stale)?;
                    ob.remove("detour");
                }
            }
            for doc in [&mut old, &mut new] {
                if let Some(api) = doc
                    .pointer_mut("/experimental/clash_api")
                    .and_then(Value::as_object_mut)
                {
                    api.remove("external_controller");
                    api.remove("secret");
                }
            }
        } else {
            scope(&new, &r.landing, &r.group, true)?;
            for doc in [&mut old, &mut new] {
                let ob = doc["outbounds"]
                    .as_array_mut()
                    .and_then(|a| a.iter_mut().find(|n| n["tag"] == r.landing))
                    .and_then(Value::as_object_mut)
                    .ok_or_else(stale)?;
                ob.remove("detour");
                if let Some(api) = doc
                    .pointer_mut("/experimental/clash_api")
                    .and_then(Value::as_object_mut)
                {
                    api.remove("external_controller");
                    api.remove("secret");
                }
            }
        }
        let mode = app.data.read().await.snapshot.routing_mode;
        if old != new || checked_selections(&api, mode).await? != *self.expected {
            return Err(stale());
        }
        app.data.write().await.edit_settings(|s| self.stage(s))?;
        Ok(())
    }
}

#[derive(Default, Debug, Serialize)]
struct Verification {
    host: Option<&'static str>,
    http: Option<u16>,
    control_http: Option<u16>,
    path: Option<bool>,
    control_independent: bool,
    challenged: bool,
}

impl Verification {
    fn result(&self) -> &'static str {
        if !self.control_independent
            || !matches!(self.control_http, Some(200..=299))
            || self.path.is_none()
        {
            return "unverified";
        }
        if self.path == Some(false) || (!self.challenged && matches!(self.http, Some(500..=599))) {
            return "failed";
        }
        if self.challenged || !matches!(self.http, Some(200..=299)) {
            return "http_only";
        }
        "verified"
    }
}

async fn check(
    builder: reqwest::ClientBuilder,
    api: &ClashApiClient,
    port: u16,
    host: &'static str,
) -> Option<(u16, bool, Option<Vec<String>>)> {
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).ok()?;
    let client = builder
        .no_proxy()
        .proxy(proxy)
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(net_probe::PROBE_USER_AGENT)
        .build()
        .ok()?;
    let response = client.head(format!("https://{host}/")).send().await.ok()?;
    let path = link_monitor::response_chain(api, host, &response).await;
    Some((
        response.status().as_u16(),
        response.headers().contains_key("cf-mitigated"),
        path,
    ))
}

async fn verify(
    app: &Orchestrator,
    api: ClashApiClient,
    port: u16,
    doc: Value,
    group: String,
    landing: String,
) -> Verification {
    let route = singbox_compiler::rule_lab::predictor(&doc);
    let target = singbox_compiler::exit_protection::Service::ALL
        .into_iter()
        .map(|s| s.host())
        .chain(["www.gstatic.com"])
        .find(|host| {
            route(
                &RuleLabInput {
                    target: host.to_string(),
                    port: Some(443),
                    network: "tcp".into(),
                    process_name: None,
                },
                RoutingMode::Rule,
            )
            .final_outbound
                == group
        });
    let Some(host) = target else {
        return Verification::default();
    };
    let control = "www.cloudflare.com";
    // Match target-path probing: a configured or still-applied private DNS
    // suffix on either side disqualifies the pair, even over the mixed port.
    if !app.can_verify_pair(host, control, port).await {
        return Verification::default();
    }
    verify_pair(
        &api,
        port,
        host,
        control,
        &group,
        &landing,
        reqwest::Client::builder,
    )
    .await
}

pub(crate) fn clone_name(transit: &str, landing: &str) -> String {
    format!("{transit} → {landing}")
}

fn removed_file(paths: &VaultPaths, profile: &str) -> std::path::PathBuf {
    paths.profile_dir(profile).join("removed-chains.json")
}

/// Clones dropped while no kernel could store a replacement, as the group whose
/// stored selection may still point at one and the clone's name.
pub(crate) fn removed_names(
    paths: &VaultPaths,
    profile: &str,
) -> RouteResult<std::collections::BTreeSet<(String, String)>> {
    vault::load_json_or_default(&removed_file(paths, profile))
}

/// The kernel stored another selection for this group, replacing any old name.
pub(crate) fn settle_group(paths: &VaultPaths, profile: &str, group: &str) -> RouteResult<()> {
    let mut names = removed_names(paths, profile)?;
    let count = names.len();
    names.retain(|(owner, _)| owner != group);
    if names.len() != count {
        vault::save_json_atomic(&removed_file(paths, profile), &names)?;
    }
    Ok(())
}

/// The clone name a change gives up, if the kernel may still remember it.
fn abandoned(
    before: Option<&ScopedChain>,
    after: Option<&ScopedChain>,
    live: bool,
) -> Option<(String, String)> {
    let key = |c: &ScopedChain| {
        let rule = c.rule.as_ref().filter(|_| c.isolated)?;
        Some((c.group.clone(), clone_name(&rule.transit_tag, &rule.landing_tag)))
    };
    let enabled = before?.rule.as_ref()?.enabled;
    let name = key(before?)?;
    // A running kernel replaces the selection of an enabled clone by itself.
    ((!live || !enabled) && after.and_then(key).as_ref() != Some(&name)).then_some(name)
}

async fn verify_pair(
    api: &ClashApiClient,
    port: u16,
    host: &'static str,
    control: &'static str,
    group: &str,
    landing: &str,
    builder: impl Fn() -> reqwest::ClientBuilder,
) -> Verification {
    let (target, control) = tokio::join!(
        check(builder(), api, port, host),
        check(builder(), api, port, control)
    );
    Verification {
        host: Some(host),
        http: target.as_ref().map(|r| r.0),
        control_http: control.as_ref().map(|r| r.0),
        challenged: target.as_ref().is_some_and(|r| r.1),
        path: target
            .and_then(|r| r.2)
            .filter(|chain| chain.len() >= 2 && chain.iter().any(|n| n == group))
            .map(|chain| chain.iter().any(|n| n == landing)),
        control_independent: control.is_some_and(|r| {
            !r.1 && r
                .2
                .is_some_and(|c| !c.iter().any(|n| n == group || n == landing))
        }),
    }
}

impl Orchestrator {
    async fn can_verify_pair(&self, host: &str, control: &str, port: u16) -> bool {
        let Ok((route, Some(active), [true, true])) =
            self.public_probe_hosts([Some(host), Some(control)]).await
        else {
            return false;
        };
        let data = self.data.read().await;
        active == port
            && data.eval_route == route
            && data.proxy_port() == Some(port)
            && data.snapshot.tun_issue.is_none()
            && data.check_ai_probe(None, Some(port)).is_ok()
    }

    async fn outcome(&self, status: &'static str, verification: Option<Verification>) -> Outcome {
        Outcome {
            status,
            snapshot: self.get_snapshot().await,
            verification,
        }
    }

    pub async fn change_chain(&self, change: Change) -> RouteResult<Outcome> {
        self.change_chain_with(change, |api, port, doc, group, landing| {
            verify(self, api, port, doc, group, landing)
        })
        .await
    }

    async fn change_chain_with<F, Fut>(&self, c: Change, probe: F) -> RouteResult<Outcome>
    where
        F: FnOnce(ClashApiClient, u16, Value, String, String) -> Fut,
        Fut: std::future::Future<Output = Verification>,
    {
        let _flight = self
            .chain_lock
            .try_lock()
            .map_err(|_| invalid("链路操作进行中，请稍后刷新。"))?;
        let op = self.op_lock.lock().await;
        if crate::local_ai::pending(&self.data.read().await.paths) {
            return Err(invalid("AI 修复待确认，请先在通用设置中检查。"));
        }
        let Context {
            preview,
            doc,
            isolated_tags,
            paths,
            settings,
            api,
            tun_api,
        } = self.chain_context(&c.profile).await?;
        if preview.version != c.version {
            return Err(stale());
        }
        let file = journal(&paths);
        let clear = || vault::save_json_atomic(&file, &Option::<Record>::None);
        if c.action == Action::Acknowledge
            && preview
                .recovery
                .as_ref()
                .is_some_and(|r| r["profile"] == c.profile)
        {
            clear()?;
            return Ok(self.outcome("acknowledged", None).await);
        }
        if preview.recovery.is_some() || c.action == Action::Acknowledge {
            return Err(stale());
        }
        if preview.repair_only && c.action != Action::Remove {
            return Err(stale());
        }
        let layout = singbox_compiler::selection::Layout::from_config(&doc);
        let clone_tags: std::collections::HashSet<&str> = preview
            .rules
            .iter()
            .filter(|r| r.isolated)
            .filter_map(|r| r.applied_tag.as_deref())
            .collect();
        let before = settings
            .profile_chains
            .get(&c.profile)
            .and_then(|m| m.get(&c.landing))
            .cloned();
        let activate = c.action == Action::Apply;
        let is_isolated = if matches!(c.action, Action::Apply | Action::Draft) {
            c.isolated
        } else {
            c.isolated || before.as_ref().is_some_and(|b| b.isolated)
        };
        if matches!(c.action, Action::Apply | Action::Draft)
            && (layout.is_internal(&c.group)
                || layout.has_automatic(&c.group)
                || layout.is_internal(&c.transit)
                || (layout.follow.is_some() && (c.transit == "GLOBAL" || c.group == "GLOBAL"))
                || clone_tags.contains(c.landing.as_str())
                || clone_tags.contains(c.transit.as_str()))
        {
            return Err(stale());
        }
        let draft = paths.profile_dir(&c.profile).join("chain-draft.json");
        if matches!(c.action, Action::Apply | Action::Draft) {
            if is_isolated {
                if c.action == Action::Apply || !c.group.is_empty() {
                    singbox_compiler::validate_isolated(&doc, &c.landing, &c.transit, &c.group)?;
                } else {
                    if c.landing == c.transit {
                        return Err(invalid("中转节点和落地节点不能相同"));
                    }
                    for tag in [c.landing.as_str(), c.transit.as_str()] {
                        if tag.is_empty()
                            || tag.trim() != tag
                            || node(&doc, tag).is_none_or(|n| {
                                matches!(
                                    n["type"].as_str(),
                                    None | Some("" | "direct" | "block" | "dns")
                                )
                            })
                        {
                            return Err(invalid("当前配置中缺少节点，请核对名称"));
                        }
                    }
                    if c.transit == "direct"
                        || matches!(
                            node(&doc, &c.landing).unwrap()["type"].as_str(),
                            Some("selector" | "urltest")
                        )
                    {
                        return Err(invalid("落地必须是独立代理节点"));
                    }
                }
            } else {
                validate_pair(&doc, &c.landing, &c.transit)?;
            }
        }
        if c.action == Action::Draft {
            vault::save_json_atomic(
                &draft,
                &Draft {
                    landing: c.landing,
                    transit: c.transit,
                },
            )?;
            return Ok(self.outcome("draft", None).await);
        }
        if activate
            && !is_isolated
            && self
                .data
                .read()
                .await
                .service_routing
                .bindings_for_profile(&c.profile)
                .iter()
                .any(|(_, node)| node.tag_hint == c.landing)
        {
            return Err(invalid("此节点已用于独立服务出口。请先在出口保护中更改该服务的出口。"));
        }
        let old = preview
            .rules
            .iter()
            .find(|r| r.landing_tag.trim() == c.landing);
        if !activate && old.is_none_or(|r| r.transit_tag != c.transit) {
            return Err(stale());
        }
        let old_clone = before.as_ref().and_then(|b| {
            let _rule = b.rule.as_ref().filter(|r| r.enabled)?;
            b.isolated
                .then(|| {
                    isolated_tags
                        .get(&c.landing)
                        .cloned()
                        .map(|tag| (b.group.clone(), tag))
                })
                .flatten()
        });
        let same = if is_isolated {
            activate
                && before.as_ref().is_some_and(|b| {
                    b.isolated
                        && b.group == c.group
                        && b.rule
                            .as_ref()
                            .is_some_and(|r| r.enabled && r.transit_tag == c.transit)
                })
                && old_clone.is_some()
        } else {
            activate && node(&doc, &c.landing).is_some_and(|n| n["detour"] == c.transit)
        };
        if preview.repair_only || (c.action == Action::Remove && c.group.is_empty()) {
            let old_matches = before.as_ref().and_then(|b| b.rule.as_ref()).is_some_and(|b| {
                old.is_some_and(|o| {
                    b.id == o.id
                        && b.enabled == o.enabled
                        && b.landing_tag == o.landing_tag
                        && b.transit_tag == o.transit_tag
                })
            });
            if !preview.offline_removals.contains(&c.landing) || !old_matches {
                return Err(stale());
            }
        } else if is_isolated {
            if !activate && before.as_ref().is_none_or(|b| b.group != c.group) {
                return Err(stale());
            }
        } else {
            scope(&doc, &c.landing, &c.group, !same)?;
        }
        let after = if same {
            before.clone()
        } else if c.action == Action::Remove
            && !settings
                .chain_proxies
                .iter()
                .any(|r| r.landing_tag.trim() == c.landing)
        {
            None
        } else {
            Some(ScopedChain {
                group: c.group.clone(),
                rule: (c.action != Action::Remove).then(|| ChainProxyRule {
                    id: format!("chain-{}", c.landing),
                    enabled: activate,
                    landing_tag: c.landing.clone(),
                    transit_tag: c.transit.clone(),
                }),
                isolated: is_isolated,
            })
        };
        let target_tag = if activate && is_isolated {
            if let Some((_, existing_tag)) = old_clone.as_ref().filter(|_| same) {
                existing_tag.clone()
            } else {
                let mut existing: std::collections::HashSet<String> = ["outbounds", "endpoints"]
                    .into_iter()
                    .flat_map(|k| doc[k].as_array().into_iter().flatten())
                    .filter_map(|n| n["tag"].as_str().map(str::to_owned))
                    .collect();
                if let Some((_, old_tag)) = &old_clone {
                    existing.remove(old_tag);
                }
                singbox_compiler::isolated_tag(&existing, &c.landing, &c.transit)
            }
        } else {
            c.landing.clone()
        };
        let selected = preview.selections;
        let previous_global = if activate && c.follow_global {
            if preview.routing_mode != RoutingMode::Global
                || layout.follow.as_deref() != Some(c.group.as_str())
            {
                return Err(stale());
            }
            Some(selected.get("GLOBAL").cloned().ok_or_else(stale)?)
        } else {
            None
        };
        let previous = selected.get(&c.group).cloned().unwrap_or_default();
        let removing_selected_clone = !activate
            && old_clone
                .as_ref()
                .is_some_and(|(old_group, old_tag)| old_group == &c.group && &previous == old_tag);
        let expected = if activate {
            target_tag.clone()
        } else if removing_selected_clone {
            String::new()
        } else {
            previous.clone()
        };
        let old_clone_tag = old_clone.as_ref().map(|(_, tag)| tag.clone());
        let new_clone_tag = (activate && is_isolated).then(|| target_tag.clone());
        let record = Record {
            profile: c.profile,
            group: c.group,
            landing: c.landing,
            before,
            after,
            previous,
            expected,
            previous_global,
            version: c.version,
            isolated: is_isolated,
            old_clone_tag,
            new_clone_tag,
        };
        let r = &record;
        // The kernel stores selections by name and keeps a removed one. Without a
        // stored replacement, a later node with that name would inherit traffic.
        // An apply in the same group stores the new clone itself.
        let released = old_clone.as_ref().filter(|(group, tag)| {
            r.before != r.after
                && selected.get(group) == Some(tag)
                && !(activate && *group == r.group)
        });
        let mut settled = selected.clone();
        if let Some((group, _)) = released
            && let Some(next) = fallback(&doc, group)
        {
            settled.insert(group.clone(), next.tag);
        }
        let reload = Reload {
            record: r,
            undo: false,
            expected: &settled,
        };
        let clear_draft = || {
            if preview
                .draft
                .as_ref()
                .is_some_and(|d| d.landing == r.landing && d.transit == c.transit)
            {
                vault::save_json_atomic(&draft, &Option::<Draft>::None)?;
            }
            Ok::<_, RouteError>(())
        };
        // Record before committing. A name kept needlessly only delays a refresh
        // that would reuse it.
        let live = api.is_some();
        let keep_name = || {
            if let Some(entry) = abandoned(r.before.as_ref(), r.after.as_ref(), live) {
                let mut names = removed_names(&paths, &r.profile)?;
                names.insert(entry);
                vault::save_json_atomic(&removed_file(&paths, &r.profile), &names)?;
            }
            Ok::<_, RouteError>(())
        };
        let already_loaded_in_tun = preview.tun_live
            && same
            && old.is_some_and(|rule| rule.loaded_in_runtime);
        let Some(api) = api else {
            // Instant hot-switch inside live TUN when the chain node is already loaded.
            if already_loaded_in_tun
                && activate
                && let Some(api) = tun_api
            {
                if preview.kill_switch {
                    return Err(invalid(
                        "当前已开启断线保护，请先在概览解除保护后再切换链式节点。",
                    ));
                }
                if let Some(status) = self
                    .select_tun_chain(&api, r, preview.routing_mode, &file)
                    .await?
                {
                    return Ok(self.outcome(status, None).await);
                }
                clear_draft()?;
                return Ok(self.outcome("tun_switched", None).await);
            }
            // Validate the actual compiled graph before persisting.
            let mut candidate = settings;
            reload.stage(&mut candidate);
            let (kind, overrides) = {
                let g = self.data.read().await;
                (
                    g.profile(&r.profile)?.source_kind,
                    g.state.overrides.clone(),
                )
            };
            let raw = self.get_profile_raw(&r.profile).await?;
            let id = r.profile.clone();
            let repair_remove = preview.repair_only && c.action == Action::Remove;
            tokio::task::spawn_blocking(move || {
                let compile = |s: &AppSettings| {
                    singbox_compiler::compile_profile(&id, &raw, kind, &overrides, s, None, None)
                };
                match compile(&candidate) {
                    // When 2+ chains are broken simultaneously in repair_only mode,
                    // removing one broken rule still leaves the other broken until removed too.
                    Err(_) if repair_remove => {
                        candidate.profile_chains.remove(&id);
                        compile(&candidate)
                    }
                    result => result,
                }
            })
            .await
            .map_err(|_| stale())??;
            if r.before != r.after {
                keep_name()?;
                self.data.write().await.edit_settings(|s| reload.stage(s))?;
            }
            clear_draft()?;
            if preview.tun_live && c.reload_tun {
                if preview.kill_switch {
                    return Ok(self.outcome("tun_kill_switch_pending", None).await);
                }
                match self.reload_tun_locked().await {
                    Ok(_) => {
                        // Record the fallback selection on the newly started TUN cache
                        // only after reload succeeds, so cancellation has zero live side effects.
                        if let Some((group, _)) = released
                            && let Some(next) = settled.get(group)
                            && (self.select_proxy_locked(group, next).await.is_err()
                                || self
                                    .read_selections()
                                    .await
                                    .as_ref()
                                    .and_then(|s| s.get(group))
                                    != Some(next))
                        {
                            return Ok(self.outcome("write_unknown", None).await);
                        }
                        if !activate {
                            return Ok(self
                                .outcome(
                                    if c.action == Action::Remove {
                                        "removed"
                                    } else {
                                        "updated"
                                    },
                                    None,
                                )
                                .await);
                        }
                        let api = self.active_api_client().await?;
                        if let Some(status) = self
                            .select_tun_chain(&api, r, preview.routing_mode, &file)
                            .await?
                        {
                            return Ok(self.outcome(status, None).await);
                        }
                        return Ok(self.outcome("tun_applied", None).await);
                    }
                    Err(err) if err.code.as_deref() == Some("authorization_cancelled") => {
                        return Ok(self.outcome("tun_pending", None).await);
                    }
                    Err(err) => return Err(err),
                }
            }
            return Ok(self
                .outcome(
                    if preview.tun {
                        "tun_pending"
                    } else if c.action == Action::Remove {
                        "removed"
                    } else {
                        "pending"
                    },
                    None,
                )
                .await);
        };
        let mode = self.data.read().await.snapshot.routing_mode;
        if preview.tun || r.previous.is_empty() || checked_selections(&api, mode).await? != selected
        {
            return Err(stale());
        }
        let runtime = read_doc(&paths.profile_runtime_path(&r.profile))?;
        if !is_isolated {
            scope(&runtime, &r.landing, &r.group, !same)?;
        } else if activate {
            singbox_compiler::validate_isolated(&runtime, &r.landing, &c.transit, &r.group)?;
        }
        if runtime["outbounds"] != doc["outbounds"] {
            let has_runtime_overlay = crate::pinning::required(&doc)
                || runtime["outbounds"].as_array().is_some_and(|obs| {
                    obs.iter().any(|ob| {
                        ob["tag"]
                            .as_str()
                            .is_some_and(singbox_compiler::service_routing::is_generated_alias)
                    })
                });
            if has_runtime_overlay {
                return Err(invalid(
                    "当前运行配置包含独立服务出口或证书固定，暂不支持运行中热重载链式代理。请先停止内核，保存链式代理后再启动。",
                ));
            }
            return Err(stale());
        }
        keep_name()?;
        vault::save_json_atomic(&file, r)?;
        if let Some((group, _)) = released
            && let Some(next) = settled.get(group)
        {
            let _ack = api.select_proxy(group, next).await;
            if self.read_selections().await.as_ref() != Some(&settled) {
                if self.reselect(released, &selected).await {
                    clear()?;
                    return Ok(self.outcome("write_failed", None).await);
                }
                return Ok(self.outcome("write_unknown", None).await);
            }
        }
        if r.before != r.after
            && let Err(e) = self
                .switch_with_chain_locked(&r.profile, None, None, Some(&reload))
                .await
        {
            let current = self.get_settings().await;
            if current.profile_chains == settings.profile_chains {
                if !self.reselect(released, &selected).await {
                    return Ok(self.outcome("reload_unknown", None).await);
                }
                clear()?;
                return Err(e);
            }
            // A process failure may already have restored the prior kernel.
            // Restore settings only with positive evidence of that configuration.
            if e.rolled_back && self.reselect(released, &selected).await {
                let undo = Reload {
                    undo: true,
                    ..reload
                };
                self.data.write().await.edit_settings(|s| undo.stage(s))?;
                clear()?;
                return Ok(self.outcome("reload_restored", None).await);
            }
            return Ok(self.outcome("reload_unknown", None).await);
        }
        let api = self.active_api_client().await?;
        let Ok(post_reload) = checked_selections(&api, preview.routing_mode).await else {
            return Ok(self.outcome("reload_mismatch", None).await);
        };
        // Replaced in its own group: the final selection below stores the new clone.
        let replaced = old_clone.as_ref().filter(|(old_group, old_tag)| {
            released.is_none() && r.before != r.after && selected.get(old_group) == Some(old_tag)
        });
        // The kernel remembers a selected clone after it is disabled. Bringing the
        // clone back can therefore land the target group on it during the reload.
        let restored_target =
            |k: &str, v: &str| activate && is_isolated && k == r.group && v == r.expected;
        let reload_ok = post_reload.len() == settled.len()
            && post_reload.iter().all(|(k, v)| {
                restored_target(k, v)
                    || match replaced {
                        Some((old_group, old_tag)) if k == old_group => v != old_tag,
                        _ => settled.get(k) == Some(v),
                    }
            });
        if !reload_ok {
            return Ok(self.outcome("reload_mismatch", None).await);
        }
        if !activate {
            clear()?;
            clear_draft()?;
            return Ok(self
                .outcome(
                    if c.action == Action::Remove {
                        "removed"
                    } else {
                        "updated"
                    },
                    None,
                )
                .await);
        }
        let current_group_selection = post_reload.get(&r.group).cloned().unwrap_or_default();
        let write = if current_group_selection != r.expected {
            self.select_proxy_locked(&r.group, &r.expected).await
        } else {
            self.pause_manual_group(&r.group).await
        };
        let mut applied = post_reload.clone();
        applied.insert(r.group.clone(), r.expected.clone());
        let Ok(observed) = checked_selections(&api, preview.routing_mode).await else {
            return Ok(self.outcome("read_failed", None).await);
        };
        if observed != applied {
            if observed == post_reload
                && write
                    .as_ref()
                    .is_err_and(|e| e.stage == FailureStage::SelectorRejected)
            {
                if r.before != r.after && !self.undo_chain(r, &post_reload, &selected).await {
                    return Ok(self.outcome("rollback_failed", None).await);
                }
                clear()?;
                return Ok(self.outcome("write_failed", None).await);
            }
            // A lost reply and unchanged selection do not prove a late PUT cannot arrive.
            return Ok(self
                .outcome(
                    if write.is_err() {
                        "write_unknown"
                    } else {
                        "mismatch"
                    },
                    None,
                )
                .await);
        }
        if write.is_err() && current_group_selection == r.expected {
            return Ok(self.outcome("write_unknown", None).await);
        }
        if r.previous_global.is_some()
            && let Err(status) = self.confirm_global_follow(&api, r, &mut applied).await
        {
            return Ok(self.outcome(status, None).await);
        }
        let (version, route, api, port, actual, rule_mode) = {
            let g = self.data.read().await;
            let k = g.active_kernel.as_ref().ok_or_else(stale)?;
            (
                refresh::stamp(&g, &r.profile)?,
                g.eval_route,
                k.api_client.clone(),
                k.mixed_port,
                read_doc(&k.config_path)?,
                g.snapshot.routing_mode == RoutingMode::Rule,
            )
        };
        if !node(&actual, &r.expected).is_some_and(|n| n["detour"] == c.transit) {
            return Ok(self.outcome("mismatch", None).await);
        }
        drop(op);
        let evidence = if rule_mode {
            tokio::select! {
                biased;
                _ = self.route_changed(route) => Verification::default(),
                result = probe(api, port, actual, r.group.clone(), r.expected.clone()) => result,
            }
        } else {
            Verification::default()
        };
        let _op = self.op_lock.lock().await;
        if vault::load_json_or_default::<Option<Record>>(&file)?.as_ref() != Some(r)
            || refresh::stamp(&*self.data.read().await, &r.profile).ok() != Some(version)
            || self.read_selections().await.as_ref() != Some(&applied)
        {
            return Ok(self.outcome("superseded", Some(evidence)).await);
        }
        let mut result = evidence.result();
        if result == "failed" {
            if !self.undo_chain(r, &applied, &selected).await {
                return Ok(self.outcome("rollback_failed", Some(evidence)).await);
            }
            result = "rolled_back";
        }
        clear()?;
        clear_draft()?;
        Ok(self
            .outcome(
                if write.is_err() && result == "verified" {
                    "verified_after_error"
                } else {
                    result
                },
                Some(evidence),
            )
            .await)
    }

    // The caller holds op_lock. Verify the first choice before issuing a second PUT,
    // then check the complete selection on that same controller. Never replay a
    // write or blindly undo changes on an ambiguous acknowledgement.
    async fn confirm_global_follow(
        &self,
        api: &ClashApiClient,
        r: &Record,
        applied: &mut Selections,
    ) -> Result<(), &'static str> {
        let same_controller = async || {
            self.active_api_client()
                .await
                .is_ok_and(|active| active.controller_id() == api.controller_id())
        };
        if !same_controller().await {
            return Err("global_unknown");
        }
        let current = applied.get("GLOBAL").ok_or("global_unknown")?;
        if current == &r.group {
            return Ok(());
        }
        if Some(current) != r.previous_global.as_ref() {
            return Err("global_unknown");
        }
        let write = self.select_proxy_locked("GLOBAL", &r.group).await;
        let observed = checked_selections(api, RoutingMode::Global)
            .await
            .map_err(|_| "global_unknown")?;
        if !same_controller().await {
            return Err("global_unknown");
        }
        applied.insert("GLOBAL".into(), r.group.clone());
        if observed == *applied {
            return Ok(());
        }
        if observed.get(&r.group) == Some(&r.expected)
            && observed.get("GLOBAL").is_some_and(|g| g != &r.group)
            && (write.is_ok() || write.is_err_and(|e| e.stage == FailureStage::SelectorRejected))
        {
            return Err("global_partial");
        }
        Err("global_unknown")
    }

    async fn select_tun_chain(
        &self,
        api: &ClashApiClient,
        r: &Record,
        mode: RoutingMode,
        file: &Path,
    ) -> RouteResult<Option<&'static str>> {
        let follow = r.previous_global.is_some();
        if follow {
            vault::save_json_atomic(file, r)?;
        }
        if let Err(err) = self.select_proxy_locked(&r.group, &r.expected).await {
            if err.stage == FailureStage::SelectorRejected {
                if follow {
                    vault::save_json_atomic(file, &Option::<Record>::None)?;
                }
                return Ok(Some("write_failed"));
            }
            return Ok(Some("write_unknown"));
        }
        let Ok(mut applied) = checked_selections(api, mode).await else {
            return Ok(Some("read_failed"));
        };
        if applied.get(&r.group) != Some(&r.expected) {
            return Ok(Some("mismatch"));
        }
        if follow {
            if let Err(status) = self.confirm_global_follow(api, r, &mut applied).await {
                return Ok(Some(status));
            }
            vault::save_json_atomic(file, &Option::<Record>::None)?;
        }
        Ok(None)
    }

    async fn read_selections(&self) -> Option<Selections> {
        let mode = self.data.read().await.snapshot.routing_mode;
        checked_selections(&self.active_api_client().await.ok()?, mode)
            .await
            .ok()
    }

    /// Put a released clone back after a change that did not happen. True only
    /// when every group is observed at its original selection.
    async fn reselect(&self, released: Option<&(String, String)>, selected: &Selections) -> bool {
        if let Some((group, tag)) = released
            && let Ok(api) = self.active_api_client().await
        {
            let _ack = api.select_proxy(group, tag).await;
        }
        self.read_selections().await.as_ref() == Some(selected)
    }

    async fn undo_chain(&self, r: &Record, applied: &Selections, selected: &Selections) -> bool {
        if r.before != r.after
            && self
                .switch_with_chain_locked(
                    &r.profile,
                    None,
                    None,
                    Some(&Reload {
                        record: r,
                        undo: true,
                        expected: applied,
                    }),
                )
                .await
                .is_err()
        {
            return false;
        }
        let Some(current) = self.read_selections().await else {
            return false;
        };
        if current == *selected {
            return true;
        }
        let old_group = r
            .before
            .as_ref()
            .filter(|b| b.isolated && b.rule.as_ref().is_some_and(|x| x.enabled))
            .map(|b| b.group.as_str())
            .filter(|&g| g != r.group);
        let can_reselect = if r.isolated || old_group.is_some() {
            current.len() == selected.len()
                && current.iter().all(|(k, v)| {
                    k == &r.group || old_group == Some(k.as_str()) || selected.get(k) == Some(v)
                })
        } else {
            current == *applied
        };
        if !can_reselect {
            return false;
        }
        if current.get(&r.group).map(String::as_str) != Some(r.previous.as_str())
            && !r.previous.is_empty()
        {
            let _ack = self.select_proxy_locked(&r.group, &r.previous).await;
        }
        if let Some(og) = old_group
            && let Some(prev_old) = selected.get(og)
            && current.get(og) != Some(prev_old)
        {
            let _ack = self.select_proxy_locked(og, prev_old).await;
        }
        self.read_selections().await.as_ref() == Some(selected)
    }
}
