//! Shared transaction for manual and scheduled refreshes. Network work,
//! parsing, and loopback controller queries run before the writer lock (I60).
//! No refresh modifies the private source.
use super::*;
use singbox_compiler::source;
use std::collections::HashSet;

pub(super) const DEFAULT_INTERVAL_SECS: u64 = 3600;

fn due(p: &ProfileMeta, now: chrono::DateTime<Utc>) -> bool {
    p.has_remote_url
        && !p.refresh_paused
        && p.retry_after.is_none_or(|t| t <= now)
        && p.update_interval_secs.is_some_and(|secs| {
            secs > 0
                && p.last_updated_at
                    .is_none_or(|t| (now - t).num_seconds().max(0) as u64 >= secs)
        })
}

fn fail(msg: &str) -> RouteError {
    RouteError::new(FailureStage::SubscriptionFetch, msg)
}
const CHANGED: &str = "刷新期间订阅、设置或网络已变化，请重试。";
const CHOOSE: &str = "请先选择下载方式，再刷新此订阅。";
const RECOVERY: &str =
    "刷新恢复未完成。请保留数据目录并重启应用以恢复。";

struct Flight<'a>(&'a std::sync::Mutex<HashSet<String>>, String);
impl Drop for Flight<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().remove(&self.1);
    }
}

/// Zero-allocation streaming SHA-256 writer for state-version stamping.
struct HashWriter(Sha256);

impl std::io::Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn stamp(g: &OrchestratorData, id: &str) -> RouteResult<[u8; 32]> {
    let p = g.profile(id)?;
    let kernel = g
        .state
        .kernels
        .iter()
        .find(|k| Some(&k.id) == g.state.active_kernel_id.as_ref());
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(
        &mut writer,
        &(
            p,
            &g.state.overrides,
            &g.state.settings,
            kernel,
            g.eval_route,
            g.link_epoch,
            &g.snapshot.tun,
            g.snapshot.routing_mode,
            &g.exit.policy,
            g.service_routing.store.revision,
            g.active_kernel.as_ref().map(|k| &k.profile_id),
            g.proxy_client()
                .ok()
                .as_ref()
                .map(|api| api.controller_id()),
        ),
    )
    .map_err(|_| fail(CHANGED))?;
    Ok(writer.0.finalize().into())
}

pub(super) fn tags(doc: &Value) -> HashMap<&str, &Value> {
    let Some(arr) = doc["outbounds"].as_array() else {
        return HashMap::new();
    };
    let mut map = HashMap::with_capacity(arr.len());
    for o in arr {
        if let Some(tag) = o["tag"].as_str() {
            map.insert(tag, o);
        }
    }
    map
}

// Direct outbounds may have arbitrary names. Track reachable groups and
// their effective defaults in reverse, including nested selectors. Each
// edge is visited at most once per walk, even for cyclic native profiles.
pub(super) fn direct_paths<'a>(
    nodes: &HashMap<&'a str, &'a Value>,
    defaults: bool,
) -> HashSet<&'a str> {
    let mut parents: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut stack = Vec::new();
    for (&tag, ob) in nodes {
        if ob["type"] == "direct" {
            stack.push(tag);
        } else if let Some(members) = ob["outbounds"].as_array() {
            if defaults && ob["type"] == "selector" {
                if let Some(child) = ob["default"].as_str().or_else(|| members.first()?.as_str()) {
                    parents.entry(child).or_default().push(tag);
                }
            } else {
                for child in members.iter().filter_map(Value::as_str) {
                    parents.entry(child).or_default().push(tag);
                }
            }
        }
    }
    let mut seen = HashSet::with_capacity(stack.len() + 4);
    while let Some(tag) = stack.pop() {
        if seen.insert(tag)
            && let Some(incoming) = parents.get(tag)
        {
            stack.extend_from_slice(incoming);
        }
    }
    seen
}

enum ServerSlot<'a> {
    One(&'a Value),
    Many(Vec<&'a Value>),
}

impl<'a> ServerSlot<'a> {
    fn push(&mut self, v: &'a Value) {
        match self {
            Self::One(first) => {
                let f = *first;
                *self = Self::Many(vec![f, v]);
            }
            Self::Many(list) => list.push(v),
        }
    }

    fn as_slice(&self) -> &[&'a Value] {
        match self {
            Self::One(v) => std::slice::from_ref(v),
            Self::Many(list) => list.as_slice(),
        }
    }
}

fn weakens_prior(prior_ob: &Value, ob: &Value) -> bool {
    let tls = &ob["tls"];
    let prior = &prior_ob["tls"];
    (tls["insecure"] == true && prior["insecure"] != true)
        || (prior["enabled"] == true && tls["enabled"] != true)
        || (prior["reality"]["enabled"] == true && tls["reality"]["enabled"] != true)
        || [
            "certificate",
            "certificate_path",
            "certificate_public_key_sha256",
        ]
        .iter()
        .any(|k| prior.get(k).is_some() && prior[*k] != tls[*k])
        || (prior_ob["detour"] != ob["detour"] && !prior_ob["detour"].is_null())
        || (prior_ob["type"] != "direct" && ob["type"] == "direct")
        || (prior_ob["flow"] == "xtls-rprx-vision" && ob["flow"] != prior_ob["flow"])
}

// Only undo our compiler's one recorded edit for comparison. Guessing from
// outbound names would allow an explicit GLOBAL to mask a policy change.
fn policy_route(output: &CompilationOutput) -> std::borrow::Cow<'_, Value> {
    let mut route = std::borrow::Cow::Borrowed(&output.compiled_json["route"]);
    if let Some((index, target)) = &output.generated_global {
        route.to_mut()["rules"][*index]["outbound"] = Value::String(target.clone());
    }
    route
}

fn check_compiled_change(
    old: &CompilationOutput,
    new: &CompilationOutput,
    settings: &AppSettings,
) -> RouteResult<()> {
    let same_route = if old.generated_global == new.generated_global {
        old.compiled_json["route"] == new.compiled_json["route"]
    } else {
        policy_route(old) == policy_route(new)
    };
    check_policy(
        &old.compiled_json,
        &new.compiled_json,
        &old.isolated_chain_tags,
        &new.isolated_chain_tags,
        settings,
        same_route,
    )
}

/// Names of the profile's disabled chains that have their own copy of the exit.
fn disabled_names(settings: &AppSettings, profile: &str) -> Vec<String> {
    settings
        .profile_chains
        .get(profile)
        .into_iter()
        .flat_map(|chains| chains.values())
        .filter(|c| c.isolated)
        .filter_map(|c| c.rule.as_ref().filter(|r| !r.enabled))
        .map(|r| crate::chain::clone_name(&r.transit_tag, &r.landing_tag))
        .collect()
}

/// Whether `check_released_names` can refuse anything. Avoids a compilation.
pub(super) fn reserves_names(
    settings: &AppSettings,
    profile: &str,
    removed: &std::collections::BTreeSet<(String, String)>,
) -> bool {
    !removed.is_empty() || !disabled_names(settings, profile).is_empty()
}

// A chain disabled or removed while the kernel was stopped leaves its name in
// the kernel's stored selections. A new node must not take that name over.
pub(super) fn check_released_names(
    old: &Value,
    new: &Value,
    settings: &AppSettings,
    profile: &str,
    removed: &std::collections::BTreeSet<(String, String)>,
) -> RouteResult<()> {
    let disabled = disabled_names(settings, profile);
    if disabled.is_empty() && removed.is_empty() {
        return Ok(());
    }
    let before = tags(old);
    let after = tags(new);
    let reuses = |tag: &str, name: &str| {
        tag.strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || (rest.starts_with(" (") && rest.ends_with(')')))
    };
    // Only a new member of the same group can take over its stored selection.
    let has = |nodes: &HashMap<&str, &Value>, group: &str, tag: &Value| {
        nodes.get(group).and_then(|g| g["outbounds"].as_array()).is_some_and(|m| m.contains(tag))
    };
    if removed.iter().any(|(group, name)| {
        after.get(group.as_str()).and_then(|g| g["outbounds"].as_array()).is_some_and(|members| {
            members.iter().any(|tag| {
                tag.as_str().is_some_and(|t| reuses(t, name)) && !has(&before, group, tag)
            })
        })
    }) {
        return Err(fail("配置中有节点与已移除的链式代理同名，已保留原配置。请启动内核，在原策略组中切换一次节点后重试。"));
    }
    if after.keys().any(|tag| {
        !before.contains_key(tag) && disabled.iter().any(|name| reuses(tag, name))
    }) {
        return Err(fail("配置中有节点与链式代理同名，已保留原配置。请移除该链路后重试。"));
    }
    Ok(())
}

fn check_policy(
    old: &Value,
    new: &Value,
    old_isolated: &std::collections::BTreeMap<String, String>,
    new_isolated: &std::collections::BTreeMap<String, String>,
    settings: &AppSettings,
    same_route: bool,
) -> RouteResult<()> {
    if source::proxy_count(new) == 0 {
        return Err(fail("没有有效的代理节点。"));
    }
    if !same_route
        || old["dns"] != new["dns"]
        || old["inbounds"] != new["inbounds"]
        || old["experimental"] != new["experimental"]
        || old["endpoints"] != new["endpoints"]
        || old["services"] != new["services"]
    {
        return Err(fail(
            "路由、DNS 或运行配置已变化，请作为新配置导入并核对。",
        ));
    }
    let before = tags(old);
    let after = tags(new);
    // A scheduled refresh must not remove a pin, or authorise a new direct
    // probe destination by changing both the tag and address in one update.
    let pinned = |doc: &Value| {
        doc["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|node| source::pending_pin(node).is_some())
            .map(|node| {
                (
                    node["tag"].as_str().unwrap_or_default().to_owned(),
                    serde_json::json!([
                        node["type"],
                        node["server"],
                        node["server_port"],
                        node["tls"],
                        node["detour"],
                        node["obfs"]
                    ]),
                )
            })
            .collect::<HashMap<_, _>>()
    };
    if pinned(old) != pinned(new) {
        return Err(fail(
            "证书固定或探测目标已变化，请作为新配置导入并核对。",
        ));
    }
    for defaults in [false, true] {
        let current = direct_paths(&before, defaults);
        let proposed = direct_paths(&after, defaults);
        let implicit_direct = |doc: &Value, paths: &HashSet<&str>| {
            doc["route"]["final"].as_str().is_none_or(str::is_empty)
                && doc["outbounds"][0]["tag"]
                    .as_str()
                    .is_some_and(|t| paths.contains(t))
        };
        if !proposed.is_subset(&current)
            || (defaults && implicit_direct(new, &proposed) && !implicit_direct(old, &current))
        {
            return Err(fail(
                "刷新会引入直连线路，请作为新配置导入并核对。",
            ));
        }
    }
    // Scoped chain preservation (I55): only block when a chain that was active
    // in `old` would be broken by `after`. Unrelated global rules for other
    // profiles must not brick refreshing this profile.
    // The kernel also stores the selected chain by its generated name. If a
    // source node takes that name, the selection silently moves to that node.
    for (landing, tag) in old_isolated {
        match new_isolated.get(landing) {
            None => return Err(fail("刷新会破坏已启用的链式代理，已保留原配置。")),
            Some(now) if now != tag => {
                return Err(fail("配置中有节点与链式代理同名，已保留原配置。请移除该链路后重试。"));
            }
            _ => {}
        }
    }
    for chain in settings.chain_proxies.iter().filter(|c| c.enabled) {
        let was_applied = before.contains_key(chain.transit_tag.as_str())
            && before
                .get(chain.landing_tag.as_str())
                .is_some_and(|o| o["detour"] == chain.transit_tag);
        if !was_applied {
            continue;
        }
        if !after.contains_key(chain.transit_tag.as_str())
            || after
                .get(chain.landing_tag.as_str())
                .is_none_or(|o| o["detour"] != chain.transit_tag)
        {
            return Err(fail("刷新会破坏已启用的链式代理，已保留原配置。"));
        }
    }
    let old_clones: std::collections::HashSet<&str> =
        old_isolated.values().map(String::as_str).collect();
    let new_clones: std::collections::HashSet<&str> =
        new_isolated.values().map(String::as_str).collect();
    let mut by_server: HashMap<(&str, u64), ServerSlot<'_>> = HashMap::with_capacity(before.len());
    // Track both global TLS floor and per-protocol TLS floor (I55) so a renamed,
    // port-changed node in a mixed subscription cannot silently strip TLS from
    // protocols whose prior nodes all required TLS.
    let mut all_tls = true;
    let mut proto_tls: HashMap<&str, bool> = HashMap::new();
    for (&name, &v) in &before {
        if old_clones.contains(name) {
            continue;
        }
        if let Some(srv) = v["server"].as_str() {
            let has_tls = v["tls"]["enabled"] == true;
            if !has_tls {
                all_tls = false;
            }
            if let Some(ty) = v["type"].as_str() {
                proto_tls
                    .entry(ty)
                    .and_modify(|all| *all &= has_tls)
                    .or_insert(has_tls);
            }
            if let Some(port) = v["server_port"].as_u64() {
                by_server
                    .entry((srv, port))
                    .and_modify(|slot| slot.push(v))
                    .or_insert(ServerSlot::One(v));
            }
        }
    }
    for (name, ob) in &after {
        if new_clones.contains(name) {
            continue;
        }
        let tls = &ob["tls"];
        if ob["type"] == "socks" && ob.get("tls").is_some() {
            return Err(fail(
                "刷新会削弱 TLS、链式代理或路由，请作为新配置导入并核对。",
            ));
        }
        if let Some(prev) = before.get(name).filter(|_| !old_clones.contains(name)) {
            if weakens_prior(prev, ob) {
                return Err(fail(
                    "刷新会削弱 TLS、链式代理或路由，请作为新配置导入并核对。",
                ));
            }
            continue;
        }
        if let Some(srv) = ob["server"].as_str()
            && let Some(port) = ob["server_port"].as_u64()
            && let Some(slot) = by_server.get(&(srv, port))
        {
            if slot.as_slice().iter().any(|prev| weakens_prior(prev, ob)) {
                return Err(fail(
                    "刷新会削弱 TLS、链式代理或路由，请作为新配置导入并核对。",
                ));
            }
            continue;
        }
        // Brand-new (or renamed + re-ported) node: check TLS floor & insecure flag.
        let proto_requires_tls = ob["type"]
            .as_str()
            .and_then(|ty| proto_tls.get(ty).copied())
            .unwrap_or(false);
        if tls["insecure"] == true
            || (ob["server"].is_string()
                && tls["enabled"] != true
                && (all_tls || proto_requires_tls))
        {
            return Err(fail(
                "刷新会削弱 TLS、链式代理或路由，请作为新配置导入并核对。",
            ));
        }
    }
    Ok(())
}

// A missing controller response is only harmless if no choice can disappear.
// An automatic child needs its own reading only while its parent follows it.
fn selections_known(
    old: &Value,
    new: &Value,
    live: Option<&ProxiesSnapshot>,
    excluded: &[&str],
) -> bool {
    let layout = singbox_compiler::selection::Layout::from_config(old);
    let old = tags(old);
    let new = tags(new);
    let excluded: HashSet<_> = excluded.iter().copied().collect();
    let mut choices = HashMap::new();
    for group in live.into_iter().flat_map(|p| &p.groups) {
        if !group.is_selector() && !group.group_type.eq_ignore_ascii_case("urltest") {
            continue;
        }
        let now = group
            .now
            .as_deref()
            .filter(|now| group.all.iter().any(|name| name == now));
        if choices.insert(group.name.as_str(), now).is_some() {
            return false;
        }
    }
    let mut affected = HashSet::new();
    for (&tag, ob) in &old {
        let Some(members) = ob["outbounds"].as_array() else {
            continue;
        };
        let retained: HashSet<_> = new
            .get(tag)
            .filter(|n| n["type"] == ob["type"])
            .and_then(|n| n["outbounds"].as_array())
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if members
            .iter()
            .filter_map(Value::as_str)
            .any(|m| excluded.contains(m) || !retained.contains(m))
        {
            affected.insert(tag);
        }
    }
    let known = |tag: &str| {
        let now = choices.get(tag).copied().flatten()?;
        old.get(tag)?["outbounds"]
            .as_array()?
            .iter()
            .any(|m| m == now && !now.is_empty())
            .then_some(now)
    };
    for (&tag, ob) in &old {
        if layout.is_internal(tag) {
            continue;
        }
        let Some(members) = ob["outbounds"].as_array() else {
            continue;
        };
        if affected.contains(tag)
            || members
                .iter()
                .filter_map(Value::as_str)
                .any(|m| layout.is_internal(m) && affected.contains(m))
        {
            let Some(now) = known(tag) else { return false };
            if layout.is_internal(now) && affected.contains(now) && known(now).is_none() {
                return false;
            }
        }
    }
    true
}

fn disappeared(old: &Value, new: &Value, groups: &ProxiesSnapshot, excluded: &[&str]) -> usize {
    let layout = singbox_compiler::selection::Layout::from_config(old);
    let old = tags(old);
    let new = tags(new);
    let current: HashMap<_, _> = groups
        .groups
        .iter()
        .filter(|g| g.name != "GLOBAL" || !g.group_type.eq_ignore_ascii_case("fallback"))
        .filter_map(|g| Some((g.name.as_str(), g.now.as_deref().filter(|n| !n.is_empty())?)))
        .collect();
    let retained = |group: &str, member: &str| {
        !excluded.contains(&member)
            && new.get(group)
                .filter(|next| old.get(group).is_some_and(|prev| prev["type"] == next["type"]))
                .and_then(|v| v["outbounds"].as_array())
                .is_some_and(|xs| xs.iter().any(|x| x == member))
    };
    // Count each public choice once. Automatic pins are represented by a
    // private group, whose immediate member may itself be another policy.
    current
        .iter()
        .filter(|&(&group, &member)| {
            // Dropping the generated wrapper leaves an inherited choice
            // unchanged: check_compiled_change verified the original route.
            if group == "GLOBAL"
                && !new.contains_key(group)
                && !excluded.contains(&member)
                && layout.follow.as_deref() == Some(member)
            {
                return false;
            }
            old.contains_key(group)
                && !layout.is_internal(group)
                && (!retained(group, member)
                    || (layout.is_internal(member)
                        && current.get(member).is_some_and(|n| !retained(member, n))))
        })
        .count()
}

fn record_failure(p: &mut ProfileMeta, reason: &str) {
    p.refresh_failures = p.refresh_failures.saturating_add(1);
    p.refresh_paused = p.refresh_failures >= 5 || matches!(reason, CHOOSE | RECOVERY);
    p.retry_after = (!p.refresh_paused)
        .then(|| Utc::now() + chrono::Duration::minutes(1 << p.refresh_failures));
    p.refresh_notice = Some(reason.into());
    if reason == CHOOSE {
        p.wrapped = true;
        p.update_interval_secs = None;
    }
}

struct Candidate {
    pins: pinning::Verified,
    output: CompilationOutput,
    raw: String,
    source_version: String,
    old: Value,
    info: Option<core_model::SubscriptionUserInfo>,
    service_renamed_tags: std::collections::BTreeMap<core_model::ServiceRouteId, String>,
}

enum Prepared {
    /// Deterministic no-op fast path (I57): cleaned raw bytes are identical to
    /// `old_raw` and the profile was already audited with no migration notice.
    Noop {
        info: Option<core_model::SubscriptionUserInfo>,
        old_raw: String,
    },
    Changed {
        candidate: Box<Candidate>,
        old_raw: String,
    },
}

#[derive(Debug)]
pub(super) enum RefreshOutcome {
    Compiled(Box<CompilationOutput>),
    Noop(usize),
}

impl Orchestrator {
    pub(super) async fn refresh_due_subscriptions(&self) {
        let ids: Vec<String> = {
            let g = self.data.read().await;
            let now = Utc::now();
            g.state
                .profiles
                .iter()
                .filter(|p| due(p, now))
                .map(|p| p.id.clone())
                .collect()
        };
        for id in ids {
            let via = self.data.read().await.snapshot.kernel_ready;
            let _ = self.refresh_checked(&id, via, true, None).await;
        }
    }

    pub async fn refresh_subscription(
        &self,
        id: &str,
        via: bool,
    ) -> RouteResult<CompilationOutput> {
        match self.refresh_checked(id, via, false, None).await? {
            RefreshOutcome::Compiled(out) => Ok(*out),
            RefreshOutcome::Noop(_) => self.preview_compile(id).await,
        }
    }

    pub async fn refresh_saved(
        &self,
        id: &str,
        confirmation: Option<String>,
    ) -> RouteResult<usize> {
        let ready = self.data.read().await.snapshot.kernel_ready;
        match self.refresh_checked(id, ready, false, confirmation).await? {
            RefreshOutcome::Compiled(v) => Ok(source::proxy_count(&v.compiled_json)),
            RefreshOutcome::Noop(count) => Ok(count),
        }
    }

    pub(super) async fn refresh_checked(
        &self,
        id: &str,
        via: bool,
        scheduled: bool,
        confirmation: Option<String>,
    ) -> RouteResult<RefreshOutcome> {
        if !self.refreshes.lock().unwrap().insert(id.into()) {
            return Err(fail("正在刷新，请稍候。"));
        }
        let _flight = Flight(&self.refreshes, id.into());
        let (
            profile,
            paths,
            settings,
            overrides,
            version,
            proxy,
            was_running,
            was_active,
            service_bindings,
        ) = {
            let g = self.data.read().await;
            let p = g.profile(id)?.clone();
            if !p.has_remote_url {
                return Err(fail("此配置没有远程订阅。"));
            }
            if scheduled && !due(&p, Utc::now()) {
                return Err(fail(CHANGED));
            }
            let proxy = g.subscription_proxy(p.download_via_proxy.unwrap_or(via));
            let tun =
                matches!(&g.snapshot.tun, TunState::Active { profile_id: Some(pid), .. } if pid == id);
            let active = g.active_kernel.as_ref().is_some_and(|k| k.profile_id == id);
            let service_bindings = g.service_routing.bindings_for_profile(id);
            (
                p,
                g.paths.clone(),
                g.state.settings.clone(),
                g.state.overrides.clone(),
                stamp(&g, id)?,
                proxy,
                active || tun,
                active,
                service_bindings,
            )
        };
        let account = format!("sub-url-{id}");
        let prepared = async {
            let url = sync_backup::load_secret(&paths.root, &account)?
                .ok_or_else(|| fail("缺少订阅地址。"))?;
            if source::is_wrapped(&url) && profile.download_via_proxy.is_none() {
                return Err(fail(CHOOSE));
            }
            let raw_path = paths.profile_raw_path(id);
            let old_raw = tokio::task::spawn_blocking(move || std::fs::read_to_string(raw_path))
                .await
                .map_err(|_| fail("缺少原配置。"))?
                .map_err(|_| fail("缺少原配置。"))?;
            let fetched = subscription::fetch_profile(&url, proxy?.as_deref()).await?;
            let pid = id.to_owned();
            let kind = profile.source_kind;
            let skip = profile.skip_unsupported;
            let removed_chains = crate::chain::removed_names(&paths, id)?;
            let can_fast_path = profile.source_checked && profile.migration_notice.is_none();
            let mut result = tokio::task::spawn_blocking(move || {
                if singbox_compiler::detect_source_kind(&fetched.body)? != kind {
                    return Err(fail(
                        "订阅格式已变化，请作为新配置导入并核对。",
                    ));
                }
                let raw = imports::clean(fetched.body, kind, skip)?;
                // I57: Deterministic no-op fast path — skip 3x compilation,
                // preflight subprocess and multi-MiB undo I/O when unchanged.
                if can_fast_path && raw == old_raw {
                    return Ok(Prepared::Noop {
                        info: fetched.userinfo,
                        old_raw,
                    });
                }
                // Check service routing node identity & secrets before accepting refresh (T05, T14).
                let service_renamed_tags = if !service_bindings.is_empty() {
                    let refs: Vec<(core_model::ServiceRouteId, &core_model::NodeRef)> =
                        service_bindings.iter().map(|(s, n)| (*s, n)).collect();
                    match singbox_compiler::service_routing::classify_source_update(
                        &pid, &old_raw, &raw, kind, kind, &overrides, &refs,
                    ) {
                        singbox_compiler::service_routing::SourceUpdateClassification::Safe {
                            renamed_tags,
                        } => renamed_tags,
                        singbox_compiler::service_routing::SourceUpdateClassification::Breaking {
                            affected,
                            reasons,
                        } => {
                            let names = affected
                                .iter()
                                .map(|s| s.display_name())
                                .collect::<Vec<_>>()
                                .join("、");
                            return Err(fail(&format!(
                                "更新待核对，影响 {names}：{}",
                                reasons.join("；")
                            ))
                            .with_code("identity_changed"));
                        }
                    }
                } else {
                    std::collections::BTreeMap::new()
                };
                let old = singbox_compiler::compile_profile(
                    &pid, &old_raw, kind, &overrides, &settings, None, None,
                )?;
                let output = singbox_compiler::compile_profile(
                    &pid,
                    &raw,
                    kind,
                    &overrides,
                    &settings,
                    None,
                    Some(&old.compiled_json),
                )?;
                check_released_names(&old.compiled_json, &output.compiled_json, &settings, &pid, &removed_chains)?;
                let mut scoped = settings;
                scoped.chain_proxies = scoped.effective_in_place_chains(&pid);
                check_compiled_change(&old, &output, &scoped)?;
                let old = old.compiled_json;
                Ok(Prepared::Changed {
                    candidate: Box::new(Candidate {
                        pins: Default::default(),
                        output,
                        raw,
                        source_version: singbox_compiler::service_routing::source_content_sha256(
                            &old_raw,
                        ),
                        old,
                        info: fetched.userinfo,
                        service_renamed_tags,
                    }),
                    old_raw,
                })
            })
            .await
            .map_err(|_| fail("订阅编译失败。"))??;
            // Never probe inactive sources. Bind network evidence to the candidate
            // before acquiring the writer lock and rechecking the route epoch.
            if was_active
                && let Prepared::Changed { candidate, .. } = &mut result
                && candidate.old != candidate.output.compiled_json
            {
                candidate.pins =
                    pinning::Verified::prepare(&candidate.output.compiled_json).await?;
            }
            Ok((url, result))
        }
        .await;

        // I60: Query loopback Clash API *before* acquiring op_lock so a slow or
        // wedged kernel cannot stall stop_kernel / panic_reset. Post-lock stamp
        // verification rejects any concurrent selector/route switch.
        let (runtime, live_groups) =
            if was_running && matches!(&prepared, Ok((_, Prepared::Changed { .. }))) {
                // A raw edit can be saved without a reload. Compare against the
                // serving kernel's membership, not the newer, unapplied source.
                let (path, client) = {
                    let g = self.data.read().await;
                    let path = g
                        .active_kernel
                        .as_ref()
                        .filter(|k| k.profile_id == id)
                        .map(|k| k.config_path.clone())
                        .unwrap_or_else(|| paths.run_dir.join(format!("{id}.tun.json")));
                    (path, g.proxy_client().ok())
                };
                let runtime = tokio::task::spawn_blocking(move || {
                    vault::load_json_or_default::<Value>(&path)
                        .ok()
                        .filter(|doc| {
                            doc["outbounds"]
                                .as_array()
                                .is_some_and(|obs| !obs.is_empty())
                        })
                });
                // Presentation hides the selection inside automatic groups.
                let groups = match client {
                    Some(client) => client.get_proxies().await.ok(),
                    None => None,
                };
                (runtime.await.ok().flatten(), groups)
            } else {
                (None, None)
            };

        let op = self.op_lock.clone().lock_owned().await;
        let (active, tun, bin) = {
            let g = self.data.read().await;
            if stamp(&g, id)? != version {
                return Err(fail(CHANGED));
            }
            if matches!(
                g.snapshot.tun,
                TunState::Installing
                    | TunState::ResidualDetected { .. }
                    | TunState::Active {
                        profile_id: None,
                        ..
                    }
            ) {
                return Err(fail("无法确认当前 TUN 的归属。"));
            }
            let tun =
                matches!(&g.snapshot.tun, TunState::Active { profile_id: Some(pid), .. } if pid == id);
            let active = g.active_kernel.as_ref().is_some_and(|k| k.profile_id == id);
            let bin = g
                .state
                .kernels
                .iter()
                .find(|k| Some(&k.id) == g.state.active_kernel_id.as_ref())
                .map(|k| PathBuf::from(&k.path));
            (active, tun, bin)
        };
        let (url, prepared_item) = match prepared {
            Ok(v) => v,
            Err(e) => {
                if scheduled || e.message == CHOOSE {
                    let mut g = self.data.write().await;
                    let _ = g.edit_profile(id, |p| record_failure(p, &e.message));
                    self.publish_locked(&mut g);
                }
                return Err(e);
            }
        };
        let old_raw_ref = match &prepared_item {
            Prepared::Noop { old_raw, .. } | Prepared::Changed { old_raw, .. } => old_raw.as_str(),
        };
        let raw_path_check = paths.profile_raw_path(id);
        let disk_raw = tokio::task::spawn_blocking(move || std::fs::read_to_string(raw_path_check))
            .await
            .ok()
            .and_then(Result::ok);
        if sync_backup::load_secret(&paths.root, &account)?.as_ref() != Some(&url)
            || disk_raw.as_deref() != Some(old_raw_ref)
        {
            return Err(fail(CHANGED));
        }

        // Fast-path commit for identical subscription body (I57).
        if let Prepared::Noop { info, .. } = prepared_item {
            if confirmation.is_some() {
                return Err(fail(CHANGED));
            }
            let mut g = self.data.write().await;
            let count = g
                .edit_profile(id, |p| {
                    p.last_updated_at = Some(Utc::now());
                    if info.is_some() {
                        p.subscription_userinfo = info;
                    }
                    p.refresh_paused = false;
                    p.refresh_failures = 0;
                    p.retry_after = None;
                    if p.refresh_notice.as_deref() != Some("tun_rebuild") {
                        p.refresh_notice = None;
                    }
                })?
                .proxy_count;
            self.publish_locked(&mut g);
            return Ok(RefreshOutcome::Noop(count));
        }

        let Prepared::Changed { candidate, old_raw } = prepared_item else {
            unreachable!()
        };
        let candidate = *candidate;
        let changed = candidate.old != candidate.output.compiled_json;
        if scheduled && active && self.data.read().await.service_routing.has_active_bindings() {
            // A scheduled source refresh cannot authorize a process-wide restart.
            let mut data = self.data.write().await;
            data.edit_profile(id, |p| {
                p.refresh_paused = true;
                p.refresh_notice = Some("当前有服务路由策略，更新将中断连接，请手动确认刷新。".into());
            })?;
            self.publish_locked(&mut data);
            return Err(fail("服务路由正在使用，已暂停自动重载。"));
        }
        let mut confirmed = false;
        let excluded = candidate.pins.failed_tags(&candidate.output.compiled_json);
        if (active || tun)
            && (changed || !excluded.is_empty())
            && ((!excluded.is_empty() && live_groups.is_none())
                || runtime.as_ref().is_none_or(|serving| {
                    !selections_known(
                        serving,
                        &candidate.output.compiled_json,
                        live_groups.as_ref(),
                        &excluded,
                    )
                }))
        {
            let reason = "无法确认当前选中的节点，已保留原配置，请稍后重试。";
            if scheduled {
                let mut g = self.data.write().await;
                g.edit_profile(id, |p| record_failure(p, reason))?;
                self.publish_locked(&mut g);
            }
            return Err(fail(reason));
        }
        if changed
            && (active || tun)
            && let (Some(serving), Some(mut groups)) = (runtime, live_groups)
        {
            let count = disappeared(
                &serving,
                &candidate.output.compiled_json,
                &groups,
                &excluded,
            );
            if count > 0 {
                let mut hash = Sha256::new();
                groups.groups.sort_unstable_by(|a, b| a.name.cmp(&b.name));
                hash.update(version);
                hash.update(serde_json::to_vec(&excluded).map_err(|_| fail(CHANGED))?);
                hash.update(Sha256::digest(url.as_bytes()));
                hash.update(Sha256::digest(old_raw.as_bytes()));
                hash.update(candidate.output.sha256.as_bytes());
                hash.update(serde_json::to_vec(&groups.groups).map_err(|_| fail(CHANGED))?);
                let ticket = hex::encode(hash.finalize());
                if confirmation.as_deref() != Some(&ticket) {
                    let reason = format!(
                        "Selection changed · {count} · {} → {}",
                        source::proxy_count(&serving),
                        source::proxy_count(&candidate.output.compiled_json)
                            .saturating_sub(excluded.len())
                    );
                    if scheduled {
                        let mut g = self.data.write().await;
                        g.edit_profile(id, |p| {
                            p.refresh_paused = true;
                            p.refresh_notice = Some(reason.clone())
                        })?;
                        self.publish_locked(&mut g);
                    }
                    return Err(fail(&reason).with_detail(ticket));
                }
                confirmed = true;
            }
        }
        if (confirmation.is_some() && !confirmed)
            || stamp(&*self.data.read().await, id)? != version
        {
            return Err(fail(CHANGED));
        }
        // Finish (or compensate) even if a renderer closes halfway through.
        let orch = self.clone();
        let pid = id.to_string();
        let output = tokio::spawn(async move {
            let _op = op;
            let result = orch
                .commit_refresh(
                    &pid,
                    &paths,
                    candidate,
                    changed && active,
                    changed && tun,
                    bin,
                )
                .await;
            if let Err(err) = &result
                && (scheduled || err.message == RECOVERY)
            {
                let mut g = orch.data.write().await;
                if err.message == RECOVERY {
                    for p in &mut g.state.profiles {
                        p.refresh_paused = true;
                        p.refresh_notice = Some(RECOVERY.into());
                    }
                } else {
                    let _ = g.edit_profile(&pid, |p| {
                        record_failure(p, "订阅核对或启用失败。")
                    });
                }
                orch.publish_locked(&mut g);
            }
            result
        })
        .await
        .map_err(|_| fail(RECOVERY))??;
        Ok(RefreshOutcome::Compiled(Box::new(output)))
    }

    async fn check_stored(
        &self,
        id: &str,
        paths: &VaultPaths,
        candidate: &Candidate,
        tun: bool,
        bin: &Path,
    ) -> RouteResult<()> {
        let g = self.data.read().await;
        let mixed = g.proxy_port().unwrap_or(g.state.settings.mixed_port);
        let settings = g.state.settings.clone();
        let policy = g.exit.policy.clone();
        let v114 = kernels::supports_1_14_path(&g, bin);
        let mut rt = RuntimeInjection {
            mixed_port: mixed,
            allow_lan: settings.allow_lan,
            clash_api_addr: format!("127.0.0.1:{}", lifecycle::separate_api_port(mixed)?),
            clash_api_secret: generate_session_secret(),
            cache_file_path: Some(
                if tun {
                    paths.tun_cache_db()
                } else {
                    paths.cache_db.clone()
                }
                .to_string_lossy()
                .into_owned(),
            ),
            enable_tun: tun,
            lan_dns: None,
            tun_stack: settings.tun_stack.clone(),
            routing_mode: g.snapshot.routing_mode,
        };
        let kind = g.profile(id)?.source_kind;
        let overrides = g.state.overrides.clone();
        drop(g);
        let secret = rt.clash_api_secret.clone();
        let raw = candidate.raw.clone();
        let pid = id.to_owned();
        let output = tokio::task::spawn_blocking(move || {
            rt.lan_dns = v114.then(|| lan_dns::resolver(tun));
            singbox_compiler::compile_profile(
                &pid,
                &raw,
                kind,
                &overrides,
                &settings,
                Some(&rt),
                None,
            )
        })
        .await
        .map_err(|_| fail("运行配置编译失败。"))??;
        let output = managed_rules::resolve(paths, id, output, None)?;
        let output = pinning::offline_check(output)?;
        let mut plan = exit_protection::Plan::prepare(&output.compiled_json, policy, tun);
        let temp =
            tempfile::tempdir_in(&paths.run_dir).map_err(|_| fail("无法准备配置预检。"))?;
        if tun {
            plan.stage_live(temp.path(), &output.compiled_json, &secret)?
        }
        let staged = retention::stage(
            temp.path(),
            &output,
            retention::Sink::Inherit,
            Some(&mut plan),
            None, // Offline validation only. Discover the interface on activation.
            v114,
        )?;
        preflight_check_config(bin, staged.path())
            .await
            .map_err(|_| fail("内核拒绝了新配置，已保留原配置。"))
    }

    async fn commit_refresh(
        &self,
        id: &str,
        paths: &VaultPaths,
        candidate: Candidate,
        active: bool,
        tun: bool,
        bin: Option<PathBuf>,
    ) -> RouteResult<CompilationOutput> {
        if !active && let Some(bin) = bin.as_ref() {
            self.check_stored(id, paths, &candidate, tun, bin).await?
        }
        if tun && bin.is_none() {
            return Err(fail("TUN refresh requires a kernel for preflight"));
        }
        let previous = self.data.read().await.state.profiles.clone();
        let previous_routes = self.data.read().await.service_routing.store.clone();
        let epoch = self.data.read().await.eval_route;
        service_routing::check_stored_policy(paths, &previous_routes)?;
        vault::begin_refresh(paths, id, Some(&candidate.source_version)).map_err(|err| {
            if err.code.as_deref() == Some("source_changed") {
                fail(CHANGED)
            } else {
                err
            }
        })?;
        let commit: RouteResult<()> = async {
            // switch_profile_locked performs runtime injection, rule resolution,
            // guard installation and preflight before touching runtime or LKG.
            if active {
                self.switch_profile_locked(id, None, Some((candidate.raw.clone(), candidate.pins)))
                    .await
                    .map_err(|err| {
                        // Pin reports contain only protocol, ordinal and a fixed diagnostic.
                        let mut e = if err.stage == FailureStage::KernelPreflight
                            && (err.message.starts_with("Hysteria2 #")
                                || err.message.starts_with("AnyTLS #"))
                        {
                            fail(&err.message)
                        } else {
                            fail("新配置预检或启用失败。")
                        };
                        e.rolled_back = err.rolled_back;
                        e
                    })?;
            }
            vault::write_bytes_atomic(&paths.profile_raw_path(id), candidate.raw.as_bytes())?;
            #[cfg(test)]
            if paths.root.join("fail-after-refresh-raw").exists() {
                return Err(fail("Injected storage failure"));
            }
            if !active && candidate.old != candidate.output.compiled_json {
                vault::write_bytes_atomic(
                    &paths.profile_compiled_path(id),
                    candidate.output.compiled_pretty.as_bytes(),
                )?;
            }
            let mut g = self.data.write().await;
            g.compile_cache.clear();
            g.edit_profile(id, |p| {
                p.last_updated_at = Some(Utc::now());
                p.source_checked = true;
                p.source_revision = imports::SOURCE_REVISION;
                p.requires_certificate_probe = pinning::required(&candidate.output.compiled_json);
                p.migration_notice = None;
                if !active && candidate.old != candidate.output.compiled_json {
                    p.last_compiled_hash = Some(candidate.output.sha256.clone())
                }
                if candidate.info.is_some() {
                    p.subscription_userinfo = candidate.info;
                }
                p.proxy_count = source::proxy_count(&candidate.output.compiled_json);
                p.rule_count = candidate.output.provenance.len();
                p.refresh_paused = false;
                p.refresh_failures = 0;
                p.retry_after = None;
                p.refresh_notice =
                    if tun || p.refresh_notice.as_deref() == Some("tun_rebuild") && !active {
                        Some("tun_rebuild".into())
                    } else {
                        None
                    };
            })?;
            service_routing::commit_safe_source_update_locked(
                &mut g,
                id,
                &candidate.raw,
                &candidate.service_renamed_tags,
            )?;
            vault::finish_refresh(paths)?;
            self.publish_locked(&mut g);
            Ok(())
        }
        .await;
        if let Err(mut e) = commit {
            let mut g = self.data.write().await;
            g.config_revision += 1;
            g.state.profiles = previous;
            g.service_routing.store = previous_routes;
            g.compile_cache.clear();
            let restart =
                active && !e.rolled_back && (g.eval_route != epoch || g.active_kernel.is_none());
            drop(g);
            vault::restore_refresh(paths).map_err(|_| fail(RECOVERY))?;
            if restart {
                self.start_profile_locked(id)
                    .await
                    .map_err(|_| fail(RECOVERY))?;
            }
            // Restart writes a new LKG with freshly allocated runtime ports.
            // Restore the exact committed bytes and hashes from before this transaction.
            if restart {
                vault::restore_refresh(paths).map_err(|_| fail(RECOVERY))?;
                let mut g = self.data.write().await;
                g.config_revision += 1;
                g.state.profiles = vault::load_json_or_default(&paths.profiles_index)
                    .map_err(|_| fail(RECOVERY))?;
                self.publish_locked(&mut g);
            }
            vault::finish_refresh(paths).map_err(|_| fail(RECOVERY))?;
            e.rolled_back = true;
            return Err(e);
        }
        self.reconcile_self_hosted_profile_change(id, &candidate.output.compiled_json)
            .await;
        Ok(candidate.output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check_change(old: &Value, new: &Value, settings: &AppSettings) -> RouteResult<()> {
        let empty = std::collections::BTreeMap::new();
        check_policy(old, new, &empty, &empty, settings, old["route"] == new["route"])
    }

    #[test]
    fn refresh_compares_original_global_and_tracks_only_active_auto_members() {
        let settings = AppSettings::default();
        let compile = |nodes: &[&str], explicit: bool| {
            let mut outs = vec![json!({"type":"urltest","tag":"Auto","outbounds":nodes})];
            outs.extend(nodes.iter().map(|tag| {
                json!({"type":"http","tag":tag,
                "server":"127.0.0.1","server_port":8080})
            }));
            let mut raw = json!({"outbounds":outs,"route":{"final":"Auto","rules":[]}});
            if explicit {
                raw["route"]["rules"] = json!([{"clash_mode":"global","outbound":"A"}]);
            }
            singbox_compiler::compile_profile(
                "p",
                &raw.to_string(),
                SourceKind::SingBoxJson,
                &[],
                &settings,
                None,
                None,
            )
            .unwrap()
        };
        let two = compile(&["A", "B"], false);
        let one = compile(&["A"], false);
        let changed = compile(&["A"], true);
        assert!(two.generated_global.is_some() && one.generated_global.is_none());
        check_compiled_change(&two, &one, &settings).unwrap();
        check_compiled_change(&one, &two, &settings).unwrap();
        assert!(check_compiled_change(&two, &changed, &settings).is_err());
        let auto = &two.compiled_json["outbounds"][0]["default"];
        let mut live: ProxiesSnapshot = serde_json::from_value(json!({"nodes":{}, "groups":[
            {"type":"Selector","name":"Auto","now":auto,"all":[auto,"A","B"]},
            {"type":"URLTest","name":auto,"now":"B","all":["A","B"]},
            {"type":"Selector","name":"GLOBAL","now":"Auto","all":["GLOBAL · Auto","Auto","A","B"]}
        ]}))
        .unwrap();
        let missing =
            |ps: &ProxiesSnapshot| disappeared(&two.compiled_json, &one.compiled_json, ps, &[]);
        let isolated = |ps: &ProxiesSnapshot| {
            disappeared(&two.compiled_json, &two.compiled_json, ps, &["B"])
        };
        assert!(selections_known(&two.compiled_json, &one.compiled_json, Some(&live), &[]));
        let mut partial = live.clone();
        partial.groups[1].now = None;
        assert!(!selections_known(
            &two.compiled_json,
            &one.compiled_json,
            Some(&partial),
            &[]
        ));
        partial.groups[0].now = Some("A".into());
        assert!(selections_known(
            &two.compiled_json,
            &one.compiled_json,
            Some(&partial),
            &[]
        ));
        assert_eq!(missing(&live), 1);
        assert_eq!(isolated(&live), 1);
        live.groups[0].now = Some("A".into());
        assert_eq!(isolated(&live), 0);
        assert_eq!(missing(&live), 0);
        live.groups[0].now = Some("B".into());
        assert_eq!(missing(&live), 1);
        live.groups[2].now = Some("B".into());
        assert_eq!(missing(&live), 2);
        live.groups[2].group_type = "Fallback".into();
        assert_eq!(missing(&live), 1);
    }

    #[test]
    fn a_missing_selection_cannot_authorize_fallback_to_direct() {
        let old = json!({"outbounds":[
            {"tag":"Manual","type":"selector","default":"D","outbounds":["D","A","B"]},
            {"type":"direct","tag":"D"},{"type":"http","tag":"A"},{"type":"http","tag":"B"}
        ],"route":{"final":"Manual"}});
        let mut new = old.clone();
        new["outbounds"][0]["outbounds"] = json!(["D", "A"]);
        new["outbounds"].as_array_mut().unwrap().pop();
        let mut live: ProxiesSnapshot =
            serde_json::from_value(json!({"nodes":{},"groups":[]})).unwrap();
        assert!(!selections_known(&old, &new, None, &[]));
        assert!(selections_known(&old, &old, None, &[]));
        assert!(!selections_known(&old, &new, Some(&live), &[]));
        live.groups.push(
            serde_json::from_value(json!({
                "name":"Manual","type":"Selector","all":["D","A","B"]
            }))
            .unwrap(),
        );
        for now in [None, Some(""), Some("unknown")] {
            live.groups[0].now = now.map(str::to_owned);
            assert!(!selections_known(&old, &new, Some(&live), &[]));
        }
        for (now, count) in [("B", 1), ("A", 0)] {
            live.groups[0].now = Some(now.into());
            assert!(selections_known(&old, &new, Some(&live), &[]));
            assert_eq!(disappeared(&old, &new, &live, &[]), count);
        }
    }

    #[test]
    fn isolation_of_a_live_selection_requires_confirmation() {
        let doc = json!({"outbounds":[{"tag":"group","type":"selector","outbounds":["a","b"]}]});
        let groups: ProxiesSnapshot = serde_json::from_value(json!({
            "groups":[{"name":"group","type":"Selector","now":"a","all":["a","b"]}],
            "nodes":{}
        })).unwrap();
        assert_eq!(disappeared(&doc, &doc, &groups, &["b"]), 0);
        assert_eq!(disappeared(&doc, &doc, &groups, &["a"]), 1);
    }

    #[test]
    fn refresh_never_retargets_a_direct_certificate_probe_or_drops_a_pin() {
        let settings = AppSettings::default();
        let old = json!({"outbounds":[{"tag":"a","type":"hysteria2","server":"example.org","server_port":443,"tls":{"enabled":true,"certificate":"nodalroute-cert-sha256:leaf:aa","server_name":"example.org"}}]});
        check_change(&old, &old, &settings).unwrap();
        for (pointer, value) in [
            ("/type", json!("anytls")),
            ("/server", json!("elsewhere.example.org")),
            ("/server_port", json!(444)),
            ("/tls/server_name", json!("other.example.org")),
            ("/tls/certificate", json!("nodalroute-cert-sha256:leaf:bb")),
            ("/tls/certificate", json!("nodalroute-cert-sha256:leaf-spki:aa")),
            ("/tls/certificate", Value::Null),
        ] {
            let mut new = old.clone();
            let node = &mut new["outbounds"][0];
            *node.pointer_mut(pointer).unwrap() = value;
            assert!(check_change(&old, &new, &settings).is_err());
            new["outbounds"][0]["tag"] = json!("renamed");
            new["outbounds"][0]["server_port"] = json!(444);
            assert!(check_change(&new, &old, &settings).is_err());
            assert!(check_change(&old, &new, &settings).is_err());
        }
    }

    #[test]
    fn refresh_cannot_introduce_a_direct_path_through_an_alias_or_default() {
        let settings = AppSettings::default();
        let old = json!({"outbounds":[
            {"tag":"AI","type":"selector","outbounds":["node"]},
            {"tag":"fallback","type":"selector","outbounds":["node","local"]},
            {"tag":"local","type":"direct"},
            {"tag":"node","type":"socks","server":"host","server_port":1080}
        ]});
        check_change(&old, &old, &settings).unwrap();
        for members in [json!(["node", "local"]), json!(["node", "fallback"])] {
            let mut new = old.clone();
            new["outbounds"][0]["outbounds"] = members;
            assert!(check_change(&old, &new, &settings).is_err());
        }
        let mut new = old.clone();
        new["outbounds"][1]["default"] = json!("local");
        assert!(check_change(&old, &new, &settings).is_err());
        let mut new = old.clone();
        new["outbounds"].as_array_mut().unwrap().swap(0, 2);
        assert!(check_change(&old, &new, &settings).is_err());
    }

    #[test]
    fn refresh_keeps_tls_pins_chain_and_explicit_routing() {
        let settings = AppSettings {
            chain_proxies: vec![core_model::ChainProxyRule {
                id: "test".into(),
                enabled: true,
                transit_tag: "relay".into(),
                landing_tag: "exit".into(),
            }],
            ..Default::default()
        };
        let old = json!({"route":{"final":"exit"},"outbounds":[
            {"tag":"exit","type":"trojan","server":"host","detour":"relay",
             "tls":{"enabled":true,"certificate_public_key_sha256":["test"]}},
            {"tag":"relay","type":"socks","server":"peer"}
        ]});
        check_change(&old, &old, &settings).unwrap();
        for (pointer, value) in [
            ("/outbounds/0/tls/enabled", json!(false)),
            ("/outbounds/0/tls/certificate_public_key_sha256", json!([])),
            ("/outbounds/0/detour", Value::Null),
            ("/outbounds/1/tag", json!("other")),
            ("/route/final", json!("relay")),
        ] {
            let mut new = old.clone();
            *new.pointer_mut(pointer).unwrap() = value;
            assert!(check_change(&old, &new, &settings).is_err(), "{pointer}");
        }
    }

    #[test]
    fn i55_unrelated_global_chain_allows_refresh_and_protocol_tls_floor_blocks_renamed_plaintext() {
        let settings = AppSettings {
            chain_proxies: vec![core_model::ChainProxyRule {
                id: "other-profile-chain".into(),
                enabled: true,
                transit_tag: "other-relay".into(),
                landing_tag: "other-exit".into(),
            }],
            ..Default::default()
        };
        let old = json!({"route":{"final":"Proxy"},"outbounds":[
            {"tag":"Proxy","type":"selector","outbounds":["vless-1","socks-1"]},
            {"tag":"vless-1","type":"vless","server":"1.1.1.1","server_port":443,"tls":{"enabled":true}},
            {"tag":"socks-1","type":"socks","server":"2.2.2.2","server_port":1080}
        ]});
        // Unrelated global chain rule must NOT brick refreshing this profile.
        check_change(&old, &old, &settings).unwrap();

        // Renaming and moving a VLESS node to a different port while stripping TLS
        // must still be rejected even though the profile also contains plaintext SOCKS.
        let downgraded = json!({"route":{"final":"Proxy"},"outbounds":[
            {"tag":"Proxy","type":"selector","outbounds":["vless-renamed","socks-1"]},
            {"tag":"vless-renamed","type":"vless","server":"1.1.1.1","server_port":8443},
            {"tag":"socks-1","type":"socks","server":"2.2.2.2","server_port":1080}
        ]});
        assert!(check_change(&old, &downgraded, &settings).is_err());
    }

    #[test]
    fn isolated_chain_allows_new_cdn_peer_on_same_host_and_blocks_broken_chain() {
        let mut settings = AppSettings {
            ai_core_stability: false,
            ..Default::default()
        };
        settings.sniff.enabled = false;
        settings.profile_chains.insert(
            "p1".into(),
            std::collections::BTreeMap::from([(
                "US-01".into(),
                core_model::profile::ScopedChain {
                    group: "Proxy".into(),
                    rule: Some(core_model::ChainProxyRule {
                        id: "chain-US-01".into(),
                        enabled: true,
                        landing_tag: "US-01".into(),
                        transit_tag: "HK-01".into(),
                    }),
                    isolated: true,
                },
            )]),
        );
        let old_raw = json!({"route":{"final":"Proxy"},"outbounds":[
            {"tag":"Proxy","type":"selector","outbounds":["HK-01","US-01"]},
            {"tag":"HK-01","type":"vless","server":"hk.example.com","server_port":443,"tls":{"enabled":true}},
            {"tag":"US-01","type":"vless","server":"cdn.example.com","server_port":443,"tls":{"enabled":true}}
        ]});
        let added_cdn_peer = json!({"route":{"final":"Proxy"},"outbounds":[
            {"tag":"Proxy","type":"selector","outbounds":["HK-01","US-01","US-02"]},
            {"tag":"HK-01","type":"vless","server":"hk.example.com","server_port":443,"tls":{"enabled":true}},
            {"tag":"US-01","type":"vless","server":"cdn.example.com","server_port":443,"tls":{"enabled":true}},
            {"tag":"US-02","type":"vless","server":"cdn.example.com","server_port":443,"tls":{"enabled":true}}
        ]});
        let old = singbox_compiler::compile_profile(
            "p1",
            &old_raw.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        let new = singbox_compiler::compile_profile(
            "p1",
            &added_cdn_peer.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            None,
            Some(&old.compiled_json),
        )
        .unwrap();
        let mut scoped = settings.clone();
        scoped.chain_proxies = scoped.effective_in_place_chains("p1");
        check_compiled_change(&old, &new, &scoped).unwrap();

        // The kernel persists selections by tag. A source node taking over the
        // clone's name must not inherit the user's selection.
        let mut squatting = old_raw.clone();
        squatting["outbounds"].as_array_mut().unwrap().push(json!(
            {"tag":"HK-01 → US-01","type":"vless","server":"other.example.com","server_port":443,"tls":{"enabled":true}}
        ));
        let squatted = singbox_compiler::compile_profile(
            "p1",
            &squatting.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            None,
            Some(&old.compiled_json),
        )
        .unwrap();
        assert_eq!(squatted.isolated_chain_tags["US-01"], "HK-01 → US-01 (2)");
        assert!(check_compiled_change(&old, &squatted, &scoped).is_err());
        // The reverse rename would silently drop the selection to the default.
        assert!(check_compiled_change(&squatted, &old, &scoped).is_err());

        // The same name stays reserved while the chain is only disabled.
        let mut disabled = settings.clone();
        let chain = disabled.profile_chains.get_mut("p1").unwrap().get_mut("US-01").unwrap();
        chain.rule.as_mut().unwrap().enabled = false;
        let reserved = |settings: &AppSettings, from: &Value, to: &Value| {
            check_released_names(from, to, settings, "p1", &Default::default()).is_ok()
        };
        assert!(!reserved(&disabled, &old_raw, &squatting));
        assert!(reserved(&disabled, &old_raw, &added_cdn_peer));
        assert!(reserved(&disabled, &squatting, &squatting));
        assert!(reserved(&settings, &old_raw, &squatting));
        // Nor once it was removed without a running kernel.
        let gone = AppSettings::default();
        let removed = |group: &str| [(group.to_string(), "HK-01 → US-01".to_string())].into();
        let mut joined = squatting.clone();
        joined["outbounds"][0]["outbounds"].as_array_mut().unwrap().push(json!("HK-01 → US-01"));
        assert!(check_released_names(&old_raw, &joined, &gone, "p1", &removed("Proxy")).is_err());
        // Joining the group later counts too. Other groups and names do not.
        assert!(check_released_names(&squatting, &joined, &gone, "p1", &removed("Proxy")).is_err());
        assert!(check_released_names(&old_raw, &squatting, &gone, "p1", &removed("Proxy")).is_ok());
        assert!(check_released_names(&old_raw, &joined, &gone, "p1", &removed("Other")).is_ok());
        assert!(check_released_names(&old_raw, &added_cdn_peer, &gone, "p1", &removed("Proxy")).is_ok());

        // Dropping the isolated clone from new must be rejected.
        let mut broken = new.clone();
        broken.isolated_chain_tags.clear();
        assert!(check_compiled_change(&old, &broken, &scoped).is_err());
    }
}
