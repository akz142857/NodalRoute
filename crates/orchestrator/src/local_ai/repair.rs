use super::*;
use core_model::{AppRouteAction, ConnectionRecord};
use probe::Baseline;
use tools::reference;

pub(super) fn journal(paths: &VaultPaths) -> PathBuf {
    paths.root.join("ai-recovery.json")
}
pub(crate) fn pending(paths: &VaultPaths) -> bool {
    journal(paths).try_exists().unwrap_or(true)
}
pub(super) fn doc(path: &Path) -> Result<Value> {
    vault::load_json_or_default::<Option<Value>>(path)
        .ok()
        .flatten()
        .ok_or("unreadable")
}
fn fingerprint(mut doc: Value) -> String {
    if let Some(api) = doc
        .pointer_mut("/experimental/clash_api")
        .and_then(Value::as_object_mut)
    {
        api.remove("external_controller");
        api.remove("secret");
    }
    digest(doc)
}
#[derive(Serialize, Deserialize)]
struct Record {
    profile: String,
    rule: Option<String>,
    old: String,
    new: String,
    old_config: String,
    new_config: String,
    #[serde(default)]
    manual_only: bool,
}
fn record(paths: &VaultPaths, r: &Record) -> Result<()> {
    if pending(paths) {
        return Err("recovery_pending");
    }
    vault::save_json_atomic(&journal(paths), r).map_err(|_| "storage")
}
pub(super) fn require_review(paths: &VaultPaths) {
    if let Ok(Some(mut r)) = vault::load_json_or_default::<Option<Record>>(&journal(paths)) {
        r.manual_only = true;
        let _ = vault::save_json_atomic(&journal(paths), &r);
    }
}
fn clear(paths: &VaultPaths) -> Result<()> {
    std::fs::remove_file(journal(paths)).map_err(|_| "recovery_pending")
}
/// Normalize disk-loaded settings identically to `Orchestrator::open_with_paths`
/// so upgraded or pin-synced vaults never spuriously fail digest checks.
fn load_normalized_settings(
    paths: &VaultPaths,
    mem: &AppSettings,
) -> Result<AppSettings> {
    let mut disk: AppSettings =
        vault::load_json_or_default(&paths.settings_file).map_err(|_| "storage")?;
    disk.link_monitor_enabled
        .get_or_insert(disk.auto_eval_interval_mins > 0);
    disk.local_trusted_cert_pins = mem.local_trusted_cert_pins.clone();
    Ok(disk)
}

// No previous controller survives a process restart with provable ownership.
// Restore only our exact settings image. Never blindly replay selector PUTs.
pub(crate) fn reconcile(d: &mut OrchestratorData) -> Result<()> {
    if !pending(&d.paths) {
        return Ok(());
    }
    let r = vault::load_json_or_default::<Option<Record>>(&journal(&d.paths))
        .ok()
        .flatten()
        .ok_or("recovery_pending")?;
    if r.manual_only {
        return Err("inspect_recovery");
    }
    let rule = r.rule.ok_or("inspect_selection")?;
    if !matches!(d.snapshot.tun, TunState::Disabled)
        || chain::recovery_profile(&d.paths).ok() != Some(None)
    {
        return Err("recovery_pending");
    }
    let disk = load_normalized_settings(&d.paths, &d.state.settings)?;
    if digest(&disk) == r.old {
        return clear(&d.paths);
    }
    if digest(&disk) != r.new || digest(&d.state.settings) != r.new {
        return Err("stale");
    }
    restore_setting(d, &rule, &r.new, &r.old)?;
    clear(&d.paths)
}
fn restore_setting(d: &mut OrchestratorData, rule: &str, new: &str, old: &str) -> Result<()> {
    let disk = load_normalized_settings(&d.paths, &d.state.settings)?;
    if digest(&disk) != new || digest(&d.state.settings) != new {
        return Err("stale");
    }
    let mut restored = disk;
    let r = restored
        .app_route_rules
        .iter_mut()
        .find(|r| r.id == rule)
        .ok_or("stale")?;
    r.action = AppRouteAction::Direct;
    if digest(&restored) != old {
        return Err("stale");
    }
    d.edit_settings(move |s| *s = restored)
        .map_err(|_| "storage")?;
    let disk = load_normalized_settings(&d.paths, &d.state.settings)?;
    if digest(&disk) != old {
        return Err("storage");
    }
    Ok(())
}
#[cfg(all(test, target_os = "macos"))]
tokio::task_local! {pub(super) static FIXTURE_PF: bool;}
#[cfg(target_os = "macos")]
fn protected() -> bool {
    #[cfg(test)]
    if let Ok(value) = FIXTURE_PF.try_with(|v| *v) {
        return value;
    }
    tun_provider::kill_switch::installed()
}
// UI snapshots can lag a change made by another proxy app. Read the OS
// under op_lock immediately before mutation and after each verification.
async fn verify_proxy_owner(app: &Orchestrator) -> Result<()> {
    let (path, active) = {
        let d = app.data.read().await;
        (
            d.paths.recovery_ledger.clone(),
            matches!(d.snapshot.system_proxy, SystemProxyState::Active { .. }),
        )
    };
    let backend = app.proxy_backend.clone();
    tokio::task::spawn_blocking(move || match macos_net::ledger::load_ledger(&path) {
        Ok(None) if !active => Ok(()),
        Ok(Some(l))
            if active
                && backend
                    .list_services()
                    .is_ok_and(|v| macos_net::doctor::owned(&l, &v)) =>
        {
            Ok(())
        }
        _ => Err("proxy_conflict"),
    })
    .await
    .map_err(|_| "proxy_conflict")?
}

fn guarded(d: &OrchestratorData) -> Result<()> {
    #[cfg(target_os = "macos")]
    if protected() {
        return Err("kill_switch");
    }
    if d.exit.uncertain
        || d.exit.tun_unverified
        || d.exit.lease.is_some()
        || d.state.settings.ai_guard.auto_switch
    {
        return Err("protection_or_automation");
    }
    if !matches!(d.snapshot.tun, TunState::Disabled) {
        return Err("tun_unsupported");
    }
    if !matches!(
        d.snapshot.system_proxy,
        SystemProxyState::Disabled | SystemProxyState::Active { .. }
    ) {
        return Err("proxy_conflict");
    }
    let ledger = d
        .paths
        .recovery_ledger
        .try_exists()
        .map_err(|_| "recovery_pending")?;
    if ledger != matches!(d.snapshot.system_proxy, SystemProxyState::Active { .. }) {
        return Err("recovery_pending");
    }
    if !d.snapshot.kernel_ready || d.active_kernel.is_none() {
        return Err("kernel_required");
    }
    if d.snapshot.routing_mode != RoutingMode::Rule {
        return Err("rule_mode_required");
    }
    if chain::recovery_profile(&d.paths).ok() != Some(None) {
        return Err("recovery_pending");
    }
    Ok(())
}
pub(super) fn eligible(d: &OrchestratorData, action: &str) -> Result<()> {
    if pending(&d.paths) {
        return Err("recovery_pending");
    }
    guarded(d)?;
    if action == "set_app_proxy" {
        if d.state
            .overrides
            .iter()
            .any(|o| o.enabled && o.kind == OverrideKind::JsScript)
        {
            return Err("script_override");
        }
        if !d
            .state
            .settings
            .app_route_rules
            .iter()
            .any(|r| r.enabled && r.action == AppRouteAction::Direct && specific(&r.process_name))
        {
            return Err("no_specific_direct_rule");
        }
        if d.exit.policy.mode != exit_protection::Mode::Notify {
            return Err("protected_reload");
        }
    }
    Ok(())
}
fn specific(p: &str) -> bool {
    let lower = p.to_ascii_lowercase();
    let stem = lower.trim_end_matches(".exe");
    !stem.is_empty()
        && p.len() <= 128
        && p.trim() == p
        && p.chars().all(|c| c.is_alphanumeric() || " -_.".contains(c))
        && ![
            "nc",
            "ncat",
            "netcat",
            "socat",
            "node64",
            "rubyw",
            "dash",
            "ksh",
            "csh",
            "ssh-agent",
            "pythonw",
            "sh",
            "bash",
            "fish",
            "zsh",
            "cmd",
            "pwsh",
            "powershell",
            "java",
            "javaw",
            "node",
            "nodejs",
            "ruby",
            "perl",
            "php",
            "bun",
            "deno",
            "curl",
            "wget",
            "osascript",
            "env",
            "ssh",
            "wscript",
            "cscript",
            "electron",
            "sing-box",
            "nodalroute",
            "nodalroute-desktop",
            "system",
            "svchost",
            "rundll32",
            "dotnet",
            "lua",
        ]
        .contains(&stem)
        && !stem.starts_with("python")
}
pub(super) async fn owns(api: &ClashApiClient, group: &str, node: &str) -> bool {
    api.current_mode()
        .await
        .is_ok_and(|m| m.eq_ignore_ascii_case("rule"))
        && api.get_proxies().await.is_ok_and(|p| {
            p.groups
                .iter()
                .any(|g| g.is_selector() && g.name == group && g.now.as_deref() == Some(node))
        })
}

pub(crate) struct AppReload {
    rule: String,
    process: String,
    profile: String,
    before: String,
    after: String,
    old: String,
    new: String,
    epoch: u64,
    revision: u64,
    controller: String,
    group: String,
    node: String,
}
impl AppReload {
    pub(crate) fn stage(&self, s: &mut AppSettings) -> RouteResult<()> {
        if digest(&*s) != self.old {
            return Err(chain::stale());
        }
        let r = s
            .app_route_rules
            .iter_mut()
            .find(|r| r.id == self.rule)
            .ok_or_else(chain::stale)?;
        r.action = AppRouteAction::Proxy;
        if digest(s) != self.new {
            return Err(chain::stale());
        }
        Ok(())
    }
    pub(crate) async fn commit(&self, app: &Orchestrator, path: &Path) -> RouteResult<()> {
        verify_proxy_owner(app).await.map_err(|_| chain::stale())?;
        let api = app.active_api_client().await?;
        if !owns(&api, &self.group, &self.node).await {
            return Err(chain::stale());
        }
        let mut d = app.data.write().await;
        eligible(&d, "set_app_proxy").map_err(|_| chain::stale())?;
        let k = d.active_kernel.as_ref().ok_or_else(chain::stale)?;
        if k.profile_id != self.profile
            || k.api_client.controller_id() != self.controller
            || d.eval_route != self.epoch
            || d.config_revision != self.revision
            || fingerprint(doc(&k.config_path).map_err(|_| chain::stale())?) != self.before
            || fingerprint(doc(path).map_err(|_| chain::stale())?) != self.after
            || digest(
                load_normalized_settings(&d.paths, &d.state.settings)
                    .map_err(|_| chain::stale())?,
            ) != self.old
        {
            return Err(chain::stale());
        }
        let mut next = d.state.settings.clone();
        self.stage(&mut next)?;
        record(
            &d.paths,
            &Record {
                profile: self.profile.clone(),
                rule: Some(self.rule.clone()),
                old: self.old.clone(),
                new: self.new.clone(),
                old_config: self.before.clone(),
                new_config: self.after.clone(),
                manual_only: false,
            },
        )
        .map_err(|_| chain::stale())?;
        d.edit_settings(|s| *s = next)?;
        #[cfg(test)]
        if d.paths.root.join("simulate-reload-failure").exists() {
            return Err(chain::stale());
        }
        Ok(())
    }
}
enum Change {
    Node { next: String, shared: Vec<String> },
    App(Box<AppReload>),
}
pub(super) struct Plan {
    owner: String,
    baseline: Baseline,
    profile: String,
    before: String,
    change: Change,
}
impl Plan {
    pub(super) fn summary(&self) -> Value {
        let b = &self.baseline;
        let mut v = json!({"expected_revision":b.rev,"target":b.target,"control":b.control,"before":b.outcome,"expires_in":120,"failure":"rollback_if_owned"});
        match &self.change {
            Change::Node { next, shared } => {
                v["action"] = json!("select_node");
                v["from"] = json!(reference(&b.rev, "out", &b.node));
                v["to"] = json!(reference(&b.rev, "out", next));
                v["shared"] = json!(shared);
            }
            Change::App(r) => {
                v["action"] = json!("set_app_proxy");
                v["rule_ref"] = json!(reference(&b.rev, "rule", &r.rule));
                v["from"] = json!("direct");
                v["to"] = json!("proxy");
            }
        }
        v
    }
    pub(super) fn diff(&self) -> Value {
        let b = &self.baseline;
        match &self.change {
            Change::Node { next, .. } => json!({"scope":b.group,"from":b.node,"to":next}),
            Change::App(r) => json!({"scope":r.process,"from":"Direct","to":b.group}),
        }
    }
}
fn process_match(c: &ConnectionRecord, p: &str) -> bool {
    c.process
        .as_deref()
        .and_then(|s| s.rsplit(['/', '\\']).next())
        .is_some_and(|n| n.eq_ignore_ascii_case(p))
}
fn recent(c: &ConnectionRecord, since: chrono::DateTime<Utc>) -> bool {
    chrono::DateTime::parse_from_rfc3339(&c.start).is_ok_and(|t| t >= since && t <= Utc::now())
}
// The desktop can enrich process metadata even when the kernel missed
// the rule. Never count a coincidental default exit as proof of a fix.
fn matched_rule(c: &ConnectionRecord, process: &str, outbound: &str) -> bool {
    c.rule == format!("process_name={process} => route({outbound})")
}
pub(super) fn direct_rule(c: &ConnectionRecord, process: &str) -> bool {
    process_match(c, process) && c.chains == ["direct"] && matched_rule(c, process, "direct")
}
fn observed_direct(
    rows: &[ConnectionRecord],
    p: &str,
    b: &Baseline,
    since: chrono::DateTime<Utc>,
) -> bool {
    let mut found = false;
    for c in rows.iter().filter(|c| {
        process_match(c, p)
            && c.host == b.target
            && c.network == "tcp"
            && c.destination_port == "443"
            && recent(c, since)
    }) {
        if !direct_rule(c, p) {
            return false;
        }
        found = true;
    }
    found
}
fn candidate(mut doc: Value, p: &str, b: &Baseline) -> Result<Value> {
    if pinning::required(&doc)
        || probe::safe_target(&doc, &b.target, Some(p)).as_deref() != Some("direct")
    {
        return Err("shadowed");
    }
    let primary = doc["outbounds"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|o| matches!(o["type"].as_str(), Some("selector" | "urltest")))
        })
        .and_then(|v| v["tag"].as_str());
    if primary != Some(&b.group) || primary == Some("direct") {
        return Err("different_paths");
    }
    let mut n = 0;
    for rule in doc["route"]["rules"]
        .as_array_mut()
        .ok_or("unknown_route")?
    {
        if rule["process_name"] == json!([p])
            && rule["outbound"] == "direct"
            && rule["action"] == "route"
        {
            rule["outbound"] = json!(b.group);
            n += 1;
        }
    }
    if n != 1 || probe::safe_target(&doc, &b.target, Some(p)).as_deref() != Some(&b.group) {
        return Err("shadowed");
    }
    Ok(doc)
}

impl Access {
    // Compile from the source, not just the runtime JSON. A stale subscription
    // or an override that changes anything else invalidates the proposed diff.
    async fn preflight(
        &self,
        profile: &str,
        settings: &AppSettings,
        expected: &Value,
        bin: &Path,
    ) -> Result<()> {
        let (kind, layers, policy, v114) = {
            let d = self.0.orch.data.read().await;
            eligible(&d, "set_app_proxy")?;
            (
                d.profile(profile).map_err(|_| "stale")?.source_kind,
                d.state.overrides.clone(),
                d.exit.policy.clone(),
                kernels::supports_1_14_path(&d, bin),
            )
        };
        let paths = self.0.paths.clone();
        let settings = settings.clone();
        let profile = profile.to_string();
        let compiled = tokio::task::spawn_blocking(move || {
            let raw = std::fs::read_to_string(paths.profile_raw_path(&profile))
                .map_err(|_| "unreadable")?;
            let inj = RuntimeInjection {
                mixed_port: settings.mixed_port,
                allow_lan: settings.allow_lan,
                clash_api_addr: format!(
                    "127.0.0.1:{}",
                    lifecycle::separate_api_port(settings.mixed_port).map_err(|_| "busy")?
                ),
                clash_api_secret: generate_session_secret(),
                cache_file_path: Some(paths.cache_db.to_string_lossy().to_string()),
                enable_tun: false,
                lan_dns: v114.then(|| lan_dns::resolver(false)),
                tun_stack: settings.tun_stack.clone(),
                routing_mode: RoutingMode::Rule,
            };
            let compiled = singbox_compiler::compile_profile(
                &profile,
                &raw,
                kind,
                &layers,
                &settings,
                Some(&inj),
                None,
            )
            .map_err(|_| "compile_failed")?;
            let compiled = managed_rules::resolve(&paths, &profile, compiled, None)
                .map_err(|_| "rule_version_changed")?;
            if pinning::required(&compiled.compiled_json) {
                return Err("pin_verification_required");
            }
            Ok(compiled)
        })
        .await
        .map_err(|_| "compile_failed")??;
        let egress = self.0.orch.user_egress(&compiled.compiled_json).await;
        let mut plan = exit_protection::Plan::prepare(&compiled.compiled_json, policy, false);
        let tmp = retention::stage(
            &self.0.paths.run_dir,
            &compiled,
            retention::Sink::UserKernel,
            Some(&mut plan),
            egress.as_ref(),
            v114 && kind == SourceKind::ClashYaml,
        )
        .map_err(|_| "storage")?;
        if fingerprint(doc(tmp.path())?) != fingerprint(expected.clone()) {
            return Err("unexpected_diff");
        }
        preflight_check_config(bin, tmp.path())
            .await
            .map_err(|_| "preflight_failed")
    }

    async fn app_rows(&self, api: &ClashApiClient) -> Result<Vec<ConnectionRecord>> {
        #[cfg(test)]
        if let Some(rows) = self.0.fixture_connections.lock().await.as_ref() {
            return Ok(rows.clone());
        }
        let mut rows = api
            .get_connections()
            .await
            .map_err(|_| "process_unavailable")?;
        self.0
            .orch
            .enrich_connections_processes(&mut rows, false)
            .await;
        Ok(rows.connections)
    }

    pub(super) async fn prepare(&self, owner: &str, args: &Value, b: Baseline) -> Result<Plan> {
        let app = &self.0.orch;
        let action = args["action"].as_str().ok_or("bad_request")?;
        let (profile, doc, api, bin, settings, epoch, version, since) = {
            let d = app.data.read().await;
            eligible(&d, action)?;
            if b.rev != self.revision(&d, owner) || b.measured.elapsed() > Duration::from_secs(120)
            {
                return Err("stale");
            }
            let k = d.active_kernel.as_ref().ok_or("offline")?;
            (
                k.profile_id.clone(),
                doc(&k.config_path)?,
                k.api_client.clone(),
                k.binary_path.clone(),
                d.state.settings.clone(),
                d.eval_route,
                d.config_revision,
                d.route_changed_at,
            )
        };
        if !owns(&api, &b.group, &b.node).await {
            return Err("stale");
        }
        let before = fingerprint(doc.clone());
        let change = if action == "select_node" {
            if !probe::repairable(b.outcome)
                || args["group_ref"] != reference(&b.rev, "out", &b.group)
                || !args["rule_ref"].is_null()
            {
                return Err("missing_failure");
            }
            let p = app.get_proxies().await.map_err(|_| "offline")?;
            let group = p
                .groups
                .iter()
                .find(|g| g.name == b.group && g.is_selector())
                .ok_or("not_selectable")?;
            let next = group
                .all
                .iter()
                .find(|n| args["node_ref"] == reference(&b.rev, "out", n))
                .ok_or("invalid_node")?;
            if [&b.group, &b.node, next].iter().any(|name| {
                name.len() > 160
                    || name.chars().any(|c| {
                        c.is_control()
                            || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
                    })
            }) {
                return Err("unsafe_label");
            }
            if matches!(next.to_lowercase().as_str(), "direct" | "block" | "reject")
                || next == &b.node
                || !probe::leaf(&doc, next)
                || p.nodes.get(next).is_some_and(|n| n.alive == Some(false))
            {
                return Err("invalid_node");
            }
            let shared = probe::HOSTS
                .iter()
                .filter(|h| probe::safe_target(&doc, h, None).as_deref() == Some(&b.group))
                .map(|h| h.to_string())
                .collect();
            Change::Node {
                next: next.clone(),
                shared,
            }
        } else {
            if !probe::good(b.outcome)
                || !args["group_ref"].is_null()
                || !args["node_ref"].is_null()
            {
                return Err("healthy_proxy_required");
            }
            let r = settings
                .app_route_rules
                .iter()
                .find(|r| args["rule_ref"] == reference(&b.rev, "rule", &r.id))
                .ok_or("invalid_rule")?;
            if !r.enabled
                || r.action != AppRouteAction::Direct
                || !specific(&r.process_name)
                || settings
                    .app_route_rules
                    .iter()
                    .filter(|o| {
                        o.id == r.id || o.process_name.eq_ignore_ascii_case(&r.process_name)
                    })
                    .count()
                    != 1
            {
                return Err("invalid_rule");
            }
            let rows = self.app_rows(&api).await?;
            if !observed_direct(
                &rows,
                &r.process_name,
                &b,
                since.max(Utc::now() - chrono::Duration::minutes(5)),
            ) {
                return Err("direct_observation_required");
            }
            let proposed = candidate(doc, &r.process_name, &b)?;
            let mut next = settings.clone();
            next.app_route_rules
                .iter_mut()
                .find(|x| x.id == r.id)
                .unwrap()
                .action = AppRouteAction::Proxy;
            self.preflight(&profile, &next, &proposed, &bin).await?;
            Change::App(Box::new(AppReload {
                rule: r.id.clone(),
                process: r.process_name.clone(),
                profile: profile.clone(),
                before: before.clone(),
                after: fingerprint(proposed),
                old: digest(&settings),
                new: digest(&next),
                epoch,
                revision: version,
                controller: api.controller_id().into(),
                group: b.group.clone(),
                node: b.node.clone(),
            }))
        };
        if self.rev(owner).await != b.rev {
            return Err("stale");
        }
        Ok(Plan {
            owner: owner.into(),
            baseline: b,
            profile,
            before,
            change,
        })
    }

    async fn verify_application(
        &self,
        api: &ClashApiClient,
        p: &str,
        b: &Baseline,
        rev: &str,
        owner: &str,
    ) -> Result<()> {
        let since = Utc::now();
        let mut positive = None;
        let deadline = Instant::now() + Duration::from_secs(45);
        while Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if self.rev(owner).await != rev {
                return Err("stale");
            }
            let Ok(batch) = self.app_rows(api).await else {
                continue;
            };
            if samples(&batch, since, p, b)? {
                positive.get_or_insert_with(Instant::now);
            }
            if positive.is_some_and(|t| t.elapsed() > Duration::from_secs(2)) {
                return Ok(());
            }
        }
        Err("new_connection_unverified")
    }
    async fn mark_route(&self) {
        let app = &self.0.orch;
        let mut d = app.data.write().await;
        app.invalidate_eval_route(&mut d);
        app.publish_locked(&mut d);
    }
    pub(super) async fn execute(&self, jid: &str, plan: Plan) -> Result<(&'static str, Value)> {
        let app = &self.0.orch;
        let paths = &self.0.paths;
        let b = &plan.baseline;
        let owner = &plan.owner;
        let _chain = app.chain_lock.try_lock().map_err(|_| "busy")?;
        let op = app.op_lock.lock().await;
        if !self.0.state.lock().await.authorized(owner) {
            return Err("unauthorized");
        }
        let api = {
            let d = app.data.read().await;
            eligible(
                &d,
                if matches!(plan.change, Change::Node { .. }) {
                    "select_node"
                } else {
                    "set_app_proxy"
                },
            )?;
            if self.revision(&d, owner) != b.rev || b.measured.elapsed() > Duration::from_secs(180)
            {
                return Err("stale");
            }
            let k = d.active_kernel.as_ref().ok_or("offline")?;
            if fingerprint(doc(&k.config_path)?) != plan.before {
                return Err("stale");
            }
            k.api_client.clone()
        };
        if !owns(&api, &b.group, &b.node).await {
            return Err("stale");
        }
        verify_proxy_owner(app).await?;
        let (selected, after) = match &plan.change {
            Change::Node { next, .. } => {
                let p = app.get_proxies().await.map_err(|_| "offline")?;
                if !p
                    .groups
                    .iter()
                    .any(|g| g.is_selector() && g.name == b.group && g.all.contains(next))
                    || p.nodes.get(next).is_some_and(|n| n.alive == Some(false))
                {
                    return Err("invalid_node");
                }
                {
                    let d = app.data.read().await;
                    eligible(&d, "select_node")?;
                    if self.revision(&d, owner) != b.rev {
                        return Err("stale");
                    }
                    record(
                        paths,
                        &Record {
                            profile: plan.profile.clone(),
                            rule: None,
                            old: digest((&b.group, &b.node)),
                            new: digest((&b.group, next)),
                            old_config: plan.before.clone(),
                            new_config: plan.before.clone(),
                            manual_only: true,
                        },
                    )?;
                }
                let ok = api.select_proxy(&b.group, next).await.is_ok();
                let read = owns(&api, &b.group, next).await;
                self.mark_route().await;
                if !read {
                    if owns(&api, &b.group, &b.node).await {
                        clear(paths)?;
                        return Err("selection_unchanged");
                    }
                    return Err("recovery_pending");
                }
                (ok, next.clone())
            }
            Change::App(r) => {
                let result = app
                    .switch_staged_locked(&plan.profile, None, None, None, Some(r), None)
                    .await;
                if result.is_err() {
                    if !pending(paths) {
                        return Err("preflight_failed");
                    }
                    if !self.restore_app(r).await {
                        return Err("recovery_pending");
                    }
                    clear(paths)?;
                    return Ok((
                        "rolled_back",
                        json!({"reason":"reload_failed","restored":true}),
                    ));
                }
                self.mark_route().await;
                (true, b.node.clone())
            }
        };
        let rev = self.rev(owner).await;
        let api = app
            .active_api_client()
            .await
            .map_err(|_| "recovery_pending")?;
        drop(op);
        let exit = self.0.exit.notified();
        self.progress(jid, "verifying").await;
        let measurement = if selected {
            tokio::select! {
                biased;
                _ = exit, if matches!(plan.change, Change::Node { .. }) => None,
                result = self.measure(owner, &rev, &b.target, &b.control) => result.ok(),
            }
        } else {
            None
        };
        let measured = measurement
            .as_ref()
            .and_then(|(base, _)| base.as_ref())
            .filter(|a| a.group == b.group && a.node == after);
        let mut application = None;
        let verified = match (&plan.change, measured) {
            (Change::Node { .. }, Some(a)) => probe::resolved(b.outcome, a.outcome),
            (Change::App(r), Some(a)) if probe::good(a.outcome) => {
                self.progress(jid, "retry").await;
                let status = self
                    .verify_application(&api, &r.process, b, &rev, owner)
                    .await;
                application = Some(json!({
                    "source":"new_process_connections","before":"direct",
                    "status":status.err().unwrap_or("proxy_rule_verified"),
                    "observed_at":Utc::now()
                }));
                status.is_ok()
            }
            _ => false,
        };
        let _op = app.op_lock.lock().await;
        let owns_change = {
            let d = app.data.read().await;
            self.revision(&d, owner) == rev
                && guarded(&d).is_ok()
                && d.active_kernel.as_ref().is_some_and(|k| {
                    k.profile_id == plan.profile
                        && doc(&k.config_path).is_ok_and(|v| {
                            fingerprint(v)
                                == match &plan.change {
                                    Change::Node { .. } => &plan.before,
                                    Change::App(r) => &r.after,
                                }
                                .as_str()
                        })
                })
        };
        if !owns_change
            || !owns(&api, &b.group, &after).await
            || verify_proxy_owner(app).await.is_err()
        {
            return Err("recovery_pending");
        }
        if let Change::App(r) = &plan.change
            && digest(
                vault::load_json_or_default::<AppSettings>(&paths.settings_file)
                    .map_err(|_| "storage")?,
            ) != r.new
        {
            return Err("recovery_pending");
        }
        let result = json!({"before":b.outcome,"after":measurement.map(|(_,v)|v),"application":application,"verified":verified,"restored":!verified});
        if verified {
            clear(paths)?;
            return Ok(("succeeded", result));
        }
        let restored = match &plan.change {
            Change::Node { .. } => {
                let _ = api.select_proxy(&b.group, &b.node).await;
                self.mark_route().await;
                owns(&api, &b.group, &b.node).await
            }
            Change::App(r) => self.restore_app(r).await,
        };
        if !restored {
            return Err("recovery_pending");
        }
        clear(paths)?;
        Ok(("rolled_back", result))
    }
    // Called under op_lock, including when the new process never became ready.
    async fn restore_app(&self, r: &AppReload) -> bool {
        let app = &self.0.orch;
        {
            let mut d = app.data.write().await;
            if digest(&d.state.settings) == r.new
                && restore_setting(&mut d, &r.rule, &r.new, &r.old).is_err()
            {
                return false;
            }
            if digest(&d.state.settings) != r.old {
                return false;
            }
            if runtime_matches(&d, r) {
                return true;
            }
        }
        if app.start_profile_locked(&r.profile).await.is_err() {
            return false;
        }
        self.mark_route().await;
        runtime_matches(&*app.data.read().await, r)
    }
}
fn runtime_matches(d: &OrchestratorData, r: &AppReload) -> bool {
    guarded(d).is_ok()
        && d.active_kernel.as_ref().is_some_and(|k| {
            k.profile_id == r.profile
                && doc(&k.config_path).is_ok_and(|v| fingerprint(v) == r.before)
        })
        && vault::load_json_or_default::<AppSettings>(&d.paths.settings_file)
            .is_ok_and(|s| digest(s) == r.old)
}
fn samples(
    rows: &[ConnectionRecord],
    since: chrono::DateTime<Utc>,
    p: &str,
    b: &Baseline,
) -> Result<bool> {
    let mut found = false;
    for c in rows.iter().filter(|c| {
        c.host == b.target
            && process_match(c, p)
            && c.network == "tcp"
            && c.destination_port == "443"
            && recent(c, since)
    }) {
        if !probe::exact(c, &b.group, &b.node) {
            return Err("mixed_paths");
        }
        if !matched_rule(c, p, &b.group) {
            return Err("process_rule_unverified");
        }
        found = true;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_interpreters_and_shadowed_app_rules() {
        for bad in ["", "/bin/sh", "node.exe", "pYTHON3", "bash", "*.exe", "nc"] {
            assert!(!specific(bad))
        }
        let b = Baseline {
            rev: id(),
            measured: Instant::now(),
            target: "claude.ai".into(),
            control: "chatgpt.com".into(),
            group: "Choice".into(),
            node: "B".into(),
            outcome: "reachable",
        };
        let mut doc = json!({"outbounds":[{"tag":"Choice","type":"selector"}],"route":{"rules":[{"process_name":["SampleApp"],"action":"reject"},{"process_name":["SampleApp"],"action":"route","outbound":"direct"}]}});
        assert!(candidate(doc.clone(), "SampleApp", &b).is_err());
        doc["route"]["rules"].as_array_mut().unwrap().remove(0);
        assert!(candidate(doc.clone(), "SampleApp", &b).is_ok());
        doc["outbounds"] = json!([]);
        assert!(candidate(doc, "SampleApp", &b).is_err());
    }
    #[tokio::test]
    async fn interrupted_settings_commit_reconciles_exact_image_only() {
        let (_dir, a) = super::super::tests::fixture();
        let app = &a.0.orch;
        let mut d = app.data.write().await;
        d.edit_settings(|s| {
            s.app_route_rules.push(core_model::AppRouteRule {
                id: "app".into(),
                process_name: "SampleApp".into(),
                enabled: true,
                note: None,
                action: AppRouteAction::Direct,
            })
        })
        .unwrap();
        let old = digest(&d.state.settings);
        let mut next = d.state.settings.clone();
        next.app_route_rules[0].action = AppRouteAction::Proxy;
        let r = Record {
            profile: id(),
            rule: Some("app".into()),
            old: old.clone(),
            new: digest(&next),
            old_config: id(),
            new_config: id(),
            manual_only: false,
        };
        record(&d.paths, &r).unwrap();
        d.edit_settings(|s| *s = next.clone()).unwrap();
        reconcile(&mut d).unwrap();
        assert_eq!(digest(&d.state.settings), old);
        assert!(!pending(&d.paths));
        record(&d.paths, &r).unwrap();
        d.edit_settings(|s| {
            *s = next.clone();
            s.block_quic = !s.block_quic
        })
        .unwrap();
        assert!(reconcile(&mut d).is_err());
        assert!(pending(&d.paths));
        require_review(&d.paths);
        d.edit_settings(|s| *s = next).unwrap();
        assert!(reconcile(&mut d).is_err());
        assert_eq!(
            d.state.settings.app_route_rules[0].action,
            AppRouteAction::Proxy
        );
    }
}
