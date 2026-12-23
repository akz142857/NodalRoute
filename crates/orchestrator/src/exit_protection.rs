//! Device-local preferences, independent of subscriptions, sync and AI scores.
//! Only the rule set installed in a running kernel is reported as active.
use super::*;
use chrono::DateTime;
pub use singbox_compiler::exit_protection::{Mode, PathKind, Policy, Prediction, Service};
use singbox_compiler::exit_protection::{install, mode_name, predict};

mod live_tun;

const FILE: &str = "ai-exit-policy.json";
const LEASE_SECONDS: i64 = 300;

fn error(s: &str) -> RouteError {
    RouteError::new(FailureStage::SchemaGuard, s)
}

pub(super) struct Plan {
    pub(super) policy: Policy,
    pub(super) link_paths: Arc<link_monitor::LinkPaths>,
    predictions: [Vec<Prediction>; 3],
    nonce: Option<String>,
    indexes: Vec<usize>,
    pub(super) live_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Denial {
    pub service: Service,
    pub mode: Mode,
    pub at: DateTime<Utc>,
}

impl Plan {
    pub(super) fn observer(
        &mut self,
        tx: broadcast::Sender<Denial>,
    ) -> Option<singbox_manager::telemetry::LogObserver> {
        if self.indexes.is_empty() || self.policy.mode == Mode::Notify {
            return None;
        }
        let indexes = self.indexes.clone();
        let mut policy = self.policy.clone();
        // Long lived TUN sessions never contain a temporary access alias.
        if policy.mode == Mode::Confirm && self.nonce.is_none() {
            policy.mode = Mode::Block;
        }
        let mut pending = HashMap::<u64, (Service, std::time::Instant)>::new();
        let mut last = HashMap::<Service, std::time::Instant>::new();
        Some(Box::new(move |line| {
            let Some((head, body)) = line.strip_prefix('[').and_then(|s| s.split_once("] ")) else {
                return;
            };
            let Some(id) = head
                .split_once(' ')
                .and_then(|(id, _)| id.parse::<u64>().ok())
            else {
                return;
            };
            if let Some(m) = body.strip_prefix("router: match[")
                && m.ends_with(" => reject")
            {
                let Some((service, started)) = pending.remove(&id) else {
                    return;
                };
                if started.elapsed().as_secs() > 10
                    || m.split_once(']')
                        .and_then(|(s, _)| s.parse::<usize>().ok())
                        .is_none_or(|i| indexes.binary_search(&i).is_err())
                {
                    return;
                }
                if last
                    .get(&service)
                    .is_some_and(|t| t.elapsed().as_secs() < 15)
                {
                    return;
                }
                last.insert(service, std::time::Instant::now());
                let _ = tx.send(Denial {
                    service,
                    mode: policy.mode,
                    at: Utc::now(),
                });
            } else if body.starts_with("inbound/")
                && let Some((_, target)) = body.split_once(": inbound connection to ")
            {
                pending.remove(&id);
                let Some((host, _)) = target.rsplit_once(':') else {
                    return;
                };
                if let Some(&service) = policy.services.iter().find(|s| s.matches(host)) {
                    if pending.len() >= 128 {
                        pending.clear();
                    }
                    pending.insert(id, (service, std::time::Instant::now()));
                }
            }
        }))
    }

    pub(super) fn prepare(doc: &Value, policy: Policy, tun: bool) -> Self {
        let nonce = (policy.mode == Mode::Confirm && !tun)
            .then(|| uuid::Uuid::new_v4().simple().to_string());
        Self {
            policy,
            nonce,
            indexes: Vec::new(),
            live_path: None,
            predictions: predict(doc),
            link_paths: Arc::new(link_monitor::LinkPaths::from_config(doc)),
        }
    }

    fn mode_registration() -> Value {
        serde_json::json!({"type":"logical","mode":"and","action":"reject",
            "rules":[{"clash_mode":"rule"},{"clash_mode":"direct"},{"clash_mode":"global"}]})
    }

    // Reconstruct the pre-guard route table from this session, never from a
    // subscription that may have changed. Only accept an exact round trip,
    // including guard placement and the indexes used by the denial observer.
    pub(super) fn recover_tun(mut doc: Value, policy: Policy, run_dir: &Path) -> Option<Self> {
        let sets = doc.pointer("/route/rule_set").cloned();
        let live = sets.as_ref().and_then(Value::as_array).is_some_and(|list| {
            list.iter()
                .any(|s| s["tag"] == singbox_compiler::exit_protection::TUN_GUARD)
        });
        let live_path = if live {
            let path = live_tun::path(
                run_dir,
                doc.pointer("/experimental/clash_api/secret")?.as_str()?,
            );
            let file: Value = vault::load_json_or_default(&path).ok()?;
            if file != live_tun::domains(&policy) {
                return None;
            }
            doc["route"]["rule_set"].as_array_mut()?.pop()?;
            Some(path)
        } else {
            None
        };
        let register = Self::needs_mode_registration(&doc);
        let rules = doc.pointer_mut("/route/rules")?.as_array_mut()?;
        let installed = rules.clone();
        if register && rules.pop()? != Self::mode_registration() {
            return None;
        }
        if live {
            if rules.len() < 2 {
                return None;
            }
            rules.drain(..2);
        }
        rules.retain(|rule| !singbox_compiler::exit_protection::is_tun_guard(rule));
        let mut plan = Self::prepare(&doc, policy, true);
        plan.live_path = live_path;
        plan.install(&mut doc).ok()?;
        if doc.pointer("/route/rule_set") != sets.as_ref() {
            return None;
        }
        (doc["route"]["rules"].as_array()? == &installed).then_some(plan)
    }

    pub(super) fn install(&mut self, doc: &mut Value) -> RouteResult<()> {
        self.indexes = if let Some(path) = &self.live_path {
            singbox_compiler::exit_protection::install_live_tun(doc, path)?
        } else {
            install(doc, &self.policy, self.nonce.as_deref())?
        };
        // sing-box accepts but ignores changes to unregistered modes. After
        // reloading in Direct/Global, Rule may no longer be registered.
        // This unsatisfiable rule registers modes without changing forwarding.
        if Self::needs_mode_registration(doc)
            && let Some(rules) = doc
                .pointer_mut("/route/rules")
                .and_then(Value::as_array_mut)
        {
            rules.push(Self::mode_registration());
        }
        Ok(())
    }

    pub(super) async fn live_mode(client: &ClashApiClient) -> Option<RoutingMode> {
        match client
            .current_mode()
            .await
            .ok()?
            .to_ascii_lowercase()
            .as_str()
        {
            "rule" => Some(RoutingMode::Rule),
            "global" => Some(RoutingMode::Global),
            "direct" => Some(RoutingMode::Direct),
            _ => None,
        }
    }

    pub(super) async fn ensure_mode(
        client: &ClashApiClient,
        desired: RoutingMode,
    ) -> Option<RoutingMode> {
        if Self::live_mode(client).await? != desired {
            client.set_mode(desired).await.ok()?;
            if Self::live_mode(client).await? != desired {
                return None;
            }
        }
        Some(desired)
    }

    pub(super) fn needs_mode_registration(doc: &Value) -> bool {
        matches!(
            doc.pointer("/experimental/clash_api/default_mode")
                .and_then(Value::as_str),
            Some("direct" | "global")
        )
    }

    fn paths(&self, mode: RoutingMode) -> &[Prediction] {
        &self.predictions[match mode {
            RoutingMode::Rule => 0,
            RoutingMode::Global => 1,
            RoutingMode::Direct => 2,
        }]
    }
}

#[derive(Default)]
pub(super) struct State {
    pub policy: Policy,
    pub user: Option<Plan>,
    pub tun: Option<Plan>,
    pub tun_client: Option<ClashApiClient>,
    // Set only after our launch or an authenticated controller handshake.
    pub owned_tun_pid: Option<u32>,
    pub tun_observer: Option<tokio::task::JoinHandle<()>>,
    pub tun_unverified: bool,
    pub lease: Option<Lease>,
    pub uncertain: bool,
}

/// A standalone process cannot attest a running desktop session or its proxy ownership.
/// Read policy without opening the orchestrator (which could perform recovery).
pub fn check_cli_probe(port: Option<u16>, external: bool) -> RouteResult<()> {
    if port.is_none_or(|p| p == 0) {
        return Err(error(
            "独立探测无法确认直连授权，请指定 --proxy-port 或使用桌面端。",
        ));
    }
    let paths = VaultPaths::resolve()?;
    let settings: AppSettings = vault::load_json_or_default(&paths.settings_file)?;
    if external && !settings.external_intel_enabled {
        return Err(error("外部 IP 情报查询已关闭。"));
    }
    let routing = service_routing::State::load(&paths);
    if State::load(&paths)?.policy.mode != Mode::Notify
        || routing.has_active_bindings()
        || routing.recovery_required
        || routing.kill_switch_active()
    {
        return Err(error(
            "存在出口保护或待恢复策略，请通过桌面端验证当前路径。",
        ));
    }
    Ok(())
}

impl State {
    pub fn load(paths: &VaultPaths) -> RouteResult<Self> {
        let policy: Policy = vault::load_json_or_default(&paths.root.join(FILE))?;
        if policy.services.is_empty() {
            return Err(error("出口保护需要至少一个服务。"));
        }
        Ok(Self {
            policy,
            ..Default::default()
        })
    }

    pub fn reset_lease(&mut self) {
        self.lease = None;
        self.uncertain = false;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Lease {
    pub service: Service,
    pub until: DateTime<Utc>,
}

#[derive(Clone, Serialize)]
pub struct Status {
    pub policy: Policy,
    pub applied: Option<Policy>,
    pub paths: Vec<Prediction>,
    pub route: u64,
    pub revision: u64,
    pub routing_mode: RoutingMode,
    pub tun: bool,
    pub tun_live_policy: bool,
    pub lease: Option<Lease>,
    pub domains: std::collections::BTreeMap<Service, &'static [&'static str]>,
    pub uncertain: bool,
}

impl OrchestratorData {
    fn service_routing_runtime_verified(&self) -> bool {
        if !self.service_routing.has_active_bindings() {
            return true;
        }
        if self.service_routing.recovery_required || self.service_routing.store.pending.is_some() {
            return false;
        }
        if matches!(self.snapshot.tun, TunState::Active { .. }) {
            return self.tun_service_plan_active();
        }
        self.snapshot.kernel_ready
            && self
                .service_routing
                .applied_plan
                .as_ref()
                .is_some_and(|plan| {
                    plan.owner == service_routing::AppliedPlanOwner::UserKernel
                        && plan.store_revision == self.service_routing.store.revision
                        && self
                            .active_kernel
                            .as_ref()
                            .is_some_and(|k| k.profile_id == plan.profile_id)
                })
    }

    /// Direct comparison probes (`no_proxy`) can expose the host's public IP.
    /// Fail closed: allow direct comparison ONLY when the user-mode proxy is verified
    /// and no exit protection, service routing, TUN, or Kill Switch policy is active or uncertain.
    pub(super) fn allow_direct_comparison(&self, port: Option<u16>) -> bool {
        port.is_some() && self.direct_path_allowed(port)
    }

    /// Manual leak checks may run without a proxy only on a known idle, unprotected path.
    pub(super) fn direct_path_allowed(&self, port: Option<u16>) -> bool {
        if port.is_some() != self.snapshot.kernel_ready {
            return false;
        }
        let state = &self.exit;
        if state.policy.mode != Mode::Notify
            || state.uncertain
            || state.tun_unverified
            || state
                .user
                .as_ref()
                .is_some_and(|p| p.policy.mode != Mode::Notify)
            || state
                .tun
                .as_ref()
                .is_some_and(|p| p.policy.mode != Mode::Notify)
        {
            return false;
        }
        if self.service_routing.has_active_bindings()
            || self.service_routing.recovery_required
            || self.service_routing.store.pending.is_some()
            || self.service_routing.kill_switch_active()
        {
            return false;
        }
        matches!(self.snapshot.tun, TunState::Disabled) && self.snapshot.tun_issue.is_none()
    }

    /// Explicit DNS/UDP leak checks compare the system default path against the proxy path.
    /// In addition to verified unprotected user-mode paths, allow this check under a verified
    /// active TUN session (where system default sockets traverse TUN and are the exact subject
    /// of leak verification), while still failing closed on unverified TUN or pending recovery.
    pub(super) fn allow_leak_probe(&self, port: Option<u16>) -> bool {
        if self.direct_path_allowed(port) {
            return true;
        }
        if !matches!(self.snapshot.tun, TunState::Active { .. })
            || !self.snapshot.tun_proxy_ready
            || port.is_none()
            || self.snapshot.tun_issue.is_some()
        {
            return false;
        }
        let state = &self.exit;
        if state.uncertain || state.tun_unverified || state.tun.is_none() {
            return false;
        }
        if self.service_routing.recovery_required
            || self.service_routing.store.pending.is_some()
            || !self.service_routing_runtime_verified()
        {
            return false;
        }
        true
    }

    // Never let the app's own AI diagnostics fall back to direct networking
    // when the user expects enforcement, even while restarting, offline, or on uncertain status.
    pub(super) fn check_ai_probe(
        &self,
        direct_host: Option<&str>,
        port: Option<u16>,
    ) -> RouteResult<()> {
        let state = &self.exit;
        let active = if matches!(self.snapshot.tun, TunState::Active { .. }) {
            state.tun.as_ref()
        } else {
            state.user.as_ref()
        };
        let protected = |policy: &Policy| {
            policy.mode != Mode::Notify
                && direct_host.is_none_or(|host| policy.services.iter().any(|s| s.matches(host)))
        };
        if protected(&state.policy) || active.is_some_and(|p| protected(&p.policy)) {
            if direct_host.is_some() {
                return Err(error("出口保护已暂停该域名的直连对比测试。"));
            }
            if port.is_none() || state.uncertain || active.is_none_or(|p| p.policy != state.policy)
            {
                return Err(error(
                    "出口保护已暂停直连检测，请先启动内核并应用保护策略。",
                ));
            }
        }

        if self.service_routing.recovery_required || self.service_routing.store.pending.is_some() {
            return Err(error(
                "服务路由存在未完成的恢复记录，已暂停旁路直连与外部探测。",
            ));
        }

        if self.service_routing.has_active_bindings() {
            if let Some(host) = direct_host {
                let host_bound = self.service_routing.store.bindings.values().any(|b| {
                    singbox_compiler::service_routing::host_matches_domains(
                        host,
                        &b.approved_domains,
                    )
                });
                if host_bound {
                    return Err(error("服务固定出口或阻止策略已暂停该域名的直连对比测试。"));
                }
            } else if port.is_none() || !self.service_routing_runtime_verified() {
                return Err(error(
                    "服务固定出口或阻止策略处于离线或未核实状态，已暂停旁路探测，原有阻断保持有效。",
                ));
            }
        }

        let tun_active = matches!(self.snapshot.tun, TunState::Active { .. });
        let protection_uncertain = state.uncertain
            || state.tun_unverified
            || (tun_active && state.tun.is_none())
            || self.snapshot.tun_issue.is_some()
            || matches!(
                self.snapshot.tun,
                TunState::ResidualDetected { .. } | TunState::Installing | TunState::Error { .. }
            );
        if port.is_none() && (self.snapshot.kernel_ready || tun_active) {
            return Err(error("代理端口尚未就绪，已暂停直连探测。"));
        }
        if self.service_routing.kill_switch_active() || protection_uncertain {
            if direct_host.is_some() {
                return Err(error("保护或虚拟网卡状态未确认，已暂停直连对比测试。"));
            }
            if port.is_none() {
                return Err(error("保护或虚拟网卡状态未确认，已暂停直连探测。"));
            }
        }

        Ok(())
    }

    fn exit_status(&self) -> Status {
        let tun = matches!(self.snapshot.tun, TunState::Active { .. });
        let state = &self.exit;
        let plan = if tun {
            state.tun.as_ref()
        } else if self.snapshot.kernel_ready {
            state.user.as_ref()
        } else {
            None
        };
        let routing_mode = self.snapshot.routing_mode;
        Status {
            policy: state.policy.clone(),
            applied: plan.map(|p| p.policy.clone()),
            paths: plan
                .map(|p| p.paths(routing_mode).to_vec())
                .unwrap_or_default(),
            route: self.eval_route,
            revision: self.snapshot.revision,
            routing_mode,
            tun,
            tun_live_policy: tun && plan.is_some_and(|p| p.live_path.is_some()),
            domains: Service::ALL.into_iter().map(|s| (s, s.domains())).collect(),
            lease: state.lease,
            uncertain: state.uncertain || self.snapshot.tun_issue.is_some()
                || (tun && (plan.is_none() || state.tun_unverified)),
        }
    }
}

impl Orchestrator {
    pub fn subscribe_exit_denials(&self) -> broadcast::Receiver<Denial> {
        self.exit_denials.subscribe()
    }

    pub async fn exit_protection(&self) -> Status {
        self.data.read().await.exit_status()
    }

    pub async fn set_exit_protection(
        &self,
        policy: Policy,
        revision: u64,
        reload: bool,
    ) -> RouteResult<Status> {
        let _op = self.op_lock.lock().await;
        let id = {
            let mut data = self.data.write().await;
            if policy.services.is_empty() {
                return Err(error("请至少选择一项 AI 服务。"));
            }
            if data.snapshot.revision != revision {
                return Err(error("网络状态已变化，请重新确认。"));
            }
            if matches!(data.snapshot.tun, TunState::Active { .. }) {
                drop(data);
                return self.update_tun_policy(policy, reload).await;
            }
            if !matches!(
                data.snapshot.tun,
                TunState::Disabled | TunState::Error { .. }
            ) {
                return Err(error("请先关闭 TUN 再修改保护策略。"));
            }
            let id = data.active_kernel.as_ref().map(|k| k.profile_id.clone());
            let change_rules = data.exit.user.as_ref().is_some_and(|p| {
                p.policy != policy && (p.policy.mode != Mode::Notify || policy.mode != Mode::Notify)
            });
            if change_rules && !reload {
                return Err(error("修改保护规则需要确认重载内核。"));
            }
            vault::save_json_atomic(&data.paths.root.join(FILE), &policy)?;
            if data.exit.policy != policy {
                data.exit.policy = policy.clone();
                self.invalidate_eval_route(&mut data);
                self.notify_eval_auto_locked(&data);
            }
            if !change_rules {
                if let Some(plan) = &mut data.exit.user {
                    plan.policy = policy;
                }
                self.publish_locked(&mut data);
                return Ok(data.exit_status());
            }
            id
        };
        // A failed preflight leaves the live plan untouched. Expose mismatched
        // requested/applied policies so the operator can retry or revert.
        if let Some(id) = id {
            self.start_profile_locked(&id).await?;
        }
        Ok(self.exit_protection().await)
    }

    pub async fn allow_exit(&self, route: u64, service: Service) -> RouteResult<Status> {
        let _op = self.op_lock.lock().await;
        let (client, alias, mode) = {
            let data = self.data.read().await;
            let stale = || error("当前网络或策略已变化，请重新检查。");
            let plan = data.exit.user.as_ref().ok_or_else(stale)?;
            if data.eval_route != route
                || data.exit.policy != plan.policy
                || data.exit.lease.is_some()
                || data.exit.uncertain
                || !data.snapshot.kernel_ready
                || matches!(data.snapshot.tun, TunState::Active { .. })
            {
                return Err(stale());
            }
            if !plan.policy.services.contains(&service) {
                return Err(stale());
            }
            if data
                .service_routing
                .has_binding_for(singbox_compiler::service_routing::from_exit_service(service))
            {
                return Err(RouteError::new(
                    FailureStage::SchemaGuard,
                    "该服务已配置固定出口或阻止规则，无法创建临时直连放行。",
                )
                .with_code("rule_conflict"));
            }
            let nonce = plan.nonce.as_ref().ok_or_else(stale)?;
            let client = data
                .active_kernel
                .as_ref()
                .ok_or_else(stale)?
                .api_client
                .clone();
            (
                client,
                service.alias(nonce, mode_name(data.snapshot.routing_mode)),
                data.snapshot.routing_mode,
            )
        };
        if Plan::live_mode(&client).await != Some(mode) {
            return Err(error("当前网络或策略已变化，请重新检查。"));
        }
        // Arm recovery before PATCH: an API timeout may still mean the mode changed.
        let until = Utc::now() + chrono::Duration::seconds(LEASE_SECONDS);
        let lease = Lease { until, service };
        let start = std::time::Instant::now();
        self.data.write().await.exit.lease = Some(lease);
        let app = self.clone();
        tokio::spawn(async move {
            let mut backoff_secs = 1u64;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                {
                    let data = app.data.read().await;
                    if data.exit.lease != Some(lease) {
                        break;
                    }
                    if data.active_kernel.is_none()
                        && matches!(data.snapshot.tun, TunState::Disabled)
                    {
                        break;
                    }
                    if Utc::now() < until
                        && start.elapsed().as_secs() < LEASE_SECONDS as u64
                        && !data.exit.uncertain
                    {
                        backoff_secs = 1;
                        continue;
                    }
                }
                let _op = app.op_lock.lock().await;
                {
                    let mut data = app.data.write().await;
                    if data.exit.lease != Some(lease) {
                        break;
                    }
                    if data.active_kernel.is_none()
                        && matches!(data.snapshot.tun, TunState::Disabled)
                    {
                        data.exit.lease = None;
                        break;
                    }
                }
                if app.revoke_exit_locked().await.is_ok() {
                    break;
                }
                backoff_secs = (backoff_secs * 2).min(15);
            }
        });
        if client.set_named_mode(&alias).await.is_err() {
            self.revoke_exit_locked().await?;
            return Err(error("内核未确认临时放行，请重新检查。"));
        }
        let mut data = self.data.write().await;
        self.invalidate_eval_route(&mut data);
        self.notify_eval_auto_locked(&data);
        self.publish_locked(&mut data);
        Ok(data.exit_status())
    }

    pub async fn revoke_exit(&self) -> RouteResult<Status> {
        let _op = self.op_lock.lock().await;
        self.revoke_exit_locked().await?;
        Ok(self.exit_protection().await)
    }

    pub(super) async fn revoke_exit_locked(&self) -> RouteResult<()> {
        let (client, mode, service) = {
            let data = self.data.read().await;
            let Some(lease) = data.exit.lease else {
                return Ok(());
            };
            let Some(kernel) = &data.active_kernel else {
                return Ok(());
            };
            (
                kernel.api_client.clone(),
                data.snapshot.routing_mode,
                lease.service,
            )
        };
        let restored = client.set_mode(mode).await.is_ok();
        // Close matching persistent transports so new HTTP/2 streams can't
        // reuse an exception. Do not disconnect unrelated sessions.
        let mut closed = false;
        if restored && let Ok(connections) = client.get_connections().await {
            closed = true;
            for conn in connections.connections {
                if service.matches(&conn.host) && client.close_connection(&conn.id).await.is_err() {
                    closed = false;
                }
            }
        }
        let mut data = self.data.write().await;
        if !restored || !closed {
            if !data.exit.uncertain {
                data.exit.uncertain = true;
                self.invalidate_eval_route(&mut data);
                self.publish_locked(&mut data);
            }
            return Err(error("无法确认临时放行已结束，正在重试。请检查内核。"));
        }
        data.exit.reset_lease();
        self.invalidate_eval_route(&mut data);
        self.notify_eval_auto_locked(&data);
        self.publish_locked(&mut data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Completeness counterexample: a user rule with the guard's shape is
    // stripped, the reinstall differs, and recovery fails closed.
    #[test]
    fn guard_lookalike_user_rule_fails_closed() {
        let policy = Policy {
            mode: Mode::Block,
            ..Default::default()
        };
        let mut doc = json!({
            "outbounds":[{"type":"direct","tag":"d"},{"type":"socks","tag":"p"}],
            "route":{"final":"p","rules":[
                {"type":"logical","mode":"and","action":"reject",
                 "rules":[{"domain_regex":[r"(?i)(^|\.)(example)\.*$"]}]},
                {"clash_mode":"direct","outbound":"d"}
            ]}
        });
        let mut plan = Plan::prepare(&doc, policy.clone(), true);
        plan.install(&mut doc).unwrap();
        assert!(Plan::recover_tun(doc, policy, Path::new(".")).is_none());
    }

    #[test]
    fn recover_only_matching_tun_rules_and_pre_guard_predictions() {
        for mode in [Mode::Notify, Mode::Confirm, Mode::Block] {
            for initial in ["rule", "global", "direct"] {
                let policy = Policy {
                    mode,
                    ..Default::default()
                };
                let mut doc = json!({
                    "experimental":{"clash_api":{"default_mode":initial}},
                    "outbounds":[{"type":"direct","tag":"d"},{"type":"socks","tag":"p"}],
                    "route":{"final":"p","rules":[
                        {"domain":["blocked.invalid"],"action":"reject"},
                        {"clash_mode":"direct","outbound":"d"},
                        {"clash_mode":"global","outbound":"p"}
                    ]}
                });
                let mut original = Plan::prepare(&doc, policy.clone(), true);
                original.install(&mut doc).unwrap();
                let recovered =
                    Plan::recover_tun(doc.clone(), policy.clone(), Path::new(".")).unwrap();
                assert_eq!(recovered.predictions, original.predictions);
                assert_eq!(recovered.indexes, original.indexes);
                assert!(recovered.nonce.is_none());
                if mode != Mode::Notify {
                    assert!(
                        Plan::recover_tun(doc.clone(), Policy::default(), Path::new(".")).is_none()
                    );
                    let i = original.indexes[0];
                    let mut reordered = doc.clone();
                    reordered["route"]["rules"]
                        .as_array_mut()
                        .unwrap()
                        .swap(0, i);
                    assert!(Plan::recover_tun(reordered, policy.clone(), Path::new(".")).is_none());
                    doc["route"]["rules"].as_array_mut().unwrap().remove(i);
                    assert!(Plan::recover_tun(doc, policy, Path::new(".")).is_none());
                } else if initial != "rule" {
                    doc["route"]["rules"].as_array_mut().unwrap().pop();
                    assert!(Plan::recover_tun(doc, policy, Path::new(".")).is_none());
                }
            }
        }
    }

    #[tokio::test]
    async fn e03_direct_comparison_and_probes_fail_closed_under_protection_or_uncertainty() {
        use core_model::{
            SERVICE_CATALOG_VERSION, ServiceBinding, ServiceBindingTarget, ServiceRouteId, TunIssue,
        };

        let dir = tempfile::tempdir().unwrap();
        let app = Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap())
            .unwrap();
        let mut data = app.data.write().await;

        // 1) Baseline verified unprotected user kernel: direct comparison allowed
        data.snapshot.kernel_ready = true;
        data.snapshot.tun = TunState::Disabled;
        data.snapshot.tun_issue = None;
        data.exit.policy.mode = Mode::Notify;
        data.exit.uncertain = false;
        data.exit.tun_unverified = false;
        assert!(data.allow_direct_comparison(Some(7890)));
        assert!(!data.allow_direct_comparison(None));
        assert!(data.check_ai_probe(None, Some(7890)).is_ok());

        // 2) Exit protection active (Confirm / Block) blocks bypass-direct comparison
        data.exit.policy.mode = Mode::Block;
        assert!(!data.allow_direct_comparison(Some(7890)));
        assert!(!data.direct_path_allowed(Some(7890)));
        assert!(data.check_ai_probe(Some("claude.ai"), Some(7890)).is_err());
        assert!(data.check_ai_probe(None, None).is_err());
        data.exit.policy.mode = Mode::Notify;

        // 3) Offline or unverified service routing binding fails closed and preserves block
        let binding = ServiceBinding {
            service: ServiceRouteId::Claude,
            target: ServiceBindingTarget::Blocked {
                reason: Some("policy".into()),
            },
            approved_domains: vec!["claude.ai".into(), "api.anthropic.com".into()],
            catalog_version: SERVICE_CATALOG_VERSION,
            revision: 1,
            updated_at: Utc::now(),
        };
        data.service_routing
            .store
            .bindings
            .insert(ServiceRouteId::Claude, binding);
        data.service_routing.applied_plan = None;
        data.snapshot.kernel_ready = false;
        assert!(!data.allow_direct_comparison(Some(7890)));
        assert!(data.check_ai_probe(None, None).is_err());
        assert!(data.check_ai_probe(None, Some(7890)).is_err());
        assert!(
            data.check_ai_probe(Some("api.anthropic.com"), Some(7890))
                .is_err()
        );
        assert!(
            data.service_routing
                .store
                .bindings
                .contains_key(&ServiceRouteId::Claude),
            "existing service block must remain intact"
        );
        data.service_routing.store.bindings.clear();
        data.snapshot.kernel_ready = true;

        // 4) Pending service routing recovery fails closed
        data.service_routing.recovery_required = true;
        assert!(!data.allow_direct_comparison(Some(7890)));
        assert!(data.check_ai_probe(None, Some(7890)).is_err());
        assert!(
            data.check_ai_probe(Some("example.org"), Some(7890))
                .is_err()
        );
        data.service_routing.recovery_required = false;

        // 5) Kill Switch active blocks direct comparison and offline direct probes
        data.service_routing.kill_switch_override = Some(true);
        assert!(!data.allow_direct_comparison(Some(7890)));
        assert!(
            data.check_ai_probe(Some("example.org"), Some(7890))
                .is_err()
        );
        assert!(data.check_ai_probe(None, None).is_err());
        data.service_routing.kill_switch_override = None;

        // 6) Uncertain exit / TUN states fail closed
        data.exit.uncertain = true;
        assert!(!data.allow_direct_comparison(Some(7890)));
        assert!(
            data.check_ai_probe(Some("example.org"), Some(7890))
                .is_err()
        );
        assert!(data.check_ai_probe(None, None).is_err());
        data.exit.uncertain = false;

        data.exit.tun_unverified = true;
        assert!(!data.allow_direct_comparison(Some(7890)));
        assert!(
            data.check_ai_probe(Some("example.org"), Some(7890))
                .is_err()
        );
        data.exit.tun_unverified = false;

        data.snapshot.tun_issue = Some(TunIssue::Identity);
        assert!(!data.allow_direct_comparison(Some(7890)));
        assert!(
            data.check_ai_probe(Some("example.org"), Some(7890))
                .is_err()
        );
        data.snapshot.tun_issue = None;

        data.snapshot.tun = TunState::ResidualDetected {
            detail: "leftover".into(),
        };
        assert!(!data.allow_direct_comparison(Some(7890)));
        assert!(
            data.check_ai_probe(Some("example.org"), Some(7890))
                .is_err()
        );

        data.snapshot.tun = TunState::Active {
            interface_name: "utun9".into(),
            stack: "mixed".into(),
            provider: "launchd".into(),
            pid: Some(42),
            mixed_port: Some(7890),
            profile_id: Some("p1".into()),
        };
        data.snapshot.kernel_ready = false;
        data.snapshot.tun_proxy_ready = true;
        data.snapshot.tun_issue = None;
        assert!(!data.allow_direct_comparison(Some(7890)));
        assert!(!data.direct_path_allowed(Some(7890)));
        // Active TUN without an installed Plan is uncertain -> fail closed for leak & direct probes
        assert!(data.exit.tun.is_none());
        assert!(!data.allow_leak_probe(Some(7890)));
        assert!(
            data.check_ai_probe(Some("example.org"), Some(7890))
                .is_err()
        );
        // Once the TUN Plan is verified/installed, explicit leak verification is allowed
        data.exit.tun = Some(Plan::prepare(
            &serde_json::json!({ "route": { "rules": [] } }),
            Policy::default(),
            true,
        ));
        assert!(data.allow_leak_probe(Some(7890)));
        // Missing proxy port, unverified TUN, or TUN issue must still fail closed for leak checks
        assert!(!data.allow_leak_probe(None));
        data.snapshot.tun_proxy_ready = false;
        assert!(!data.allow_leak_probe(Some(7890)));
        data.snapshot.tun_proxy_ready = true;
        data.exit.tun_unverified = true;
        assert!(!data.allow_leak_probe(Some(7890)));
        data.exit.tun_unverified = false;
        data.snapshot.tun_issue = Some(TunIssue::Identity);
        assert!(!data.allow_leak_probe(Some(7890)));
    }

    #[tokio::test]
    async fn e03_external_intel_toggle_is_independent_and_blocks_third_party_lookups() {
        let dir = tempfile::tempdir().unwrap();
        let app = Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap())
            .unwrap();
        let mut settings = app.get_settings().await;
        assert!(settings.external_intel_enabled);
        settings.external_intel_enabled = false;
        let saved = app.update_settings(settings).await.unwrap();
        assert!(!saved.external_intel_enabled);

        let intel_err = app
            .probe_ip_intel(Some("1.1.1.1".into()))
            .await
            .unwrap_err();
        assert!(intel_err.message.contains("外部 IP 情报查询"));
        let rdap_err = app.probe_rdap("1.1.1.1".into()).await.unwrap_err();
        assert!(rdap_err.message.contains("外部 IP 情报查询"));
        let leak_err = app.probe_leaks().await.unwrap_err();
        assert!(leak_err.message.contains("外部 IP 情报查询"));
    }
}
