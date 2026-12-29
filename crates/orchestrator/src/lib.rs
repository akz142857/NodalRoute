pub use net_probe::ai::service_status_url;
pub use net_probe::{browser::{BrowserReport, zone as privacy_zone}, privacy::Routes as PrivacyRoutes};
mod ai_guard;
mod app_update;
pub use app_update::{AppUpdateGuard, UpdateBlock};
pub mod chain;
pub mod exit_protection;
mod backup;
pub mod diagnostics;
pub mod eval_engine;
mod evaluation;
mod global_auto;
pub mod imports;
#[cfg(target_os = "macos")]
mod kernel_handoff;
mod kernels;
mod launch;
mod lan_dns;
#[cfg(target_os = "macos")]
mod guard_dns;
mod lifecycle;
mod link_monitor;
pub mod local_ai;
pub mod local_ops;
pub mod managed_rules;
pub mod offline_ip;
#[cfg(test)]
mod migration_tests;
pub mod pinning;
pub mod port_conflict;
mod refresh;
mod retention;
mod rule_seeds;
mod rule_status;
pub mod self_hosted;
mod service_detail;
pub mod service_routing;
mod privacy;
#[cfg(target_os = "macos")]
pub mod protection;
pub mod subscription;
#[cfg(test)]
mod test_https;
mod tailscale_egress;
mod traffic_stats;
mod tun_session;
pub mod vault;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use core_model::{
    AppSettings, ChainProxyRule, CompilationOutput, ConnectionsSnapshot, ContextAction,
    DoctorReport, EvalStateSnapshot, FailureStage, IntelApiKeysStatus, KernelSource, KernelState,
    KernelUpdateInfo, KernelVersionRecord, LocalNetworkSnapshot, LogEntry, NetworkServiceProxy,
    OverrideKind, OverrideLayer, OverrideScope, ProfileMeta, ProxiesSnapshot, RecoveryReport,
    RouteError, RouteResult, RoutingMode, RuleLabInput, RuleLabTrace, RuleSetStatus,
    RuntimeSnapshot, SocketsSnapshot, SourceKind, StealthAuditReport, SystemProxyState,
    TailscaleStatusReport, TunIssue, TunState,
};
use macos_net::SystemProxyController;
use macos_net::sysproxy::{NativeSystemProxyBackend, SystemProxyBackend};
use macos_net::watcher::NetworkChangeEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use singbox_compiler::{RuntimeInjection, rule_lab::RuleLabPreview};
use singbox_manager::{
    ClashApiClient, ManagedKernelProcess, TelemetryEvent, allocate_loopback_port,
    check_latest_singbox_release, check_mixed_port, download_and_install_singbox,
    generate_session_secret, inspect_kernel_binary, preflight_check_config,
};
use tokio::sync::{Mutex, Notify, RwLock, broadcast, watch};
use tun_provider::{LaunchdTunProvider, TunComponentStatus, TunProvider};

use crate::vault::{VaultPaths, VaultState};

/// The version belongs to these exact bytes. Never log the editor contents.
#[derive(Serialize)]
pub struct ProfileSource {
    pub raw: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticBundle {
    pub exported_at: String,
    pub snapshot: RuntimeSnapshot,
    pub doctor: DoctorReport,
    pub compiled_config_redacted: Option<Value>,
    pub recent_logs_redacted: Vec<LogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalOverviewBundle {
    pub local_net: LocalNetworkSnapshot,
    pub tailscale: TailscaleStatusReport,
    pub stealth: StealthAuditReport,
}

#[derive(Default)]
pub(crate) struct LocalTelemetryCache {
    generation: u64,
    pub(crate) local_net: Option<(std::time::Instant, LocalNetworkSnapshot)>,
    pub(crate) sockets: Option<(std::time::Instant, SocketsSnapshot)>,
    pub(crate) tailscale: Option<(std::time::Instant, TailscaleStatusReport)>,
    pub(crate) stealth: Option<(std::time::Instant, StealthAuditReport)>,
}

impl LocalTelemetryCache {
    fn invalidate(&mut self) {
        *self = Self {
            generation: self.generation.wrapping_add(1),
            ..Default::default()
        };
    }
}

pub(crate) const LOCAL_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);

struct OrchestratorData {
    paths: VaultPaths,
    state: VaultState,
    snapshot: RuntimeSnapshot,
    // Honor the kernel's cached mode only until this session has a choice.
    mode_initialized: bool,
    active_kernel: Option<ManagedKernelProcess>,
    telemetry_tasks: Vec<tokio::task::JoinHandle<()>>,
    tun_tasks: Vec<tokio::task::JoinHandle<()>>,
    // The live listener can differ from the next launch's saved preferences.
    tun_allow_lan: Option<bool>,
    watchdog_task: Option<tokio::task::JoinHandle<()>>,
    compile_cache: HashMap<String, Arc<RuleLabPreview>>,
    cached_ai_report: Option<core_model::AiReadinessReport>,
    previous_ai_report: Option<core_model::AiReadinessReport>,
    link_check: Option<core_model::probe::LinkCheck>,
    link_health: Option<core_model::probe::LinkHealth>,
    #[cfg(target_os = "macos")]
    regions: protection::Regions,
    link_epoch: u64,
    link_epoch_tx: watch::Sender<u64>,
    eval_completed_at: Option<(tokio::time::Instant, RouteResult<()>)>,
    // Settings edits may leave eval_route unchanged, including ABA changes.
    config_revision: u64,
    // A node switch can change the exit without changing the kernel PID or port.
    eval_route: u64,
    intel_auth_generation: u64,
    eval_history_generation: u64,
    route_changed_at: chrono::DateTime<Utc>,
    pending_repair: Option<diagnostics::PendingRepair>,
    eval_running: bool,
    last_eval_error: Option<String>,
    scoring_policy: core_model::ScoringPolicyDocument,
    eval_history: eval_engine::StoredEvalHistory,
    consecutive_guard_breaches: u8,
    ai_guard: ai_guard::GuardState,
    exit: exit_protection::State,
    service_routing: service_routing::State,
    last_guard_event: Option<core_model::AutoGuardEvent>,
    service_detail_cache: service_detail::DetailCache,
    local_cache: LocalTelemetryCache,
    port_ticket: Option<port_conflict::Ticket>,
    /// Last quit's takeover intent, kept when the launch start lost the port race.
    pending_resume: Option<launch::Session>,
    /// Set once startup consumed last quit's session; cleared after shutdown saves it.
    launch_session_live: bool,
    /// What launch-session.json was last synced to (None until the first sync).
    launch_session_saved: Option<Option<launch::Session>>,
    last_applied_ssid: Option<String>,
    self_hosted_records: Vec<core_model::SelfHostedNodeRecord>,
    self_hosted_patrol: self_hosted::patrol::SelfHostedPatrolStore,
}

impl OrchestratorData {
    /// Drop every controller, plan, observer and monitor bound to the previous
    /// TUN session. A replacement must never inherit them: the old controller
    /// credential and exit plan no longer describe the running daemon.
    fn reset_tun_runtime(&mut self) {
        self.tun_allow_lan = None;
        self.snapshot.tun_isolated_nodes.clear();
        self.snapshot.tun_dns_ready = None;
        self.snapshot.tun_issue = None;
        self.exit.tun = None;
        self.exit.tun_unverified = false;
        self.exit.tun_client = None;
        self.exit.owned_tun_pid = None;
        self.service_routing.clear_tun_runtime_plan();
        for task in self.tun_tasks.drain(..) {
            task.abort();
        }
        if let Some(task) = self.exit.tun_observer.take() {
            task.abort();
        }
    }

    // A live TUN controller can outlast its verified plan (recovery or an
    // ambiguous policy reload). Its raw selectors include private helpers.
    fn selection_context(&self) -> RouteResult<(ClashApiClient, Arc<link_monitor::LinkPaths>)> {
        let client = self.proxy_client()?;
        let plan = match self.snapshot.tun {
            TunState::Active { .. } => self
                .exit
                .tun
                .as_ref()
                .filter(|_| !self.exit.tun_unverified)
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::ApiProbe,
                        "出口保护状态未确认，请重新启动 TUN 后再切换节点。",
                    )
                })?,
            _ => self.exit.user.as_ref().ok_or_else(|| {
                RouteError::new(FailureStage::ApiProbe, "本机代理控制接口尚未就绪。")
            })?,
        };
        Ok((client, plan.link_paths.clone()))
    }

    fn profile(&self, id: &str) -> RouteResult<&ProfileMeta> {
        let profile = self
            .state
            .profiles
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Profile not found"))?;
        self.paths.validate_profile(id)?;
        Ok(profile)
    }

    fn subscription_proxy(&self, requested: bool) -> RouteResult<Option<String>> {
        if !requested {
            return Ok(None);
        }
        if let Some(mixed_port) = self.proxy_port() {
            return Ok(Some(format!("127.0.0.1:{mixed_port}")));
        }
        Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            "请先启动内核，或关闭「经代理拉取」后重试",
        ))
    }

    fn commit_kernels(&mut self, kernels: Vec<KernelVersionRecord>) -> RouteResult<()> {
        vault::save_json_atomic(&self.paths.kernels_index, &kernels)?;
        let active = kernels.first().map(|item| item.id.clone());
        if self.state.active_kernel_id != active {
            self.pending_resume = None;
            self.state.previous_kernel_id = self.state.active_kernel_id.take();
        }
        self.state.previous_kernel_id = self
            .state
            .previous_kernel_id
            .take()
            .filter(|id| kernels.iter().any(|k| k.id == *id));
        self.config_revision += 1;
        self.state.kernels = kernels;
        self.state.active_kernel_id = active.clone();
        self.snapshot.active_kernel_id = active;
        Ok(())
    }

    fn select_kernel(&mut self, id: &str) -> RouteResult<()> {
        let mut kernels = self.state.kernels.clone();
        let index = kernels
            .iter()
            .position(|item| item.id == id)
            .ok_or_else(|| RouteError::new(FailureStage::KernelPreflight, "Kernel not found"))?;
        kernels[..=index].rotate_right(1);
        self.commit_kernels(kernels)
    }

    fn edit_settings(
        &mut self,
        edit: impl FnOnce(&mut AppSettings),
    ) -> RouteResult<Option<String>> {
        let mut settings = self.state.settings.clone();
        edit(&mut settings);
        if settings.dns_override.enabled && !self.state.settings.dns_override.enabled {
            singbox_compiler::validate_dns_settings(&settings)?;
        }
        vault::save_json_atomic(&self.paths.settings_file, &settings)?;
        if settings.mixed_port != self.state.settings.mixed_port
            || settings.allow_lan != self.state.settings.allow_lan
        {
            self.pending_resume = None;
        }
        self.config_revision += 1;
        self.state.settings = settings;
        self.compile_cache.clear();
        self.local_cache.invalidate();
        Ok(self.active_kernel.as_ref().map(|k| k.profile_id.clone()))
    }

    fn edit_profile(
        &mut self,
        id: &str,
        edit: impl FnOnce(&mut ProfileMeta),
    ) -> RouteResult<ProfileMeta> {
        let mut profiles = self.state.profiles.clone();
        let entry = profiles
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Profile not found"))?;
        self.paths.validate_profile(id)?;
        edit(entry);
        let updated = entry.clone();
        vault::save_json_atomic(&self.paths.profiles_index, &profiles)?;
        self.config_revision += 1;
        self.state.profiles = profiles;
        Ok(updated)
    }

    fn save_overrides(&mut self, layers: Vec<OverrideLayer>) -> RouteResult<()> {
        service_routing::ensure_overrides_compatible(self, &layers)?;
        vault::save_json_atomic(&self.paths.overrides_index, &layers)?;
        self.config_revision += 1;
        self.state.overrides = layers;
        self.compile_cache.clear();
        Ok(())
    }
}

#[cfg(test)]
type TestTunLaunch = Arc<dyn Fn(&Path, &Path, &Path) -> RouteResult<TunState> + Send + Sync>;

/// Thread-safe, non-blocking-read, single-writer application orchestrator.
/// - `snapshot_rx` reads the last published snapshot independently of kernel and OS I/O.
/// - `op_lock` strictly serializes write mutations (Invariant I4).
/// - `compile_cache` shares preview and Rule Lab compilation outputs by content hash.
#[derive(Clone)]
pub struct Orchestrator {
    proxy_backend: Arc<dyn SystemProxyBackend>,
    #[cfg(test)]
    test_tun_launch: Option<TestTunLaunch>,
    op_lock: Arc<Mutex<()>>,
    cancel_launch: watch::Sender<()>,
    chain_lock: Arc<Mutex<()>>,
    audit_lock: Arc<Mutex<()>>,
    imports: Arc<Mutex<Option<imports::Pending>>>,
    refreshes: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    rule_check: Arc<Mutex<()>>,
    embedded_check: Arc<Mutex<()>>,
    data: Arc<RwLock<OrchestratorData>>,
    snapshot_tx: watch::Sender<RuntimeSnapshot>,
    snapshot_rx: watch::Receiver<RuntimeSnapshot>,
    events: broadcast::Sender<RuntimeSnapshot>,
    exit_denials: broadcast::Sender<exit_protection::Denial>,
    telemetry_tx: broadcast::Sender<TelemetryEvent>,
    _telemetry_keepalive: Arc<broadcast::Receiver<TelemetryEvent>>,
    eval_state_tx: broadcast::Sender<EvalStateSnapshot>,
    latest_eval: watch::Sender<Arc<EvalStateSnapshot>>,
    link_epoch_tx: watch::Sender<u64>,
    eval_history_cache: Arc<std::sync::RwLock<Option<eval_engine::CachedEvalHistory>>>,
    runtime_dns_cache: Arc<local_ops::RuntimeDnsCache>,
    eval_inflight: Arc<Mutex<()>>,
    eval_trigger: Arc<Notify>,
    browser_check: privacy::PendingCheck,
    traffic: Arc<traffic_stats::TrafficTracker>,
    first_run: bool,
    self_hosted: Arc<self_hosted::SelfHostedRuntime>,
}

impl Orchestrator {
    pub fn open() -> RouteResult<Self> {
        let paths = VaultPaths::resolve()?;
        Self::open_with_paths(paths)
    }

    /// Open the vault from a process other than the desktop application.
    ///
    /// Commands that only read store nothing while opening. An unfinished
    /// refresh or server check may belong to a running desktop, and undoing it
    /// would mix old and new state. Commands that write need the vault to themselves, because the
    /// desktop would overwrite their changes from memory. Keep the returned
    /// lock until the command has finished.
    pub fn open_beside_desktop(
        paths: VaultPaths,
        writes: bool,
    ) -> RouteResult<(Self, Option<std::fs::File>)> {
        if !writes {
            return Ok((Self::open_recovered(paths, false)?, None));
        }
        let lock = vault::lock_desktop(&paths)?;
        Ok((Self::open_with_paths(paths)?, Some(lock)))
    }

    pub fn open_with_paths(paths: VaultPaths) -> RouteResult<Self> {
        vault::recover_refresh(&paths)?;
        Self::open_recovered(paths, true)
    }

    fn open_recovered(paths: VaultPaths, owner: bool) -> RouteResult<Self> {
        let mut profiles: Vec<ProfileMeta> = vault::load_json_or_default(&paths.profiles_index)?;
        let mut ids = std::collections::HashSet::new();
        for profile in &mut profiles {
            paths.validate_profile(&profile.id)?;
            if !ids.insert(profile.id.to_ascii_lowercase()) {
                return Err(RouteError::new(
                    FailureStage::StorageIo,
                    "Duplicate profile identifier",
                ));
            }
            // Legacy null also meant "manual only". Only new imports may opt
            // into the default interval. Persist the flag on the next normal write.
            profile.refresh_policy_initialized = true;
            if profile.source_revision != imports::SOURCE_REVISION {
                profile.source_checked = false;
            }
            profile.remote_url_display = profile
                .remote_url_display
                .as_deref()
                .map(subscription::mask_url);
        }
        let overrides: Vec<OverrideLayer> = vault::load_json_or_default(&paths.overrides_index)?;
        let kernels: Vec<KernelVersionRecord> = vault::load_json_or_default(&paths.kernels_index)?;
        let settings_missing = !paths.settings_file.try_exists().unwrap_or(true);
        let first_run = settings_missing && profiles.is_empty();
        let mut settings: AppSettings = vault::load_json_or_default(&paths.settings_file)?;
        if first_run {
            // Persist fresh-install defaults so later launches never repeat first-run setup.
            if owner {
                vault::save_json_atomic(&paths.settings_file, &settings)?;
            }
        } else if settings_missing {
            // Vaults from before launch defaults were on keep their previous opt-out.
            settings.auto_start_kernel = false;
            settings.resume_traffic_on_launch = false;
        }
        settings
            .link_monitor_enabled
            .get_or_insert(settings.auto_eval_interval_mins > 0);
        let self_hosted_records: Vec<core_model::SelfHostedNodeRecord> =
            vault::load_json_or_default(&paths.self_hosted_nodes)?;
        vault::reject_symlink(&paths.self_hosted_patrol)?;
        let mut self_hosted_patrol: self_hosted::patrol::SelfHostedPatrolStore =
            match vault::load_json_or_default(&paths.self_hosted_patrol) {
                Ok(store) => store,
                Err(err) => {
                    tracing::warn!(
                        "Failed loading self-hosted patrol store (resetting to defaults): {}",
                        err
                    );
                    self_hosted::patrol::SelfHostedPatrolStore::default()
                }
            };
        if self_hosted::patrol::normalize_store_on_load(
            &mut self_hosted_patrol,
            &self_hosted_records,
            Utc::now(),
        ) && owner
        {
            let _ = vault::save_json_compact_atomic(&paths.self_hosted_patrol, &self_hosted_patrol);
        }
        settings.local_trusted_cert_pins =
            self_hosted::build_local_trusted_pin_map(&self_hosted_records);
        let scoring_policy = eval_engine::load_policy_document(&paths.scoring_policy_file);
        let eval_history = eval_engine::load_eval_history(&paths.eval_history_file);
        let traffic = traffic_stats::TrafficTracker::open(paths.traffic_stats_file.clone(), owner);
        let last_guard_event = eval_history.guard_events.last().cloned();

        let active_profile_id = profiles.first().map(|p| p.id.clone());
        let active_kernel_id = kernels.first().map(|k| k.id.clone());

        let snapshot = RuntimeSnapshot {
            instance_id: uuid::Uuid::new_v4().to_string(),
            active_profile_id: active_profile_id.clone(),
            active_kernel_id: active_kernel_id.clone(),
            ..Default::default()
        };

        let (snapshot_tx, snapshot_rx) = watch::channel(snapshot.clone());
        let (events, _) = broadcast::channel(64);
        let (telemetry_tx, telemetry_keepalive) = broadcast::channel(32);
        let (eval_state_tx, _) = broadcast::channel(32);
        let (link_epoch_tx, _) = watch::channel(0u64);
        let data = OrchestratorData {
            exit: exit_protection::State::load(&paths)?,
            service_routing: service_routing::State::load(&paths),
            paths,
            state: VaultState {
                profiles,
                overrides,
                kernels,
                settings,
                active_profile_id,
                active_kernel_id,
                previous_kernel_id: None,
            },
            snapshot,
            mode_initialized: false,
            active_kernel: None,
            telemetry_tasks: Vec::new(),
            tun_tasks: Vec::new(),
            tun_allow_lan: None,
            watchdog_task: None,
            compile_cache: HashMap::new(),
            cached_ai_report: None,
            previous_ai_report: None,
            link_check: None,
            link_health: None,
            #[cfg(target_os = "macos")]
            regions: Default::default(),
            link_epoch: 0,
            link_epoch_tx: link_epoch_tx.clone(),
            eval_completed_at: None,
            config_revision: 0,
            eval_route: 0,
            intel_auth_generation: 0,
            eval_history_generation: 0,
            route_changed_at: Utc::now(),
            pending_repair: None,
            eval_running: false,
            last_eval_error: None,
            scoring_policy,
            eval_history,
            consecutive_guard_breaches: 0,
            ai_guard: ai_guard::GuardState::default(),
            last_guard_event,
            service_detail_cache: Default::default(),
            local_cache: LocalTelemetryCache::default(),
            port_ticket: None,
            pending_resume: None,
            launch_session_live: false,
            launch_session_saved: None,
            last_applied_ssid: None,
            self_hosted_records,
            self_hosted_patrol,
        };
        let (latest_eval, _) = watch::channel(Arc::new(Self::build_eval_state_locked(&data, 0)));

        Ok(Self {
            proxy_backend: Arc::new(NativeSystemProxyBackend),
            #[cfg(test)]
            test_tun_launch: None,
            op_lock: Arc::new(Mutex::new(())),
            cancel_launch: watch::Sender::new(()),
            chain_lock: Default::default(),
            audit_lock: Arc::new(Mutex::new(())),
            imports: Default::default(),
            refreshes: Default::default(),
            rule_check: Arc::new(Mutex::new(())),
            embedded_check: Arc::new(Mutex::new(())),
            data: Arc::new(RwLock::new(data)),
            latest_eval,
            link_epoch_tx,
            eval_history_cache: Arc::new(std::sync::RwLock::new(None)),
            runtime_dns_cache: Arc::new(local_ops::RuntimeDnsCache::default()),
            snapshot_tx,
            snapshot_rx,
            events,
            exit_denials: broadcast::channel(16).0,
            telemetry_tx,
            _telemetry_keepalive: Arc::new(telemetry_keepalive),
            eval_state_tx,
            eval_inflight: Arc::new(Mutex::new(())),
            eval_trigger: Arc::new(Notify::new()),
            browser_check: Default::default(),
            traffic,
            first_run,
            self_hosted: Arc::new(self_hosted::SelfHostedRuntime::default()),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_self_hosted_runtime(
        mut self,
        runtime: self_hosted::SelfHostedRuntime,
    ) -> Self {
        self.self_hosted = Arc::new(runtime);
        self
    }

    pub fn subscribe_snapshots(&self) -> broadcast::Receiver<RuntimeSnapshot> {
        self.events.subscribe()
    }

    pub fn watch_snapshots(&self) -> watch::Receiver<RuntimeSnapshot> {
        self.snapshot_tx.subscribe()
    }

    pub fn subscribe_telemetry(&self) -> broadcast::Receiver<TelemetryEvent> {
        self.telemetry_tx.subscribe()
    }

    pub fn subscribe_eval_state(&self) -> broadcast::Receiver<EvalStateSnapshot> {
        self.eval_state_tx.subscribe()
    }

    pub async fn get_eval_state(&self) -> EvalStateSnapshot {
        self.latest_eval_state().as_ref().clone()
    }

    pub async fn set_eval_interval(&self, interval_mins: u32) -> RouteResult<EvalStateSnapshot> {
        // Serialize read/modify/write too. A stale copy can revert a guard decision.
        let _op = self.op_lock.lock().await;
        let mut settings = self.get_settings().await;
        if settings.auto_eval_interval_mins != interval_mins {
            settings.auto_eval_interval_mins = interval_mins;
            self.update_settings_locked(settings).await?;
        }
        Ok(self.get_eval_state().await)
    }

    pub async fn get_cached_ai_readiness(&self) -> Option<core_model::AiReadinessReport> {
        self.data.read().await.cached_ai_report.clone()
    }

    /// Reads the last published snapshot without acquiring the operation lock or performing I/O.
    pub async fn get_snapshot(&self) -> RuntimeSnapshot {
        self.snapshot_rx.borrow().clone()
    }

    pub async fn data_dir(&self) -> PathBuf {
        self.data.read().await.paths.root.clone()
    }

    pub async fn effective_mixed_port(&self) -> u16 {
        if let Some(port) = self.active_mixed_port_nonblocking() {
            return port;
        }
        self.data.read().await.state.settings.mixed_port
    }

    /// Checks for and handles an exit under the same operation lock used for replacing the child.
    /// Returns true when this watchdog no longer has a child to monitor.
    async fn check_unexpected_kernel_exit(&self) -> bool {
        let Ok(_op) = self.op_lock.try_lock() else {
            return false;
        };
        {
            let mut guard = self.data.write().await;
            let Some(handle) = guard.active_kernel.as_mut() else {
                return true;
            };
            let Some(status) = handle.try_wait_exit().ok().flatten() else {
                return false;
            };
            let tail = sync_backup::redact_diagnostic_text(&handle.recent_logs_text(10));
            guard.watchdog_task.take(); // do not abort this task
            guard.detach_kernel();
            guard.paths.purge_kernel_configs();
            guard.snapshot.kernel = KernelState::Error {
                stage: "kernel_runtime".into(),
                message: format!("sing-box exited unexpectedly ({status}): {tail}"),
            };
        }
        let restore = self.restore_proxy_locked().await;
        let mut guard = self.data.write().await;
        guard.snapshot.last_error = restore.err();
        self.publish_locked(&mut guard);
        true
    }

    fn spawn_kernel_watchdog(&self) -> tokio::task::JoinHandle<()> {
        let orch = self.clone();
        tokio::spawn(async move {
            let start = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
            let mut interval =
                tokio::time::interval_at(start, std::time::Duration::from_millis(500));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if orch.check_unexpected_kernel_exit().await {
                    break;
                }
            }
        })
    }

    /// Sweep even when automatic monitoring and subscriptions are disabled.
    pub fn spawn_retention(&self) -> tokio::task::JoinHandle<()> {
        let orch = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                // Serialize rotation with TUN preparation and manual history clearing.
                let _op = orch.op_lock.lock().await;
                let dir = {
                    let mut data = orch.data.write().await;
                    let now = Utc::now();
                    if let Some(kernel) = &data.active_kernel {
                        kernel.expire_logs(now - chrono::Duration::hours(24));
                    }
                    let last = data.last_guard_event.as_ref().map(|e| e.id.clone());
                    let before_counts = (
                        data.eval_history.points.len(),
                        data.eval_history.guard_events.len(),
                    );
                    if let Err(error) = eval_engine::expire(&mut data, now) {
                        tracing::warn!(%error,"Could not prune assessment history");
                    }
                    if before_counts
                        != (
                            data.eval_history.points.len(),
                            data.eval_history.guard_events.len(),
                        )
                    {
                        orch.invalidate_eval_history_cache();
                    }
                    if data.last_guard_event.as_ref().map(|e| &e.id) != last.as_ref() {
                        orch.publish_eval_locked(&mut data);
                    }
                    data.paths.run_dir.clone()
                };
                let _ = tokio::task::spawn_blocking(move || retention::sweep(&dir)).await;
            }
        })
    }

    pub fn spawn_subscription_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let orch = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                orch.refresh_due_subscriptions().await;
                orch.check_managed_rule_updates().await;
            }
        })
    }

    /// Background task that checks for official `sing-box` updates on startup (after a short delay)
    /// and every 12 hours when `AppSettings.auto_update_kernel` is enabled.
    pub fn spawn_kernel_auto_updater(&self) -> tokio::task::JoinHandle<()> {
        let orch = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(12 * 3600));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let (selected, use_proxy) = {
                    let guard = orch.data.read().await;
                    if !kernels::auto_update_allowed(&guard.state) {
                        continue;
                    }
                    (guard.state.active_kernel_id.clone(), guard.snapshot.kernel_ready)
                };
                if let Ok(info) = orch.check_kernel_update().await
                    && info.has_update
                {
                    let _ = orch.install_latest_kernel(use_proxy, selected, true).await;
                }
            }
        })
    }

    /// Check the independent launchd session before deciding whether its
    /// proxy lease is stale. Never interrupt a verified dual takeover on restart.
    pub async fn initialize_and_reconcile(&self) -> RouteResult<RuntimeSnapshot> {
        self.initialize_with_tun(|| LaunchdTunProvider.status()).await
    }

    async fn initialize_with_tun(
        &self,
        inspect: impl Fn() -> TunComponentStatus + Clone + Send + Sync + 'static,
    ) -> RouteResult<RuntimeSnapshot> {
        // Stop can arrive during discovery, before the first port check.
        let cancel = self.cancel_launch.subscribe();
        let _op = self.op_lock.lock().await;
        let (ledger_path, cores_dir, kernels, tun_stack) = {
            let guard = self.data.read().await;
            (
                guard.paths.recovery_ledger.clone(),
                guard.paths.cores_dir.clone(),
                guard.state.kernels.clone(),
                guard.state.settings.tun_stack.clone(),
            )
        };
        let discovered = tokio::task::spawn_blocking(move || {
            kernels::discover(&cores_dir, kernels, std::env::current_exe().ok().as_deref())
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::KernelPreflight, e.to_string()))?;

        let tun_status = tokio::task::spawn_blocking(inspect.clone()).await.ok();
        // A quarantined service store cannot authorize a launch. It must not
        // displace a separately verified legacy session either. Preserve the
        // proxy ledger unless that session really answers on both listeners.
        let unresolved_tun = tun_status.as_ref().is_none_or(|state| {
            state.running_pid.is_some() || !state.active_utun.is_empty()
        });
        let (conflict, needs_proof) = {
            let data = self.data.read().await;
            let protected = unresolved_tun || data.service_routing.kill_switch_active();
            (
                protected && (!data.service_routing.can_probe_ordinary_tun()
                    || data.has_saved_service_tun()),
                protected && data.service_routing.recovery_required,
            )
        };
        let recovered = if conflict {
            None
        } else {
            self.recover_tun(tun_status, tun_stack).await
        };
        if conflict || (needs_proof && !recovered.as_ref().is_some_and(|tun| {
            tun.controller.is_some() && tun.plan.is_some()
        })) {
            let mut data = self.data.write().await;
            // A blocked launch must not replay these requests on a later boot.
            let _ = launch::take_session(&data);
            let _ = app_update::take_session(&data);
            if unresolved_tun {
                data.snapshot.tun = TunState::ResidualDetected {
                    detail: "已检测到未核实的 TUN 会话，服务路由未接管。".into(),
                };
            }
            data.launch_session_live = false;
            data.snapshot.last_error = Some(RouteError::new(
                FailureStage::KernelPreflight,
                "服务路由与现有 TUN 或断线保护不兼容，已暂停自动接管。原系统限制保持不变。",
            ).with_code("protection_conflict"));
            return Ok(self.publish_locked(&mut data));
        }
        let verified_port = recovered.as_ref().and_then(|tun| match tun.state {
            TunState::Active { mixed_port, .. } if tun.controller.is_some() => mixed_port,
            _ => None,
        });
        let backend = self.proxy_backend.clone();
        let proxy = tokio::task::spawn_blocking(move || -> RouteResult<SystemProxyState> {
            let controller = SystemProxyController::new(backend);
            if let Some(mixed_port) = verified_port
                && let Some(services) = controller.resume_tun_proxy(&ledger_path, mixed_port)?
            {
                return Ok(SystemProxyState::Active { services, mixed_port, verified_at: Utc::now() });
            }
            let report = controller.restore_from_ledger(&ledger_path)?;
            Ok(if report.conflicts.is_empty() {
                SystemProxyState::Disabled
            } else {
                SystemProxyState::Conflict { conflicts: report.conflicts }
            })
        }).await.map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))?;
        let (snap, maybe_auto_profile, resume, update) = {
            let mut guard = self.data.write().await;
            guard.snapshot.system_proxy = proxy.unwrap_or_else(|err| {
                let message = err.to_string();
                guard.snapshot.last_error = Some(err);
                SystemProxyState::Error { message }
            });

            let lost_selection = discovered.as_ref().is_some_and(|records| {
                guard.state.active_kernel_id.as_ref().is_some_and(|id| {
                    !records.iter().any(|record| record.id == *id)
                })
            });
            if lost_selection {
                guard.snapshot.last_error = Some(RouteError::new(
                    FailureStage::KernelPreflight,
                    "内置内核缺失或未通过校验，请重新安装应用或选择其他内核",
                ));
            }
            if let Some(records) = discovered
                && let Err(error) = guard.commit_kernels(records)
            {
                guard.snapshot.last_error = Some(error);
            }

            if let Some(tun) = recovered {
                guard.snapshot.tun = tun.state;
                guard.tun_allow_lan = tun.allow_lan;
                if let TunState::Active {
                    profile_id: Some(id),
                    ..
                } = &guard.snapshot.tun
                {
                    let id = id.clone();
                    guard.state.active_profile_id = Some(id.clone());
                    guard.snapshot.active_profile_id = Some(id);
                }
                if let Some((client, mode)) = tun.controller {
                    if let Some(plan) = tun.plan {
                        self.attach_tun_protection(&mut guard, &client, plan);
                    }
                    self.attach_tun_controller(&mut guard, client, mode);
                } else {
                    self.watch_tun_presence(&mut guard, inspect, true);
                }
            }

            // Always consume last quit's one-shot intent, even when a chain
            // recovery prevents startup. Never defer it to a later launch.
            let resume = launch::take_session(&guard);
            let update = app_update::take_session(&guard);
            if local_ai::reconcile(&mut guard).is_err() {
                guard.launch_session_live = false;
                guard.snapshot.last_error = Some(RouteError::new(
                    FailureStage::KernelPreflight,
                    "AI 修复未确认，已暂停自动启动。请在通用设置中检查恢复记录。",
                ));
                return Ok(self.publish_locked(&mut guard));
            }
            let recovery = chain::recovery_profile(&guard.paths);
            let pending_chain = !matches!(recovery, Ok(None));
            // An interrupted chain change must not be replayed by a recreated session.
            guard.launch_session_live = !pending_chain;
            if pending_chain {
                // Expose the owning profile for inspection without starting it.
                if let Ok(Some(id)) = recovery
                    && guard.active_kernel.is_none()
                    && matches!(guard.snapshot.tun, TunState::Disabled)
                    && guard.profile(&id).is_ok()
                {
                    guard.state.active_profile_id = Some(id.clone());
                    guard.snapshot.active_profile_id = Some(id);
                }
                guard.snapshot.last_error = Some(RouteError::new(
                    FailureStage::KernelPreflight,
                    "上次链路变更未确认，已暂停自动启动。请到偏好设置的链式代理中检查。",
                ));
                return Ok(self.publish_locked(&mut guard));
            }
            if guard.service_routing.recovery_required {
                guard.launch_session_live = false;
                guard.snapshot.last_error = Some(
                    RouteError::new(
                        FailureStage::KernelPreflight,
                        guard
                            .service_routing
                            .recovery_reason
                            .clone()
                            .unwrap_or_else(|| {
                                "服务路由策略存在未确认的恢复记录，已暂停自动启动。请在「出口保护」检查并恢复。"
                                    .into()
                            }),
                    )
                    .with_code("recovery_required"),
                );
                return Ok(self.publish_locked(&mut guard));
            }
            let auto_profile = if guard.state.settings.auto_start_kernel
                && !lost_selection
                && guard.state.active_kernel_id.is_some()
                && matches!(guard.snapshot.tun, TunState::Disabled)
            {
                resume
                    .as_ref()
                    .map(|session| session.profile_id.clone())
                    .or_else(|| guard.state.active_profile_id.clone())
                    .filter(|id| guard.profile(id).is_ok_and(|p| !p.pending_activation))
            } else {
                None
            };

            (self.publish_locked(&mut guard), auto_profile, resume, update)
        };

        // A verified update carries its own one-shot intent, including staying stopped.
        if let Some(update) = update {
            return Ok(self.resume_update_locked(update, cancel).await);
        }

        if let Some(pid) = maybe_auto_profile {
            return Ok(self.start_on_launch_locked(&pid, resume, cancel).await);
        }

        Ok(snap)
    }

    pub async fn list_profiles(&self) -> Vec<ProfileMeta> {
        self.audit_legacy_sources().await;
        self.data.read().await.state.profiles.clone()
    }

    pub async fn list_overrides(&self) -> Vec<OverrideLayer> {
        self.data.read().await.state.overrides.clone()
    }

    pub async fn list_kernels(&self) -> Vec<KernelVersionRecord> {
        self.data.read().await.state.kernels.clone()
    }

    pub async fn get_settings(&self) -> AppSettings {
        self.data.read().await.state.settings.clone()
    }

    pub async fn update_settings(&self, settings: AppSettings) -> RouteResult<AppSettings> {
        self.update_settings_inner(settings, false).await
    }

    /// The preferences form doesn't own process rules. Don't undo a repair
    /// (or a concurrent rule editor) when an old form saves another field.
    pub async fn update_preferences(&self, settings: AppSettings) -> RouteResult<AppSettings> {
        self.update_settings_inner(settings, true).await
    }

    async fn update_settings_inner(&self, mut settings: AppSettings, from_preferences: bool) -> RouteResult<AppSettings> {
        let _op = self.op_lock.lock().await;
        // This form has no guard approval. A stale settings view must not re-arm
        // an automation paused by a manual choice or overwrite a newer decision.
        {
            let data = self.data.read().await;
            if settings.chain_proxies != data.state.settings.chain_proxies
                || settings.profile_chains != data.state.settings.profile_chains
            {
                return Err(chain::stale());
            }
            if from_preferences {
                settings.app_route_rules.clone_from(&data.state.settings.app_route_rules);
            }
            settings.ai_guard = data.state.settings.ai_guard.clone();
            settings.scoring_profile_mode = data.state.settings.scoring_profile_mode;
            settings.scoring_policy_url = data.state.settings.scoring_policy_url.clone();
            settings.local_trusted_cert_pins =
                data.state.settings.local_trusted_cert_pins.clone();
        }
        self.update_settings_locked(settings).await
    }

    async fn update_settings_locked(&self, settings: AppSettings) -> RouteResult<AppSettings> {
        let (settings, bypass_changed) = self.commit_settings_locked(settings).await?;
        if bypass_changed {
            self.reconcile_active_system_proxy_bypass().await?;
        }
        Ok(settings)
    }

    /// Every reason to refuse settings that does not depend on writing them.
    fn check_settings(data: &OrchestratorData, settings: &AppSettings) -> RouteResult<()> {
        if settings.mixed_port == 0 {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "混合代理端口必须在 1–65535 之间",
            ));
        }
        singbox_compiler::validate_dns_settings(settings)?;
        #[cfg(target_os = "macos")]
        {
            let old = &data.state.settings;
            let enabled = settings.link_monitor_enabled.or(old.link_monitor_enabled);
            if (old.link_monitor_enabled != enabled || link_monitor::targets_changed(old, settings))
                && tun_provider::protection::policy().is_some_and(|p| p.region.is_some())
            {
                return Err(RouteError::new(FailureStage::TunStart, "当前保护策略不允许此操作。请先在概览解除保护。"));
            }
        }
        service_routing::ensure_settings_compatible(data, settings)
    }

    /// Returns the stored settings and whether the system proxy bypass changed.
    async fn commit_settings_locked(
        &self,
        mut settings: AppSettings,
    ) -> RouteResult<(AppSettings, bool)> {
        settings.test_timeout_ms = settings.test_timeout_ms.clamp(500, 60_000);
        settings.tun.mtu = settings.tun.mtu.clamp(1280, 9000);
        if !settings.auto_start_kernel {
            settings.resume_traffic_on_launch = false;
        }
        if !matches!(
            settings.log_level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error" | "fatal" | "panic"
        ) {
            settings.log_level = "info".to_string();
        }
        settings.tun_stack = settings.tun.stack.clone();
        let bypass_changed = {
            let mut data = self.data.write().await;
            Self::check_settings(&data, &settings)?;
            let old = &data.state.settings;
            let interval = old.auto_eval_interval_mins != settings.auto_eval_interval_mins;
            settings.link_monitor_enabled =
                settings.link_monitor_enabled.or(old.link_monitor_enabled);
            let monitor = old.link_monitor_enabled != settings.link_monitor_enabled
                || link_monitor::targets_changed(old, &settings);
            let bypass = old.system_proxy_bypass != settings.system_proxy_bypass;
            let scoring = old.scoring_profile_mode != settings.scoring_profile_mode;
            let guard = old.ai_guard != settings.ai_guard;
            let intel = old.external_intel_enabled != settings.external_intel_enabled;
            data.edit_settings(|current| current.clone_from(&settings))?;
            launch::sync_session(&mut data);
            // The settings commit is durable even if applying the bypass later fails.
            if monitor {
                data.reset_link();
            }
            if intel {
                self.invalidate_intel_auth(&mut data);
            } else if scoring || guard {
                self.invalidate_ai_report(&mut data);
            } else if interval || monitor {
                self.publish_eval_locked(&mut data);
            }
            if interval {
                self.eval_trigger.notify_one();
            } else if scoring || guard || intel {
                self.notify_eval_auto_locked(&data);
            }
            bypass
        };
        Ok((settings, bypass_changed))
    }

    /// Formal Invariant I3 Extension: When macOS System Proxy is already active and
    /// `system_proxy_bypass` changes (e.g. Tailscale coexistence or Settings edit), immediately
    /// push the diff to live macOS services while preserving `true_original` in RecoveryLedger.
    pub(crate) async fn reconcile_active_system_proxy_bypass(&self) -> RouteResult<()> {
        let result = self.update_owned_proxy_locked(None).await;
        let mut guard = self.data.write().await;
        if let Err(err) = &result {
            guard.snapshot.last_error = Some(err.clone());
        }
        self.publish_locked(&mut guard);
        result
    }

    pub async fn register_kernel(
        &self,
        name: String,
        path: String,
        source: KernelSource,
    ) -> RouteResult<KernelVersionRecord> {
        let _op = self.op_lock.lock().await;
        let id = format!("kern-{}", uuid::Uuid::new_v4());
        let record = tokio::task::spawn_blocking(move || {
            inspect_kernel_binary(id, name, Path::new(&path), source)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::KernelPreflight, e.to_string()))??;

        let mut guard = self.data.write().await;
        let mut kernels = guard.state.kernels.clone();
        kernels.insert(0, record.clone());
        guard.commit_kernels(kernels)?;
        self.publish_locked(&mut guard);
        Ok(record)
    }

    pub async fn switch_kernel(&self, kernel_id: &str) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        guard.select_kernel(kernel_id)?;
        self.publish_locked(&mut guard);
        Ok(())
    }

    pub async fn rollback_kernel(&self) -> RouteResult<String> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        let prev = guard.state.previous_kernel_id.clone().ok_or_else(|| {
            RouteError::new(
                FailureStage::Rollback,
                "No previous kernel version recorded to roll back to",
            )
        })?;
        guard.select_kernel(&prev)?;
        self.publish_locked(&mut guard);
        Ok(prev)
    }

    pub async fn delete_kernel(&self, kernel_id: &str) -> RouteResult<Vec<KernelVersionRecord>> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        if guard.state.kernels.iter().any(|k| k.id == kernel_id && k.source == KernelSource::Bundled) {
            return Err(RouteError::new(FailureStage::KernelPreflight, "Bundled kernel cannot be removed"));
        }
        if guard.state.active_kernel_id.as_deref() == Some(kernel_id)
            && (guard.active_kernel.is_some()
                || !matches!(guard.snapshot.tun, TunState::Disabled | TunState::Error { .. }))
        {
            return Err(RouteError::new(
                FailureStage::KernelPreflight,
                "当前内核正在运行，请先停止内核或 TUN 后再删除",
            ));
        }
        let mut kernels = guard.state.kernels.clone();
        kernels.retain(|k| k.id != kernel_id);
        guard.commit_kernels(kernels)?;
        self.publish_locked(&mut guard);
        Ok(guard.state.kernels.clone())
    }

    pub async fn check_kernel_update(&self) -> RouteResult<KernelUpdateInfo> {
        let (current_version, proxy_addr) = {
            let guard = self.data.read().await;
            let current = guard
                .state
                .active_kernel_id
                .as_ref()
                .and_then(|id| guard.state.kernels.iter().find(|k| &k.id == id))
                .map(|k| k.version.clone());
            let proxy = match &guard.snapshot.kernel {
                KernelState::Running { mixed_port, .. } if guard.snapshot.kernel_ready => {
                    Some(format!("127.0.0.1:{mixed_port}"))
                }
                _ => None,
            };
            (current, proxy)
        };
        check_latest_singbox_release(current_version.as_deref(), proxy_addr.as_deref()).await
    }

    /// Downloads the latest official `sing-box` release into the private `cores/` vault,
    /// verifies its version & SHA-256, activates it while keeping the previous kernel for rollback,
    /// and hot-reloads the running profile if one was active.
    pub async fn download_latest_kernel(
        &self,
        use_local_proxy: bool,
    ) -> RouteResult<KernelVersionRecord> {
        let selected = self.data.read().await.state.active_kernel_id.clone();
        self.install_latest_kernel(use_local_proxy, selected, false).await
    }

    // Background checks must not supersede a manual choice made during network I/O.
    async fn install_latest_kernel(
        &self,
        use_local_proxy: bool,
        selected: Option<String>,
        automatic: bool,
    ) -> RouteResult<KernelVersionRecord> {
        let (cores_dir, proxy_addr) = {
            let guard = self.data.read().await;
            if guard.state.active_kernel_id != selected
                || (automatic && !kernels::auto_update_allowed(&guard.state))
            {
                return Err(RouteError::new(FailureStage::KernelPreflight, "Kernel selection changed"));
            }
            (guard.paths.cores_dir.clone(), guard.subscription_proxy(use_local_proxy)?)
        };
        // Do not starve the watchdog or prevent Stop while waiting for the network.
        let record = download_and_install_singbox(&cores_dir, proxy_addr.as_deref()).await?;
        let _op = self.op_lock.lock().await;
        let reload_profile_id = {
            let mut guard = self.data.write().await;
            if guard.state.active_kernel_id != selected
                || (automatic && !kernels::auto_update_allowed(&guard.state))
            {
                return Err(RouteError::new(
                    FailureStage::KernelPreflight,
                    "下载期间已切换内核，已取消自动激活",
                ));
            }
            let mut kernels = guard.state.kernels.clone();
            kernels.retain(|k| k.id != record.id);
            kernels.insert(0, record.clone());
            guard.commit_kernels(kernels)?;
            self.publish_locked(&mut guard);

            guard.active_kernel.as_ref().map(|k| k.profile_id.clone())
        };

        if let Some(pid) = reload_profile_id {
            self.start_profile_locked(&pid).await?;
        }
        Ok(record)
    }

    pub async fn import_profile_text(
        &self,
        name: String,
        raw_content: String,
        remote_url: Option<String>,
    ) -> RouteResult<ProfileMeta> {
        self.import_profile(name, raw_content, remote_url, None, None, false)
            .await
    }

    async fn import_profile(
        &self,
        name: String,
        raw_content: String,
        remote_url: Option<String>,
        userinfo: Option<core_model::SubscriptionUserInfo>,
        download_via_proxy: Option<bool>,
        skip_unsupported: bool,
    ) -> RouteResult<ProfileMeta> {
        let _op = self.op_lock.lock().await;
        let (overrides, settings, paths) = {
            let guard = self.data.read().await;
            (
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
            )
        };

        let profile = backup::StoredProfile {
            id: None,
            name,
            raw: raw_content,
            update_interval_secs: remote_url.as_ref().map(|_| refresh::DEFAULT_INTERVAL_SECS),
            remote_url,
            download_via_proxy,
            skip_unsupported,
        };
        let mut meta = Self::stage_profile(&paths, profile, overrides, settings).await?;
        meta.subscription_userinfo = userinfo;
        let id = meta.id.clone();
        let mut guard = self.data.write().await;
        let mut profiles = guard.state.profiles.clone();
        profiles.push(meta.clone());
        if let Err(e) = vault::save_json_atomic(&guard.paths.profiles_index, &profiles) {
            drop(guard);
            if meta.has_remote_url {
                sync_backup::delete_secret(&paths.root, &format!("sub-url-{id}"));
            }
            let _ = std::fs::remove_dir_all(paths.profile_dir(&id));
            return Err(e);
        }
        guard.config_revision += 1;
        guard.state.profiles = profiles;
        if guard.state.active_profile_id.is_none() {
            guard.state.active_profile_id = Some(id.clone());
            guard.snapshot.active_profile_id = Some(id);
        }
        self.publish_locked(&mut guard);
        Ok(meta)
    }

    // No index publication until all inputs compile and the private files exist.
    async fn stage_profile(
        paths: &VaultPaths,
        profile: backup::StoredProfile,
        overrides: Vec<OverrideLayer>,
        settings: AppSettings,
    ) -> RouteResult<ProfileMeta> {
        let backup::StoredProfile {
            id,
            name,
            raw: raw_content,
            remote_url,
            update_interval_secs,
            download_via_proxy,
            skip_unsupported,
        } = profile;
        let remote_url = remote_url
            .as_deref()
            .map(subscription::normalize)
            .transpose()?;
        let wrapped = remote_url
            .as_deref()
            .is_some_and(singbox_compiler::source::is_wrapped);
        let id = id.unwrap_or_else(|| format!("prof-{}", uuid::Uuid::new_v4()));
        let id_clone = id.clone();
        let (source_kind, raw_content, compilation) = tokio::task::spawn_blocking(move || {
            let kind = singbox_compiler::detect_source_kind(&raw_content)?;
            if wrapped && kind != SourceKind::UriList {
                return Err(imports::invalid("sub:// 链接需要节点列表。"));
            }
            let out = singbox_compiler::compile_profile(
                &id_clone,
                &raw_content,
                kind,
                &overrides,
                &settings,
                None,
                None,
            )?;
            Ok((kind, raw_content, out))
        })
        .await
        .map_err(|_| imports::invalid("配置编译失败。"))??;

        paths.validate_profile(&id)?;
        vault::write_bytes_atomic(&paths.profile_raw_path(&id), raw_content.as_bytes())?;
        vault::write_bytes_atomic(
            &paths.profile_compiled_path(&id),
            compilation.compiled_pretty.as_bytes(),
        )?;

        let has_remote_url = remote_url.is_some();
        let remote_url_display = remote_url.as_deref().map(crate::subscription::mask_url);
        if let Some(ref url) = remote_url {
            sync_backup::store_secret(&paths.root, &format!("sub-url-{id}"), url)?;
        }

        let proxy_count = singbox_compiler::source::proxy_count(&compilation.compiled_json);
        let rule_count = compilation.provenance.len();

        let meta = ProfileMeta {
            id: id.clone(),
            name,
            source_kind,
            has_remote_url,
            remote_url_display,
            refresh_policy_initialized: true,
            update_interval_secs: update_interval_secs.filter(|&s| !wrapped && s >= 300),
            wrapped,
            download_via_proxy,
            skip_unsupported,
            pending_activation: true,
            source_checked: true,
            source_revision: imports::SOURCE_REVISION,
            requires_certificate_probe: pinning::required(&compilation.compiled_json),
            migration_notice: None,
            refresh_failures: 0,
            retry_after: None,
            refresh_notice: None,
            refresh_paused: false,
            subscription_userinfo: None,
            last_updated_at: Some(Utc::now()),
            last_compiled_hash: Some(compilation.sha256.clone()),
            last_known_good_hash: None,
            proxy_count,
            rule_count,
        };

        Ok(meta)
    }

    pub async fn import_profile_url(
        &self,
        name: String,
        url: String,
        use_local_proxy: bool,
    ) -> RouteResult<ProfileMeta> {
        let proxy_addr = self.data.read().await.subscription_proxy(use_local_proxy)?;
        let fetched = crate::subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
        self.import_profile(
            name,
            fetched.body,
            Some(url),
            fetched.userinfo,
            Some(use_local_proxy),
            false,
        )
        .await
    }

    pub async fn set_profile_update_interval(
        &self,
        profile_id: &str,
        interval_secs: Option<u64>,
    ) -> RouteResult<ProfileMeta> {
        self.set_download_policy(profile_id, interval_secs, None)
            .await
    }

    pub async fn set_download_policy(
        &self,
        profile_id: &str,
        interval_secs: Option<u64>,
        via: Option<bool>,
    ) -> RouteResult<ProfileMeta> {
        self.edit_subscription(profile_id, String::new(), None, Some((interval_secs, via)))
            .await
    }

    pub async fn save_override(&self, layer: OverrideLayer) -> RouteResult<Vec<OverrideLayer>> {
        if layer.id.trim().is_empty() {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "Override ID cannot be empty",
            ));
        }
        if layer.content.len() > 16 * 1024 * 1024 {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "Override content exceeds 16 MiB limit",
            ));
        }
        let _op = self.op_lock.lock().await;
        let mut layers = self.list_overrides().await;
        if let Some(existing) = layers.iter_mut().find(|o| o.id == layer.id) {
            *existing = layer;
        } else {
            layers.push(layer);
        }
        self.store_overrides_locked(layers.clone()).await?;
        Ok(layers)
    }

    /// The caller holds `op_lock`.
    async fn store_overrides_locked(&self, layers: Vec<OverrideLayer>) -> RouteResult<()> {
        self.check_override_names(&layers).await?;
        self.data.write().await.save_overrides(layers)
    }

    /// An override can add nodes too, so a dropped chain keeps its name against
    /// it as well (I88).
    async fn check_override_names(&self, layers: &[OverrideLayer]) -> RouteResult<()> {
        let (paths, profiles, settings, before) = {
            let guard = self.data.read().await;
            let state = &guard.state;
            (guard.paths.clone(), state.profiles.clone(), state.settings.clone(), state.overrides.clone())
        };
        let after = layers.to_vec();
        tokio::task::spawn_blocking(move || {
            for profile in profiles {
                let id = &profile.id;
                let removed = chain::removed_names(&paths, id)?;
                if !refresh::reserves_names(&settings, id, &removed) {
                    continue;
                }
                let Ok(raw) = std::fs::read_to_string(paths.profile_raw_path(id)) else {
                    continue;
                };
                let compile = |layers: &[OverrideLayer]| {
                    singbox_compiler::compile_profile(
                        id, &raw, profile.source_kind, layers, &settings, None, None,
                    )
                };
                // A result that does not compile cannot start and takes no name.
                if let Ok(new) = compile(&after) {
                    let old = compile(&before).map_or(Value::Null, |out| out.compiled_json);
                    refresh::check_released_names(&old, &new.compiled_json, &settings, id, &removed)?;
                }
            }
            Ok::<_, RouteError>(())
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))?
    }

    /// Reorder only if the list is still what the UI saw. Content stays server-owned.
    pub async fn reorder_overrides(&self, ids: Vec<String>) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let mut layers = self.list_overrides().await;
        let positions: HashMap<_, _> = ids.iter().enumerate().map(|(i, id)| (id, i)).collect();
        if positions.len() != ids.len()
            || ids.len() != layers.len()
            || layers.iter().any(|ov| !positions.contains_key(&ov.id))
        {
            return Err(RouteError::new(
                FailureStage::StorageIo,
                "覆写列表已变化，请刷新后重试",
            ));
        }
        for layer in &mut layers {
            layer.order = (positions[&layer.id] + 1) as i32;
        }
        self.store_overrides_locked(layers).await
    }

    pub async fn delete_override(&self, id: &str) -> RouteResult<Vec<OverrideLayer>> {
        let _op = self.op_lock.lock().await;
        let mut layers = self.list_overrides().await;
        layers.retain(|o| o.id != id);
        self.store_overrides_locked(layers.clone()).await?;
        Ok(layers)
    }

    /// Imports a remote YAML / JSON / JS override script from a URL and persists it as an OverrideLayer.
    pub async fn import_override_url(
        &self,
        name: String,
        url: String,
        scope: OverrideScope,
        profile_id: Option<String>,
        use_local_proxy: bool,
    ) -> RouteResult<OverrideLayer> {
        let trimmed_url = url.trim().to_string();
        if trimmed_url.is_empty() {
            return Err(RouteError::new(
                FailureStage::SubscriptionFetch,
                "Override URL cannot be empty",
            ));
        }

        let proxy_addr = self.data.read().await.subscription_proxy(use_local_proxy)?;
        let fetched =
            crate::subscription::fetch_subscription(&trimmed_url, proxy_addr.as_deref()).await?;
        let kind = detect_override_kind(&trimmed_url, &fetched.body);
        let display_name = if name.trim().is_empty() {
            infer_override_name_from_url(&trimmed_url)
        } else {
            name.trim().to_string()
        };

        let _op = self.op_lock.lock().await;
        let mut layers = self.list_overrides().await;
        let next_order = layers
            .iter()
            .map(|o| o.order)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let layer = OverrideLayer {
            id: format!("ov-{}", uuid::Uuid::new_v4()),
            name: display_name,
            scope,
            profile_id,
            kind,
            enabled: kind != OverrideKind::JsScript,
            order: next_order,
            content: fetched.body,
            remote_url: Some(trimmed_url),
            updated_at: Utc::now(),
        };
        layers.push(layer.clone());
        self.store_overrides_locked(layers).await?;
        Ok(layer)
    }

    /// Re-fetches a remote OverrideLayer from its stored `remote_url`.
    pub async fn refresh_override(
        &self,
        id: &str,
        use_local_proxy: bool,
    ) -> RouteResult<OverrideLayer> {
        let (url, proxy_addr, previous) = {
            let guard = self.data.read().await;
            let ov = guard
                .state
                .overrides
                .iter()
                .find(|o| o.id == id)
                .ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Override not found"))?;
            let url = ov
                .remote_url
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::SubscriptionFetch,
                        "This override has no remote URL to refresh",
                    )
                })?;
            (url, guard.subscription_proxy(use_local_proxy)?, ov.clone())
        };

        let fetched = crate::subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
        let detected_kind = detect_override_kind(&url, &fetched.body);

        let _op = self.op_lock.lock().await;
        let mut layers = self.list_overrides().await;
        let ov = layers
            .iter_mut()
            .find(|o| o.id == id)
            .filter(|o| **o == previous)
            .ok_or_else(|| {
                RouteError::new(
                    FailureStage::SubscriptionFetch,
                    "拉取期间覆写已修改或删除，已放弃本次更新",
                )
            })?;
        if detected_kind == OverrideKind::JsScript
            && (ov.kind != detected_kind || ov.content != fetched.body)
        {
            ov.enabled = false;
        }
        ov.content = fetched.body;
        ov.kind = detected_kind;
        ov.updated_at = Utc::now();
        let updated = ov.clone();
        self.store_overrides_locked(layers).await?;
        Ok(updated)
    }

    /// Memoized preview compilation.
    pub async fn preview_compile(&self, profile_id: &str) -> RouteResult<CompilationOutput> {
        let arc = self.preview_compile_cached(profile_id).await?;
        Ok(arc.output().clone())
    }

    pub(crate) async fn preview_compile_cached(
        &self,
        profile_id: &str,
    ) -> RouteResult<Arc<RuleLabPreview>> {
        let (source_kind, raw, prev_path, overrides, settings) = {
            let guard = self.data.read().await;
            let profile = guard.profile(profile_id)?;
            let raw =
                std::fs::read_to_string(guard.paths.profile_raw_path(profile_id)).map_err(|e| {
                    RouteError::new(FailureStage::StorageIo, "Failed reading raw profile")
                        .with_detail(e.to_string())
                })?;
            (
                profile.source_kind,
                raw,
                guard.paths.profile_lkg_path(profile_id),
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
            )
        };

        let lkg_stamp = std::fs::metadata(&prev_path)
            .ok()
            .map(|m| {
                let len = m.len();
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                (len, mtime)
            })
            .unwrap_or((0, 0));

        let cache_key = compute_compile_cache_key(
            profile_id,
            source_kind,
            &raw,
            &overrides,
            &settings,
            lkg_stamp,
        )?;
        {
            let guard = self.data.read().await;
            if let Some(hit) = guard.compile_cache.get(&cache_key) {
                return Ok(Arc::clone(hit));
            }
        }

        let pid_owned = profile_id.to_string();
        let compiled = tokio::task::spawn_blocking(move || {
            let prev = std::fs::read_to_string(prev_path)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok());
            singbox_compiler::compile_profile(
                &pid_owned,
                &raw,
                source_kind,
                &overrides,
                &settings,
                None,
                prev.as_ref(),
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

        let arc = Arc::new(RuleLabPreview::new(compiled));
        let mut guard = self.data.write().await;
        if guard.compile_cache.len() >= 16 {
            guard.compile_cache.clear();
        }
        guard.compile_cache.insert(cache_key, Arc::clone(&arc));
        Ok(arc)
    }

    pub async fn get_profile_raw(&self, profile_id: &str) -> RouteResult<String> {
        let path = {
            let guard = self.data.read().await;
            guard.profile(profile_id)?;
            guard.paths.profile_raw_path(profile_id)
        };
        tokio::task::spawn_blocking(move || {
            std::fs::read_to_string(path).map_err(|e| {
                RouteError::new(FailureStage::StorageIo, "Failed reading profile source")
                    .with_detail(e.to_string())
            })
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))?
    }

    pub async fn profile_source(&self, profile_id: &str) -> RouteResult<ProfileSource> {
        let raw = self.get_profile_raw(profile_id).await?;
        let version = singbox_compiler::service_routing::source_content_sha256(&raw);
        Ok(ProfileSource { raw, version })
    }

    pub async fn save_profile_raw(
        &self,
        profile_id: &str,
        raw_content: String,
        expected_version: &str,
    ) -> RouteResult<ProfileMeta> {
        let _op = self.op_lock.lock().await;
        let source_kind = singbox_compiler::detect_source_kind(&raw_content)?;
        let (old_kind, overrides, settings, paths, svc_bindings) = {
            let guard = self.data.read().await;
            let p = guard.profile(profile_id)?;
            if p.wrapped && source_kind != SourceKind::UriList {
                return Err(imports::invalid("sub:// 链接需要节点列表。"));
            }
            (
                p.source_kind,
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
                guard.service_routing.bindings_for_profile(profile_id),
            )
        };

        let referenced = !svc_bindings.is_empty();
        let svc_renamed = if referenced {
            let p_check = paths.clone();
            let pid_check = profile_id.to_string();
            let raw_check = raw_content.clone();
            let ov_check = overrides.clone();
            tokio::task::spawn_blocking(move || {
                service_routing::check_source_mutation(
                    &p_check,
                    &pid_check,
                    old_kind,
                    &raw_check,
                    source_kind,
                    &ov_check,
                    &svc_bindings,
                )
            })
            .await
            .map_err(|e| RouteError::new(FailureStage::SchemaGuard, e.to_string()))??
        } else {
            std::collections::BTreeMap::new()
        };

        let pid_owned = profile_id.to_string();
        let raw_clone = raw_content.clone();
        let paths_clone = paths.clone();
        let compiled = tokio::task::spawn_blocking(move || {
            let compile = |raw: &str, kind| {
                singbox_compiler::compile_profile(
                    &pid_owned, raw, kind, &overrides, &settings, None, None,
                )
            };
            let new = compile(&raw_clone, source_kind)?;
            // The kernel may still remember a dropped chain under this name (I88).
            let removed = chain::removed_names(&paths_clone, &pid_owned)?;
            if refresh::reserves_names(&settings, &pid_owned, &removed) {
                // Without a readable previous source every node counts as new.
                let old = std::fs::read_to_string(paths_clone.profile_raw_path(&pid_owned))
                    .ok()
                    .and_then(|raw| compile(&raw, old_kind).ok())
                    .map_or(Value::Null, |out| out.compiled_json);
                refresh::check_released_names(&old, &new.compiled_json, &settings, &pid_owned, &removed)?;
            }
            Ok::<_, RouteError>(new)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

        // Every edit commits source, compilation and index as a unit. No await
        // between publishing the undo record and completing or rolling back.
        let mut guard = self.data.write().await;
        guard.profile(profile_id)?;
        service_routing::check_stored_policy(&paths, &guard.service_routing.store)?;
        let profiles = guard.state.profiles.clone();
        let routes = guard.service_routing.store.clone();
        vault::begin_refresh(&paths, profile_id, Some(expected_version))?;
        let result = (|| -> RouteResult<ProfileMeta> {
            vault::write_bytes_atomic(&paths.profile_raw_path(profile_id), raw_content.as_bytes())?;
            #[cfg(test)]
            if paths.root.join("fail-edit-compiled").exists() {
                return Err(RouteError::new(
                    FailureStage::StorageIo,
                    "Injected compile write failure",
                ));
            }
            vault::write_bytes_atomic(
                &paths.profile_compiled_path(profile_id),
                compiled.compiled_pretty.as_bytes(),
            )?;

            let proxy_count = singbox_compiler::source::proxy_count(&compiled.compiled_json);

            #[cfg(test)]
            if paths.root.join("fail-edit-index").exists() {
                return Err(RouteError::new(
                    FailureStage::StorageIo,
                    "Injected index write failure",
                ));
            }
            guard.compile_cache.clear();
            let saved = guard.edit_profile(profile_id, |p| {
                p.source_kind = source_kind;
                p.source_checked = true;
                p.source_revision = imports::SOURCE_REVISION;
                p.requires_certificate_probe = pinning::required(&compiled.compiled_json);
                p.migration_notice = None;
                p.last_updated_at = Some(Utc::now());
                p.last_compiled_hash = Some(compiled.sha256);
                p.proxy_count = proxy_count;
                p.rule_count = compiled.provenance.len();
            })?;
            service_routing::commit_safe_source_update_locked(
                &mut guard,
                profile_id,
                &raw_content,
                &svc_renamed,
            )?;
            vault::finish_refresh(&paths)?;
            Ok(saved)
        })();
        if result.is_err() {
            guard.state.profiles = profiles;
            guard.service_routing.store = routes;
            guard.compile_cache.clear();
            vault::recover_refresh(&paths)?;
        }
        let saved = result?;
        self.publish_locked(&mut guard);
        drop(guard);
        self.reconcile_self_hosted_profile_change(profile_id, &compiled.compiled_json)
            .await;
        Ok(saved)
    }

    pub async fn update_profile_info(
        &self,
        profile_id: &str,
        name: String,
        remote_url: Option<String>,
    ) -> RouteResult<ProfileMeta> {
        self.edit_subscription(profile_id, name, remote_url, None)
            .await
    }

    pub async fn edit_subscription(
        &self,
        profile_id: &str,
        name: String,
        remote_url: Option<String>,
        policy: Option<(Option<u64>, Option<bool>)>,
    ) -> RouteResult<ProfileMeta> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        guard.profile(profile_id)?;
        let root = guard.paths.root.clone();

        let account = format!("sub-url-{profile_id}");
        let source = remote_url
            .as_deref()
            .map(str::trim)
            .map(|s| {
                if s.is_empty() {
                    Ok(String::new())
                } else {
                    subscription::normalize(s)
                }
            })
            .transpose()?;
        let changed = source.as_deref();
        let profile = guard.profile(profile_id)?;
        let wrapped = changed.map_or(profile.wrapped, singbox_compiler::source::is_wrapped);
        if wrapped && profile.source_kind != SourceKind::UriList {
            return Err(imports::invalid("sub:// 链接需要节点列表。"));
        }
        if wrapped
            && policy.is_some_and(|(interval, via)| {
                interval.is_some()
                    && via.is_none()
                    && (changed.is_some() || profile.download_via_proxy.is_none())
            })
        {
            return Err(imports::invalid("请先选择下载方式。"));
        }
        if name.contains("://") && name != profile.name {
            return Err(imports::invalid("名称不能包含链接。"));
        }
        let had_remote_url = guard
            .profile(profile_id)
            .map(|p| p.has_remote_url)
            .unwrap_or(false);
        let previous = if let Some(url) = changed.filter(|url| !url.is_empty()) {
            let old = sync_backup::load_secret(&root, &account)?;
            sync_backup::store_secret(&root, &account, url)?;
            Some(old)
        } else {
            None
        };
        let url_actually_changed = match changed {
            None => false,
            Some("") => had_remote_url,
            Some(new_url) => previous.as_ref().and_then(|o| o.as_deref()) != Some(new_url),
        };
        let saved = guard.edit_profile(profile_id, |p| {
            if !name.trim().is_empty() {
                p.name = name.trim().to_string();
            }
            if let Some(url) = changed {
                p.has_remote_url = !url.is_empty();
                p.wrapped = singbox_compiler::source::is_wrapped(url);
                p.download_via_proxy = None;
                p.skip_unsupported = false;
                p.refresh_failures = 0;
                p.refresh_notice = None;
                p.refresh_paused = false;
                p.retry_after = None;
                if p.wrapped || url.is_empty() {
                    p.update_interval_secs = None
                }
                p.remote_url_display = p.has_remote_url.then(|| subscription::mask_url(url));
            }
            if let Some((interval, via)) = policy {
                if via.is_some() {
                    p.download_via_proxy = via
                }
                p.update_interval_secs = interval.filter(|&s| s >= 300);
                p.refresh_paused = false;
                p.refresh_failures = 0;
                p.retry_after = None;
                if p.refresh_notice.as_deref() != Some("tun_rebuild") {
                    p.refresh_notice = None
                }
            }
        });
        if saved.is_err() {
            match previous {
                Some(Some(old)) => sync_backup::store_secret(&root, &account, &old)?,
                Some(None) => sync_backup::delete_secret(&root, &account),
                None => {}
            }
        } else if changed == Some("") {
            sync_backup::delete_secret(&root, &account);
        }
        if saved.is_ok() {
            self.publish_locked(&mut guard);
            drop(guard);
            if url_actually_changed {
                self.disable_self_hosted_patrol_for_profile(
                    profile_id,
                    "subscription_source_changed",
                )
                .await;
            }
        }
        saved
    }

    pub async fn delete_profile(&self, profile_id: &str) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        guard.profile(profile_id)?;
        chain::ensure_deletable(&guard.paths, profile_id)?;
        service_routing::ensure_profile_deletable(&guard, profile_id)?;
        let tun_using_profile = match &guard.snapshot.tun {
            TunState::Active {
                profile_id: Some(tid),
                ..
            } => tid == profile_id,
            TunState::Active { .. } | TunState::Installing => {
                guard.state.active_profile_id.as_deref() == Some(profile_id)
            }
            _ => false,
        };
        if guard
            .active_kernel
            .as_ref()
            .is_some_and(|k| k.profile_id == profile_id)
            || tun_using_profile
        {
            return Err(RouteError::new(
                FailureStage::StorageIo,
                "此配置正在使用，请先停止内核或 TUN，或切换到其他配置",
            ));
        }
        let mut profiles = guard.state.profiles.clone();
        profiles.retain(|p| p.id != profile_id);
        // Never destroy backing files before committing a new index.
        vault::save_json_atomic(&guard.paths.profiles_index, &profiles)?;
        guard.config_revision += 1;
        guard.state.profiles = profiles;
        guard.compile_cache.clear();
        let cleanup = if guard.state.settings.profile_chains.contains_key(profile_id) {
            guard.edit_settings(|s| { s.profile_chains.remove(profile_id); }).map(|_| ())
        } else { Ok(()) };
        let sh_cleanup = self_hosted::cleanup_profile_records_locked(&mut guard, profile_id);
        let removed_sh_ids = match &sh_cleanup {
            Ok(ids) => ids.clone(),
            Err(_) => Vec::new(),
        };
        if guard.state.active_profile_id.as_deref() == Some(profile_id) {
            let next_id = guard.state.profiles.first().map(|p| p.id.clone());
            guard.state.active_profile_id = next_id.clone();
            guard.snapshot.active_profile_id = next_id;
        }
        self.publish_locked(&mut guard);
        let paths = guard.paths.clone();
        drop(guard);
        self.clear_self_hosted_runtime_for(&removed_sh_ids).await;
        sync_backup::delete_secret(&paths.root, &format!("sub-url-{profile_id}"));
        if let Err(error) = std::fs::remove_dir_all(paths.profile_dir(profile_id))
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(RouteError::new(
                FailureStage::StorageIo,
                "配置已从列表移除，本地文件清理失败",
            )
            .with_detail(error.to_string()));
        }
        cleanup.and(sh_cleanup.map(|_| ()))
    }

    /// Graceful application-exit cleanup honoring `AppSettings.auto_restore_on_exit`
    /// and stopping active TUN / user-mode kernel instances.
    pub async fn shutdown_on_exit(&self) {
        self.cancel_launch.send_replace(());
        self.flush_traffic_on_exit().await;
        let auto_restore = {
            let _op = self.op_lock.lock().await;
            let mut data = self.data.write().await;
            if let Err(error) = launch::save_session(&data) {
                tracing::warn!("Could not save launch session: {error}");
            }
            // The exit teardown below must not overwrite what the user left on.
            data.launch_session_live = false;
            data.state.settings.auto_restore_on_exit
        };
        if auto_restore {
            let _ = self.stop_kernel().await;
        } else {
            let _op = self.op_lock.lock().await;
            let proc_handle = {
                let mut guard = self.data.write().await;
                guard.detach_kernel()
            };
            if let Some(mut h) = proc_handle {
                let _ = h.shutdown().await;
            }
            self.data.read().await.paths.purge_kernel_configs();
        }
        let _op = self.op_lock.lock().await;
        #[cfg(target_os = "macos")]
        if tun_provider::kill_switch::installed() {
            // Keep TUN running while PF Kill Switch is armed so quitting the desktop
            // window does not leave the host with a drop-all PF anchor and no daemon.
            return;
        }
        let owned = self.data.read().await.automatic_tun_stop_pid();
        if let Some(pid) = owned {
            let _ = self
                .stop_tun_locked(false, move || LaunchdTunProvider.stop_owned(pid))
                .await;
        }
    }

    /// Last resort after `shutdown_on_exit` timed out: the process is about to exit
    /// without running destructors, which would leave the user kernel holding the port.
    pub fn kill_kernel_now(&self) {
        if let Ok(mut data) = self.data.try_write() {
            // Dropping the handle kills the child (`kill_on_drop`).
            drop(data.detach_kernel());
        }
    }

    pub async fn enable_system_proxy(&self, services: Vec<String>) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        self.enable_system_proxy_locked(services, false, None).await
    }

    async fn enable_system_proxy_locked(
        &self,
        services: Vec<String>,
        resume: bool,
        released_proxy: Option<String>,
    ) -> RouteResult<RuntimeSnapshot> {
        self.revoke_exit_locked().await?;
        let (ledger_path, mixed_port, bypass_domains, tun) = {
            let guard = self.data.read().await;
            let port = guard.proxy_port().ok_or_else(|| {
                RouteError::new(
                    FailureStage::SystemProxyWrite,
                    "本机代理端口未就绪，请检查内核或重新开启 TUN。",
                )
            })?;
            (
                guard.paths.recovery_ledger.clone(),
                port,
                guard.state.settings.system_proxy_bypass.clone(),
                guard.exit.tun_client.clone(),
            )
        };
        if let Some(client) = tun
            && tun_session::probe(&client, mixed_port).await.is_none()
        {
            return Err(RouteError::new(
                FailureStage::SystemProxyWrite,
                "无法确认 TUN 代理端口，系统代理未更改。",
            ));
        }
        let backend = self.proxy_backend.clone();
        let res = tokio::task::spawn_blocking(move || {
            let controller = SystemProxyController::new(backend);
            if let Some(expected) = released_proxy {
                controller.resume_update_proxy(
                    &ledger_path,
                    &services,
                    mixed_port,
                    &bypass_domains,
                    &expected,
                )
            } else if resume {
                controller.resume_system_proxy(&ledger_path, &services, mixed_port, &bypass_domains)
            } else {
                controller.enable_system_proxy_with_bypass(
                    &ledger_path,
                    &services,
                    mixed_port,
                    &bypass_domains,
                )
            }
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyWrite, e.to_string()))?;

        let mut guard = self.data.write().await;
        self.record_system_proxy_outcome(&mut guard, mixed_port, resume, res)
    }

    fn record_system_proxy_outcome(
        &self,
        guard: &mut OrchestratorData,
        mixed_port: u16,
        resume: bool,
        res: RouteResult<Vec<String>>,
    ) -> RouteResult<RuntimeSnapshot> {
        match res {
            Ok(applied_services) => {
                guard.snapshot.system_proxy = SystemProxyState::Active {
                    services: applied_services,
                    mixed_port,
                    verified_at: Utc::now(),
                };
                guard.snapshot.last_error = None;
                Ok(self.publish_locked(guard))
            }
            Err(err) => {
                // A verified rollback kept the previous state. Do not block
                // updates by turning it into an unresolved proxy error.
                if !err.rolled_back && (!resume || guard.paths.recovery_ledger.exists()) {
                    guard.snapshot.system_proxy = if err.stage == FailureStage::SystemProxyAuth {
                        SystemProxyState::AuthCancelled {
                            message: err.to_string(),
                        }
                    } else {
                        SystemProxyState::Error {
                            message: err.to_string(),
                        }
                    };
                }
                guard.snapshot.last_error = Some(err.clone());
                self.publish_locked(guard);
                Err(err)
            }
        }
    }

    pub async fn disable_system_proxy(&self) -> RouteResult<(RuntimeSnapshot, RecoveryReport)> {
        let _op = self.op_lock.lock().await;
        self.disable_system_proxy_locked().await
    }

    async fn disable_system_proxy_locked(&self) -> RouteResult<(RuntimeSnapshot, RecoveryReport)> {
        let _ = self.revoke_exit_locked().await;
        let result = self.restore_proxy_locked().await;
        let mut guard = self.data.write().await;
        guard.snapshot.last_error = result.as_ref().err().cloned();
        let snap = self.publish_locked(&mut guard);
        result.map(|report| (snap, report))
    }

    pub async fn abandon_system_proxy_conflict(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        // A tray action may have reclaimed the proxy while the options sheet was open.
        let ledger_path = {
            let guard = self.data.read().await;
            if !matches!(guard.snapshot.system_proxy, SystemProxyState::Conflict { .. }) {
                return Err(RouteError::new(
                    FailureStage::SystemProxyRestore,
                    "系统代理状态已变化，请重新确认。",
                ));
            }
            guard.paths.recovery_ledger.clone()
        };
        let backend = self.proxy_backend.clone();
        tokio::task::spawn_blocking(move || {
            SystemProxyController::new(backend).abandon_ledger(&ledger_path)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))??;

        let mut guard = self.data.write().await;
        guard.snapshot.system_proxy = SystemProxyState::Disabled;
        guard.snapshot.last_error = None;
        Ok(self.publish_locked(&mut guard))
    }

    pub async fn panic_reset(&self) -> RouteResult<RuntimeSnapshot> {
        self.cancel_launch.send_replace(());
        let _op = self.op_lock.lock().await;
        let (ledger_path, guard_dns_file) = {
            let mut data = self.data.write().await;
            data.pending_resume = None;
            #[cfg(target_os = "macos")]
            let dns_file = data
                .exit
                .tun_client
                .as_ref()
                .map(|c| guard_dns::path(&data.paths.run_dir, c.secret()))
                .filter(|p| p.is_file());
            #[cfg(not(target_os = "macos"))]
            let dns_file: Option<PathBuf> = None;
            (data.paths.recovery_ledger.clone(), dns_file)
        };
        let tun_active = !matches!(self.snapshot_rx.borrow().tun, TunState::Disabled);
        // Invariant I24: Always attempt TUN teardown even if system proxy reset fails,
        // so an emergency reset never leaves a root TUN hijacking OS traffic.
        let (proxy_result, tun_result) = tokio::task::spawn_blocking(move || {
            let proxy_res =
                SystemProxyController::new(NativeSystemProxyBackend).panic_reset(&ledger_path);
            #[cfg(target_os = "macos")]
            let ks_res = if tun_provider::kill_switch::installed() {
                tun_provider::kill_switch::apply("release", None)
            } else {
                Ok(())
            };
            #[cfg(not(target_os = "macos"))]
            let ks_res: RouteResult<()> = Ok(());
            let tun_res = ks_res.and_then(|()| {
                if tun_active || LaunchdTunProvider.status().installed {
                    LaunchdTunProvider.stop()
                } else {
                    Ok(())
                }
            });
            (proxy_res, tun_res)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))?;

        #[cfg(target_os = "macos")]
        if tun_result.is_err()
            && !tun_provider::kill_switch::installed()
            && let Some(path) = &guard_dns_file
        {
            let _ = guard_dns::switch(path, false).await;
        }
        #[cfg(not(target_os = "macos"))]
        let _ = guard_dns_file;

        let mut guard = self.data.write().await;
        if proxy_result.is_ok() {
            guard.snapshot.system_proxy = SystemProxyState::Disabled;
        }
        if tun_result.is_ok() {
            guard.paths.purge_tun_configs();
            guard.snapshot.tun = TunState::Disabled;
        }
        match (proxy_result, tun_result) {
            (Ok(_), Ok(())) => {
                guard.snapshot.last_error = None;
                Ok(self.publish_locked(&mut guard))
            }
            (Err(err), _) | (_, Err(err)) => {
                guard.snapshot.last_error = Some(err.clone());
                self.publish_locked(&mut guard);
                Err(err)
            }
        }
    }

    pub async fn list_network_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
        tokio::task::spawn_blocking(|| NativeSystemProxyBackend.list_services())
            .await
            .map_err(|e| RouteError::new(FailureStage::SystemProxyRead, e.to_string()))?
    }

    pub async fn tun_status(&self) -> TunComponentStatus {
        tokio::task::spawn_blocking(|| LaunchdTunProvider.status())
            .await
            .unwrap_or_else(|_| LaunchdTunProvider.status())
    }

    pub async fn enable_tun(&self) -> RouteResult<RuntimeSnapshot> {
        self.enable_tun_after_confirmation(false).await
    }

    pub async fn enable_tun_after_confirmation(
        &self,
        allow_unverified: bool,
    ) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        self.enable_tun_locked(allow_unverified).await
    }

    pub async fn reload_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        self.reload_tun_locked().await
    }

    pub(crate) async fn reload_tun_locked(&self) -> RouteResult<RuntimeSnapshot> {
        if cfg!(windows) {
            return Err(RouteError::new(FailureStage::TunStart, "TUN is unavailable on Windows"));
        }
        #[cfg(target_os = "macos")]
        if tun_provider::kill_switch::installed() {
            return Err(RouteError::new(
                FailureStage::TunStart,
                "当前已开启断线保护，请先解除保护后再重载 TUN。",
            )
            .with_code("protection_conflict"));
        }
        {
            let data = self.data.read().await;
            service_routing::ensure_tun_launch_compatible(&data)?;
            if data.service_routing.has_active_bindings() {
                return Err(RouteError::new(
                    FailureStage::TunStart,
                    "当前存在活跃的服务路由绑定，暂不支持在线重载 TUN，请先关闭 TUN 后再开启。",
                )
                .with_code("protection_conflict"));
            }
        }
        let snapshot = self.get_snapshot().await;
        if !matches!(snapshot.tun, TunState::Active { .. }) {
            return Err(RouteError::new(
                FailureStage::TunStart,
                "当前 TUN 未运行，无需重载。",
            ));
        }
        #[cfg(test)]
        if let Some(launch) = self.test_tun_launch.clone() {
            return self
                .enable_tun_checked(None, true, move |bin, cfg, run, _| launch(bin, cfg, run))
                .await;
        }
        let (report, egress) = self.fresh_tailscale().await?;
        local_net::tailscale::check_tun_start(&report, false)?;
        self.enable_tun_checked(egress, true, |bin, config, run, pins| {
            retention::prepare(run)?;
            #[cfg(unix)]
            if let Some((binary, config_sha)) = pins {
                return LaunchdTunProvider.start_checked(bin, config, run, Some((&binary, &config_sha)));
            }
            #[cfg(not(unix))]
            let _ = pins;
            LaunchdTunProvider.start(bin, config, run)
        })
        .await
    }

    async fn enable_tun_locked(&self, allow_unverified: bool) -> RouteResult<RuntimeSnapshot> {
        if cfg!(windows) {
            return Err(RouteError::new(FailureStage::TunStart, "TUN is unavailable on Windows"));
        }
        service_routing::ensure_tun_launch_compatible(&*self.data.read().await)?;
        let snapshot = self.get_snapshot().await;
        match snapshot.tun {
            TunState::Active { .. } => return Ok(snapshot),
            TunState::ResidualDetected { detail } => {
                return Err(RouteError::new(FailureStage::TunStart, detail));
            }
            _ => {}
        }
        #[cfg(test)]
        if let Some(launch) = self.test_tun_launch.clone() {
            return self
                .enable_tun_with(None, move |bin, cfg, run| launch(bin, cfg, run))
                .await;
        }
        // A cached report may predate an exit-node change in the external client.
        // Reject before creating a snapshot, prompting for privileges or touching routes.
        let (report, egress) = self.fresh_tailscale().await?;
        local_net::tailscale::check_tun_start(&report, allow_unverified)?;
        self.enable_tun_checked(egress, false, |bin, config, run, pins| {
            retention::prepare(run)?;
            #[cfg(unix)]
            if let Some((binary, config_sha)) = pins {
                return LaunchdTunProvider.start_checked(bin, config, run, Some((&binary, &config_sha)));
            }
            #[cfg(not(unix))]
            let _ = pins;
            LaunchdTunProvider.start(bin, config, run)
        })
        .await
    }

    #[cfg(test)]
    async fn enable_tun_with(
        &self,
        egress: Option<tailscale_egress::Egress>,
        launch: impl FnOnce(&Path, &Path, &Path) -> RouteResult<TunState> + Send + 'static,
    ) -> RouteResult<RuntimeSnapshot> {
        self.enable_tun_checked(egress, false, move |bin, cfg, run, _| launch(bin, cfg, run)).await
    }

    async fn enable_tun_checked(
        &self,
        egress: Option<tailscale_egress::Egress>,
        replace_active: bool,
        launch: impl FnOnce(&Path, &Path, &Path, Option<(String, String)>) -> RouteResult<TunState> + Send + 'static,
    ) -> RouteResult<RuntimeSnapshot> {
        service_routing::ensure_tun_launch_compatible(&*self.data.read().await)?;
        #[cfg(target_os = "macos")]
        if self.data.read().await.service_routing.kill_switch_active() {
            return Err(RouteError::new(FailureStage::TunStart, "当前保护策略不允许此操作。请先在概览解除保护。"));
        }
        let previous_tun = replace_active.then(|| self.data.try_read().ok().map(|g| g.snapshot.tun.clone())).flatten();
        let previous_tun = match previous_tun {
            Some(tun) => Some(tun),
            None if replace_active => Some(self.data.read().await.snapshot.tun.clone()),
            None => None,
        };
        let previous_pid = match &previous_tun {
            Some(TunState::Active { pid: Some(pid), .. }) => Some(*pid),
            _ => None,
        };
        self.revoke_exit_locked().await?;
        let launched = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let result = self
            .start_tun_locked(egress, replace_active, launched.clone(), launch)
            .await;
        // Cancellation happens before the privileged script runs. For other
        // failures only clear a rolled-back TUN after checking for residuals.
        let (inactive, still_previous) = match &result {
            Err(err) if err.code.as_deref() == Some("authorization_cancelled") => {
                (!replace_active, replace_active)
            }
            Err(_) if replace_active && !launched.load(std::sync::atomic::Ordering::SeqCst) => {
                (false, true)
            }
            Err(_) if replace_active => {
                let same = if let Some(pid) = previous_pid {
                    tokio::task::spawn_blocking(move || LaunchdTunProvider.status().running_pid == Some(pid))
                        .await
                        .unwrap_or(false)
                } else {
                    false
                };
                (false, same)
            }
            Err(err) if err.rolled_back => (
                tokio::task::spawn_blocking(|| {
                    let status = LaunchdTunProvider.status();
                    status.running_pid.is_none() && status.active_utun.is_empty()
                })
                .await
                .unwrap_or(false),
                false,
            ),
            _ => (false, false),
        };
        let mut guard = self.data.write().await;
        match result {
            Ok(mut tun) => {
                if let TunState::Active { stack, .. } = &mut tun {
                    let configured = &guard.state.settings.tun.stack;
                    *stack = if configured.trim().is_empty() {
                        guard.state.settings.tun_stack.clone()
                    } else {
                        configured.trim().to_owned()
                    };
                }
                if !matches!(tun, TunState::Active { .. }) {
                    let error =
                        RouteError::new(FailureStage::TunStart, "TUN 未就绪，请检查虚拟网卡状态。");
                    guard.snapshot.tun = tun;
                    if guard.active_kernel.is_none()
                        && matches!(guard.snapshot.system_proxy, SystemProxyState::Active { .. })
                    {
                        drop(guard);
                        let restore = self.restore_proxy_locked().await;
                        guard = self.data.write().await;
                        if let Err(cause) = restore {
                            guard.snapshot.last_error = Some(cause.clone());
                            self.publish_locked(&mut guard);
                            return Err(cause);
                        }
                    }
                    guard.snapshot.last_error = Some(error.clone());
                    self.publish_locked(&mut guard);
                    return Err(error);
                }
                guard.snapshot.tun = tun;
                guard.snapshot.last_error = None;
                drop(guard);
                // Retire any remaining user kernel on a different configured port.
                // On a cleanup error keep the live TUN visible and stoppable.
                let cleanup = self.retire_kernel_for_tun().await;
                let mut guard = self.data.write().await;
                if let Err(err) = cleanup {
                    guard.snapshot.last_error = Some(err.clone());
                    self.publish_locked(&mut guard);
                    return Err(err);
                }
                Ok(self.publish_locked(&mut guard))
            }
            Err(mut err) => {
                if let Some(conflict) = &mut err.port_conflict {
                    conflict.tun = true;
                    conflict.profile_id = guard.state.active_profile_id.clone();
                }
                guard.snapshot.tun = if still_previous && let Some(prev) = previous_tun {
                    prev
                } else if inactive {
                    TunState::Disabled
                } else {
                    TunState::Error {
                        message: err.to_string(),
                    }
                };
                if replace_active
                    && !still_previous
                    && guard.active_kernel.is_none()
                    && matches!(guard.snapshot.system_proxy, SystemProxyState::Active { .. })
                {
                    // The previous TUN was booted out and the replacement failed;
                    // release system proxy so the host is not blackholed on a dead port.
                    drop(guard);
                    let _ = self.restore_proxy_locked().await;
                    guard = self.data.write().await;
                }
                if !(still_previous && err.code.as_deref() == Some("authorization_cancelled")) {
                    guard.snapshot.last_error = Some(err.clone());
                }
                self.publish_locked(&mut guard);
                Err(err)
            }
        }
    }

    async fn start_tun_locked(
        &self,
        egress: Option<tailscale_egress::Egress>,
        replace_active: bool,
        launched: Arc<std::sync::atomic::AtomicBool>,
        launch: impl FnOnce(&Path, &Path, &Path, Option<(String, String)>) -> RouteResult<TunState> + Send + 'static,
    ) -> RouteResult<TunState> {
        let (
            profile_id,
            kernel_rec,
            raw,
            source_kind,
            overrides,
            settings,
            paths,
            profiles_snapshot,
            effective_service_store,
        ) = {
            let mut guard = self.data.write().await;
            service_routing::ensure_tun_launch_compatible(&guard)?;
            let active_tun_profile = match &guard.snapshot.tun {
                TunState::Active { profile_id, .. } => {
                    if !replace_active {
                        return Err(RouteError::new(
                            FailureStage::TunStart,
                            "TUN 已在运行，禁止重复启动第二个 TUN 会话。",
                        )
                        .with_code("protection_conflict"));
                    }
                    profile_id.clone()
                }
                _ if replace_active => {
                    return Err(RouteError::new(
                        FailureStage::TunStart,
                        "当前 TUN 未运行，无法重载。",
                    ));
                }
                _ => None,
            };
            let profile_id = active_tun_profile
                .or_else(|| guard.state.active_profile_id.clone())
                .ok_or_else(|| {
                    RouteError::new(FailureStage::TunStart, "No active profile selected")
                })?;
            let kernel_rec = guard
                .state
                .active_kernel_id
                .as_ref()
                .and_then(|kid| guard.state.kernels.iter().find(|k| &k.id == kid))
                .cloned()
                .ok_or_else(|| {
                    RouteError::new(FailureStage::TunStart, "No sing-box kernel configured")
                })?;
            if guard.service_routing.has_active_bindings() && !kernels::supports_1_14(&kernel_rec.version)
            {
                return Err(RouteError::new(
                    FailureStage::TunStart,
                    format!(
                        "当前内核版本（{}）能力未知或低于 1.14，不支持受管 macOS TUN 服务路由共存。",
                        kernel_rec.version
                    ),
                )
                .with_code("unsupported_dependency"));
            }

            let source_kind = guard.profile(&profile_id)?.source_kind;
            let raw = std::fs::read_to_string(guard.paths.profile_raw_path(&profile_id)).map_err(
                |e| {
                    RouteError::new(FailureStage::StorageIo, "Failed reading raw profile")
                        .with_detail(e.to_string())
                },
            )?;
            if !replace_active {
                guard.snapshot.tun = TunState::Installing;
                self.publish_locked(&mut guard);
            }

            (
                profile_id,
                kernel_rec,
                raw,
                source_kind,
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
                guard.state.profiles.clone(),
                guard.service_routing.store.clone(),
            )
        };

        // Verify sing-box binary integrity against registered SHA-256 before passing to root launchd
        let bin_path = PathBuf::from(&kernel_rec.path);
        let expected_sha = kernel_rec.sha256.clone();
        let bin_check = bin_path.clone();
        tokio::task::spawn_blocking(move || {
            let actual_sha =
                singbox_manager::kernel_registry::kernel_sha256(&bin_check).map_err(|e| {
                    RouteError::new(
                        FailureStage::TunStart,
                        "Failed reading sing-box binary for integrity check",
                    )
                    .with_detail(e.to_string())
                })?;
            if actual_sha != expected_sha {
                return Err(RouteError::new(
                    FailureStage::TunStart,
                    "sing-box binary SHA-256 mismatch; refusing privileged TUN launch",
                )
                .with_detail(format!("expected {expected_sha}, got {actual_sha}")));
            }
            Ok(())
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::TunStart, e.to_string()))??;

        let mixed_port = settings.mixed_port;
        let allow_lan = settings.allow_lan;
        let (current_mode, initialized, handoff) = {
            let data = self.data.read().await;
            let handoff = data.active_kernel.as_ref().is_some_and(|k| k.mixed_port == mixed_port);
            (data.snapshot.routing_mode, data.mode_initialized, handoff)
        };
        if replace_active {
            self.check_tun_reload_port(mixed_port, allow_lan).await?;
        } else if !handoff
            && let Err(err) = self.check_or_recover_port(mixed_port, allow_lan).await
        {
            if cfg!(target_os = "macos")
                && err.port_conflict.as_ref().is_some_and(|c| c.tcp)
            {
                launch::wait_for_unowned_tcp_drain(mixed_port, allow_lan).await?;
            } else {
                return Err(err);
            }
        }
        let api_port = lifecycle::separate_api_port(mixed_port)?;
        let mut rt_inj = RuntimeInjection {
            mixed_port,
            allow_lan: settings.allow_lan,
            clash_api_addr: format!("127.0.0.1:{api_port}"),
            clash_api_secret: generate_session_secret(),
            cache_file_path: Some(paths.tun_cache_db().to_string_lossy().to_string()),
            enable_tun: true,
            lan_dns: None,
            tun_stack: settings.tun_stack.clone(),
            routing_mode: current_mode,
        };

        let tun_client = ClashApiClient::new(&rt_inj.clash_api_addr, rt_inj.clash_api_secret.clone())?;
        let pid_owned = profile_id.clone();
        let v114 = kernels::supports_1_14(&kernel_rec.version);
        let overrides_for_svc = overrides.clone();
        let settings_for_svc = settings.clone();
        let compiled = tokio::task::spawn_blocking(move || {
            rt_inj.lan_dns = v114.then(|| lan_dns::resolver(true));
            singbox_compiler::compile_profile(
                &pid_owned,
                &raw,
                source_kind,
                &overrides,
                &settings,
                Some(&rt_inj),
                None,
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

        let compiled = managed_rules::resolve(&paths, &profile_id, compiled, None)?;
        let resolved = pinning::Verified::prepare(&compiled.compiled_json).await?.apply(compiled)?;
        let isolated = resolved.isolated;

        // Apply pre-bound single-hop Service Routing bindings onto the staged TUN candidate
        // only — never mutates raw, compiled, LKG, or service-routes.json archives.
        let (compiled, mut applied_service_plan, service_rules) = if effective_service_store.bindings.is_empty() {
            (resolved.output, None, Vec::new())
        } else {
            let paths_svc = paths.clone();
            let base_out = resolved.output;
            let store_svc = effective_service_store.clone();
            let salt = tun_client.secret().to_owned();
            let (svc_compiled, rules) = tokio::task::spawn_blocking(move || {
                service_routing::compile_with_service_routes_for_tun(
                    &paths_svc,
                    &profiles_snapshot,
                    &overrides_for_svc,
                    &settings_for_svc,
                    &base_out,
                    &store_svc,
                    &salt,
                )
            })
            .await
            .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

            // The base is already pinned. Service nodes requiring private
            // trust resolution are rejected by inspect_node_eligibility.
            let plan_meta = service_routing::AppliedServicePlan {
                owner: service_routing::AppliedPlanOwner::Tun,
                store_revision: effective_service_store.revision,
                profile_id: profile_id.clone(),
                service_outbound_tags: svc_compiled.service_outbound_tags,
                runtime_sha256: String::new(),
            };
            (svc_compiled.output, Some(plan_meta), rules)
        };

        #[cfg(target_os = "macos")]
        let dns_file = guard_dns::path(&paths.run_dir, tun_client.secret());
        #[cfg(target_os = "macos")]
        let compiled = {
            let mut staged = compiled;
            if tun_provider::dns::supports_default_dns(&staged.compiled_json) {
                // Downloaded kernels lack the bundled per-session watchdog.
                let limit_doh = v114 && kernel_rec.source != KernelSource::Bundled;
                guard_dns::install(&mut staged.compiled_json, &dns_file, limit_doh)?;
            }
            staged
        };
        let tun_cfg_path = paths.run_dir.join(format!("{profile_id}.tun.json"));
        let policy = self.data.read().await.exit.policy.clone();
        let mut plan = exit_protection::Plan::prepare(&compiled.compiled_json, policy, true);
        let stage = plan.stage_live(&paths.run_dir, &compiled.compiled_json, tun_client.secret());
        // A rejected candidate must not leave a live rule set without a config.
        let staged_live = plan.live_path.clone();
        let discard = |err: RouteError| {
            #[cfg(target_os = "macos")]
            let _ = std::fs::remove_file(&dns_file);
            if let Some(file) = &staged_live {
                let _ = std::fs::remove_file(file);
            }
            err
        };
        stage.map_err(discard)?;
        let candidate = retention::stage(
            &paths.run_dir,
            &compiled,
            retention::Sink::Inherit,
            Some(&mut plan),
            egress.as_ref(),
            v114,
        )
        .map_err(discard)?;
        // Hash the exact staged bytes that pass `sing-box check` and are committed to
        // `<run_dir>/<profile_id>.tun.json`.
        if let Some(meta) = &mut applied_service_plan {
            let staged_bytes = std::fs::read(candidate.path()).map_err(|_| discard(
                RouteError::new(FailureStage::StorageIo, "无法读取 TUN 暂存配置。")
            ))?;
            let staged: Value = serde_json::from_slice(&staged_bytes).map_err(|_| discard(
                RouteError::new(FailureStage::SchemaGuard, "TUN 暂存配置格式无效。")
            ))?;
            let service_settings = self.data.read().await.state.settings.clone();
            let verified = singbox_compiler::service_routing::verify_tun_runtime_config(
                &staged, &service_rules, &service_settings,
            ).map_err(discard)?;
            if verified != meta.service_outbound_tags {
                return Err(discard(RouteError::new(FailureStage::TunStart, "TUN 服务出口与暂存配置不一致。")));
            }
            meta.runtime_sha256 = hex::encode(Sha256::digest(&staged_bytes));
        }
        preflight_check_config(&bin_path, candidate.path())
            .await
            .map_err(discard)?;

        if let Some(meta) = &applied_service_plan {
            let digest = service_routing::runtime_digest(candidate.path()).map_err(discard)?;
            let data = self.data.read().await;
            if meta.runtime_sha256 != digest
                || data.service_routing.recovery_required
                || data.service_routing.store.pending.is_some()
                || data.service_routing.kill_switch_active()
                || data.service_routing.store != effective_service_store
                || !service_routing::stored_policy_matches(&paths, &effective_service_store)
                || data.state.settings.allow_lan
            {
                return Err(discard(
                    RouteError::new(
                        FailureStage::TunStart,
                        "服务路由策略或保护状态在 TUN 预检期间已变化，已取消启动。",
                    )
                    .with_code("protection_conflict"),
                ));
            }
        }

        let run_dir = paths.run_dir.clone();
        let live_path = plan.live_path.clone();
        // When replacing an active TUN, keep the existing `<profile>.tun.json`
        // untouched until the privileged launch succeeds so cancelling the
        // authorization dialog leaves recovery metadata intact.
        let (launch_path, mut deferred_candidate) = if replace_active {
            (candidate.path().to_path_buf(), Some(candidate))
        } else {
            #[cfg(target_os = "macos")]
            paths.purge_guard_dns(Some(&dns_file));
            paths.purge_old_tun_configs(plan.live_path.as_deref());
            vault::commit_file(candidate, &tun_cfg_path)?;
            (tun_cfg_path.clone(), None)
        };
        // Finish compilation and preflight before releasing our own listener.
        // Keep the proxy ledger intact while ownership moves to the daemon.
        let mut previous = if handoff && !replace_active {
            let mut data = self.data.write().await;
            let warnings = std::mem::take(&mut data.snapshot.isolated_nodes);
            let old = data.detach_kernel();
            data.snapshot.kernel = KernelState::Stopped;
            self.publish_locked(&mut data);
            old.map(|kernel| (kernel, warnings))
        } else {
            None
        };
        let launch_result = async {
            if let Some((old, _)) = &mut previous {
                old.shutdown().await?;
                paths.purge_kernel_configs();
            }
            if replace_active {
                self.check_tun_reload_port(mixed_port, allow_lan).await?;
            } else {
                check_mixed_port(mixed_port, allow_lan)?;
            }
            if let Some(meta) = &applied_service_plan
                && (self.data.read().await.service_routing.kill_switch_active()
                    || !service_routing::stored_policy_matches(&paths, &effective_service_store)
                    || meta.runtime_sha256 != service_routing::runtime_digest(&launch_path)?)
            {
                return Err(RouteError::new(FailureStage::TunStart,
                    "保护状态或 TUN 配置已变化，已取消启动。").with_code("protection_conflict"));
            }
            let pins = applied_service_plan.as_ref().map(|meta|
                (kernel_rec.sha256.clone(), meta.runtime_sha256.clone()));
            let launch_arg = launch_path.clone();
            launched.store(true, std::sync::atomic::Ordering::SeqCst);
            tokio::task::spawn_blocking(move || launch(&bin_path, &launch_arg, &run_dir, pins))
                .await
                .map_err(|e| RouteError::new(FailureStage::TunStart, e.to_string()))?
        }
        .await;
        let mut tun = match launch_result {
            Ok(tun) => {
                if let Some(candidate) = deferred_candidate.take() {
                    #[cfg(target_os = "macos")]
                    paths.purge_guard_dns(Some(&dns_file));
                    paths.purge_old_tun_configs(plan.live_path.as_deref());
                    vault::commit_file(candidate, &tun_cfg_path)?;
                }
                tun
            }
            Err(mut err) => {
                drop(deferred_candidate);
                if !replace_active {
                    let _ = std::fs::remove_file(&tun_cfg_path);
                }
                #[cfg(target_os = "macos")]
                let _ = std::fs::remove_file(&dns_file);
                if let Some(file) = live_path {
                    let _ = std::fs::remove_file(file);
                }
                if let Some((old, warnings)) = previous {
                    let previous = (old.profile_id.clone(), old.binary_path.clone(), old.mixed_port);
                    err = self
                        .restore_previous_kernel(&paths, previous, current_mode, warnings, err)
                        .await;
                }
                return Err(err);
            }
        };
        if let TunState::Active {
            mixed_port: port,
            profile_id: tun_profile_id,
            ..
        } = &mut tun
        {
            *port = Some(mixed_port);
            *tun_profile_id = Some(profile_id.clone());
            let live_mode = tun_session::wait_ready(
                &tun_client,
                mixed_port,
                initialized.then_some(current_mode),
                tun_session::START_WAIT,
            )
            .await;
            let guard_verified = live_mode.is_some() && plan.verify_live(&tun_client, mixed_port).await;
            let service_verified = match (&applied_service_plan, live_mode) {
                (Some(meta), Some(_)) => {
                    guard_verified && meta.verify_tun_live(&tun_client, &tun_cfg_path).await
                }
                (Some(_), None) => false,
                (None, _) => true,
            };
            let mut data = self.data.write().await;
            if replace_active {
                // The previous daemon was booted out. Its controller, exit plan
                // and monitors must not describe the replacement session.
                data.reset_tun_runtime();
            }
            if let TunState::Active { pid, .. } = &tun {
                // Even if readiness times out, this is the daemon we launched.
                data.exit.owned_tun_pid = *pid;
            }
            data.snapshot.tun = tun.clone();
            data.tun_allow_lan = Some(allow_lan);
            data.snapshot.tun_isolated_nodes = isolated;
            if let Some(mode) = live_mode.filter(|_| service_verified) {
                if data.profile(&profile_id).is_ok_and(|p| {
                    p.pending_activation || p.refresh_notice.as_deref() == Some("tun_rebuild")
                }) && let Err(e) = data.edit_profile(&profile_id, |p| {
                    p.pending_activation = false;
                    if p.refresh_notice.as_deref() == Some("tun_rebuild") {
                        p.refresh_notice = None
                    }
                }) {
                    data.snapshot.last_error = Some(e)
                }
                self.attach_tun_controller(&mut data, tun_client.clone(), mode);
                if guard_verified {
                    self.attach_tun_protection(&mut data, &tun_client, plan);
                }
                if let Some(meta) = applied_service_plan {
                    data.service_routing.applied_plan = Some(meta);
                    data.service_routing.direct_close_warning = None;
                }
                data.exit.tun_unverified = false;
            } else {
                data.exit.tun_unverified = true;
                data.service_routing.clear_tun_runtime_plan();
                self.watch_tun_presence(&mut data, || LaunchdTunProvider.status(), false);
            }
        }
        Ok(tun)
    }

    pub async fn disable_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        #[cfg(target_os = "macos")]
        if tun_provider::kill_switch::installed() {
            return Err(RouteError::new(
                FailureStage::TunStop,
                "请先在虚拟网卡 TUN 设置中解除全机断线保护。",
            ));
        }
        self.stop_tun_locked(true, || LaunchdTunProvider.stop())
            .await
    }

    pub async fn uninstall_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        #[cfg(target_os = "macos")]
        if tun_provider::kill_switch::installed() {
            return Err(RouteError::new(FailureStage::TunUninstall, "请先在虚拟网卡 TUN 设置中解除全机断线保护。"));
        }
        self.stop_tun_locked(false, || LaunchdTunProvider.uninstall())
            .await
    }

    pub async fn get_proxies(&self) -> RouteResult<ProxiesSnapshot> {
        let (client, paths) = self.data.read().await.selection_context()?;
        let mut proxies = client.get_proxies().await?;
        proxies.global_outbound = paths.global.clone();
        paths.layout.project(&mut proxies);
        let data = self.data.read().await;
        if data.proxy_client()?.controller_id() != client.controller_id() {
            return Err(RouteError::new(FailureStage::ApiProbe, "线路已变化，请刷新节点列表。"));
        }
        if data.service_routing.applied_plan.is_some() {
            proxies.nodes.retain(|name, _| !data.service_routing.owns_outbound(name));
            for group in &mut proxies.groups {
                group.all.retain(|name| !data.service_routing.owns_outbound(name));
            }
        }
        Ok(proxies)
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> RouteResult<()> {
        let client = self.active_api_client().await?;
        self.select_proxy_for_controller(client.controller_id(), group, node)
            .await
    }

    /// Validate UI choices against the serving controller before revoking a lease
    /// or pausing automation. The synthetic GLOBAL/Fallback is not a selector.
    pub async fn select_proxy_for_controller(
        &self,
        controller_id: &str,
        group: &str,
        node: &str,
    ) -> RouteResult<()> {
        let stale = || {
            RouteError::new(
                FailureStage::SelectorRejected,
                "策略组或节点已变化，请刷新后重新选择。",
            )
        };
        // Only public choices from the applied graph, never a private selector.
        let proxies = self.get_proxies().await?;
        if proxies.controller_id != controller_id {
            return Err(stale());
        }
        let choice = proxies
            .groups
            .iter()
            .find(|g| g.name == group)
            .ok_or_else(stale)?;
        if !choice.is_selector() {
            return Err(RouteError::new(
                FailureStage::SelectorRejected,
                "此策略组不支持手动切换，请在手动选择组中切换节点。",
            ));
        }
        if !choice.all.iter().any(|n| n == node) {
            return Err(stale());
        }
        let _op = self.op_lock.lock().await;
        let (current, paths) = self.data.read().await.selection_context()?;
        if current.controller_id() != controller_id || paths.layout.is_internal(group) {
            return Err(stale());
        }
        let replaces = choice.now.as_deref() != Some(node);
        self.select_proxy_locked(group, node).await?;
        // Selecting the current node again stores nothing in the kernel.
        if replaces {
            let data = self.data.read().await;
            let profile = match (&data.active_kernel, &data.snapshot.tun) {
                (Some(kernel), _) => Some(kernel.profile_id.clone()),
                (None, TunState::Active { profile_id, .. }) => profile_id.clone(),
                _ => None,
            };
            if let Some(profile) = profile
                && let Err(error) = chain::settle_group(&data.paths, &profile, group)
            {
                tracing::warn!("Could not update removed chain names: {error}");
            }
        }
        Ok(())
    }

    async fn select_proxy_locked(&self, group: &str, node: &str) -> RouteResult<()> {
        #[cfg(target_os = "macos")]
        let protected = tun_provider::kill_switch::installed();
        #[cfg(not(target_os = "macos"))]
        let protected = false;
        if !protected {
            self.revoke_exit_locked().await?;
        }
        let client = self.active_api_client().await?;
        if !protected {
            self.pause_manual_group(group).await?;
        }
        #[cfg(target_os = "macos")]
        let selected = if protected {
            self.protected_selection(&client, group, node).await
        } else {
            client.select_proxy(group, node).await
        };
        #[cfg(not(target_os = "macos"))]
        let selected = client.select_proxy(group, node).await;
        let mut guard = self.data.write().await;
        self.invalidate_eval_route(&mut guard);
        self.publish_locked(&mut guard);
        self.notify_eval_auto_locked(&guard);
        selected
    }

    pub async fn test_proxy_delay(&self, name: &str) -> RouteResult<u64> {
        let (client, test_url, timeout_ms) = {
            let guard = self.data.read().await;
            if guard.service_routing.owns_outbound(name) {
                return Err(RouteError::new(FailureStage::ApiProbe,"服务专用出口不参与普通节点测速。"));
            }
            let client = guard.proxy_client()?;
            (
                client,
                guard.state.settings.default_test_url.clone(),
                guard.state.settings.test_timeout_ms,
            )
        };
        client.test_proxy_delay(name, &test_url, timeout_ms).await
    }

    /// Tests multiple proxy nodes concurrently inside Rust using a bounded semaphore and shared
    /// HTTP keep-alive pool, eliminating N sequential Tauri IPC round-trips.
    pub async fn test_proxies_batch(
        &self,
        names: Vec<String>,
    ) -> RouteResult<HashMap<String, Option<u64>>> {
        let (client, test_url, timeout_ms) = {
            let guard = self.data.read().await;
            if names.iter().any(|name| guard.service_routing.owns_outbound(name)) {
                return Err(RouteError::new(FailureStage::ApiProbe,"服务专用出口不参与普通节点测速。"));
            }
            let client = guard.proxy_client()?;
            (
                client,
                guard.state.settings.default_test_url.clone(),
                guard.state.settings.test_timeout_ms,
            )
        };

        Self::test_batch(&client, test_url, timeout_ms, names).await
    }

    async fn test_batch(
        client: &ClashApiClient,
        test_url: String,
        timeout_ms: u64,
        names: Vec<String>,
    ) -> RouteResult<HashMap<String, Option<u64>>> {
        let sem = Arc::new(tokio::sync::Semaphore::new(10));
        let mut set = tokio::task::JoinSet::new();
        for name in names {
            let permit = Arc::clone(&sem).acquire_owned().await.map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, format!("Semaphore closed: {e}"))
            })?;
            let c = client.clone();
            let u = test_url.clone();
            set.spawn(async move {
                let _p = permit;
                let ms = c.test_proxy_delay(&name, &u, timeout_ms).await.ok();
                (name, ms)
            });
        }

        let mut results = HashMap::new();
        while let Some(joined) = set.join_next().await {
            if let Ok((name, ms)) = joined {
                results.insert(name, ms);
            }
        }
        Ok(results)
    }

    pub async fn get_connection_count(&self) -> RouteResult<usize> {
        self.active_api_client().await?.get_connection_count().await
    }

    pub async fn get_connections(&self) -> RouteResult<ConnectionsSnapshot> {
        let client = self.active_api_client().await?;
        let mut snap = client.get_connections().await?;
        self.enrich_connections_processes(&mut snap, true).await;
        Ok(snap)
    }

    pub async fn close_connection(&self, id: &str) -> RouteResult<()> {
        let client = self.active_api_client().await?;
        client.close_connection(id).await
    }

    pub async fn close_all_connections(&self) -> RouteResult<()> {
        let client = self.active_api_client().await?;
        client.close_all_connections().await
    }

    pub async fn set_webdav_password(&self, password: &str) -> RouteResult<()> {
        let root = self.data.read().await.paths.root.clone();
        if password.is_empty() {
            sync_backup::delete_secret(&root, "webdav-password");
            Ok(())
        } else {
            sync_backup::store_secret(&root, "webdav-password", password)
        }
    }

    /// Exports settings, overrides, and local raw profiles into an AES-256-GCM encrypted
    /// WebDAV backup bundle.
    pub async fn upload_encrypted_backup(&self, passphrase: &str) -> RouteResult<()> {
        let (url, username, password, bundle) = {
            let _op = self.op_lock.lock().await;
            let guard = self.data.read().await;
            let url = guard
                .state
                .settings
                .webdav_url
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    RouteError::new(FailureStage::BackupSync, "WebDAV URL is not configured")
                })?;
            let username = guard
                .state
                .settings
                .webdav_username
                .clone()
                .unwrap_or_default();
            let password =
                sync_backup::load_secret(&guard.paths.root, "webdav-password")?.unwrap_or_default();

            let mut profiles_payload = Vec::new();
            for p in &guard.state.profiles {
                guard.paths.validate_profile(&p.id)?;
                let raw = std::fs::read_to_string(guard.paths.profile_raw_path(&p.id)).map_err(
                    |err| {
                        RouteError::new(FailureStage::BackupSync, "无法读取订阅，已取消上传备份")
                            .with_detail(err.to_string())
                    },
                )?;
                let remote_url = if p.has_remote_url {
                    Some(
                        sync_backup::load_secret(&guard.paths.root, &format!("sub-url-{}", p.id))?
                            .ok_or_else(|| {
                                RouteError::new(
                                    FailureStage::BackupSync,
                                    "无法读取订阅链接，已取消上传备份",
                                )
                            })?,
                    )
                } else {
                    None
                };
                profiles_payload.push(serde_json::json!({
                    "id": p.id,
                    "name": p.name,
                    "raw": raw,
                    "remote_url": remote_url,
                    "update_interval_secs": p.update_interval_secs,
                    "download_via_proxy":p.download_via_proxy,
                    "skip_unsupported":p.skip_unsupported,
                }));
            }

            let mut export_settings = guard.state.settings.clone();
            // Never export machine-local trusted self-hosted cert pins in WebDAV backups.
            export_settings.local_trusted_cert_pins.clear();
            let bundle = sync_backup::BackupBundle {
                version: 1,
                exported_at: Utc::now().to_rfc3339(),
                settings: serde_json::to_value(&export_settings).unwrap_or_default(),
                overrides: serde_json::to_value(&guard.state.overrides).unwrap_or_default(),
                profiles: Value::Array(profiles_payload),
            };
            (url, username, password, bundle)
        };

        sync_backup::upload_webdav_encrypted_backup(&url, &username, &password, passphrase, &bundle)
            .await
    }

    /// Downloads and decrypts an AES-256-GCM WebDAV backup, restoring settings, overrides,
    /// and profiles into the local vault.
    pub async fn restore_encrypted_backup(&self, passphrase: &str) -> RouteResult<(usize, usize)> {
        let (url, username, password) = {
            let guard = self.data.read().await;
            let url = guard
                .state
                .settings
                .webdav_url
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    RouteError::new(FailureStage::BackupSync, "WebDAV URL is not configured")
                })?;
            let username = guard
                .state
                .settings
                .webdav_username
                .clone()
                .unwrap_or_default();
            let password =
                sync_backup::load_secret(&guard.paths.root, "webdav-password")?.unwrap_or_default();
            (url, username, password)
        };

        let bundle =
            sync_backup::download_webdav_encrypted_backup(&url, &username, &password, passphrase)
                .await?;

        self.restore_bundle(bundle).await
    }

    pub async fn set_routing_mode(&self, mode: RoutingMode) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        self.set_routing_mode_locked(mode).await
    }

    async fn set_routing_mode_locked(&self, mode: RoutingMode) -> RouteResult<RuntimeSnapshot> {
        #[cfg(target_os = "macos")]
        if mode != RoutingMode::Global && self.data.read().await.service_routing.kill_switch_active() {
            return Err(RouteError::new(FailureStage::TunStart, "请先在虚拟网卡 TUN 设置中解除全机断线保护。"));
        }
        // All entry points (including tray and Wi-Fi rules) share this lock.
        // A second click must not revoke a lease or close live connections.
        {
            let mut data = self.data.write().await;
            if data.snapshot.routing_mode == mode
                && !data.exit.uncertain
                && data.snapshot.tun_issue.is_none()
                && !data.exit.tun_unverified
            {
                data.mode_initialized = true;
                return Ok(data.snapshot.clone());
            }
        }
        self.revoke_exit_locked().await?;
        let client_opt = {
            let guard = self.data.read().await;
            if matches!(guard.snapshot.tun, TunState::Active { .. }) {
                if guard.service_routing.has_active_bindings() && !guard.tun_service_plan_active() {
                    return Err(RouteError::new(
                        FailureStage::ApiProbe,
                        "当前 TUN 会话尚未证明包含已批准的服务路由策略，已拒绝切换模式。",
                    )
                    .with_code("protection_conflict"));
                }
                Some(guard.proxy_client()?)
            } else {
                guard.active_kernel.as_ref().map(|k| k.api_client.clone())
            }
        };
        if let Some(client) = client_opt {
            let applied = match client.set_mode(mode).await {
                Ok(()) if exit_protection::Plan::live_mode(&client).await == Some(mode) => Ok(()),
                Ok(()) => Err(RouteError::new(
                    FailureStage::ApiProbe,
                    "内核未确认分流模式，请重试。",
                )),
                Err(err) => Err(err),
            };
            if let Err(err) = applied {
                // A PATCH may have landed even when its acknowledgement was lost.
                let mut data = self.data.write().await;
                data.exit.uncertain = true;
                self.invalidate_eval_route(&mut data);
                self.publish_locked(&mut data);
                return Err(err);
            }
            // Drop stale keep-alive connections so browsers/apps switch routes immediately.
            // When entering Direct mode with bound services, explicitly verify bound-service
            // connection closure and surface a warning if closure cannot be confirmed (Section 3.4).
            let bound_domains: Vec<Vec<String>> = if mode == RoutingMode::Direct {
                self.data
                    .read()
                    .await
                    .service_routing
                    .store
                    .bindings
                    .values()
                    .map(|b| b.approved_domains.clone())
                    .collect()
            } else {
                Vec::new()
            };
            let close_all_ok = client.close_all_connections().await.is_ok();
            let direct_warning = if !bound_domains.is_empty() {
                match client.get_connections().await {
                    Ok(conns) => {
                        let mut leftover = false;
                        for conn in conns.connections {
                            if bound_domains
                                .iter()
                                .any(|ds| singbox_compiler::service_routing::host_matches_domains(&conn.host, ds))
                                && client.close_connection(&conn.id).await.is_err()
                            {
                                leftover = true;
                            }
                        }
                        if leftover || !close_all_ok {
                            Some("旧连接可能仍在使用原线路，必要时请确认重载内核。".to_string())
                        } else {
                            None
                        }
                    }
                    Err(_) => Some("无法列举或确认旧连接已关闭，旧连接可能仍在使用原线路。".to_string()),
                }
            } else {
                None
            };
            self.data.write().await.service_routing.direct_close_warning = direct_warning;
        } else {
            self.data.write().await.service_routing.direct_close_warning = None;
        }
        let mut guard = self.data.write().await;
        // Recovery can restore the same nominal mode after an ambiguous PATCH.
        if guard.snapshot.routing_mode == mode {
            self.invalidate_eval_route(&mut guard);
        }
        guard.mode_initialized = true;
        guard.snapshot.routing_mode = mode;
        if guard.exit.lease.is_none() {
            guard.exit.uncertain = false;
            if !matches!(guard.snapshot.tun, TunState::Active { .. })
                || !guard.service_routing.has_active_bindings()
                || guard.tun_service_plan_active()
            {
                guard.exit.tun_unverified = false;
            }
        }
        let snap = self.publish_locked(&mut guard);
        drop(guard);
        self.eval_trigger.notify_one();
        Ok(snap)
    }

    pub async fn get_recent_logs(&self) -> Vec<LogEntry> {
        let guard = self.data.read().await;
        guard
            .active_kernel
            .as_ref()
            .map(|k| k.recent_logs())
            .unwrap_or_default()
    }

    pub async fn simulate_rule_lab(
        &self,
        profile_id: &str,
        input: RuleLabInput,
    ) -> RouteResult<RuleLabTrace> {
        let out = self.preview_compile_cached(profile_id).await?;
        let (mode, context) = {
            let data = self.data.read().await;
            if data.service_routing.recovery_required {
                return Err(RouteError::new(FailureStage::ApiProbe,"服务路由需要恢复，暂时无法推演。").with_code("recovery_required"));
            }
            (data.snapshot.routing_mode, data.service_routing.has_active_bindings().then(||
                (data.paths.clone(),data.state.profiles.clone(),data.state.overrides.clone(),
                 data.state.settings.clone(),data.service_routing.store.clone())))
        };
        tokio::task::spawn_blocking(move || {
            let Some((paths,profiles,overrides,settings,store)) = context else {
                return Ok(out.simulate(&input, mode));
            };
            // Never persist or return the merged document through preview_compile.
            let merged = service_routing::compile_with_service_routes(
                &paths,&profiles,&overrides,&settings,out.output(),&store,"rule-lab")?;
            let mut trace = RuleLabPreview::new(merged.output).simulate(&input,mode);
            if let Some((service,_)) = merged.service_outbound_tags.iter().find(|(_,tag)| **tag==trace.final_outbound) {
                trace.final_outbound = format!("{} · 服务指定出口",service.display_name());
            }
            Ok(trace)
        }).await.map_err(|_| RouteError::new(FailureStage::ApiProbe, "Path evaluation failed"))?
    }

    pub async fn run_doctor(&self) -> RouteResult<DoctorReport> {
        Ok(self.diagnose(false).await?.report)
    }

    /// Reads the active sing-box `mixed_port` without acquiring `op_lock` (Invariant I4).
    pub fn active_mixed_port_nonblocking(&self) -> Option<u16> {
        let snap = self.snapshot_tx.borrow();
        match &snap.kernel {
            KernelState::Running { mixed_port, .. } => Some(*mixed_port),
            _ => match snap.tun {
                TunState::Active { mixed_port, .. } if snap.tun_proxy_ready => mixed_port,
                _ => None,
            },
        }
    }

    pub async fn probe_exit_summary(&self) -> RouteResult<core_model::ExitSummaryReport> {
        self.run_checked_diagnostic_with_gen(
            |data, port| {
                data.check_ai_probe(None, port)?;
                Ok((
                    data.allow_direct_comparison(port),
                    data.state.settings.external_intel_enabled,
                ))
            },
            |port, (direct, intel), route, auth| async move {
                let mut report =
                    net_probe::exit::probe_exit_summary_with_options(port, direct, intel).await?;
                if let Some(ev) = &mut report.proxy_evidence {
                    ev.stamp_generation(route, auth);
                }
                if let Some(ev) = &mut report.direct_evidence {
                    ev.stamp_generation(route, auth);
                }
                Ok(report)
            },
        )
        .await
    }

    pub async fn verify_rule_lab_live(
        &self,
        target: String,
        port: Option<u16>,
    ) -> RouteResult<core_model::RuleLabLiveProbe> {
        let host = net_probe::exit::comparison_host(&target)?;
        let (epoch, mixed_port) = self.public_probe_context(&host).await?;
        self.data.read().await.check_ai_probe(Some(&host), mixed_port)?;
        let result = net_probe::exit::verify_rule_lab_live(&host, port, mixed_port).await?;
        if epoch != self.data.read().await.eval_route {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                "Network changed during comparison. Run again.",
            ));
        }
        Ok(result)
    }

    pub async fn probe_connectivity_matrix(
        &self,
    ) -> RouteResult<core_model::ConnectivityMatrixReport> {
        self.run_diagnostic(true, net_probe::connectivity::probe_connectivity_matrix)
            .await
    }

    pub async fn probe_cloudflare_diagnostics(
        &self,
    ) -> RouteResult<core_model::CloudflareDiagnosticsReport> {
        self.run_diagnostic(false, net_probe::cloudflare::probe_cloudflare_diagnostics)
            .await
    }

    pub async fn run_cloudflare_speedtest(
        &self,
        download_mb: u32,
        upload_mb: u32,
    ) -> RouteResult<core_model::SpeedTestResult> {
        self.run_diagnostic(false, |port| {
            net_probe::cloudflare::run_cloudflare_speedtest(port, download_mb, upload_mb)
        })
        .await
    }

    pub async fn get_intel_api_keys_status(&self) -> IntelApiKeysStatus {
        let root = self.data.read().await.paths.root.clone();
        tokio::task::spawn_blocking(move || IntelApiKeysStatus {
            has_ipapi_is_key: sync_backup::load_secret(&root, "intel-ipapi-is-key")
                .ok()
                .flatten()
                .is_some_and(|s| !s.trim().is_empty()),
            has_abuseipdb_key: sync_backup::load_secret(&root, "intel-abuseipdb-key")
                .ok()
                .flatten()
                .is_some_and(|s| !s.trim().is_empty()),
        })
        .await
        .unwrap_or(IntelApiKeysStatus {
            has_ipapi_is_key: false,
            has_abuseipdb_key: false,
        })
    }

    pub async fn set_intel_api_keys(
        &self,
        ipapi_is_key: Option<String>,
        abuseipdb_key: Option<String>,
    ) -> RouteResult<IntelApiKeysStatus> {
        if ipapi_is_key.is_some() || abuseipdb_key.is_some() {
            let _op = self.op_lock.lock().await;
            let root = {
                let mut data = self.data.write().await;
                // Revoke previous authorization before touching OS credential stores, and
                // never hold `self.data` across blocking Keychain / DPAPI I/O.
                self.invalidate_intel_auth(&mut data);
                data.paths.root.clone()
            };
            let io_result = tokio::task::spawn_blocking(move || -> RouteResult<()> {
                for (name, key) in [
                    ("intel-ipapi-is-key", ipapi_is_key),
                    ("intel-abuseipdb-key", abuseipdb_key),
                ] {
                    let Some(key) = key else { continue };
                    if key.trim().is_empty() {
                        sync_backup::delete_secret(&root, name);
                        if sync_backup::load_secret(&root, name)?.is_some() {
                            return Err(RouteError::new(
                                FailureStage::StorageIo,
                                "情报密钥删除未完成",
                            ));
                        }
                    } else {
                        sync_backup::store_secret(&root, name, key.trim())?;
                    }
                }
                Ok(())
            })
            .await
            .map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))?;
            // Also revoke any probe that started while credential I/O was in flight.
            let mut data = self.data.write().await;
            self.invalidate_intel_auth(&mut data);
            drop(data);
            io_result?;
        }
        Ok(self.get_intel_api_keys_status().await)
    }

    fn invalidate_intel_auth(&self, data: &mut OrchestratorData) {
        data.intel_auth_generation = data.intel_auth_generation.wrapping_add(1);
        data.previous_ai_report = None;
        data.cached_ai_report = None;
        self.invalidate_ai_report(data);
    }

    /// Legacy booleans never authorize a selector change.
    pub async fn apply_network_hardening(
        &self,
        enable_dns_override: Option<bool>,
        enable_block_quic: Option<bool>,
        enable_tcp_fast_open: Option<bool>,
        disable_ipv6: Option<bool>,
        chain_rule: Option<ChainProxyRule>,
        auto_select_chain_landing: Option<bool>,
    ) -> RouteResult<RuntimeSnapshot> {
        if chain_rule.is_some() || auto_select_chain_landing == Some(true) {
            return Err(chain::stale());
        }
        let _op = self.op_lock.lock().await;
        let reload_pid = self.data.write().await.edit_settings(|s| {
            if let Some(v) = enable_dns_override {
                s.dns_override.enabled = v;
            }
            if let Some(v) = enable_block_quic {
                s.block_quic = v;
            }
            if let Some(v) = enable_tcp_fast_open {
                s.tcp_fast_open = v;
            }
            if let Some(true) = disable_ipv6 {
                s.enable_ipv6 = false;
            }
        })?;
        if let Some(pid) = reload_pid {
            self.start_profile_locked(&pid).await
        } else {
            Ok(self.get_snapshot().await)
        }
    }

    pub async fn probe_service_statuses(
        &self,
        models_only: bool,
    ) -> RouteResult<core_model::ServiceStatusBoardReport> {
        self.run_diagnostic(true, |port| net_probe::ai::probe_status_board(port, models_only))
            .await
    }

    pub async fn probe_leaks(&self) -> RouteResult<core_model::LeakDiagnosticsReport> {
        self.run_checked_diagnostic(
            |data, port| {
                Self::check_external_intel(data, port)?;
                if !data.allow_leak_probe(port) {
                    return Err(RouteError::new(
                        FailureStage::NetProbe,
                        "当前保护状态不允许直连泄漏检测。",
                    ));
                }
                Ok(())
            },
            |port, ()| net_probe::leaks::probe_leaks(port),
        )
        .await
    }

    fn check_external_intel(data: &OrchestratorData, port: Option<u16>) -> RouteResult<()> {
        if !data.state.settings.external_intel_enabled {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                "已关闭外部 IP 情报查询，未发送第三方请求。可在设置中开启。",
            ));
        }
        data.check_ai_probe(None, port)
    }

    pub async fn probe_ip_intel(
        &self,
        query: Option<String>,
    ) -> RouteResult<core_model::IpIntelReport> {
        self.run_checked_diagnostic_with_gen(
            Self::check_external_intel,
            |port, (), route, auth| async move {
                let mut report = net_probe::intel::probe_ip_intel(query.as_deref(), port).await?;
                if let Some(ev) = &mut report.exit_evidence {
                    ev.stamp_generation(route, auth);
                }
                Ok(report)
            },
        )
        .await
    }

    pub async fn probe_rdap(&self, query: String) -> RouteResult<core_model::RdapLookupReport> {
        self.run_checked_diagnostic(Self::check_external_intel, |port, ()| {
            net_probe::intel::probe_rdap(&query, port)
        })
        .await
    }

    pub async fn export_redacted_diagnostics(&self) -> RouteResult<DiagnosticBundle> {
        let mut doctor = self.run_doctor().await?;
        let (mut snap, compiled_path, raw_logs) = {
            let guard = self.data.read().await;
            let compiled_path = guard
                .state
                .active_profile_id
                .as_ref()
                .map(|pid| guard.paths.profile_compiled_path(pid));
            let logs = guard
                .active_kernel
                .as_ref()
                .map(|k| k.recent_logs())
                .unwrap_or_default();
            (guard.snapshot.clone(), compiled_path, logs)
        };

        tokio::task::spawn_blocking(move || {
            // Errors may include arbitrary kernel stderr and source excerpts.
            if let Some(error) = &mut snap.last_error {
                error.message = "[REDACTED]".into();
                error.detail = None;
            }
            match &mut snap.kernel {
                KernelState::Error { message, .. } => *message = "[REDACTED]".into(),
                KernelState::RollingBack { reason, .. } => *reason = "[REDACTED]".into(),
                _ => {}
            }
            match &mut snap.system_proxy {
                SystemProxyState::Conflict { conflicts } => {
                    for conflict in conflicts {
                        conflict.current_value = "[REDACTED]".into();
                        conflict.written_value = "[REDACTED]".into();
                        conflict.original_value = "[REDACTED]".into();
                    }
                }
                SystemProxyState::AuthCancelled { message }
                | SystemProxyState::Error { message } => *message = "[REDACTED]".into(),
                _ => {}
            }
            match &mut snap.tun {
                TunState::Error { message } | TunState::ResidualDetected { detail: message } => {
                    *message = "[REDACTED]".into()
                }
                _ => {}
            }
            // The report is made to be shared. Node servers and visited hosts
            // become placeholders that still match across its sections.
            let mut hosts = core_model::redaction::HostMasker::default();
            let compiled_config_redacted = compiled_path.and_then(|p| {
                std::fs::read_to_string(p)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .map(|v| {
                        let mut clean = sync_backup::redact_config_json(&v);
                        hosts.mask_config(&mut clean);
                        clean
                    })
            });
            let mut clean = |text: &str| hosts.mask_text(&sync_backup::redact_diagnostic_text(text));
            for check in &mut doctor.checks {
                check.actual = clean(&check.actual);
                check.expected = clean(&check.expected);
                check.fix_hint = check.fix_hint.as_deref().map(&mut clean);
            }
            let recent_logs_redacted = raw_logs
                .into_iter()
                .map(|mut l| {
                    l.message = clean(&l.message);
                    l
                })
                .collect();

            DiagnosticBundle {
                exported_at: Utc::now().to_rfc3339(),
                snapshot: snap,
                doctor,
                compiled_config_redacted,
                recent_logs_redacted,
            }
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))
    }

    pub async fn import_clash_party_dir(&self, dir_path: &str) -> RouteResult<(usize, usize)> {
        let dir = PathBuf::from(dir_path);
        let imported = tokio::task::spawn_blocking(move || vault::scan_clash_party_directory(&dir))
            .await
            .map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))??;
        let mut prof_count = 0usize;
        for entry in imported.profiles {
            if self
                .import_profile_text(entry.name, entry.content, None)
                .await
                .is_ok()
            {
                prof_count += 1;
            }
        }
        let ov_count = imported.overrides.len();
        for ov in imported.overrides {
            self.save_override(ov).await?;
        }
        Ok((prof_count, ov_count))
    }

    pub async fn handle_network_change(&self, event: NetworkChangeEvent) {
        match event {
            NetworkChangeEvent::ProxiesChanged(_) => {
                let _op = self.op_lock.lock().await;
                let (is_active, ledger_path) = {
                    let mut guard = self.data.write().await;
                    guard.pending_repair = None;
                    (
                        matches!(guard.snapshot.system_proxy, SystemProxyState::Active { .. }),
                        guard.paths.recovery_ledger.clone(),
                    )
                };
                if !is_active {
                    return;
                }
                let ledger_for_cleanup = ledger_path.clone();
                let backend = self.proxy_backend.clone();
                let inspected = tokio::task::spawn_blocking(move || {
                    let Some(ledger) = macos_net::ledger::load_ledger(&ledger_path)? else {
                        return Ok::<_, RouteError>(None);
                    };
                    let live = backend.list_services()?;
                    let plan = macos_net::ledger::compute_recovery_plan(&ledger, &live);
                    // Recovery may skip services already back at the original value.
                    // They are no longer owned, even when another service still is.
                    if plan.conflicts.is_empty()
                        && !plan.to_restore.is_empty()
                        && plan.to_restore.len() != ledger.services.len()
                    {
                        let mut partial = plan;
                        for record in &ledger.services {
                            if let Some(service) =
                                live.iter().find(|s| s.service_id == record.service_id)
                            {
                                partial.conflicts.extend(
                                    macos_net::ledger::detect_service_conflicts(record, service),
                                );
                            }
                        }
                        return Ok(Some(partial));
                    }
                    Ok(Some(plan))
                })
                .await;
                let state = match inspected {
                    Ok(Ok(Some(plan))) if !plan.conflicts.is_empty() => {
                        SystemProxyState::Conflict {
                            conflicts: plan.conflicts,
                        }
                    }
                    Ok(Ok(Some(plan))) if plan.to_restore.is_empty() => {
                        if plan.remaining_records.is_empty() {
                            let _ = macos_net::ledger::remove_ledger(&ledger_for_cleanup);
                        }
                        SystemProxyState::Disabled
                    }
                    Ok(Ok(Some(_))) => return,
                    _ => SystemProxyState::Error {
                        message: "无法读取系统代理或恢复记录".into(),
                    },
                };
                let _ = self.revoke_exit_locked().await;
                let mut guard = self.data.write().await;
                guard.snapshot.system_proxy = state;
                self.invalidate_eval_network(&mut guard);
                self.publish_locked(&mut guard);
            }
            NetworkChangeEvent::WifiMetadataChanged
            | NetworkChangeEvent::InterfaceOrWifiChanged(_) => {
                let dns_changed = self.refresh_tun_dns().await;
                let metadata_only =
                    matches!(event, NetworkChangeEvent::WifiMetadataChanged) && !dns_changed;
                {
                    let _op = self.op_lock.lock().await;
                    let _ = self.revoke_exit_locked().await;
                    let mut guard = self.data.write().await;
                    // Even harmless Wi-Fi activity must run the security checks above.
                    // Keep the current measurement and the existing probe deadlines.
                    if metadata_only && guard.snapshot.tun_issue.is_none() && !guard.exit.uncertain
                    {
                        guard.local_cache.invalidate();
                    } else {
                        self.invalidate_eval_network(&mut guard);
                    }
                    if guard.exit.policy.mode == exit_protection::Mode::Confirm {
                        self.publish_locked(&mut guard);
                    }
                    guard.pending_repair = None;
                    if !guard
                        .state
                        .settings
                        .context_rules
                        .iter()
                        .any(|r| r.enabled && !r.ssid_pattern.trim().is_empty())
                    {
                        return;
                    }
                }
                if let NetworkChangeEvent::InterfaceOrWifiChanged(keys) = event
                    && !keys.is_empty()
                    && keys.iter().all(|key| key.ends_with("/DNS"))
                {
                    return;
                }
                let ssid_opt = tokio::task::spawn_blocking(macos_net::doctor::current_wifi_ssid)
                    .await
                    .ok()
                    .flatten();
                if let Some(ssid) = ssid_opt {
                    let actions: Vec<ContextAction> = {
                        let mut guard = self.data.write().await;
                        if guard.last_applied_ssid.as_deref() == Some(ssid.as_str()) {
                            return;
                        }
                        guard.last_applied_ssid = Some(ssid.clone());
                        guard
                            .state
                            .settings
                            .context_rules
                            .iter()
                            .filter(|r| {
                                r.enabled
                                    && !r.ssid_pattern.trim().is_empty()
                                    && ssid.contains(&r.ssid_pattern)
                            })
                            .map(|r| r.action.clone())
                            .collect()
                    };
                    for action in actions {
                        self.apply_wifi_action(action).await;
                    }
                } else {
                    self.data.write().await.last_applied_ssid = None;
                }
            }
        }
    }

    async fn apply_wifi_action(&self, action: ContextAction) {
        #[cfg(target_os = "macos")]
        let protected = tun_provider::kill_switch::installed;
        #[cfg(not(target_os = "macos"))]
        let protected = || false;
        self.apply_wifi_action_with(action, protected).await;
    }

    async fn apply_wifi_action_with(&self, action: ContextAction, protected: impl FnOnce() -> bool) {
        // An SSID event can arrive during launch or while a chain probe has
        // released op_lock. Check the journal under the same lock as the write.
        let _op = self.op_lock.lock().await;
        if protected() {
            return;
        }
        if !matches!(action, ContextAction::DisableSystemProxy)
            && chain::pending(&self.data.read().await.paths)
        {
            return;
        }
        let _ = match action {
            ContextAction::SwitchRoutingMode { mode } => self.set_routing_mode_locked(mode).await,
            ContextAction::SwitchProfile { profile_id } => {
                self.start_profile_locked(&profile_id).await
            }
            ContextAction::EnableSystemProxy => {
                self.enable_system_proxy_locked(Vec::new(), false, None)
                    .await
            }
            ContextAction::DisableSystemProxy => {
                self.disable_system_proxy_locked().await.map(|(s, _)| s)
            }
        };
    }

    async fn active_api_client(&self) -> RouteResult<ClashApiClient> {
        self.data.read().await.proxy_client()
    }

    fn invalidate_eval_network(&self, guard: &mut OrchestratorData) {
        guard.local_cache.invalidate();
        guard.ai_guard = ai_guard::GuardState::default();
        self.invalidate_eval_route(guard);
        self.notify_eval_auto_locked(guard);
    }

    fn invalidate_eval_route(&self, guard: &mut OrchestratorData) {
        guard.reset_link();
        self.invalidate_ai_report(guard);
    }

    fn invalidate_ai_report(&self, guard: &mut OrchestratorData) {
        net_probe::reset_geo_rate_limit();
        guard.pending_repair = None;
        guard.eval_route = guard.eval_route.wrapping_add(1);
        guard.route_changed_at = Utc::now();
        guard.ai_guard.trends.clear();
        guard.ai_guard.advice = None;
        guard.ai_guard.streak = None;
        guard.consecutive_guard_breaches = 0;
        guard.service_detail_cache.clear();
        // Keep exactly one display-only result, even across a burst of changes.
        if let Some(mut report) = guard.cached_ai_report.take() {
            report.mark_evidence_stale();
            guard.previous_ai_report = Some(report);
        }
        guard.eval_completed_at = None;
        guard.last_eval_error = None;
        self.publish_eval_locked(guard);
    }

    fn publish_locked(&self, guard: &mut OrchestratorData) -> RuntimeSnapshot {
        if !matches!(guard.snapshot.tun, TunState::Active { .. }) {
            guard.reset_tun_runtime();
        }
        guard.snapshot.service_route_count = guard.service_routing.store.bindings.len();
        guard.snapshot.revision += 1;
        guard.snapshot.kernel_ready = matches!(guard.snapshot.kernel, KernelState::Running { .. })
            && guard.active_kernel.is_some();
        let tun_active = matches!(guard.snapshot.tun, TunState::Active { .. });
        if tun_active && guard.exit.tun_client.is_none() {
            guard.snapshot.tun_issue = Some(TunIssue::Unresponsive);
        }
        guard.snapshot.telemetry_id = if tun_active {
            guard.exit.tun_client.as_ref()
        } else if guard.snapshot.kernel_ready {
            guard.active_kernel.as_ref().map(|k| &k.api_client)
        } else {
            None
        }
        .map(|client| client.controller_id().to_owned());
        guard.snapshot.tun_proxy_ready = tun_active && guard.proxy_port().is_some();
        let sys_active = matches!(
            guard.snapshot.system_proxy,
            SystemProxyState::Active { mixed_port, .. } if Some(mixed_port) == guard.proxy_port()
        );
        guard.snapshot.traffic_routed = sys_active || (tun_active && guard.snapshot.tun_issue.is_none());
        let (changed, tun_changed) = {
            let prev = self.snapshot_tx.borrow();
            let health_changed = prev.tun_issue != guard.snapshot.tun_issue
                || prev.tun_proxy_ready != guard.snapshot.tun_proxy_ready;
            let tun_changed = prev.tun != guard.snapshot.tun;
            if health_changed || prev.system_proxy != guard.snapshot.system_proxy || tun_changed {
                guard.local_cache.invalidate();
            }
            let changed = health_changed || prev.routing_mode != guard.snapshot.routing_mode
                || prev.active_profile_id != guard.snapshot.active_profile_id
                || prev.system_proxy != guard.snapshot.system_proxy
                || prev.kernel_ready != guard.snapshot.kernel_ready
                || (prev.kernel_ready && prev.kernel != guard.snapshot.kernel)
                || ((tun_active || matches!(prev.tun, TunState::Active { .. })) && tun_changed);
            (changed, tun_changed)
        };
        if changed {
            self.invalidate_eval_route(guard);
            if guard.snapshot.kernel_ready || tun_active {
                self.notify_eval_auto_locked(guard);
            }
        } else if tun_changed {
            // Installing/residual TUN states suspend link probes even if the
            // same user kernel stays ready through the whole transition.
            guard.reset_link();
            self.publish_eval_locked(guard);
        }
        launch::sync_session(guard);
        guard.snapshot.updated_at = Utc::now();
        let snap = guard.snapshot.clone();
        self.snapshot_tx.send_replace(snap.clone());
        if self.events.receiver_count() > 0 {
            let _ = self.events.send(snap.clone());
        }
        snap
    }
}

fn detect_override_kind(url: &str, body: &str) -> OverrideKind {
    let lower_path = url.split('?').next().unwrap_or(url).to_lowercase();
    if lower_path.ends_with(".js") || lower_path.ends_with(".mjs") {
        return OverrideKind::JsScript;
    }
    if lower_path.ends_with(".json") {
        return OverrideKind::JsonPatch;
    }
    let trimmed = body.trim_start();
    if trimmed.starts_with('{') && serde_json::from_str::<Value>(trimmed).is_ok() {
        return OverrideKind::JsonPatch;
    }
    if trimmed.contains("function main(") || trimmed.contains("module.exports") {
        return OverrideKind::JsScript;
    }
    OverrideKind::YamlPatch
}

fn infer_override_name_from_url(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_else(|| "Remote Override".to_string())
}

fn compute_compile_cache_key(
    profile_id: &str,
    source_kind: SourceKind,
    raw: &str,
    overrides: &[OverrideLayer],
    settings: &AppSettings,
    lkg_stamp: (u64, u128),
) -> RouteResult<String> {
    let mut hasher = Sha256::new();
    let mut hash_bytes = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };

    let settings_key =
        serde_json::to_vec(&(source_kind, settings, lkg_stamp)).map_err(|error| {
            RouteError::new(
                FailureStage::CompileOverride,
                "Failed fingerprinting compiler settings",
            )
            .with_detail(error.to_string())
        })?;
    hash_bytes(profile_id.as_bytes());
    hash_bytes(raw.as_bytes());
    hash_bytes(&settings_key);

    for layer in overrides.iter().filter(|layer| {
        layer.enabled
            && (layer.scope == core_model::OverrideScope::Global
                || layer.profile_id.as_deref() == Some(profile_id))
    }) {
        let layer_key =
            serde_json::to_vec(&(&layer.id, &layer.name, layer.scope, layer.kind, layer.order))
                .map_err(|error| {
                    RouteError::new(
                        FailureStage::CompileOverride,
                        "Failed fingerprinting config override",
                    )
                    .with_detail(error.to_string())
                })?;
        hash_bytes(&layer_key);
        hash_bytes(layer.content.as_bytes());
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod service_routing_acceptance;
#[cfg(test)]
mod service_routing_tun_tests;
