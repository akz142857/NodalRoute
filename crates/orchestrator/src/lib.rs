mod ai_guard;
pub mod exit_protection;
mod backup;
pub mod diagnostics;
pub mod eval_engine;
mod evaluation;
mod lifecycle;
mod link_monitor;
pub mod local_ops;
pub mod managed_rules;
mod retention;
mod service_detail;
pub mod subscription;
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
use singbox_compiler::{CompileOptions, RuntimeInjection, rule_lab::RuleLabPreview};
use singbox_manager::{
    ClashApiClient, ManagedKernelProcess, TelemetryEvent, allocate_loopback_port,
    check_latest_singbox_release, download_and_install_singbox, generate_session_secret,
    inspect_kernel_binary, preflight_check_config, resolve_adaptive_mixed_port,
};
use tokio::sync::{Mutex, Notify, RwLock, broadcast, watch};
use tun_provider::{LaunchdTunProvider, TunComponentStatus, TunProvider};

use crate::vault::{VaultPaths, VaultState};
pub use crate::subscription::RuleSetSyncReport;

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
    watchdog_task: Option<tokio::task::JoinHandle<()>>,
    compile_cache: HashMap<String, Arc<RuleLabPreview>>,
    cached_ai_report: Option<core_model::AiReadinessReport>,
    previous_ai_report: Option<core_model::AiReadinessReport>,
    link_check: Option<core_model::probe::LinkCheck>,
    link_health: Option<core_model::probe::LinkHealth>,
    link_epoch: u64,
    link_epoch_tx: watch::Sender<u64>,
    eval_completed_at: Option<(tokio::time::Instant, RouteResult<()>)>,
    // A node switch can change the exit without changing the kernel PID or port.
    eval_route: u64,
    route_changed_at: chrono::DateTime<Utc>,
    pending_repair: Option<diagnostics::PendingRepair>,
    eval_running: bool,
    last_eval_error: Option<String>,
    scoring_policy: core_model::ScoringPolicyDocument,
    eval_history: eval_engine::StoredEvalHistory,
    consecutive_guard_breaches: u8,
    ai_guard: ai_guard::GuardState,
    exit: exit_protection::State,
    last_guard_event: Option<core_model::AutoGuardEvent>,
    service_detail_cache: service_detail::DetailCache,
    local_cache: LocalTelemetryCache,
    last_applied_ssid: Option<String>,
}

impl OrchestratorData {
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
            self.state.previous_kernel_id = self.state.active_kernel_id.take();
        }
        self.state.previous_kernel_id = self
            .state
            .previous_kernel_id
            .take()
            .filter(|id| kernels.iter().any(|k| k.id == *id));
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
        self.state.profiles = profiles;
        Ok(updated)
    }

    fn save_overrides(&mut self, layers: Vec<OverrideLayer>) -> RouteResult<()> {
        vault::save_json_atomic(&self.paths.overrides_index, &layers)?;
        self.state.overrides = layers;
        self.compile_cache.clear();
        Ok(())
    }
}

/// Thread-safe, non-blocking-read, single-writer application orchestrator.
/// - `snapshot_rx` reads the last published snapshot independently of kernel and OS I/O.
/// - `op_lock` strictly serializes write mutations (Invariant I4).
/// - `compile_cache` shares preview and Rule Lab compilation outputs by content hash.
#[derive(Clone)]
pub struct Orchestrator {
    proxy_backend: Arc<dyn SystemProxyBackend>,
    op_lock: Arc<Mutex<()>>,
    rule_check: Arc<Mutex<()>>,
    embedded_check: Arc<Mutex<()>>,
    data: Arc<RwLock<OrchestratorData>>,
    snapshot_tx: watch::Sender<RuntimeSnapshot>,
    snapshot_rx: watch::Receiver<RuntimeSnapshot>,
    events: broadcast::Sender<RuntimeSnapshot>,
    exit_denials: broadcast::Sender<exit_protection::Denial>,
    telemetry_tx: broadcast::Sender<TelemetryEvent>,
    _telemetry_keepalive: Arc<broadcast::Receiver<TelemetryEvent>>,
    ai_report_tx: broadcast::Sender<core_model::AiReadinessReport>,
    eval_state_tx: broadcast::Sender<EvalStateSnapshot>,
    latest_eval: watch::Sender<Arc<EvalStateSnapshot>>,
    link_epoch_tx: watch::Sender<u64>,
    eval_history_cache: Arc<std::sync::RwLock<Option<eval_engine::CachedEvalHistory>>>,
    runtime_dns_cache: Arc<local_ops::RuntimeDnsCache>,
    eval_inflight: Arc<Mutex<()>>,
    eval_trigger: Arc<Notify>,
}

impl Orchestrator {
    pub fn open() -> RouteResult<Self> {
        let paths = VaultPaths::resolve()?;
        Self::open_with_paths(paths)
    }

    pub fn open_with_paths(paths: VaultPaths) -> RouteResult<Self> {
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
            profile.remote_url_display = profile
                .remote_url_display
                .as_deref()
                .map(subscription::mask_url);
        }
        let overrides: Vec<OverrideLayer> = vault::load_json_or_default(&paths.overrides_index)?;
        let kernels: Vec<KernelVersionRecord> = vault::load_json_or_default(&paths.kernels_index)?;
        let mut settings: AppSettings = vault::load_json_or_default(&paths.settings_file)?;
        settings
            .link_monitor_enabled
            .get_or_insert(settings.auto_eval_interval_mins > 0);
        let scoring_policy = eval_engine::load_policy_document(&paths.scoring_policy_file);
        let eval_history = eval_engine::load_eval_history(&paths.eval_history_file);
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
        let (ai_report_tx, _) = broadcast::channel(16);
        let (eval_state_tx, _) = broadcast::channel(32);
        let (link_epoch_tx, _) = watch::channel(0u64);
        let data = OrchestratorData {
            exit: exit_protection::State::load(&paths)?,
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
            watchdog_task: None,
            compile_cache: HashMap::new(),
            cached_ai_report: None,
            previous_ai_report: None,
            link_check: None,
            link_health: None,
            link_epoch: 0,
            link_epoch_tx: link_epoch_tx.clone(),
            eval_completed_at: None,
            eval_route: 0,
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
            last_applied_ssid: None,
        };
        let (latest_eval, _) = watch::channel(Arc::new(Self::build_eval_state_locked(&data, 0)));

        Ok(Self {
            proxy_backend: Arc::new(NativeSystemProxyBackend),
            op_lock: Arc::new(Mutex::new(())),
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
            ai_report_tx,
            eval_state_tx,
            eval_inflight: Arc::new(Mutex::new(())),
            eval_trigger: Arc::new(Notify::new()),
        })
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

    pub fn subscribe_ai_reports(&self) -> broadcast::Receiver<core_model::AiReadinessReport> {
        self.ai_report_tx.subscribe()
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
                let (paths, profiles, overrides) = {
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
                    (
                        data.paths.clone(),
                        data.state.profiles.clone(),
                        data.state.overrides.clone(),
                    )
                };
                let _ = tokio::task::spawn_blocking(move || {
                    retention::sweep(&paths.run_dir);
                    let referenced =
                        collect_referenced_rule_set_filenames(&paths, &profiles, &overrides);
                    let removed = subscription::prune_orphaned_rule_sets(
                        &subscription::rule_sets_dir(&paths),
                        &referenced,
                        None,
                        Some(std::time::Duration::from_secs(300)),
                    );
                    if removed > 0 {
                        tracing::info!(removed, "Pruned orphaned Shadowrocket rule-set cache files");
                    }
                })
                .await;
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
                let due_ids: Vec<(String, bool)> = {
                    let guard = orch.data.read().await;
                    let now = Utc::now();
                    let use_proxy = guard.snapshot.kernel_ready;
                    guard
                        .state
                        .profiles
                        .iter()
                        .filter_map(|p| {
                            if !p.has_remote_url {
                                return None;
                            }
                            let secs = p.update_interval_secs?;
                            if secs == 0 {
                                return None;
                            }
                            let elapsed = p
                                .last_updated_at
                                .map(|t| (now - t).num_seconds().max(0) as u64)
                                .unwrap_or(u64::MAX);
                            if elapsed >= secs {
                                Some((p.id.clone(), use_proxy))
                            } else {
                                None
                            }
                        })
                        .collect()
                };
                for (pid, use_proxy) in due_ids {
                    let _ = orch.refresh_subscription(&pid, use_proxy).await;
                }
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
                let (enabled, use_proxy) = {
                    let guard = orch.data.read().await;
                    (
                        guard.state.settings.auto_update_kernel,
                        guard.snapshot.kernel_ready,
                    )
                };
                if !enabled {
                    continue;
                }
                if let Ok(info) = orch.check_kernel_update().await
                    && info.has_update
                {
                    let _ = orch.download_latest_kernel(use_proxy).await;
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
        let _op = self.op_lock.lock().await;
        let (ledger_path, cores_dir, kernels_empty, tun_stack) = {
            let guard = self.data.read().await;
            (
                guard.paths.recovery_ledger.clone(),
                guard.paths.cores_dir.clone(),
                guard.state.kernels.is_empty(),
                guard.state.settings.tun_stack.clone(),
            )
        };

        let discovered_kernel = if kernels_empty {
            let mut candidates: Vec<(&str, PathBuf, KernelSource)> = vec![(
                "Managed sing-box",
                cores_dir.join(singbox_manager::kernel_registry::KERNEL_FILENAME),
                KernelSource::ManagedDownload,
            )];
            #[cfg(windows)]
            if let Ok(exe) = std::env::current_exe()
                && let Some(base) = exe.parent()
            {
                candidates.push(("Bundled sing-box", base.join("cores/sing-box.exe"), KernelSource::Bundled));
            }
            #[cfg(unix)]
            {
            // Bundled resource locations (macOS .app bundle + cargo dev workspace)
            if let Ok(exe) = std::env::current_exe()
                && let Some(exe_dir) = exe.parent()
            {
                candidates.push((
                    "Bundled sing-box",
                    exe_dir.join("../Resources/cores/sing-box"),
                    KernelSource::Bundled,
                ));
                candidates.push((
                    "Bundled sing-box",
                    exe_dir.join("../Resources/resources/cores/sing-box"),
                    KernelSource::Bundled,
                ));
                candidates.push((
                    "Bundled sing-box",
                    exe_dir.join("sing-box"),
                    KernelSource::Bundled,
                ));
                #[cfg(debug_assertions)]
                // Cargo dev: target/debug/nodalroute-desktop -> ../../apps/desktop/src-tauri/resources/cores/sing-box
                candidates.push((
                    "Bundled sing-box",
                    exe_dir.join("../../apps/desktop/src-tauri/resources/cores/sing-box"),
                    KernelSource::Bundled,
                ));
            }
            #[cfg(debug_assertions)]
            if let Ok(cwd) = std::env::current_dir() {
                candidates.push((
                    "Bundled sing-box",
                    cwd.join("apps/desktop/src-tauri/resources/cores/sing-box"),
                    KernelSource::Bundled,
                ));
            }
            candidates.push((
                "Homebrew sing-box",
                PathBuf::from("/opt/homebrew/bin/sing-box"),
                KernelSource::Homebrew,
            ));
            candidates.push((
                "System sing-box",
                PathBuf::from("/usr/local/bin/sing-box"),
                KernelSource::SystemPath,
            ));

            }

            tokio::task::spawn_blocking(move || {
                for (label, path, src) in candidates {
                    if !path.is_file() {
                        continue;
                    }
                    let canon = std::fs::canonicalize(&path).unwrap_or(path);
                    if let Ok(rec) = inspect_kernel_binary("core-default", label, &canon, src) {
                        return Some(rec);
                    }
                }
                None
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        };

        let tun_status = tokio::task::spawn_blocking(inspect.clone()).await.ok();
        let recovered = self.recover_tun(tun_status, tun_stack).await;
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
        let (snap, maybe_auto_profile) = {
            let mut guard = self.data.write().await;
            guard.snapshot.system_proxy = proxy.unwrap_or_else(|err| {
                let message = err.to_string();
                guard.snapshot.last_error = Some(err);
                SystemProxyState::Error { message }
            });

            if let Some(rec) = discovered_kernel
                && let Err(error) = guard.commit_kernels(vec![rec])
            {
                guard.snapshot.last_error = Some(error);
            }

            if let Some(tun) = recovered {
                guard.snapshot.tun = tun.state;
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
                    self.watch_tun_presence(&mut guard, inspect);
                }
            }

            let auto_profile = if guard.state.settings.auto_start_kernel
                && guard.state.active_kernel_id.is_some()
                && matches!(guard.snapshot.tun, TunState::Disabled)
            {
                guard.state.active_profile_id.clone()
            } else {
                None
            };

            (self.publish_locked(&mut guard), auto_profile)
        };

        drop(_op);
        if let Some(pid) = maybe_auto_profile
            && let Ok(started_snap) = self.start_or_reload_profile(&pid).await
        {
            return Ok(started_snap);
        }

        Ok(snap)
    }

    pub async fn list_profiles(&self) -> Vec<ProfileMeta> {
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

    pub async fn update_settings(&self, mut settings: AppSettings) -> RouteResult<AppSettings> {
        let _op = self.op_lock.lock().await;
        // This form has no guard approval. A stale settings view must not re-arm
        // an automation paused by a manual choice or overwrite a newer decision.
        {
            let data = self.data.read().await;
            settings.ai_guard = data.state.settings.ai_guard.clone();
            settings.scoring_profile_mode = data.state.settings.scoring_profile_mode;
            settings.scoring_policy_url = data.state.settings.scoring_policy_url.clone();
        }
        self.update_settings_locked(settings).await
    }

    async fn update_settings_locked(&self, mut settings: AppSettings) -> RouteResult<AppSettings> {
        if settings.mixed_port == 0 {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "混合代理端口必须在 1–65535 之间",
            ));
        }
        settings.test_timeout_ms = settings.test_timeout_ms.clamp(500, 60_000);
        settings.tun.mtu = settings.tun.mtu.clamp(1280, 9000);
        if !matches!(
            settings.log_level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error" | "fatal" | "panic"
        ) {
            settings.log_level = "info".to_string();
        }
        settings.tun_stack = settings.tun.stack.clone();
        singbox_compiler::validate_dns_settings(&settings)?;
        let bypass_changed = {
            let mut data = self.data.write().await;
            let old = &data.state.settings;
            let interval = old.auto_eval_interval_mins != settings.auto_eval_interval_mins;
            settings.link_monitor_enabled =
                settings.link_monitor_enabled.or(old.link_monitor_enabled);
            let monitor = old.link_monitor_enabled != settings.link_monitor_enabled
                || link_monitor::targets_changed(old, &settings);
            let bypass = old.system_proxy_bypass != settings.system_proxy_bypass;
            let scoring = old.scoring_profile_mode != settings.scoring_profile_mode;
            let guard = old.ai_guard != settings.ai_guard;
            data.edit_settings(|current| current.clone_from(&settings))?;
            // The settings commit is durable even if applying the bypass later fails.
            if monitor {
                data.reset_link();
            }
            if scoring || guard {
                self.invalidate_ai_report(&mut data);
            } else if interval || monitor {
                self.publish_eval_locked(&mut data);
            }
            if interval {
                self.eval_trigger.notify_one();
            } else if scoring || guard {
                self.notify_eval_auto_locked(&data);
            }
            bypass
        };
        if bypass_changed {
            self.reconcile_active_system_proxy_bypass().await?;
        }
        Ok(settings)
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
        let (cores_dir, proxy_addr, selected) = {
            let guard = self.data.read().await;
            (
                guard.paths.cores_dir.clone(),
                guard.subscription_proxy(use_local_proxy)?,
                guard.state.active_kernel_id.clone(),
            )
        };
        // Do not starve the watchdog or prevent Stop while waiting for the network.
        let record = download_and_install_singbox(&cores_dir, proxy_addr.as_deref()).await?;
        let _op = self.op_lock.lock().await;
        let reload_profile_id = {
            let mut guard = self.data.write().await;
            if guard.state.active_kernel_id != selected {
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
        self.import_profile(name, raw_content, remote_url, None)
            .await
    }

    async fn import_profile(
        &self,
        name: String,
        raw_content: String,
        remote_url: Option<String>,
        userinfo: Option<core_model::SubscriptionUserInfo>,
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
            remote_url,
            update_interval_secs: None,
        };
        let mut meta = Self::stage_profile(&paths, profile, overrides, settings).await?;
        meta.subscription_userinfo = userinfo;
        let id = meta.id.clone();
        let mut guard = self.data.write().await;
        let mut profiles = guard.state.profiles.clone();
        profiles.push(meta.clone());
        vault::save_json_atomic(&guard.paths.profiles_index, &profiles)?;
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
        } = profile;
        let id = id.unwrap_or_else(|| format!("prof-{}", uuid::Uuid::new_v4()));
        let source_kind = singbox_compiler::detect_source_kind(&raw_content);
        let raw_clone = raw_content.clone();
        let id_clone = id.clone();
        let rule_sets_dir = subscription::rule_sets_dir(&paths);
        let compilation = tokio::task::spawn_blocking(move || {
            singbox_compiler::compile_profile_with_options(
                &id_clone,
                &raw_clone,
                source_kind,
                &overrides,
                &settings,
                CompileOptions {
                    runtime: None,
                    previous_compiled: None,
                    rule_set_cache_dir: Some(&rule_sets_dir),
                },
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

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

        let proxy_count = compilation
            .compiled_json
            .get("outbounds")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let rule_count = compilation.provenance.len();

        let meta = ProfileMeta {
            id: id.clone(),
            name,
            source_kind,
            has_remote_url,
            remote_url_display,
            update_interval_secs: update_interval_secs.filter(|&s| s >= 300),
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
        let (normalized_url, remark) = subscription::normalize_subscription_url(&url)?;
        let resolved_name = if !name.trim().is_empty() {
            name.trim().to_string()
        } else if let Some(r) = remark.filter(|s| !s.trim().is_empty()) {
            r
        } else {
            url::Url::parse(&normalized_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "Imported Subscription".to_string())
        };

        let proxy_addr = self.data.read().await.subscription_proxy(use_local_proxy)?;
        let fetched = subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
        let first_ua = fetched.used_user_agent;

        match self
            .import_profile(
                resolved_name.clone(),
                fetched.body,
                Some(normalized_url.clone()),
                fetched.userinfo,
            )
            .await
        {
            Ok(meta) => Ok(meta),
            Err(first_err) if first_err.stage == FailureStage::ParseSource => {
                let alt_ua = subscription::alternate_user_agent(first_ua);
                let Ok(alt_fetched) = subscription::fetch_subscription_with_ua(
                    &normalized_url,
                    proxy_addr.as_deref(),
                    alt_ua,
                )
                .await
                else {
                    return Err(first_err);
                };
                self.import_profile(
                    resolved_name,
                    alt_fetched.body,
                    Some(normalized_url),
                    alt_fetched.userinfo,
                )
                .await
                .or(Err(first_err))
            }
            Err(err) => Err(err),
        }
    }

    pub async fn refresh_subscription(
        &self,
        profile_id: &str,
        use_local_proxy: bool,
    ) -> RouteResult<CompilationOutput> {
        let account = format!("sub-url-{profile_id}");
        let (url, proxy_addr, timestamp, prefer_shadowrocket) = {
            let guard = self.data.read().await;
            let profile = guard.profile(profile_id)?;
            let proxy = guard.subscription_proxy(use_local_proxy)?;
            let url = sync_backup::load_secret(&guard.paths.root, &account)?.ok_or_else(|| {
                RouteError::new(
                    FailureStage::SubscriptionFetch,
                    "Profile has no stored remote subscription URL",
                )
            })?;
            let prefer_sr = profile.source_kind == SourceKind::ClashYaml
                && std::fs::read_to_string(guard.paths.profile_raw_path(profile_id))
                    .ok()
                    .is_some_and(|raw| {
                        singbox_compiler::shadowrocket::looks_like_shadowrocket_conf(&raw)
                    });
            (url, proxy, profile.last_updated_at, prefer_sr)
        };

        let mut fetched = subscription::fetch_subscription_preferring_shadowrocket(
            &url,
            proxy_addr.as_deref(),
            prefer_shadowrocket,
        )
        .await?;
        let mut retried_alt_ua = false;

        loop {
            let _op = self.op_lock.lock().await;
            let (prev_compiled, overrides, settings, paths, kernel_bin) = {
                let guard = self.data.read().await;
                let profile = guard.profile(profile_id)?;
                if profile.last_updated_at != timestamp
                    || sync_backup::load_secret(&guard.paths.root, &account)?.as_deref()
                        != Some(url.as_str())
                {
                    return Err(RouteError::new(
                        FailureStage::SubscriptionFetch,
                        "拉取期间订阅已修改，已放弃本次更新",
                    ));
                }
                let prev_compiled =
                    std::fs::read_to_string(guard.paths.profile_compiled_path(profile_id))
                        .ok()
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
                let kernel_bin = guard
                    .state
                    .active_kernel_id
                    .as_ref()
                    .and_then(|id| guard.state.kernels.iter().find(|k| &k.id == id))
                    .map(|k| PathBuf::from(&k.path));
                (
                    prev_compiled,
                    guard.state.overrides.clone(),
                    guard.state.settings.clone(),
                    guard.paths.clone(),
                    kernel_bin,
                )
            };

            let source_kind = singbox_compiler::detect_source_kind(&fetched.body);
            let pid_owned = profile_id.to_string();
            let body_clone = fetched.body.clone();
            let cache_dir = subscription::rule_sets_dir(&paths);

            let compile_res = tokio::task::spawn_blocking(move || {
                singbox_compiler::compile_profile_with_options(
                    &pid_owned,
                    &body_clone,
                    source_kind,
                    &overrides,
                    &settings,
                    CompileOptions {
                        runtime: None,
                        previous_compiled: prev_compiled.as_ref(),
                        rule_set_cache_dir: Some(&cache_dir),
                    },
                )
            })
            .await
            .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))?;

            let output = match compile_res {
                Ok(out) => out,
                Err(first_err)
                    if first_err.stage == FailureStage::ParseSource && !retried_alt_ua =>
                {
                    drop(_op);
                    retried_alt_ua = true;
                    let alt_ua = subscription::alternate_user_agent(fetched.used_user_agent);
                    match subscription::fetch_subscription_with_ua(
                        &url,
                        proxy_addr.as_deref(),
                        alt_ua,
                    )
                    .await
                    {
                        Ok(alt_fetched) => {
                            fetched = alt_fetched;
                            continue;
                        }
                        Err(_) => return Err(first_err),
                    }
                }
                Err(err) => return Err(err),
            };

            if let Some(bin) = kernel_bin {
                let candidate =
                    retention::stage(&paths.run_dir, &output, retention::Sink::Inherit, None)?;
                preflight_check_config(&bin, candidate.path()).await?;
            }

            let prev_raw_candidates = std::fs::read_to_string(paths.profile_raw_path(profile_id))
                .ok()
                .map(|raw| collect_rule_set_filenames_from_text(&raw))
                .unwrap_or_default();

            vault::write_bytes_atomic(&paths.profile_raw_path(profile_id), fetched.body.as_bytes())?;
            vault::write_bytes_atomic(
                &paths.profile_compiled_path(profile_id),
                output.compiled_pretty.as_bytes(),
            )?;

            let proxy_count = output
                .compiled_json
                .get("outbounds")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);

            let (should_hot_reload, profiles_snap, overrides_snap) = {
                let mut guard = self.data.write().await;
                guard.compile_cache.clear();
                guard.edit_profile(profile_id, |p| {
                    p.source_kind = source_kind;
                    p.last_updated_at = Some(Utc::now());
                    p.last_compiled_hash = Some(output.sha256.clone());
                    if let Some(ui) = fetched.userinfo {
                        p.subscription_userinfo = Some(ui);
                    }
                    p.proxy_count = proxy_count;
                    p.rule_count = output.provenance.len();
                })?;
                (
                    guard
                        .active_kernel
                        .as_ref()
                        .is_some_and(|k| k.profile_id == profile_id),
                    guard.state.profiles.clone(),
                    guard.state.overrides.clone(),
                )
            };

            if should_hot_reload {
                self.start_profile_locked(profile_id).await?;
            }
            if !prev_raw_candidates.is_empty() {
                prune_candidates_in_vault(paths, profiles_snap, overrides_snap, prev_raw_candidates)
                    .await;
            }
            return Ok(output);
        }
    }

    pub async fn set_profile_update_interval(
        &self,
        profile_id: &str,
        interval_secs: Option<u64>,
    ) -> RouteResult<ProfileMeta> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        guard.edit_profile(profile_id, |p| {
            p.update_interval_secs = interval_secs.filter(|&s| s >= 300);
        })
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
        let (result, gc_info) = {
            let mut guard = self.data.write().await;
            let mut layers = guard.state.overrides.clone();
            let mut old_candidates = std::collections::HashSet::new();
            if let Some(existing) = layers.iter_mut().find(|o| o.id == layer.id) {
                if is_shadowrocket_override(existing) {
                    old_candidates = collect_rule_set_filenames_from_text(&existing.content);
                }
                *existing = layer;
            } else {
                layers.push(layer);
            }
            guard.save_overrides(layers)?;
            let gc = (!old_candidates.is_empty()).then(|| {
                (
                    guard.paths.clone(),
                    guard.state.profiles.clone(),
                    guard.state.overrides.clone(),
                    old_candidates,
                )
            });
            (guard.state.overrides.clone(), gc)
        };
        if let Some((paths, profiles, overrides, candidates)) = gc_info {
            prune_candidates_in_vault(paths, profiles, overrides, candidates).await;
        }
        Ok(result)
    }

    /// Reorder only if the list is still what the UI saw. Content stays server-owned.
    pub async fn reorder_overrides(&self, ids: Vec<String>) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        let positions: HashMap<_, _> = ids.iter().enumerate().map(|(i, id)| (id, i)).collect();
        if positions.len() != ids.len()
            || ids.len() != guard.state.overrides.len()
            || guard
                .state
                .overrides
                .iter()
                .any(|ov| !positions.contains_key(&ov.id))
        {
            return Err(RouteError::new(
                FailureStage::StorageIo,
                "覆写列表已变化，请刷新后重试",
            ));
        }
        let mut layers = guard.state.overrides.clone();
        for layer in &mut layers {
            layer.order = (positions[&layer.id] + 1) as i32;
        }
        guard.save_overrides(layers)
    }

    pub async fn delete_override(&self, id: &str) -> RouteResult<Vec<OverrideLayer>> {
        let _op = self.op_lock.lock().await;
        let (result, gc_info) = {
            let mut guard = self.data.write().await;
            let mut layers = guard.state.overrides.clone();
            let removed_candidates = layers
                .iter()
                .find(|o| o.id == id && is_shadowrocket_override(o))
                .map(|o| collect_rule_set_filenames_from_text(&o.content))
                .unwrap_or_default();
            layers.retain(|o| o.id != id);
            guard.save_overrides(layers)?;
            let gc = (!removed_candidates.is_empty()).then(|| {
                (
                    guard.paths.clone(),
                    guard.state.profiles.clone(),
                    guard.state.overrides.clone(),
                    removed_candidates,
                )
            });
            (guard.state.overrides.clone(), gc)
        };
        if let Some((paths, profiles, overrides, candidates)) = gc_info {
            prune_candidates_in_vault(paths, profiles, overrides, candidates).await;
        }
        Ok(result)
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
        let mut guard = self.data.write().await;
        let next_order = guard
            .state
            .overrides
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
        let mut layers = guard.state.overrides.clone();
        layers.push(layer.clone());
        guard.save_overrides(layers)?;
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
            (
                url,
                guard.subscription_proxy(use_local_proxy)?,
                ov.clone(),
            )
        };

        let fetched = crate::subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
        let detected_kind = detect_override_kind(&url, &fetched.body);

        let _op = self.op_lock.lock().await;
        let (updated, gc_info) = {
            let mut guard = self.data.write().await;
            let mut layers = guard.state.overrides.clone();
            let old_candidates = if is_shadowrocket_override(&previous) {
                collect_rule_set_filenames_from_text(&previous.content)
            } else {
                std::collections::HashSet::new()
            };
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
            guard.save_overrides(layers)?;
            let gc = (!old_candidates.is_empty()).then(|| {
                (
                    guard.paths.clone(),
                    guard.state.profiles.clone(),
                    guard.state.overrides.clone(),
                    old_candidates,
                )
            });
            (updated, gc)
        };
        if let Some((paths, profiles, overrides, candidates)) = gc_info {
            prune_candidates_in_vault(paths, profiles, overrides, candidates).await;
        }
        Ok(updated)
    }

    /// Explicitly fetches and converts remote `.list` / `DOMAIN-SET` rule-sets referenced by a
    /// Shadowrocket Rules override layer into local sing-box `version: 3` source JSON files.
    pub async fn sync_override_rule_sets(
        &self,
        id: &str,
        use_local_proxy: bool,
    ) -> RouteResult<RuleSetSyncReport> {
        let (content, proxy_addr, rule_sets_dir) = {
            let guard = self.data.read().await;
            let ov = guard
                .state
                .overrides
                .iter()
                .find(|o| o.id == id)
                .ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Override not found"))?;
            (
                ov.content.clone(),
                guard.subscription_proxy(use_local_proxy)?,
                subscription::rule_sets_dir(&guard.paths),
            )
        };
        let items = singbox_compiler::shadowrocket::extract_remote_text_rule_set_urls(&content);
        let report = subscription::sync_shadowrocket_rule_sets(
            &rule_sets_dir,
            &items,
            proxy_addr.as_deref(),
            true,
        )
        .await?;
        if report.synced > 0 {
            self.data.write().await.compile_cache.clear();
        }
        Ok(report)
    }

    /// Explicitly fetches and converts remote `.list` / `DOMAIN-SET` rule-sets referenced by a
    /// profile (if Shadowrocket `.conf`) and its enabled Shadowrocket rule override layers.
    pub async fn sync_profile_rule_sets(
        &self,
        profile_id: &str,
        use_local_proxy: bool,
    ) -> RouteResult<RuleSetSyncReport> {
        let (source_kind, raw, overrides, proxy_addr, rule_sets_dir) = {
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
                guard.state.overrides.clone(),
                guard.subscription_proxy(use_local_proxy)?,
                subscription::rule_sets_dir(&guard.paths),
            )
        };

        let mut seen = std::collections::HashSet::new();
        let mut items = Vec::new();
        if source_kind == SourceKind::ClashYaml
            && singbox_compiler::shadowrocket::looks_like_shadowrocket_conf(&raw)
        {
            for item in singbox_compiler::shadowrocket::extract_remote_text_rule_set_urls(&raw) {
                if seen.insert(item.url.clone()) {
                    items.push(item);
                }
            }
        }
        for layer in overrides.iter().filter(|o| {
            o.enabled
                && is_shadowrocket_override(o)
                && (o.scope == OverrideScope::Global || o.profile_id.as_deref() == Some(profile_id))
        }) {
            for item in
                singbox_compiler::shadowrocket::extract_remote_text_rule_set_urls(&layer.content)
            {
                if seen.insert(item.url.clone()) {
                    items.push(item);
                }
            }
        }

        let report = subscription::sync_shadowrocket_rule_sets(
            &rule_sets_dir,
            &items,
            proxy_addr.as_deref(),
            true,
        )
        .await?;
        if report.synced > 0 {
            self.data.write().await.compile_cache.clear();
        }
        Ok(report)
    }

    /// Memoized offline preview compilation (never performs network I/O).
    pub async fn preview_compile(&self, profile_id: &str) -> RouteResult<CompilationOutput> {
        let arc = self.preview_compile_cached(profile_id).await?;
        Ok(arc.output().clone())
    }

    async fn preview_compile_cached(&self, profile_id: &str) -> RouteResult<Arc<RuleLabPreview>> {
        let (source_kind, raw, prev_path, rule_sets_dir, overrides, settings) = {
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
                subscription::rule_sets_dir(&guard.paths),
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

        let rule_sets_stamp = compute_rule_sets_stamp(
            &rule_sets_dir,
            profile_id,
            source_kind,
            &raw,
            &overrides,
        );

        let cache_key = compute_compile_cache_key(
            profile_id,
            source_kind,
            &raw,
            &overrides,
            &settings,
            lkg_stamp,
            &rule_sets_stamp,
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
            singbox_compiler::compile_profile_with_options(
                &pid_owned,
                &raw,
                source_kind,
                &overrides,
                &settings,
                CompileOptions {
                    runtime: None,
                    previous_compiled: prev.as_ref(),
                    rule_set_cache_dir: Some(&rule_sets_dir),
                },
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

    pub async fn save_profile_raw(
        &self,
        profile_id: &str,
        raw_content: String,
    ) -> RouteResult<ProfileMeta> {
        let _op = self.op_lock.lock().await;
        let source_kind = singbox_compiler::detect_source_kind(&raw_content);
        let (overrides, settings, paths) = {
            let guard = self.data.read().await;
            guard.profile(profile_id)?;
            (
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
            )
        };

        let pid_owned = profile_id.to_string();
        let raw_clone = raw_content.clone();
        let rule_sets_dir = subscription::rule_sets_dir(&paths);
        let compiled = tokio::task::spawn_blocking(move || {
            singbox_compiler::compile_profile_with_options(
                &pid_owned,
                &raw_clone,
                source_kind,
                &overrides,
                &settings,
                CompileOptions {
                    runtime: None,
                    previous_compiled: None,
                    rule_set_cache_dir: Some(&rule_sets_dir),
                },
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

        let prev_raw_candidates = std::fs::read_to_string(paths.profile_raw_path(profile_id))
            .ok()
            .map(|raw| collect_rule_set_filenames_from_text(&raw))
            .unwrap_or_default();

        vault::write_bytes_atomic(&paths.profile_raw_path(profile_id), raw_content.as_bytes())?;
        vault::write_bytes_atomic(
            &paths.profile_compiled_path(profile_id),
            compiled.compiled_pretty.as_bytes(),
        )?;

        let proxy_count = compiled
            .compiled_json
            .get("outbounds")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);

        let (saved, profiles_snap, overrides_snap) = {
            let mut guard = self.data.write().await;
            guard.compile_cache.clear();
            let saved = guard.edit_profile(profile_id, |p| {
                p.source_kind = source_kind;
                p.last_updated_at = Some(Utc::now());
                p.last_compiled_hash = Some(compiled.sha256);
                p.proxy_count = proxy_count;
                p.rule_count = compiled.provenance.len();
            })?;
            self.publish_locked(&mut guard);
            (
                saved,
                guard.state.profiles.clone(),
                guard.state.overrides.clone(),
            )
        };
        if !prev_raw_candidates.is_empty() {
            prune_candidates_in_vault(paths, profiles_snap, overrides_snap, prev_raw_candidates)
                .await;
        }
        Ok(saved)
    }

    pub async fn update_profile_info(
        &self,
        profile_id: &str,
        name: String,
        remote_url: Option<String>,
    ) -> RouteResult<ProfileMeta> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        guard.profile(profile_id)?;
        let root = guard.paths.root.clone();

        let account = format!("sub-url-{profile_id}");
        let normalized_opt: Option<String> = match remote_url.as_deref().map(str::trim) {
            Some("") => Some(String::new()),
            Some(url) => Some(subscription::normalize_subscription_url(url)?.0),
            None => None,
        };
        let changed = normalized_opt.as_deref();
        let previous = if let Some(url) = changed.filter(|url| !url.is_empty()) {
            let old = sync_backup::load_secret(&root, &account)?;
            sync_backup::store_secret(&root, &account, url)?;
            Some(old)
        } else {
            None
        };
        let saved = guard.edit_profile(profile_id, |p| {
            if !name.trim().is_empty() {
                p.name = name.trim().to_string();
            }
            if let Some(url) = changed {
                p.has_remote_url = !url.is_empty();
                p.remote_url_display = p.has_remote_url.then(|| subscription::mask_url(url));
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
        }
        saved
    }

    pub async fn delete_profile(&self, profile_id: &str) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        guard.profile(profile_id)?;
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
        let removed_candidates = if guard.profile(profile_id)?.source_kind == SourceKind::ClashYaml
        {
            std::fs::read_to_string(guard.paths.profile_raw_path(profile_id))
                .ok()
                .filter(|raw| singbox_compiler::shadowrocket::looks_like_shadowrocket_conf(raw))
                .map(|raw| collect_rule_set_filenames_from_text(&raw))
                .unwrap_or_default()
        } else {
            std::collections::HashSet::new()
        };
        let mut profiles = guard.state.profiles.clone();
        profiles.retain(|p| p.id != profile_id);
        // Never destroy backing files before committing a new index.
        vault::save_json_atomic(&guard.paths.profiles_index, &profiles)?;
        guard.state.profiles = profiles;
        guard.compile_cache.clear();
        if guard.state.active_profile_id.as_deref() == Some(profile_id) {
            let next_id = guard.state.profiles.first().map(|p| p.id.clone());
            guard.state.active_profile_id = next_id.clone();
            guard.snapshot.active_profile_id = next_id;
        }
        self.publish_locked(&mut guard);
        let paths = guard.paths.clone();
        let profiles_snap = guard.state.profiles.clone();
        let overrides_snap = guard.state.overrides.clone();
        drop(guard);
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
        if !removed_candidates.is_empty() {
            prune_candidates_in_vault(paths, profiles_snap, overrides_snap, removed_candidates).await;
        }
        Ok(())
    }

    /// Hold the mutation lock until exit so the tray and background tasks cannot
    /// reactivate a route between the last safety check and app replacement.
    pub async fn reserve_app_update(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let operation = self.op_lock.clone().try_lock_owned().ok()?;
        let data = self.data.read().await;
        (data.active_kernel.is_none()
            && matches!(
                data.snapshot.kernel,
                KernelState::Stopped | KernelState::Error { .. }
            )
            && matches!(data.snapshot.tun, TunState::Disabled)
            && matches!(data.snapshot.system_proxy, SystemProxyState::Disabled)
            && matches!(data.paths.recovery_ledger.try_exists(), Ok(false)))
        .then_some(operation)
    }

    /// Graceful application-exit cleanup honoring `AppSettings.auto_restore_on_exit`
    /// and stopping active TUN / user-mode kernel instances.
    pub async fn shutdown_on_exit(&self) {
        let auto_restore = self.data.read().await.state.settings.auto_restore_on_exit;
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
        let tun_needs_stop = {
            let _op = self.op_lock.lock().await;
            let guard = self.data.read().await;
            !matches!(guard.snapshot.tun, TunState::Disabled)
        };
        if tun_needs_stop {
            let _op = self.op_lock.lock().await;
            let _ = self
                .stop_tun_locked(false, || LaunchdTunProvider.stop())
                .await;
        }
    }

    pub async fn enable_system_proxy(&self, services: Vec<String>) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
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
            SystemProxyController::new(backend).enable_system_proxy_with_bypass(
                &ledger_path,
                &services,
                mixed_port,
                &bypass_domains,
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyWrite, e.to_string()))?;

        let mut guard = self.data.write().await;
        match res {
            Ok(applied_services) => {
                guard.snapshot.system_proxy = SystemProxyState::Active {
                    services: applied_services,
                    mixed_port,
                    verified_at: Utc::now(),
                };
                guard.snapshot.last_error = None;
                Ok(self.publish_locked(&mut guard))
            }
            Err(err) => {
                guard.snapshot.system_proxy = if err.stage == FailureStage::SystemProxyAuth {
                    SystemProxyState::AuthCancelled {
                        message: err.to_string(),
                    }
                } else {
                    SystemProxyState::Error {
                        message: err.to_string(),
                    }
                };
                guard.snapshot.last_error = Some(err.clone());
                self.publish_locked(&mut guard);
                Err(err)
            }
        }
    }

    pub async fn disable_system_proxy(&self) -> RouteResult<(RuntimeSnapshot, RecoveryReport)> {
        let _op = self.op_lock.lock().await;
        let _ = self.revoke_exit_locked().await;
        let result = self.restore_proxy_locked().await;
        let mut guard = self.data.write().await;
        guard.snapshot.last_error = result.as_ref().err().cloned();
        let snap = self.publish_locked(&mut guard);
        result.map(|report| (snap, report))
    }

    pub async fn abandon_system_proxy_conflict(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let ledger_path = self.data.read().await.paths.recovery_ledger.clone();
        tokio::task::spawn_blocking(move || {
            SystemProxyController::new(NativeSystemProxyBackend).abandon_ledger(&ledger_path)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))??;

        let mut guard = self.data.write().await;
        guard.snapshot.system_proxy = SystemProxyState::Disabled;
        guard.snapshot.last_error = None;
        Ok(self.publish_locked(&mut guard))
    }

    pub async fn panic_reset(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let ledger_path = self.data.read().await.paths.recovery_ledger.clone();
        let tun_active = !matches!(self.snapshot_rx.borrow().tun, TunState::Disabled);
        // Invariant I24: Always attempt TUN teardown even if system proxy reset fails,
        // so an emergency reset never leaves a root TUN hijacking OS traffic.
        let (proxy_result, tun_result) = tokio::task::spawn_blocking(move || {
            let proxy_res =
                SystemProxyController::new(NativeSystemProxyBackend).panic_reset(&ledger_path);
            let tun_res = if tun_active || LaunchdTunProvider.status().installed {
                LaunchdTunProvider.stop()
            } else {
                Ok(())
            };
            (proxy_res, tun_res)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))?;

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
        if cfg!(windows) {
            return Err(RouteError::new(FailureStage::TunStart, "TUN is unavailable on Windows"));
        }
        let _op = self.op_lock.lock().await;
        let snapshot = self.get_snapshot().await;
        match snapshot.tun {
            TunState::Active { .. } => return Ok(snapshot),
            TunState::ResidualDetected { detail } => {
                return Err(RouteError::new(FailureStage::TunStart, detail));
            }
            _ => {}
        }
        // A cached report may predate an exit-node change in the external client.
        // Reject before creating a snapshot, prompting for privileges or touching routes.
        local_net::tailscale::check_tun_conflict(&self.inspect_tailscale(true).await?)?;
        self.enable_tun_with(|bin, config, run| {
            retention::prepare(run)?;
            LaunchdTunProvider.start(bin, config, run)
        })
        .await
    }

    async fn enable_tun_with(
        &self,
        launch: impl FnOnce(&Path, &Path, &Path) -> RouteResult<TunState> + Send + 'static,
    ) -> RouteResult<RuntimeSnapshot> {
        self.revoke_exit_locked().await?;
        let result = self.start_tun_locked(launch).await;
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
                    guard.snapshot.last_error = Some(error.clone());
                    self.publish_locked(&mut guard);
                    return Err(error);
                }
                guard.snapshot.tun = tun;
                guard.snapshot.last_error = None;
                drop(guard);
                // Only retire the old path once the authorized daemon is ready.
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
            Err(err) => {
                guard.snapshot.tun = TunState::Error {
                    message: err.to_string(),
                };
                guard.snapshot.last_error = Some(err.clone());
                self.publish_locked(&mut guard);
                Err(err)
            }
        }
    }

    async fn start_tun_locked(
        &self,
        launch: impl FnOnce(&Path, &Path, &Path) -> RouteResult<TunState> + Send + 'static,
    ) -> RouteResult<TunState> {
        let (profile_id, kernel_rec, raw, source_kind, overrides, settings, paths) = {
            let mut guard = self.data.write().await;
            let profile_id = guard.state.active_profile_id.clone().ok_or_else(|| {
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

            let source_kind = guard.profile(&profile_id)?.source_kind;
            let raw = std::fs::read_to_string(guard.paths.profile_raw_path(&profile_id)).map_err(
                |e| {
                    RouteError::new(FailureStage::StorageIo, "Failed reading raw profile")
                        .with_detail(e.to_string())
                },
            )?;
            guard.snapshot.tun = TunState::Installing;
            self.publish_locked(&mut guard);

            (
                profile_id,
                kernel_rec,
                raw,
                source_kind,
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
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

        let mixed_port = resolve_adaptive_mixed_port(settings.mixed_port, settings.allow_lan)?;
        let api_port = lifecycle::separate_api_port(mixed_port)?;
        let (current_mode, initialized) = {
            let data = self.data.read().await;
            (data.snapshot.routing_mode, data.mode_initialized)
        };
        let rt_inj = RuntimeInjection {
            mixed_port,
            allow_lan: settings.allow_lan,
            clash_api_addr: format!("127.0.0.1:{api_port}"),
            clash_api_secret: generate_session_secret(),
            cache_file_path: Some(paths.tun_cache_db().to_string_lossy().to_string()),
            enable_tun: true,
            tun_stack: settings.tun_stack.clone(),
            routing_mode: current_mode,
        };

        let tun_client = ClashApiClient::new(&rt_inj.clash_api_addr, rt_inj.clash_api_secret.clone())?;
        let pid_owned = profile_id.clone();
        let rule_sets_dir = subscription::rule_sets_dir(&paths);
        let compiled = tokio::task::spawn_blocking(move || {
            singbox_compiler::compile_profile_with_options(
                &pid_owned,
                &raw,
                source_kind,
                &overrides,
                &settings,
                CompileOptions {
                    runtime: Some(&rt_inj),
                    previous_compiled: None,
                    rule_set_cache_dir: Some(&rule_sets_dir),
                },
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

        let compiled = managed_rules::resolve(&paths, &profile_id, compiled, None)?;
        let tun_cfg_path = paths.run_dir.join(format!("{profile_id}.tun.json"));
        let policy = self.data.read().await.exit.policy.clone();
        let mut plan = exit_protection::Plan::prepare(&compiled.compiled_json, policy, true);
        plan.stage_live(&paths.run_dir, &compiled.compiled_json, tun_client.secret())?;
        // A rejected candidate must not leave a live rule set without a config.
        let staged_live = plan.live_path.clone();
        let discard = |err: RouteError| {
            if let Some(file) = &staged_live {
                let _ = std::fs::remove_file(file);
            }
            err
        };
        let candidate = retention::stage(
            &paths.run_dir,
            &compiled,
            retention::Sink::Inherit,
            Some(&mut plan),
        )
        .map_err(discard)?;
        preflight_check_config(&bin_path, candidate.path())
            .await
            .map_err(discard)?;

        paths.purge_old_tun_configs(plan.live_path.as_deref());
        vault::commit_file(candidate, &tun_cfg_path)?;
        let run_dir = paths.run_dir.clone();
        let live_path = plan.live_path.clone();
        let mut tun = tokio::task::spawn_blocking(move || {
            let result = launch(&bin_path, &tun_cfg_path, &run_dir);
            if result.is_err() {
                let _ = std::fs::remove_file(&tun_cfg_path);
                if let Some(file) = live_path {
                    let _ = std::fs::remove_file(file);
                }
            }
            result
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::TunStart, e.to_string()))??;
        if let TunState::Active {
            mixed_port: port,
            profile_id: tun_profile_id,
            ..
        } = &mut tun
        {
            *port = Some(mixed_port);
            *tun_profile_id = Some(profile_id);
            let live_mode = tun_session::wait_ready(
                &tun_client,
                mixed_port,
                initialized.then_some(current_mode),
                tun_session::START_WAIT,
            )
            .await;
            let guard_verified = live_mode.is_some() && plan.verify_live(&tun_client, mixed_port).await;
            let mut data = self.data.write().await;
            data.snapshot.tun = tun.clone();
            if let Some(mode) = live_mode {
                self.attach_tun_controller(&mut data, tun_client.clone(), mode);
            } else {
                self.watch_tun_presence(&mut data, || LaunchdTunProvider.status());
            }
            data.exit.tun_unverified = live_mode.is_none();
            if guard_verified {
                self.attach_tun_protection(&mut data, &tun_client, plan);
            }
        }
        Ok(tun)
    }

    pub async fn disable_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        self.stop_tun_locked(true, || LaunchdTunProvider.stop())
            .await
    }

    pub async fn uninstall_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        self.stop_tun_locked(false, || LaunchdTunProvider.uninstall())
            .await
    }

    pub async fn get_proxies(&self) -> RouteResult<ProxiesSnapshot> {
        let client = self.active_api_client().await?;
        client.get_proxies().await
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        self.select_proxy_locked(group, node).await
    }

    async fn select_proxy_locked(&self, group: &str, node: &str) -> RouteResult<()> {
        self.revoke_exit_locked().await?;
        let client = self.active_api_client().await?;
        self.pause_manual_group(group).await?;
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
            let client = guard.proxy_client()?;
            (
                client,
                guard.state.settings.default_test_url.clone(),
                guard.state.settings.test_timeout_ms,
            )
        };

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
        client.get_connections().await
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
                }));
            }

            let bundle = sync_backup::BackupBundle {
                version: 1,
                exported_at: Utc::now().to_rfc3339(),
                settings: serde_json::to_value(&guard.state.settings).unwrap_or_default(),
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
            // Drop stale keep-alive connections so browsers/apps switch routes immediately
            let _ = client.close_all_connections().await;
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
            guard.exit.tun_unverified = false;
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

    pub async fn inspect_rule_sets(&self, profile_id: &str) -> RouteResult<Vec<RuleSetStatus>> {
        let out = self.preview_compile_cached(profile_id).await?;
        Ok(singbox_compiler::diff_and_guard::inspect_rule_sets(
            &out.output().compiled_json,
        ))
    }

    pub async fn simulate_rule_lab(
        &self,
        profile_id: &str,
        input: RuleLabInput,
    ) -> RouteResult<RuleLabTrace> {
        let out = self.preview_compile_cached(profile_id).await?;
        let mode = self.data.read().await.snapshot.routing_mode;
        tokio::task::spawn_blocking(move || out.simulate(&input, mode))
            .await
            .map_err(|_| RouteError::new(FailureStage::ApiProbe, "Path evaluation failed"))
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
        self.run_diagnostic(true, net_probe::exit::probe_exit_summary)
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
        IntelApiKeysStatus {
            has_ipapi_is_key: sync_backup::load_secret(&root, "intel-ipapi-is-key")
                .ok()
                .flatten()
                .is_some_and(|s| !s.trim().is_empty()),
            has_abuseipdb_key: sync_backup::load_secret(&root, "intel-abuseipdb-key")
                .ok()
                .flatten()
                .is_some_and(|s| !s.trim().is_empty()),
        }
    }

    pub async fn set_intel_api_keys(
        &self,
        ipapi_is_key: Option<String>,
        abuseipdb_key: Option<String>,
    ) -> RouteResult<IntelApiKeysStatus> {
        let root = self.data.read().await.paths.root.clone();
        if let Some(k) = ipapi_is_key {
            let trimmed = k.trim();
            if trimmed.is_empty() {
                sync_backup::delete_secret(&root, "intel-ipapi-is-key");
            } else {
                sync_backup::store_secret(&root, "intel-ipapi-is-key", trimmed)?;
            }
        }
        if let Some(k) = abuseipdb_key {
            let trimmed = k.trim();
            if trimmed.is_empty() {
                sync_backup::delete_secret(&root, "intel-abuseipdb-key");
            } else {
                sync_backup::store_secret(&root, "intel-abuseipdb-key", trimmed)?;
            }
        }
        Ok(self.get_intel_api_keys_status().await)
    }

    /// Applies one-click network strengthening settings (DNS leak protection, QUIC fallback,
    /// TCP Fast Open, IPv6 leak disable, or chain-proxy landing rule) and hot-reloads the
    /// active kernel immediately when running. When `auto_select_chain_landing` is true and a
    /// `chain_rule` is bound, also switches matching Selector groups to `landing_tag` so the
    /// residential exit takes effect in 1 click.
    pub async fn apply_network_hardening(
        &self,
        enable_dns_override: Option<bool>,
        enable_block_quic: Option<bool>,
        enable_tcp_fast_open: Option<bool>,
        disable_ipv6: Option<bool>,
        chain_rule: Option<ChainProxyRule>,
        auto_select_chain_landing: Option<bool>,
    ) -> RouteResult<RuntimeSnapshot> {
        let landing_to_select = if auto_select_chain_landing.unwrap_or(false) {
            chain_rule.as_ref().map(|r| r.landing_tag.clone())
        } else {
            None
        };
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
            if let Some(rule) = chain_rule {
                // Upsert by landing_tag so binding a residential landing node replaces its previous transit cleanly
                if let Some(existing) = s
                    .chain_proxies
                    .iter_mut()
                    .find(|r| r.landing_tag == rule.landing_tag)
                {
                    *existing = rule;
                } else {
                    s.chain_proxies.push(rule);
                }
            }
        })?;

        let snap = if let Some(pid) = reload_pid {
            self.start_profile_locked(&pid).await?
        } else {
            self.get_snapshot().await
        };

        if let Some(landing) = landing_to_select
            && snap.kernel_ready
            && let Ok(proxies) = self.get_proxies().await
        {
            for grp in proxies.groups {
                if grp.group_type.eq_ignore_ascii_case("selector")
                    && grp.all.iter().any(|c| c == &landing)
                {
                    let _ = self.select_proxy_locked(&grp.name, &landing).await;
                }
            }
        }
        Ok(snap)
    }

    pub async fn probe_service_statuses(
        &self,
    ) -> RouteResult<core_model::ServiceStatusBoardReport> {
        self.run_diagnostic(true, net_probe::ai::probe_service_statuses)
            .await
    }

    pub async fn probe_leaks(&self) -> RouteResult<core_model::LeakDiagnosticsReport> {
        self.run_diagnostic(false, net_probe::leaks::probe_leaks)
            .await
    }

    pub async fn probe_ip_intel(
        &self,
        query: Option<String>,
    ) -> RouteResult<core_model::IpIntelReport> {
        self.run_diagnostic(false, |port| {
            net_probe::intel::probe_ip_intel(query.as_deref(), port)
        })
        .await
    }

    pub async fn probe_rdap(&self, query: String) -> RouteResult<core_model::RdapLookupReport> {
        self.run_diagnostic(false, |port| net_probe::intel::probe_rdap(&query, port))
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
            for check in &mut doctor.checks {
                check.actual = sync_backup::redact_diagnostic_text(&check.actual);
                check.expected = sync_backup::redact_diagnostic_text(&check.expected);
                check.fix_hint = check
                    .fix_hint
                    .as_deref()
                    .map(sync_backup::redact_diagnostic_text);
            }
            let compiled_config_redacted = compiled_path.and_then(|p| {
                std::fs::read_to_string(p)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .map(|v| sync_backup::redact_config_json(&v))
            });
            let recent_logs_redacted = raw_logs
                .into_iter()
                .map(|mut l| {
                    l.message = sync_backup::redact_diagnostic_text(&l.message);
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
            NetworkChangeEvent::InterfaceOrWifiChanged(keys) => {
                self.refresh_tun_dns().await;
                {
                    let _op = self.op_lock.lock().await;
                    let _ = self.revoke_exit_locked().await;
                    let mut guard = self.data.write().await;
                    self.invalidate_eval_network(&mut guard);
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
                if !keys.is_empty() && keys.iter().all(|key| key.ends_with("/DNS")) {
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
                        match action {
                            ContextAction::SwitchRoutingMode { mode } => {
                                let _ = self.set_routing_mode(mode).await;
                            }
                            ContextAction::SwitchProfile { profile_id } => {
                                let _ = self.start_or_reload_profile(&profile_id).await;
                            }
                            ContextAction::DisableSystemProxy => {
                                let _ = self.disable_system_proxy().await;
                            }
                            ContextAction::EnableSystemProxy => {
                                let _ = self.enable_system_proxy(Vec::new()).await;
                            }
                        }
                    }
                }
            }
        }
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
        guard.pending_repair = None;
        guard.eval_route = guard.eval_route.wrapping_add(1);
        guard.route_changed_at = Utc::now();
        guard.ai_guard.advice = None;
        guard.consecutive_guard_breaches = 0;
        guard.service_detail_cache.clear();
        // Keep exactly one display-only result, even across a burst of changes.
        if let Some(report) = guard.cached_ai_report.take() {
            guard.previous_ai_report = Some(report);
        }
        guard.eval_completed_at = None;
        guard.last_eval_error = None;
        self.publish_eval_locked(guard);
    }

    fn publish_locked(&self, guard: &mut OrchestratorData) -> RuntimeSnapshot {
        if !matches!(guard.snapshot.tun, TunState::Active { .. }) {
            guard.snapshot.tun_dns_ready = None;
            guard.snapshot.tun_issue = None;
            guard.exit.tun = None;
            guard.exit.tun_unverified = false;
            guard.exit.tun_client = None;
            for task in guard.tun_tasks.drain(..) {
                task.abort();
            }
            if let Some(task) = guard.exit.tun_observer.take() {
                task.abort();
            }
        }
        guard.snapshot.revision += 1;
        guard.snapshot.kernel_ready = matches!(guard.snapshot.kernel, KernelState::Running { .. })
            && guard.active_kernel.is_some();
        let tun_active = matches!(guard.snapshot.tun, TunState::Active { .. });
        if tun_active && guard.exit.tun_client.is_none() {
            guard.snapshot.tun_issue = Some(TunIssue::Unresponsive);
        }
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
        guard.snapshot.updated_at = Utc::now();
        let snap = guard.snapshot.clone();
        self.snapshot_tx.send_replace(snap.clone());
        if self.events.receiver_count() > 0 {
            let _ = self.events.send(snap.clone());
        }
        snap
    }
}

fn is_shadowrocket_override(layer: &OverrideLayer) -> bool {
    layer.kind == OverrideKind::YamlPatch
        && singbox_compiler::shadowrocket::looks_like_shadowrocket_rules(&layer.content)
}

fn detect_override_kind(url: &str, body: &str) -> OverrideKind {
    let lower_path = url.split(['?', '#']).next().unwrap_or(url).to_lowercase();
    if lower_path.ends_with(".js") || lower_path.ends_with(".mjs") {
        return OverrideKind::JsScript;
    }
    if lower_path.ends_with(".json") {
        return OverrideKind::JsonPatch;
    }
    if lower_path.ends_with(".conf") || lower_path.ends_with(".list") {
        return OverrideKind::YamlPatch;
    }
    let trimmed = body.trim_start_matches('\u{feff}').trim_start();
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

fn compute_rule_sets_stamp(
    rule_sets_dir: &Path,
    profile_id: &str,
    source_kind: SourceKind,
    raw: &str,
    overrides: &[OverrideLayer],
) -> Vec<(String, u64, u128)> {
    let mut urls = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if source_kind == SourceKind::ClashYaml
        && singbox_compiler::shadowrocket::looks_like_shadowrocket_conf(raw)
    {
        for item in singbox_compiler::shadowrocket::extract_remote_text_rule_set_urls(raw) {
            if seen.insert(item.url.clone()) {
                urls.push(item.url);
            }
        }
    }
    for layer in overrides.iter().filter(|o| {
        o.enabled
            && is_shadowrocket_override(o)
            && (o.scope == OverrideScope::Global || o.profile_id.as_deref() == Some(profile_id))
    }) {
        for item in
            singbox_compiler::shadowrocket::extract_remote_text_rule_set_urls(&layer.content)
        {
            if seen.insert(item.url.clone()) {
                urls.push(item.url);
            }
        }
    }
    urls.into_iter()
        .map(|url| {
            let filename = singbox_compiler::shadowrocket::cached_rule_set_filename(&url);
            let path = rule_sets_dir.join(&filename);
            let (len, mtime) = std::fs::metadata(path)
                .ok()
                .map(|m| {
                    let mtime = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    (m.len(), mtime)
                })
                .unwrap_or((0, 0));
            (filename, len, mtime)
        })
        .collect()
}

fn compute_compile_cache_key(
    profile_id: &str,
    source_kind: SourceKind,
    raw: &str,
    overrides: &[OverrideLayer],
    settings: &AppSettings,
    lkg_stamp: (u64, u128),
    rule_sets_stamp: &[(String, u64, u128)],
) -> RouteResult<String> {
    let mut hasher = Sha256::new();
    let mut hash_bytes = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };

    let settings_key =
        serde_json::to_vec(&(source_kind, settings, lkg_stamp, rule_sets_stamp)).map_err(
            |error| {
                RouteError::new(
                    FailureStage::CompileOverride,
                    "Failed fingerprinting compiler settings",
                )
                .with_detail(error.to_string())
            },
        )?;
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

fn collect_rule_set_filenames_from_text(raw: &str) -> std::collections::HashSet<String> {
    singbox_compiler::shadowrocket::extract_remote_text_rule_set_urls(raw)
        .into_iter()
        .map(|item| singbox_compiler::shadowrocket::cached_rule_set_filename(&item.url))
        .collect()
}

fn collect_referenced_rule_set_filenames(
    paths: &VaultPaths,
    profiles: &[ProfileMeta],
    overrides: &[OverrideLayer],
) -> std::collections::HashSet<String> {
    let mut referenced = std::collections::HashSet::new();

    for profile in profiles
        .iter()
        .filter(|p| p.source_kind == SourceKind::ClashYaml)
    {
        let raw_path = paths.profile_raw_path(&profile.id);
        if std::fs::symlink_metadata(&raw_path)
            .is_ok_and(|m| !vault::unsafe_link(&m) && m.is_file())
            && let Ok(raw) = std::fs::read_to_string(raw_path)
            && singbox_compiler::shadowrocket::looks_like_shadowrocket_conf(&raw)
        {
            referenced.extend(collect_rule_set_filenames_from_text(&raw));
        }
    }

    // Preserve cache files for ALL overrides (including temporarily disabled layers).
    for layer in overrides.iter().filter(|o| is_shadowrocket_override(o)) {
        referenced.extend(collect_rule_set_filenames_from_text(&layer.content));
    }

    // Preserve any local rule-set file referenced by active runtime or TUN configs.
    if let Ok(entries) = std::fs::read_dir(&paths.run_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.ends_with(".runtime.json")
                || name.ends_with(".tun.json")
                || name.ends_with(".tun-exit.json"))
            {
                continue;
            }
            let path = entry.path();
            if std::fs::symlink_metadata(&path)
                .is_ok_and(|m| !vault::unsafe_link(&m) && m.is_file())
                && let Ok(text) = std::fs::read_to_string(path)
                && let Ok(doc) = serde_json::from_str::<Value>(&text)
                && let Some(arr) = doc.pointer("/route/rule_set").and_then(Value::as_array)
            {
                for rs in arr {
                    if rs.get("type").and_then(Value::as_str) == Some("local")
                        && let Some(p) = rs.get("path").and_then(Value::as_str)
                        && let Some(fname) = Path::new(p).file_name().and_then(|f| f.to_str())
                        && subscription::is_managed_shadowrocket_rule_set_filename(fname)
                    {
                        referenced.insert(fname.to_string());
                    }
                }
            }
        }
    }

    referenced
}

async fn prune_candidates_in_vault(
    paths: VaultPaths,
    profiles: Vec<ProfileMeta>,
    overrides: Vec<OverrideLayer>,
    candidates: std::collections::HashSet<String>,
) {
    if candidates.is_empty() {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        let referenced = collect_referenced_rule_set_filenames(&paths, &profiles, &overrides);
        let _ = subscription::prune_orphaned_rule_sets(
            &subscription::rule_sets_dir(&paths),
            &referenced,
            Some(&candidates),
            None,
        );
    })
    .await;
}

#[cfg(test)]
mod shadowrocket_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn b64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        let mut i = 0;
        while i < input.len() {
            let b0 = input[i] as u32;
            let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
            let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if i + 1 < input.len() { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if i + 2 < input.len() { TABLE[(n & 63) as usize] as char } else { '=' });
            i += 3;
        }
        out
    }

    #[tokio::test]
    async fn shadowrocket_sub_link_ssrf_rejection_offline_cache_and_gc() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rule_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&rule_hits);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
                        let Ok(b) = stream.read_u8().await else { return };
                        buf.push(b);
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = match path {
                        "/sr-sub" if req.contains("Shadowrocket/") => (
                            "200 OK",
                            "[General]\ndns-server = 223.5.5.5\n[Proxy]\nHK = vless, 198.51.100.20, 443, username=11111111-2222-3333-4444-555555555555, tls=true, sni=hk.example.com\n[Rule]\nFINAL,PROXY\n",
                        ),
                        // Dual-format provider: returns Clash YAML on Clash UA to test refresh UA retention
                        "/sr-sub" => (
                            "200 OK",
                            "proxies:\n  - { name: ClashOnly, type: ss, server: 198.51.100.21, port: 8388, cipher: aes-256-gcm, password: pw }\nproxy-groups:\n  - { name: ClashGroup, type: select, proxies: [ClashOnly] }\nrules:\n  - MATCH,ClashGroup\n",
                        ),
                        _ => {
                            hits.fetch_add(1, Ordering::SeqCst);
                            ("200 OK", "DOMAIN-SUFFIX,openai.com\n")
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let tmp = tempfile::TempDir::new().unwrap();
        let paths = VaultPaths::from_root(tmp.path().join("vault")).unwrap();
        let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();

        let sub_link = format!("sub://{}#MyRocket", b64(format!("http://{addr}/sr-sub").as_bytes()));
        let meta = orch.import_profile_url(String::new(), sub_link, false).await.unwrap();
        assert_eq!(meta.name, "MyRocket");

        // Refreshing a `sub://`-imported Shadowrocket profile must preserve Shadowrocket UA
        // instead of silently switching to Clash YAML on dual-format providers.
        let refreshed = orch.refresh_subscription(&meta.id, false).await.unwrap();
        assert!(
            refreshed.compiled_json["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["tag"] == "HK"),
            "refresh_subscription switched away from Shadowrocket format"
        );

        let openai_url = format!("http://{addr}/rules/OpenAI.list");
        let apple_url = format!("http://{addr}/rules/Apple.domain");
        orch.save_override(OverrideLayer {
            id: "ov-sr-sync".into(),
            name: "SR Rules".into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::YamlPatch,
            enabled: true,
            order: 1,
            content: format!("[Rule]\nRULE-SET,{openai_url},PROXY\nDOMAIN-SET,{apple_url},DIRECT\n"),
            remote_url: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

        let before = orch.preview_compile(&meta.id).await.unwrap();
        assert_eq!(rule_hits.load(Ordering::SeqCst), 0);
        assert_eq!(before.warnings.len(), 2);

        let blocked = orch.sync_override_rule_sets("ov-sr-sync", false).await.unwrap();
        assert_eq!(blocked.failed, 2);
        assert_eq!(rule_hits.load(Ordering::SeqCst), 0);

        let rs_dir = subscription::rule_sets_dir(&paths);
        let openai_file = rs_dir.join(singbox_compiler::shadowrocket::cached_rule_set_filename(&openai_url));
        let apple_file = rs_dir.join(singbox_compiler::shadowrocket::cached_rule_set_filename(&apple_url));
        let (openai_json, _) = singbox_compiler::shadowrocket::convert_text_rule_set_to_singbox_source(
            "DOMAIN-SUFFIX,openai.com\nDOMAIN,chatgpt.com\n",
        )
        .unwrap();
        let (apple_json, _) = singbox_compiler::shadowrocket::convert_text_rule_set_to_singbox_source(
            ".apple.com\nicloud.com\n",
        )
        .unwrap();
        vault::write_bytes_atomic(&openai_file, &serde_json::to_vec(&openai_json).unwrap()).unwrap();
        vault::write_bytes_atomic(&apple_file, &serde_json::to_vec(&apple_json).unwrap()).unwrap();

        let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let after = orch.preview_compile(&meta.id).await.unwrap();
        assert!(after.warnings.is_empty(), "warnings: {:?}", after.warnings);
        assert_eq!(after.compiled_json["route"]["rule_set"].as_array().unwrap().len(), 2);

        orch.save_override(OverrideLayer {
            id: "ov-sr-disabled".into(),
            name: "Keep Apple".into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::YamlPatch,
            enabled: false,
            order: 2,
            content: format!("DOMAIN-SET,{apple_url},DIRECT\n"),
            remote_url: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
        orch.delete_override("ov-sr-sync").await.unwrap();
        assert!(!openai_file.exists());
        assert!(apple_file.is_file());

        orch.delete_override("ov-sr-disabled").await.unwrap();
        assert!(!apple_file.exists());
        server.abort();
    }
}
