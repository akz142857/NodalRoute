mod ai_guard;
pub mod exit_protection;
mod backup;
pub mod diagnostics;
pub mod eval_engine;
mod lifecycle;
pub mod local_ops;
pub mod managed_rules;
mod retention;
pub mod subscription;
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
    TailscaleStatusReport, TunState,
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
    check_latest_singbox_release, download_and_install_singbox, generate_session_secret,
    inspect_kernel_binary, preflight_check_config, resolve_adaptive_mixed_port,
};
use tokio::sync::{Mutex, Notify, RwLock, broadcast, watch};
use tun_provider::{LaunchdTunProvider, TunComponentStatus, TunProvider};

use crate::vault::{VaultPaths, VaultState};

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
    active_kernel: Option<ManagedKernelProcess>,
    telemetry_tasks: Vec<tokio::task::JoinHandle<()>>,
    watchdog_task: Option<tokio::task::JoinHandle<()>>,
    compile_cache: HashMap<String, Arc<RuleLabPreview>>,
    cached_ai_report: Option<core_model::AiReadinessReport>,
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
    service_detail_cache: HashMap<String, (std::time::Instant, core_model::AiServiceDetailReport)>,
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
        if let KernelState::Running { mixed_port, .. } = self.snapshot.kernel
            && self.snapshot.kernel_ready
        {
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
        let settings: AppSettings = vault::load_json_or_default(&paths.settings_file)?;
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

        Ok(Self {
            op_lock: Arc::new(Mutex::new(())),
            rule_check: Arc::new(Mutex::new(())),
            embedded_check: Arc::new(Mutex::new(())),
            data: Arc::new(RwLock::new(OrchestratorData {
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
                active_kernel: None,
                telemetry_tasks: Vec::new(),
                watchdog_task: None,
                compile_cache: HashMap::new(),
                cached_ai_report: None,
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
                service_detail_cache: HashMap::new(),
                local_cache: LocalTelemetryCache::default(),
                last_applied_ssid: None,
            })),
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

    pub(crate) fn build_eval_state_locked(data: &OrchestratorData) -> EvalStateSnapshot {
        EvalStateSnapshot {
            running: data.eval_running,
            interval_mins: data.state.settings.auto_eval_interval_mins,
            engine_version: data.scoring_policy.policy.version.clone(),
            profile_mode: data.state.settings.scoring_profile_mode,
            policy_source: data.scoring_policy.source.clone(),
            guard: data.state.settings.ai_guard.clone(),
            consecutive_breaches: data.consecutive_guard_breaches,
            last_guard_event: data.last_guard_event.clone(),
            guard_advice: data.ai_guard.advice.clone(),
            report: data.cached_ai_report.clone(),
            last_error: data.last_eval_error.clone(),
        }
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
        let guard = self.data.read().await;
        Self::build_eval_state_locked(&guard)
    }

    pub async fn set_eval_interval(&self, interval_mins: u32) -> RouteResult<EvalStateSnapshot> {
        let mut settings = self.get_settings().await;
        settings.auto_eval_interval_mins = interval_mins;
        self.update_settings(settings).await?;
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
                    if let Err(error) = eval_engine::expire(&mut data, now) {
                        tracing::warn!(%error,"Could not prune assessment history");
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

    /// Continuous background evaluator for Network / Claude / GPT readiness.
    /// Runs an initial check shortly after startup, re-evaluates on a configurable interval
    /// (`AppSettings.auto_eval_interval_mins`, default 5 min), and debounces event-driven
    /// triggers (kernel start/reload, node switch, routing mode switch, hardening).
    pub fn spawn_ai_readiness_monitor(&self) -> tokio::task::JoinHandle<()> {
        let orch = self.clone();
        tokio::spawn(async move {
            // Brief settling delay so initialize_and_reconcile / auto-start kernel finish first
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if orch
                .data
                .read()
                .await
                .state
                .settings
                .auto_eval_interval_mins
                > 0
            {
                let _ = orch.probe_ai_readiness().await;
            }
            loop {
                let interval_mins = orch
                    .data
                    .read()
                    .await
                    .state
                    .settings
                    .auto_eval_interval_mins;
                if interval_mins == 0 {
                    // Auto-evaluation paused; wait until settings re-enable it
                    orch.eval_trigger.notified().await;
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    if orch
                        .data
                        .read()
                        .await
                        .state
                        .settings
                        .auto_eval_interval_mins
                        > 0
                    {
                        let _ = orch.probe_ai_readiness().await;
                    }
                    continue;
                }
                let sleep_dur = std::time::Duration::from_secs((interval_mins as u64).max(1) * 60);
                tokio::select! {
                    _ = tokio::time::sleep(sleep_dur) => {
                        if orch.data.read().await.state.settings.auto_eval_interval_mins > 0 {
                            let _ = orch.probe_ai_readiness().await;
                        }
                    }
                    _ = orch.eval_trigger.notified() => {
                        // Debounce rapid bursts (e.g. clicking multiple nodes or reloading)
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        if orch.data.read().await.state.settings.auto_eval_interval_mins > 0 {
                            let _ = orch.probe_ai_readiness().await;
                        }
                    }
                }
            }
        })
    }

    /// Startup self-healing: restores any unclosed RecoveryLedger left after crash/SIGKILL,
    /// discovers bundled/managed/system kernels, and checks live TUN status.
    pub async fn initialize_and_reconcile(&self) -> RouteResult<RuntimeSnapshot> {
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

        let restore_res = if ledger_path.exists() {
            Some(
                tokio::task::spawn_blocking(move || {
                    SystemProxyController::new(NativeSystemProxyBackend)
                        .restore_from_ledger(&ledger_path)
                })
                .await
                .map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))?,
            )
        } else {
            None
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

        let tun_status = tokio::task::spawn_blocking(|| LaunchdTunProvider.status())
            .await
            .ok();

        let (snap, maybe_auto_profile) = {
            let mut guard = self.data.write().await;

            if let Some(res) = restore_res {
                match res {
                    Ok(report) => {
                        guard.snapshot.system_proxy = if report.conflicts.is_empty() {
                            SystemProxyState::Disabled
                        } else {
                            SystemProxyState::Conflict {
                                conflicts: report.conflicts,
                            }
                        };
                    }
                    Err(e) => {
                        guard.snapshot.system_proxy = SystemProxyState::Error {
                            message: e.to_string(),
                        };
                        guard.snapshot.last_error = Some(e);
                    }
                }
            }

            if let Some(rec) = discovered_kernel
                && let Err(error) = guard.commit_kernels(vec![rec])
            {
                guard.snapshot.last_error = Some(error);
            }

            if let Some(ts) = tun_status
                && let Some(pid) = ts.running_pid
            {
                guard.snapshot.tun = match ts.active_utun.into_iter().next() {
                    Some(interface_name) => {
                        let saved = guard.state.active_profile_id.as_ref().and_then(|id| {
                            guard.paths.validate_profile(id).ok()?;
                            let config = guard.paths.run_dir.join(format!("{id}.tun.json"));
                            vault::load_json_or_default::<Value>(&config).ok()
                        });
                        let inbound = |kind: &str| {
                            saved
                                .as_ref()?
                                .get("inbounds")?
                                .as_array()?
                                .iter()
                                .find(|entry| entry["type"] == kind)
                        };
                        TunState::Active {
                            interface_name,
                            stack: inbound("tun")
                                .and_then(|v| v["stack"].as_str())
                                .map(str::to_owned)
                                .unwrap_or(tun_stack),
                            provider: ts.provider,
                            pid: Some(pid),
                            mixed_port: inbound("mixed")
                                .and_then(|v| v["listen_port"].as_u64())
                                .and_then(|p| u16::try_from(p).ok())
                                .filter(|&p| p != 0),
                            profile_id: guard.state.active_profile_id.clone(),
                        }
                    }
                    None => TunState::ResidualDetected {
                        detail: "TUN 服务正在运行，但没有找到对应的虚拟网卡。".into(),
                    },
                };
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
        settings.ai_guard = self.data.read().await.state.settings.ai_guard.clone();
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
        let (interval_changed, bypass_changed) = {
            let mut guard = self.data.write().await;
            let iv_changed =
                guard.state.settings.auto_eval_interval_mins != settings.auto_eval_interval_mins;
            let bp_changed =
                guard.state.settings.system_proxy_bypass != settings.system_proxy_bypass;
            let scoring_changed =
                guard.state.settings.scoring_profile_mode != settings.scoring_profile_mode;
            guard.edit_settings(|current| current.clone_from(&settings))?;
            if scoring_changed {
                self.invalidate_eval_route(&mut guard);
            }
            (iv_changed, bp_changed)
        };
        if bypass_changed {
            self.reconcile_active_system_proxy_bypass().await?;
        }
        if interval_changed {
            let state = self.get_eval_state().await;
            let _ = self.eval_state_tx.send(state);
            self.eval_trigger.notify_one();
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
        let compilation = tokio::task::spawn_blocking(move || {
            singbox_compiler::compile_profile(
                &id_clone,
                &raw_clone,
                source_kind,
                &overrides,
                &settings,
                None,
                None,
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
        let proxy_addr = self.data.read().await.subscription_proxy(use_local_proxy)?;
        let fetched = crate::subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
        self.import_profile(name, fetched.body, Some(url), fetched.userinfo)
            .await
    }

    pub async fn refresh_subscription(
        &self,
        profile_id: &str,
        use_local_proxy: bool,
    ) -> RouteResult<CompilationOutput> {
        let account = format!("sub-url-{profile_id}");
        let (url, proxy_addr, timestamp) = {
            let guard = self.data.read().await;
            let profile = guard.profile(profile_id)?;
            let proxy = guard.subscription_proxy(use_local_proxy)?;
            let url = sync_backup::load_secret(&guard.paths.root, &account)?.ok_or_else(|| {
                RouteError::new(
                    FailureStage::SubscriptionFetch,
                    "Profile has no stored remote subscription URL",
                )
            })?;
            (url, proxy, profile.last_updated_at)
        };
        let fetched = crate::subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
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

        let output = tokio::task::spawn_blocking(move || {
            singbox_compiler::compile_profile(
                &pid_owned,
                &body_clone,
                source_kind,
                &overrides,
                &settings,
                None,
                prev_compiled.as_ref(),
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

        if let Some(bin) = kernel_bin {
            let candidate = retention::stage(&paths.run_dir, &output, retention::Sink::Inherit, None)?;
            preflight_check_config(&bin, candidate.path()).await?;
        }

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

        let should_hot_reload = {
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
            guard
                .active_kernel
                .as_ref()
                .is_some_and(|k| k.profile_id == profile_id)
        };

        if should_hot_reload {
            self.start_profile_locked(profile_id).await?;
        }
        Ok(output)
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
        let mut guard = self.data.write().await;
        let mut layers = guard.state.overrides.clone();
        if let Some(existing) = layers.iter_mut().find(|o| o.id == layer.id) {
            *existing = layer;
        } else {
            layers.push(layer);
        }
        guard.save_overrides(layers)?;
        Ok(guard.state.overrides.clone())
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
        let mut guard = self.data.write().await;
        let mut layers = guard.state.overrides.clone();
        layers.retain(|o| o.id != id);
        guard.save_overrides(layers)?;
        Ok(guard.state.overrides.clone())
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
            (url, guard.subscription_proxy(use_local_proxy)?, ov.clone())
        };

        let fetched = crate::subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
        let detected_kind = detect_override_kind(&url, &fetched.body);

        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        let mut layers = guard.state.overrides.clone();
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
        Ok(updated)
    }

    /// Memoized preview compilation.
    pub async fn preview_compile(&self, profile_id: &str) -> RouteResult<CompilationOutput> {
        let arc = self.preview_compile_cached(profile_id).await?;
        Ok(arc.output().clone())
    }

    async fn preview_compile_cached(&self, profile_id: &str) -> RouteResult<Arc<RuleLabPreview>> {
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
        let compiled = tokio::task::spawn_blocking(move || {
            singbox_compiler::compile_profile(
                &pid_owned,
                &raw_clone,
                source_kind,
                &overrides,
                &settings,
                None,
                None,
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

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
        let changed = remote_url.as_deref().map(str::trim);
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
            let _ = self.disable_tun().await;
        }
    }

    pub async fn enable_system_proxy(&self, services: Vec<String>) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        self.revoke_exit_locked().await?;
        let (kernel_ready, ledger_path, mixed_port, bypass_domains) = {
            let guard = self.data.read().await;
            let live_port = match &guard.snapshot.kernel {
                KernelState::Running { mixed_port, .. } => *mixed_port,
                _ => guard.state.settings.mixed_port,
            };
            (
                guard.snapshot.kernel_ready,
                guard.paths.recovery_ledger.clone(),
                live_port,
                guard.state.settings.system_proxy_bypass.clone(),
            )
        };

        if !kernel_ready {
            return Err(RouteError::new(
                FailureStage::SystemProxyWrite,
                "Cannot enable system proxy before sing-box kernel is ready",
            ));
        }

        let res = tokio::task::spawn_blocking(move || {
            SystemProxyController::new(NativeSystemProxyBackend).enable_system_proxy_with_bypass(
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
        if matches!(self.snapshot_rx.borrow().tun, TunState::Active { .. }) {
            return Ok(self.get_snapshot().await);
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
        launch: fn(&Path, &Path, &Path) -> RouteResult<TunState>,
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
        launch: fn(&Path, &Path, &Path) -> RouteResult<TunState>,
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
        let current_mode = self.data.read().await.snapshot.routing_mode;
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
        let compiled = tokio::task::spawn_blocking(move || {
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
        let tun_cfg_path = paths.run_dir.join(format!("{profile_id}.tun.json"));
        let policy = self.data.read().await.exit.policy.clone();
        let mut plan = exit_protection::Plan::prepare(&compiled.compiled_json, policy, true);
        let candidate = retention::stage(
            &paths.run_dir,
            &compiled,
            retention::Sink::Inherit,
            Some(&mut plan),
        )?;
        preflight_check_config(&bin_path, candidate.path()).await?;

        paths.purge_tun_configs();
        vault::commit_file(candidate, &tun_cfg_path)?;
        let run_dir = paths.run_dir.clone();
        let mut tun = tokio::task::spawn_blocking(move || {
            let result = launch(&bin_path, &tun_cfg_path, &run_dir);
            if result.is_err() {
                let _ = std::fs::remove_file(&tun_cfg_path);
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
            let live_mode = exit_protection::Plan::live_mode(&tun_client).await;
            let mut data = self.data.write().await;
            if let Some(mode) = live_mode {
                data.snapshot.routing_mode = mode;
            }
            data.exit.tun_unverified = live_mode.is_none();
            data.exit.tun_observer = plan.observer(self.exit_denials.clone()).map(|observer| {
                singbox_manager::telemetry::observe_only(&tun_client, self.telemetry_tx.clone(), observer)
            });
            data.exit.tun = Some(plan);
            data.exit.tun_client = Some(tun_client);
        }
        Ok(tun)
    }

    async fn retire_kernel_for_tun(&self) -> RouteResult<()> {
        if matches!(
            self.snapshot_rx.borrow().system_proxy,
            SystemProxyState::Active { .. }
        ) {
            self.restore_proxy_locked().await?;
        }
        let (old_kernel, paths) = {
            let mut guard = self.data.write().await;
            let old = guard.detach_kernel();
            guard.snapshot.kernel = KernelState::Stopped;
            self.publish_locked(&mut guard);
            (old, guard.paths.clone())
        };
        if let Some(mut old) = old_kernel {
            old.shutdown().await?;
            paths.purge_kernel_configs();
        }

        Ok(())
    }

    pub async fn disable_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        tokio::task::spawn_blocking(|| LaunchdTunProvider.stop())
            .await
            .map_err(|e| RouteError::new(FailureStage::TunStop, e.to_string()))??;
        let mut guard = self.data.write().await;
        guard.paths.purge_tun_configs();
        guard.snapshot.tun = TunState::Disabled;
        Ok(self.publish_locked(&mut guard))
    }

    pub async fn uninstall_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        tokio::task::spawn_blocking(|| LaunchdTunProvider.uninstall())
            .await
            .map_err(|e| RouteError::new(FailureStage::TunUninstall, e.to_string()))??;
        let mut guard = self.data.write().await;
        guard.paths.purge_tun_configs();
        guard.snapshot.tun = TunState::Disabled;
        Ok(self.publish_locked(&mut guard))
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
        client.select_proxy(group, node).await?;
        self.pause_manual_group(group).await?;
        let mut guard = self.data.write().await;
        self.invalidate_eval_route(&mut guard);
        self.publish_locked(&mut guard);
        self.eval_trigger.notify_one();
        Ok(())
    }

    pub async fn test_proxy_delay(&self, name: &str) -> RouteResult<u64> {
        let (client, test_url, timeout_ms) = {
            let guard = self.data.read().await;
            let client = guard
                .active_kernel
                .as_ref()
                .map(|k| k.api_client.clone())
                .ok_or_else(|| RouteError::new(FailureStage::ApiProbe, "Kernel is not running"))?;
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
            let client = guard
                .active_kernel
                .as_ref()
                .map(|k| k.api_client.clone())
                .ok_or_else(|| RouteError::new(FailureStage::ApiProbe, "Kernel is not running"))?;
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
        self.revoke_exit_locked().await?;
        let client_opt = {
            let guard = self.data.read().await;
            if matches!(guard.snapshot.tun, TunState::Active { .. }) {
                Some(guard.exit.tun_client.clone().ok_or_else(|| {
                    RouteError::new(FailureStage::ApiProbe, "请重新启动 TUN 再切换分流模式。")
                })?)
            } else {
                guard.active_kernel.as_ref().map(|k| k.api_client.clone())
            }
        };
        if let Some(client) = client_opt {
            client.set_mode(mode).await?;
            // Drop stale keep-alive connections so browsers/apps switch routes immediately
            let _ = client.close_all_connections().await;
        }
        let mut guard = self.data.write().await;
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
                TunState::Active { mixed_port, .. } => mixed_port,
                _ => None,
            },
        }
    }

    pub async fn probe_exit_summary(&self) -> RouteResult<core_model::ExitSummaryReport> {
        let port = self.ai_probe_port().await?;
        net_probe::exit::probe_exit_summary(port).await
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
        let port = self.ai_probe_port().await?;
        net_probe::connectivity::probe_connectivity_matrix(port).await
    }

    pub async fn probe_cloudflare_diagnostics(
        &self,
    ) -> RouteResult<core_model::CloudflareDiagnosticsReport> {
        let port = self.active_mixed_port_nonblocking();
        net_probe::cloudflare::probe_cloudflare_diagnostics(port).await
    }

    pub async fn run_cloudflare_speedtest(
        &self,
        download_mb: u32,
        upload_mb: u32,
    ) -> RouteResult<core_model::SpeedTestResult> {
        let port = self.active_mixed_port_nonblocking();
        net_probe::cloudflare::run_cloudflare_speedtest(port, download_mb, upload_mb).await
    }

    pub async fn probe_ai_readiness(&self) -> RouteResult<core_model::AiReadinessReport> {
        // Single-flight lock so concurrent periodic ticks, node switches, and manual clicks
        // never stampede rate-limited upstream threat intelligence APIs simultaneously.
        let _inflight = self.eval_inflight.lock().await;
        let (root, policy, mode, port, route) = {
            let mut guard = self.data.write().await;
            let port = self.active_mixed_port_nonblocking();
            guard.check_ai_probe(None, port)?;
            guard.eval_running = true;
            guard.last_eval_error = None;
            let state = Self::build_eval_state_locked(&guard);
            let _ = self.eval_state_tx.send(state);
            (
                guard.paths.root.clone(),
                guard.scoring_policy.policy.clone(),
                guard.state.settings.scoring_profile_mode,
                port,
                guard.eval_route,
            )
        };
        let keys = net_probe::ai::ThreatIntelKeys {
            ipapi_is_key: sync_backup::load_secret(&root, "intel-ipapi-is-key")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty()),
            abuseipdb_key: sync_backup::load_secret(&root, "intel-abuseipdb-key")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty()),
        };
        let mut path = self.guard_path(route).await;
        let result = ai_guard::observe(
            &mut path,
            net_probe::ai::probe_ai_readiness_with_options(port, &keys, &policy, mode),
        )
        .await;
        let mut guard = self.data.write().await;
        if guard.eval_route != route {
            // Never publish, persist or run Smart Guard on a different route's samples.
            guard.eval_running = false;
            let _ = self
                .eval_state_tx
                .send(Self::build_eval_state_locked(&guard));
            return Err(RouteError::new(
                FailureStage::NetProbe,
                "Network route changed during evaluation",
            ));
        }
        match result {
            Ok(mut report) => {
                let samples = ai_guard::samples(&report, path.as_ref());
                if let Some(ref prev) = guard.cached_ai_report {
                    let engine =
                        net_probe::scoring::ScoringEngine::with_policy_and_mode(policy, mode);
                    engine.stabilize_same_ip_report(prev, &mut report);
                }
                guard.cached_ai_report = Some(report.clone());
                guard.last_eval_error = None;
                drop(guard);
                // Engine v3.0: persist 24h trend sample & execute Smart Guard closed loop
                self.record_history_and_run_guard(&report, route, path, samples)
                    .await;
                let mut guard = self.data.write().await;
                guard.eval_running = false;
                let _ = self
                    .eval_state_tx
                    .send(Self::build_eval_state_locked(&guard));
                if guard.eval_route == route {
                    let _ = self.ai_report_tx.send(report.clone());
                }
                Ok(report)
            }
            Err(err) => {
                guard.eval_running = false;
                guard.ai_guard.advice = None;
                guard.consecutive_guard_breaches = 0;
                guard.last_eval_error = Some(err.message.clone());
                let _ = self
                    .eval_state_tx
                    .send(Self::build_eval_state_locked(&guard));
                Err(err)
            }
        }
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
        let port = self.ai_probe_port().await?;
        net_probe::ai::probe_service_statuses(port).await
    }

    pub async fn probe_leaks(&self) -> RouteResult<core_model::LeakDiagnosticsReport> {
        let port = self.active_mixed_port_nonblocking();
        net_probe::leaks::probe_leaks(port).await
    }

    pub async fn probe_ip_intel(
        &self,
        query: Option<String>,
    ) -> RouteResult<core_model::IpIntelReport> {
        let port = self.active_mixed_port_nonblocking();
        net_probe::intel::probe_ip_intel(query.as_deref(), port).await
    }

    pub async fn probe_rdap(&self, query: String) -> RouteResult<core_model::RdapLookupReport> {
        let port = self.active_mixed_port_nonblocking();
        net_probe::intel::probe_rdap(&query, port).await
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
                let inspected = tokio::task::spawn_blocking(move || {
                    let Some(ledger) = macos_net::ledger::load_ledger(&ledger_path)? else {
                        return Ok::<_, RouteError>(None);
                    };
                    let live = NativeSystemProxyBackend.list_services()?;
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
        let guard = self.data.read().await;
        guard
            .active_kernel
            .as_ref()
            .map(|k| k.api_client.clone())
            .ok_or_else(|| {
                RouteError::new(FailureStage::ApiProbe, "sing-box kernel is not running")
            })
    }

    fn invalidate_eval_network(&self, guard: &mut OrchestratorData) {
        guard.local_cache.invalidate();
        guard.ai_guard = ai_guard::GuardState::default();
        self.invalidate_eval_route(guard);
    }

    fn invalidate_eval_route(&self, guard: &mut OrchestratorData) {
        guard.pending_repair = None;
        guard.eval_route = guard.eval_route.wrapping_add(1);
        guard.route_changed_at = Utc::now();
        guard.ai_guard.advice = None;
        guard.consecutive_guard_breaches = 0;
        guard.service_detail_cache.clear();
        guard.cached_ai_report = None;
        guard.last_eval_error = None;
        let _ = self
            .eval_state_tx
            .send(Self::build_eval_state_locked(guard));
    }

    fn publish_locked(&self, guard: &mut OrchestratorData) -> RuntimeSnapshot {
        if !matches!(guard.snapshot.tun, TunState::Active { .. }) {
            guard.exit.tun = None;
            guard.exit.tun_client = None;
            if let Some(task) = guard.exit.tun_observer.take() {
                task.abort();
            }
        }
        guard.snapshot.revision += 1;
        guard.snapshot.kernel_ready = matches!(guard.snapshot.kernel, KernelState::Running { .. })
            && guard.active_kernel.is_some();
        let sys_active = matches!(
            (&guard.snapshot.system_proxy, &guard.snapshot.kernel),
            (SystemProxyState::Active { mixed_port: proxy, .. }, KernelState::Running { mixed_port, .. })
                if proxy == mixed_port && guard.snapshot.kernel_ready
        );
        let tun_active = matches!(guard.snapshot.tun, TunState::Active { .. });
        guard.snapshot.traffic_routed = sys_active || tun_active;
        let changed = {
            let prev = self.snapshot_tx.borrow();
            if prev.system_proxy != guard.snapshot.system_proxy || prev.tun != guard.snapshot.tun {
                guard.local_cache.invalidate();
            }
            prev.routing_mode != guard.snapshot.routing_mode
                || prev.system_proxy != guard.snapshot.system_proxy
                || prev.kernel_ready != guard.snapshot.kernel_ready
                || (prev.kernel_ready && prev.kernel != guard.snapshot.kernel)
                || ((tun_active || matches!(prev.tun, TunState::Active { .. }))
                    && prev.tun != guard.snapshot.tun)
        };
        if changed {
            self.invalidate_eval_route(guard);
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
