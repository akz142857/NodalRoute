pub mod eval_engine;
pub mod local_ops;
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
use macos_net::sysproxy::{MacOsSystemProxyBackend, SystemProxyBackend};
use macos_net::watcher::NetworkChangeEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use singbox_compiler::RuntimeInjection;
use singbox_manager::{
    ClashApiClient, ManagedKernelProcess, TelemetryEvent, allocate_loopback_port,
    check_latest_singbox_release, download_and_install_singbox, generate_session_secret,
    inspect_kernel_binary, preflight_check_config, resolve_adaptive_mixed_port, spawn_ws_telemetry,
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
    pub(crate) local_net: Option<(std::time::Instant, LocalNetworkSnapshot)>,
    pub(crate) sockets: Option<(std::time::Instant, SocketsSnapshot)>,
    pub(crate) tailscale: Option<(std::time::Instant, TailscaleStatusReport)>,
    pub(crate) stealth: Option<(std::time::Instant, StealthAuditReport)>,
}

pub(crate) const LOCAL_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);

struct OrchestratorData {
    paths: VaultPaths,
    state: VaultState,
    snapshot: RuntimeSnapshot,
    active_kernel: Option<ManagedKernelProcess>,
    telemetry_tasks: Vec<tokio::task::JoinHandle<()>>,
    watchdog_task: Option<tokio::task::JoinHandle<()>>,
    compile_cache: HashMap<String, Arc<CompilationOutput>>,
    cached_ai_report: Option<core_model::AiReadinessReport>,
    eval_running: bool,
    last_eval_error: Option<String>,
    scoring_policy: core_model::ScoringPolicyDocument,
    eval_history: eval_engine::StoredEvalHistory,
    consecutive_guard_breaches: u8,
    last_guard_action_at: Option<std::time::Instant>,
    last_guard_event: Option<core_model::AutoGuardEvent>,
    service_detail_cache: HashMap<String, (std::time::Instant, core_model::AiServiceDetailReport)>,
    local_cache: LocalTelemetryCache,
}

/// Thread-safe, non-blocking-read, single-writer application orchestrator.
/// - `snapshot_rx` provides O(1) wait-free reads of `RuntimeSnapshot` (never blocked by kernel/OS IO).
/// - `op_lock` strictly serializes write mutations (Invariant I4).
/// - `compile_cache` memoizes compilation outputs by content hash (>100x faster previews & Rule Lab).
#[derive(Clone)]
pub struct Orchestrator {
    op_lock: Arc<Mutex<()>>,
    data: Arc<RwLock<OrchestratorData>>,
    snapshot_tx: watch::Sender<RuntimeSnapshot>,
    snapshot_rx: watch::Receiver<RuntimeSnapshot>,
    events: broadcast::Sender<RuntimeSnapshot>,
    telemetry_tx: broadcast::Sender<TelemetryEvent>,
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
        let profiles: Vec<ProfileMeta> = vault::load_json_or_default(&paths.profiles_index)?;
        let overrides: Vec<OverrideLayer> = vault::load_json_or_default(&paths.overrides_index)?;
        let kernels: Vec<KernelVersionRecord> = vault::load_json_or_default(&paths.kernels_index)?;
        let settings: AppSettings = vault::load_json_or_default(&paths.settings_file)?;
        let scoring_policy = eval_engine::load_policy_document(&paths.scoring_policy_file);
        let eval_history = eval_engine::load_eval_history(&paths.eval_history_file);
        let last_guard_event = eval_history.guard_events.last().cloned();

        let active_profile_id = profiles.first().map(|p| p.id.clone());
        let active_kernel_id = kernels.first().map(|k| k.id.clone());

        let snapshot = RuntimeSnapshot {
            active_profile_id: active_profile_id.clone(),
            active_kernel_id: active_kernel_id.clone(),
            ..Default::default()
        };

        let (snapshot_tx, snapshot_rx) = watch::channel(snapshot.clone());
        let (events, _) = broadcast::channel(64);
        let (telemetry_tx, _) = broadcast::channel(256);
        let (ai_report_tx, _) = broadcast::channel(16);
        let (eval_state_tx, _) = broadcast::channel(32);

        Ok(Self {
            op_lock: Arc::new(Mutex::new(())),
            data: Arc::new(RwLock::new(OrchestratorData {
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
                eval_running: false,
                last_eval_error: None,
                scoring_policy,
                eval_history,
                consecutive_guard_breaches: 0,
                last_guard_action_at: None,
                last_guard_event,
                service_detail_cache: HashMap::new(),
                local_cache: LocalTelemetryCache::default(),
            })),
            snapshot_tx,
            snapshot_rx,
            events,
            telemetry_tx,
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
            report: data.cached_ai_report.clone(),
            last_error: data.last_eval_error.clone(),
        }
    }

    pub fn subscribe_snapshots(&self) -> broadcast::Receiver<RuntimeSnapshot> {
        self.events.subscribe()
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

    /// Wait-free O(1) snapshot read (never blocked by kernel startup or networksetup).
    pub async fn get_snapshot(&self) -> RuntimeSnapshot {
        // Also perform a quick non-blocking try_write check only if kernel is active
        let maybe_crashed = {
            if let Ok(mut guard) = self.data.try_write() {
                if let Some(ref mut proc_handle) = guard.active_kernel {
                    proc_handle.try_wait_exit().ok().flatten()
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(status) = maybe_crashed {
            self.handle_unexpected_kernel_exit(status, false).await;
        }

        self.snapshot_rx.borrow().clone()
    }

    pub async fn data_dir(&self) -> PathBuf {
        self.data.read().await.paths.root.clone()
    }

    pub async fn effective_mixed_port(&self) -> u16 {
        let snap = self.snapshot_rx.borrow().clone();
        if let KernelState::Running { mixed_port, .. } = snap.kernel {
            return mixed_port;
        }
        self.data.read().await.state.settings.mixed_port
    }

    async fn handle_unexpected_kernel_exit(
        &self,
        status: std::process::ExitStatus,
        from_watchdog: bool,
    ) {
        let _op = self.op_lock.lock().await;
        let ledger_path = {
            let mut guard = self.data.write().await;
            let Some(ref proc_handle) = guard.active_kernel else {
                return;
            };
            let tail = proc_handle.recent_logs_text(10);
            for h in guard.telemetry_tasks.drain(..) {
                h.abort();
            }
            if let Some(w) = guard.watchdog_task.take()
                && !from_watchdog
            {
                w.abort();
            }
            guard.active_kernel = None;
            guard.snapshot.kernel = KernelState::Error {
                stage: "kernel_runtime".into(),
                message: format!("sing-box exited unexpectedly ({status}): {tail}"),
            };
            guard.snapshot.kernel_ready = false;
            guard.paths.recovery_ledger.clone()
        };

        if ledger_path.exists()
            && let Ok(Ok(report)) = tokio::task::spawn_blocking(move || {
                SystemProxyController::new(MacOsSystemProxyBackend)
                    .restore_from_ledger(&ledger_path)
            })
            .await
        {
            let mut guard = self.data.write().await;
            guard.snapshot.system_proxy = if report.conflicts.is_empty() {
                SystemProxyState::Disabled
            } else {
                SystemProxyState::Conflict {
                    conflicts: report.conflicts,
                }
            };
            self.publish_locked(&mut guard);
        } else {
            let mut guard = self.data.write().await;
            self.publish_locked(&mut guard);
        }
    }

    fn spawn_kernel_watchdog(&self) -> tokio::task::JoinHandle<()> {
        let orch = self.clone();
        tokio::spawn(async move {
            let start = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
            let mut interval = tokio::time::interval_at(start, std::time::Duration::from_millis(500));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let exited = {
                    if let Ok(mut guard) = orch.data.try_write() {
                        if let Some(ref mut proc_handle) = guard.active_kernel {
                            proc_handle.try_wait_exit().ok().flatten()
                        } else {
                            break;
                        }
                    } else {
                        None
                    }
                };
                if let Some(status) = exited {
                    orch.handle_unexpected_kernel_exit(status, true).await;
                    break;
                }
            }
        })
    }

    /// Background scheduler that periodically refreshes remote subscriptions whose
    /// `update_interval_secs` has elapsed.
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
            if orch.data.read().await.state.settings.auto_eval_interval_mins > 0 {
                let _ = orch.probe_ai_readiness().await;
            }
            loop {
                let interval_mins = orch.data.read().await.state.settings.auto_eval_interval_mins;
                if interval_mins == 0 {
                    // Auto-evaluation paused; wait until settings re-enable it
                    orch.eval_trigger.notified().await;
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    if orch.data.read().await.state.settings.auto_eval_interval_mins > 0 {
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
        let (ledger_path, cores_dir, kernels_empty, kernels_index, tun_stack) = {
            let guard = self.data.read().await;
            (
                guard.paths.recovery_ledger.clone(),
                guard.paths.cores_dir.clone(),
                guard.state.kernels.is_empty(),
                guard.paths.kernels_index.clone(),
                guard.state.settings.tun_stack.clone(),
            )
        };

        let restore_res = if ledger_path.exists() {
            Some(
                tokio::task::spawn_blocking(move || {
                    SystemProxyController::new(MacOsSystemProxyBackend)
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
                cores_dir.join("sing-box"),
                KernelSource::ManagedDownload,
            )];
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
                // Cargo dev: target/debug/nodalroute-desktop -> ../../apps/desktop/src-tauri/resources/cores/sing-box
                candidates.push((
                    "Bundled sing-box",
                    exe_dir.join("../../apps/desktop/src-tauri/resources/cores/sing-box"),
                    KernelSource::Bundled,
                ));
            }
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

            let found = candidates.into_iter().find(|(_, p, _)| p.is_file());
            if let Some((label, path, src)) = found {
                let canon = std::fs::canonicalize(&path).unwrap_or(path);
                let label_owned = label.to_string();
                tokio::task::spawn_blocking(move || {
                    inspect_kernel_binary("core-default", label_owned, &canon, src).ok()
                })
                .await
                .ok()
                .flatten()
            } else {
                None
            }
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

            if let Some(rec) = discovered_kernel {
                guard.state.active_kernel_id = Some(rec.id.clone());
                guard.snapshot.active_kernel_id = Some(rec.id.clone());
                guard.state.kernels.push(rec);
                let _ = vault::save_json_atomic(&kernels_index, &guard.state.kernels);
            }

            if let Some(ts) = tun_status
                && let Some(pid) = ts.running_pid {
                    guard.snapshot.tun = TunState::Active {
                        interface_name: ts
                            .active_utun
                            .into_iter()
                            .next()
                            .unwrap_or_else(|| "utun".to_string()),
                        stack: tun_stack,
                        provider: ts.provider,
                        pid: Some(pid),
                    };
                }

            let auto_profile = if guard.state.settings.auto_start_kernel
                && guard.state.active_kernel_id.is_some()
                && !matches!(guard.snapshot.tun, TunState::Active { .. })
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

    pub async fn update_settings(&self, settings: AppSettings) -> RouteResult<AppSettings> {
        let (interval_changed, bypass_changed) = {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            let iv_changed =
                guard.state.settings.auto_eval_interval_mins != settings.auto_eval_interval_mins;
            let bp_changed =
                guard.state.settings.system_proxy_bypass != settings.system_proxy_bypass;
            vault::save_json_atomic(&guard.paths.settings_file, &settings)?;
            guard.state.settings = settings.clone();
            guard.compile_cache.clear();
            guard.local_cache = LocalTelemetryCache::default();
            (iv_changed, bp_changed)
        };
        if bypass_changed {
            self.reconcile_active_system_proxy_bypass().await;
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
    pub(crate) async fn reconcile_active_system_proxy_bypass(&self) {
        let target = {
            let guard = self.data.read().await;
            match &guard.snapshot.system_proxy {
                SystemProxyState::Active {
                    services,
                    mixed_port,
                    ..
                } => Some((
                    guard.paths.recovery_ledger.clone(),
                    services.clone(),
                    *mixed_port,
                    guard.state.settings.system_proxy_bypass.clone(),
                )),
                _ => None,
            }
        };
        if let Some((ledger_path, services, port, bypass)) = target {
            let _ = tokio::task::spawn_blocking(move || {
                SystemProxyController::new(MacOsSystemProxyBackend)
                    .enable_system_proxy_with_bypass(&ledger_path, &services, port, &bypass)
            })
            .await;
        }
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
        if let Some(prev) = guard.state.active_kernel_id.take() {
            guard.state.previous_kernel_id = Some(prev);
        }
        guard.state.active_kernel_id = Some(record.id.clone());
        guard.snapshot.active_kernel_id = Some(record.id.clone());
        guard.state.kernels.push(record.clone());
        vault::save_json_atomic(&guard.paths.kernels_index, &guard.state.kernels)?;
        self.publish_locked(&mut guard);
        Ok(record)
    }

    pub async fn switch_kernel(&self, kernel_id: &str) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        if !guard.state.kernels.iter().any(|k| k.id == kernel_id) {
            return Err(RouteError::new(
                FailureStage::KernelPreflight,
                format!("Kernel '{kernel_id}' not found"),
            ));
        }
        guard.state.previous_kernel_id = guard.state.active_kernel_id.clone();
        guard.state.active_kernel_id = Some(kernel_id.to_string());
        guard.snapshot.active_kernel_id = Some(kernel_id.to_string());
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
        guard.state.previous_kernel_id = guard.state.active_kernel_id.clone();
        guard.state.active_kernel_id = Some(prev.clone());
        guard.snapshot.active_kernel_id = Some(prev.clone());
        self.publish_locked(&mut guard);
        Ok(prev)
    }

    pub async fn delete_kernel(&self, kernel_id: &str) -> RouteResult<Vec<KernelVersionRecord>> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        guard.state.kernels.retain(|k| k.id != kernel_id);
        if guard.state.active_kernel_id.as_deref() == Some(kernel_id) {
            let next = guard.state.kernels.first().map(|k| k.id.clone());
            guard.state.active_kernel_id = next.clone();
            guard.snapshot.active_kernel_id = next;
        }
        if guard.state.previous_kernel_id.as_deref() == Some(kernel_id) {
            guard.state.previous_kernel_id = None;
        }
        vault::save_json_atomic(&guard.paths.kernels_index, &guard.state.kernels)?;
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
        let _op = self.op_lock.lock().await;
        let (cores_dir, proxy_addr) = {
            let guard = self.data.read().await;
            let proxy = if use_local_proxy && guard.snapshot.kernel_ready {
                match &guard.snapshot.kernel {
                    KernelState::Running { mixed_port, .. } => {
                        Some(format!("127.0.0.1:{mixed_port}"))
                    }
                    _ => None,
                }
            } else {
                None
            };
            (guard.paths.cores_dir.clone(), proxy)
        };

        let record = download_and_install_singbox(&cores_dir, proxy_addr.as_deref()).await?;

        let reload_profile_id = {
            let mut guard = self.data.write().await;
            if let Some(prev) = guard.state.active_kernel_id.clone()
                && prev != record.id
            {
                guard.state.previous_kernel_id = Some(prev);
            }
            if let Some(existing) = guard
                .state
                .kernels
                .iter_mut()
                .find(|k| k.id == record.id || k.sha256 == record.sha256)
            {
                *existing = record.clone();
            } else {
                guard.state.kernels.push(record.clone());
            }
            guard.state.active_kernel_id = Some(record.id.clone());
            guard.snapshot.active_kernel_id = Some(record.id.clone());
            vault::save_json_atomic(&guard.paths.kernels_index, &guard.state.kernels)?;
            self.publish_locked(&mut guard);

            guard
                .active_kernel
                .as_ref()
                .map(|k| k.profile_id.clone())
        };

        drop(_op);
        if let Some(pid) = reload_profile_id {
            let _ = self.start_or_reload_profile(&pid).await;
        }
        Ok(record)
    }

    pub async fn import_profile_text(
        &self,
        name: String,
        raw_content: String,
        remote_url: Option<String>,
    ) -> RouteResult<ProfileMeta> {
        let _op = self.op_lock.lock().await;
        let id = format!("prof-{}", uuid::Uuid::new_v4());
        let source_kind = singbox_compiler::detect_source_kind(&raw_content);

        let (overrides, settings, paths) = {
            let guard = self.data.read().await;
            (
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
            )
        };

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
            update_interval_secs: None,
            subscription_userinfo: None,
            last_updated_at: Some(Utc::now()),
            last_compiled_hash: Some(compilation.sha256.clone()),
            last_known_good_hash: None,
            proxy_count,
            rule_count,
        };

        let mut guard = self.data.write().await;
        guard.state.profiles.push(meta.clone());
        if guard.state.active_profile_id.is_none() {
            guard.state.active_profile_id = Some(id.clone());
            guard.snapshot.active_profile_id = Some(id);
        }
        vault::save_json_atomic(&guard.paths.profiles_index, &guard.state.profiles)?;
        self.publish_locked(&mut guard);
        Ok(meta)
    }

    pub async fn import_profile_url(
        &self,
        name: String,
        url: String,
        use_local_proxy: bool,
    ) -> RouteResult<ProfileMeta> {
        let proxy_addr = {
            let guard = self.data.read().await;
            if use_local_proxy && guard.snapshot.kernel_ready {
                Some(format!("127.0.0.1:{}", guard.state.settings.mixed_port))
            } else {
                None
            }
        };
        let fetched = crate::subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
        let mut meta = self
            .import_profile_text(name, fetched.body, Some(url))
            .await?;

        if let Some(info) = fetched.userinfo {
            let mut guard = self.data.write().await;
            if let Some(p) = guard.state.profiles.iter_mut().find(|p| p.id == meta.id) {
                p.subscription_userinfo = Some(info);
                meta = p.clone();
            }
            vault::save_json_atomic(&guard.paths.profiles_index, &guard.state.profiles)?;
        }
        Ok(meta)
    }

    pub async fn refresh_subscription(
        &self,
        profile_id: &str,
        use_local_proxy: bool,
    ) -> RouteResult<CompilationOutput> {
        let _op = self.op_lock.lock().await;
        let (url, prev_compiled, overrides, settings, paths, kernel_bin, kernel_ready) = {
            let guard = self.data.read().await;
            let url = sync_backup::load_secret(&guard.paths.root, &format!("sub-url-{profile_id}"))?
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::SubscriptionFetch,
                        "Profile has no stored remote subscription URL",
                    )
                })?;
            let prev_compiled = std::fs::read_to_string(guard.paths.profile_compiled_path(profile_id))
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok());
            let kernel_bin = guard
                .state
                .active_kernel_id
                .as_ref()
                .and_then(|id| guard.state.kernels.iter().find(|k| &k.id == id))
                .map(|k| PathBuf::from(&k.path));
            (
                url,
                prev_compiled,
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
                kernel_bin,
                guard.snapshot.kernel_ready,
            )
        };

        let proxy_addr = if use_local_proxy && kernel_ready {
            Some(format!("127.0.0.1:{}", settings.mixed_port))
        } else {
            None
        };

        let fetched = crate::subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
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

        let candidate_path = paths.profile_candidate_path(profile_id);
        vault::write_bytes_atomic(&candidate_path, output.compiled_pretty.as_bytes())?;

        if let Some(bin) = kernel_bin {
            preflight_check_config(&bin, &candidate_path).await?;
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
            if let Some(p) = guard.state.profiles.iter_mut().find(|p| p.id == profile_id) {
                p.source_kind = source_kind;
                p.last_updated_at = Some(Utc::now());
                p.last_compiled_hash = Some(output.sha256.clone());
                if let Some(ui) = fetched.userinfo {
                    p.subscription_userinfo = Some(ui);
                }
                p.proxy_count = proxy_count;
                p.rule_count = output.provenance.len();
            }
            vault::save_json_atomic(&guard.paths.profiles_index, &guard.state.profiles)?;
            guard
                .active_kernel
                .as_ref()
                .is_some_and(|k| k.profile_id == profile_id)
        };

        drop(_op);
        if should_hot_reload {
            let _ = self.start_or_reload_profile(profile_id).await;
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
        let mut updated = None;
        if let Some(p) = guard.state.profiles.iter_mut().find(|p| p.id == profile_id) {
            p.update_interval_secs = interval_secs.filter(|&s| s >= 300);
            updated = Some(p.clone());
        }
        vault::save_json_atomic(&guard.paths.profiles_index, &guard.state.profiles)?;
        updated.ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Profile not found"))
    }

    pub async fn save_override(&self, layer: OverrideLayer) -> RouteResult<Vec<OverrideLayer>> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        if let Some(existing) = guard.state.overrides.iter_mut().find(|o| o.id == layer.id) {
            *existing = layer;
        } else {
            guard.state.overrides.push(layer);
        }
        guard.compile_cache.clear();
        vault::save_json_atomic(&guard.paths.overrides_index, &guard.state.overrides)?;
        Ok(guard.state.overrides.clone())
    }

    pub async fn delete_override(&self, id: &str) -> RouteResult<Vec<OverrideLayer>> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        guard.state.overrides.retain(|o| o.id != id);
        guard.compile_cache.clear();
        vault::save_json_atomic(&guard.paths.overrides_index, &guard.state.overrides)?;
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

        let proxy_addr = {
            let guard = self.data.read().await;
            if use_local_proxy && guard.snapshot.kernel_ready {
                match &guard.snapshot.kernel {
                    KernelState::Running { mixed_port, .. } => {
                        Some(format!("127.0.0.1:{mixed_port}"))
                    }
                    _ => Some(format!("127.0.0.1:{}", guard.state.settings.mixed_port)),
                }
            } else {
                None
            }
        };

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
            + 1;
        let layer = OverrideLayer {
            id: format!("ov-{}", uuid::Uuid::new_v4()),
            name: display_name,
            scope,
            profile_id,
            kind,
            enabled: true,
            order: next_order,
            content: fetched.body,
            remote_url: Some(trimmed_url),
            updated_at: Utc::now(),
        };
        guard.state.overrides.push(layer.clone());
        guard.compile_cache.clear();
        vault::save_json_atomic(&guard.paths.overrides_index, &guard.state.overrides)?;
        Ok(layer)
    }

    /// Re-fetches a remote OverrideLayer from its stored `remote_url`.
    pub async fn refresh_override(
        &self,
        id: &str,
        use_local_proxy: bool,
    ) -> RouteResult<OverrideLayer> {
        let (url, proxy_addr) = {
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
            let proxy = if use_local_proxy && guard.snapshot.kernel_ready {
                match &guard.snapshot.kernel {
                    KernelState::Running { mixed_port, .. } => {
                        Some(format!("127.0.0.1:{mixed_port}"))
                    }
                    _ => Some(format!("127.0.0.1:{}", guard.state.settings.mixed_port)),
                }
            } else {
                None
            };
            (url, proxy)
        };

        let fetched = crate::subscription::fetch_subscription(&url, proxy_addr.as_deref()).await?;
        let detected_kind = detect_override_kind(&url, &fetched.body);

        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        let mut updated = None;
        if let Some(ov) = guard.state.overrides.iter_mut().find(|o| o.id == id) {
            ov.content = fetched.body;
            ov.kind = detected_kind;
            ov.updated_at = Utc::now();
            updated = Some(ov.clone());
        }
        guard.compile_cache.clear();
        vault::save_json_atomic(&guard.paths.overrides_index, &guard.state.overrides)?;
        updated.ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Override not found"))
    }

    /// Memoized preview compilation (>100x faster when switching tabs or running multiple Rule Lab queries).
    pub async fn preview_compile(&self, profile_id: &str) -> RouteResult<CompilationOutput> {
        let arc = self.preview_compile_cached(profile_id).await?;
        Ok((*arc).clone())
    }

    async fn preview_compile_cached(&self, profile_id: &str) -> RouteResult<Arc<CompilationOutput>> {
        let (source_kind, raw, prev_path, overrides, settings) = {
            let guard = self.data.read().await;
            let profile = guard
                .state
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Profile not found"))?;
            let raw = std::fs::read_to_string(guard.paths.profile_raw_path(profile_id)).map_err(
                |e| {
                    RouteError::new(FailureStage::StorageIo, "Failed reading raw profile")
                        .with_detail(e.to_string())
                },
            )?;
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

        let cache_key = compute_compile_cache_key(profile_id, &raw, &overrides, &settings, lkg_stamp);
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

        let arc = Arc::new(compiled);
        let mut guard = self.data.write().await;
        if guard.compile_cache.len() > 16 {
            guard.compile_cache.clear();
        }
        guard.compile_cache.insert(cache_key, Arc::clone(&arc));
        Ok(arc)
    }

    pub async fn get_profile_raw(&self, profile_id: &str) -> RouteResult<String> {
        let guard = self.data.read().await;
        std::fs::read_to_string(guard.paths.profile_raw_path(profile_id)).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed reading profile source")
                .with_detail(e.to_string())
        })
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
            if !guard.state.profiles.iter().any(|p| p.id == profile_id) {
                return Err(RouteError::new(
                    FailureStage::ParseSource,
                    "Profile not found",
                ));
            }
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
        let mut updated_meta = None;
        if let Some(p) = guard.state.profiles.iter_mut().find(|p| p.id == profile_id) {
            p.source_kind = source_kind;
            p.last_updated_at = Some(Utc::now());
            p.last_compiled_hash = Some(compiled.sha256);
            p.proxy_count = proxy_count;
            p.rule_count = compiled.provenance.len();
            updated_meta = Some(p.clone());
        }
        vault::save_json_atomic(&guard.paths.profiles_index, &guard.state.profiles)?;
        updated_meta.ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Profile not found"))
    }

    pub async fn update_profile_info(
        &self,
        profile_id: &str,
        name: String,
        remote_url: Option<String>,
    ) -> RouteResult<ProfileMeta> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        let root = guard.paths.root.clone();

        if let Some(ref url) = remote_url {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                sync_backup::store_secret(&root, &format!("sub-url-{profile_id}"), trimmed)?;
            }
        }

        let mut updated = None;
        if let Some(p) = guard.state.profiles.iter_mut().find(|p| p.id == profile_id) {
            if !name.trim().is_empty() {
                p.name = name.trim().to_string();
            }
            if let Some(ref url) = remote_url {
                let trimmed = url.trim();
                if trimmed.is_empty() {
                    p.has_remote_url = false;
                    p.remote_url_display = None;
                    sync_backup::delete_secret(&root, &format!("sub-url-{profile_id}"));
                } else {
                    p.has_remote_url = true;
                    p.remote_url_display = Some(crate::subscription::mask_url(trimmed));
                }
            }
            updated = Some(p.clone());
        }
        vault::save_json_atomic(&guard.paths.profiles_index, &guard.state.profiles)?;
        updated.ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Profile not found"))
    }

    pub async fn delete_profile(&self, profile_id: &str) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        guard.state.profiles.retain(|p| p.id != profile_id);
        guard.compile_cache.clear();

        let p_dir = guard.paths.profile_dir(profile_id);
        if p_dir.exists() {
            let _ = std::fs::remove_dir_all(&p_dir);
        }
        sync_backup::delete_secret(&guard.paths.root, &format!("sub-url-{profile_id}"));

        if guard.state.active_profile_id.as_deref() == Some(profile_id) {
            let next_id = guard.state.profiles.first().map(|p| p.id.clone());
            guard.state.active_profile_id = next_id.clone();
            guard.snapshot.active_profile_id = next_id;
        }
        vault::save_json_atomic(&guard.paths.profiles_index, &guard.state.profiles)?;
        self.publish_locked(&mut guard);
        Ok(())
    }

    /// Compiles candidate config, runs `sing-box check`, spawns runtime with ephemeral loopback
    /// clash_api + random secret, rolls back on failure, and reconciles active system proxy port.
    pub async fn start_or_reload_profile(&self, profile_id: &str) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;

        let (kernel_rec, source_kind, raw, overrides, settings, paths, current_mode) = {
            let mut guard = self.data.write().await;
            let kernel_rec = guard
                .state
                .active_kernel_id
                .as_ref()
                .and_then(|kid| guard.state.kernels.iter().find(|k| &k.id == kid))
                .cloned()
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::KernelPreflight,
                        "No sing-box kernel configured. Register a sing-box binary path first.",
                    )
                })?;

            let profile = guard
                .state
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .cloned()
                .ok_or_else(|| RouteError::new(FailureStage::ParseSource, "Profile not found"))?;

            let raw = std::fs::read_to_string(guard.paths.profile_raw_path(profile_id)).map_err(
                |e| {
                    RouteError::new(FailureStage::StorageIo, "Failed reading raw profile")
                        .with_detail(e.to_string())
                },
            )?;

            guard.snapshot.kernel = KernelState::Validating {
                profile_id: profile_id.to_string(),
            };
            let current_mode = guard.snapshot.routing_mode;
            self.publish_locked(&mut guard);

            (
                kernel_rec,
                profile.source_kind,
                raw,
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
                current_mode,
            )
        };

        let api_port = allocate_loopback_port()?;
        let api_addr = format!("127.0.0.1:{api_port}");
        let secret = generate_session_secret();
        let active_mixed_port = resolve_adaptive_mixed_port(settings.mixed_port, settings.allow_lan)?;

        let runtime_inj = RuntimeInjection {
            mixed_port: active_mixed_port,
            allow_lan: settings.allow_lan,
            clash_api_addr: api_addr.clone(),
            clash_api_secret: secret.clone(),
            cache_file_path: Some(paths.cache_db.to_string_lossy().to_string()),
            enable_tun: false,
            tun_stack: settings.tun_stack.clone(),
            routing_mode: current_mode,
        };

        let pid_owned = profile_id.to_string();
        let settings_clone = settings.clone();
        let compiled = tokio::task::spawn_blocking(move || {
            singbox_compiler::compile_profile(
                &pid_owned,
                &raw,
                source_kind,
                &overrides,
                &settings_clone,
                Some(&runtime_inj),
                None,
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

        let candidate_path = paths.profile_candidate_path(profile_id);
        vault::write_bytes_atomic(&candidate_path, compiled.compiled_pretty.as_bytes())?;

        let bin_path = PathBuf::from(&kernel_rec.path);
        if let Err(err) = preflight_check_config(&bin_path, &candidate_path).await {
            let mut guard = self.data.write().await;
            guard.snapshot.last_error = Some(err.clone());
            if let Some(ref proc_handle) = guard.active_kernel {
                guard.snapshot.kernel = KernelState::Running {
                    profile_id: proc_handle.profile_id.clone(),
                    kernel_version: proc_handle.kernel_version.clone(),
                    pid: proc_handle.pid().unwrap_or(0),
                    mixed_port: proc_handle.mixed_port,
                    api_addr: proc_handle.api_addr.clone(),
                    started_at: Utc::now(),
                };
            } else {
                guard.snapshot.kernel = KernelState::Error {
                    stage: format!("{:?}", err.stage),
                    message: err.to_string(),
                };
            }
            self.publish_locked(&mut guard);
            return Err(err);
        }

        // Extract and shutdown previous instance outside long read-blocking
        let (prev_lkg_path, prev_profile_id, old_kernel) = {
            let mut guard = self.data.write().await;
            for h in guard.telemetry_tasks.drain(..) {
                h.abort();
            }
            if let Some(w) = guard.watchdog_task.take() {
                w.abort();
            }
            let prev_lkg = guard
                .active_kernel
                .as_ref()
                .map(|k| guard.paths.profile_lkg_path(&k.profile_id));
            let prev_pid = guard.active_kernel.as_ref().map(|k| k.profile_id.clone());
            let old = guard.active_kernel.take();
            guard.snapshot.kernel = KernelState::Starting {
                profile_id: profile_id.to_string(),
            };
            self.publish_locked(&mut guard);
            (prev_lkg, prev_pid, old)
        };

        if let Some(mut old) = old_kernel {
            let _ = old.shutdown().await;
        }

        let runtime_path = paths.profile_runtime_path(profile_id);
        vault::write_bytes_atomic(&runtime_path, compiled.compiled_pretty.as_bytes())?;

        match ManagedKernelProcess::spawn_and_probe(
            profile_id.to_string(),
            bin_path.clone(),
            runtime_path,
            paths.run_dir.clone(),
            api_addr.clone(),
            secret,
            active_mixed_port,
        )
        .await
        {
            Ok(proc_handle) => {
                // Invariant I2: strip one-time clash_api secret before persisting compiled/LKG configs
                let mut sanitized_val = compiled.compiled_json.clone();
                if let Some(clash_api) = sanitized_val.pointer_mut("/experimental/clash_api")
                    && let Some(obj) = clash_api.as_object_mut()
                {
                    obj.remove("secret");
                }
                let sanitized_pretty =
                    serde_json::to_string_pretty(&sanitized_val).unwrap_or_default();
                let _ = vault::write_bytes_atomic(
                    &paths.profile_lkg_path(profile_id),
                    sanitized_pretty.as_bytes(),
                );
                let _ = vault::write_bytes_atomic(
                    &paths.profile_compiled_path(profile_id),
                    sanitized_pretty.as_bytes(),
                );

                // Invariant I4: if system proxy was active on an older port, reconcile to new port
                let active_proxy_services = {
                    let guard = self.data.read().await;
                    match &guard.snapshot.system_proxy {
                        SystemProxyState::Active {
                            services,
                            mixed_port: old_port,
                            ..
                        } if *old_port != active_mixed_port => Some(services.clone()),
                        _ => None,
                    }
                };
                if let Some(services) = active_proxy_services {
                    let ledger_path = paths.recovery_ledger.clone();
                    let bypass = settings.system_proxy_bypass.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        SystemProxyController::new(MacOsSystemProxyBackend)
                            .enable_system_proxy_with_bypass(
                                &ledger_path,
                                &services,
                                active_mixed_port,
                                &bypass,
                            )
                    })
                    .await;
                }

                let ws_tasks = spawn_ws_telemetry(&proc_handle.api_client, self.telemetry_tx.clone());

                let mut guard = self.data.write().await;
                guard.telemetry_tasks = ws_tasks;
                guard.state.active_profile_id = Some(profile_id.to_string());
                guard.snapshot.active_profile_id = Some(profile_id.to_string());
                guard.snapshot.kernel = KernelState::Running {
                    profile_id: profile_id.to_string(),
                    kernel_version: proc_handle.kernel_version.clone(),
                    pid: proc_handle.pid().unwrap_or(0),
                    mixed_port: active_mixed_port,
                    api_addr,
                    started_at: Utc::now(),
                };
                if let SystemProxyState::Active {
                    services,
                    verified_at,
                    ..
                } = &guard.snapshot.system_proxy
                {
                    guard.snapshot.system_proxy = SystemProxyState::Active {
                        services: services.clone(),
                        mixed_port: active_mixed_port,
                        verified_at: *verified_at,
                    };
                }
                if let Some(p) = guard.state.profiles.iter_mut().find(|p| p.id == profile_id) {
                    p.last_known_good_hash = Some(compiled.sha256.clone());
                    let _ = vault::save_json_atomic(&guard.paths.profiles_index, &guard.state.profiles);
                }
                guard.snapshot.kernel_ready = true;
                guard.snapshot.last_error = None;
                guard.active_kernel = Some(proc_handle);
                guard.watchdog_task = Some(self.spawn_kernel_watchdog());
                let snap = self.publish_locked(&mut guard);
                drop(guard);
                self.eval_trigger.notify_one();
                Ok(snap)
            }
            Err(spawn_err) => {
                let mut rolled_back = false;
                if let (Some(lkg_path), Some(prev_id)) = (prev_lkg_path, prev_profile_id)
                    && lkg_path.exists()
                {
                    {
                        let mut guard = self.data.write().await;
                        guard.snapshot.kernel = KernelState::RollingBack {
                            from_profile_id: profile_id.to_string(),
                            reason: spawn_err.to_string(),
                        };
                        self.publish_locked(&mut guard);
                    }
                    if let Ok(raw_lkg) = std::fs::read_to_string(&lkg_path)
                        && let Ok(mut lkg_json) = serde_json::from_str::<Value>(&raw_lkg)
                    {
                        let rb_port = allocate_loopback_port().unwrap_or(api_port);
                        let rb_addr = format!("127.0.0.1:{rb_port}");
                        let rb_secret = generate_session_secret();
                        let rb_mixed_port = resolve_adaptive_mixed_port(
                            settings.mixed_port,
                            settings.allow_lan,
                        )
                        .unwrap_or(settings.mixed_port);

                        // Synchronize mixed inbound listen_port with the adaptive rollback port
                        if let Some(inbounds) =
                            lkg_json.get_mut("inbounds").and_then(|v| v.as_array_mut())
                            && let Some(mixed) = inbounds
                                .iter_mut()
                                .find(|i| i.get("type").and_then(|v| v.as_str()) == Some("mixed"))
                        {
                            mixed["listen_port"] = serde_json::json!(rb_mixed_port);
                        }
                        if let Some(api) = lkg_json
                            .pointer_mut("/experimental/clash_api")
                            .and_then(|v| v.as_object_mut())
                        {
                            api.insert(
                                "external_controller".into(),
                                Value::String(rb_addr.clone()),
                            );
                            api.insert("secret".into(), Value::String(rb_secret.clone()));
                        }
                        let rb_path = paths.profile_runtime_path(&prev_id);
                        if vault::write_bytes_atomic(
                            &rb_path,
                            serde_json::to_string_pretty(&lkg_json)
                                .unwrap_or_default()
                                .as_bytes(),
                        )
                        .is_ok()
                            && let Ok(rb_proc) = ManagedKernelProcess::spawn_and_probe(
                                prev_id.clone(),
                                bin_path,
                                rb_path,
                                paths.run_dir.clone(),
                                rb_addr.clone(),
                                rb_secret,
                                rb_mixed_port,
                            )
                            .await
                        {
                            // Reconcile active system proxy port on rollback too
                            let active_proxy_services = {
                                let guard = self.data.read().await;
                                match &guard.snapshot.system_proxy {
                                    SystemProxyState::Active {
                                        services,
                                        mixed_port: old_port,
                                        ..
                                    } if *old_port != rb_mixed_port => Some(services.clone()),
                                    _ => None,
                                }
                            };
                            if let Some(services) = active_proxy_services {
                                let ledger_path = paths.recovery_ledger.clone();
                                let bypass = settings.system_proxy_bypass.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    SystemProxyController::new(MacOsSystemProxyBackend)
                                        .enable_system_proxy_with_bypass(
                                            &ledger_path,
                                            &services,
                                            rb_mixed_port,
                                            &bypass,
                                        )
                                })
                                .await;
                            }

                            let ws_tasks =
                                spawn_ws_telemetry(&rb_proc.api_client, self.telemetry_tx.clone());

                            let mut guard = self.data.write().await;
                            guard.telemetry_tasks = ws_tasks;
                            guard.state.active_profile_id = Some(prev_id.clone());
                            guard.snapshot.active_profile_id = Some(prev_id.clone());
                            guard.snapshot.kernel = KernelState::Running {
                                profile_id: prev_id,
                                kernel_version: rb_proc.kernel_version.clone(),
                                pid: rb_proc.pid().unwrap_or(0),
                                mixed_port: rb_mixed_port,
                                api_addr: rb_addr,
                                started_at: Utc::now(),
                            };
                            if let SystemProxyState::Active {
                                services,
                                verified_at,
                                ..
                            } = &guard.snapshot.system_proxy
                            {
                                guard.snapshot.system_proxy = SystemProxyState::Active {
                                    services: services.clone(),
                                    mixed_port: rb_mixed_port,
                                    verified_at: *verified_at,
                                };
                            }
                            guard.snapshot.kernel_ready = true;
                            guard.active_kernel = Some(rb_proc);
                            guard.watchdog_task = Some(self.spawn_kernel_watchdog());
                            rolled_back = true;
                        }
                    }
                }

                let mut guard = self.data.write().await;
                if !rolled_back {
                    guard.snapshot.kernel = KernelState::Error {
                        stage: format!("{:?}", spawn_err.stage),
                        message: spawn_err.to_string(),
                    };
                    guard.snapshot.kernel_ready = false;
                }
                let final_err = spawn_err.with_rolled_back(rolled_back);
                guard.snapshot.last_error = Some(final_err.clone());
                self.publish_locked(&mut guard);
                Err(final_err)
            }
        }
    }

    pub async fn restart_kernel(&self) -> RouteResult<RuntimeSnapshot> {
        let pid = {
            let guard = self.data.read().await;
            guard
                .active_kernel
                .as_ref()
                .map(|k| k.profile_id.clone())
                .or_else(|| guard.state.active_profile_id.clone())
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::ParseSource,
                        "No active profile selected to restart kernel",
                    )
                })?
        };
        self.start_or_reload_profile(&pid).await
    }

    pub async fn stop_kernel(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let (should_restore, ledger_path, proc_handle) = {
            let mut guard = self.data.write().await;
            for h in guard.telemetry_tasks.drain(..) {
                h.abort();
            }
            if let Some(w) = guard.watchdog_task.take() {
                w.abort();
            }
            let should_restore =
                matches!(guard.snapshot.system_proxy, SystemProxyState::Active { .. });
            let lp = guard.paths.recovery_ledger.clone();
            let proc_handle = guard.active_kernel.take();
            (should_restore, lp, proc_handle)
        };

        let restore_report = if should_restore {
            tokio::task::spawn_blocking(move || {
                SystemProxyController::new(MacOsSystemProxyBackend)
                    .restore_from_ledger(&ledger_path)
            })
            .await
            .ok()
            .and_then(|r| r.ok())
        } else {
            None
        };

        if let Some(mut handle) = proc_handle {
            handle.shutdown().await?;
        }

        let mut guard = self.data.write().await;
        guard.paths.purge_runtime_configs();
        if let Some(report) = restore_report {
            guard.snapshot.system_proxy = if report.conflicts.is_empty() {
                SystemProxyState::Disabled
            } else {
                SystemProxyState::Conflict {
                    conflicts: report.conflicts,
                }
            };
        }
        guard.snapshot.kernel = KernelState::Stopped;
        guard.snapshot.kernel_ready = false;
        Ok(self.publish_locked(&mut guard))
    }

    /// Graceful application-exit cleanup honoring `AppSettings.auto_restore_on_exit`
    /// and stopping active TUN / user-mode kernel instances.
    pub async fn shutdown_on_exit(&self) {
        let (auto_restore, tun_active) = {
            let guard = self.data.read().await;
            (
                guard.state.settings.auto_restore_on_exit,
                matches!(guard.snapshot.tun, TunState::Active { .. }),
            )
        };
        if auto_restore {
            let _ = self.stop_kernel().await;
        } else {
            let _op = self.op_lock.lock().await;
            let proc_handle = {
                let mut guard = self.data.write().await;
                for h in guard.telemetry_tasks.drain(..) {
                    h.abort();
                }
                if let Some(w) = guard.watchdog_task.take() {
                    w.abort();
                }
                guard.active_kernel.take()
            };
            if let Some(mut h) = proc_handle {
                let _ = h.shutdown().await;
            }
            self.data.read().await.paths.purge_runtime_configs();
        }
        if tun_active {
            let _ = self.disable_tun().await;
        }
    }

    pub async fn enable_system_proxy(&self, services: Vec<String>) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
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
            SystemProxyController::new(MacOsSystemProxyBackend).enable_system_proxy_with_bypass(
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
        let ledger_path = self.data.read().await.paths.recovery_ledger.clone();
        let report = tokio::task::spawn_blocking(move || {
            SystemProxyController::new(MacOsSystemProxyBackend).restore_from_ledger(&ledger_path)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))??;

        let mut guard = self.data.write().await;
        guard.snapshot.system_proxy = if report.conflicts.is_empty() {
            SystemProxyState::Disabled
        } else {
            SystemProxyState::Conflict {
                conflicts: report.conflicts.clone(),
            }
        };
        let snap = self.publish_locked(&mut guard);
        Ok((snap, report))
    }

    pub async fn abandon_system_proxy_conflict(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let ledger_path = self.data.read().await.paths.recovery_ledger.clone();
        tokio::task::spawn_blocking(move || {
            SystemProxyController::new(MacOsSystemProxyBackend).abandon_ledger(&ledger_path)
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
        tokio::task::spawn_blocking(move || {
            let _ = SystemProxyController::new(MacOsSystemProxyBackend).panic_reset(&ledger_path)?;
            let _ = LaunchdTunProvider.stop();
            Ok::<_, RouteError>(())
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))??;

        let mut guard = self.data.write().await;
        guard.snapshot.system_proxy = SystemProxyState::Disabled;
        guard.snapshot.tun = TunState::Disabled;
        guard.snapshot.last_error = None;
        Ok(self.publish_locked(&mut guard))
    }

    pub async fn list_network_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
        tokio::task::spawn_blocking(|| MacOsSystemProxyBackend.list_services())
            .await
            .map_err(|e| RouteError::new(FailureStage::SystemProxyRead, e.to_string()))?
    }

    pub async fn tun_status(&self) -> TunComponentStatus {
        tokio::task::spawn_blocking(|| LaunchdTunProvider.status())
            .await
            .unwrap_or_else(|_| LaunchdTunProvider.status())
    }

    pub async fn enable_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let (profile_id, kernel_rec, raw, source_kind, overrides, settings, paths, old_kernel) = {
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

            let raw = std::fs::read_to_string(guard.paths.profile_raw_path(&profile_id)).map_err(
                |e| {
                    RouteError::new(FailureStage::StorageIo, "Failed reading raw profile")
                        .with_detail(e.to_string())
                },
            )?;
            let source_kind = guard
                .state
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .map(|p| p.source_kind)
                .unwrap_or(SourceKind::ClashYaml);

            // Prevent mixed_port & cache.db contention with user-mode sing-box
            for h in guard.telemetry_tasks.drain(..) {
                h.abort();
            }
            if let Some(w) = guard.watchdog_task.take() {
                w.abort();
            }
            let old_kernel = guard.active_kernel.take();
            if old_kernel.is_some() {
                guard.snapshot.kernel = KernelState::Stopped;
                guard.snapshot.kernel_ready = false;
            }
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
                old_kernel,
            )
        };

        if let Some(mut old) = old_kernel {
            let _ = old.shutdown().await;
        }

        // Verify sing-box binary integrity against registered SHA-256 before passing to root launchd
        let bin_path = PathBuf::from(&kernel_rec.path);
        let expected_sha = kernel_rec.sha256.clone();
        let bin_check = bin_path.clone();
        tokio::task::spawn_blocking(move || {
            let bytes = std::fs::read(&bin_check).map_err(|e| {
                RouteError::new(FailureStage::TunStart, "Failed reading sing-box binary for integrity check")
                    .with_detail(e.to_string())
            })?;
            let actual_sha = hex::encode(Sha256::digest(&bytes));
            if !expected_sha.is_empty() && actual_sha != expected_sha {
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

        let api_port = allocate_loopback_port()?;
        let current_mode = self.data.read().await.snapshot.routing_mode;
        let rt_inj = RuntimeInjection {
            mixed_port: settings.mixed_port,
            allow_lan: settings.allow_lan,
            clash_api_addr: format!("127.0.0.1:{api_port}"),
            clash_api_secret: generate_session_secret(),
            cache_file_path: Some(paths.tun_cache_db().to_string_lossy().to_string()),
            enable_tun: true,
            tun_stack: settings.tun_stack.clone(),
            routing_mode: current_mode,
        };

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

        let tun_cfg_path = paths.run_dir.join(format!("{profile_id}.tun.json"));
        vault::write_bytes_atomic(&tun_cfg_path, compiled.compiled_pretty.as_bytes())?;

        preflight_check_config(&bin_path, &tun_cfg_path).await?;

        let run_dir = paths.run_dir.clone();
        let res = tokio::task::spawn_blocking(move || {
            LaunchdTunProvider.start(&bin_path, &tun_cfg_path, &run_dir)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::TunStart, e.to_string()))?;

        let mut guard = self.data.write().await;
        match res {
            Ok(tun_state) => {
                guard.snapshot.tun = tun_state;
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

    pub async fn disable_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        tokio::task::spawn_blocking(|| LaunchdTunProvider.stop())
            .await
            .map_err(|e| RouteError::new(FailureStage::TunStop, e.to_string()))??;
        let mut guard = self.data.write().await;
        guard.paths.purge_runtime_configs();
        guard.snapshot.tun = TunState::Disabled;
        Ok(self.publish_locked(&mut guard))
    }

    pub async fn uninstall_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        tokio::task::spawn_blocking(|| LaunchdTunProvider.uninstall())
            .await
            .map_err(|e| RouteError::new(FailureStage::TunUninstall, e.to_string()))??;
        let mut guard = self.data.write().await;
        guard.paths.purge_runtime_configs();
        guard.snapshot.tun = TunState::Disabled;
        Ok(self.publish_locked(&mut guard))
    }

    pub async fn get_proxies(&self) -> RouteResult<ProxiesSnapshot> {
        let client = self.active_api_client().await?;
        client.get_proxies().await
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> RouteResult<()> {
        let client = self.active_api_client().await?;
        client.select_proxy(group, node).await?;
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
            let password = sync_backup::load_secret(&guard.paths.root, "webdav-password")?
                .unwrap_or_default();

            let mut profiles_payload = Vec::new();
            for p in &guard.state.profiles {
                let raw = std::fs::read_to_string(guard.paths.profile_raw_path(&p.id))
                    .unwrap_or_default();
                let remote_url =
                    sync_backup::load_secret(&guard.paths.root, &format!("sub-url-{}", p.id))
                        .ok()
                        .flatten();
                profiles_payload.push(serde_json::json!({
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
            let password = sync_backup::load_secret(&guard.paths.root, "webdav-password")?
                .unwrap_or_default();
            (url, username, password)
        };

        let bundle =
            sync_backup::download_webdav_encrypted_backup(&url, &username, &password, passphrase)
                .await?;

        if let Ok(settings) = serde_json::from_value::<AppSettings>(bundle.settings) {
            self.update_settings(settings).await?;
        }

        let mut ov_count = 0usize;
        if let Ok(overrides) = serde_json::from_value::<Vec<OverrideLayer>>(bundle.overrides) {
            for ov in overrides {
                self.save_override(ov).await?;
                ov_count += 1;
            }
        }

        let mut prof_count = 0usize;
        if let Some(arr) = bundle.profiles.as_array() {
            for item in arr {
                let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(raw) = item.get("raw").and_then(|v| v.as_str()) else {
                    continue;
                };
                let remote_url = item
                    .get("remote_url")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if let Ok(meta) = self
                    .import_profile_text(name.to_string(), raw.to_string(), remote_url)
                    .await
                {
                    if let Some(iv) = item.get("update_interval_secs").and_then(|v| v.as_u64()) {
                        let _ = self.set_profile_update_interval(&meta.id, Some(iv)).await;
                    }
                    prof_count += 1;
                }
            }
        }

        Ok((prof_count, ov_count))
    }

    pub async fn set_routing_mode(&self, mode: RoutingMode) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let client_opt = {
            let mut guard = self.data.write().await;
            guard.snapshot.routing_mode = mode;
            guard.active_kernel.as_ref().map(|k| k.api_client.clone())
        };
        if let Some(client) = client_opt {
            client.set_mode(mode).await?;
            // Drop stale keep-alive connections so browsers/apps switch routes immediately
            let _ = client.close_all_connections().await;
        }
        let mut guard = self.data.write().await;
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
            &out.compiled_json,
        ))
    }

    pub async fn simulate_rule_lab(
        &self,
        profile_id: &str,
        input: RuleLabInput,
    ) -> RouteResult<RuleLabTrace> {
        let out = self.preview_compile_cached(profile_id).await?;
        Ok(singbox_compiler::rule_lab::simulate_rule_lab(
            &out.compiled_json,
            &out.provenance,
            &input,
        ))
    }

    pub async fn run_doctor(&self) -> RouteResult<DoctorReport> {
        let snap = self.snapshot_tx.borrow().clone();
        tokio::task::spawn_blocking(move || {
            let live_services = MacOsSystemProxyBackend.list_services().unwrap_or_default();
            macos_net::doctor::run_network_doctor(&snap, &live_services)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyRead, e.to_string()))
    }

    /// Reads the active sing-box `mixed_port` without acquiring `op_lock` (Invariant I4).
    fn active_mixed_port_nonblocking(&self) -> Option<u16> {
        let snap = self.snapshot_tx.borrow();
        match &snap.kernel {
            KernelState::Running { mixed_port, .. } => Some(*mixed_port),
            _ => None,
        }
    }

    pub async fn probe_exit_summary(&self) -> RouteResult<core_model::ExitSummaryReport> {
        let port = self.active_mixed_port_nonblocking();
        net_probe::exit::probe_exit_summary(port).await
    }

    pub async fn verify_rule_lab_live(
        &self,
        target: String,
        port: Option<u16>,
    ) -> RouteResult<core_model::RuleLabLiveProbe> {
        let mixed_port = self.active_mixed_port_nonblocking();
        net_probe::exit::verify_rule_lab_live(&target, port, mixed_port).await
    }

    pub async fn probe_connectivity_matrix(
        &self,
    ) -> RouteResult<core_model::ConnectivityMatrixReport> {
        let port = self.active_mixed_port_nonblocking();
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
        let port = self.active_mixed_port_nonblocking();
        let (root, policy, mode) = {
            let mut guard = self.data.write().await;
            guard.eval_running = true;
            guard.last_eval_error = None;
            let state = Self::build_eval_state_locked(&guard);
            let _ = self.eval_state_tx.send(state);
            (
                guard.paths.root.clone(),
                guard.scoring_policy.policy.clone(),
                guard.state.settings.scoring_profile_mode,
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
        match net_probe::ai::probe_ai_readiness_with_options(port, &keys, &policy, mode).await {
            Ok(mut report) => {
                {
                    let mut guard = self.data.write().await;
                    if let Some(ref prev) = guard.cached_ai_report {
                        let engine =
                            net_probe::scoring::ScoringEngine::with_policy_and_mode(policy, mode);
                        engine.stabilize_same_ip_report(prev, &mut report);
                    }
                    guard.cached_ai_report = Some(report.clone());
                    guard.eval_running = false;
                    guard.last_eval_error = None;
                }
                // Engine v3.0: persist 24h trend sample & execute Smart Guard closed loop
                let _ = self.record_history_and_run_guard(&report).await;
                let eval_state = self.get_eval_state().await;
                let _ = self.eval_state_tx.send(eval_state);
                let _ = self.ai_report_tx.send(report.clone());
                Ok(report)
            }
            Err(err) => {
                let eval_state = {
                    let mut guard = self.data.write().await;
                    guard.eval_running = false;
                    guard.last_eval_error = Some(err.message.clone());
                    Self::build_eval_state_locked(&guard)
                };
                let _ = self.eval_state_tx.send(eval_state);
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
        let reload_pid = {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            if let Some(v) = enable_dns_override {
                guard.state.settings.dns_override.enabled = v;
            }
            if let Some(v) = enable_block_quic {
                guard.state.settings.block_quic = v;
            }
            if let Some(v) = enable_tcp_fast_open {
                guard.state.settings.tcp_fast_open = v;
            }
            if let Some(true) = disable_ipv6 {
                guard.state.settings.enable_ipv6 = false;
            }
            if let Some(rule) = chain_rule {
                // Upsert by landing_tag so binding a residential landing node replaces its previous transit cleanly
                if let Some(existing) = guard
                    .state
                    .settings
                    .chain_proxies
                    .iter_mut()
                    .find(|r| r.landing_tag == rule.landing_tag)
                {
                    *existing = rule;
                } else {
                    guard.state.settings.chain_proxies.push(rule);
                }
            }
            vault::save_json_atomic(&guard.paths.settings_file, &guard.state.settings)?;
            guard.compile_cache.clear();
            guard.active_kernel.as_ref().map(|k| k.profile_id.clone())
        };

        let snap = if let Some(pid) = reload_pid {
            self.start_or_reload_profile(&pid).await?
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
                    let _ = self.select_proxy(&grp.name, &landing).await;
                }
            }
        }
        Ok(snap)
    }

    pub async fn probe_service_statuses(
        &self,
    ) -> RouteResult<core_model::ServiceStatusBoardReport> {
        let port = self.active_mixed_port_nonblocking();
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
        let doctor = self.run_doctor().await?;
        let (snap, compiled_path, raw_logs) = {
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
        let imported = vault::scan_clash_party_directory(Path::new(dir_path))?;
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
                let (is_active, ledger_path) = {
                    let guard = self.data.read().await;
                    (
                        matches!(guard.snapshot.system_proxy, SystemProxyState::Active { .. }),
                        guard.paths.recovery_ledger.clone(),
                    )
                };
                if !is_active {
                    return;
                }
                if let Ok(Ok(Some(conflicts))) = tokio::task::spawn_blocking(move || {
                    let Some(ledger) = macos_net::ledger::load_ledger(&ledger_path)? else {
                        return Ok::<_, RouteError>(None);
                    };
                    let live = MacOsSystemProxyBackend.list_services()?;
                    let plan = macos_net::ledger::compute_recovery_plan(&ledger, &live);
                    if plan.conflicts.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(plan.conflicts))
                    }
                })
                .await
                {
                    let mut guard = self.data.write().await;
                    guard.snapshot.system_proxy = SystemProxyState::Conflict { conflicts };
                    self.publish_locked(&mut guard);
                }
            }
            NetworkChangeEvent::InterfaceOrWifiChanged(_) => {
                let ssid_opt = tokio::task::spawn_blocking(macos_net::doctor::current_wifi_ssid)
                    .await
                    .ok()
                    .flatten();
                if let Some(ssid) = ssid_opt {
                    let actions: Vec<ContextAction> = {
                        let guard = self.data.read().await;
                        guard
                            .state
                            .settings
                            .context_rules
                            .iter()
                            .filter(|r| r.enabled && ssid.contains(&r.ssid_pattern))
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
            .ok_or_else(|| RouteError::new(FailureStage::ApiProbe, "sing-box kernel is not running"))
    }

    fn publish_locked(&self, guard: &mut OrchestratorData) -> RuntimeSnapshot {
        let sys_active = matches!(guard.snapshot.system_proxy, SystemProxyState::Active { .. });
        let tun_active = matches!(guard.snapshot.tun, TunState::Active { .. });
        guard.snapshot.traffic_routed = sys_active || tun_active;
        guard.snapshot.updated_at = Utc::now();
        let snap = guard.snapshot.clone();
        let _ = self.snapshot_tx.send(snap.clone());
        let _ = self.events.send(snap.clone());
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
    let path = url.split('?').next().unwrap_or(url);
    let last = path.rsplit('/').next().unwrap_or("").trim();
    if !last.is_empty() && last.len() <= 64 {
        return last.to_string();
    }
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_else(|| "Remote Override".to_string())
}

fn compute_compile_cache_key(
    profile_id: &str,
    raw: &str,
    overrides: &[OverrideLayer],
    settings: &AppSettings,
    lkg_stamp: (u64, u128),
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(profile_id.as_bytes());
    hasher.update(b"|");
    hasher.update(raw.as_bytes());
    hasher.update(b"|");
    if let Ok(settings_bytes) = serde_json::to_vec(settings) {
        hasher.update(&settings_bytes);
    } else {
        hasher.update(settings.mixed_port.to_le_bytes());
        hasher.update([u8::from(settings.allow_lan)]);
    }
    hasher.update(lkg_stamp.0.to_le_bytes());
    hasher.update(lkg_stamp.1.to_le_bytes());
    for ov in overrides {
        if ov.enabled {
            hasher.update(ov.id.as_bytes());
            hasher.update([match ov.scope {
                core_model::OverrideScope::Global => 0u8,
                core_model::OverrideScope::Profile => 1u8,
            }]);
            if let Some(ref pid) = ov.profile_id {
                hasher.update(pid.as_bytes());
            }
            hasher.update([match ov.kind {
                core_model::OverrideKind::YamlPatch => 0u8,
                core_model::OverrideKind::JsonPatch => 1u8,
                core_model::OverrideKind::JsScript => 2u8,
            }]);
            hasher.update(ov.order.to_le_bytes());
            hasher.update(ov.content.as_bytes());
            hasher.update(b"\x1f");
        }
    }
    hex::encode(hasher.finalize())
}
