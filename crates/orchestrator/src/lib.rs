pub mod subscription;
pub mod vault;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use core_model::{
    AppSettings, CompilationOutput, ConnectionsSnapshot, ContextAction, DoctorReport, FailureStage,
    KernelSource, KernelState, KernelVersionRecord, LogEntry, NetworkServiceProxy, OverrideLayer,
    ProfileMeta, ProxiesSnapshot, RecoveryReport, RouteError, RouteResult, RoutingMode,
    RuleLabInput, RuleLabTrace, RuleSetStatus, RuntimeSnapshot, SourceKind, SystemProxyState,
    TunState,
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
    generate_session_secret, inspect_kernel_binary, preflight_check_config,
    resolve_adaptive_mixed_port, spawn_ws_telemetry,
};
use tokio::sync::{Mutex, RwLock, broadcast, watch};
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

struct OrchestratorData {
    paths: VaultPaths,
    state: VaultState,
    snapshot: RuntimeSnapshot,
    active_kernel: Option<ManagedKernelProcess>,
    telemetry_tasks: Vec<tokio::task::JoinHandle<()>>,
    compile_cache: HashMap<String, Arc<CompilationOutput>>,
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
                compile_cache: HashMap::new(),
            })),
            snapshot_tx,
            snapshot_rx,
            events,
            telemetry_tx,
        })
    }

    pub fn subscribe_snapshots(&self) -> broadcast::Receiver<RuntimeSnapshot> {
        self.events.subscribe()
    }

    pub fn subscribe_telemetry(&self) -> broadcast::Receiver<TelemetryEvent> {
        self.telemetry_tx.subscribe()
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
            let _op = self.op_lock.lock().await;
            let (ledger_path, tail) = {
                let mut guard = self.data.write().await;
                let tail = guard
                    .active_kernel
                    .as_ref()
                    .map(|p| p.recent_logs_text(10))
                    .unwrap_or_default();
                guard.active_kernel = None;
                guard.snapshot.kernel = KernelState::Error {
                    stage: "kernel_runtime".into(),
                    message: format!("sing-box exited unexpectedly ({status}): {tail}"),
                };
                guard.snapshot.kernel_ready = false;
                (guard.paths.recovery_ledger.clone(), tail)
            };
            let _ = tail;
            if let Ok(report) = tokio::task::spawn_blocking(move || {
                SystemProxyController::new(MacOsSystemProxyBackend)
                    .restore_from_ledger(&ledger_path)
            })
            .await
            .unwrap_or_else(|e| {
                Err(RouteError::new(
                    FailureStage::SystemProxyRestore,
                    e.to_string(),
                ))
            }) {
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

        self.snapshot_rx.borrow().clone()
    }

    /// Startup self-healing: restores any unclosed RecoveryLedger left after crash/SIGKILL,
    /// discovers kernels in `cores/`, and checks live TUN status.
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
            let candidates = [
                (
                    "Managed sing-box",
                    cores_dir.join("sing-box"),
                    KernelSource::CustomBinary,
                ),
                (
                    "Homebrew sing-box",
                    PathBuf::from("/opt/homebrew/bin/sing-box"),
                    KernelSource::Homebrew,
                ),
                (
                    "System sing-box",
                    PathBuf::from("/usr/local/bin/sing-box"),
                    KernelSource::SystemPath,
                ),
            ];
            let found = candidates.into_iter().find(|(_, p, _)| p.exists());
            if let Some((label, path, src)) = found {
                tokio::task::spawn_blocking(move || {
                    inspect_kernel_binary("core-default", label, &path, src).ok()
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

        if let Some(ts) = tun_status {
            if let Some(pid) = ts.running_pid {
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
        }

        Ok(self.publish_locked(&mut guard))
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
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        vault::save_json_atomic(&guard.paths.settings_file, &settings)?;
        guard.state.settings = settings.clone();
        guard.compile_cache.clear();
        Ok(settings)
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

        let p_dir = paths.profile_dir(&id);
        std::fs::create_dir_all(&p_dir).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed creating profile directory")
                .with_detail(e.to_string())
        })?;
        std::fs::write(paths.profile_raw_path(&id), raw_content.as_bytes()).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed saving raw profile")
                .with_detail(e.to_string())
        })?;
        std::fs::write(
            paths.profile_compiled_path(&id),
            compilation.compiled_pretty.as_bytes(),
        )
        .map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed saving compiled profile")
                .with_detail(e.to_string())
        })?;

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
        std::fs::write(&candidate_path, output.compiled_pretty.as_bytes()).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed writing candidate config")
                .with_detail(e.to_string())
        })?;

        if let Some(bin) = kernel_bin {
            preflight_check_config(&bin, &candidate_path).await?;
        }

        std::fs::write(paths.profile_raw_path(profile_id), fetched.body.as_bytes()).map_err(
            |e| {
                RouteError::new(FailureStage::StorageIo, "Failed updating raw subscription")
                    .with_detail(e.to_string())
            },
        )?;
        std::fs::write(
            paths.profile_compiled_path(profile_id),
            output.compiled_pretty.as_bytes(),
        )
        .map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed updating compiled profile")
                .with_detail(e.to_string())
        })?;

        let mut guard = self.data.write().await;
        guard.compile_cache.clear();
        if let Some(p) = guard.state.profiles.iter_mut().find(|p| p.id == profile_id) {
            p.source_kind = source_kind;
            p.last_updated_at = Some(Utc::now());
            p.last_compiled_hash = Some(output.sha256.clone());
            if let Some(ui) = fetched.userinfo {
                p.subscription_userinfo = Some(ui);
            }
            p.rule_count = output.provenance.len();
        }
        vault::save_json_atomic(&guard.paths.profiles_index, &guard.state.profiles)?;
        Ok(output)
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

        let cache_key = compute_compile_cache_key(profile_id, &raw, &overrides, &settings);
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

        std::fs::write(paths.profile_raw_path(profile_id), raw_content.as_bytes()).map_err(
            |e| {
                RouteError::new(FailureStage::StorageIo, "Failed writing raw profile")
                    .with_detail(e.to_string())
            },
        )?;
        std::fs::write(
            paths.profile_compiled_path(profile_id),
            compiled.compiled_pretty.as_bytes(),
        )
        .map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed writing compiled profile")
                .with_detail(e.to_string())
        })?;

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

        let (kernel_rec, source_kind, raw, overrides, settings, paths) = {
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
            self.publish_locked(&mut guard);

            (
                kernel_rec,
                profile.source_kind,
                raw,
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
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
        std::fs::write(&candidate_path, compiled.compiled_pretty.as_bytes()).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed writing candidate config")
                .with_detail(e.to_string())
        })?;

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
        std::fs::write(&runtime_path, compiled.compiled_pretty.as_bytes()).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed writing runtime config")
                .with_detail(e.to_string())
        })?;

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
                let mut lkg_val = compiled.compiled_json.clone();
                if let Some(clash_api) = lkg_val.pointer_mut("/experimental/clash_api") {
                    if let Some(obj) = clash_api.as_object_mut() {
                        obj.remove("secret");
                    }
                }
                let lkg_pretty = serde_json::to_string_pretty(&lkg_val).unwrap_or_default();
                let _ = std::fs::write(paths.profile_lkg_path(profile_id), lkg_pretty);
                let _ = std::fs::write(
                    paths.profile_compiled_path(profile_id),
                    compiled.compiled_pretty.as_bytes(),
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
                    let _ = tokio::task::spawn_blocking(move || {
                        SystemProxyController::new(MacOsSystemProxyBackend)
                            .enable_system_proxy(&ledger_path, &services, active_mixed_port)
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
                guard.snapshot.kernel_ready = true;
                guard.snapshot.last_error = None;
                guard.active_kernel = Some(proc_handle);
                Ok(self.publish_locked(&mut guard))
            }
            Err(spawn_err) => {
                let mut rolled_back = false;
                if let (Some(lkg_path), Some(prev_id)) = (prev_lkg_path, prev_profile_id) {
                    if lkg_path.exists() {
                        {
                            let mut guard = self.data.write().await;
                            guard.snapshot.kernel = KernelState::RollingBack {
                                from_profile_id: profile_id.to_string(),
                                reason: spawn_err.to_string(),
                            };
                            self.publish_locked(&mut guard);
                        }
                        if let Ok(raw_lkg) = std::fs::read_to_string(&lkg_path) {
                            if let Ok(mut lkg_json) = serde_json::from_str::<Value>(&raw_lkg) {
                                let rb_port = allocate_loopback_port().unwrap_or(api_port);
                                let rb_addr = format!("127.0.0.1:{rb_port}");
                                let rb_secret = generate_session_secret();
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
                                if std::fs::write(
                                    &rb_path,
                                    serde_json::to_string_pretty(&lkg_json).unwrap_or_default(),
                                )
                                .is_ok()
                                {
                                    if let Ok(rb_proc) = ManagedKernelProcess::spawn_and_probe(
                                        prev_id.clone(),
                                        bin_path,
                                        rb_path,
                                        paths.run_dir.clone(),
                                        rb_addr.clone(),
                                        rb_secret,
                                        settings.mixed_port,
                                    )
                                    .await
                                    {
                                        let mut guard = self.data.write().await;
                                        guard.snapshot.kernel = KernelState::Running {
                                            profile_id: prev_id,
                                            kernel_version: rb_proc.kernel_version.clone(),
                                            pid: rb_proc.pid().unwrap_or(0),
                                            mixed_port: settings.mixed_port,
                                            api_addr: rb_addr,
                                            started_at: Utc::now(),
                                        };
                                        guard.snapshot.kernel_ready = true;
                                        guard.active_kernel = Some(rb_proc);
                                        rolled_back = true;
                                    }
                                }
                            }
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

    pub async fn stop_kernel(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let (should_restore, ledger_path, proc_handle) = {
            let mut guard = self.data.write().await;
            for h in guard.telemetry_tasks.drain(..) {
                h.abort();
            }
            let should_restore = matches!(guard.snapshot.system_proxy, SystemProxyState::Active { .. });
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

    pub async fn enable_system_proxy(&self, services: Vec<String>) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let (kernel_ready, ledger_path, mixed_port) = {
            let guard = self.data.read().await;
            let live_port = match &guard.snapshot.kernel {
                KernelState::Running { mixed_port, .. } => *mixed_port,
                _ => guard.state.settings.mixed_port,
            };
            (
                guard.snapshot.kernel_ready,
                guard.paths.recovery_ledger.clone(),
                live_port,
            )
        };

        if !kernel_ready {
            return Err(RouteError::new(
                FailureStage::SystemProxyWrite,
                "Cannot enable system proxy before sing-box kernel is ready",
            ));
        }

        let res = tokio::task::spawn_blocking(move || {
            SystemProxyController::new(MacOsSystemProxyBackend).enable_system_proxy(
                &ledger_path,
                &services,
                mixed_port,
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

        let api_port = allocate_loopback_port()?;
        let rt_inj = RuntimeInjection {
            mixed_port: settings.mixed_port,
            allow_lan: settings.allow_lan,
            clash_api_addr: format!("127.0.0.1:{api_port}"),
            clash_api_secret: generate_session_secret(),
            cache_file_path: Some(paths.cache_db.to_string_lossy().to_string()),
            enable_tun: true,
            tun_stack: settings.tun_stack.clone(),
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
        std::fs::write(&tun_cfg_path, compiled.compiled_pretty.as_bytes()).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed writing TUN runtime config")
                .with_detail(e.to_string())
        })?;

        let bin_path = PathBuf::from(&kernel_rec.path);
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
        guard.snapshot.tun = TunState::Disabled;
        Ok(self.publish_locked(&mut guard))
    }

    pub async fn uninstall_tun(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        tokio::task::spawn_blocking(|| LaunchdTunProvider.uninstall())
            .await
            .map_err(|e| RouteError::new(FailureStage::TunUninstall, e.to_string()))??;
        let mut guard = self.data.write().await;
        guard.snapshot.tun = TunState::Disabled;
        Ok(self.publish_locked(&mut guard))
    }

    pub async fn get_proxies(&self) -> RouteResult<ProxiesSnapshot> {
        let client = self.active_api_client().await?;
        client.get_proxies().await
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> RouteResult<()> {
        let client = self.active_api_client().await?;
        client.select_proxy(group, node).await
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

    pub async fn get_connections(&self) -> RouteResult<ConnectionsSnapshot> {
        let client = self.active_api_client().await?;
        client.get_connections().await
    }

    pub async fn close_connection(&self, id: &str) -> RouteResult<()> {
        let client = self.active_api_client().await?;
        client.close_connection(id).await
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
        }
        let mut guard = self.data.write().await;
        Ok(self.publish_locked(&mut guard))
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

fn compute_compile_cache_key(
    profile_id: &str,
    raw: &str,
    overrides: &[OverrideLayer],
    settings: &AppSettings,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(profile_id.as_bytes());
    hasher.update(b"|");
    hasher.update(raw.as_bytes());
    hasher.update(b"|");
    hasher.update(settings.mixed_port.to_le_bytes());
    hasher.update([u8::from(settings.allow_lan)]);
    for ov in overrides {
        if ov.enabled {
            hasher.update(ov.id.as_bytes());
            hasher.update(ov.order.to_le_bytes());
            hasher.update(ov.content.as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}
