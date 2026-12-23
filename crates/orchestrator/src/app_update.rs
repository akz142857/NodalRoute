//! A verified installer may stop the route only while holding the mutation lock.
//! The replacement consumes its intent once, independently of normal login settings.
use super::*;
use tokio::sync::OwnedMutexGuard;

const FILE: &str = "update-session.json";

#[derive(Serialize, Deserialize)]
pub(super) struct UpdateSession {
    version: String,
    created: i64,
    kernel_id: Option<String>,
    mode: RoutingMode,
    // None explicitly suppresses auto-start for this restart.
    route: Option<launch::Session>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateBlock {
    Busy,
    Protection,
    Network,
    Storage,
    ProxyRestored,
    ProxyAuth,
    StopRestored,
    TunStop,
    Recovery,
}

pub struct AppUpdateGuard {
    _operation: OwnedMutexGuard<()>,
    app: Orchestrator,
    path: PathBuf,
    session: UpdateSession,
    cancel: watch::Receiver<()>,
}

impl AppUpdateGuard {
    /// The installed version still owns the next launch, even if its first
    /// launch failed. Keep its marker and restore service in this process.
    pub async fn recover_after_restart_failure(self, installed_exe: PathBuf) -> bool {
        let refresh = {
            let data = self.app.data.read().await;
            data.state
                .kernels
                .first()
                .filter(|k| k.source == KernelSource::Bundled)
                .map(|_| (data.paths.cores_dir.clone(), data.state.kernels.clone()))
        };
        // Installation may have replaced sing-box at the same path. Use the
        // normal authenticated discovery path before starting a privileged TUN.
        if let Some((cores, known)) = refresh {
            let discovered = tokio::task::spawn_blocking(move || {
                kernels::discover(&cores, known, Some(&installed_exe))
            })
            .await;
            match discovered {
                Ok(Some(records)) => {
                    let mut data = self.app.data.write().await;
                    if let Err(error) = data.commit_kernels(records) {
                        data.snapshot.last_error = Some(error);
                        self.app.publish_locked(&mut data);
                        return false;
                    }
                }
                Err(_) => return false,
                Ok(None) => {}
            }
        }
        self.app
            .rollback_update_locked(self.session, self.cancel)
            .await
    }

    /// Installation failed before handoff. Resume in this process under the same lock.
    pub async fn rollback(self) -> bool {
        clear_session(&self.path);
        self.app
            .rollback_update_locked(self.session, self.cancel)
            .await
    }
}

fn clear_session(path: &Path) {
    if let Err(err) = std::fs::remove_file(path) {
        tracing::warn!("Could not clear update session: {err}");
    }
}

pub(super) fn take_session(data: &OrchestratorData) -> Option<UpdateSession> {
    let path = data.paths.root.join(FILE);
    let saved = vault::load_json_or_default::<Option<UpdateSession>>(&path);
    std::fs::remove_file(path).ok()?;
    saved.ok().flatten().filter(|s| {
        s.version == env!("CARGO_PKG_VERSION")
            && (0..=1800).contains(&Utc::now().timestamp().saturating_sub(s.created))
    })
}

fn capture(data: &OrchestratorData, version: &str) -> Option<UpdateSession> {
    let snap = &data.snapshot;
    let profile = match (&snap.tun, &snap.kernel, &data.active_kernel) {
        (TunState::Disabled, KernelState::Stopped | KernelState::Error { .. }, None) => None,
        (TunState::Disabled, KernelState::Running { .. }, Some(child)) => Some(&child.profile_id),
        (
            TunState::Active {
                profile_id: Some(id),
                ..
            },
            KernelState::Stopped | KernelState::Error { .. },
            None,
        ) if snap.tun_proxy_ready && snap.tun_issue.is_none() => Some(id),
        _ => return None,
    };
    let route = if let Some(id) = profile {
        if data.profile(id).ok()?.pending_activation || data.state.active_kernel_id.is_none() {
            return None;
        }
        Some(launch::capture(data, id.clone()).ok()?)
    } else {
        None
    };
    match &snap.system_proxy {
        SystemProxyState::Disabled if !data.paths.recovery_ledger.try_exists().ok()? => {}
        SystemProxyState::Active { services, .. }
            if !services.is_empty() && route.as_ref()?.service_ids.len() == services.len() => {}
        _ => return None,
    }
    Some(UpdateSession {
        version: version.into(),
        created: Utc::now().timestamp(),
        kernel_id: data.state.active_kernel_id.clone(),
        mode: snap.routing_mode,
        route,
    })
}

impl Orchestrator {
    pub async fn reserve_app_update(&self, version: &str) -> Option<AppUpdateGuard> {
        self.reserve_app_update_checked(version).await.ok()
    }

    pub async fn reserve_app_update_checked(
        &self,
        version: &str,
    ) -> Result<AppUpdateGuard, UpdateBlock> {
        self.prepare_update_with(version, |pid| {
            let result = LaunchdTunProvider.stop_owned(pid);
            for _ in 0..30 {
                let status = LaunchdTunProvider.status();
                if status.running_pid.is_none() && status.active_utun.is_empty() {
                    // Even if the helper reported an error the daemon may have
                    // exited. Never reconnect system proxies to a dead port.
                    return result.map_err(|err| err.with_code("tun_stopped"));
                }
                if result.is_err() && status.running_pid.is_some() {
                    return result;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(RouteError::new(FailureStage::TunStop, "TUN 尚未完全退出"))
        })
        .await
    }

    pub(super) async fn prepare_update_with(
        &self,
        version: &str,
        stop: impl FnOnce(u32) -> RouteResult<()> + Send + 'static,
    ) -> Result<AppUpdateGuard, UpdateBlock> {
        let cancel = self.cancel_launch.subscribe();
        let operation = self
            .op_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| UpdateBlock::Busy)?;
        let (mut session, path, ledger_path, pid) = {
            let data = self.data.read().await;
            if data.service_routing.kill_switch_active() || data.service_routing.recovery_required {
                return Err(UpdateBlock::Protection);
            }
            let session = capture(&data, version).ok_or(UpdateBlock::Network)?;
            let pid = if session.route.as_ref().is_some_and(|route| route.tun) {
                Some(data.automatic_tun_stop_pid().ok_or(UpdateBlock::Network)?)
            } else {
                None
            };
            (
                session,
                data.paths.root.join(FILE),
                data.paths.recovery_ledger.clone(),
                pid,
            )
        };
        let mut ledger = None;
        if let Some(route) = session.route.as_mut().filter(|r| !r.service_ids.is_empty()) {
            let saved = macos_net::ledger::load_ledger(&ledger_path)
                .map_err(|_| UpdateBlock::Storage)?
                .ok_or(UpdateBlock::Network)?;
            if saved.services.len() != route.service_ids.len()
                || saved
                    .services
                    .iter()
                    .any(|r| !route.service_ids.contains(&r.service_id))
            {
                return Err(UpdateBlock::Network);
            }
            route.released_proxy = Some(macos_net::ledger::proxy_fingerprint(
                saved.services.iter().map(|r| &r.original),
            ));
            ledger = Some(saved);
        }

        // Fail before any system changes if we cannot persist restart intent.
        // NSIS can terminate this process from inside install().
        vault::save_json_atomic(&path, &session).map_err(|_| UpdateBlock::Storage)?;
        if let Some(saved) = ledger
            && let Err(reason) = self.pause_update_proxy(ledger_path, saved).await
        {
            clear_session(&path);
            return Err(reason);
        }

        let stopped = if let Some(pid) = pid {
            self.stop_tun_locked(false, move || stop(pid)).await
        } else if session.route.is_some() {
            self.finish_kernel_stop_locked(Ok(())).await
        } else {
            Ok(self.get_snapshot().await)
        };
        if let Err(error) = stopped {
            clear_session(&path);
            return Err(self.recover_failed_stop(session, cancel, error).await);
        }
        let safe = {
            let data = self.data.read().await;
            data.active_kernel.is_none()
                && matches!(
                    data.snapshot.kernel,
                    KernelState::Stopped | KernelState::Error { .. }
                )
                && matches!(data.snapshot.tun, TunState::Disabled)
                && matches!(data.snapshot.system_proxy, SystemProxyState::Disabled)
                && matches!(data.paths.recovery_ledger.try_exists(), Ok(false))
        };
        if !safe || cancel.has_changed().unwrap_or(true) {
            clear_session(&path);
            return Err(if self.rollback_update_locked(session, cancel).await {
                UpdateBlock::Network
            } else {
                UpdateBlock::Recovery
            });
        }
        Ok(AppUpdateGuard {
            _operation: operation,
            app: self.clone(),
            path,
            session,
            cancel,
        })
    }

    async fn pause_update_proxy(
        &self,
        ledger_path: PathBuf,
        saved: core_model::RecoveryLedger,
    ) -> Result<(), UpdateBlock> {
        let backend = self.proxy_backend.clone();
        let result = tokio::task::spawn_blocking(move || {
            SystemProxyController::new(backend).suspend_for_update(&ledger_path, &saved)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))
        .and_then(|r| r);
        let mut data = self.data.write().await;
        let failure = match result {
            Ok(conflicts) if conflicts.is_empty() => {
                data.snapshot.system_proxy = SystemProxyState::Disabled;
                None
            }
            Ok(conflicts) => {
                data.snapshot.system_proxy = SystemProxyState::Conflict { conflicts };
                Some((
                    UpdateBlock::Network,
                    RouteError::new(
                        FailureStage::SystemProxyRestore,
                        "代理设置已变化，已保留当前设置并取消安装。",
                    ),
                ))
            }
            // Admission errors precede the first write. Keep the working
            // route visible and retryable. Confirmed conflicts are handled above.
            Err(error) if error.code.as_deref() == Some("proxy_preflight") => {
                let reason = if error.stage == FailureStage::StorageIo {
                    UpdateBlock::Storage
                } else {
                    UpdateBlock::Network
                };
                Some((reason, error))
            }
            Err(error) if error.rolled_back && error.stage == FailureStage::SystemProxyAuth => {
                Some((UpdateBlock::ProxyAuth, error))
            }
            Err(error) if error.rolled_back => Some((UpdateBlock::ProxyRestored, error)),
            Err(error) => {
                data.snapshot.system_proxy = SystemProxyState::Error {
                    message: error.message.clone(),
                };
                Some((UpdateBlock::Recovery, error))
            }
        };
        if let Some((reason, error)) = failure {
            data.snapshot.last_error = Some(error);
            self.publish_locked(&mut data);
            return Err(reason);
        }
        self.publish_locked(&mut data);
        Ok(())
    }

    async fn recover_failed_stop(
        &self,
        session: UpdateSession,
        cancel: watch::Receiver<()>,
        error: RouteError,
    ) -> UpdateBlock {
        if let Some(route) = session.route.as_ref().filter(|r| r.tun) {
            if error.code.as_deref() != Some("tun_stopped") {
                // A cancelled prompt leaves the old TUN running. Probe its
                // authenticated inbound before reconnecting the saved services.
                let (reason, error) = if !route.service_ids.is_empty()
                    && let Err(err) = self
                        .enable_system_proxy_locked(
                            route.service_ids.clone(),
                            true,
                            route.released_proxy.clone(),
                        )
                        .await
                {
                    (UpdateBlock::Recovery, err)
                } else {
                    (UpdateBlock::TunStop, error)
                };
                let mut data = self.data.write().await;
                data.snapshot.last_error = Some(error);
                self.publish_locked(&mut data);
                return reason;
            }
            // The helper reported failure after the daemon actually exited.
            let mut data = self.data.write().await;
            data.snapshot.tun = TunState::Disabled;
            data.paths.purge_tun_configs();
            self.publish_locked(&mut data);
        }
        if self.rollback_update_locked(session, cancel).await {
            UpdateBlock::StopRestored
        } else {
            UpdateBlock::Recovery
        }
    }

    async fn rollback_update_locked(
        &self,
        session: UpdateSession,
        cancel: watch::Receiver<()>,
    ) -> bool {
        let expected = session.route.clone();
        let mode = session.mode;
        let snap = self.resume_update_locked(session, cancel).await;
        let Some(route) = expected else { return true };
        let data = self.data.read().await;
        let Some(actual) = capture(&data, "").and_then(|s| s.route) else {
            return false;
        };
        snap.routing_mode == mode
            && route.profile_id == actual.profile_id
            && route.tun == actual.tun
            && route.service_ids.len() == actual.service_ids.len()
            && route
                .service_ids
                .iter()
                .all(|id| actual.service_ids.contains(id))
    }

    pub(super) async fn resume_update_locked(
        &self,
        session: UpdateSession,
        cancel: watch::Receiver<()>,
    ) -> RuntimeSnapshot {
        let Some(route) = session.route else {
            return self.get_snapshot().await;
        };
        {
            let mut data = self.data.write().await;
            if data.state.active_kernel_id != session.kernel_id
                || session.kernel_id.is_none()
                || data.active_kernel.is_some()
                || !matches!(data.snapshot.tun, TunState::Disabled)
                || !matches!(data.snapshot.system_proxy, SystemProxyState::Disabled)
                || !matches!(data.paths.recovery_ledger.try_exists(), Ok(false))
                || !data
                    .profile(&route.profile_id)
                    .is_ok_and(|p| !p.pending_activation)
            {
                if data.snapshot.last_error.is_none() {
                    data.snapshot.last_error = Some(RouteError::new(
                        FailureStage::KernelPreflight,
                        "更新前的网络状态已变化，请检查配置和代理设置",
                    ));
                }
                return self.publish_locked(&mut data);
            }
            data.mode_initialized = true;
            data.snapshot.routing_mode = session.mode;
        }
        let profile_id = route.profile_id.clone();
        self.start_on_launch_locked(&profile_id, Some(route), cancel).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_target_version_can_consume_a_recent_session_once() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let data = app.data.read().await;
        let path = paths.root.join(FILE);
        let mut session = capture(&data, env!("CARGO_PKG_VERSION")).unwrap();
        vault::save_json_atomic(&path, &session).unwrap();
        assert!(take_session(&data).unwrap().route.is_none());
        assert!(take_session(&data).is_none());
        session.created -= 3600;
        vault::save_json_atomic(&path, &session).unwrap();
        assert!(take_session(&data).is_none());
        session.version = "wrong".into();
        session.created = Utc::now().timestamp();
        vault::save_json_atomic(&path, &session).unwrap();
        assert!(take_session(&data).is_none());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn capture_allows_active_tun_after_kernel_error_and_preserves_specific_resume_error() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let profile = app
            .import_profile_text(
                "Test".into(),
                r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#.into(),
                None,
            )
            .await
            .unwrap();
        {
            let mut data = app.data.write().await;
            data.state.profiles[0].pending_activation = false;
            data.state.active_kernel_id = Some("core-bundled".into());
            data.snapshot.kernel = KernelState::Error {
                stage: "kernel_spawn".into(),
                message: "previous user-mode failure".into(),
            };
            data.snapshot.tun = TunState::Active {
                interface_name: "utun9".into(),
                stack: "system".into(),
                provider: "launchd".into(),
                pid: Some(42),
                mixed_port: Some(7890),
                profile_id: Some(profile.id.clone()),
            };
            data.snapshot.tun_proxy_ready = true;
        }
        let session = {
            let data = app.data.read().await;
            capture(&data, env!("CARGO_PKG_VERSION")).unwrap()
        };
        assert!(
            session
                .route
                .as_ref()
                .is_some_and(|r| r.tun && r.profile_id == profile.id)
        );

        {
            let mut data = app.data.write().await;
            data.snapshot.tun = TunState::Disabled;
            data.state.active_kernel_id = None;
            data.snapshot.last_error = Some(RouteError::new(
                FailureStage::KernelPreflight,
                "内置内核缺失或未通过校验，请重新安装应用或选择其他内核",
            ));
        }
        let snap = app.resume_update_locked(session, app.cancel_launch.subscribe()).await;
        assert_eq!(
            snap.last_error.as_ref().map(|e| e.message.as_str()),
            Some("内置内核缺失或未通过校验，请重新安装应用或选择其他内核")
        );
    }
}
