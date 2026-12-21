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

pub struct AppUpdateGuard {
    _operation: OwnedMutexGuard<()>,
    app: Orchestrator,
    path: PathBuf,
    session: UpdateSession,
    cancel: watch::Receiver<()>,
}

impl AppUpdateGuard {
    /// Installation failed before handoff. Resume in this process under the same lock.
    pub async fn rollback(self) {
        if let Err(err) = std::fs::remove_file(&self.path) {
            tracing::warn!("Could not clear update session: {err}");
        }
        self.app.resume_update_locked(self.session, self.cancel).await;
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
        self.prepare_update_with(version, |pid| {
            LaunchdTunProvider.stop_owned(pid)?;
            for _ in 0..30 {
                let status = LaunchdTunProvider.status();
                if status.running_pid.is_none() && status.active_utun.is_empty() {
                    return Ok(());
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
    ) -> Option<AppUpdateGuard> {
        let cancel = self.cancel_launch.subscribe();
        let operation = self.op_lock.clone().try_lock_owned().ok()?;
        let (session, path) = {
            let data = self.data.read().await;
            (capture(&data, version)?, data.paths.root.join(FILE))
        };
        if let Err(error) = self.stop_for_update(&session, stop).await {
            let mut data = self.data.write().await;
            data.snapshot.last_error = Some(error);
            self.publish_locked(&mut data);
            return None;
        }
        // Windows NSIS can terminate the process inside install(), so commit first.
        if let Err(error) = vault::save_json_atomic(&path, &session) {
            let restored = self.resume_update_locked(session, cancel).await;
            if restored.last_error.as_ref().is_some_and(launch::port_in_use) {
                // Keep the actionable retry ticket when rollback itself is blocked.
                tracing::warn!("Could not save update session: {error}");
                return None;
            }
            let mut data = self.data.write().await;
            data.snapshot.last_error = Some(error);
            self.publish_locked(&mut data);
            return None;
        }
        Some(AppUpdateGuard {
            _operation: operation,
            app: self.clone(),
            path,
            session,
            cancel,
        })
    }

    async fn stop_for_update(
        &self,
        session: &UpdateSession,
        stop: impl FnOnce(u32) -> RouteResult<()> + Send + 'static,
    ) -> RouteResult<()> {
        let unsafe_route = || {
            RouteError::new(
                FailureStage::SystemProxyRestore,
                "网络接管尚未安全解除，已取消安装",
            )
        };
        if let Some(route) = &session.route {
            // Avoid stopping TUN before discovering a proxy takeover by another app.
            // restore_from_ledger checks ownership again after the authorization prompt.
            if route.tun && !route.service_ids.is_empty() {
                let path = self.data.read().await.paths.recovery_ledger.clone();
                let ledger = macos_net::ledger::load_ledger(&path)?.ok_or_else(unsafe_route)?;
                let backend = self.proxy_backend.clone();
                let live = tokio::task::spawn_blocking(move || backend.list_services())
                    .await
                    .map_err(|_| unsafe_route())??;
                let plan = macos_net::ledger::compute_recovery_plan(&ledger, &live);
                if !plan.conflicts.is_empty() {
                    self.data.write().await.snapshot.system_proxy = SystemProxyState::Conflict {
                        conflicts: plan.conflicts,
                    };
                    return Err(unsafe_route());
                }
            }
            if route.tun {
                // Unlike the Overview toggle, don't start a replacement user-mode core.
                let pid = self
                    .data
                    .read()
                    .await
                    .automatic_tun_stop_pid()
                    .ok_or_else(|| {
                        RouteError::new(
                            FailureStage::TunStop,
                            "无法确认当前 TUN 进程的归属，已取消安装。请检查 TUN 状态。",
                        )
                    })?;
                self.stop_tun_locked(false, move || stop(pid)).await?;
            } else {
                if !route.service_ids.is_empty() {
                    let report = self.restore_proxy_locked().await?;
                    if !report.conflicts.is_empty() || report.remaining_ledger.is_some() {
                        return Err(unsafe_route());
                    }
                }
                self.finish_kernel_stop_locked(Ok(())).await?;
            }
        }
        let data = self.data.read().await;
        if data.active_kernel.is_some()
            || !matches!(
                data.snapshot.kernel,
                KernelState::Stopped | KernelState::Error { .. }
            )
            || !matches!(data.snapshot.tun, TunState::Disabled)
            || !matches!(data.snapshot.system_proxy, SystemProxyState::Disabled)
            || !matches!(data.paths.recovery_ledger.try_exists(), Ok(false))
        {
            return Err(unsafe_route());
        }
        Ok(())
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
