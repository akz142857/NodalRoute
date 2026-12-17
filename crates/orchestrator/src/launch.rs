//! A normal quit records intent separately from the crash recovery ledger.
//! Never persist a Tailscale override, a port, or another app's proxy settings.
use super::*;

#[derive(Serialize, Deserialize)]
pub(super) struct Session {
    pub(super) profile_id: String,
    pub(super) tun: bool,
    pub(super) service_ids: Vec<String>,
}

fn enabled(data: &OrchestratorData) -> bool {
    let settings = &data.state.settings;
    settings.auto_start_kernel && settings.resume_traffic_on_launch
}

pub(super) fn save_session(data: &OrchestratorData) -> RouteResult<()> {
    let path = data.paths.root.join("launch-session.json");
    let snap = &data.snapshot;
    let Some(profile_id) = snap.active_profile_id.clone().filter(|_| enabled(data)) else {
        if let Err(error) = std::fs::remove_file(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(
                RouteError::new(FailureStage::StorageIo, "Failed clearing launch session")
                    .with_detail(error.to_string()),
            );
        }
        return Ok(());
    };
    vault::save_json_atomic(&path, &capture(data, profile_id)?)
}

pub(super) fn capture(data: &OrchestratorData, profile_id: String) -> RouteResult<Session> {
    let snap = &data.snapshot;
    let tun = matches!(snap.tun, TunState::Active { .. })
        && snap.tun_issue.is_none()
        && snap.tun_proxy_ready;
    let mut service_ids = Vec::new();
    if let SystemProxyState::Active {
        services,
        mixed_port,
        ..
    } = &snap.system_proxy
        && data.proxy_port() == Some(*mixed_port)
        && let Some(ledger) = macos_net::ledger::load_ledger(&data.paths.recovery_ledger)?
    {
        for name in services {
            let Some(record) = ledger.services.iter().find(|r| &r.service_name == name) else {
                service_ids.clear();
                break;
            };
            service_ids.push(record.service_id.clone());
        }
    }
    Ok(Session {
        profile_id,
        tun,
        service_ids,
    })
}

pub(super) fn take_session(data: &OrchestratorData) -> Option<Session> {
    let path = data.paths.root.join("launch-session.json");
    let saved = vault::load_json_or_default::<Option<Session>>(&path);
    // Consume even if disabled, invalid, or a previous TUN is still running.
    std::fs::remove_file(path).ok()?;
    saved.ok().flatten().filter(|_| enabled(data))
}

impl Orchestrator {
    pub(super) async fn resume_traffic_locked(&self, session: Session) -> RuntimeSnapshot {
        // Restore the ordinary proxy first. It remains available if the user
        // cancels the administrator prompt or the Tailscale check fails.
        // A skipped system proxy (e.g. switched from Ethernet to Wi-Fi) must
        // not prevent TUN from resuming.
        let mut proxy_error = None;
        if !session.service_ids.is_empty()
            && let Err(error) = self
                .enable_system_proxy_locked(session.service_ids, true)
                .await
        {
            proxy_error = Some(error);
        }
        let mut tun_error = None;
        if session.tun
            && cfg!(target_os = "macos")
            && let Err(error) = self.enable_tun_locked(false).await
        {
            tun_error = Some(error);
        }
        if let Some(error) = tun_error.or(proxy_error) {
            let mut data = self.data.write().await;
            data.snapshot.last_error = Some(error);
            return self.publish_locked(&mut data);
        }
        self.get_snapshot().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use macos_net::sysproxy::SystemProxyBackend;
    use std::sync::Mutex as StdMutex;

    struct StaticBackend(StdMutex<Vec<NetworkServiceProxy>>);

    impl SystemProxyBackend for StaticBackend {
        fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn apply_service_proxy(
            &self,
            _current: Option<&NetworkServiceProxy>,
            _target: &NetworkServiceProxy,
        ) -> RouteResult<()> {
            unreachable!("skipped resume must never write system proxy")
        }
    }

    #[tokio::test]
    async fn only_explicit_opt_in_resumes_a_healthy_tun_once() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let mut data = app.data.write().await;
        data.snapshot.active_profile_id = Some("selected".into());
        data.snapshot.tun = TunState::Active {
            pid: Some(1),
            interface_name: "utun-test".into(),
            provider: "test".into(),
            stack: "mixed".into(),
            mixed_port: Some(7890),
            profile_id: Some("selected".into()),
        };
        data.snapshot.tun_proxy_ready = true;
        data.state.settings.auto_start_kernel = true;
        save_session(&data).unwrap();
        assert!(take_session(&data).is_none());
        data.state.settings.resume_traffic_on_launch = true;
        save_session(&data).unwrap();
        let session = take_session(&data).unwrap();
        assert!(session.tun && session.service_ids.is_empty());
        assert_eq!(session.profile_id, "selected");
        assert!(take_session(&data).is_none());
        data.snapshot.tun_issue = Some(TunIssue::Interface);
        save_session(&data).unwrap();
        assert!(!take_session(&data).unwrap().tun);
        save_session(&data).unwrap();
        data.state.settings.auto_start_kernel = false;
        save_session(&data).unwrap();
        assert!(!data.paths.root.join("launch-session.json").exists());
        assert!(take_session(&data).is_none());
    }

    #[tokio::test]
    async fn skipped_proxy_resume_keeps_system_proxy_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let backend = Arc::new(StaticBackend(StdMutex::new(vec![NetworkServiceProxy {
            service_id: "wifi-1".into(),
            service_name: "Wi-Fi".into(),
            is_active: false,
            ..Default::default()
        }])));
        let res = SystemProxyController::new(backend).resume_system_proxy(
            &paths.recovery_ledger,
            &["wifi-1".into()],
            7891,
            &[],
        );
        assert!(res.is_err());
        {
            let mut guard = app.data.write().await;
            let err = app
                .record_system_proxy_outcome(&mut guard, 7891, true, res)
                .unwrap_err();
            assert!(err.message.contains("未自动接管系统代理"));
        }
        let snap = app.get_snapshot().await;
        assert!(matches!(snap.system_proxy, SystemProxyState::Disabled));
        assert!(
            snap.last_error
                .as_ref()
                .is_some_and(|e| e.message.contains("未自动接管系统代理"))
        );
    }

    #[tokio::test]
    async fn disabling_auto_start_clears_resume_traffic_opt_in() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let mut settings = app.get_settings().await;
        settings.auto_start_kernel = true;
        settings.resume_traffic_on_launch = true;
        let saved = app.update_settings(settings).await.unwrap();
        assert!(saved.auto_start_kernel && saved.resume_traffic_on_launch);

        let mut next = saved;
        next.auto_start_kernel = false;
        let saved = app.update_settings(next).await.unwrap();
        assert!(!saved.auto_start_kernel && !saved.resume_traffic_on_launch);
    }
}
