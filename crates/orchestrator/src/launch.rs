//! A normal quit records intent separately from the crash recovery ledger.
//! Never persist a Tailscale override, a port, or another app's proxy settings.
use super::*;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Session {
    pub(super) profile_id: String,
    pub(super) tun: bool,
    pub(super) service_ids: Vec<String>,
}

fn enabled(data: &OrchestratorData) -> bool {
    let settings = &data.state.settings;
    settings.auto_start_kernel && settings.resume_traffic_on_launch
}

fn desired(data: &OrchestratorData) -> RouteResult<Option<Session>> {
    match data.snapshot.active_profile_id.clone().filter(|_| enabled(data)) {
        Some(profile_id) => capture(data, profile_id).map(Some),
        None => Ok(None),
    }
}

fn write(data: &OrchestratorData, session: Option<&Session>) -> RouteResult<()> {
    let path = data.paths.root.join("launch-session.json");
    let Some(session) = session else {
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
    vault::save_json_atomic(&path, session)
}

pub(super) fn save_session(data: &OrchestratorData) -> RouteResult<()> {
    write(data, desired(data)?.as_ref())
}

/// Keeps launch-session.json in step with what is actually routed, so a kill
/// without graceful shutdown never resumes something the user switched off.
/// Called from every publish; inert until startup consumed last quit's
/// session, while a resume is pending, and after shutdown saved the final one.
pub(super) fn sync_session(data: &mut OrchestratorData) {
    if !data.launch_session_live || data.pending_resume.is_some() {
        return;
    }
    let next = match desired(data) {
        Ok(next) => next,
        Err(error) => {
            tracing::warn!("Could not capture launch session: {error}");
            return;
        }
    };
    if data.launch_session_saved.as_ref() == Some(&next) {
        return;
    }
    match write(data, next.as_ref()) {
        Ok(()) => data.launch_session_saved = Some(next),
        Err(error) => tracing::warn!("Could not save launch session: {error}"),
    }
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

pub(super) fn port_in_use(err: &RouteError) -> bool {
    err.stage == FailureStage::MixedPortInUse
}

/// How long launch waits for a quitting NodalRoute process to free the port.
const PORT_RELEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// How long launch waits for saved network services (e.g. Wi-Fi) to associate after reboot.
const NETWORK_READY_WAIT: std::time::Duration = std::time::Duration::from_secs(6);

impl Orchestrator {
    /// Caller holds op_lock. Returns true once the configured port can be bound.
    pub(super) async fn wait_for_mixed_port(&self) -> bool {
        let (port, lan) = {
            let data = self.data.read().await;
            (data.state.settings.mixed_port, data.state.settings.allow_lan)
        };
        let until = std::time::Instant::now() + PORT_RELEASE_WAIT;
        loop {
            match self.check_or_recover_port(port, lan).await {
                Ok(()) => return true,
                Err(err) if !port_in_use(&err) => return false,
                Err(_) if std::time::Instant::now() >= until => return false,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
            }
        }
    }

    pub(super) async fn resume_after_start(
        &self,
        started: RuntimeSnapshot,
        session: Session,
    ) -> RuntimeSnapshot {
        if matches!(started.system_proxy, SystemProxyState::Disabled) && started.kernel_ready {
            self.resume_traffic_locked(session).await
        } else {
            started
        }
    }

    async fn wait_for_saved_services(&self, service_ids: &[String]) {
        let until = std::time::Instant::now() + NETWORK_READY_WAIT;
        loop {
            let backend = self.proxy_backend.clone();
            let services = tokio::task::spawn_blocking(move || backend.list_services())
                .await
                .ok()
                .and_then(Result::ok);
            let Some(services) = services else {
                return;
            };
            let matched: Vec<_> = services
                .iter()
                .filter(|s| service_ids.contains(&s.service_id))
                .collect();
            // Stop waiting immediately if the saved services no longer exist, already have a
            // third-party proxy configured, or are all active and ready to resume.
            let all_exist = matched.len() == service_ids.len();
            let any_proxy = matched
                .iter()
                .any(|s| s.http_enabled || s.https_enabled || s.socks_enabled || s.pac_enabled);
            let all_active = matched.iter().all(|s| s.is_active);
            if !all_exist || any_proxy || all_active || std::time::Instant::now() >= until {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }

    pub(super) async fn resume_traffic_locked(&self, session: Session) -> RuntimeSnapshot {
        // Restore the ordinary proxy first. It remains available if the user
        // cancels the administrator prompt or the Tailscale check fails.
        // A skipped system proxy (e.g. switched from Ethernet to Wi-Fi) must
        // not prevent TUN from resuming.
        let mut proxy_error = None;
        if !session.service_ids.is_empty() {
            self.wait_for_saved_services(&session.service_ids).await;
            if let Err(error) = self
                .enable_system_proxy_locked(session.service_ids, true)
                .await
            {
                proxy_error = Some(error);
            }
        }
        let mut tun_error = None;
        if session.tun
            && cfg!(target_os = "macos")
            && let Err(error) = self.enable_tun_locked(false).await
        {
            tun_error = Some(error);
        }
        // Persist whatever actually resumed so a subsequent reboot remembers it even if
        // macOS terminates the background app without completing graceful shutdown.
        // Failed/cancelled items remain false so they never boot-loop.
        sync_session(&mut *self.data.write().await);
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
    async fn launch_waits_for_a_quitting_process_to_free_the_port() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        app.data.write().await.state.settings.mixed_port = port;
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(600));
            drop(listener);
        });
        let begun = std::time::Instant::now();
        assert!(app.wait_for_mixed_port().await);
        assert!(begun.elapsed() >= std::time::Duration::from_millis(500));
        release.join().unwrap();
    }

    #[tokio::test]
    async fn fresh_vault_defaults_on_but_legacy_vault_keeps_opt_out() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        assert!(app.is_first_run() && paths.settings_file.exists());
        let s = app.get_settings().await;
        assert!(s.auto_start_kernel && s.resume_traffic_on_launch && s.auto_restore_on_exit);
        let raw = r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#;
        app.import_profile_text("p".into(), raw.into(), None).await.unwrap();
        drop(app);
        assert!(!Orchestrator::open_with_paths(paths.clone()).unwrap().is_first_run());

        // An older vault with profiles but no settings file must not opt in on upgrade.
        std::fs::remove_file(&paths.settings_file).unwrap();
        let legacy = Orchestrator::open_with_paths(paths).unwrap();
        let s = legacy.get_settings().await;
        assert!(!legacy.is_first_run() && !s.auto_start_kernel && !s.resume_traffic_on_launch);
    }

    #[tokio::test]
    async fn only_explicit_opt_in_resumes_a_healthy_tun_once() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let mut data = app.data.write().await;
        data.state.settings.auto_start_kernel = false;
        data.state.settings.resume_traffic_on_launch = false;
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
    async fn publish_keeps_launch_session_in_step_with_routed_state() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let mut data = app.data.write().await;
        let file = data.paths.root.join("launch-session.json");
        data.state.settings.auto_start_kernel = true;
        data.state.settings.resume_traffic_on_launch = true;
        data.snapshot.active_profile_id = Some("selected".into());

        // Inert until startup consumed last quit's session.
        app.publish_locked(&mut data);
        assert!(!file.exists());

        data.launch_session_live = true;
        app.publish_locked(&mut data);
        assert!(file.exists());

        // Stopping the kernel or panic reset (not just the public toggles)
        // clears the session, so a later kill resumes nothing.
        data.snapshot.active_profile_id = None;
        app.publish_locked(&mut data);
        assert!(!file.exists());
        data.snapshot.active_profile_id = Some("selected".into());
        app.publish_locked(&mut data);
        assert!(file.exists());

        // After shutdown saved the final session, exit teardown must not touch it.
        data.launch_session_live = false;
        data.snapshot.active_profile_id = None;
        app.publish_locked(&mut data);
        assert_eq!(take_session(&data).unwrap().profile_id, "selected");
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
        assert!(!app.data.read().await.paths.root.join("launch-session.json").exists());
    }

    #[tokio::test]
    async fn wait_for_saved_services_waits_for_boot_wifi_and_aborts_on_third_party_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let backend = Arc::new(StaticBackend(StdMutex::new(vec![NetworkServiceProxy {
            service_id: "wifi-1".into(),
            service_name: "Wi-Fi".into(),
            is_active: false,
            ..Default::default()
        }])));
        let mut app = Orchestrator::open_with_paths(paths).unwrap();
        app.proxy_backend = backend.clone();

        // Simulate Wi-Fi becoming active 350ms after login launch.
        let b2 = backend.clone();
        let activator = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(350));
            b2.0.lock().unwrap()[0].is_active = true;
        });
        let started = std::time::Instant::now();
        app.wait_for_saved_services(&["wifi-1".into()]).await;
        activator.join().unwrap();
        assert!(started.elapsed() >= std::time::Duration::from_millis(300));
        assert!(started.elapsed() < std::time::Duration::from_secs(3));

        // If a third-party proxy is already configured on an inactive service, bail immediately.
        {
            let mut list = backend.0.lock().unwrap();
            list[0].is_active = false;
            list[0].http_enabled = true;
        }
        let started = std::time::Instant::now();
        app.wait_for_saved_services(&["wifi-1".into()]).await;
        assert!(started.elapsed() < std::time::Duration::from_millis(250));
    }
}
