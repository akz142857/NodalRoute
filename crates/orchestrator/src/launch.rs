//! A normal quit records intent separately from the crash recovery ledger.
//! Never persist a Tailscale override, a port, or another app's proxy settings.
use super::*;
use tokio::time::{Duration, Instant};

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Session {
    pub(super) profile_id: String,
    pub(super) tun: bool,
    pub(super) service_ids: Vec<String>,
    // Only an update that released these exact settings may reclaim a prior PAC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) released_proxy: Option<String>,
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
        released_proxy: None,
    })
}

pub(super) fn take_session(data: &OrchestratorData) -> Option<Session> {
    let path = data.paths.root.join("launch-session.json");
    let saved = vault::load_json_or_default::<Option<Session>>(&path);
    // Consume even if disabled, invalid, or a previous TUN is still running.
    std::fs::remove_file(path).ok()?;
    let mut session = saved.ok().flatten().filter(|_| enabled(data))?;
    // A normal launch never has authority to replace a configured proxy.
    session.released_proxy = None;
    Some(session)
}

pub(super) fn port_in_use(err: &RouteError) -> bool {
    err.stage == FailureStage::MixedPortInUse
}

const PORT_RELEASE_WAIT: Duration = Duration::from_secs(10);
// On macOS a stopped root TUN can leave sockets in TIME_WAIT for ~30s.
// A user-mode bind can fail throughout that interval with no listener.
const PORT_DRAIN_WAIT: Duration = Duration::from_secs(45);
/// How long launch waits for saved network services (e.g. Wi-Fi) to associate after reboot.
const NETWORK_READY_WAIT: std::time::Duration = std::time::Duration::from_secs(6);

// After the first ownership-aware preflight, poll by binding only. Never
// repeatedly signal a process, reload a profile or scan the process table.
async fn wait_for_mixed_port(port: u16, lan: bool) -> RouteResult<()> {
    let start = Instant::now();
    let mut draining = false;
    loop {
        let error = match check_mixed_port(port, lan) {
            Err(error) if port_in_use(&error) => error,
            other => return other,
        };
        let elapsed = start.elapsed();
        let can_drain = cfg!(target_os = "macos") && error.port_conflict.as_ref().is_some_and(|c| c.tcp);
        if elapsed >= PORT_DRAIN_WAIT || (elapsed >= PORT_RELEASE_WAIT && !can_drain) {
            return Err(error);
        }
        if !draining && elapsed >= PORT_RELEASE_WAIT {
            let listener = tokio::task::spawn_blocking(move || {
                !local_net::port_owner::listeners(port, true, lan).is_empty()
            });
            if matches!(tokio::time::timeout(Duration::from_secs(2), listener).await, Ok(Ok(true))) {
                return check_mixed_port(port, lan);
            }
            draining = true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// On macOS, stopping a root-owned TUN leaves loopback TCP sockets in TIME_WAIT
/// with no listening process, causing non-root `bind()` to fail with EADDRINUSE.
/// Wait for that drain without blocking when a real listener or UDP owner exists.
pub(super) async fn wait_for_unowned_tcp_drain(port: u16, lan: bool) -> RouteResult<()> {
    wait_for_unowned_tcp_drain_on_wait(port, lan, || async {}).await
}

pub(super) async fn wait_for_unowned_tcp_drain_on_wait<F, Fut>(
    port: u16,
    lan: bool,
    on_wait: F,
) -> RouteResult<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let err = match check_mixed_port(port, lan) {
        Err(error) if port_in_use(&error) => error,
        other => return other,
    };
    if !cfg!(target_os = "macos") || !err.port_conflict.as_ref().is_some_and(|c| c.tcp) {
        return Err(err);
    }
    let has_listener = || async {
        let task = tokio::task::spawn_blocking(move || {
            !local_net::port_owner::listeners(port, true, lan).is_empty()
        });
        matches!(tokio::time::timeout(Duration::from_secs(2), task).await, Ok(Ok(true)))
    };
    if has_listener().await {
        return Err(err);
    }
    on_wait().await;
    let start = Instant::now();
    let mut last_scan = start;
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let error = match check_mixed_port(port, lan) {
            Err(error) if port_in_use(&error) => error,
            other => return other,
        };
        if !error.port_conflict.as_ref().is_some_and(|c| c.tcp) || start.elapsed() >= PORT_DRAIN_WAIT {
            return Err(error);
        }
        if last_scan.elapsed() >= Duration::from_secs(2) {
            last_scan = Instant::now();
            if has_listener().await {
                return Err(error);
            }
        }
    }
}

impl Orchestrator {
    /// Ordinary launch, update handoff and installer rollback share this path.
    /// Only publish a conflict once it requires user intervention. Holding
    /// op_lock keeps the selected profile, kernel and route stable while waiting.
    pub(super) async fn start_on_launch_locked(
        &self,
        profile_id: &str,
        resume: Option<Session>,
        mut cancel: watch::Receiver<()>,
    ) -> RuntimeSnapshot {
        if cancel.has_changed().unwrap_or(true) {
            return self.get_snapshot().await;
        }
        let mut result = self.switch_profile_locked(profile_id, None, None).await;
        if let Err(error) = &result
            && let Some(conflict) = error.port_conflict.as_deref()
        {
            let (port, lan) = (conflict.port, conflict.allow_lan);
            {
                let mut data = self.data.write().await;
                data.snapshot.kernel = KernelState::WaitingForPort { port };
                self.publish_locked(&mut data);
            }
            let ready = tokio::select! {
                biased;
                _ = cancel.changed() => {
                    let mut data = self.data.write().await;
                    data.snapshot.kernel = KernelState::Stopped;
                    return self.publish_locked(&mut data);
                }
                ready = wait_for_mixed_port(port, lan) => ready,
            };
            result = match ready {
                Ok(()) => self.switch_profile_locked(profile_id, None, None).await,
                Err(error) => Err(error),
            };
        }
        let resume = resume.filter(|s| {
            s.profile_id == profile_id && !cancel.has_changed().unwrap_or(true)
        });
        match (result, resume) {
            (Ok(started), Some(session)) => self.resume_after_start(started, session).await,
            (Ok(started), None) => started,
            (Err(mut error), session) => {
                let mut data = self.data.write().await;
                if port_in_use(&error) {
                    data.pending_resume = session;
                }
                self.publish_start_error(&mut data, profile_id, &mut error)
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

    async fn wait_for_saved_services(&self, service_ids: &[String], released_proxy: Option<&str>) {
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
            // A PAC restored by this specific upgrade is expected. Ordinary
            // launches must still stop waiting on any enabled proxy.
            let changed = match released_proxy {
                Some(expected) => {
                    macos_net::ledger::proxy_fingerprint(matched.iter().copied()) != expected
                }
                None => matched
                    .iter()
                    .any(|s| s.http_enabled || s.https_enabled || s.socks_enabled || s.pac_enabled),
            };
            if matched.len() != service_ids.len()
                || changed
                || matched.iter().all(|s| s.is_active)
                || std::time::Instant::now() >= until
            {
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
            self.wait_for_saved_services(&session.service_ids, session.released_proxy.as_deref())
                .await;
            if let Err(error) = self
                .enable_system_proxy_locked(session.service_ids, true, session.released_proxy)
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
        // Outside the ephemeral range, so no parallel process takes the UDP side.
        let first = 10_000 + (std::process::id() % 7_000) as u16;
        let listener = (first..first + 100)
            .find_map(|port| std::net::TcpListener::bind(("127.0.0.1", port)).ok())
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(600));
            drop(listener);
        });
        let begun = std::time::Instant::now();
        wait_for_mixed_port(port, false).await.unwrap();
        assert!(begun.elapsed() >= std::time::Duration::from_millis(500));
        release.join().unwrap();
    }

    // Stays below the ephemeral range, where parallel tests bind sockets. Each
    // caller passes its own base, and the process ID separates parallel runs.
    #[cfg(target_os = "macos")]
    fn bound_without_listener(base: u16) -> (tokio::net::TcpSocket, std::net::UdpSocket, u16) {
        let first = base + (std::process::id() % 7_000) as u16;
        (first..first + 100)
            .find_map(|port| {
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).ok()?;
                socket.bind(([127, 0, 0, 1], port).into()).ok()?;
                Some((socket, udp, port))
            })
            .unwrap()
    }

    // A child process forked by a parallel test briefly holds a copy of every
    // socket. Virtual time could reach the deadline before that child execs.
    // Block the clock until the port is free, for a bounded real time.
    #[cfg(target_os = "macos")]
    fn close_and_await_port(socket: tokio::net::TcpSocket, port: u16) {
        drop(socket);
        for _ in 0..2_000 {
            let probe = tokio::net::TcpSocket::new_v4().unwrap();
            if probe.bind(([127, 0, 0, 1], port).into()).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(start_paused = true)]
    async fn tcp_without_a_listener_can_drain_past_the_normal_deadline() {
        let (socket, udp, port) = bound_without_listener(20_000);
        drop(udp);
        let start = Instant::now();
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(31)).await;
            close_and_await_port(socket, port);
        });
        wait_for_mixed_port(port, false).await.unwrap();
        assert!(start.elapsed() >= Duration::from_secs(31));
        assert!(start.elapsed() < PORT_DRAIN_WAIT);
        release.await.unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(start_paused = true)]
    async fn udp_conflict_after_tcp_drains_does_not_inherit_the_extension() {
        let (socket, _udp, port) = bound_without_listener(40_000);
        let start = Instant::now();
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(15)).await;
            close_and_await_port(socket, port);
        });
        let error = wait_for_mixed_port(port, false).await.unwrap_err();
        assert!(!error.port_conflict.unwrap().tcp);
        // Leave room for a few extra polls, far below the 45 s extension.
        assert!(start.elapsed() < Duration::from_secs(20));
        release.await.unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(start_paused = true)]
    async fn even_an_unidentified_holder_has_a_deadline() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let port = socket.local_addr().unwrap().port();
        let start = Instant::now();
        assert!(wait_for_mixed_port(port, false).await.is_err_and(|e| port_in_use(&e)));
        assert!(start.elapsed() >= PORT_DRAIN_WAIT);
        assert!(start.elapsed() < PORT_DRAIN_WAIT + Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_persistent_listener_stays_owned() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let start = Instant::now();
        let conflict = wait_for_mixed_port(port, false).await.unwrap_err().port_conflict.unwrap();
        assert_eq!(conflict.port, port);
        assert!(conflict.tcp);
        assert!(start.elapsed() < PORT_DRAIN_WAIT);
        drop(listener);
    }

    #[tokio::test(start_paused = true)]
    async fn udp_never_gets_the_tcp_extension() {
        // The UDP deadline assumes TCP is free throughout. Do not reuse a
        // just-closed TCP listener or compete with ephemeral TCP allocation.
        let (port, udp) = (30000..30100)
            .find_map(|port| {
                let addr = ("127.0.0.1", port);
                let udp = std::net::UdpSocket::bind(addr).ok()?;
                std::net::TcpListener::bind(addr).ok()?;
                Some((port, udp))
            })
            .expect("available loopback TCP/UDP pair");
        let start = Instant::now();
        let conflict = wait_for_mixed_port(port, false).await.unwrap_err().port_conflict.unwrap();
        assert_eq!(conflict.port, port);
        assert!(!conflict.tcp);
        // Virtual time packs all polls into a few milliseconds, and macOS may still
        // report the probe's own closed listener once. Allow for one more poll.
        assert!(start.elapsed() >= PORT_RELEASE_WAIT);
        assert!(start.elapsed() < PORT_RELEASE_WAIT + Duration::from_secs(1));
        drop(udp);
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
    async fn update_waits_for_its_own_pac_but_not_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let mut app = Orchestrator::open_with_paths(paths).unwrap();
        let service = NetworkServiceProxy {
            service_id: "wifi".into(),
            service_name: "Wi-Fi".into(),
            pac_enabled: true,
            pac_url: Some("https://expected.test/proxy.pac".into()),
            ..Default::default()
        };
        let fingerprint = macos_net::ledger::proxy_fingerprint(std::iter::once(&service));
        let services = Arc::new(StaticBackend(StdMutex::new(vec![service])));
        app.proxy_backend = services.clone();
        let ids = ["wifi".into()];
        let wait = app.wait_for_saved_services(&ids, Some(&fingerprint));
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut wait)
                .await
                .is_err()
        );
        services.0.lock().unwrap()[0].is_active = true;
        tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .unwrap();
        {
            let mut live = services.0.lock().unwrap();
            live[0].is_active = false;
            live[0].pac_url = Some("https://other.test/proxy.pac".into());
        }
        tokio::time::timeout(
            Duration::from_secs(1),
            app.wait_for_saved_services(&ids, Some(&fingerprint)),
        )
        .await
        .unwrap();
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
        app.wait_for_saved_services(&["wifi-1".into()], None).await;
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
        app.wait_for_saved_services(&["wifi-1".into()], None).await;
        assert!(started.elapsed() < std::time::Duration::from_millis(250));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn unowned_tcp_drain_rejects_real_listener_immediately() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let start = std::time::Instant::now();
        let err = wait_for_unowned_tcp_drain(port, false).await.unwrap_err();
        assert!(port_in_use(&err));
        assert!(start.elapsed() < Duration::from_secs(4));
        drop(listener);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(start_paused = true)]
    async fn unowned_tcp_drain_waits_for_non_listening_socket_release() {
        let (socket, udp, port) = bound_without_listener(25_000);
        drop(udp);
        let start = Instant::now();
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            close_and_await_port(socket, port);
        });
        wait_for_unowned_tcp_drain(port, false).await.unwrap();
        assert!(start.elapsed() >= Duration::from_secs(3));
        assert!(start.elapsed() < PORT_DRAIN_WAIT);
        release.await.unwrap();
    }
}
