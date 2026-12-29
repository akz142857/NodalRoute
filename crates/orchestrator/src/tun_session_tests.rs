use super::*;
use serde_json::json;
use std::sync::Mutex as StdMutex;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[tokio::test]
async fn automatic_shutdown_requires_ownership_of_current_tun() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let app = Orchestrator::open_with_paths(paths).unwrap();
    let mut data = app.data.write().await;
    data.snapshot.tun = TunState::Active {
        interface_name: "utun9".into(),
        stack: "system".into(),
        provider: "launchd-singbox-tun".into(),
        pid: Some(42),
        mixed_port: Some(7890),
        profile_id: Some("profile".into()),
    };
    assert_eq!(data.automatic_tun_stop_pid(), None);
    data.exit.owned_tun_pid = Some(43);
    assert_eq!(data.automatic_tun_stop_pid(), None);
    data.exit.owned_tun_pid = Some(42);
    assert_eq!(data.automatic_tun_stop_pid(), Some(42));
    data.snapshot.tun = TunState::ResidualDetected {
        detail: "replaced".into(),
    };
    assert_eq!(data.automatic_tun_stop_pid(), None);
    app.publish_locked(&mut data);
    assert_eq!(data.exit.owned_tun_pid, None);
}

// The TCP-only allocator is for Clash API. A mixed inbound also needs UDP.
fn available_mixed_port() -> u16 {
    (0..32)
        .map(|_| allocate_loopback_port().unwrap())
        .find(|port| singbox_manager::check_mixed_port(*port, false).is_ok())
        .expect("free TCP and UDP loopback port")
}

#[derive(Default)]
struct Services(StdMutex<NetworkServiceProxy>);

#[tokio::test]
async fn orphan_service_tun_preserves_proxy_lease_and_consumes_resume_requests() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let mut app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    let services = Arc::new(Services(StdMutex::new(NetworkServiceProxy {
        service_id: "test".into(),
        service_name: "Wi-Fi".into(),
        is_active: true,
        ..Default::default()
    })));
    app.proxy_backend = services.clone();
    let profile = app
        .import_profile_text(
            "test".into(),
            json!({"outbounds":[{"type":"direct","tag":"direct"}]}).to_string(),
            None,
        )
        .await
        .unwrap();
    let cfg = paths.run_dir.join(format!("{}.tun.json", profile.id));
    vault::save_json_atomic(
        &cfg,
        &json!({
            "outbounds":[{"type":"http","tag":"__nr_svc_claude_0123456789ab"}]
        }),
    )
    .unwrap();
    assert!(!paths.service_routes_file.exists());
    SystemProxyController::new(services.clone())
        .enable_system_proxy(&paths.recovery_ledger, &["Wi-Fi".into()], 7891)
        .unwrap();
    let lease = std::fs::read(&paths.recovery_ledger).unwrap();
    let proxy = services.0.lock().unwrap().clone();
    let resume = paths.root.join("launch-session.json");
    let update = paths.root.join("update-session.json");
    for (pid, damaged) in [(Some(41), false), (None, false), (Some(41), true)] {
        if damaged {
            // A plain saved document without a verifiable controller does
            // not justify restoring the ledger while policy is unknown.
            vault::save_json_atomic(&cfg, &json!({"route":{"rules":[]}})).unwrap();
            std::fs::write(&paths.service_routes_file, b"{broken").unwrap();
            app = Orchestrator::open_with_paths(paths.clone()).unwrap();
            app.proxy_backend = services.clone();
            app.data.write().await.service_routing.kill_switch_override = Some(true);
        }
        vault::save_json_atomic(&resume, &json!(null)).unwrap();
        vault::save_json_atomic(&update, &json!(null)).unwrap();
        let snap = app
            .initialize_with_tun(move || TunComponentStatus {
                provider: "fixture".into(),
                installed: true,
                plist_path: String::new(),
                running_pid: pid,
                active_utun: vec!["utun-test".into()],
                verified_binary_path: None,
            })
            .await
            .unwrap();
        assert_eq!(*services.0.lock().unwrap(), proxy);
        assert_eq!(std::fs::read(&paths.recovery_ledger).unwrap(), lease);
        assert!(matches!(snap.tun, TunState::ResidualDetected { .. }));
        assert!(app.data.read().await.automatic_tun_stop_pid().is_none());
        assert_eq!(
            snap.last_error.unwrap().code.as_deref(),
            Some("protection_conflict")
        );
        assert!(!resume.exists() && !update.exists());
    }
}

// Exercise the real startup path with a private saved plan, an authenticated
// loopback controller and a fake macOS proxy backend. No launchd or PF writes.
async fn resume_ordinary_tun(tag: &str, broken_store: bool) {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let outbound = json!({"type":"http","tag":tag,"server":"127.0.0.1","server_port":8080});
    let mut doc = json!({"outbounds":[outbound],"route":{"final":tag,"rules":[]}});
    let profile = app
        .import_profile_text("legacy".into(), doc.to_string(), None)
        .await
        .unwrap();
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = mixed.local_addr().unwrap().port();
    let secret = generate_session_secret();
    doc["inbounds"] = json!([{"type":"tun","stack":"mixed"},{"type":"mixed","listen_port":port}]);
    doc["experimental"] = json!({"clash_api":{"external_controller":api.local_addr().unwrap().to_string(),
        "secret":secret,"default_mode":"global"}});
    let policy = app.data.read().await.exit.policy.clone();
    Plan::prepare(&doc, policy, true).install(&mut doc).unwrap();
    vault::save_json_atomic(
        &paths.run_dir.join(format!("{}.tun.json", profile.id)),
        &doc,
    )
    .unwrap();
    let services = Arc::new(Services(StdMutex::new(NetworkServiceProxy {
        service_id: "test".into(),
        service_name: "Wi-Fi".into(),
        is_active: true,
        ..Default::default()
    })));
    SystemProxyController::new(services.clone())
        .enable_system_proxy(&paths.recovery_ledger, &["Wi-Fi".into()], port)
        .unwrap();
    let ledger = std::fs::read(&paths.recovery_ledger).unwrap();
    if broken_store {
        std::fs::write(&paths.service_routes_file, b"{broken").unwrap();
    }
    let mut reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
    reopened.proxy_backend = services.clone();
    reopened
        .data
        .write()
        .await
        .service_routing
        .kill_switch_override = Some(true);
    let probe = tokio::spawn(async move {
        let (mut socket, _) = api.accept().await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") && headers.len() < 8192 {
            headers.push(socket.read_u8().await.unwrap());
        }
        let headers = String::from_utf8(headers).unwrap();
        assert!(headers.starts_with("GET /configs "));
        assert!(headers.contains(&format!("Bearer {secret}")));
        socket.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"mode\":\"global\"}").await.unwrap();
        let (mut socket, _) = mixed.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        socket.write_all(&[5, 0]).await.unwrap();
    });
    let snap = reopened
        .initialize_with_tun(|| TunComponentStatus {
            provider: "fixture".into(),
            installed: true,
            plist_path: String::new(),
            running_pid: Some(41),
            active_utun: vec!["utun-test".into()],
            verified_binary_path: None,
        })
        .await
        .unwrap();
    assert!(
        snap.tun_proxy_ready && snap.traffic_routed,
        "{:?}",
        snap.last_error
    );
    probe.await.unwrap();
    assert!(
        matches!(snap.system_proxy, SystemProxyState::Active { mixed_port, .. } if mixed_port == port)
    );
    assert!(services.0.lock().unwrap().http_enabled);
    assert_eq!(std::fs::read(&paths.recovery_ledger).unwrap(), ledger);
    let data = reopened.data.read().await;
    assert!(data.exit.tun.is_some() && data.exit.tun_client.is_some());
    assert_eq!(data.service_routing.recovery_required, broken_store);
    assert!(data.service_routing.applied_plan.is_none());
    if broken_store {
        assert!(service_routing::ensure_tun_launch_compatible(&data).is_err());
        assert_eq!(
            std::fs::read(&paths.service_routes_file).unwrap(),
            b"{broken"
        );
        #[cfg(target_os = "macos")]
        {
            use tun_provider::protection::{Mode, Options, Policy};
            let links = data.exit.tun.as_ref().unwrap().link_paths.clone();
            drop(data);
            let policy = Policy {
                mode: Mode::Node,
                region: None,
                members: vec![],
                lan_count: 0,
                pause_recovery: false,
                tailscale: false,
            };
            let live = serde_json::from_value(json!({"groups":[],"nodes":{}})).unwrap();
            // Only the service-specific gate is transparent for this verified
            // ordinary session. The independent PF peer check remains mandatory.
            reopened
                .check_service_scope(&policy, &links, &live)
                .await
                .unwrap();
            reopened
                .data
                .write()
                .await
                .service_routing
                .kill_switch_override = Some(false);
            let err = reopened
                .protection_preview(Options::default())
                .await
                .err()
                .unwrap();
            assert_eq!(err.code.as_deref(), Some("protection_conflict"));
            reopened.data.write().await.exit.owned_tun_pid = Some(99);
            assert!(
                reopened
                    .check_service_scope(&policy, &links, &live)
                    .await
                    .is_err()
            );
        }
    }
}

#[tokio::test]
async fn legacy_prefix_resumes_ordinary_tun_and_proxy() {
    resume_ordinary_tun("__nr_svc_legacy", false).await;
}

#[tokio::test]
async fn damaged_service_store_does_not_displace_existing_ordinary_tun() {
    resume_ordinary_tun("ordinary", true).await;
}

// The controller was too slow at launch. Adopt it later with the same checks,
// but never another process that no root-owned PF session attests.
#[tokio::test]
async fn slow_controller_is_adopted_later_only_for_the_same_process() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let mut doc = json!({"outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":8080}],
        "route":{"final":"node","rules":[]}});
    let profile = app
        .import_profile_text("test".into(), doc.to_string(), None)
        .await
        .unwrap();
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = mixed.local_addr().unwrap().port();
    doc["inbounds"] = json!([{"type":"tun","stack":"mixed"},{"type":"mixed","listen_port":port}]);
    doc["experimental"] = json!({"clash_api":{"external_controller":api.local_addr().unwrap().to_string(),
        "secret":generate_session_secret(),"default_mode":"global"}});
    let policy = app.data.read().await.exit.policy.clone();
    Plan::prepare(&doc, policy, true).install(&mut doc).unwrap();
    vault::save_json_atomic(&paths.run_dir.join(format!("{}.tun.json", profile.id)), &doc).unwrap();
    let server = tokio::spawn(async move {
        loop {
            tokio::select! {
                Ok((mut socket, _)) = api.accept() => {
                    let mut headers = Vec::new();
                    while !headers.ends_with(b"\r\n\r\n") && headers.len() < 8192 {
                        let Ok(byte) = socket.read_u8().await else { break };
                        headers.push(byte);
                    }
                    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"mode\":\"global\"}").await;
                }
                Ok((mut socket, _)) = mixed.accept() => {
                    let mut greeting = [0; 3];
                    let _ = socket.read_exact(&mut greeting).await;
                    let _ = socket.write_all(&[5, 0]).await;
                }
            }
        }
    });
    let session = TunState::Active {
        interface_name: "utun-test".into(),
        stack: "mixed".into(),
        provider: "launchd-singbox-tun".into(),
        pid: Some(41),
        mixed_port: Some(port),
        profile_id: Some(profile.id.clone()),
    };
    app.data.write().await.snapshot.tun = session.clone();
    let inspect = |pid| move || TunComponentStatus {
        provider: "fixture".into(),
        installed: true,
        plist_path: String::new(),
        running_pid: Some(pid),
        active_utun: vec!["utun-test".into()],
        verified_binary_path: None,
    };
    assert!(!app.readopt_tun(&session, inspect(42)).await);
    app.data.write().await.exit.tun_unverified = true;
    assert!(!app.readopt_tun(&session, inspect(41)).await);
    {
        let mut data = app.data.write().await;
        assert!(data.exit.tun_client.is_none());
        data.exit.tun_unverified = false;
    }
    assert!(app.readopt_tun(&session, inspect(41)).await);
    {
        let mut data = app.data.write().await;
        assert!(data.exit.tun_client.is_some() && data.exit.tun.is_some());
        assert!(data.snapshot.tun_issue.is_none());
        for task in data.tun_tasks.drain(..) {
            task.abort();
        }
    }
    // Already adopted. A second attempt must not replace the live monitor.
    assert!(!app.readopt_tun(&session, inspect(41)).await);
    server.abort();
}

impl SystemProxyBackend for Services {
    fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
        Ok(vec![self.0.lock().unwrap().clone()])
    }
    fn apply_service_proxy(
        &self,
        _: Option<&NetworkServiceProxy>,
        target: &NetworkServiceProxy,
    ) -> RouteResult<()> {
        *self.0.lock().unwrap() = target.clone();
        Ok(())
    }
}

#[cfg(target_os = "macos")]
async fn mock_tun_handoff(
    paths: &VaultPaths,
    port: u16,
) -> (Orchestrator, Arc<Services>, NetworkServiceProxy) {
    use std::os::unix::fs::PermissionsExt;

    let mut app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let kernel = paths.root.join("mock-sing-box");
    std::fs::write(&kernel, "#!/bin/sh\necho 'sing-box version 1.14.9'\n").unwrap();
    std::fs::set_permissions(&kernel, std::fs::Permissions::from_mode(0o700)).unwrap();
    app.register_kernel(
        "test".into(),
        kernel.to_string_lossy().into_owned(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    let mut settings = app.get_settings().await;
    settings.auto_restore_on_exit = true;
    settings.mixed_port = port;
    settings.allow_lan = false;
    app.update_settings(settings).await.unwrap();
    let raw = json!({"outbounds":[{"type":"direct","tag":"direct"}]});
    let profile = app
        .import_profile_text("test".into(), raw.to_string(), None)
        .await
        .unwrap();
    let original = NetworkServiceProxy {
        service_id: "test".into(),
        service_name: "Wi-Fi".into(),
        is_active: true,
        ..Default::default()
    };
    let services = Arc::new(Services(StdMutex::new(original.clone())));
    app.proxy_backend = services.clone();
    SystemProxyController::new(services.clone())
        .enable_system_proxy(&paths.recovery_ledger, &["Wi-Fi".into()], port)
        .unwrap();
    {
        let mut data = app.data.write().await;
        data.service_routing.kill_switch_override = Some(false);
        data.snapshot.tun = TunState::Active {
            interface_name: "utun99".into(),
            stack: "mixed".into(),
            provider: "test".into(),
            pid: Some(4242),
            mixed_port: Some(port),
            profile_id: Some(profile.id),
        };
        data.tun_allow_lan = Some(false);
        data.exit.owned_tun_pid = Some(4242);
        data.snapshot.system_proxy = SystemProxyState::Active {
            services: vec!["Wi-Fi".into()],
            mixed_port: port,
            verified_at: Utc::now(),
        };
        app.publish_locked(&mut data);
    }
    (app, services, original)
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn tun_handoff_shutdown_cancels_port_wait_and_restores_owned_proxy() {
    struct DenyRestore(Arc<Services>);
    impl SystemProxyBackend for DenyRestore {
        fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
            self.0.list_services()
        }

        fn apply_service_proxy(
            &self,
            _: Option<&NetworkServiceProxy>,
            _: &NetworkServiceProxy,
        ) -> RouteResult<()> {
            Err(RouteError::new(
                FailureStage::SystemProxyRestore,
                "mock failure",
            ))
        }
    }

    for (foreign, fail_restore) in [(false, false), (true, false), (false, true)] {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().into()).unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let port = socket.local_addr().unwrap().port();
        let (mut app, services, mut expected) = mock_tun_handoff(&paths, port).await;
        if fail_restore {
            expected = services.0.lock().unwrap().clone();
            app.proxy_backend = Arc::new(DenyRestore(services.clone()));
        }
        let other = app.clone();
        let stop = tokio::spawn(async move {
            let _op = other.op_lock.lock().await;
            other.stop_tun_locked(true, || Ok(())).await
        });
        timeout(Duration::from_secs(5), async {
            while !matches!(
                app.get_snapshot().await.kernel,
                KernelState::WaitingForPort { .. }
            ) {
                assert!(!stop.is_finished());
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        if foreign {
            expected = services.0.lock().unwrap().clone();
            expected.http_port = Some(port.saturating_sub(1));
            *services.0.lock().unwrap() = expected.clone();
        }
        timeout(Duration::from_secs(4), app.shutdown_on_exit())
            .await
            .unwrap();
        let stop_error = stop.await.unwrap().unwrap_err();
        if fail_restore {
            assert_eq!(stop_error.stage, FailureStage::SystemProxyRestore);
        } else {
            assert_eq!(stop_error.code.as_deref(), Some("launch_cancelled"));
        }
        assert_eq!(*services.0.lock().unwrap(), expected);
        assert_eq!(paths.recovery_ledger.exists(), foreign || fail_restore);
        let snap = app.get_snapshot().await;
        assert!(matches!(snap.tun, TunState::Disabled));
        assert!(matches!(snap.kernel, KernelState::Stopped));
        assert_eq!(
            matches!(snap.system_proxy, SystemProxyState::Conflict { .. }),
            foreign
        );
        assert_eq!(
            matches!(snap.system_proxy, SystemProxyState::Error { .. }),
            fail_restore
        );
        assert!(app.data.read().await.active_kernel.is_none());
        drop(socket);
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn tun_handoff_reload_checks_new_port_and_scope_before_launch() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_port = old.local_addr().unwrap().port();
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut app, services, _) = mock_tun_handoff(&paths, old_port).await;
    let client = ClashApiClient::new(
        &old.local_addr().unwrap().to_string(),
        generate_session_secret(),
    )
    .unwrap();
    app.data.write().await.exit.tun_client = Some(client.clone());
    app.test_tun_launch = Some(Arc::new(|_, _, _| {
        Err(
            RouteError::new(FailureStage::TunStart, "unexpected TUN launch")
                .with_code("authorization_cancelled"),
        )
    }));
    let before = app.get_snapshot().await;
    let ledger = std::fs::read(&paths.recovery_ledger).unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    for (port, lan) in [(busy_port, false), (busy_port, true), (old_port, true)] {
        let mut settings = app.get_settings().await;
        settings.mixed_port = port;
        settings.allow_lan = lan;
        app.update_preferences(settings).await.unwrap();
        let err = app.reload_tun().await.unwrap_err();
        assert_eq!(
            err.stage,
            FailureStage::MixedPortInUse,
            "lan={lan}, {err:?}"
        );
        assert_eq!(err.port_conflict.unwrap().port, port);
        let after = app.get_snapshot().await;
        assert_eq!(after.tun, before.tun);
        assert_eq!(after.system_proxy, before.system_proxy);
        assert_eq!(
            app.data
                .read()
                .await
                .exit
                .tun_client
                .as_ref()
                .unwrap()
                .controller_id(),
            client.controller_id()
        );
        assert_eq!(services.0.lock().unwrap().http_port, Some(old_port));
        assert_eq!(std::fs::read(&paths.recovery_ledger).unwrap(), ledger);
    }
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn normal_quit_resumes_only_the_last_selected_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
    let original = NetworkServiceProxy {
        service_id: "test".into(),
        service_name: "Wi-Fi".into(),
        is_active: true,
        ..Default::default()
    };
    let services = Arc::new(Services(StdMutex::new(original.clone())));
    let open = || {
        let mut app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        app.proxy_backend = services.clone();
        app
    };
    let inspect = || TunComponentStatus {
        provider: "test".into(),
        installed: false,
        plist_path: String::new(),
        running_pid: None,
        active_utun: vec![],
        verified_binary_path: None,
    };
    let app = open();
    app.register_kernel(
        "test".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    let mut settings = app.get_settings().await;
    settings.auto_start_kernel = true;
    settings.resume_traffic_on_launch = true;
    settings.mixed_port = available_mixed_port();
    app.update_settings(settings).await.unwrap();
    let raw = json!({"outbounds":[{"type":"direct","tag":"direct"}]});
    let profile = app
        .import_profile_text("test".into(), raw.to_string(), None)
        .await
        .unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    app.enable_system_proxy(vec!["Wi-Fi".into()]).await.unwrap();
    app.shutdown_on_exit().await;
    assert_eq!(*services.0.lock().unwrap(), original);

    let reopened = open();
    let snap = reopened.initialize_with_tun(inspect).await.unwrap();
    assert!(
        snap.kernel_ready && snap.traffic_routed,
        "{:?}",
        snap.last_error
    );
    let port = reopened.effective_mixed_port().await;
    assert_eq!(services.0.lock().unwrap().http_port, Some(port));
    reopened.disable_system_proxy().await.unwrap();
    reopened.shutdown_on_exit().await;

    let again = open();
    let snap = again.initialize_with_tun(inspect).await.unwrap();
    assert!(snap.kernel_ready && !snap.traffic_routed);
    assert_eq!(*services.0.lock().unwrap(), original);
    again.shutdown_on_exit().await;
}

#[tokio::test]
async fn chain_recovery_preempts_launch_and_update_without_replaying_either() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
    let mut app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let services = Arc::new(Services::default());
    app.proxy_backend = services.clone();
    let raw = json!({"outbounds":[{"type":"direct","tag":"direct"}]}).to_string();
    let first = app
        .import_profile_text("first".into(), raw.clone(), None)
        .await
        .unwrap();
    let owner = app
        .import_profile_text("owner".into(), raw, None)
        .await
        .unwrap();
    {
        let mut data = app.data.write().await;
        data.state.settings.auto_start_kernel = true;
        data.state.settings.resume_traffic_on_launch = true;
        // Make autostart eligible, without installing or launching a real core.
        data.commit_kernels(vec![KernelVersionRecord {
            id: "test".into(),
            name: "test".into(),
            path: paths.root.join("absent").to_string_lossy().into_owned(),
            version: "test".into(),
            sha256: String::new(),
            source: KernelSource::CustomBinary,
            added_at: Utc::now(),
        }])
        .unwrap();
        assert_eq!(
            data.snapshot.active_profile_id.as_deref(),
            Some(first.id.as_str())
        );
        assert!(data.state.active_kernel_id.is_some());
    }
    let session = paths.root.join("launch-session.json");
    let update = paths.root.join("update-session.json");
    vault::save_json_atomic(
        &update,
        &json!({
            "version":env!("CARGO_PKG_VERSION"),"created":Utc::now().timestamp(),
            "kernel_id":"test","mode":"global",
            "route":{"profile_id":first.id,"tun":false,"service_ids":["test"]}
        }),
    )
    .unwrap();
    vault::save_json_atomic(
        &session,
        &json!({
            "profile_id":first.id,"tun":false,"service_ids":["test"]
        }),
    )
    .unwrap();
    vault::save_json_atomic(
        &paths.root.join("chain-recovery.json"),
        &json!({
            "profile":owner.id,"group":"AI","landing":"Exit","before":null,"after":null,
            "previous":"Base","expected":"Exit","version":"interrupted"
        }),
    )
    .unwrap();
    let snap = app
        .initialize_with_tun(|| TunComponentStatus {
            provider: "test".into(),
            installed: false,
            plist_path: String::new(),
            running_pid: None,
            active_utun: vec![],
            verified_binary_path: None,
        })
        .await
        .unwrap();
    assert!(!snap.kernel_ready && !snap.traffic_routed);
    assert_eq!(snap.active_profile_id.as_deref(), Some(owner.id.as_str()));
    assert!(snap.last_error.unwrap().message.contains("链路变更未确认"));
    assert_eq!(snap.routing_mode, RoutingMode::Rule);
    assert!(!session.exists() && !update.exists() && chain::pending(&paths));
    let mode = if snap.routing_mode == RoutingMode::Global {
        RoutingMode::Rule
    } else {
        RoutingMode::Global
    };
    for action in [
        ContextAction::SwitchRoutingMode { mode },
        ContextAction::SwitchProfile {
            profile_id: first.id,
        },
        ContextAction::EnableSystemProxy,
    ] {
        app.apply_wifi_action_with(action, || false).await;
        assert_eq!(app.get_snapshot().await.revision, snap.revision);
    }
    // Corrupt recovery data must also fail closed. A later explicit
    // acknowledgement allows new events, without replaying the old one.
    std::fs::write(paths.root.join("chain-recovery.json"), "{").unwrap();
    app.apply_wifi_action_with(ContextAction::SwitchRoutingMode { mode }, || false)
        .await;
    assert_eq!(app.get_snapshot().await.routing_mode, snap.routing_mode);
    std::fs::write(paths.root.join("chain-recovery.json"), "null").unwrap();
    // Exercise both states without consulting or changing the host PF session.
    app.apply_wifi_action_with(ContextAction::SwitchRoutingMode { mode }, || true)
        .await;
    assert_eq!(app.get_snapshot().await.routing_mode, snap.routing_mode);
    app.apply_wifi_action_with(ContextAction::SwitchRoutingMode { mode }, || false)
        .await;
    assert_eq!(app.get_snapshot().await.routing_mode, mode);
    assert_eq!(*services.0.lock().unwrap(), NetworkServiceProxy::default());
}

#[tokio::test]
async fn update_waits_for_explicit_conflict_resolution_and_preserves_external_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
    let mut app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let original = NetworkServiceProxy {
        service_id: "test".into(),
        service_name: "Wi-Fi".into(),
        is_active: true,
        ..Default::default()
    };
    let services = Arc::new(Services(StdMutex::new(original.clone())));
    app.proxy_backend = services.clone();
    SystemProxyController::new(services.clone())
        .enable_system_proxy(&paths.recovery_ledger, &["Wi-Fi".into()], 7891)
        .unwrap();
    let external = macos_net::sysproxy::build_managed_proxy_target(&original, 7890, &[]);
    *services.0.lock().unwrap() = external.clone();

    let (snap, _) = app.disable_system_proxy().await.unwrap();
    assert!(matches!(snap.system_proxy, SystemProxyState::Conflict { .. }));
    assert!(app.reserve_app_update(env!("CARGO_PKG_VERSION")).await.is_none());
    assert!(paths.recovery_ledger.exists());

    let snap = app.abandon_system_proxy_conflict().await.unwrap();
    assert!(matches!(snap.system_proxy, SystemProxyState::Disabled));
    assert!(!paths.recovery_ledger.exists());
    assert_eq!(*services.0.lock().unwrap(), external);
    assert!(app.reserve_app_update(env!("CARGO_PKG_VERSION")).await.is_some());
}

#[test]
fn saved_api_must_be_private_and_separate_from_mixed() {
    for (addr, accepted) in [
        ("127.0.0.1:2345", true),
        ("localhost:2345", false),
        ("127.0.0.1:0", false),
        ("127.0.0.1:7890", false),
        ("192.0.2.1:2345", false),
    ] {
        let mut doc = json!({"experimental":{"clash_api":{"external_controller":addr,"secret":generate_session_secret()}}});
        assert_eq!(saved_controller(&doc, 7890).is_some(), accepted);
        doc["experimental"]["clash_api"]["secret"] = json!("");
        assert!(saved_controller(&doc, 7890).is_none());
    }
}

// Only the privileged inbound is replaced after real sing-box preflight.
// A loopback direct inbound tagged tun-in feeds TCP DNS through the same rules.
// The original private .tun.json remains untouched for reattachment tests.
struct TestDaemon(std::process::Child);
impl Drop for TestDaemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn start(app: &Orchestrator, dns: bool) -> (RuntimeSnapshot, TestDaemon, u16) {
    start_isolated(app, dns, None).await
}

async fn start_isolated(
    app: &Orchestrator,
    dns: bool,
    service_ports: Option<[u16; 2]>,
) -> (RuntimeSnapshot, TestDaemon, u16) {
    let (tx, rx) = std::sync::mpsc::channel();
    let snap = app
        .enable_tun_with(None, loopback_launch(tx, dns, service_ports))
        .await
        .unwrap();
    assert!(snap.tun_proxy_ready && !snap.kernel_ready && snap.traffic_routed);
    let (daemon, port) = rx.try_recv().unwrap();
    (snap, daemon, port)
}

fn loopback_launch(
    tx: std::sync::mpsc::Sender<(TestDaemon, u16)>,
    dns: bool,
    service_ports: Option<[u16; 2]>,
) -> impl Fn(&Path, &Path, &Path) -> RouteResult<TunState> {
    move |bin, config, run| {
        let mut doc: Value = vault::load_json_or_default(config)?;
        let tun = doc["inbounds"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|v| v["type"] == "tun")
            .unwrap();
        let listen = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listen.local_addr().unwrap().port();
        let (address, destination) = if dns {
            ("127.0.0.1", 53)
        } else {
            ("192.0.2.15", 443)
        };
        *tun = json!({
            "type":"direct", "tag":"tun-in", "network":"tcp",
            "listen":"127.0.0.1", "listen_port":port,
            "override_address":address, "override_port":destination
        });
        // The staged file uses a documentation address to opt into the
        // managed DNS check. Only local UDP fixtures may receive packets.
        if let Some(servers) = doc["dns"]["servers"].as_array_mut() {
            for server in servers {
                if server["server"] == "192.0.2.53" {
                    server["server"] = json!("127.0.0.1");
                }
            }
        }
        if let Some([a, b]) = service_ports {
            // PF planning sees the preflighted public peer fixtures. Only
            // the separate unprivileged child gets loopback sinks.
            for outbound in doc["outbounds"].as_array_mut().unwrap() {
                if outbound.get("server").is_some() {
                    let port = match outbound["server"].as_str().unwrap() {
                        "1.1.1.1" => a,
                        "8.8.8.8" => b,
                        _ => panic!("unexpected dial target"),
                    };
                    outbound["server"] = json!("127.0.0.1");
                    outbound["server_port"] = json!(port);
                }
            }
            doc["dns"] = json!({"servers":[{"type":"hosts","tag":"fixture","predefined":{
                "api.anthropic.com":"1.0.0.1","api.openai.com":"8.8.4.4"}}]});
        }
        let path = run.join("loopback.json");
        vault::save_json_atomic(&path, &doc)?;
        drop(listen);
        let child = std::process::Command::new(bin)
            .args(["run", "-c"])
            .arg(path)
            .current_dir(run)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(tx.send((TestDaemon(child), port)).is_ok());
        Ok(TunState::Active {
            pid: Some(pid),
            interface_name: "utun-test".into(),
            provider: "loopback".into(),
            stack: "mixed".into(),
            mixed_port: None,
            profile_id: None,
        })
    }
}

async fn query_dns(port: u16, id: u8, zone: &[u8; 7]) -> (TcpStream, Vec<u8>) {
    let mut dns = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut query =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05probe\x07invalid\x00\x00\x01\x00\x01"
            .to_vec();
    query[13] = id;
    query[19..26].copy_from_slice(zone);
    dns.write_u16(query.len() as u16).await.unwrap();
    dns.write_all(&query).await.unwrap();
    (dns, query)
}

async fn check_dns(port: u16, local: &UdpSocket, remote: &UdpSocket, expected_local: bool, id: u8, zone: &[u8; 7]) {
    let (mut dns, query) = query_dns(port, id, zone).await;
    let (mut a, mut b) = ([0u8; 1024], [0u8; 1024]);
    let (packet, peer, socket, tag) = tokio::select! {
        Ok((_,peer)) = local.recv_from(&mut a) => (a,peer,local,41),
        Ok((_,peer)) = remote.recv_from(&mut b) => (b,peer,remote,42),
    };
    assert_eq!(tag, if expected_local { 41 } else { 42 });
    let mut reply = query;
    reply[..2].copy_from_slice(&packet[..2]);
    reply[2..4].copy_from_slice(&[0x81, 0x80]);
    reply[7] = 1;
    reply.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00");
    reply.push(tag);
    socket.send_to(&reply, peer).await.unwrap();
    let mut answer = vec![0; dns.read_u16().await.unwrap() as usize];
    dns.read_exact(&mut answer).await.unwrap();
    assert!(answer.ends_with(&[127, 0, 0, tag]));
}

async fn check_route(
    app: &Orchestrator,
    sinks: &[TcpListener; 3],
    from_tun: Option<u16>,
    expected: usize,
) {
    let port = from_tun.unwrap_or(app.effective_mixed_port().await);
    let mut req = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    if from_tun.is_none() {
        req.write_all(b"CONNECT 192.0.2.15:443 HTTP/1.1\r\nHost: 192.0.2.15:443\r\n\r\n")
            .await
            .unwrap();
    } else {
        req.write_all(b"test").await.unwrap();
    }
    let (observed, mut sink) = tokio::select! {
        Ok((s,_)) = sinks[0].accept() => (0,s),
        Ok((s,_)) = sinks[1].accept() => (1,s),
        Ok((s,_)) = sinks[2].accept() => (2,s),
    };
    assert_eq!(observed, expected);
    sink.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
    assert!(app.get_connection_count().await.unwrap() > 0);
    if from_tun.is_some() {
        let id = app.get_snapshot().await.active_profile_id.unwrap();
        let report = app
            .inspect_path(
                &id,
                RuleLabInput {
                    target: "192.0.2.15".into(),
                    port: Some(443),
                    network: "tcp".into(),
                    process_name: None,
                },
            )
            .await
            .unwrap();
        let report = serde_json::to_value(report).unwrap();
        assert!(report["evidence"]["applied"].is_string());
        assert_eq!(report["evidence"]["status"], "observed");
        assert_eq!(
            report["evidence"]["chains"][0],
            ["rule-node", "GLOBAL", "direct"][expected]
        );
    }
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn real_tun_proxy_modes_dns_and_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
    let mut app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let original = NetworkServiceProxy {
        service_id: "test".into(),
        service_name: "Wi-Fi".into(),
        is_active: true,
        ..Default::default()
    };
    let services = Arc::new(Services(StdMutex::new(original.clone())));
    app.proxy_backend = services.clone();
    let live = || services.0.lock().unwrap().clone();
    app.register_kernel(
        "test".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    let listener = || TcpListener::bind("127.0.0.1:0");
    let sinks = [
        listener().await.unwrap(),
        listener().await.unwrap(),
        listener().await.unwrap(),
    ];
    let sink = |i: usize, tag: &str| json!({"type":"http","tag":tag,"server":"127.0.0.1","server_port":sinks[i].local_addr().unwrap().port()});
    let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = available_mixed_port();
    settings.sniff.enabled = false;
    settings.ai_core_stability = false;
    settings.tailscale.enabled = false;
    app.update_settings(settings).await.unwrap();
    let raw = json!({
        "outbounds":[sink(0,"rule-node"),sink(1,"GLOBAL"),sink(2,"direct")],
        "route":{"final":"rule-node","rules":[]},
        "dns":{"servers":[
            {"tag":"remote-dns","type":"udp","server":"127.0.0.1","server_port":remote.local_addr().unwrap().port()},
            {"tag":"local-dns","type":"udp","server":"127.0.0.1","server_port":local.local_addr().unwrap().port()}
        ],"final":"remote-dns","rules":[{"domain_suffix":"invalid","server":"local-dns"}]}
    });
    let profile = app
        .import_profile_text("test".into(), raw.to_string(), None)
        .await
        .unwrap();
    let wifi = || vec!["Wi-Fi".to_string()];
    let modes = [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct];
    timeout(Duration::from_secs(30), async {
        app.start_or_reload_profile(&profile.id).await.unwrap();
        for system in [false, true] {
            if system {
                app.enable_system_proxy(wifi()).await.unwrap();
            }
            for (i, mode) in modes.into_iter().enumerate() {
                let snap = app.set_routing_mode(mode).await.unwrap();
                assert_eq!(snap.traffic_routed, system);
                assert_eq!(live().http_enabled, system);
                check_route(&app, &sinks, None, i).await;
            }
        }
        let prior = live().http_port.unwrap();
        let (snap, daemon, dns_port) = start(&app, true).await;
        let port = app.effective_mixed_port().await;
        assert_eq!(snap.routing_mode, RoutingMode::Direct);
        assert_eq!(port, prior);
        assert_eq!(
            [live().http_port, live().https_port, live().socks_port],
            [Some(port); 3]
        );
        let mut events = app.subscribe_telemetry();
        let status = TunComponentStatus {
            provider: "test".into(),
            installed: true,
            plist_path: String::new(),
            running_pid: Some(daemon.0.id()),
            active_utun: vec!["utun-test".into()],
            verified_binary_path: None,
        };
        // A new GUI must attach without a single undo/reapply cycle. Keep
        // the original ledger so turning off the proxy restores pre-TUN Wi-Fi.
        let lease = std::fs::read(&paths.recovery_ledger).unwrap();
        let mut reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
        reopened.proxy_backend = services.clone();
        let observed = status.clone();
        let resumed = reopened.initialize_with_tun(move || observed.clone()).await.unwrap();
        assert!(resumed.tun_proxy_ready && resumed.traffic_routed);
        let ps = reopened.get_proxies().await.unwrap();
        assert_eq!(ps.global_outbound.as_deref(), Some("GLOBAL"));
        assert!(reopened.select_proxy("GLOBAL", "rule-node").await.is_err());
        assert!(matches!(resumed.system_proxy, SystemProxyState::Active {mixed_port, ..} if mixed_port == port));
        assert_eq!(std::fs::read(&paths.recovery_ledger).unwrap(), lease);
        assert_eq!(live().http_port, Some(port));
        for task in reopened.data.write().await.tun_tasks.drain(..) {
            task.abort();
        }
        let pid = daemon.0.id();
        let inspect = |s: &TunComponentStatus, ok| health(pid, "utun-test", s, ok);
        let mut observed = status.clone();
        observed.active_utun.clear();
        let lost = inspect(&observed, true);
        assert_eq!(lost, Health::Degraded(TunIssue::Interface));
        reopened.publish_tun_health(&resumed.tun, lost).await;
        let partial = reopened.get_snapshot().await;
        assert!(partial.tun_proxy_ready && partial.traffic_routed);
        assert!(reopened.exit_protection().await.uncertain);
        observed.running_pid = None;
        assert_eq!(inspect(&observed, false), Health::Gone);
        observed.running_pid = Some(pid + 1);
        let changed = inspect(&observed, true);
        assert_eq!(changed, Health::Degraded(TunIssue::Identity));
        let stuck = inspect(&status, false);
        assert_eq!(stuck, Health::Degraded(TunIssue::Unresponsive));
        for problem in [changed, stuck] {
            reopened.publish_tun_health(&resumed.tun, problem).await;
            let failed = reopened.get_snapshot().await;
            assert!(!failed.tun_proxy_ready && !failed.traffic_routed);
            assert_eq!(live().http_port, Some(port));
        }
        reopened.publish_tun_health(&resumed.tun, inspect(&status, true)).await;
        reopened.publish_tun_health(&TunState::Disabled, Health::Gone).await;
        let healthy = reopened.get_snapshot().await;
        assert!(healthy.tun_issue.is_none() && healthy.tun_proxy_ready && healthy.traffic_routed);
        assert!(!reopened.exit_protection().await.uncertain);
        assert_eq!(std::fs::read(&paths.recovery_ledger).unwrap(), lease);
        let recovered = app.recover_tun(Some(status), "mixed".into()).await.unwrap();
        let (client, mode) = recovered.controller.unwrap();
        assert_eq!(mode, RoutingMode::Direct);
        let original_paths = app.exit_protection().await.paths;
        app.data.write().await.exit.tun = None;
        assert!(app.exit_protection().await.uncertain);
        let unavailable = app.get_proxies().await.unwrap_err();
        assert!(unavailable.message.contains("重新启动 TUN"));
        let rejected = app.select_proxy("GLOBAL", "rule-node").await.unwrap_err();
        assert_eq!(rejected.message, unavailable.message);
        let mut data = app.data.write().await;
        app.attach_tun_protection(&mut data, &client, recovered.plan.unwrap());
        drop(data);
        let status = app.exit_protection().await;
        assert!(status.tun && !status.uncertain && status.applied.is_some());
        assert_eq!(status.paths, original_paths);
        for system in [true, false] {
            if !system {
                app.disable_system_proxy().await.unwrap();
                assert_eq!(live(), original);
            }
            for (i, mode) in modes.into_iter().enumerate() {
                let snap = app.set_routing_mode(mode).await.unwrap();
                assert!(snap.traffic_routed && snap.tun_proxy_ready);
                assert_eq!(live().http_enabled, system);
                check_route(&app, &sinks, None, i).await;
                let id = b'a' + i as u8 + 3 * u8::from(system);
                // The explicit split zone takes precedence even in Global.
                check_dns(dns_port, &local, &remote, true, id, b"invalid").await;
                check_dns(dns_port, &local, &remote, mode == RoutingMode::Direct, id, b"example").await;
            }
        }
        while !matches!(events.recv().await.unwrap(), TelemetryEvent::Traffic { .. }) {}
        app.enable_system_proxy(wifi()).await.unwrap();
        assert_eq!(live().socks_port, Some(port));
        assert!(
            app.stop_tun_locked(true, || Err(RouteError::new(
                FailureStage::TunStop,
                "cancelled"
            )))
            .await
            .is_err()
        );
        assert!(app.get_snapshot().await.tun_proxy_ready);
        assert_eq!(live().http_port, Some(port));
        app.set_routing_mode(RoutingMode::Global).await.unwrap();
        let snap = app
            .stop_tun_locked(true, move || {
                drop(daemon);
                Ok(())
            })
            .await
            .unwrap();
        assert!(snap.kernel_ready && !snap.tun_proxy_ready && snap.traffic_routed);
        assert_eq!(live().http_port, Some(app.effective_mixed_port().await));
        assert_eq!(snap.routing_mode, RoutingMode::Global);
        check_route(&app, &sinks, None, 1).await;
        app.stop_kernel().await.unwrap();
        assert_eq!(live(), original);
        assert!(!paths.recovery_ledger.exists());

        // TUN first. The same sinks now see a non-DNS flow from tun-in.
        let (_, daemon, forward) = start(&app, false).await;
        for system in [false, true] {
            if system {
                app.enable_system_proxy(wifi()).await.unwrap();
            }
            for (i, mode) in modes.into_iter().enumerate() {
                app.set_routing_mode(mode).await.unwrap();
                assert_eq!(live().http_enabled, system);
                check_route(&app, &sinks, Some(forward), i).await;
            }
        }
        // A third party changed the proxy between toggles. Do not overwrite it.
        services.0.lock().unwrap().http_port = Some(1234);
        let result = app
            .stop_tun_locked(true, move || {
                drop(daemon);
                Ok(())
            })
            .await;
        assert!(result.is_err());
        assert_eq!(live().http_port, Some(1234));
        app.stop_kernel().await.unwrap();
        assert_eq!(live().http_port, Some(1234));
    })
    .await
    .expect("timed out waiting for loopback traffic");
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn real_tun_proxy_managed_dns_and_fake_ip() {
    let dir = tempfile::tempdir().unwrap();
    let mut app =
        Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().to_owned()).unwrap())
            .unwrap();
    app.proxy_backend = Arc::new(Services::default());
    app.register_kernel(
        "test".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = available_mixed_port();
    settings.sniff.enabled = false;
    settings.tailscale.enabled = false;
    settings.dns_override.enabled = true;
    settings.dns_override.direct_dns = format!("192.0.2.53:{}", local.local_addr().unwrap().port());
    settings.dns_override.remote_dns =
        format!("192.0.2.53:{}", remote.local_addr().unwrap().port());
    settings.dns_override.custom_hosts = vec![core_model::HostEntry {
        domain: "probe.invalid".into(),
        ips: vec!["127.0.0.99".into()],
    }];
    let raw = json!({"outbounds":[{"type":"direct","tag":"direct"}]});
    app.import_profile_text("dns".into(), raw.to_string(), None)
        .await
        .unwrap();
    timeout(Duration::from_secs(20), async {
        for kind in [core_model::DnsMode::RealIp, core_model::DnsMode::FakeIp] {
            settings.dns_override.mode = kind;
            app.update_settings(settings.clone()).await.unwrap();
            let (_, daemon, port) = start(&app, true).await;
            for (id, mode) in [
                (b'a', RoutingMode::Rule),
                (b'b', RoutingMode::Global),
                (b'c', RoutingMode::Direct),
            ] {
                app.set_routing_mode(mode).await.unwrap();
                let mut health = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x11nodalroute-health\x07invalid\x00\x00\x01\x00\x01";
                health.write_u16(query.len() as u16).await.unwrap();
                health.write_all(query).await.unwrap();
                let mut reply = vec![0; health.read_u16().await.unwrap() as usize];
                health.read_exact(&mut reply).await.unwrap();
                assert!(reply.ends_with(&[192, 0, 2, 1]), "{reply:?}");
                let (mut hosts, _) = query_dns(port, b'p', b"invalid").await;
                let mut answer = vec![0; hosts.read_u16().await.unwrap() as usize];
                hosts.read_exact(&mut answer).await.unwrap();
                assert!(answer.ends_with(&[127, 0, 0, 99]));
                if kind == core_model::DnsMode::FakeIp && mode == RoutingMode::Rule {
                    let (mut dns, _) = query_dns(port, id, b"invalid").await;
                    let mut answer = vec![0; dns.read_u16().await.unwrap() as usize];
                    dns.read_exact(&mut answer).await.unwrap();
                    let ip = &answer[answer.len() - 4..];
                    assert!(ip[0] == 198 && (ip[1] == 18 || ip[1] == 19));
                } else {
                    check_dns(port, &local, &remote, mode == RoutingMode::Direct, id, b"invalid").await;
                }
            }
            let snap = app
                .stop_tun_locked(true, move || {
                    drop(daemon);
                    Ok(())
                })
                .await
                .unwrap();
            assert!(!snap.kernel_ready && !snap.traffic_routed && !snap.tun_proxy_ready);
        }
    })
    .await
    .expect("DNS reply timed out");
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn real_tun_policy_reload_preserves_open_streams() {
    use crate::exit_protection::{Mode, Policy, Service};
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
    let mut app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    app.proxy_backend = Arc::new(Services::default());
    app.register_kernel(
        "test".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    let mut settings = app.get_settings().await;
    settings.sniff.enabled = false;
    settings.ai_core_stability = false;
    settings.mixed_port = available_mixed_port();
    app.update_settings(settings).await.unwrap();
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw = json!({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct","rules":[
        {"domain_suffix":["openai.com","anthropic.com"],"action":"route","outbound":"direct","override_address":"127.0.0.1","override_port":sink.local_addr().unwrap().port()},
        {"network":"tcp","action":"reject"}
    ]}});
    app.import_profile_text("guard".into(), raw.to_string(), None)
        .await
        .unwrap();
    let (snap, daemon, _) = start(&app, false).await;
    let port = app.effective_mixed_port().await;
    async fn connect(port: u16, name: &str) -> TcpStream {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream
            .write_all(
                format!("CONNECT {name}:443 HTTP/1.1\r\nHost: {name}:443\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        stream
    }
    timeout(Duration::from_secs(22), async {
        let mut original = connect(port, "api.openai.com").await;
        let (mut peer, _) = sink.accept().await.unwrap();
        let mut headers = [0u8; 1024];
        let n = original.read(&mut headers).await.unwrap();
        assert!(String::from_utf8_lossy(&headers[..n]).contains("200"));
        let status = app.exit_protection().await;
        assert!(status.tun_live_policy && !status.uncertain);
        let policy = Policy {
            mode: Mode::Confirm,
            services: [Service::Openai].into(),
        };
        assert!(
            app.set_exit_protection(policy.clone(), status.revision, false)
                .await
                .is_err()
        );
        let status = app
            .set_exit_protection(policy.clone(), status.revision, true)
            .await
            .unwrap();
        assert_eq!(status.applied, Some(policy));
        assert!(app.allow_exit(status.route, Service::Openai).await.is_err());
        assert_eq!(app.get_snapshot().await.tun, snap.tun);
        let mut blocked = connect(port, "api.openai.com").await;
        let _ = blocked.read(&mut headers).await;
        assert!(
            timeout(Duration::from_millis(100), sink.accept())
                .await
                .is_err()
        );
        let _allowed = connect(port, "api.anthropic.com").await;
        let _ = sink.accept().await.unwrap();
        let status = app
            .set_exit_protection(
                Policy {
                    mode: Mode::Block,
                    ..Default::default()
                },
                status.revision,
                true,
            )
            .await
            .unwrap();
        let mut blocked = connect(port, "api.anthropic.com").await;
        let _ = blocked.read(&mut headers).await;
        assert!(
            timeout(Duration::from_millis(100), sink.accept())
                .await
                .is_err()
        );
        let status = app
            .set_exit_protection(Policy::default(), status.revision, true)
            .await
            .unwrap();
        assert!(!status.uncertain);
        let _again = connect(port, "api.openai.com").await;
        let _ = sink.accept().await.unwrap();
        original.write_all(b"open").await.unwrap();
        let mut msg = [0u8; 4];
        peer.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"open");
        // Fail the final preference commit after the live switch. Both the
        // loaded rule set and the displayed status must revert to Notify.
        let preference = paths.root.join("ai-exit-policy.json");
        std::fs::rename(&preference, paths.root.join("backup.json")).unwrap();
        std::fs::create_dir(&preference).unwrap();
        let block = Policy {
            mode: Mode::Block,
            ..Default::default()
        };
        assert!(
            app.set_exit_protection(block.clone(), status.revision, true)
                .await
                .is_err()
        );
        let status = app.exit_protection().await;
        assert_eq!(status.applied, Some(Policy::default()));
        assert!(!status.uncertain);
        let _rolled_back = connect(port, "api.openai.com").await;
        let _ = sink.accept().await.unwrap();
        let guard_file = app
            .data
            .read()
            .await
            .exit
            .tun
            .as_ref()
            .unwrap()
            .live_path
            .clone()
            .unwrap();
        vault::save_json_atomic(&guard_file, &json!({"version":3,"rules":[]})).unwrap();
        assert!(
            app.set_exit_protection(block, status.revision, true)
                .await
                .is_err()
        );
        assert!(app.exit_protection().await.uncertain);
        app.stop_tun_locked(false, move || {
            drop(daemon);
            Ok(())
        })
        .await
        .unwrap();
        assert!(!guard_file.exists());
    })
    .await
    .unwrap();
}

#[test]
fn only_a_persistent_identity_mismatch_retires_the_session() {
    let identity = Health::Degraded(TunIssue::Identity);
    let mut streak = 0;
    for expected in [identity, identity, Health::Replaced] {
        let (next, result) = escalate(streak, identity);
        assert_eq!(result, expected);
        streak = next;
    }
    // A single healthy or different observation restarts the count.
    for other in [Health::Ready, Health::Degraded(TunIssue::Interface)] {
        assert_eq!(escalate(2, other), (0, other));
    }
    assert_eq!(escalate(0, identity), (1, identity));
}

// A TUN started without a verified controller must still notice that the
// daemon exited, but a single missed sample must not end the session.
#[tokio::test(start_paused = true)]
async fn controllerless_session_detects_exit_after_two_gone_samples() {
    use std::sync::atomic::{AtomicU8, Ordering::SeqCst};
    let dir = tempfile::TempDir::new().unwrap();
    let app =
        Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().to_owned()).unwrap())
            .unwrap();
    // 0 = alive, 1 = one gone sample then alive, 2 = gone.
    let phase = std::sync::Arc::new(AtomicU8::new(0));
    let observed = phase.clone();
    let inspect = move || {
        let state = observed.load(SeqCst);
        if state == 1 {
            observed.store(0, SeqCst);
        }
        let up = state == 0;
        TunComponentStatus {
            provider: "launchd-singbox-tun".into(),
            installed: true,
            plist_path: String::new(),
            running_pid: up.then_some(42),
            active_utun: if up { vec!["utun-test".into()] } else { vec![] },
            verified_binary_path: None,
        }
    };
    let session = TunState::Active {
        interface_name: "utun-test".into(),
        stack: "mixed".into(),
        provider: "launchd-singbox-tun".into(),
        pid: Some(42),
        mixed_port: Some(7890),
        profile_id: None,
    };
    {
        let mut data = app.data.write().await;
        data.snapshot.tun = session.clone();
        app.publish_locked(&mut data);
        app.watch_tun_presence(&mut data, inspect, false);
    }
    let first = app.get_snapshot().await;
    assert_eq!(first.tun_issue, Some(TunIssue::Unresponsive));
    assert!(!first.tun_proxy_ready && !first.traffic_routed);
    tokio::time::sleep(Duration::from_secs(20)).await;
    phase.store(1, SeqCst);
    tokio::time::sleep(Duration::from_secs(20)).await;
    // The single gone sample was observed and did not end the session.
    assert_eq!(phase.load(SeqCst), 0);
    assert_eq!(app.get_snapshot().await.tun, session);
    phase.store(2, SeqCst);
    tokio::time::sleep(Duration::from_secs(13)).await;
    let gone = app.get_snapshot().await;
    assert!(matches!(gone.tun, TunState::ResidualDetected { .. }));
    assert!(gone.tun_issue.is_none() && app.data.read().await.tun_tasks.is_empty());
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn app_update_round_trip_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let marker = paths.root.join("update-session.json");
    let version = env!("CARGO_PKG_VERSION");
    let original = NetworkServiceProxy {
        service_id: "wifi-id".into(),
        service_name: "Wi-Fi".into(),
        is_active: true,
        ..Default::default()
    };
    let services = Arc::new(Services(StdMutex::new(original.clone())));
    let live = || services.0.lock().unwrap().clone();
    let open = || {
        let mut app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        app.proxy_backend = services.clone();
        app
    };
    let inspect = || TunComponentStatus {
        provider: "test".into(),
        installed: false,
        plist_path: String::new(),
        running_pid: None,
        active_utun: vec![],
        verified_binary_path: None,
    };
    let app = open();
    let kernel = app
        .register_kernel(
            "test".into(),
            std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
            KernelSource::CustomBinary,
        )
        .await
        .unwrap();
    let mut settings = app.get_settings().await;
    settings.auto_start_kernel = false;
    settings.resume_traffic_on_launch = false;
    settings.auto_restore_on_exit = false;
    settings.mixed_port = available_mixed_port();
    app.update_settings(settings).await.unwrap();
    let raw = json!({"outbounds":[{"type":"direct","tag":"direct"}]});
    let profile = app
        .import_profile_text("test".into(), raw.to_string(), None)
        .await
        .unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    app.set_routing_mode(RoutingMode::Direct).await.unwrap();
    app.enable_system_proxy(vec!["Wi-Fi".into()]).await.unwrap();

    let mut reopened = Box::pin(async {
        // A failed read or renamed service before any write cannot turn a
        // working proxy into Error and lock out the next installation attempt.
        struct FailedRead;
        impl SystemProxyBackend for FailedRead {
            fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
                Err(RouteError::new(FailureStage::SystemProxyRead, "temporary"))
            }
            fn apply_service_proxy(
                &self,
                _: Option<&NetworkServiceProxy>,
                _: &NetworkServiceProxy,
            ) -> RouteResult<()> {
                panic!("preflight must not write")
            }
        }
        let mut unavailable = app.clone();
        unavailable.proxy_backend = Arc::new(FailedRead);
        assert!(matches!(
            unavailable.reserve_app_update_checked(version).await,
            Err(UpdateBlock::Network)
        ));
        assert!(app.get_snapshot().await.traffic_routed && !marker.exists());
        services.0.lock().unwrap().service_name = "Renamed".into();
        assert!(matches!(
            app.reserve_app_update_checked(version).await,
            Err(UpdateBlock::Network)
        ));
        assert!(app.get_snapshot().await.traffic_routed && !marker.exists());
        services.0.lock().unwrap().service_name = "Wi-Fi".into();

        // No interruption on protected sessions or failed marker persistence.
        app.data.write().await.service_routing.kill_switch_override = Some(true);
        assert!(matches!(
            app.reserve_app_update_checked(version).await,
            Err(UpdateBlock::Protection)
        ));
        app.data.write().await.service_routing.kill_switch_override = Some(false);
        std::fs::create_dir(&marker).unwrap();
        let before = live();
        assert!(matches!(
            app.reserve_app_update_checked(version).await,
            Err(UpdateBlock::Storage)
        ));
        assert!(app.get_snapshot().await.traffic_routed);
        assert_eq!(live(), before);
        std::fs::remove_dir(&marker).unwrap();

        let pending = app.reserve_app_update(version).await.unwrap();
        let stopped = app.get_snapshot().await;
        assert!(!stopped.kernel_ready && !stopped.traffic_routed);
        assert_eq!(live(), original);
        assert!(marker.is_file() && !paths.recovery_ledger.exists());
        assert!(app.reserve_app_update(version).await.is_none());
        assert!(pending.rollback().await);
        assert!(!marker.exists());
        assert!(app.get_snapshot().await.traffic_routed);

        // Bundle swap succeeded but the new process never acquired the handoff.
        let installed = app.reserve_app_update_checked(version).await.unwrap();
        let intent = std::fs::read(&marker).unwrap();
        assert!(
            installed
                .recover_after_restart_failure(paths.root.join("NodalRoute"))
                .await
        );
        assert_eq!(std::fs::read(&marker).unwrap(), intent);
        assert!(app.get_snapshot().await.traffic_routed);

        // Quitting the old version refreshes the intent for a manual launch.
        drop(app.reserve_app_update(version).await.unwrap());
        let reopened = open();
        // The old process has stopped, but the same address cannot be rebound yet.
        // No intermediate error should reach the desktop and open the conflict sheet.
        let port = app.effective_mixed_port().await;
        let lingering = tokio::net::TcpSocket::new_v4().unwrap();
        lingering.bind(([127, 0, 0, 1], port).into()).unwrap();
        let mut events = reopened.subscribe_snapshots();
        let mut progress = reopened.watch_snapshots();
        let release = tokio::spawn(async move {
            progress
                .wait_for(
                    |s| matches!(s.kernel, KernelState::WaitingForPort { port: p } if p == port),
                )
                .await
                .unwrap();
            sleep(Duration::from_millis(300)).await;
            drop(lingering);
        });
        let snap = reopened.initialize_with_tun(inspect).await.unwrap();
        assert!(snap.kernel_ready, "{:?}", snap.last_error);
        release.await.unwrap();
        while let Ok(event) = events.try_recv() {
            assert!(
                event
                    .last_error
                    .as_ref()
                    .is_none_or(|e| !launch::port_in_use(e))
            );
        }
        assert!(
            snap.kernel_ready && snap.traffic_routed,
            "{:?}",
            snap.last_error
        );
        assert_eq!(snap.routing_mode, RoutingMode::Direct);
        assert_eq!(snap.active_profile_id.as_deref(), Some(profile.id.as_str()));
        assert_eq!(snap.active_kernel_id, Some(kernel.id));
        assert!(!marker.exists() && !reopened.get_settings().await.auto_start_kernel);
        assert_eq!(
            live().http_port,
            Some(reopened.effective_mixed_port().await)
        );

        // A real listener survives the bounded wait. Retrying the same profile
        // after release must still restore only the saved service, exactly once.
        drop(reopened.reserve_app_update(version).await.unwrap());
        let busy = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let reopened = open();
        tokio::time::pause();
        let failed = reopened.initialize_with_tun(inspect).await.unwrap();
        tokio::time::resume();
        let conflict = failed.last_error.unwrap().port_conflict.unwrap();
        assert_eq!(conflict.port, port);
        assert_eq!(conflict.profile_id.as_deref(), Some(profile.id.as_str()));
        assert_eq!(live(), original);
        assert!(!marker.exists());
        let err = reopened
            .start_or_reload_profile(&profile.id)
            .await
            .unwrap_err();
        assert!(launch::port_in_use(&err));
        drop(busy);
        let retried = reopened.start_or_reload_profile(&profile.id).await.unwrap();
        assert!(retried.kernel_ready && retried.traffic_routed);
        assert_eq!(retried.routing_mode, RoutingMode::Direct);
        assert_eq!(live().http_port, Some(port));
        assert!(reopened.data.read().await.pending_resume.is_none());

        // Stop must cancel a pending automatic restart without waiting for the
        // socket deadline or replaying the saved takeover on a later manual start.
        drop(reopened.reserve_app_update(version).await.unwrap());
        let busy = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let cancelled = open();
        let mut snapshots = cancelled.watch_snapshots();
        let stop = async {
            snapshots
                .wait_for(|s| matches!(s.kernel, KernelState::WaitingForPort { .. }))
                .await
                .unwrap();
            cancelled.stop_kernel().await.unwrap()
        };
        let (startup, stopped) = timeout(Duration::from_secs(5), async {
            tokio::join!(cancelled.initialize_with_tun(inspect), stop)
        })
        .await
        .unwrap();
        assert!(matches!(startup.unwrap().kernel, KernelState::Stopped));
        assert!(stopped.last_error.is_none() && !marker.exists());
        assert_eq!(live(), original);
        drop(busy);
        let manual = cancelled
            .start_or_reload_profile(&profile.id)
            .await
            .unwrap();
        assert!(manual.kernel_ready && !manual.traffic_routed);
        cancelled
            .enable_system_proxy(vec!["Wi-Fi".into()])
            .await
            .unwrap();

        // Stop queued while discovery holds op_lock must also interrupt startup,
        // even before the first WaitingForPort snapshot has been published.
        drop(cancelled.reserve_app_update(version).await.unwrap());
        let busy = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let reopened = open();
        let (startup, stopped) = timeout(Duration::from_secs(5), async {
            tokio::join!(biased; reopened.initialize_with_tun(inspect), reopened.stop_kernel())
        })
        .await
        .expect("stop during discovery must not wait for the port deadline");
        assert!(matches!(startup.unwrap().kernel, KernelState::Stopped));
        assert!(stopped.unwrap().last_error.is_none() && !marker.exists());
        assert_eq!(live(), original);
        drop(busy);
        let manual = reopened.start_or_reload_profile(&profile.id).await.unwrap();
        assert!(manual.kernel_ready && !manual.traffic_routed);
        reopened
            .enable_system_proxy(vec!["Wi-Fi".into()])
            .await
            .unwrap();
        reopened
    })
    .await;

    Box::pin(async {
        // The privileged inbound is a real sing-box loopback fixture. No system changes.
        let (_, daemon, _) = start(&reopened, false).await;
        let before = live();
        let external = macos_net::sysproxy::build_managed_proxy_target(&original, 7891, &[]);
        *services.0.lock().unwrap() = external.clone();
        assert!(
            reopened
                .prepare_update_with(version, |_| panic!("must not stop TUN"))
                .await
                .is_err()
        );
        let conflict = reopened.get_snapshot().await;
        assert!(matches!(
            conflict.system_proxy,
            SystemProxyState::Conflict { .. }
        ));
        assert!(conflict.tun_proxy_ready && !marker.exists());
        assert_eq!(live(), external);
        reopened.abandon_system_proxy_conflict().await.unwrap();
        *services.0.lock().unwrap() = original.clone();
        reopened
            .enable_system_proxy(vec!["Wi-Fi".into()])
            .await
            .unwrap();
        assert!(
            reopened
                .prepare_update_with(version, |_| {
                    Err(RouteError::new(FailureStage::TunStop, "cancelled"))
                })
                .await
                .is_err()
        );
        assert!(reopened.get_snapshot().await.tun_proxy_ready);
        assert_eq!(live(), before);
        assert!(!marker.exists());
        let (tx, rx) = std::sync::mpsc::channel();
        reopened.test_tun_launch = Some(Arc::new(loopback_launch(tx, false, None)));
        let guard = reopened
            .prepare_update_with(version, move |pid| {
                assert_eq!(pid, daemon.0.id());
                drop(daemon);
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(live(), original);
        let snap = reopened.get_snapshot().await;
        assert!(!snap.kernel_ready && !snap.tun_proxy_ready && !snap.traffic_routed);
        let saved: Value = vault::load_json_or_default(&marker).unwrap();
        assert_eq!(saved["route"]["tun"], true);
        assert_eq!(saved["route"]["service_ids"], json!(["wifi-id"]));
        // Installer failure must restart the saved TUN as well as the system proxy.
        assert!(
            guard.rollback().await,
            "{:?}",
            reopened.get_snapshot().await.last_error
        );
        let (daemon, _) = rx.try_recv().unwrap();
        let resumed = reopened.get_snapshot().await;
        assert!(resumed.tun_proxy_ready && !resumed.kernel_ready && !marker.exists());
        assert_eq!(resumed.routing_mode, RoutingMode::Direct);
        assert!(
            matches!(resumed.system_proxy, SystemProxyState::Active { mixed_port, .. }
            if live().http_port == Some(mixed_port))
        );

        // A replacement process must consume the same intent once with login resume off.
        drop(
            reopened
                .prepare_update_with(version, move |_| {
                    drop(daemon);
                    Ok(())
                })
                .await
                .unwrap(),
        );
        let mut reopened = open();
        let (tx, rx) = std::sync::mpsc::channel();
        reopened.test_tun_launch = Some(Arc::new(loopback_launch(tx, false, None)));
        let restored = reopened.initialize_with_tun(inspect).await.unwrap();
        assert!(restored.tun_proxy_ready && !marker.exists());
        assert_eq!(restored.routing_mode, RoutingMode::Direct);
        assert!(
            matches!(restored.system_proxy, SystemProxyState::Active { mixed_port, .. }
            if live().http_port == Some(mixed_port))
        );
        let (daemon, _) = rx.try_recv().unwrap();

        // The stop helper can report failure after bootout. Recover a TUN-only
        // session without opting the user into the system proxy.
        reopened.disable_system_proxy().await.unwrap();
        let aborted = reopened
            .prepare_update_with(version, move |_| {
                drop(daemon);
                Err(RouteError::new(FailureStage::TunStop, "late failure").with_code("tun_stopped"))
            })
            .await;
        assert!(matches!(aborted, Err(UpdateBlock::StopRestored)));
        let tun_only = reopened.get_snapshot().await;
        assert!(tun_only.tun_proxy_ready && !marker.exists());
        assert!(matches!(tun_only.system_proxy, SystemProxyState::Disabled));
        assert_eq!(live(), original);
        let (daemon, _) = rx.try_recv().unwrap();
        reopened
            .enable_system_proxy(vec!["Wi-Fi".into()])
            .await
            .unwrap();

        // If authorization is denied during recovery, keep the working user-mode proxy.
        reopened.test_tun_launch = Some(Arc::new(|_, _, _| {
            Err(RouteError::new(FailureStage::TunStart, "denied")
                .with_code("authorization_cancelled"))
        }));
        let guard = reopened
            .prepare_update_with(version, move |_| {
                drop(daemon);
                Ok(())
            })
            .await
            .unwrap();
        assert!(!guard.rollback().await);
        let partial = reopened.get_snapshot().await;
        assert!(partial.kernel_ready && partial.traffic_routed && !marker.exists());
        assert_eq!(partial.last_error.unwrap().stage, FailureStage::TunStart);
        assert!(matches!(partial.tun, TunState::Disabled));
        // The next install must not require a manual reset or TUN toggle.
        let retry = reopened.reserve_app_update_checked(version).await.unwrap();
        assert!(retry.rollback().await);
        assert!(reopened.get_snapshot().await.traffic_routed);
        reopened.stop_kernel().await.unwrap();
        assert_eq!(live(), original);
    })
    .await;

    let app = open();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    drop(app.reserve_app_update(version).await.unwrap());
    let app = open();
    let snap = app.initialize_with_tun(inspect).await.unwrap();
    assert!(snap.kernel_ready && !snap.traffic_routed);
    app.stop_kernel().await.unwrap();
    let mut settings = app.get_settings().await;
    settings.auto_start_kernel = true;
    app.update_settings(settings).await.unwrap();
    drop(app.reserve_app_update(version).await.unwrap());
    let app = open();
    assert!(!app.initialize_with_tun(inspect).await.unwrap().kernel_ready);
    assert!(app.get_settings().await.auto_start_kernel);
    assert!(!marker.exists());
}

#[cfg(all(target_os = "macos", feature = "service-tun-preview"))]
#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX, two loopback sinks and no privileged actions"]
async fn service_tun_real_core_handoff_scope_and_drift() {
    use core_model::{ServiceRouteAction, ServiceRouteId::Claude};
    use tun_provider::protection::{Mode, Options};
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    app.register_kernel(
        "fixture".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = available_mixed_port();
    settings.sniff.enabled = false;
    settings.tailscale.enabled = false;
    settings.ai_core_stability = false;
    settings.dns_override.enabled = false;
    app.update_settings(settings).await.unwrap();
    let node = |tag: &str, server: &str| json!({"type":"http","tag":tag,"server":server,"server_port":443});
    let base = json!({"outbounds":[node("A","1.1.1.1"),node("B","8.8.8.8"),
        {"type":"selector","tag":"choose","outbounds":["A","B"],"default":"A"}],
        "route":{"final":"choose","rules":[{"clash_mode":"global","outbound":"choose"}]}});
    let profile = app
        .import_profile_text("base".into(), base.to_string(), None)
        .await
        .unwrap();
    let other = app
        .import_profile_text(
            "other".into(),
            json!({"outbounds":[node("alias","8.8.8.8")],
        "route":{"final":"alias"}})
            .to_string(),
            None,
        )
        .await
        .unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    app.set_routing_mode(RoutingMode::Global).await.unwrap();
    let page = app
        .service_route_candidates(Claude, Some(other.id), None, None, None)
        .await
        .unwrap();
    let preview = app
        .preview_service_route(
            Claude,
            ServiceRouteAction::BindNode {
                ref_id: page.items[0].ref_id.clone(),
            },
        )
        .await
        .unwrap();
    app.apply_service_route(preview.token.unwrap(), "fixture-op".into(), true)
        .await
        .unwrap();
    let intent = std::fs::read(&paths.service_routes_file).unwrap();
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ports = [
        a.local_addr().unwrap().port(),
        b.local_addr().unwrap().port(),
    ];
    let old_source = app.get_snapshot().await.telemetry_id.unwrap();
    let (snap, daemon, _) = start_isolated(&app, false, Some(ports)).await;
    assert_eq!(snap.routing_mode, RoutingMode::Global);
    let source = snap.telemetry_id.as_deref().unwrap();
    assert_ne!(source, old_source);
    // No webview is attached. Check the actual serialized frames, including
    // producer history, after switching from the user kernel to the TUN.
    let mut events = app.subscribe_telemetry();
    timeout(Duration::from_secs(8), async {
        let mut count = 0;
        while count < 3 {
            let event = events.recv().await.unwrap();
            if let TelemetryEvent::Traffic { .. } = event {
                let frame = serde_json::to_value(event).unwrap();
                assert_eq!(frame["window"]["source"], source);
                let samples = frame["window"]["samples"].as_array().unwrap();
                count += 1;
                assert!(samples.len() >= count);
                let latest = samples.last().unwrap();
                assert_eq!(latest[1], frame["up"]);
                assert_eq!(latest[2], frame["down"]);
            }
        }
    })
    .await
    .expect("missing TUN traffic history");
    drop(events);
    let port = app.effective_mixed_port().await;
    for (host, want) in [("api.anthropic.com", "B"), ("api.openai.com", "A")] {
        let mut req = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        req.write_all(
            format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let (got, mut sink) = tokio::select! {
            Ok((s,_)) = a.accept() => ("A", s),
            Ok((s,_)) = b.accept() => ("B", s),
            _=sleep(Duration::from_secs(3)) => panic!("no service connection"),
        };
        assert_eq!(got, want, "{host}");
        timeout(Duration::from_secs(3), async {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut lines = BufReader::new(&mut sink).lines();
            assert!(lines.next_line().await.unwrap().unwrap().starts_with("CONNECT "));
            while lines.next_line().await.unwrap().is_some_and(|s| !s.is_empty()) {}
            sink.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            let mut lines = BufReader::new(&mut req).lines();
            assert!(lines.next_line().await.unwrap().unwrap().contains(" 200 "));
            while lines.next_line().await.unwrap().is_some_and(|s| !s.is_empty()) {}
            req.write_all(b"ping").await.unwrap();
            let mut msg = [0; 4];
            sink.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"ping");
            sink.write_all(b"pong").await.unwrap();
            req.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"pong");
        }).await.unwrap();
    }
    let active = app.service_routes_status(Some(Claude)).await.unwrap();
    assert_eq!(active.services[0].execution_state, "applied");
    assert!(active.protection_blocked);
    // A synthetic provider cannot pass the ownership check. Substitute
    // launchd identity in the fixture only for the read-only preview below.
    let opts = Options {
        mode: Mode::Proxy,
        ..Default::default()
    };
    assert!(app.protection_preview(opts.clone()).await.is_err());
    {
        let mut data = app.data.write().await;
        let TunState::Active {
            provider,
            interface_name,
            ..
        } = &mut data.snapshot.tun
        else {
            panic!()
        };
        *provider = "launchd-singbox-tun".into();
        *interface_name = "utun7".into();
    }
    let preview = app.protection_preview(opts.clone()).await.unwrap();
    let preview = serde_json::to_value(preview).unwrap();
    assert_eq!(preview["service_count"], 1);
    assert_eq!(preview["count"], 2);
    assert_eq!(preview["node"], "A");
    assert!(app.protection_preview(Options::default()).await.is_err());
    let cfg = paths.run_dir.join(format!("{}.tun.json", profile.id));
    let (client, mut missing) = {
        let data = app.data.read().await;
        (data.proxy_client().unwrap(), data.service_routing.applied_plan.clone().unwrap())
    };
    missing.service_outbound_tags.insert(Claude, "not-loaded".into());
    assert!(!missing.verify_tun_live(&client, &cfg).await);
    // This controller is the temporary child. Only preview the two scopes.
    client.select_proxy("choose", "B").await.unwrap();
    let same = app.protection_preview(Options::default()).await.unwrap();
    let same = serde_json::to_value(same).unwrap();
    assert_eq!(same["count"], 1);
    assert_eq!(same["node"], "B");
    assert_ne!(same["stamp"], preview["stamp"]);
    // A delayed watcher heartbeat can leave the old identity degraded.
    // Rechecking the plan must never make ordinary arm/preview admissible.
    {
        let mut data = app.data.write().await;
        data.snapshot.tun_issue = Some(TunIssue::Identity);
        app.publish_locked(&mut data);
        assert!(!data.snapshot.tun_proxy_ready);
        assert!(protection::replacement_plan_valid(&data));
        data.snapshot.tun_issue = Some(TunIssue::Unresponsive);
        assert!(!protection::replacement_plan_valid(&data));
        data.snapshot.tun_issue = Some(TunIssue::Identity);
    }
    assert!(app.protection_preview(opts.clone()).await.is_err());
    {
        let mut data = app.data.write().await;
        data.snapshot.tun_issue = None;
        app.publish_locked(&mut data);
    }
    std::fs::write(&paths.service_routes_file, b"{}").unwrap();
    assert!(app.protection_preview(opts.clone()).await.is_err());
    std::fs::write(&paths.service_routes_file, &intent).unwrap();
    assert!(app.protection_preview(opts.clone()).await.is_ok());
    let evidence = app.verify_service_route(Claude).await.unwrap();
    assert!(
        evidence
            .hosts
            .iter()
            .any(|host| host.host == "api.anthropic.com" && host.predicted_global_outbound == "B")
    );
    let original = std::fs::read(&cfg).unwrap();
    let mut tampered = original.clone();
    tampered.push(b' ');
    std::fs::write(&cfg, tampered).unwrap();
    assert!(app.verify_service_route(Claude).await.is_err());
    assert!(app.protection_preview(opts.clone()).await.is_err());
    std::fs::write(&cfg, original).unwrap();
    app.data.write().await.service_routing.store.revision += 1;
    assert!(app.protection_preview(opts).await.is_err());
    assert_eq!(intent, std::fs::read(&paths.service_routes_file).unwrap());
    drop(daemon);
}
