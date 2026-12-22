use core_model::{KernelSource, KernelState, RoutingMode};
use macos_net::watcher::NetworkChangeEvent;
use orchestrator::{
    Orchestrator,
    exit_protection::{Mode, PathKind, Policy, Service},
    vault::VaultPaths,
};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Duration, timeout},
};

#[tokio::test]
async fn defaults_local_policy_and_stale_writes() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let start = app.exit_protection().await;
    assert_eq!(start.policy.mode, Mode::Notify);
    assert_eq!(start.policy.services.len(), 4);
    assert!(start.applied.is_none());
    assert!(app.allow_exit(start.route, Service::Openai).await.is_err());
    let policy = Policy {
        mode: Mode::Block,
        services: [Service::Claude].into(),
    };
    let current = app
        .set_exit_protection(policy.clone(), start.revision, false)
        .await
        .unwrap();
    assert!(
        app.set_exit_protection(Policy::default(), start.revision, false)
            .await
            .is_err()
    );
    assert!(
        app.set_exit_protection(
            Policy {
                mode: Mode::Block,
                services: Default::default()
            },
            current.revision,
            false
        )
        .await
        .is_err()
    );
    assert!(app.probe_ai_readiness().await.is_err());
    assert!(app.probe_exit_summary().await.is_err());
    assert!(app.probe_connectivity_matrix().await.is_err());
    assert!(
        app.probe_ai_service_detail("claude".into(), true)
            .await
            .is_err()
    );
    assert_eq!(
        Orchestrator::open_with_paths(paths)
            .unwrap()
            .exit_protection()
            .await
            .policy,
        policy
    );
}

// The only two possible targets are loopback sinks. We test accept(), not a
// CONNECT response (a mixed inbound can reply before dialing its destination).
async fn request(port: u16, host: &str, listener: &TcpListener, allow: bool) {
    eprintln!("request {host} allow={allow}");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await
        .unwrap();
    if allow {
        let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("allowed request did not reach sink")
            .unwrap();
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    } else {
        let mut buf = [0; 256];
        timeout(Duration::from_secs(2), async {
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        })
        .await
        .expect("rejected connection should close");
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "request leaked to sink"
        );
    }
}

#[tokio::test]
#[ignore = "real sing-box and isolated loopback sockets"]
async fn kernel_blocks_before_forwarding_and_revokes_confirmation() {
    let bin = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().join("test")).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    app.register_kernel("test".into(), bin, KernelSource::CustomBinary)
        .await
        .unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    settings.allow_lan = false;
    settings.sniff.enabled = false;
    settings.dns_override.enabled = false;
    app.update_settings(settings).await.unwrap();
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = sink.local_addr().unwrap().port();
    let raw = json!({"log":{"level":"info"},"outbounds":[{"type":"http","tag":"via","server":"127.0.0.1","server_port":port},
    {"type":"direct","tag":"direct"},{"type":"selector","tag":"AI-Exit","outbounds":["via"]}],
    "route":{"final":"via","rules":[
        {"clash_mode":"direct","action":"route","outbound":"direct","override_address":"127.0.0.1","override_port":port},
        {"clash_mode":"global","outbound":"via"}
    ]}});
    let profile = app
        .import_profile_text("fixture".into(), raw.to_string(), None)
        .await
        .unwrap();
    let snap = app.start_or_reload_profile(&profile.id).await.unwrap();
    let KernelState::Running { mixed_port, .. } = snap.kernel else {
        panic!()
    };
    let host = "api.openai.com";
    app.set_routing_mode(RoutingMode::Direct).await.unwrap();
    request(mixed_port, host, &sink, true).await;
    let status = app.exit_protection().await;
    assert!(status.paths.iter().any(|p| p.path == PathKind::Direct));
    let confirm = Policy {
        mode: Mode::Confirm,
        services: [Service::Openai, Service::Gemini].into(),
    };
    assert!(
        app.set_exit_protection(confirm.clone(), status.revision, false)
            .await
            .is_err()
    );
    let status = app
        .set_exit_protection(confirm, status.revision, true)
        .await
        .unwrap();
    assert!(
        status
            .applied
            .as_ref()
            .is_some_and(|p| p.mode == Mode::Confirm)
    );
    let mut denials = app.subscribe_exit_denials();
    tokio::time::sleep(Duration::from_millis(200)).await;
    request(mixed_port, host, &sink, false).await;
    request(mixed_port, "api.openai.com.", &sink, false).await;
    request(mixed_port, "API.OPENAI.COM", &sink, false).await;
    request(mixed_port, "otheropenai.com", &sink, true).await;
    request(mixed_port, "api.anthropic.com", &sink, true).await;
    let denial = timeout(Duration::from_secs(2), denials.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(denial.service, Service::Openai);
    app.allow_exit(status.route, Service::Openai).await.unwrap();
    request(mixed_port, host, &sink, true).await;
    request(mixed_port, "gemini.google.com", &sink, false).await;
    app.revoke_exit().await.unwrap();
    request(mixed_port, host, &sink, false).await;
    let status = app.exit_protection().await;
    app.allow_exit(status.route, Service::Openai).await.unwrap();
    app.handle_network_change(NetworkChangeEvent::WifiMetadataChanged)
        .await;
    assert!(app.allow_exit(status.route, Service::Openai).await.is_err());
    request(mixed_port, host, &sink, false).await;
    let status = app.exit_protection().await;
    app.allow_exit(status.route, Service::Openai).await.unwrap();
    app.handle_network_change(NetworkChangeEvent::InterfaceOrWifiChanged(vec![]))
        .await;
    assert!(app.allow_exit(status.route, Service::Openai).await.is_err());
    request(mixed_port, host, &sink, false).await;
    let status = app.exit_protection().await;
    app.allow_exit(status.route, Service::Openai).await.unwrap();
    app.restart_kernel().await.unwrap();
    request(mixed_port, host, &sink, false).await;
    let status = app.exit_protection().await;
    let block = Policy {
        mode: Mode::Block,
        ..Default::default()
    };
    let status = app
        .set_exit_protection(block, status.revision, true)
        .await
        .unwrap();
    assert!(app.allow_exit(status.route, Service::Openai).await.is_err());
    request(mixed_port, host, &sink, false).await;
    request(mixed_port, "api.anthropic.com", &sink, false).await;
    request(mixed_port, "gemini.google.com", &sink, false).await;
    request(mixed_port, "cloudcode-pa.googleapis.com", &sink, false).await;
    request(mixed_port, "oauth2.googleapis.com", &sink, true).await;

    for mode in [RoutingMode::Rule, RoutingMode::Global] {
        eprintln!("check {mode:?}");
        app.set_routing_mode(mode).await.unwrap();
        request(mixed_port, host, &sink, true).await;
    }
    app.set_routing_mode(RoutingMode::Direct).await.unwrap();
    let status = app.exit_protection().await;
    app.set_exit_protection(Policy::default(), status.revision, true)
        .await
        .unwrap();
    request(mixed_port, host, &sink, true).await;
    app.set_routing_mode(RoutingMode::Rule).await.unwrap();
    // A selector with an alternate direct member must never be trusted
    // simply because its current/default member is a proxy.
    let mut mixed = raw.clone();
    mixed["outbounds"][2]["outbounds"] = json!(["via", "direct"]);
    let profile = app
        .import_profile_text("mixed".into(), mixed.to_string(), None)
        .await
        .unwrap();
    let status = app.exit_protection().await;
    app.set_exit_protection(
        Policy {
            mode: Mode::Block,
            ..Default::default()
        },
        status.revision,
        true,
    )
    .await
    .unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    let status = app.exit_protection().await;
    assert!(
        status
            .paths
            .iter()
            .any(|p| p.service == Service::Openai && p.path == PathKind::Mixed)
    );
    request(mixed_port, host, &sink, false).await;
    request(mixed_port, "otheropenai.com", &sink, true).await;
    app.stop_kernel().await.unwrap();
    assert!(!paths.recovery_ledger.exists());
}

// Native configuration validation only. Never launch an elevated process.
#[tokio::test]
#[ignore = "requires a real local sing-box binary"]
async fn check_tun_and_user_configs_with_dns_and_sniffing() {
    let bin = std::path::PathBuf::from(std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.json");
    let mut settings = core_model::AppSettings::default();
    settings.dns_override.enabled = true;
    settings.sniff.enabled = true;
    let raw = json!({"outbounds":[
        {"tag":"via","type":"http","server":"127.0.0.1","server_port":19001},
        {"tag":"direct","type":"direct"},
        {"tag":"AI-Exit","type":"selector","outbounds":["via"]}],
        "route":{"rules":[{"domain_suffix":["example.org"],"outbound":"via"}],"final":"direct"}});
    for enable_tun in [true, false] {
        let rt = singbox_compiler::RuntimeInjection {
            enable_tun,
            lan_dns: None,
            allow_lan: false,
            mixed_port: 19002,
            clash_api_addr: "127.0.0.1:19003".into(),
            clash_api_secret: singbox_manager::generate_session_secret(),
            cache_file_path: None,
            tun_stack: settings.tun_stack.clone(),
            routing_mode: RoutingMode::Rule,
        };
        let out = singbox_compiler::compile_profile(
            "test",
            &raw.to_string(),
            core_model::SourceKind::SingBoxJson,
            &[],
            &settings,
            Some(&rt),
            None,
        )
        .unwrap();
        for mode in [Mode::Confirm, Mode::Block] {
            let mut doc = out.compiled_json.clone();
            let policy = Policy {
                mode,
                ..Default::default()
            };
            let nonce = (!enable_tun && mode == Mode::Confirm).then_some("test");
            let indexes =
                singbox_compiler::exit_protection::install(&mut doc, &policy, nonce).unwrap();
            assert!(!indexes.is_empty());
            std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
            singbox_manager::preflight_check_config(&bin, &path)
                .await
                .unwrap();
        }
    }
}
