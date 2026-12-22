//! Verify the actual forwarding decision. All possible upstreams, including
//! the direct-mode control, are local receivers. No system proxy or TUN.
use serde_json::{Value, json};
use singbox_compiler::exit_protection::{self, Mode, Policy, Service};
use singbox_manager::{
    ManagedKernelProcess, allocate_loopback_port, generate_session_secret, preflight_check_config,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Duration, timeout},
};

fn node(tag: &str, sink: &TcpListener) -> Value {
    json!({"type":"http","tag":tag,"server":"127.0.0.1","server_port":sink.local_addr().unwrap().port()})
}

async fn request(port: u16, host: &str) -> TcpStream {
    let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();
    socket
}

async fn reaches(port: u16, host: &str, expected: &TcpListener) -> (TcpStream, TcpStream) {
    let mut client = request(port, host).await;
    timeout(Duration::from_secs(3), async {
        let (mut upstream, _) = expected.accept().await.unwrap();
        let mut header = [0; 4096];
        let n = upstream.read(&mut header).await.unwrap();
        assert!(
            String::from_utf8_lossy(&header[..n])
                .to_lowercase()
                .starts_with(&format!(
                    "connect {}",
                    host.trim_end_matches('.').to_lowercase()
                ))
        );
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();
        assert!(client.read(&mut header).await.unwrap() > 0);
        (client, upstream)
    })
    .await
    .unwrap_or_else(|_| panic!("{host} did not reach {}", expected.local_addr().unwrap()))
}

async fn denied(port: u16, host: &str, sinks: &[&TcpListener]) {
    let mut client = request(port, host).await;
    let mut buf = [0; 512];
    timeout(Duration::from_secs(3), async {
        while let Ok(n) = client.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    })
    .await
    .expect("request did not terminate");
    for sink in sinks {
        assert!(
            timeout(Duration::from_millis(50), sink.accept())
                .await
                .is_err(),
            "{host} leaked"
        );
    }
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
async fn actual_service_route_across_modes_and_grants() {
    let bin = std::path::PathBuf::from(std::env::var_os("NODAL_ROUTE_TEST_SING_BOX").unwrap());
    let work = tempfile::tempdir().unwrap();
    let a1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = allocate_loopback_port().unwrap();
    let api = format!("127.0.0.1:{}", allocate_loopback_port().unwrap());
    let secret = generate_session_secret();
    let mut doc = json!({
        "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":port}],
        "experimental":{"clash_api":{"external_controller":api,"secret":secret,"default_mode":"rule"}},
        "outbounds":[node("a1",&a1),node("a2",&a2),node("sentinel",&direct),
                     {"type":"selector","tag":"choose","outbounds":["a1","a2"]}],
        "route":{"final":"choose","rules":[
            {"clash_mode":"direct","outbound":"sentinel"},
            {"clash_mode":"global","outbound":"choose"},
            {"domain":"deny.claude.ai","action":"reject"}
        ]}
    });
    use core_model::{AppSettings, SourceKind, service_routing::ServiceRouteId};
    use singbox_compiler::service_routing::{
        ResolvedServiceRoute, ResolvedServiceTarget, apply_service_routes,
        make_internal_outbound_tag, service_domains,
    };
    let mut settings = AppSettings::default();
    settings.tailscale.enabled = false;
    settings.sniff.enabled = false;
    settings.dns_override.enabled = false;
    let runtime = singbox_compiler::RuntimeInjection {
        mixed_port: port,
        allow_lan: false,
        clash_api_addr: api.clone(),
        clash_api_secret: secret.clone(),
        cache_file_path: None,
        enable_tun: false,
        lan_dns: None,
        tun_stack: "system".into(),
        routing_mode: core_model::RoutingMode::Rule,
    };
    let base = singbox_compiler::compile_profile(
        "a",
        &doc.to_string(),
        SourceKind::SingBoxJson,
        &[],
        &settings,
        Some(&runtime),
        None,
    )
    .unwrap();
    let service = ServiceRouteId::Claude;
    let route = ResolvedServiceRoute {
        service,
        domains: service_domains(service),
        target: ResolvedServiceTarget::FixedOutbound {
            internal_tag: make_internal_outbound_tag(service, 1, "fixture"),
            outbound: node("a1", &b),
            source_profile_id: "b".into(),
            original_tag: "a1".into(),
        },
    };
    // A local-only hosts resolver exercises the managed Global LAN exception.
    // The direct sentinel is an HTTP sink, so neither success nor a failure
    // can cause these probes to reach the public Internet.
    let mut with_dns = doc.clone();
    with_dns["dns"] = json!({"servers":[{"type":"hosts","tag":"fixture","predefined":{"private.claude.ai":"127.0.0.1"}}]});
    with_dns["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"direct","tag":"direct"}));
    let mut lan_base = singbox_compiler::compile_profile(
        "a",
        &with_dns.to_string(),
        SourceKind::SingBoxJson,
        &[],
        &settings,
        Some(&runtime),
        None,
    )
    .unwrap();
    let mut found = false;
    for rule in lan_base.compiled_json["route"]["rules"]
        .as_array_mut()
        .unwrap()
    {
        if singbox_compiler::is_global_lan_rule(rule) {
            rule["outbound"] = json!("sentinel");
            found = true;
        }
    }
    assert!(found);
    let mut lan_doc = apply_service_routes(&lan_base, std::slice::from_ref(&route), &settings)
        .unwrap()
        .output
        .compiled_json;
    exit_protection::install(
        &mut lan_doc,
        &Policy {
            mode: Mode::Confirm,
            services: [Service::Openai].into(),
        },
        Some("fixture"),
    )
    .unwrap();
    let lan_path = work.path().join("lan.json");
    std::fs::write(&lan_path, serde_json::to_vec(&lan_doc).unwrap()).unwrap();
    preflight_check_config(&bin, &lan_path).await.unwrap();
    let mut lan_core = ManagedKernelProcess::spawn_and_probe(
        "isolated".into(),
        bin.clone(),
        lan_path,
        work.path().into(),
        api.clone(),
        secret.clone(),
        port,
    )
    .await
    .unwrap();
    lan_core.api_client.set_named_mode("global").await.unwrap();
    denied(port, "private.claude.ai", &[&a1, &a2, &b, &direct]).await;
    lan_core.shutdown().await.unwrap();
    let output = apply_service_routes(&base, &[route], &settings)
        .unwrap()
        .output;
    doc = serde_json::from_str(&output.compiled_pretty).unwrap();
    assert_eq!(doc, output.compiled_json);
    let policy = Policy {
        mode: Mode::Confirm,
        services: [Service::Openai].into(),
    };
    exit_protection::install(&mut doc, &policy, Some("fixture")).unwrap();
    let path = work.path().join("service.json");
    std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
    preflight_check_config(&bin, &path).await.unwrap();
    let mut child = ManagedKernelProcess::spawn_and_probe(
        "isolated".into(),
        bin,
        path,
        work.path().into(),
        api,
        secret,
        port,
    )
    .await
    .unwrap();
    let ctl = &child.api_client;
    let target = Service::Claude.host();
    let control = Service::Openai.host();
    let sinks = [&a1, &a2, &b, &direct];
    reaches(port, control, &a1).await;
    let (mut client, mut old) = reaches(port, target, &b).await;
    ctl.select_proxy("choose", "a2").await.unwrap();
    reaches(port, control, &a2).await;
    reaches(port, "CLAUDE.AI.", &b).await;
    reaches(port, "notclaude.ai", &a2).await;
    denied(port, "deny.claude.ai", &sinks).await;
    ctl.set_named_mode("direct").await.unwrap();
    denied(port, target, &sinks).await;
    reaches(port, control, &direct).await;
    // Record existing-connection semantics independently from new connections.
    let survived = matches!(
        timeout(Duration::from_secs(1), async {
            client.write_all(b"x").await.ok()?;
            old.read_u8().await.ok()
        })
        .await,
        Ok(Some(b'x'))
    );
    eprintln!("old CONNECT still usable after mode switch: {survived}");
    ctl.close_all_connections().await.unwrap();
    assert!(
        matches!(
            timeout(Duration::from_secs(2), old.read_u8()).await,
            Ok(Err(_))
        ),
        "old connection not closed"
    );
    for mode in ["global", "rule"] {
        ctl.set_named_mode(mode).await.unwrap();
        reaches(port, target, &b).await;
        reaches(port, control, &a2).await;
        ctl.set_named_mode(&Service::Openai.alias("fixture", mode))
            .await
            .unwrap();
        reaches(port, target, &b).await;
    }
    ctl.set_named_mode(&Service::Openai.alias("fixture", "direct"))
        .await
        .unwrap();
    denied(port, target, &sinks).await;
    ctl.set_named_mode("rule").await.unwrap();
    drop(b);
    denied(port, target, &[&a1, &a2, &direct]).await;
    reaches(port, control, &a2).await;
    child.shutdown().await.unwrap();
}
