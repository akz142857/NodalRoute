use super::*;
use crate::vault::VaultPaths;
use serde_json::json;
use singbox_manager::ClashApiClient;

fn fixture() -> (tempfile::TempDir, Orchestrator) {
    let dir = tempfile::tempdir().unwrap();
    let app =
        Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap()).unwrap();
    (dir, app)
}

fn fake_path() -> GuardPath {
    GuardPath {
        group: "dedicated".into(),
        current: "A".into(),
        members: vec!["A".into(), "B".into()],
        scope: "session".into(),
        group_id: "group".into(),
        client: ClashApiClient::new("127.0.0.1:1", "").unwrap(),
        port: 1,
        targets: HashMap::new(),
        observed: Default::default(),
    }
}

fn sample(service: &str, phase: &str) -> ServiceSample {
    let healthy = phase == "http";
    ServiceSample {
        service: service.into(),
        score: if healthy { 80 } else { 40 },
        transport_score: Some(if healthy { 80 } else { 40 }),
        phase: phase.into(),
        reachable: usize::from(healthy),
        total: 1,
        verified: true,
        ..ServiceSample::default()
    }
}

fn history(path: &GuardPath, age: i64) -> EvalHistoryPoint {
    EvalHistoryPoint {
        timestamp: (Utc::now() - chrono::Duration::seconds(age)).to_rfc3339(),
        node_key: Some(path.node_key("B")),
        active_ai_node: Some("B".into()),
        exit_ip: None,
        country_code: None,
        network_score: 90,
        claude_score: 90,
        gpt_score: 90,
        gemini_score: 90,
        antigravity_score: 90,
        avg_latency_ms: None,
        cf_challenged: false,
        scoring_mode: Default::default(),
        samples: vec![sample("openai", "http")],
    }
}

#[test]
fn shared_nested_and_interrupting_owners_are_ineligible() {
    let base = json!({"outbounds":[{"type":"http","tag":"A"},{"type":"http","tag":"B"},
        {"type":"selector","tag":"dedicated","outbounds":["A","B"]}],
        "route":{"final":"A","rules":[{"domain_suffix":["openai.com"],"outbound":"dedicated"}]}});
    let ok =
        |v: &serde_json::Value| path::bindings(v, "dedicated", &["A".into(), "B".into()]).is_some();
    assert!(ok(&base));
    let mut guarded = base.clone();
    guarded["route"]["rules"].as_array_mut().unwrap().insert(
        0, json!({"clash_mode":"direct","outbound":"direct"}),
    );
    let policy = crate::exit_protection::Policy {
        mode: crate::exit_protection::Mode::Confirm,
        ..Default::default()
    };
    singbox_compiler::exit_protection::install(&mut guarded, &policy, Some("test")).unwrap();
    assert!(ok(&guarded));
    guarded["route"]["rules"][1]["rules"][0]["clash_mode"] = json!("rule");
    assert!(!ok(&guarded));
    for (pointer, change) in [
        ("/outbounds/2/type", json!("urltest")),
        ("/outbounds/0/type", json!("selector")),
        ("/outbounds/1/type", json!("direct")),
        ("/route/final", json!("dedicated")),
        (
            "/route/rules/0/domain_suffix",
            json!(["openai.com", "evilopenai.com"]),
        ),
    ] {
        let mut bad = base.clone();
        *bad.pointer_mut(pointer).unwrap() = change;
        assert!(!ok(&bad), "{pointer}");
    }
    for exception in [
        json!({"ip_is_private":true,"domain_suffix":"openai.com","outbound":"direct"}),
        json!({"clash_mode":"direct","invert":true,"outbound":"direct"}),
    ] {
        let mut mixed = base.clone();
        mixed["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .insert(0, exception);
        assert!(!ok(&mixed));
    }
    let mut interrupt = base.clone();
    interrupt["outbounds"][2]["interrupt_exist_connections"] = json!(true);
    assert!(!ok(&interrupt));
    let mut shared = base.clone();
    shared["dns"] = json!({"servers":[{"detour":"dedicated"}]});
    assert!(!ok(&shared));
}

#[tokio::test]
async fn a_challenged_web_check_cannot_be_the_only_control_for_failover() {
    let (_dir, app) = fixture();
    let mut data = app.data.write().await;
    let path = fake_path();
    data.eval_history.points = [30, 120, 300].map(|age| history(&path, age)).into();
    let mut web = sample("claude", "challenge");
    web.reachable = 1;
    for _ in 0..3 {
        let advice = plan(
            &mut data,
            Some(&path),
            vec![sample("openai", "connect"), web.clone()],
            Utc::now(),
        );
        assert!(advice.candidate.is_none());
        assert_eq!(advice.reason, "skipped");
        assert_eq!(data.consecutive_guard_breaches, 0);
    }
    for expected in ["observe", "suggest"] {
        let advice = plan(
            &mut data,
            Some(&path),
            vec![sample("openai", "connect"), web.clone(), sample("gemini", "http")],
            Utc::now(),
        );
        assert_eq!(advice.reason, expected);
    }
}

#[tokio::test]
async fn same_service_verified_path_and_fresh_history_are_required() {
    let (_dir, app) = fixture();
    let mut data = app.data.write().await;
    let mut path = fake_path();
    data.eval_history.points = [30, 120, 300].map(|age| history(&path, age)).into();
    let run =
        |d: &mut OrchestratorData, path: &GuardPath, service: &str, phase: &str, control: &str| {
            plan(
                d,
                Some(path),
                vec![sample(service, phase), sample("gemini", control)],
                Utc::now(),
            )
        };
    for phase in [
        "rate",
        "auth",
        "forbidden",
        "provider",
        "challenge",
        "unknown",
        "http",
    ] {
        assert!(
            run(&mut data, &path, "openai", phase, "http")
                .candidate
                .is_none()
        );
    }
    assert_eq!(
        run(&mut data, &path, "openai", "connect", "connect").reason,
        "offline"
    );
    assert_eq!(
        run(&mut data, &path, "claude", "tls", "http").reason,
        "observe"
    );
    assert_eq!(
        run(&mut data, &path, "openai", "tls", "http").reason,
        "observe"
    );
    let advice = run(&mut data, &path, "openai", "connect", "http");
    assert_eq!(advice.reason, "suggest");
    assert_eq!(advice.candidate.as_deref(), Some("B"));
    assert_eq!(advice.candidate_samples, 3);
    data.eval_history.points[0].samples[0].verified = false;
    assert_eq!(
        run(&mut data, &path, "openai", "dns", "http").reason,
        "insufficient"
    );
    data.eval_history.points = [750, 830, 940].map(|age| history(&path, age)).into();
    assert_eq!(
        run(&mut data, &path, "openai", "tls", "http").reason,
        "insufficient"
    );
    data.eval_history.points = [30, 120, 300].map(|age| history(&path, age)).into();
    path.scope = "same-node-other-profile-or-network".into();
    for _ in 0..3 {
        assert!(
            run(&mut data, &path, "openai", "tls", "http")
                .candidate
                .is_none()
        );
    }
    let previous = data.ai_guard.network;
    let old_route = data.eval_route;
    app.invalidate_eval_network(&mut data);
    assert_ne!(previous, data.ai_guard.network);
    assert_ne!(old_route, data.eval_route);
    assert_eq!(data.consecutive_guard_breaches, 0);
}

#[tokio::test]
async fn cooldown_hourly_cap_and_clock_reversal_survive_clearing_history() {
    let (_dir, app) = fixture();
    let now = Utc::now();
    let gate = Gate {
        authorized: None,
        attempts: HashMap::from([(
            "group".into(),
            vec![now - chrono::Duration::minutes(5), now],
        )]),
    };
    let data = app.data.read().await;
    gate.save(&data).unwrap();
    drop(data);
    app.clear_eval_history().await.unwrap();
    let data = app.data.read().await;
    let gate = Gate::read(&data).unwrap();
    assert!(!gate.available("group", now - chrono::Duration::hours(1)));
    assert!(!gate.available("group", now + chrono::Duration::seconds(179)));
    assert!(!gate.available("group", now + chrono::Duration::seconds(181)));
    assert!(gate.available("group", now + chrono::Duration::hours(1)));
    assert!(gate.available("other", now));
}

#[tokio::test]
async fn health_requires_positive_control_and_rechecks_ambiguous_api_denials() {
    use execute::Probe;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    assert!(Probe::target("https://api.openai.com/v1/models") == Probe::Api);
    assert!(Probe::target("https://api.openai.com/unknown") == Probe::Web);
    for (kind, status, retry, challenged, expected) in [
        (Probe::Control, 200, None, false, true),
        (Probe::Control, 302, None, false, false),
        (Probe::Control, 403, None, false, false),
        (Probe::Control, 401, None, false, false),
        (Probe::Control, 405, None, false, false),
        (Probe::Web, 403, None, false, false),
        (Probe::Web, 401, None, false, false),
        (Probe::Api, 401, None, false, true),
        (Probe::Api, 405, None, false, true),
        (Probe::Api, 403, Some(403), false, false),
        (Probe::Api, 400, Some(400), false, false),
        (Probe::Api, 403, Some(401), false, true),
        (Probe::Api, 400, Some(200), false, true),
        (Probe::Api, 403, Some(0), false, false),
        (Probe::Api, 403, None, true, false),
        (Probe::Api, 200, None, true, false),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for (method, code) in [("HEAD", Some(status)), ("GET", retry)] {
                let Some(code) = code else { break };
                let (sock, _) = listener.accept().await.unwrap();
                let mut input = BufReader::new(sock);
                let mut line = String::new();
                input.read_line(&mut line).await.unwrap();
                assert!(line.starts_with(method));
                while !line.is_empty() && line != "\r\n" {
                    line.clear();
                    input.read_line(&mut line).await.unwrap();
                }
                if code == 0 {
                    return;
                }
                let cf = if challenged {
                    "cf-mitigated: challenge\r\n"
                } else {
                    ""
                };
                let body = if method == "GET" && matches!(code, 400 | 403) {
                    "unsupported_country"
                } else {
                    ""
                };
                let reply = format!(
                    "HTTP/1.1 {code} Test\r\n{cf}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                input.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let result = execute::health(port, "http://service.test/", kind).await;
        assert_eq!(result, Some(expected), "status={status}, retry={retry:?}");
        tokio::time::timeout(std::time::Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
async fn real_selector_switch_rollback_and_manual_override() {
    use core_model::KernelSource;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    let (_dir, app) = fixture();
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    app.register_kernel("integration".into(), binary, KernelSource::CustomBinary)
        .await
        .unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    settings.ai_core_stability = false;
    // Keep this synthetic selector first among domain rules. The default
    // telemetry reject otherwise makes the dedicated-path proof decline it.
    settings.block_ads_telemetry = false;
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();
    let mut sinks = vec![];
    let mut observed = vec![];
    let failed = Arc::new(AtomicBool::new(false));
    let forbidden = Arc::new(AtomicUsize::new(0));
    for tag in ["A", "B", "direct"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        sinks.push(json!({"type":"http","tag":tag,"server":"127.0.0.1","server_port":listener.local_addr().unwrap().port()}));
        let calls = Arc::new(AtomicUsize::new(0));
        observed.push(calls.clone());
        let failed = failed.clone();
        let forbidden = forbidden.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let calls = calls.clone();
                let failed = failed.clone();
                let forbidden = forbidden.clone();
                tokio::spawn(async move {
                    let mut buf = [0; 2048];
                    let _ = sock.read(&mut buf).await;
                    calls.fetch_add(1, Ordering::SeqCst);
                    if sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_err() {
                        return;
                    }
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(std::time::Duration::from_millis(260)).await;
                    let status = if matches!(
                        (tag, forbidden.load(Ordering::SeqCst)),
                        ("B", 1) | ("direct", 2)
                    ) {
                        "403 Forbidden"
                    } else if tag == "B" && failed.load(Ordering::SeqCst) {
                        "503 Failed"
                    } else {
                        "200 OK"
                    };
                    let _=sock.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await;
                });
            }
        });
    }
    sinks.push(json!({"type":"selector","tag":"GLOBAL","outbounds":["direct"]}));
    sinks.push(json!({"type":"selector","tag":"Dedicated","outbounds":["A","B"]}));
    let profile = app
        .import_profile_text(
            "guard".into(),
            json!({
                "outbounds":sinks, "route":{"final":"GLOBAL","rules":[
                    {"domain_suffix":["openai.com"],"outbound":"Dedicated"}]}
            })
            .to_string(),
            None,
        )
        .await
        .unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    let initial = app.data.read().await.eval_route;
    let mut path = app.guard_path(initial).await;
    let port = path.as_ref().expect("flat dedicated selector").port;
    let target = "http://api.openai.com:443/";
    let control = "http://example.test:443/";
    assert_eq!(
        observe(
            &mut path,
            execute::health(port, target, execute::Probe::Api)
        )
        .await,
        Some(true)
    );
    let path = path.expect("new connections must be attributed");
    assert!(path.saw("api.openai.com"));
    let arm = || async {
        let mut data = app.data.write().await;
        Gate::default().save(&data).unwrap();
        let id = Uuid::new_v4().to_string();
        data.ai_guard.advice = Some(GuardAdvice {
            id: id.clone(),
            group: Some(path.group.clone()),
            current: Some(path.current.clone()),
            ..GuardAdvice::default()
        });
        drop(data);
        let mut config = AutoGuardConfig {
            auto_switch: true,
            ..AutoGuardConfig::default()
        };
        assert!(
            app.set_ai_guard_config(config.clone()).await.is_err(),
            "missing consent must fail"
        );
        config.approve_advice = Some(id);
        app.set_ai_guard_config(config).await.unwrap();
        let mut data = app.data.write().await;
        data.eval_history.points = [30, 120, 300].map(|age| history(&path, age)).into();
        for expected in ["observe", "verify"] {
            let advice = plan(
                &mut data,
                Some(&path),
                vec![sample("openai", "connect"), sample("gemini", "http")],
                Utc::now(),
            );
            assert_eq!(advice.reason, expected);
            data.ai_guard.advice = Some(advice);
        }
        data.eval_route
    };
    let mut event = AutoGuardEvent {
        id: "".into(),
        kind: "alert".into(),
        group_name: None,
        from_node: None,
        to_node: None,
        worst_service: "openai".into(),
        worst_score: 20,
        threshold: 60,
        message: "".into(),
        timestamp: Utc::now().to_rfc3339(),
    };
    let mut existing = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    existing
        .write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut response = [0; 256];
    let n = existing.read(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response[..n]).contains("200"));
    let generation = arm().await;
    assert!(app.switch_ai_group_to_best_node("stale").await.is_err());
    app.switch_and_verify(generation, &path, "B", target, control, &mut event)
        .await;
    assert_eq!(event.kind, "auto_switched");
    existing
        .write_all(b"HEAD / HTTP/1.1\r\nHost: api.openai.com\r\n\r\n")
        .await
        .unwrap();
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        existing.read(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        String::from_utf8_lossy(&response[..n]).contains("200"),
        "old stream must survive a switch"
    );
    assert!(path.owns("B").await);
    assert_eq!(
        observed
            .iter()
            .map(|x| x.load(Ordering::SeqCst))
            .collect::<Vec<_>>(),
        vec![2, 1, 1]
    );
    assert!(app.select_proxy("Dedicated", "not-a-member").await.is_err());
    assert!(app.get_settings().await.ai_guard.auto_switch);
    assert!(path.owns("B").await);
    app.select_proxy("Dedicated", "A").await.unwrap();
    assert!(!app.get_settings().await.ai_guard.auto_switch);
    for denied in [1, 2] {
        forbidden.store(denied, Ordering::SeqCst);
        app.switch_and_verify(arm().await, &path, "B", target, control, &mut event)
            .await;
        assert_eq!(event.kind, "rolled_back");
        assert!(path.owns("A").await);
        let data = app.data.read().await;
        assert!(!data.state.settings.ai_guard.auto_switch);
        assert!(Gate::read(&data).unwrap().authorized.is_none());
    }
    forbidden.store(0, Ordering::SeqCst);
    failed.store(true, Ordering::SeqCst);
    app.switch_and_verify(arm().await, &path, "B", target, control, &mut event)
        .await;
    assert_eq!(event.kind, "rolled_back");
    assert!(path.owns("A").await);
    assert!(!app.get_settings().await.ai_guard.auto_switch);
    let generation = arm().await;
    let before_manual = observed[1].load(Ordering::SeqCst);
    let manual = async {
        while observed[1].load(Ordering::SeqCst) == before_manual {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        app.select_proxy("Dedicated", "B").await.unwrap();
    };
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        tokio::join!(
            app.switch_and_verify(generation, &path, "B", target, control, &mut event),
            manual
        );
    })
    .await
    .unwrap();
    assert!(
        path.owns("B").await,
        "manual choice must win, even when verification failed"
    );
    assert!(!app.get_settings().await.ai_guard.auto_switch);
    app.stop_kernel().await.unwrap();
}

#[test]
fn endpoint_phases_do_not_convert_http_denials_or_challenges_into_transport_failures() {
    let mut service: AiServiceReadiness = serde_json::from_value(json!({
        "id":"openai","name":"OpenAI","region_note":"","status":"warning","endpoints":[]
    }))
    .unwrap();
    let empty = summarize(&service, None);
    assert_eq!(empty.phase, "unknown");
    assert!(empty.p50_ms.is_none() && empty.p95_ms.is_none() && !empty.verified);
    let endpoint = |code: u16, ms: u64| AiEndpointProbe {
        name: "web".into(),
        host: "chatgpt.com".into(),
        reachable: true,
        status_code: Some(code),
        latency_ms: Some(ms),
        timing: None,
        cf_mitigated: None,
        geo_blocked: false,
        error: None,
    };
    for (code, phase) in [
        (200, "http"),
        (401, "auth"),
        (403, "forbidden"),
        (429, "rate"),
        (503, "provider"),
    ] {
        service.endpoints = vec![endpoint(code, 120), endpoint(200, 80), endpoint(200, 500)];
        let sample = summarize(&service, None);
        assert_eq!(sample.phase, phase);
        assert_eq!((sample.p50_ms, sample.p95_ms), (Some(120), Some(500)));
        assert!(!sample.verified);
    }
    service.endpoints = vec![endpoint(200, 80)];
    service.endpoints[0].cf_mitigated = Some("challenge".into());
    assert_eq!(summarize(&service, None).phase, "challenge");
    for (error, phase) in [
        ("DNS", "dns"),
        ("TLS", "tls"),
        ("Timeout", "connect"),
        ("Redirect", "unknown"),
        ("Unknown", "unknown"),
    ] {
        service.endpoints = vec![AiEndpointProbe {
            reachable: false,
            status_code: None,
            error: Some(error.into()),
            ..endpoint(200, 80)
        }];
        assert_eq!(summarize(&service, None).phase, phase);
    }
    service.official_indicator = Some("major".into());
    assert_eq!(summarize(&service, None).phase, "provider");
}

#[test]
fn deduplicates_replays_and_requires_ten_point_margin() {
    let path = fake_path();
    let mut failed = sample("openai", "dns");
    failed.transport_score = Some(59);
    let mut points = [30, 120, 300].map(|age| history(&path, age));
    for p in &mut points {
        p.samples[0].transport_score = Some(68);
    }
    assert_eq!(candidate(&path, &points, &failed, 60, Utc::now()), None);
    for p in &mut points {
        p.samples[0].transport_score = Some(69);
    }
    assert_eq!(
        candidate(&path, &points, &failed, 60, Utc::now()),
        Some(("B".into(), 69, 3))
    );
    points[2] = points[1].clone();
    assert_eq!(candidate(&path, &points, &failed, 60, Utc::now()), None);
}

#[test]
fn latest_score_depends_on_timestamp_and_conflicting_replays_cannot_win() {
    let path = fake_path();
    let failed = sample("openai", "connect");
    let mut points = [30, 120, 300].map(|age| history(&path, age)).to_vec();
    points[0].samples[0].transport_score = Some(55);
    for _ in 0..3 {
        assert!(candidate(&path, &points, &failed, 60, Utc::now()).is_none());
        points.rotate_left(1);
    }
    points.push(points[0].clone());
    points[0].samples[0].transport_score = Some(85);
    assert!(candidate(&path, &points, &failed, 60, Utc::now()).is_none());
    points.reverse();
    assert!(candidate(&path, &points, &failed, 60, Utc::now()).is_none());
}

#[test]
fn attribution_rejects_ambiguous_future_and_wrong_port_connections() {
    let mut path = fake_path();
    let now = Utc::now();
    let host = "api.openai.com";
    path.targets.insert(host.into(), format!("https://{host}"));
    let mut c = core_model::ConnectionRecord {
        host: host.into(),
        source_ip: String::new(),
        source_port: String::new(),
        destination_port: "443".into(),
        network: "tcp".into(),
        id: "same".into(),
        start: now.to_rfc3339(),
        chains: vec![path.current.clone(), path.group.clone()],
        rule: String::new(),
        rule_payload: String::new(),
        process: None,
        destination_ip: String::new(),
        upload: 0,
        download: 0,
    };
    for _ in 0..2 {
        assert!(path.observe_connection(c.clone(), now, now));
    }
    c.id = "other".into();
    assert!(!path.observe_connection(c.clone(), now, now));
    c.id = "same".into();
    c.destination_port = "8080".into();
    assert!(!path.observe_connection(c.clone(), now, now));
    c.destination_port = "443".into();
    c.start = (now + chrono::Duration::seconds(60)).to_rfc3339();
    assert!(!path.observe_connection(c, now, now));
}

#[tokio::test]
async fn ordinary_settings_cannot_rearm_or_overwrite_the_dedicated_guard() {
    let (_root, app) = fixture();
    let mut stale = app.get_settings().await;
    let mut approved = stale.ai_guard.clone();
    approved.enabled = true;
    approved.threshold = 71;
    approved.auto_switch = false;
    app.set_ai_guard_config(approved).await.unwrap();
    stale.ai_guard.auto_switch = true;
    stale.ai_guard.threshold = 45;
    let saved = app.update_settings(stale).await.unwrap();
    assert!(!saved.ai_guard.auto_switch);
    assert_eq!(saved.ai_guard.threshold, 71);
}

#[tokio::test]
async fn e09_reputation_and_geoip_changes_never_alter_guard_control_decisions() {
    let (_dir, app) = fixture();
    let now = Utc::now();
    let mut path = fake_path();
    for host in ["chatgpt.com", "api.openai.com", "gemini.google.com"] {
        path.targets.insert(host.into(), format!("https://{host}"));
        let conn = core_model::ConnectionRecord {
            host: host.into(),
            source_ip: String::new(),
            source_port: String::new(),
            destination_port: "443".into(),
            network: "tcp".into(),
            id: format!("id-{host}"),
            start: now.to_rfc3339(),
            chains: vec!["A".into(), "dedicated".into()],
            rule: String::new(),
            rule_payload: String::new(),
            process: None,
            destination_ip: String::new(),
            upload: 0,
            download: 0,
        };
        assert!(path.observe_connection(conn, now, now));
    }

    let make_report = |openai_eps: Vec<AiEndpointProbe>,
                       bad_reputation: bool,
                       cf_challenged: bool|
     -> AiReadinessReport {
        serde_json::from_value(json!({
            "via_proxy": true,
            "network_score": if bad_reputation { 15 } else { 96 },
            "risk_score": if bad_reputation { 12 } else { 96 },
            "risk_label": "",
            "risk_reasons": [],
            "dnsbl_hits": if bad_reputation { 6 } else { 0 },
            "dnsbl_total": 13,
            "tor_exit": bad_reputation,
            "proxycheck_risk": if bad_reputation { 95 } else { 0 },
            "ipapi_abuser": bad_reputation,
            "abuseipdb_confidence": if bad_reputation { 100 } else { 0 },
            "env_consistency": { "notes": [] },
            "services": [
                {
                    "id": "openai",
                    "name": "ChatGPT",
                    "score": if bad_reputation { 12 } else { 88 },
                    "ip_type": if bad_reputation { "Tor 退出节点" } else { "住宅 / 宽带 ISP" },
                    "risk_source_score": if bad_reputation { 95 } else { 0 },
                    "dnsbl_hits": if bad_reputation { 6 } else { 0 },
                    "dnsbl_total": 13,
                    "tor_exit": bad_reputation,
                    "cf_challenged": cf_challenged,
                    "region_note": "",
                    "status": if bad_reputation { "error" } else { "ok" },
                    "endpoints": openai_eps
                },
                {
                    "id": "gemini",
                    "name": "Gemini",
                    "score": if bad_reputation { 20 } else { 95 },
                    "ip_type": if bad_reputation { "机房 / 数据中心" } else { "住宅 / 宽带 ISP" },
                    "region_note": "",
                    "status": "ok",
                    "endpoints": [
                        {
                            "name": "Gemini Web",
                            "host": "gemini.google.com",
                            "reachable": true,
                            "status_code": 200,
                            "latency_ms": 180,
                            "cf_mitigated": null,
                            "geo_blocked": false,
                            "error": null
                        }
                    ]
                }
            ],
            "generated_at": now.to_rfc3339()
        }))
        .unwrap()
    };

    // 1) Healthy endpoints: severe reputation/GeoIP drop or WAF challenge must NOT trigger guard
    let healthy_eps = vec![
        AiEndpointProbe {
            name: "ChatGPT Web".into(),
            host: "chatgpt.com".into(),
            reachable: true,
            status_code: Some(200),
            latency_ms: Some(180),
            timing: None,
            cf_mitigated: None,
            geo_blocked: false,
            error: None,
        },
        AiEndpointProbe {
            name: "OpenAI API".into(),
            host: "api.openai.com".into(),
            reachable: true,
            status_code: Some(200),
            latency_ms: Some(200),
            timing: None,
            cf_mitigated: None,
            geo_blocked: false,
            error: None,
        },
    ];
    let clean_samples = samples(&make_report(healthy_eps.clone(), false, false), Some(&path));
    let bad_rep_samples = samples(&make_report(healthy_eps.clone(), true, false), Some(&path));
    let waf_samples = samples(&make_report(healthy_eps, true, true), Some(&path));
    assert_eq!(clean_samples[0].transport_score, Some(100));
    assert_eq!(bad_rep_samples[0].transport_score, Some(100));
    assert_ne!(clean_samples[0].score, bad_rep_samples[0].score);

    let mut data = app.data.write().await;
    // Candidate B has low display score (30) due to hosting/GeoIP, but healthy transport_score (94)
    let mut cand_points = [30, 120, 300].map(|age| history(&path, age));
    for pt in &mut cand_points {
        pt.samples[0].score = 30;
        pt.samples[0].transport_score = Some(94);
    }
    data.eval_history.points = cand_points.into();

    for batch in [clean_samples, bad_rep_samples, waf_samples] {
        let advice = plan(&mut data, Some(&path), batch, now);
        assert_eq!(advice.reason, "stable");
        assert!(advice.candidate.is_none());
        assert_eq!(data.consecutive_guard_breaches, 0);
    }

    // 2) Partial transport failure (1/2 timeout -> transport_score=50 < 60):
    //    reputation differences must yield identical guard decisions and candidate_score
    let partial_eps = vec![
        AiEndpointProbe {
            name: "ChatGPT Web".into(),
            host: "chatgpt.com".into(),
            reachable: false,
            status_code: None,
            latency_ms: Some(1000),
            timing: None,
            cf_mitigated: None,
            geo_blocked: false,
            error: Some("Timeout".into()),
        },
        AiEndpointProbe {
            name: "OpenAI API".into(),
            host: "api.openai.com".into(),
            reachable: true,
            status_code: Some(200),
            latency_ms: Some(200),
            timing: None,
            cf_mitigated: None,
            geo_blocked: false,
            error: None,
        },
    ];
    let partial_clean = samples(&make_report(partial_eps.clone(), false, false), Some(&path));
    let partial_bad = samples(&make_report(partial_eps, true, false), Some(&path));
    assert_eq!(partial_clean[0].transport_score, Some(50));
    assert_eq!(partial_bad[0].transport_score, Some(50));

    let a1 = plan(&mut data, Some(&path), partial_clean.clone(), now);
    let a2 = plan(&mut data, Some(&path), partial_clean, now);
    data.consecutive_guard_breaches = 0;
    data.ai_guard.streak = None;
    let b1 = plan(&mut data, Some(&path), partial_bad.clone(), now);
    let b2 = plan(&mut data, Some(&path), partial_bad, now);

    assert_eq!(a1.reason, "observe");
    assert_eq!(b1.reason, "observe");
    assert_eq!(a2.reason, "suggest");
    assert_eq!(b2.reason, "suggest");
    assert_eq!(a2.candidate.as_deref(), Some("B"));
    assert_eq!(b2.candidate.as_deref(), Some("B"));
    assert_eq!(a2.candidate_score, Some(94));
    assert_eq!(b2.candidate_score, Some(94));
}

#[tokio::test]
async fn e09_authorized_positive_control_enforces_consent_control_verification_and_cooldown() {
    let (_dir, app) = fixture();
    let now = Utc::now();
    let path = fake_path();
    let mut data = app.data.write().await;

    let mut cand_points = [30, 120, 300].map(|age| history(&path, age));
    for pt in &mut cand_points {
        pt.samples[0].score = 35;
        pt.samples[0].transport_score = Some(95);
    }
    data.eval_history.points = cand_points.into();

    let failed = ServiceSample {
        service: "openai".into(),
        score: 70, // High display score cannot mask real transport failure
        transport_score: Some(0),
        phase: "connect".into(),
        reachable: 0,
        total: 2,
        verified: true,
        ..ServiceSample::default()
    };
    let control_ok = ServiceSample {
        service: "gemini".into(),
        score: 80,
        transport_score: Some(100),
        phase: "http".into(),
        reachable: 1,
        total: 1,
        verified: true,
        ..ServiceSample::default()
    };

    // 1) Unauthorized (auto_switch=false): reaches "suggest" only, never "verify"
    data.state.settings.ai_guard.auto_switch = false;
    assert_eq!(
        plan(
            &mut data,
            Some(&path),
            vec![failed.clone(), control_ok.clone()],
            now
        )
        .reason,
        "observe"
    );
    let unauth = plan(
        &mut data,
        Some(&path),
        vec![failed.clone(), control_ok.clone()],
        now,
    );
    assert_eq!(unauth.reason, "suggest");
    assert!(!unauth.armed);

    // 2) Explicitly authorized (auto_switch=true + matching Gate.authorized): reaches "verify"
    data.state.settings.ai_guard.auto_switch = true;
    Gate {
        authorized: Some(path.group_id.clone()),
        attempts: HashMap::new(),
    }
    .save(&data)
    .unwrap();
    data.consecutive_guard_breaches = 0;
    data.ai_guard.streak = None;
    assert_eq!(
        plan(
            &mut data,
            Some(&path),
            vec![failed.clone(), control_ok.clone()],
            now
        )
        .reason,
        "observe"
    );
    let auth = plan(
        &mut data,
        Some(&path),
        vec![failed.clone(), control_ok.clone()],
        now,
    );
    assert_eq!(auth.reason, "verify");
    assert!(auth.armed);
    assert_eq!(auth.candidate.as_deref(), Some("B"));
    assert_eq!(auth.candidate_score, Some(95));

    // 3) Control service offline -> "offline" (never "verify")
    let mut control_down = control_ok.clone();
    control_down.reachable = 0;
    control_down.phase = "connect".into();
    assert_eq!(
        plan(
            &mut data,
            Some(&path),
            vec![failed.clone(), control_down],
            now
        )
        .reason,
        "offline"
    );

    // 4) Unverified failure sample -> "unverified" (never "verify")
    let mut unverified = failed.clone();
    unverified.verified = false;
    assert_eq!(
        plan(
            &mut data,
            Some(&path),
            vec![unverified, control_ok.clone()],
            now
        )
        .reason,
        "unverified"
    );

    // 5) Active cooldown -> "cooldown" (never "verify")
    Gate {
        authorized: Some(path.group_id.clone()),
        attempts: HashMap::from([(
            path.group_id.clone(),
            vec![now - chrono::Duration::seconds(60)],
        )]),
    }
    .save(&data)
    .unwrap();
    data.consecutive_guard_breaches = 0;
    data.ai_guard.streak = None;
    assert_eq!(
        plan(
            &mut data,
            Some(&path),
            vec![failed.clone(), control_ok.clone()],
            now
        )
        .reason,
        "observe"
    );
    assert_eq!(
        plan(&mut data, Some(&path), vec![failed, control_ok], now).reason,
        "cooldown"
    );
}

#[tokio::test]
async fn display_reputation_cannot_arm_a_switch_or_change_candidate_selection() {
    let (_dir, app) = fixture();
    let mut data = app.data.write().await;
    let path = fake_path();
    data.state.settings.ai_guard.auto_switch = true;
    let mut svc: AiServiceReadiness = serde_json::from_value(json!({
        "id":"openai","name":"OpenAI","region_note":"","status":"warning",
        "endpoints":[{"name":"web","host":"chatgpt.com","reachable":false,
            "geo_blocked":false,"error":"TLS"}]
    }))
    .unwrap();
    for armed in [false, true] {
        Gate {
            authorized: armed.then(|| path.group_id.clone()),
            attempts: HashMap::new(),
        }
        .save(&data)
        .unwrap();
        for display in [0, 100] {
            data.eval_history.points = [30, 120, 300].map(|age| history(&path, age)).into();
            for point in &mut data.eval_history.points {
                point.samples[0].score = 100 - display;
            }
            svc.score = display;
            svc.ip_type = if display == 0 {
                "机房 / 数据中心"
            } else {
                "类型未知"
            }
            .into();
            let mut failure = summarize(&svc, None);
            assert_eq!(failure.transport_score, Some(0));
            let decide = |d: &mut OrchestratorData, failed: &ServiceSample| {
                plan(
                    d,
                    Some(&path),
                    vec![failed.clone(), sample("gemini", "http")],
                    Utc::now(),
                )
            };
            assert_eq!(decide(&mut data, &failure).reason, "unverified");
            failure.verified = true;
            assert_eq!(decide(&mut data, &failure).reason, "observe");
            let next = decide(&mut data, &failure);
            assert_eq!(next.reason, if armed { "verify" } else { "suggest" });
            assert_eq!(next.candidate.as_deref(), Some("B"));
            data.eval_history.points[0].samples[0].transport_score = None;
            assert_eq!(decide(&mut data, &failure).reason, "insufficient");
        }
    }
}

#[tokio::test]
async fn e10_scoring_version_and_restart_invalidate_candidate_and_streak() {
    let (_dir, app) = fixture();
    let mut data = app.data.write().await;
    let mut path = fake_path();
    path.scope = path::control_epoch(&data);
    data.eval_history.points = [30, 120, 300].map(|age| history(&path, age)).into();
    let run = |d: &mut OrchestratorData, p: &GuardPath| {
        plan(d, Some(p), vec![sample("openai", "tls"), sample("gemini", "http")], Utc::now())
    };
    assert_eq!(run(&mut data, &path).reason, "observe");
    let old = path.scope.clone();
    data.scoring_policy.policy.version.push_str("-next");
    path.scope = path::control_epoch(&data);
    assert_ne!(path.scope, old);
    assert_eq!(run(&mut data, &path).reason, "observe");
    assert_eq!(run(&mut data, &path).reason, "insufficient");
    let prior = path.scope.clone();
    data.ai_guard = GuardState::default();
    path.scope = path::control_epoch(&data);
    assert_ne!(path.scope, prior);
    assert_eq!(run(&mut data, &path).reason, "observe");
}

#[tokio::test]
async fn e09_shadow_score_prior_risk_and_display_smoothing_never_alter_guard_control() {
    let (_dir, app) = fixture();
    let now = Utc::now();
    let mut path = fake_path();
    for host in ["chatgpt.com", "api.openai.com", "gemini.google.com"] {
        path.targets.insert(host.into(), format!("https://{host}"));
        let conn = core_model::ConnectionRecord {
            host: host.into(),
            source_ip: String::new(),
            source_port: String::new(),
            destination_port: "443".into(),
            network: "tcp".into(),
            id: format!("id-{host}"),
            start: now.to_rfc3339(),
            chains: vec!["A".into(), "dedicated".into()],
            rule: String::new(),
            rule_payload: String::new(),
            process: None,
            destination_ip: String::new(),
            upload: 0,
            download: 0,
        };
        assert!(path.observe_connection(conn, now, now));
    }

    let make_report = |openai_eps: Vec<AiEndpointProbe>,
                       shadow_score: u8,
                       prior_unconfirmed: bool,
                       bad_reputation: bool|
     -> AiReadinessReport {
        let ip_purity = if prior_unconfirmed {
            serde_json::Value::Null
        } else {
            json!(shadow_score)
        };
        let net_shadow = json!({
            "algorithm_version": core_model::SHADOW_SCORING_VERSION,
            "policy_version": "v3.1",
            "scoring_mode": "balanced",
            "legacy_score": if bad_reputation { 20 } else { 96 },
            "shadow_score": shadow_score,
            "delta": i16::from(shadow_score) - if bad_reputation { 20 } else { 96 },
            "ip_purity_score": ip_purity,
            "gate_waf_score": 100,
            "link_quality_score": 90,
            "categories": [],
            "display_only_signals": ["proxycheck.io 综合风险分 88/100（未知口径，仅展示不与细项叠加）"]
        });
        let svc_shadow = json!({
            "algorithm_version": core_model::SHADOW_SCORING_VERSION,
            "policy_version": "v3.1",
            "scoring_mode": "balanced",
            "legacy_score": if bad_reputation { 15 } else { 92 },
            "shadow_score": shadow_score,
            "delta": i16::from(shadow_score) - if bad_reputation { 15 } else { 92 },
            "ip_purity_score": ip_purity,
            "gate_waf_score": 100,
            "link_quality_score": 90,
            "categories": [],
            "display_only_signals": []
        });
        let prior_sources: Vec<&str> = if prior_unconfirmed {
            vec!["dnsbl"]
        } else {
            vec![]
        };
        let svc_evidence = json!({
            "schema_version": core_model::EXIT_EVIDENCE_SCHEMA_VERSION,
            "target": {
                "kind": "service_host",
                "service_id": "openai",
                "host": "chatgpt.com",
                "ip": "198.51.100.10",
                "address_family": "ipv4",
                "probe_method": "service_cf_trace",
                "route_generation": 1,
                "auth_generation": 1,
                "proves_live_exit": true
            },
            "sources": [],
            "coverage": {
                "total_sources": 1, "answered_sources": 1, "positive_sources": 1,
                "negative_sources": 0, "failed_sources": 0, "timeout_sources": 0,
                "disabled_sources": 0, "unsupported_sources": 0
            },
            "verdict": {
                "network_type": { "kind": "unknown", "label": "类型未知", "conflict": false, "supporting_sources": [] },
                "proxy_attribute": { "conflict": false, "supporting_sources": [] },
                "location": { "observed_location_conflict": false, "supporting_sources": [] },
                "reputation": {
                    "has_risk_signal": if bad_reputation { Some(true) } else { None },
                    "prior_risk_unconfirmed": prior_unconfirmed,
                    "prior_risk_sources": prior_sources,
                    "conflict": false,
                    "supporting_sources": []
                }
            },
            "stale": false
        });
        serde_json::from_value(json!({
            "via_proxy": true,
            "scoring_version": "v3.1",
            "scoring_mode": "balanced",
            "network_score": if bad_reputation { 20 } else { 96 },
            "risk_score": if bad_reputation { 20 } else { 96 },
            "risk_label": "",
            "risk_reasons": [],
            "avg_latency_ms": 2200,
            "jitter_ms": 200,
            "shadow_score": net_shadow,
            "env_consistency": { "notes": [] },
            "services": [
                {
                    "id": "openai",
                    "name": "ChatGPT",
                    "score": if bad_reputation { 15 } else { 92 },
                    "ip_type": if bad_reputation { "机房 / 数据中心" } else { "类型未知" },
                    "dnsbl_hits": if bad_reputation { 4 } else { 0 },
                    "dnsbl_total": 13,
                    "tor_exit": bad_reputation,
                    "cf_challenged": false,
                    "region_note": "",
                    "status": if bad_reputation || prior_unconfirmed { "warning" } else { "ok" },
                    "shadow_score": svc_shadow,
                    "exit_evidence": svc_evidence,
                    "endpoints": openai_eps
                },
                {
                    "id": "gemini",
                    "name": "Gemini",
                    "score": 90,
                    "region_note": "",
                    "status": "ok",
                    "endpoints": [{
                        "name": "Gemini Web",
                        "host": "gemini.google.com",
                        "reachable": true,
                        "status_code": 200,
                        "latency_ms": 150,
                        "cf_mitigated": null,
                        "geo_blocked": false,
                        "error": null
                    }]
                }
            ],
            "generated_at": now.to_rfc3339()
        }))
        .unwrap()
    };

    // 1) Fixed healthy transport: extreme shadow_score (0 vs 100), prior_risk_unconfirmed, and bad reputation
    //    produce identical pure transport samples and identical "stable" guard decisions.
    let healthy_eps = vec![
        AiEndpointProbe {
            name: "ChatGPT Web".into(),
            host: "chatgpt.com".into(),
            reachable: true,
            status_code: Some(200),
            latency_ms: Some(180),
            timing: None,
            cf_mitigated: None,
            geo_blocked: false,
            error: None,
        },
        AiEndpointProbe {
            name: "OpenAI API".into(),
            host: "api.openai.com".into(),
            reachable: true,
            status_code: Some(401),
            latency_ms: Some(200),
            timing: None,
            cf_mitigated: None,
            geo_blocked: false,
            error: None,
        },
    ];
    let mut data = app.data.write().await;
    data.eval_history.points = [30, 120, 300].map(|age| history(&path, age)).into();
    data.state.settings.ai_guard.auto_switch = true;
    Gate {
        authorized: Some(path.group_id.clone()),
        attempts: HashMap::new(),
    }
    .save(&data)
    .unwrap();

    for (shadow, prior_unc, bad_rep) in [
        (100, false, false),
        (0, false, true),
        (0, true, false),
        (45, true, true),
    ] {
        let rep = make_report(healthy_eps.clone(), shadow, prior_unc, bad_rep);
        let batch = samples(&rep, Some(&path));
        assert_eq!(batch[0].transport_score, Some(100));
        assert_eq!(batch[0].phase, "auth");
        let advice = plan(&mut data, Some(&path), batch, now);
        assert_eq!(advice.reason, "stable");
        assert!(advice.candidate.is_none());
        assert_eq!(data.consecutive_guard_breaches, 0);
    }

    // 2) Fixed real transport failure (1/2 connect timeout -> transport_score=50 < 60):
    //    shadow_score=100 vs shadow_score=0 and prior_risk_unconfirmed yield byte-for-byte
    //    identical breach counts, candidate selection, and authorized "verify" trigger.
    let failing_eps = vec![
        AiEndpointProbe {
            name: "ChatGPT Web".into(),
            host: "chatgpt.com".into(),
            reachable: false,
            status_code: None,
            latency_ms: Some(2500),
            timing: None,
            cf_mitigated: None,
            geo_blocked: false,
            error: Some("Timeout".into()),
        },
        AiEndpointProbe {
            name: "OpenAI API".into(),
            host: "api.openai.com".into(),
            reachable: true,
            status_code: Some(200),
            latency_ms: Some(2400),
            timing: None,
            cf_mitigated: None,
            geo_blocked: false,
            error: None,
        },
    ];
    let mut outcomes = Vec::new();
    for (shadow, prior_unc, bad_rep) in [(100, false, false), (0, true, true)] {
        data.consecutive_guard_breaches = 0;
        data.ai_guard.streak = None;
        let rep = make_report(failing_eps.clone(), shadow, prior_unc, bad_rep);
        // Extract raw transport samples BEFORE display performance smoothing (mirrors evaluation.rs).
        let raw_samples = samples(&rep, Some(&path));
        let mut smoothed = rep.clone();
        net_probe::scoring::ScoringEngine::default().stabilize_same_ip_report(&rep, &mut smoothed);
        assert_eq!(raw_samples[0].transport_score, Some(39));
        let step1 = plan(&mut data, Some(&path), raw_samples.clone(), now);
        let breaches_after_1 = data.consecutive_guard_breaches;
        let step2 = plan(&mut data, Some(&path), raw_samples, now);
        let breaches_after_2 = data.consecutive_guard_breaches;
        outcomes.push((
            step1.reason,
            breaches_after_1,
            step2.reason,
            step2.candidate,
            step2.candidate_score,
            breaches_after_2,
        ));
    }
    assert_eq!(outcomes[0], outcomes[1]);
    assert_eq!(outcomes[0].0, "observe");
    assert_eq!(outcomes[0].1, 1);
    assert_eq!(outcomes[0].2, "verify");
    assert_eq!(outcomes[0].3.as_deref(), Some("B"));
    assert_eq!(outcomes[0].5, 2);
}

#[tokio::test]
async fn e10_policy_mode_network_auth_and_restart_never_accumulate_guard_streaks() {
    use core_model::ScoringProfileMode::{AiRiskFirst, LowLatencyDev};
    let (_dir, app) = fixture();
    let mut path = fake_path();
    let breach = || vec![sample("openai", "tls"), sample("gemini", "http")];

    let mut data = app.data.write().await;
    path.scope = path::control_epoch(&data);
    data.eval_history.points = [30, 120, 300].map(|age| history(&path, age)).into();
    assert_eq!(plan(&mut data, Some(&path), breach(), Utc::now()).reason, "observe");
    assert_eq!(data.consecutive_guard_breaches, 1);
    let epoch_initial = path.scope.clone();
    drop(data);

    // 1) Switching scoring profile mode changes epoch & clears streak
    app.set_scoring_profile_mode(AiRiskFirst).await.unwrap();
    let mut data = app.data.write().await;
    let epoch_mode = path::control_epoch(&data);
    assert_ne!(epoch_mode, epoch_initial);
    assert_eq!(data.consecutive_guard_breaches, 0);
    assert!(data.ai_guard.streak.is_none());
    path.scope = epoch_mode.clone();
    assert_eq!(plan(&mut data, Some(&path), breach(), Utc::now()).reason, "observe");
    assert_eq!(data.consecutive_guard_breaches, 1);
    drop(data);

    // 2) Updating policy weights changes epoch & clears streak
    let mut custom = core_model::ScoringPolicy::builtin_v3();
    custom.claude_hosting_penalty = 24;
    app.update_scoring_policy_json(serde_json::to_string(&custom).unwrap())
        .await
        .unwrap();
    let mut data = app.data.write().await;
    let epoch_policy = path::control_epoch(&data);
    assert_ne!(epoch_policy, epoch_mode);
    assert_eq!(data.consecutive_guard_breaches, 0);
    assert!(data.ai_guard.streak.is_none());
    path.scope = epoch_policy.clone();
    assert_eq!(plan(&mut data, Some(&path), breach(), Utc::now()).reason, "observe");
    assert_eq!(data.consecutive_guard_breaches, 1);

    // 3) Switching authorization (intel auth generation) changes epoch & clears streak
    app.invalidate_intel_auth(&mut data);
    let epoch_auth = path::control_epoch(&data);
    assert_ne!(epoch_auth, epoch_policy);
    assert_eq!(data.consecutive_guard_breaches, 0);
    assert!(data.ai_guard.streak.is_none());
    path.scope = epoch_auth.clone();
    assert_eq!(plan(&mut data, Some(&path), breach(), Utc::now()).reason, "observe");
    assert_eq!(data.consecutive_guard_breaches, 1);

    // 4) Switching network changes epoch & clears streak
    app.invalidate_eval_network(&mut data);
    let epoch_net = path::control_epoch(&data);
    assert_ne!(epoch_net, epoch_auth);
    assert_eq!(data.consecutive_guard_breaches, 0);
    assert!(data.ai_guard.streak.is_none());
    path.scope = epoch_net.clone();
    assert_eq!(plan(&mut data, Some(&path), breach(), Utc::now()).reason, "observe");
    assert_eq!(data.consecutive_guard_breaches, 1);
    drop(data);

    // 5) Switching to LowLatencyDev & restarting (fresh GuardState) also changes epoch
    app.set_scoring_profile_mode(LowLatencyDev).await.unwrap();
    let mut data = app.data.write().await;
    let epoch_dev = path::control_epoch(&data);
    assert_ne!(epoch_dev, epoch_net);
    data.ai_guard = GuardState::default();
    let epoch_restart = path::control_epoch(&data);
    assert_ne!(epoch_restart, epoch_dev);
}

#[test]
fn challenge_windows_require_contiguous_matching_exit_and_endpoint_identity() {
    let mut window = trends::Window::default();
    let mut report = crate::evaluation::tests::report();
    report.services.truncate(1);
    let svc = &mut report.services[0];
    svc.exit_trace = Some(core_model::ServiceExitTrace {
        host: "chatgpt.com".into(),
        checked_at: report.generated_at.clone(),
        country_code: None,
        address_family: None,
        error: None,
    });
    svc.endpoints[0].cf_mitigated = Some("challenge".into());
    let now = Utc::now();
    let mut record = |r: &AiReadinessReport| window.record(r, None, &samples(r, None), &[], now);
    assert_eq!(record(&report)[0].endpoints[0].challenges, 1);
    report.services[0].endpoints[0].latency_ms = Some(960);
    let trend = &record(&report)[0];
    assert_eq!(trend.endpoints[0].challenges, 2);
    assert_eq!(trend.endpoints[1].challenges, 0);
    assert_eq!(trend.endpoints[0].p50_ms, Some(240));
    assert_eq!(trend.endpoints[0].p95_ms, Some(960));
    report.services[0].exit_ip = Some("203.0.113.13".into());
    assert_eq!(record(&report)[0].samples, 1);
    report.services[0].exit_ip = Some("203.0.113.12".into());
    assert_eq!(record(&report)[0].endpoints[0].challenges, 1);
    report.services[0].endpoints.swap(0, 1);
    assert_eq!(record(&report)[0].samples, 1);
    report.services[0].endpoints[1].cf_mitigated = None;
    let next = &record(&report)[0].endpoints[1];
    assert_eq!((next.challenges, next.responses), (1, 2));
    report.services[0].exit_trace = None;
    assert!(record(&report).is_empty());
}

#[test]
fn comparison_requires_recent_verified_healthy_samples_and_latency_margin() {
    let path = fake_path();
    let mut report = crate::evaluation::tests::report();
    report.services.truncate(1);
    let mut past = [history(&path, 180), history(&path, 120), history(&path, 60)];
    for point in &mut past {
        point.samples[0].p95_ms = Some(700);
    }
    let mut current = sample("openai", "challenge");
    current.p95_ms = Some(800);
    let compare = |points: &[EvalHistoryPoint], s: &ServiceSample| {
        trends::Window::default().record(
            &report,
            Some(&path),
            std::slice::from_ref(s),
            points,
            Utc::now(),
        )[0]
        .comparison
        .clone()
    };
    assert!(compare(&past[..2], &current).is_none());
    assert_eq!(compare(&past, &current).unwrap().node, "B");
    current.p95_ms = Some(799);
    assert!(compare(&past, &current).is_none());
    current.p95_ms = Some(800);
    past[1].samples[0].phase = "challenge".into();
    assert!(compare(&past, &current).is_none());
    past[1].samples[0].phase = "http".into();
    past[1].samples[0].verified = false;
    assert!(compare(&past, &current).is_none());
}

#[test]
fn console_attribution_requires_the_real_platform_domain() {
    let mut config = json!({"outbounds":[{"type":"http","tag":"A"},{"type":"http","tag":"B"},
        {"type":"selector","tag":"dedicated","outbounds":["A","B"]}],
        "route":{"final":"A","rules":[{"domain_suffix":["anthropic.com","claude.ai"],"outbound":"dedicated"}]}});
    let targets =
        |v: &serde_json::Value| path::bindings(v, "dedicated", &["A".into(), "B".into()]).unwrap();
    assert!(!targets(&config).contains_key("platform.claude.com"));
    config["route"]["rules"][0]["domain_suffix"] =
        json!(["anthropic.com", "claude.ai", "claude.com"]);
    assert!(targets(&config).contains_key("platform.claude.com"));
    assert!(!targets(&config).contains_key("console.anthropic.com"));
}

#[test]
fn challenge_rates_are_per_endpoint_and_expire_across_gaps() {
    let mut window = trends::Window::default();
    let mut report = crate::evaluation::tests::report();
    report.services.truncate(1);
    let path = fake_path();
    let now = Utc::now();
    let mut record = |at: i64, index: Option<usize>| {
        for (i, ep) in report.services[0].endpoints.iter_mut().enumerate() {
            ep.cf_mitigated = (Some(i) == index).then(|| "challenge".into());
        }
        let current = sample("openai", "challenge");
        window
            .record(
                &report,
                Some(&path),
                &[current],
                &[],
                now + chrono::Duration::seconds(at),
            )
            .remove(0)
    };
    record(0, Some(0));
    let second = record(301, Some(1));
    assert_eq!(second.endpoints[0].challenges, 1);
    assert_eq!(second.endpoints[1].challenges, 1);
    assert_eq!(second.endpoints[1].responses, 2);
    let third = record(1801, Some(1));
    assert_eq!(third.samples, 2);
    assert_eq!(third.endpoints[0].challenges, 0);
    assert_eq!(third.endpoints[1].challenges, 2);
    let after_gap = record(3700, None);
    assert_eq!(after_gap.samples, 1);
    assert_eq!(after_gap.endpoints[1].challenges, 0);
}

#[test]
fn i98_per_service_trend_windows_isolate_services_and_cap_each_at_twelve() {
    let mut window = trends::Window::default();
    let mut report = crate::evaluation::tests::report();
    report.services.truncate(2);
    for (idx, host) in ["chatgpt.com", "claude.ai"].into_iter().enumerate() {
        report.services[idx].exit_trace = Some(core_model::ServiceExitTrace {
            host: host.into(),
            checked_at: report.generated_at.clone(),
            country_code: None,
            address_family: None,
            error: None,
        });
    }
    let base = Utc::now();
    // Record 5 rounds for both services, then 15 more rounds with only service 0
    // (keeping service 1 in `samples` as an observed service so its existing
    // rounds remain valid within HORIZON while service 0 exceeds LIMIT=12).
    for step in 0..5 {
        let now = base + chrono::Duration::seconds(step * 10);
        let s = samples(&report, None);
        let t = window.record(&report, None, &s, &[], now);
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].samples, (step + 1) as usize);
        assert_eq!(t[1].samples, (step + 1) as usize);
    }
    let mut only_a = report.clone();
    only_a.services.truncate(1);
    let both_samples = samples(&report, None);
    for step in 5..25 {
        let now = base + chrono::Duration::seconds(step * 10);
        let t = window.record(&only_a, None, &both_samples, &[], now);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].samples, (step + 1).min(12) as usize);
    }
    // Service 0 stayed capped at 12 and NEVER evicted service 1's 5 earlier rounds.
    let final_trends = window.record(
        &report,
        None,
        &both_samples,
        &[],
        base + chrono::Duration::seconds(260),
    );
    assert_eq!(final_trends[0].samples, 12);
    assert_eq!(final_trends[1].samples, 6);
}

#[test]
fn i99_comparison_is_order_invariant_and_rejects_same_instant_conflicts() {
    let path = fake_path();
    let mut report = crate::evaluation::tests::report();
    report.services.truncate(1);
    let now = Utc::now();
    let mk = |age: i64, p95: u64, phase: &str| {
        let mut h = history(&path, age);
        h.timestamp = (now - chrono::Duration::seconds(age)).to_rfc3339();
        h.samples[0].p95_ms = Some(p95);
        h.samples[0].phase = phase.into();
        h
    };
    let mut current = sample("openai", "challenge");
    current.p95_ms = Some(950);

    // Out-of-order history must still find B with worst p95 = 720 ms.
    let reversed = [mk(60, 680, "http"), mk(180, 720, "http"), mk(120, 700, "http")];
    let res = trends::Window::default().record(
        &report,
        Some(&path),
        std::slice::from_ref(&current),
        &reversed,
        now,
    )[0]
    .comparison
    .clone();
    let found = res.expect("out-of-order valid history must still produce comparison");
    assert_eq!(found.node, "B");
    assert_eq!(found.p95_ms, 720);
    assert_eq!(found.samples, 3);

    // Conflicting observations at the exact same timestamp must disqualify B.
    let conflicted = [
        mk(60, 680, "http"),
        mk(60, 700, "http"),
        mk(120, 700, "http"),
        mk(180, 720, "http"),
    ];
    let rejected = trends::Window::default().record(
        &report,
        Some(&path),
        std::slice::from_ref(&current),
        &conflicted,
        now,
    )[0]
    .comparison
    .clone();
    assert!(rejected.is_none());
}
