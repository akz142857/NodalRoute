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
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();
    let mut sinks = vec![];
    let mut observed = vec![];
    let failed = Arc::new(AtomicBool::new(false));
    for tag in ["A", "B", "direct"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        sinks.push(json!({"type":"http","tag":tag,"server":"127.0.0.1","server_port":listener.local_addr().unwrap().port()}));
        let calls = Arc::new(AtomicUsize::new(0));
        observed.push(calls.clone());
        let failed = failed.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let calls = calls.clone();
                let failed = failed.clone();
                tokio::spawn(async move {
                    let mut buf = [0; 2048];
                    let _ = sock.read(&mut buf).await;
                    calls.fetch_add(1, Ordering::SeqCst);
                    if sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_err() {
                        return;
                    }
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(std::time::Duration::from_millis(260)).await;
                    let status = if tag == "B" && failed.load(Ordering::SeqCst) {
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
        observe(&mut path, execute::health(port, target)).await,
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
    failed.store(true, Ordering::SeqCst);
    app.switch_and_verify(arm().await, &path, "B", target, control, &mut event)
        .await;
    assert_eq!(event.kind, "rolled_back");
    assert!(path.owns("A").await);
    assert!(!app.get_settings().await.ai_guard.auto_switch);
    let generation = arm().await;
    let manual = async {
        while observed[1].load(Ordering::SeqCst) < 3 {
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
    failed.score = 59;
    let mut points = [30, 120, 300].map(|age| history(&path, age));
    for p in &mut points {
        p.samples[0].score = 68;
    }
    assert_eq!(candidate(&path, &points, &failed, 60, Utc::now()), None);
    for p in &mut points {
        p.samples[0].score = 69;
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
    points[0].samples[0].score = 55;
    for _ in 0..3 {
        assert!(candidate(&path, &points, &failed, 60, Utc::now()).is_none());
        points.rotate_left(1);
    }
    points.push(points[0].clone());
    points[0].samples[0].score = 85;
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
