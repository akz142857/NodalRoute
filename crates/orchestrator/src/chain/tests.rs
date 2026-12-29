use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn profile(shared: bool) -> Value {
    let mut doc = json!({"outbounds":[
        {"type":"selector","tag":"Default","outbounds":["base"]},
        {"type":"selector","tag":"Video","outbounds":["video"]},
        {"type":"selector","tag":"AI","outbounds":["base","exit"]},
        {"type":"selector","tag":"Asia","outbounds":["relay"]},
        {"type":"http","tag":"relay","server":"127.0.0.1","server_port":10001},
        {"type":"http","tag":"exit","server":"127.0.0.1","server_port":10002},
        {"type":"http","tag":"base","server":"127.0.0.1","server_port":10003},
        {"type":"http","tag":"video","server":"127.0.0.1","server_port":10004}
    ],"route":{"final":"Default","rules":[{"domain":"ai.test","outbound":"AI"},{"domain":"video.test","outbound":"Video"}]}});
    if shared {
        for i in [0, 1] {
            doc["outbounds"][i]["outbounds"]
                .as_array_mut()
                .unwrap()
                .push(json!("exit"));
        }
    }
    doc
}

async fn fixture(doc: Value) -> (tempfile::TempDir, Orchestrator, String) {
    let dir = tempfile::tempdir().unwrap();
    let app =
        Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap()).unwrap();
    let mut settings = app.get_settings().await;
    settings.ai_core_stability = false;
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();
    let p = app
        .import_profile_text("test".into(), doc.to_string(), None)
        .await
        .unwrap();
    (dir, app, p.id)
}
async fn request(app: &Orchestrator, id: &str, action: Action) -> Change {
    Change {
        profile: id.into(),
        group: "AI".into(),
        landing: "exit".into(),
        transit: "Asia".into(),
        version: app.chain_preview(id).await.unwrap().version,
        action,
        isolated: false,
        reload_tun: false,
        follow_global: false,
    }
}

#[tokio::test]
async fn shared_consumers_and_old_boolean_never_write() {
    let doc = profile(true);
    let legacy: Vec<_> = doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| {
            g["type"] == "selector" && g["outbounds"].as_array().unwrap().contains(&json!("exit"))
        })
        .collect();
    assert_eq!(legacy.len(), 3);
    let (_dir, app, id) = fixture(doc).await;
    let c = request(&app, &id, Action::Apply).await;
    let err = app.change_chain(c).await.err().unwrap();
    assert!(
        err.message.contains("Default") && err.message.contains("Video"),
        "{err:?}"
    );
    let mut s = app.get_settings().await;
    assert!(s.profile_chains.is_empty());
    let r = ChainProxyRule {
        id: "x".into(),
        enabled: true,
        landing_tag: "exit".into(),
        transit_tag: "Asia".into(),
    };
    s.chain_proxies.push(r.clone());
    assert!(app.update_settings(s).await.is_err());
    assert!(
        app.apply_network_hardening(Some(true), None, None, None, Some(r), Some(true))
            .await
            .is_err()
    );
    assert!(app.get_settings().await.chain_proxies.is_empty());
    app.apply_network_hardening(None, Some(true), Some(true), Some(true), None, None)
        .await
        .unwrap();
    assert!(app.get_settings().await.block_quic);
}

#[tokio::test]
async fn drafts_stale_versions_cross_profile_and_restart() {
    let (dir, app, id) = fixture(profile(false)).await;
    let other = app
        .import_profile_text("other".into(), profile(false).to_string(), None)
        .await
        .unwrap()
        .id;
    let mut bad = request(&app, &id, Action::Apply).await;
    bad.group.clear();
    assert!(app.change_chain(bad).await.is_err());
    let stale = request(&app, &id, Action::Apply).await;
    let draft = request(&app, &id, Action::Draft).await;
    assert_eq!(app.change_chain(draft).await.unwrap().status, "draft");
    assert!(app.change_chain(stale).await.is_err());
    let open = || {
        Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap()).unwrap()
    };
    let app = open();
    let p = app.chain_preview(&id).await.unwrap();
    assert!(p.rules.is_empty() && p.draft.is_some());
    assert_eq!(
        app.change_chain(request(&app, &id, Action::Apply).await)
            .await
            .unwrap()
            .status,
        "pending"
    );
    let app = open();
    let doc = app.preview_compile(&id).await.unwrap().compiled_json;
    assert_eq!(node(&doc, "exit").unwrap()["detour"], "Asia");
    assert!(
        node(
            &app.preview_compile(&other).await.unwrap().compiled_json,
            "exit"
        )
        .unwrap()["detour"]
            .is_null()
    );
    assert!(app.chain_preview(&id).await.unwrap().draft.is_none());
    for action in [Action::Disable, Action::Apply, Action::Remove] {
        app.change_chain(request(&app, &id, action).await)
            .await
            .unwrap();
    }
    assert!(app.get_settings().await.profile_chains.is_empty());
}

#[tokio::test]
async fn a_chain_dropped_without_a_kernel_keeps_its_name_reserved() {
    let (_dir, app, id) = fixture(profile(false)).await;
    let paths = app.data.read().await.paths.clone();
    let names = || removed_names(&paths, &id).unwrap();
    let mut c = request(&app, &id, Action::Apply).await;
    c.isolated = true;
    app.change_chain(c).await.unwrap();
    for action in [Action::Disable, Action::Remove] {
        assert!(names().is_empty(), "a disabled rule still holds the name itself");
        let mut c = request(&app, &id, action).await;
        c.isolated = true;
        app.change_chain(c).await.unwrap();
    }
    assert!(app.get_settings().await.profile_chains.is_empty());
    let kept = ("AI".to_string(), "Asia → exit".to_string());
    assert_eq!(names().into_iter().collect::<Vec<_>>(), [kept]);
    // Editing the source by hand cannot take the name either.
    let raw = std::fs::read_to_string(paths.profile_raw_path(&id)).unwrap();
    let mut doc: Value = serde_json::from_str(&raw).unwrap();
    let outbounds = doc["outbounds"].as_array_mut().unwrap();
    let mut squat = outbounds.iter().find(|o| o["tag"] == "exit").unwrap().clone();
    squat["tag"] = json!("Asia → exit");
    outbounds.push(squat);
    let group = outbounds.iter_mut().find(|o| o["tag"] == "AI").unwrap();
    group["outbounds"].as_array_mut().unwrap().push(json!("Asia → exit"));
    let version = app.profile_source(&id).await.unwrap().version;
    let error = app
        .save_profile_raw(&id, doc.to_string(), &version)
        .await
        .unwrap_err();
    assert!(error.message.contains("同名"), "{error:?}");
    assert_eq!(std::fs::read_to_string(paths.profile_raw_path(&id)).unwrap(), raw);
    app.save_profile_raw(&id, raw, &version).await.unwrap();
    // Nor can an override, whether new, edited or switched on.
    let outbounds = doc["outbounds"].as_array_mut().unwrap();
    if !outbounds.iter().any(|o| o["tag"] == "direct") {
        outbounds.push(json!({"type": "direct", "tag": "direct"}));
    }
    let mut layer: core_model::OverrideLayer = serde_json::from_value(json!({
        "id": "squat", "name": "squat", "scope": "global", "profile_id": null,
        "kind": "json_patch", "enabled": true, "order": 1, "updated_at": Utc::now(),
        "content": json!({"outbounds": doc["outbounds"]}).to_string(),
    }))
    .unwrap();
    let error = app.save_override(layer.clone()).await.unwrap_err();
    assert!(error.message.contains("同名"), "{error:?}");
    layer.enabled = false;
    app.save_override(layer.clone()).await.unwrap();
    layer.enabled = true;
    assert!(app.save_override(layer.clone()).await.is_err());
    let bundle = sync_backup::BackupBundle {
        version: 1,
        exported_at: String::new(),
        settings: serde_json::to_value(app.get_settings().await).unwrap(),
        overrides: json!([layer]),
        profiles: json!([]),
    };
    assert!(app.restore_bundle(bundle).await.unwrap_err().message.contains("同名"));
    assert!(!app.list_overrides().await[0].enabled);
    app.delete_override("squat").await.unwrap();
    settle_group(&paths, &id, "Video").unwrap();
    assert_eq!(names().len(), 1);
    settle_group(&paths, &id, "AI").unwrap();
    assert!(names().is_empty());
}

// Why the name is kept: the kernel really does hand the old selection over.
#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn a_stopped_kernel_remembers_a_removed_clone_until_another_node_is_chosen() {
    let (_dir, app, id) = fixture(profile(false)).await;
    let paths = app.data.read().await.paths.clone();
    start(&app, &id).await;
    let mut c = request(&app, &id, Action::Apply).await;
    c.isolated = true;
    app.change_chain_with(c, async |_, _, _, _, _| evidence(200)).await.unwrap();
    app.select_proxy("AI", "Asia → exit").await.unwrap();
    app.stop_kernel().await.unwrap();
    let mut c = request(&app, &id, Action::Remove).await;
    c.isolated = true;
    app.change_chain(c).await.unwrap();
    assert_eq!(removed_names(&paths, &id).unwrap().len(), 1);

    // Write the source directly, past the refresh check.
    let raw = paths.profile_raw_path(&id);
    let clean = std::fs::read(&raw).unwrap();
    let mut doc: Value = serde_json::from_slice(&clean).unwrap();
    let outbounds = doc["outbounds"].as_array_mut().unwrap();
    let mut squat = outbounds.iter().find(|o| o["tag"] == "exit").unwrap().clone();
    squat["tag"] = json!("Asia → exit");
    let group = outbounds.iter_mut().find(|o| o["tag"] == "AI").unwrap();
    group["outbounds"].as_array_mut().unwrap().push(json!("Asia → exit"));
    outbounds.push(squat);
    let squatted = doc.to_string();
    std::fs::write(&raw, &squatted).unwrap();
    start(&app, &id).await;
    let now = async || app.chain_preview(&id).await.unwrap().selections["AI"].clone();
    assert_eq!(now().await, "Asia → exit");
    app.stop_kernel().await.unwrap();

    // Without that node the default is active. Selecting it again stores nothing.
    std::fs::write(&raw, clean).unwrap();
    start(&app, &id).await;
    let default = now().await;
    app.select_proxy("AI", &default).await.unwrap();
    assert_eq!(removed_names(&paths, &id).unwrap().len(), 1);
    let groups = app.get_proxies().await.unwrap().groups;
    let group = groups.iter().find(|g| g.name == "AI").unwrap();
    let other = group.all.iter().find(|n| **n != default).unwrap().clone();
    app.select_proxy("AI", &other).await.unwrap();
    assert!(removed_names(&paths, &id).unwrap().is_empty());
    app.stop_kernel().await.unwrap();
    std::fs::write(&raw, squatted).unwrap();
    start(&app, &id).await;
    assert_eq!(now().await, other);
    app.stop_kernel().await.unwrap();
}

#[test]
fn mixed_cycle_nested_owner_and_other_consumers() {
    let mut doc = profile(false);
    doc["outbounds"][4]["detour"] = json!("exit");
    assert!(validate_pair(&doc, "exit", "Asia").is_err());
    assert!(validate_pair(&doc, "AI", "Asia").is_err());
    doc["outbounds"][4]
        .as_object_mut()
        .unwrap()
        .remove("detour");
    doc["outbounds"][3]["type"] = json!("urltest");
    validate_pair(&doc, "exit", "Asia").unwrap();
    doc["route"]["rules"][0]["outbound"] = json!("exit");
    assert!(scope(&doc, "exit", "AI", true).is_err());
    assert!(scope(&doc, "exit", "AI", false).is_ok());
    doc["dns"] = json!({"servers":[{"detour":"AI"}]});
    assert!(scope(&doc, "exit", "AI", false).is_err());
    doc["dns"] = Value::Null;
    doc["outbounds"][0]["outbounds"] = json!(["AI"]);
    assert!(scope(&doc, "exit", "AI", false).is_err());
}

fn evidence(status: u16) -> Verification {
    Verification {
        http: Some(status),
        control_http: Some(200),
        path: Some(true),
        control_independent: true,
        ..Default::default()
    }
}

#[test]
fn never_grade_an_ambiguous_or_denied_response_as_success() {
    assert_eq!(evidence(403).result(), "http_only");
    assert_eq!(evidence(503).result(), "failed");
    assert_eq!(
        Verification {
            path: None,
            ..evidence(200)
        }
        .result(),
        "unverified"
    );
    assert_eq!(
        Verification {
            control_independent: false,
            ..evidence(503)
        }
        .result(),
        "unverified"
    );
}

#[tokio::test]
async fn verification_requires_both_public_hosts_and_the_current_port() {
    let (_dir, app, id) = fixture(profile(false)).await;
    let host = "claude.ai";
    let control = "www.cloudflare.com";
    let runtime = {
        let mut g = app.data.write().await;
        let path = g.paths.run_dir.join(format!("{id}.tun.json"));
        vault::save_json_atomic(&path, &json!({"dns":{"rules":[]}})).unwrap();
        // A synthetic runtime is enough to check the decision before any I/O.
        g.snapshot.tun = TunState::Active {
            pid: Some(1),
            interface_name: "test".into(),
            provider: "test".into(),
            stack: "mixed".into(),
            mixed_port: Some(7890),
            profile_id: Some(id),
        };
        g.exit.tun_client = Some(ClashApiClient::new("127.0.0.1:1", "test").unwrap());
        app.publish_locked(&mut g);
        path
    };
    assert!(app.can_verify_pair(host, control, 7890).await);
    assert!(!app.can_verify_pair(host, control, 7891).await);
    {
        let mut data = app.data.write().await;
        data.state.settings.dns_override.internal.suffixes = host.into();
    }
    assert!(!app.can_verify_pair(host, control, 7890).await);
    app.data
        .write()
        .await
        .state
        .settings
        .dns_override
        .internal
        .suffixes
        .clear();
    assert!(app.can_verify_pair(host, control, 7890).await);
    vault::save_json_atomic(
        &runtime,
        &json!({"dns":{"rules":[
            {"domain_suffix":["cloudflare.com"],"server":"nodalroute-internal-dns"}
        ]}}),
    )
    .unwrap();
    assert!(!app.can_verify_pair(host, control, 7890).await);
}

async fn start(app: &Orchestrator, id: &str) {
    // Only live-core tests need a bound loopback port.
    let mut settings = app.get_settings().await;
    settings.mixed_port = allocate_loopback_port().unwrap();
    app.update_settings(settings).await.unwrap();
    app.register_kernel(
        "test".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    app.start_or_reload_profile(id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs NODAL_ROUTE_TEST_SING_BOX"]
async fn chain_selection_is_profile_local() {
    let (_dir, app, id) = fixture(profile(false)).await;
    let other = app
        .import_profile_text("other".into(), profile(false).to_string(), None)
        .await
        .unwrap()
        .id;
    start(&app, &id).await;
    let c = request(&app, &id, Action::Apply).await;
    let result = app
        .change_chain_with(c, async |_, _, _, _, _| evidence(200))
        .await
        .unwrap();
    assert_eq!(result.status, "verified");
    app.start_or_reload_profile(&other).await.unwrap();
    let other_ai = app.read_selections().await.unwrap()["AI"].clone();
    app.start_or_reload_profile(&id).await.unwrap();
    let original_ai = app.read_selections().await.unwrap()["AI"].clone();
    app.stop_kernel().await.unwrap();
    assert_eq!(other_ai, "base");
    assert_eq!(original_ai, "exit");
}

#[tokio::test]
#[ignore = "needs NODAL_ROUTE_TEST_SING_BOX"]
async fn live_mode_change_and_foreign_recovery_cannot_overwrite_state() {
    let (dir, app, id) = fixture(profile(false)).await;
    let other = app
        .import_profile_text("other".into(), profile(false).to_string(), None)
        .await
        .unwrap()
        .id;
    start(&app, &id).await;
    let c = request(&app, &id, Action::Apply).await;
    let result = app
        .change_chain_with(c, async |api, _, _, _, _| {
            api.set_mode(RoutingMode::Global).await.unwrap();
            evidence(503)
        })
        .await
        .unwrap();
    app.stop_kernel().await.unwrap();
    assert_eq!(result.status, "superseded");
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    assert!(
        app.change_chain(request(&app, &other, Action::Acknowledge).await)
            .await
            .is_err()
    );
    assert!(app.delete_profile(&id).await.is_err());
    assert!(pending(&paths));
    app.change_chain(request(&app, &id, Action::Acknowledge).await)
        .await
        .unwrap();
    assert!(!pending(&paths));
}

async fn header(socket: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while bytes.len() < 2048 && !bytes.ends_with(b"\r\n\r\n") {
        let Ok(b) = socket.read_u8().await else { break };
        bytes.push(b);
    }
    String::from_utf8_lossy(&bytes).into()
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
async fn real_chain_paths_rollback_and_manual_override() {
    let mut doc = profile(false);
    let server = crate::test_https::Server::new();
    let tls_port = url::Url::parse(&server.origin).unwrap().port().unwrap();
    doc["route"]["rules"][0]["domain"] = json!(["ai.test", "profile.example.org"]);
    let mut ports = Vec::new();
    for i in [5, 4, 6, 7] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        doc["outbounds"][i]["server_port"] = json!(port);
        ports.push(port);
        let exit = ports[0];
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let head = header(&mut s).await;
                    if !head.starts_with("CONNECT ") {
                        return;
                    }
                    s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                    if i == 4 {
                        assert!(head.starts_with(&format!("CONNECT 127.0.0.1:{exit} ")));
                        let mut next = TcpStream::connect(("127.0.0.1", exit)).await.unwrap();
                        tokio::io::copy_bidirectional(&mut s, &mut next)
                            .await
                            .unwrap();
                    } else if head.starts_with("CONNECT profile.example.org:443 ")
                        || head.starts_with("CONNECT control.example.org:443 ")
                    {
                        let mut next = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut next).await;
                    } else {
                        let _ = s.write_u8(i as u8).await;
                    }
                });
            }
        });
    }
    let (_dir, app, id) = fixture(doc.clone()).await;
    start(&app, &id).await;
    let paths = async |port: u16, ai: u8| {
        for (host, marker) in [("ai.test", ai), ("video.test", 7), ("control.test", 6)] {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(
                format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            assert!(header(&mut s).await.contains("200"));
            assert_eq!(s.read_u8().await.unwrap(), marker);
        }
    };
    let port = app
        .data
        .read()
        .await
        .active_kernel
        .as_ref()
        .unwrap()
        .mixed_port;
    paths(port, 6).await;
    let flag = server.dir.path().join("fail-head");
    std::fs::write(&flag, b"").unwrap();
    let probe = async |api: ClashApiClient, p, _, group: String, landing: String| {
        paths(p, 5).await;
        verify_pair(
            &api,
            p,
            "profile.example.org",
            "control.example.org",
            &group,
            &landing,
            || server.client(),
        )
        .await
    };
    let c = request(&app, &id, Action::Apply).await;
    let result = app.change_chain_with(c, probe).await.unwrap();
    assert_eq!(result.status, "rolled_back", "{:?}", result.verification);
    std::fs::remove_file(flag).unwrap();
    assert!(app.get_settings().await.profile_chains.is_empty());
    paths(port, 6).await;
    let c = request(&app, &id, Action::Apply).await;
    let result = app.change_chain_with(c, probe).await.unwrap();
    assert_eq!(result.status, "verified", "{:?}", result.verification);
    assert!(result.snapshot.kernel_ready);
    app.select_proxy("AI", "base").await.unwrap();
    let c = request(&app, &id, Action::Apply).await;
    let result = app
        .change_chain_with(c, async |_, _, _, _, _| {
            app.select_proxy("AI", "base").await.unwrap();
            evidence(503)
        })
        .await
        .unwrap();
    assert_eq!(result.status, "superseded");
    paths(port, 6).await;
    assert!(app.chain_preview(&id).await.unwrap().recovery.is_some());
    app.change_chain(request(&app, &id, Action::Acknowledge).await)
        .await
        .unwrap();
    let change = request(&app, &id, Action::Apply).await;
    let result = app
        .change_chain_with(change, async |_, _, _, _, _| {
            let mut g = app.data.write().await;
            app.invalidate_eval_network(&mut g);
            evidence(503)
        })
        .await
        .unwrap();
    assert_eq!(result.status, "superseded");
    paths(port, 5).await;
    app.stop_kernel().await.unwrap();

    // A shared native detour can be selected in just one top-level group.
    // A different transit would alter all three and must stop before reload.
    for i in [0, 1] {
        doc["outbounds"][i]["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!("exit"));
    }
    doc["outbounds"][5]["detour"] = json!("Asia");
    let (_shared_dir, shared, id) = fixture(doc).await;
    start(&shared, &id).await;
    let port = shared
        .data
        .read()
        .await
        .active_kernel
        .as_ref()
        .unwrap()
        .mixed_port;
    let mut blocked = request(&shared, &id, Action::Apply).await;
    blocked.transit = "relay".into();
    let rev = shared.get_snapshot().await.revision;
    assert!(shared.change_chain(blocked).await.is_err());
    assert_eq!(shared.get_snapshot().await.revision, rev);
    paths(port, 6).await;
    let change = request(&shared, &id, Action::Apply).await;
    assert_eq!(
        shared
            .change_chain_with(change, probe)
            .await
            .unwrap()
            .status,
        "verified"
    );
    paths(port, 5).await;
    shared.stop_kernel().await.unwrap();
}

// Use the real client and its 5 s timeout. A lost reply must not cause a
// second PUT. Only a failed health check permits a compensating write.
#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
async fn controller_faults_and_restart_never_replay_a_write() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let mut doc = profile(true);
    doc["outbounds"][5]["detour"] = json!("Asia");
    let (dir, app, id) = fixture(doc).await;
    start(&app, &id).await;
    for (fault, expected, writes) in [
        ("reject", "write_failed", 1),
        ("lost", "verified_after_error", 1),
        ("unknown", "write_unknown", 1),
        ("mismatch", "mismatch", 1),
        ("read", "read_failed", 1),
        ("undo", "rollback_failed", 2),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = ClashApiClient::new(&listener.local_addr().unwrap().to_string(), "").unwrap();
        app.data
            .write()
            .await
            .active_kernel
            .as_mut()
            .unwrap()
            .api_client = api;
        let count = Arc::new(AtomicUsize::new(0));
        let puts = count.clone();
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let req = header(&mut socket).await;
                let mut status = "200 OK";
                let mut body = String::new();
                if req.starts_with("PUT ") {
                    assert!(req.starts_with("PUT /proxies/AI "));
                    let n = puts.fetch_add(1, SeqCst);
                    let len = req
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")?
                                .parse()
                                .ok()
                        })
                        .unwrap();
                    let mut payload = vec![0; len];
                    socket.read_exact(&mut payload).await.unwrap();
                    assert_eq!(
                        serde_json::from_slice::<Value>(&payload).unwrap()["name"],
                        if n == 0 { "exit" } else { "base" }
                    );
                    if matches!(fault, "lost" | "unknown") {
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(6)).await;
                            drop(socket);
                        });
                        continue;
                    }
                    if fault == "reject" || n > 0 {
                        status = "400 Bad Request";
                    }
                } else if req.starts_with("GET /configs ") {
                    body = json!({"mode":"rule"}).to_string();
                } else {
                    let now = match (fault, puts.load(SeqCst)) {
                        (_, 0) | ("reject" | "unknown", _) => "base",
                        ("mismatch", _) => "third",
                        ("read", _) => {
                            status = "503 Unavailable";
                            "base"
                        }
                        _ => "exit",
                    };
                    body=json!({"proxies":{"AI":{"type":"Selector","all":["base","exit","third"],"now":now},
                        "Default":{"type":"Selector","all":["base","exit"],"now":"base"},
                        "Video":{"type":"Selector","all":["video","exit"],"now":"video"},
                        "Asia":{"type":"Selector","all":["relay"],"now":"relay"}}}).to_string();
                }
                let _=socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await;
            }
        });
        let change = request(&app, &id, Action::Apply).await;
        let result = app
            .change_chain_with(change, async |_, _, _, _, _| {
                assert!(matches!(fault, "lost" | "undo"));
                evidence(if fault == "undo" { 503 } else { 200 })
            })
            .await
            .unwrap();
        assert_eq!(result.status, expected, "{fault}");
        assert_eq!(count.load(SeqCst), writes);
        server.abort();
        let paths = VaultPaths::from_root(dir.path().into()).unwrap();
        if matches!(fault, "read" | "mismatch" | "undo" | "unknown") {
            assert!(pending(&paths));
            let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
            let preview = reopened.chain_preview(&id).await.unwrap();
            assert_eq!(preview.recovery.unwrap()["previous"], "base");
            assert!(
                reopened
                    .change_chain(request(&reopened, &id, Action::Apply).await)
                    .await
                    .is_err()
            );
            reopened
                .change_chain(request(&reopened, &id, Action::Acknowledge).await)
                .await
                .unwrap();
        }
        assert!(!pending(&paths));
    }
    app.stop_kernel().await.unwrap();
}

#[tokio::test]
async fn invalid_scoped_rule_can_be_removed_without_applying_the_fallback_graph() {
    let (_dir, app, id) = fixture(profile(false)).await;
    let other = app
        .import_profile_text("other".into(), profile(false).to_string(), None)
        .await
        .unwrap()
        .id;
    app.change_chain(request(&app, &id, Action::Apply).await)
        .await
        .unwrap();
    let mut renamed = profile(false);
    renamed["outbounds"][3]["tag"] = json!("Renamed");
    let raw = app.data.read().await.paths.profile_raw_path(&id);
    std::fs::write(raw, renamed.to_string()).unwrap();
    assert!(app.chain_preview(&id).await.unwrap().repair_only);
    let mut apply = request(&app, &id, Action::Apply).await;
    apply.transit = "Renamed".into();
    assert!(app.change_chain(apply).await.is_err());
    let remove = request(&app, &id, Action::Remove).await;
    let active = request(&app, &other, Action::Apply).await;
    app.change_chain(active).await.unwrap();
    // A write to another profile invalidates the settings version.
    assert!(app.change_chain(remove).await.is_err());
    let mut remove = request(&app, &id, Action::Remove).await;
    remove.group.clear();
    app.change_chain(remove).await.unwrap();
    let preview = app.chain_preview(&id).await.unwrap();
    assert!(!preview.repair_only && preview.rules.is_empty());
    let unaffected = app.chain_preview(&other).await.unwrap();
    assert_eq!(unaffected.rules.len(), 1);
    assert!(unaffected.rules[0].enabled && unaffected.offline_removals.is_empty());
}

#[tokio::test]
async fn isolated_chain_works_on_uri_subscription_with_dns_and_preserves_global() {
    let uri_sub = "socks5://127.0.0.1:10001#HK-Relay\nsocks5://127.0.0.1:10002#US-Exit\n";
    let dir = tempfile::tempdir().unwrap();
    let app =
        Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap()).unwrap();
    let mut settings = app.get_settings().await;
    settings.ai_core_stability = false;
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();
    let p = app
        .import_profile_text("uri".into(), uri_sub.into(), None)
        .await
        .unwrap();

    let preview = app.chain_preview(&p.id).await.unwrap();
    // In-place apply on URI subscription's Proxy group is still blocked by dns consumer (I61).
    let blocked = app
        .change_chain(Change {
            profile: p.id.clone(),
            version: preview.version.clone(),
            group: "Proxy".into(),
            landing: "US-Exit".into(),
            transit: "HK-Relay".into(),
            action: Action::Apply,
            isolated: false,
        reload_tun: false,
        follow_global: false,
        })
        .await;
    assert!(blocked.is_err());

    // Isolated mode clones US-Exit into Proxy without mutating original US-Exit or breaking GLOBAL.
    let outcome = app
        .change_chain(Change {
            profile: p.id.clone(),
            version: preview.version,
            group: "Proxy".into(),
            landing: "US-Exit".into(),
            transit: "HK-Relay".into(),
            action: Action::Apply,
            isolated: true,
        reload_tun: false,
        follow_global: false,
        })
        .await
        .unwrap();
    assert_eq!(outcome.status, "pending");

    let doc = app.preview_compile(&p.id).await.unwrap().compiled_json;
    let clone_tag = "HK-Relay → US-Exit";
    assert_eq!(node(&doc, clone_tag).unwrap()["detour"], "HK-Relay");
    assert!(node(&doc, "US-Exit").unwrap()["detour"].is_null());
    assert!(
        node(&doc, "Proxy").unwrap()["outbounds"]
            .as_array()
            .unwrap()
            .contains(&json!(clone_tag))
    );
    // Generated GLOBAL remains intact and does not include the isolated chain clone.
    let global_members = node(&doc, "GLOBAL").unwrap()["outbounds"]
        .as_array()
        .unwrap();
    assert!(!global_members.contains(&json!(clone_tag)));

    let after_preview = app.chain_preview(&p.id).await.unwrap();
    assert_eq!(after_preview.rules.len(), 1);
    assert!(after_preview.rules[0].isolated);
    assert_eq!(after_preview.rules[0].group, "Proxy");
    assert_eq!(
        after_preview.rules[0].applied_tag.as_deref(),
        Some(clone_tag)
    );
    assert!(
        after_preview
            .outbounds
            .iter()
            .find(|o| o["tag"] == clone_tag)
            .unwrap()["chain_clone"]
            == json!(true)
    );

    // Disable and then remove cleanly offline.
    app.change_chain(Change {
        profile: p.id.clone(),
        version: after_preview.version,
        group: "Proxy".into(),
        landing: "US-Exit".into(),
        transit: "HK-Relay".into(),
        action: Action::Disable,
        isolated: true,
        reload_tun: false,
        follow_global: false,
    })
    .await
    .unwrap();
    let disabled_preview = app.chain_preview(&p.id).await.unwrap();
    assert!(!disabled_preview.rules[0].enabled);
    assert!(disabled_preview.rules[0].applied_tag.is_none());

    app.change_chain(Change {
        profile: p.id.clone(),
        version: disabled_preview.version,
        group: "".into(),
        landing: "US-Exit".into(),
        transit: "HK-Relay".into(),
        action: Action::Remove,
        isolated: true,
        reload_tun: false,
        follow_global: false,
    })
    .await
    .unwrap();
    assert!(app.chain_preview(&p.id).await.unwrap().rules.is_empty());
    assert!(app.get_settings().await.profile_chains.is_empty());
}

#[tokio::test]
async fn isolated_chain_works_on_shared_clash_profile_and_rejects_cycles() {
    let clash = r#"
proxies:
  - { name: HK-01, type: socks5, server: 127.0.0.1, port: 10001 }
  - { name: SG-01, type: socks5, server: 127.0.0.1, port: 10002 }
  - { name: US-Res, type: socks5, server: 127.0.0.1, port: 10003 }
proxy-groups:
  - { name: Proxy, type: select, proxies: [Auto, HK-01, SG-01, US-Res] }
  - { name: Auto, type: url-test, proxies: [HK-01, SG-01, US-Res], url: "https://www.gstatic.com/generate_204", interval: 300 }
  - { name: AI, type: select, proxies: [HK-01, SG-01, US-Res] }
  - { name: ParentOfAI, type: select, proxies: [AI, HK-01] }
rules:
  - DOMAIN-SUFFIX,openai.com,AI
  - MATCH,Proxy
"#;
    let dir = tempfile::tempdir().unwrap();
    let app =
        Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap()).unwrap();
    let mut settings = app.get_settings().await;
    settings.ai_core_stability = false;
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();
    let p = app
        .import_profile_text("clash".into(), clash.into(), None)
        .await
        .unwrap();

    // Cycle check: transit ParentOfAI reaches group AI -> must be rejected!
    let preview = app.chain_preview(&p.id).await.unwrap();
    let cyclic = app
        .change_chain(Change {
            profile: p.id.clone(),
            version: preview.version.clone(),
            group: "AI".into(),
            landing: "US-Res".into(),
            transit: "ParentOfAI".into(),
            action: Action::Apply,
            isolated: true,
        reload_tun: false,
        follow_global: false,
        })
        .await;
    assert!(cyclic.is_err());

    // Acyclic isolated chain: Auto (contains US-Res) -> cloned US-Res inside AI!
    let ok = app
        .change_chain(Change {
            profile: p.id.clone(),
            version: preview.version,
            group: "AI".into(),
            landing: "US-Res".into(),
            transit: "Auto".into(),
            action: Action::Apply,
            isolated: true,
        reload_tun: false,
        follow_global: false,
        })
        .await
        .unwrap();
    assert_eq!(ok.status, "pending");

    let doc = app.preview_compile(&p.id).await.unwrap().compiled_json;
    let clone_tag = "Auto → US-Res";
    assert_eq!(node(&doc, clone_tag).unwrap()["detour"], "Auto");
    assert!(node(&doc, "US-Res").unwrap()["detour"].is_null());
    assert!(
        node(&doc, "AI").unwrap()["outbounds"]
            .as_array()
            .unwrap()
            .contains(&json!(clone_tag))
    );
    assert!(
        !node(&doc, "Proxy").unwrap()["outbounds"]
            .as_array()
            .unwrap()
            .contains(&json!(clone_tag))
    );
}

#[tokio::test]
async fn isolated_chain_disambiguates_colliding_tag() {
    let mut doc = profile(false);
    doc["outbounds"].as_array_mut().unwrap().push(json!({
        "type": "http",
        "tag": "Asia → exit",
        "server": "127.0.0.1",
        "server_port": 10099
    }));
    let (_dir, app, id) = fixture(doc).await;
    let preview = app.chain_preview(&id).await.unwrap();
    app.change_chain(Change {
        profile: id.clone(),
        version: preview.version,
        group: "AI".into(),
        landing: "exit".into(),
        transit: "Asia".into(),
        action: Action::Apply,
        isolated: true,
        reload_tun: false,
        follow_global: false,
    })
    .await
    .unwrap();
    let compiled = app.preview_compile(&id).await.unwrap().compiled_json;
    assert_eq!(node(&compiled, "Asia → exit (2)").unwrap()["detour"], "Asia");
    assert!(node(&compiled, "Asia → exit").unwrap()["detour"].is_null());
    assert!(node(&compiled, "exit").unwrap()["detour"].is_null());
}

#[tokio::test]
async fn isolated_chain_rejects_pinned_landing_and_allows_isolated_draft() {
    let pin = "aa".repeat(32);
    let uri = format!(
        "socks5://127.0.0.1:10001#HK\nhy2://secret@127.0.0.1:8443?pinSHA256={pin}#PinnedExit\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let app =
        Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap()).unwrap();
    let mut settings = app.get_settings().await;
    settings.ai_core_stability = false;
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();
    let p = app
        .import_profile_text("pinned".into(), uri, None)
        .await
        .unwrap();
    let preview = app.chain_preview(&p.id).await.unwrap();
    let err = app
        .change_chain(Change {
            profile: p.id.clone(),
            version: preview.version,
            group: "Proxy".into(),
            landing: "PinnedExit".into(),
            transit: "HK".into(),
            action: Action::Apply,
            isolated: true,
        reload_tun: false,
        follow_global: false,
        })
        .await
        .err()
        .unwrap();
    assert!(err.message.contains("证书固定"), "{err:?}");

    // Isolated draft with a transit group containing landing must succeed.
    let clash = r#"
proxies:
  - { name: HK-01, type: socks5, server: 127.0.0.1, port: 10001 }
  - { name: US-Res, type: socks5, server: 127.0.0.1, port: 10002 }
proxy-groups:
  - { name: Auto, type: url-test, proxies: [HK-01, US-Res], url: "https://www.gstatic.com/generate_204", interval: 300 }
  - { name: AI, type: select, proxies: [HK-01, US-Res] }
rules:
  - MATCH,AI
"#;
    let p2 = app
        .import_profile_text("clash-draft".into(), clash.into(), None)
        .await
        .unwrap();
    let preview2 = app.chain_preview(&p2.id).await.unwrap();
    let draft = app
        .change_chain(Change {
            profile: p2.id.clone(),
            version: preview2.version,
            group: "AI".into(),
            landing: "US-Res".into(),
            transit: "Auto".into(),
            action: Action::Draft,
            isolated: true,
        reload_tun: false,
        follow_global: false,
        })
        .await
        .unwrap();
    assert_eq!(draft.status, "draft");
}

#[tokio::test]
async fn two_broken_isolated_chains_can_be_removed_one_by_one_in_repair_only() {
    let (_dir, app, id) = fixture(profile(false)).await;
    for landing in ["exit", "base"] {
        let preview = app.chain_preview(&id).await.unwrap();
        app.change_chain(Change {
            profile: id.clone(),
            version: preview.version,
            group: "AI".into(),
            landing: landing.into(),
            transit: "Asia".into(),
            action: Action::Apply,
            isolated: true,
        reload_tun: false,
        follow_global: false,
        })
        .await
        .unwrap();
    }
    // Break both chains simultaneously by renaming their shared transit.
    let mut broken = profile(false);
    broken["outbounds"][3]["tag"] = json!("RenamedAsia");
    let raw = app.data.read().await.paths.profile_raw_path(&id);
    std::fs::write(raw, broken.to_string()).unwrap();

    let p1 = app.chain_preview(&id).await.unwrap();
    assert!(p1.repair_only);
    assert_eq!(p1.offline_removals.len(), 2);

    // Removing the first broken chain must succeed instead of deadlocking on the second.
    app.change_chain(Change {
        profile: id.clone(),
        version: p1.version,
        group: "".into(),
        landing: "exit".into(),
        transit: "Asia".into(),
        action: Action::Remove,
        isolated: true,
        reload_tun: false,
        follow_global: false,
    })
    .await
    .unwrap();

    let p2 = app.chain_preview(&id).await.unwrap();
    assert!(p2.repair_only);
    assert_eq!(p2.offline_removals, vec!["base".to_string()]);

    app.change_chain(Change {
        profile: id.clone(),
        version: p2.version,
        group: "".into(),
        landing: "base".into(),
        transit: "Asia".into(),
        action: Action::Remove,
        isolated: true,
        reload_tun: false,
        follow_global: false,
    })
    .await
    .unwrap();

    let p3 = app.chain_preview(&id).await.unwrap();
    assert!(!p3.repair_only && p3.rules.is_empty());
}

#[tokio::test]
async fn find_isolated_tag_ignores_preexisting_same_name_detour_and_empty_parens() {
    let mut doc = profile(false);
    doc["outbounds"].as_array_mut().unwrap().extend([
        json!({
            "type": "http",
            "tag": "Asia → exit",
            "server": "127.0.0.1",
            "server_port": 10099,
            "detour": "Asia"
        }),
        json!({
            "type": "http",
            "tag": "Asia → exit ()",
            "server": "127.0.0.1",
            "server_port": 10002,
            "detour": "Asia"
        }),
    ]);
    doc["outbounds"][2]["outbounds"]
        .as_array_mut()
        .unwrap()
        .extend([json!("Asia → exit"), json!("Asia → exit ()")]);
    let (_dir, app, id) = fixture(doc).await;
    let preview = app.chain_preview(&id).await.unwrap();
    app.change_chain(Change {
        profile: id.clone(),
        version: preview.version,
        group: "AI".into(),
        landing: "exit".into(),
        transit: "Asia".into(),
        action: Action::Apply,
        isolated: true,
        reload_tun: false,
        follow_global: false,
    })
    .await
    .unwrap();
    let compiled = app.preview_compile(&id).await.unwrap();
    assert_eq!(
        compiled.isolated_chain_tags.get("exit").map(String::as_str),
        Some("Asia → exit (2)")
    );
    assert_eq!(
        singbox_compiler::find_isolated_tag(&compiled.compiled_json, "AI", "exit", "Asia")
            .as_deref(),
        Some("Asia → exit (2)")
    );
    let after = app.chain_preview(&id).await.unwrap();
    assert_eq!(
        after.rules[0].applied_tag.as_deref(),
        Some("Asia → exit (2)")
    );
    assert_eq!(
        after
            .outbounds
            .iter()
            .find(|o| o["tag"] == "Asia → exit")
            .unwrap()["chain_clone"],
        json!(false)
    );
    assert_eq!(
        after
            .outbounds
            .iter()
            .find(|o| o["tag"] == "Asia → exit (2)")
            .unwrap()["chain_clone"],
        json!(true)
    );
}

/// The preview promises where a group lands once its selected clone goes away.
/// Compare that promise with the real kernel for every way of releasing it.
#[tokio::test]
#[ignore = "needs NODAL_ROUTE_TEST_SING_BOX"]
async fn released_clone_falls_back_exactly_as_previewed() {
    for (default, expected, proxy_only) in [
        (json!("video"), "video", true),
        (json!("local"), "local", false),
        (Value::Null, "base", true),
    ] {
        let mut doc = profile(false);
        let outbounds = doc["outbounds"].as_array_mut().unwrap();
        outbounds.push(json!({"type":"direct","tag":"local"}));
        outbounds[2]["outbounds"] = json!(["base", "exit", "video", "local"]);
        if !default.is_null() {
            outbounds[2]["default"] = default;
        }
        let (_dir, app, id) = fixture(doc).await;
        start(&app, &id).await;
        for release in ["disable", "remove", "move"] {
            let mut c = request(&app, &id, Action::Apply).await;
            c.isolated = true;
            let applied = app
                .change_chain_with(c, async |_, _, _, _, _| evidence(200))
                .await
                .unwrap();
            assert_eq!(applied.status, "verified");
            let preview = app.chain_preview(&id).await.unwrap();
            assert_eq!(preview.selections["AI"], "Asia → exit");
            let promised = preview.rules[0].fallback.as_ref().unwrap();
            assert_eq!(promised.tag, expected);
            assert_eq!(promised.proxy_only, proxy_only);
            let mut c = request(&app, &id, Action::Apply).await;
            c.isolated = true;
            match release {
                "disable" => c.action = Action::Disable,
                "remove" => c.action = Action::Remove,
                _ => c.group = "Video".into(),
            }
            let released = app
                .change_chain_with(c, async |_, _, _, _, _| evidence(200))
                .await
                .unwrap();
            let status = match release {
                "disable" => "updated",
                "remove" => "removed",
                _ => "verified",
            };
            assert_eq!(released.status, status, "{release}");
            let after = app.chain_preview(&id).await.unwrap();
            assert_eq!(after.selections["AI"], expected, "{release}");
            assert!(after.recovery.is_none());
        }
        app.stop_kernel().await.unwrap();
    }
}

// The kernel remembers selections by name. A later node with a released
// clone's name must not inherit them, so a release stores the fallback first.
#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn a_later_node_never_inherits_a_released_selection() {
    for release in ["disable", "remove", "move"] {
        let (_dir, app, id) = fixture(profile(false)).await;
        start(&app, &id).await;
        let mut c = request(&app, &id, Action::Apply).await;
        c.isolated = true;
        let applied = app
            .change_chain_with(c, async |_, _, _, _, _| evidence(200))
            .await
            .unwrap();
        assert_eq!(applied.status, "verified");
        let promised = app.chain_preview(&id).await.unwrap().rules[0]
            .fallback
            .as_ref()
            .unwrap()
            .tag
            .clone();
        let mut c = request(&app, &id, Action::Apply).await;
        c.isolated = true;
        match release {
            "disable" => c.action = Action::Disable,
            "remove" => c.action = Action::Remove,
            _ => c.group = "Video".into(),
        }
        app.change_chain_with(c, async |_, _, _, _, _| evidence(200))
            .await
            .unwrap();
        // A new node takes the old name inside the same group.
        let raw = app.data.read().await.paths.profile_raw_path(&id);
        let mut doc: Value = serde_json::from_slice(&std::fs::read(&raw).unwrap()).unwrap();
        let outbounds = doc["outbounds"].as_array_mut().unwrap();
        let mut squat = outbounds.iter().find(|o| o["tag"] == "exit").unwrap().clone();
        squat["tag"] = json!("Asia → exit");
        let group = outbounds.iter_mut().find(|o| o["tag"] == "AI").unwrap();
        group["outbounds"].as_array_mut().unwrap().push(json!("Asia → exit"));
        outbounds.push(squat);
        std::fs::write(&raw, doc.to_string()).unwrap();
        app.stop_kernel().await.unwrap();
        start(&app, &id).await;
        let after = app.chain_preview(&id).await.unwrap();
        assert_eq!(after.selections["AI"], promised, "{release}");
        app.stop_kernel().await.unwrap();
    }
}

#[cfg(unix)]
mod controller {
    use super::*;
    use std::sync::{Arc, Mutex};

    // Shared mock Clash API state supporting GET /configs, GET /proxies, PUT /proxies/:group.
    type MockGroups = Arc<Mutex<BTreeMap<String, (Vec<String>, String)>>>;
    #[derive(Clone)]
    pub(super) struct MockApi {
        pub(super) groups: MockGroups,
        pub(super) mode: Arc<Mutex<String>>,
        pub(super) global_fault: Arc<Mutex<&'static str>>,
        pub(super) writes: Arc<Mutex<Vec<String>>>,
    }
    // Each accepted stream serves exactly one request. Prevent reuse after a reply.
    pub(super) async fn spawn_mock_api(
        addr: String,
        state: MockApi,
    ) -> tokio::task::JoinHandle<()> {
        let listener = TcpListener::bind(&addr).await.unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let req = header(&mut stream).await;
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    if method == "GET" && path == "/configs" {
                        let mode = state.mode.lock().unwrap().clone();
                        let payload = json!({ "mode": mode }).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if method == "GET" && path == "/proxies" {
                        let mut proxies = serde_json::Map::new();
                        for (name, (all, now)) in state.groups.lock().unwrap().iter() {
                            proxies.insert(
                                name.clone(),
                                json!({ "name": name, "type": "Selector", "all": all, "now": now }),
                            );
                        }
                        let payload = json!({ "proxies": proxies }).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if method == "PUT" && path.starts_with("/proxies/") {
                        let size = req
                            .lines()
                            .find_map(|line| {
                                let (key, value) = line.split_once(':')?;
                                key.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap();
                        let mut body = vec![0; size];
                        stream.read_exact(&mut body).await.unwrap();
                        let group = path.trim_start_matches("/proxies/").replace("%20", " ");
                        state.writes.lock().unwrap().push(group.clone());
                        if group == "GLOBAL" {
                            let fault = *state.global_fault.lock().unwrap();
                            let response = match fault {
                                "reject" => Some("400 Bad Request"),
                                "lost" => return,
                                "stale" => Some("204 No Content"),
                                _ => None,
                            };
                            if let Some(status) = response {
                                let reply =
                                    format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                                let _ = stream.write_all(reply.as_bytes()).await;
                                return;
                            }
                        }
                        let updated = if let Ok(val) = serde_json::from_slice::<Value>(&body)
                            && let Some(target) = val["name"].as_str()
                        {
                            let mut map = state.groups.lock().unwrap();
                            if let Some((all, now)) = map.get_mut(&group)
                                && all.iter().any(|m| m == target)
                            {
                                *now = target.to_owned();
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if updated {
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else {
                            let _ = stream
                                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}")
                            .await;
                    }
                });
            }
        })
    }
}

#[cfg(unix)]
use controller::{MockApi, spawn_mock_api};

#[cfg(unix)]
const CHAIN_CLASH: &str = r#"
proxies:
  - { name: SG-02, type: socks5, server: 127.0.0.1, port: 10001 }
  - { name: US-01, type: socks5, server: 127.0.0.1, port: 10002 }
proxy-groups:
  - { name: Manual-Exit, type: select, proxies: [SG-02, US-01] }
rules:
  - MATCH,Manual-Exit
"#;

#[cfg(unix)]
fn loaded_controller() -> MockApi {
    use std::sync::{Arc, Mutex};
    MockApi {
        groups: Arc::new(Mutex::new(BTreeMap::from([
            (
                "Manual-Exit".to_string(),
                (
                    vec!["SG-02".into(), "US-01".into(), "SG-02 → US-01".into()],
                    "SG-02".into(),
                ),
            ),
            (
                "GLOBAL".to_string(),
                (
                    vec![
                        "GLOBAL · Auto".into(),
                        "Manual-Exit".into(),
                        "SG-02".into(),
                        "US-01".into(),
                    ],
                    "SG-02".into(),
                ),
            ),
        ]))),
        mode: Arc::new(Mutex::new("global".into())),
        global_fault: Default::default(),
        writes: Default::default(),
    }
}

#[cfg(unix)]
fn global_change(id: &str, preview: Preview, reload_tun: bool) -> Change {
    Change {
        profile: id.into(),
        version: preview.version,
        group: "Manual-Exit".into(),
        landing: "US-01".into(),
        transit: "SG-02".into(),
        action: Action::Apply,
        isolated: true,
        reload_tun,
        follow_global: true,
    }
}

#[cfg(unix)]
async fn check_global_faults(app: &Orchestrator, id: &str, state: &MockApi, reload: bool) {
    for (fault, expected) in [
        ("reject", "global_partial"),
        ("lost", "global_unknown"),
        ("stale", "global_partial"),
    ] {
        {
            let mut groups = state.groups.lock().unwrap();
            groups.get_mut("Manual-Exit").unwrap().1 = "SG-02".into();
            groups.get_mut("GLOBAL").unwrap().1 = "SG-02".into();
        }
        if reload {
            app.data
                .write()
                .await
                .edit_profile(id, |p| {
                    p.refresh_notice = Some("tun_rebuild".into());
                })
                .unwrap();
        }
        state.writes.lock().unwrap().clear();
        *state.global_fault.lock().unwrap() = fault;
        let preview = app.chain_preview(id).await.unwrap();
        assert_eq!(preview.tun_needs_reload, reload);
        let result = app
            .change_chain(global_change(id, preview, reload))
            .await
            .unwrap();
        assert_eq!(result.status, expected, "{fault}, reload={reload}");
        let after = app.chain_preview(id).await.unwrap();
        assert_eq!(after.selections["Manual-Exit"], "SG-02 → US-01");
        assert_eq!(after.selections["GLOBAL"], "SG-02");
        let recovery = after.recovery.as_ref().unwrap();
        assert_eq!(recovery["previous_global"], "SG-02");
        assert_eq!(recovery["current_global"], "SG-02");
        let mut ack = global_change(id, after, false);
        ack.action = Action::Acknowledge;
        app.change_chain(ack).await.unwrap();
        assert_eq!(*state.writes.lock().unwrap(), ["Manual-Exit", "GLOBAL"]);
    }
    *state.global_fault.lock().unwrap() = "";
}

#[cfg(unix)]
#[tokio::test]
async fn ordinary_chain_verifies_global_before_clearing_recovery() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let p = app
        .import_profile_text("ordinary".into(), CHAIN_CLASH.into(), None)
        .await
        .unwrap();
    let mut save = global_change(&p.id, app.chain_preview(&p.id).await.unwrap(), false);
    save.follow_global = false;
    assert_eq!(app.change_chain(save).await.unwrap().status, "pending");
    let config = paths.profile_runtime_path(&p.id);
    vault::save_json_atomic(
        &config,
        &app.preview_compile(&p.id).await.unwrap().compiled_json,
    )
    .unwrap();
    let state = loaded_controller();
    let addr = format!("127.0.0.1:{}", allocate_loopback_port().unwrap());
    let server = spawn_mock_api(addr.clone(), state.clone()).await;
    let mixed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bin = dir.path().join("mock-kernel");
    std::fs::write(&bin, "#!/bin/sh\nexec sleep 60\n").unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let kernel = singbox_manager::ManagedKernelProcess::spawn_and_probe(
        p.id.clone(),
        bin,
        config,
        paths.run_dir.clone(),
        addr,
        "mock".into(),
        mixed.local_addr().unwrap().port(),
    )
    .await
    .unwrap();
    {
        let mut data = app.data.write().await;
        data.active_kernel = Some(kernel);
        data.snapshot.routing_mode = RoutingMode::Global;
        app.publish_locked(&mut data);
    }
    check_global_faults(&app, &p.id, &state, false).await;
    let preview = app.chain_preview(&p.id).await.unwrap();
    let result = app
        .change_chain(global_change(&p.id, preview, false))
        .await
        .unwrap();
    assert_eq!(result.status, "unverified");
    assert!(!pending(&paths));
    assert_eq!(state.groups.lock().unwrap()["GLOBAL"].1, "Manual-Exit");
    let mut kernel = app.data.write().await.active_kernel.take().unwrap();
    kernel.shutdown().await.unwrap();
    server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn live_tun_chain_preview_instant_switch_and_one_step_reload() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    let dir = tempfile::tempdir().unwrap();
    let mut app =
        Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap()).unwrap();
    let mut settings = app.get_settings().await;
    settings.ai_core_stability = false;
    settings.sniff.enabled = false;
    let mixed_port = allocate_loopback_port().unwrap();
    settings.mixed_port = mixed_port;
    app.update_settings(settings).await.unwrap();

    // Fake sing-box binary that accepts `check` and `version`.
    let fake_bin = dir.path().join("fake-sing-box");
    std::fs::write(
        &fake_bin,
        "#!/bin/sh\necho 'sing-box version 1.14.9'\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    app.register_kernel(
        "fake".into(),
        fake_bin.to_string_lossy().into_owned(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();

    let p = app
        .import_profile_text("tun-clash".into(), CHAIN_CLASH.into(), None)
        .await
        .unwrap();

    // Mock SOCKS5 listener on mixed_port so tun_session::wait_ready succeeds.
    let socks_listener = TcpListener::bind(("127.0.0.1", mixed_port)).await.unwrap();
    let _socks_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = socks_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 3];
                if stream.read_exact(&mut buf).await.is_ok() {
                    let _ = stream.write_all(&[5, 0]).await;
                }
            });
        }
    });

    // Initial TUN session (before chain exists): Global mode pinned to SG-02 (not following Manual-Exit).
    let initial_api_port = allocate_loopback_port().unwrap();
    let initial_addr = format!("127.0.0.1:{initial_api_port}");
    let initial_state = MockApi {
        groups: Arc::new(Mutex::new(BTreeMap::from([
            (
                "Manual-Exit".to_string(),
                (vec!["SG-02".into(), "US-01".into()], "SG-02".into()),
            ),
            (
                "GLOBAL".to_string(),
                (
                    vec!["GLOBAL · Auto".into(), "Manual-Exit".into(), "SG-02".into(), "US-01".into()],
                    "SG-02".into(),
                ),
            ),
        ]))),
        mode: Arc::new(Mutex::new("global".into())),
        global_fault: Default::default(),
        writes: Default::default(),
    };
    let _initial_server = spawn_mock_api(initial_addr.clone(), initial_state.clone()).await;

    // Write initial .tun.json matching the running TUN (without chain clone).
    let initial_compiled = app.preview_compile(&p.id).await.unwrap().compiled_json;
    let tun_cfg_path = app
        .data
        .read()
        .await
        .paths
        .run_dir
        .join(format!("{}.tun.json", p.id));
    vault::save_json_atomic(&tun_cfg_path, &initial_compiled).unwrap();
    {
        let mut g = app.data.write().await;
        g.state.active_profile_id = Some(p.id.clone());
        g.snapshot.active_profile_id = Some(p.id.clone());
        g.snapshot.routing_mode = RoutingMode::Global;
        g.snapshot.tun = TunState::Active {
            pid: Some(4242),
            interface_name: "utun99".into(),
            provider: "test".into(),
            stack: "mixed".into(),
            mixed_port: Some(mixed_port),
            profile_id: Some(p.id.clone()),
        };
        g.exit.tun_client = Some(ClashApiClient::new(&initial_addr, "secret-1").unwrap());
        g.exit.owned_tun_pid = Some(4242);
        g.tun_allow_lan = Some(false);
        app.publish_locked(&mut g);
    }

    // Verify mock Clash API responds cleanly before checking preview.
    live_proxies(&ClashApiClient::new(&initial_addr, "secret-1").unwrap())
        .await
        .unwrap();
    // 1. Live TUN preview reports tun_live, routing_mode=global, global_follow=Manual-Exit, global_selection=SG-02.
    let preview = app.chain_preview(&p.id).await.unwrap();
    assert!(
        preview.tun && preview.tun_live && !preview.tun_needs_reload,
        "tun={} tun_live={} tun_needs_reload={} selections={:?}",
        preview.tun,
        preview.tun_live,
        preview.tun_needs_reload,
        preview.selections
    );
    assert_eq!(preview.routing_mode, RoutingMode::Global);
    assert_eq!(preview.global_follow.as_deref(), Some("Manual-Exit"));
    assert_eq!(preview.global_selection.as_deref(), Some("SG-02"));

    // 2. Cancelled admin prompt during one-step reload saves the rule, preserves active TUN and tun.json.
    app.test_tun_launch = Some(Arc::new(|_, _, _| {
        Err(RouteError::new(FailureStage::TunStart, "cancelled")
            .with_code("authorization_cancelled"))
    }));
    let cancelled = app
        .change_chain(Change {
            profile: p.id.clone(),
            version: preview.version,
            group: "Manual-Exit".into(),
            landing: "US-01".into(),
            transit: "SG-02".into(),
            action: Action::Apply,
            isolated: true,
            reload_tun: true,
            follow_global: true,
        })
        .await
        .unwrap();
    assert_eq!(cancelled.status, "tun_pending");
    assert!(matches!(cancelled.snapshot.tun, TunState::Active { pid: Some(4242), .. }));
    assert!(tun_cfg_path.exists());

    // Preview now reports tun_needs_reload=true and loaded_in_runtime=false for the pending rule!
    let pending_preview = app.chain_preview(&p.id).await.unwrap();
    assert!(pending_preview.tun_live && pending_preview.tun_needs_reload);
    assert_eq!(pending_preview.rules.len(), 1);
    assert!(pending_preview.rules[0].active_in_config);
    assert!(!pending_preview.rules[0].loaded_in_runtime);

    // 3. Successful one-step TUN reload atomically replaces TUN, switches to chain clone, and follows GLOBAL.
    let reload_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reload_count_clone = reload_count.clone();
    let reloaded_state = loaded_controller();
    let reloaded_state_for_launch = reloaded_state.clone();
    let rt_handle = tokio::runtime::Handle::current();
    app.test_tun_launch = Some(Arc::new(move |_, cfg, _| {
        reload_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let doc: Value = serde_json::from_slice(&std::fs::read(cfg).unwrap()).unwrap();
        let api_addr = doc
            .pointer("/experimental/clash_api/external_controller")
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        let state = reloaded_state_for_launch.clone();
        rt_handle.block_on(async move {
            drop(spawn_mock_api(api_addr, state).await);
        });
        Ok(TunState::Active {
            pid: Some(5353),
            interface_name: "utun100".into(),
            provider: "test".into(),
            stack: "mixed".into(),
            mixed_port: None,
            profile_id: None,
        })
    }));

    let applied = app
        .change_chain(Change {
            profile: p.id.clone(),
            version: pending_preview.version,
            group: "Manual-Exit".into(),
            landing: "US-01".into(),
            transit: "SG-02".into(),
            action: Action::Apply,
            isolated: true,
            reload_tun: true,
            follow_global: true,
        })
        .await
        .unwrap();
    assert_eq!(applied.status, "tun_applied");
    assert_eq!(reload_count.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Preview now reports rule loaded AND active_in_group=true, tun_needs_reload=false, GLOBAL=Manual-Exit!
    let active_preview = app.chain_preview(&p.id).await.unwrap();
    assert!(active_preview.tun_live && !active_preview.tun_needs_reload);
    assert!(active_preview.rules[0].loaded_in_runtime);
    assert!(active_preview.rules[0].active_in_group);
    assert_eq!(active_preview.global_selection.as_deref(), Some("Manual-Exit"));

    // 4. Switching away and then back via change_chain hot-switches immediately WITHOUT reloading TUN!
    reloaded_state
        .groups
        .lock()
        .unwrap()
        .get_mut("Manual-Exit")
        .unwrap()
        .1 = "SG-02".into();
    let inactive_preview = app.chain_preview(&p.id).await.unwrap();
    assert!(inactive_preview.rules[0].loaded_in_runtime);
    assert!(!inactive_preview.rules[0].active_in_group);

    let switched = app
        .change_chain(Change {
            profile: p.id.clone(),
            version: inactive_preview.version,
            group: "Manual-Exit".into(),
            landing: "US-01".into(),
            transit: "SG-02".into(),
            action: Action::Apply,
            isolated: true,
            reload_tun: false,
            follow_global: false,
        })
        .await
        .unwrap();
    assert_eq!(switched.status, "tun_switched");
    assert_eq!(reload_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    let final_preview = app.chain_preview(&p.id).await.unwrap();
    assert!(final_preview.rules[0].active_in_group);

    // Same labels and detour, but the active daemon still has the old transit.
    let paths = app.data.read().await.paths.clone();
    let raw = paths.profile_raw_path(&p.id);
    vault::write_bytes_atomic(&raw, CHAIN_CLASH.replace("10001", "10101").as_bytes()).unwrap();
    let stale = app.chain_preview(&p.id).await.unwrap();
    assert!(stale.tun_needs_reload && !stale.rules[0].loaded_in_runtime);
    reloaded_state.writes.lock().unwrap().clear();
    let result = app
        .change_chain(global_change(&p.id, stale, false))
        .await
        .unwrap();
    assert_eq!(result.status, "tun_pending");
    assert!(reloaded_state.writes.lock().unwrap().is_empty());
    vault::write_bytes_atomic(&raw, CHAIN_CLASH.as_bytes()).unwrap();

    check_global_faults(&app, &p.id, &reloaded_state, false).await;
    check_global_faults(&app, &p.id, &reloaded_state, true).await;
    assert_eq!(reload_count.load(std::sync::atomic::Ordering::SeqCst), 4);
    let final_preview = app.chain_preview(&p.id).await.unwrap();
    assert!(final_preview.rules[0].loaded_in_runtime);

    // 5. Cancelling admin auth during Disable leaves the live TUN selector untouched.
    app.test_tun_launch = Some(Arc::new(|_, _, _| {
        Err(RouteError::new(FailureStage::TunStart, "cancelled")
            .with_code("authorization_cancelled"))
    }));
    let cancel_disable = app
        .change_chain(Change {
            profile: p.id.clone(),
            version: final_preview.version,
            group: "Manual-Exit".into(),
            landing: "US-01".into(),
            transit: "SG-02".into(),
            action: Action::Disable,
            isolated: true,
            reload_tun: true,
            follow_global: false,
        })
        .await
        .unwrap();
    assert_eq!(cancel_disable.status, "tun_pending");
    assert_eq!(
        reloaded_state.groups.lock().unwrap()["Manual-Exit"].1,
        "SG-02 → US-01"
    );
    assert!(matches!(
        cancel_disable.snapshot.tun,
        TunState::Active { pid: Some(5353), .. }
    ));

    // 6. Pre-launch failure (e.g., binary integrity mismatch before launch) keeps the running TUN intact;
    // post-launch failure clears active system proxy so the host is never blackholed on a dead port.
    std::fs::write(&fake_bin, "#!/bin/sh\nexit 1\n").unwrap();
    let preflight_err = app.reload_tun().await.unwrap_err();
    assert_eq!(preflight_err.stage, FailureStage::TunStart);
    assert!(matches!(
        app.get_snapshot().await.tun,
        TunState::Active { pid: Some(5353), .. }
    ));

    std::fs::write(&fake_bin, "#!/bin/sh\necho 'sing-box version 1.14.9'\nexit 0\n").unwrap();
    app.test_tun_launch = Some(Arc::new(|_, _, _| {
        Err(RouteError::new(FailureStage::TunStart, "new TUN failed after bootout"))
    }));
    {
        let mut g = app.data.write().await;
        g.snapshot.system_proxy = SystemProxyState::Active {
            services: vec!["Wi-Fi".into()],
            mixed_port,
            verified_at: chrono::Utc::now(),
        };
    }
    let post_launch_err = app.reload_tun().await.unwrap_err();
    assert_eq!(post_launch_err.stage, FailureStage::TunStart);
    let snap = app.get_snapshot().await;
    assert!(matches!(snap.tun, TunState::Error { .. }));
    assert!(matches!(snap.system_proxy, SystemProxyState::Disabled));

    // 7. A replacement whose controller never answers must not inherit the old
    // session's controller: it would report a healthy TUN and steer selections
    // through a credential the new daemon does not accept.
    {
        let mut g = app.data.write().await;
        g.snapshot.tun = TunState::Active {
            pid: Some(7000),
            interface_name: "utun101".into(),
            provider: "test".into(),
            stack: "mixed".into(),
            mixed_port: Some(mixed_port),
            profile_id: Some(p.id.clone()),
        };
        g.exit.tun_client = Some(ClashApiClient::new(&initial_addr, "secret-1").unwrap());
        g.exit.owned_tun_pid = Some(7000);
        g.tun_allow_lan = Some(false);
        app.publish_locked(&mut g);
    }
    app.test_tun_launch = Some(Arc::new(|_, _, _| {
        Ok(TunState::Active {
            pid: Some(7001),
            interface_name: "utun102".into(),
            provider: "test".into(),
            stack: "mixed".into(),
            mixed_port: None,
            profile_id: None,
        })
    }));
    // Same outcome as an ordinary enable whose controller never answers.
    let unverified_err = app.reload_tun().await.unwrap_err();
    assert_eq!(unverified_err.stage, FailureStage::TunStart);
    let unverified = app.get_snapshot().await;
    assert!(matches!(unverified.tun, TunState::Active { pid: Some(7001), .. }));
    assert_eq!(unverified.tun_issue, Some(core_model::TunIssue::Unresponsive));
    let g = app.data.read().await;
    assert!(g.exit.tun_client.is_none());
    assert!(g.exit.tun_unverified);
    assert_eq!(g.exit.owned_tun_pid, Some(7001));
}

#[test]
fn tun_endpoint_identity_includes_nested_members_and_authentication() {
    let loaded = json!({
        "outbounds": [
            {"tag": "clone", "type": "socks", "server": "127.0.0.1", "server_port": 10001,
             "detour": "Relay", "password": "demo"},
            {"tag": "Relay", "type": "selector", "outbounds": ["node"]},
            {"tag": "node", "type": "socks", "server": "127.0.0.1", "server_port": 10002},
            {"tag": "other", "type": "socks", "server": "127.0.0.1", "server_port": 10003}
        ]
    });
    let members = BTreeMap::from([("G".to_string(), vec!["clone".to_string()])]);
    let matches = |candidate: &Value| {
        tun_rule_loaded(
            &refresh::tags(candidate),
            &refresh::tags(&loaded),
            &members,
            "G",
            "Relay",
            Some("clone"),
        )
    };
    assert!(matches(&loaded));
    for (i, key, change) in [
        (0, "password", json!("other")),
        (0, "server_port", json!(10004)),
        (2, "server", json!("127.0.0.2")),
    ] {
        let mut candidate = loaded.clone();
        candidate["outbounds"][i][key] = change;
        assert!(!matches(&candidate), "outbounds[{i}].{key}");
    }
    let mut unrelated = loaded.clone();
    unrelated["outbounds"][3]["server_port"] = json!(10005);
    assert!(matches(&unrelated));
}

#[test]
fn tun_rule_loaded_fails_closed_without_tun_doc_and_ignores_empty_detour() {
    let members = BTreeMap::from([(
        "Manual-Exit".to_string(),
        vec!["SG-02".to_string(), "SG-02 → US-01".to_string()],
    )]);
    // Without a readable .tun.json, an isolated clone name in the selector must not attest loaded state.
    assert!(!tun_rule_loaded(
        &HashMap::new(),
        &HashMap::new(),
        &members,
        "Manual-Exit",
        "SG-02",
        Some("SG-02 → US-01"),
    ));
    let doc = json!({
        "outbounds": [
            { "tag": "SG-02", "type": "socks" },
            { "tag": "US-01", "type": "socks" }
        ]
    });
    let tun_doc_empty_detour = json!({
        "outbounds": [
            { "tag": "SG-02", "type": "socks", "detour": "" },
            { "tag": "US-01", "type": "socks" },
            { "tag": "by-name", "type": "socks", "detour": "" }
        ]
    });
    assert!(!tun_chains_stale(&doc, Some(&tun_doc_empty_detour), &[]));
}
