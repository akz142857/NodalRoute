use super::*;
pub(super) fn fixture() -> (tempfile::TempDir, Access) {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    (dir, Access::new(app, paths, || {}))
}
async fn command(a: &Access, action: &str, item: &str) -> Value {
    a.desktop(action, item, true, true).await.unwrap()
}
async fn grant(a: &Access) -> Grant {
    let g = Grant {
        owner: id(),
        checks: true,
        proposals: true,
        until: None,
    };
    a.0.state.lock().await.grants.insert(id(), g.clone());
    g
}
#[tokio::test]
async fn request_ids_bind_the_payload_even_when_a_recent_check_is_reused() {
    let (_dir, a) = fixture();
    let g = grant(&a).await;
    let mut args = json!({"target":"chatgpt.com","control":"claude.ai","request_id":"first"});
    let first = a.call(&g, "run_check", args.clone()).await.unwrap();
    let reordered = json!({"request_id":"first","control":"claude.ai","target":"chatgpt.com"});
    assert_eq!(a.call(&g, "run_check", reordered).await.unwrap(), first);
    let mut changed = args.clone();
    changed["target"] = json!("gemini.google.com");
    assert_eq!(
        a.call(&g, "run_check", changed.clone()).await,
        Err("request_conflict")
    );
    let rev = a.rev(&g.owner).await;
    {
        let mut state = a.0.state.lock().await;
        let job = &mut state.jobs[0];
        job.status = "checked";
        job.baseline = Some(probe::Baseline {
            rev,
            measured: Instant::now(),
            target: "chatgpt.com".into(),
            control: "claude.ai".into(),
            group: "test".into(),
            node: "test".into(),
            outcome: "reachable",
        });
    }
    args["request_id"] = json!("cached");
    let cached = a.call(&g, "run_check", args.clone()).await.unwrap();
    assert_eq!(cached["job_id"], first["job_id"]);
    a.0.state.lock().await.jobs[0]
        .baseline
        .as_mut()
        .unwrap()
        .measured -= Duration::from_secs(16);
    assert_eq!(a.call(&g, "run_check", args).await.unwrap(), cached);
    changed["request_id"] = json!("cached");
    assert_eq!(
        a.call(&g, "run_check", changed.clone()).await,
        Err("request_conflict")
    );
    let other = grant(&a).await;
    assert_ne!(
        a.call(&other, "run_check", changed).await.unwrap()["job_id"],
        first["job_id"]
    );
}

#[tokio::test]
#[ignore = "local socket"]
async fn ipc_denial_and_storage_failure_leave_no_unused_listener() {
    let (_dir, a) = fixture();
    let path = a.0.paths.root.join("ai-access.json");
    std::fs::create_dir(&path).unwrap();
    assert_eq!(
        a.desktop("register", "test", true, true).await,
        Err("storage")
    );
    assert!(a.0.state.lock().await.ipc.is_none());
    std::fs::remove_dir(path).unwrap();
    tokio::task::yield_now().await;
    let registered = command(&a, "register", "test").await;
    let req = json!({"client":registered["clients"][0]["id"],"name":"get_context","arguments":{}});
    ipc::request(&a.0.paths.root, &req).await.unwrap();
    let status = command(&a, "status", "").await;
    let binding = status["pending"][0]["id"].as_str().unwrap();
    let path = a.0.paths.root.join("ai-access.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(
        a.desktop("allow", binding, true, true).await,
        Err("storage")
    );
    let retry = command(&a, "status", "").await;
    assert_eq!(retry["pending"][0]["id"], binding);
    assert_eq!(retry["clients"][0]["bound"], false);
    std::fs::remove_dir(path).unwrap();
    let result = command(&a, "deny", binding).await;
    assert_eq!(result["clients"], json!([]));
    assert!(a.0.state.lock().await.ipc.is_none());
    tokio::task::yield_now().await;
    assert!(ipc::request(&a.0.paths.root, &req).await.is_err());
}

// Withdrawing access must not wait for a disk that cannot be written.
#[tokio::test]
#[ignore = "local socket"]
async fn withdrawn_access_ends_even_when_it_cannot_be_saved() {
    for action in ["disable", "revoke"] {
        let (_dir, a) = fixture();
        let url = command(&a, "enable", "").await["url"].as_str().unwrap().to_owned();
        let registered = command(&a, "register", "test").await;
        let client = registered["clients"][0]["id"].as_str().unwrap().to_owned();
        a.0.state.lock().await.prefs.clients[0].executable = Some("/bin/test".into());
        let g = grant(&a).await;
        let path = a.0.paths.root.join("ai-access.json");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(a.desktop(action, &client, false, false).await, Err("storage"));
        {
            let s = a.0.state.lock().await;
            assert!(!s.authorized(&client), "{action}");
            assert!(s.ipc.is_none(), "{action}");
            if action == "disable" {
                assert!(!s.authorized(&g.owner) && s.http.is_none() && s.grants.is_empty());
            }
        }
        tokio::task::yield_now().await;
        assert_eq!(reqwest::get(&url).await.is_err(), action == "disable");
        // A later successful write also records the withdrawal.
        std::fs::remove_dir(&path).unwrap();
        command(&a, "disable", "").await;
        let b = Access::new(a.0.orch.clone(), a.0.paths.clone(), || {});
        assert!(!b.0.state.lock().await.authorized(&client));
    }
}

#[tokio::test]
async fn revoked_while_waiting_for_revision_cannot_read_or_replay_jobs() {
    for method in ["get_result", "request_review", "run_check"] {
        let (_dir, a) = fixture();
        let g = grant(&a).await;
        let args = json!({"target":"chatgpt.com","control":"claude.ai","request_id":"replay"});
        let job = a.call(&g, "run_check", args.clone()).await.unwrap();
        let params = if method == "run_check" {
            args
        } else {
            json!({"job_id":job["job_id"]})
        };
        // Hold the revision read after initial authentication, then revoke.
        let held = a.0.orch.data.write().await;
        let request = a.call(&g, method, params);
        tokio::pin!(request);
        tokio::select! {
            biased;
            _ = &mut request => panic!("revision read did not block"),
            _ = tokio::task::yield_now() => {}
        }
        command(&a, "revoke", &g.owner).await;
        drop(held);
        assert_eq!(request.await, Err("unauthorized"), "{method}");
    }
}

#[tokio::test]
async fn settings_aba_and_scoped_references() {
    let (_dir, a) = fixture();
    let g = grant(&a).await;
    let before = a.rev(&g.owner).await;
    let s = a.0.orch.get_settings().await;
    let mut t = s.clone();
    t.block_quic = !s.block_quic;
    a.0.orch.update_settings(t).await.unwrap();
    a.0.orch.update_settings(s).await.unwrap();
    assert_ne!(before, a.rev(&g.owner).await);
    assert_ne!(a.rev(&g.owner).await, a.rev("other").await);
    assert_eq!(
        a.call(
            &g,
            "run_check",
            json!({"target":"127.0.0.1","control":"claude.ai","request_id":"x"})
        )
        .await,
        Err("bad_request")
    );
    let args = json!({"target":"chatgpt.com","control":"claude.ai","request_id":"x"});
    let first = a.call(&g, "run_check", args.clone()).await.unwrap();
    assert_eq!(first, a.call(&g, "run_check", args).await.unwrap());
    let jid = first["job_id"].as_str().unwrap();
    let other = grant(&a).await;
    assert_eq!(
        a.call(&other, "get_result", json!({"job_id":jid})).await,
        Err("not_found")
    );
    command(&a, "deny", jid).await;
    assert!(a.desktop("allow", jid, true, true).await.is_err());
    assert_eq!(
        a.call(&g, "get_result", json!({"job_id":jid}))
            .await
            .unwrap()["status"],
        "denied"
    );
}
#[tokio::test]
async fn stale_preferences_and_expired_approval() {
    let (_dir, a) = fixture();
    let app = &a.0.orch;
    let old = app.get_settings().await;
    app.upsert_app_route_rule("SampleApp".into(), core_model::AppRouteAction::Direct, None)
        .await
        .unwrap();
    let current = app.update_preferences(old).await.unwrap();
    assert_eq!(current.app_route_rules[0].process_name, "SampleApp");
    let g = grant(&a).await;
    let job = a
        .call(
            &g,
            "run_check",
            json!({"target":"chatgpt.com","control":"claude.ai","request_id":"expire"}),
        )
        .await
        .unwrap();
    let jid = job["job_id"].as_str().unwrap();
    a.0.state.lock().await.jobs[0].created -= Duration::from_secs(121);
    assert_eq!(a.desktop("allow", jid, true, true).await, Err("expired"));
    assert_eq!(
        a.call(&g, "get_result", json!({"job_id":jid}))
            .await
            .unwrap()["status"],
        "expired"
    );
}
#[tokio::test]
async fn revoked_mcp_jobs_keep_their_desktop_label_but_not_authority() {
    let (_dir, a) = fixture();
    let g = grant(&a).await;
    {
        let mut state = a.0.state.lock().await;
        state.grants.clear();
        state.prefs.clients.push(Client {
            id: g.owner.clone(),
            name: "Test Client".into(),
            executable: Some("fixture".into()),
            checks: true,
            proposals: true,
        });
    }
    let args = json!({"target":"chatgpt.com","control":"claude.ai","request_id":"label"});
    let job = a.call(&g, "run_check", args).await.unwrap();
    assert!(!job.to_string().contains("Test Client"));
    let desktop = command(&a, "revoke", &g.owner).await;
    assert_eq!(desktop["recent"][0]["name"], "Test Client");
    assert_eq!(desktop["recent"][0]["status"], "expired");
    assert_eq!(
        a.call(&g, "get_context", json!({})).await,
        Err("unauthorized")
    );
}

#[tokio::test]
#[ignore = "loopback HTTP"]
async fn unclaimed_http_access_can_be_revoked_without_writing_preferences() {
    let (_dir, a) = fixture();
    let c = reqwest::Client::builder().no_proxy().build().unwrap();
    let prepared = command(&a, "prepare_copy", "").await;
    let url = prepared["url"].as_str().unwrap();
    let base = url.trim_end_matches("ai");
    let pair = || c.post(format!("{base}pair")).json(&json!({}));
    assert_eq!(pair().send().await.unwrap().status(), 403);
    assert_eq!(
        a.desktop("copy", "stale address", false, false).await,
        Err("address_changed")
    );
    assert_eq!(pair().send().await.unwrap().status(), 403);
    command(&a, "copy", url).await;
    let p = pair().send().await.unwrap().json::<Value>().await.unwrap();
    let token = p["request_token"].as_str().unwrap();
    let pending = command(&a, "status", "").await;
    let id = pending["pending"][0]["id"].as_str().unwrap();
    let approved = a.desktop("allow", id, false, false).await.unwrap();
    assert_eq!(approved["pending"], json!([]));
    let session = &approved["sessions"][0];
    assert_eq!(session["awaiting_exchange"], true);
    assert_eq!(session["checks"], false);
    assert_eq!(session["proposals"], false);
    assert!(!approved.to_string().contains(token));
    assert_eq!(
        a.desktop("copy", url, false, false).await,
        Err("pair_pending")
    );
    std::fs::create_dir(a.0.paths.root.join("ai-access.json")).unwrap();
    let state = command(&a, "revoke", session["id"].as_str().unwrap()).await;
    assert_eq!(state["sessions"], json!([]));
    let exchange = c
        .post(format!("{base}session"))
        .bearer_auth(token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(exchange.status(), 401);
    assert_eq!(pair().send().await.unwrap().status(), 403);
    // Capacity can change while the clipboard operation is in progress.
    command(&a, "prepare_copy", "").await;
    for _ in 0..8 {
        grant(&a).await;
    }
    for action in ["prepare_copy", "copy"] {
        assert_eq!(
            a.desktop(action, url, false, false).await,
            Err("session_limit")
        );
    }
    assert_eq!(pair().send().await.unwrap().status(), 403);
    a.0.state.lock().await.grants.clear();
    command(&a, "copy", url).await;
    assert_eq!(pair().send().await.unwrap().status(), 200);
}

#[tokio::test]
#[ignore = "loopback HTTP"]
async fn http_pairing_replay_origins_and_disable() {
    let (_dir, a) = fixture();
    let c = reqwest::Client::builder().no_proxy().build().unwrap();
    assert!(command(&a, "status", "").await["url"].is_null());
    let url = command(&a, "enable", "").await["url"]
        .as_str()
        .unwrap()
        .to_owned();
    let base = url.trim_end_matches("ai");
    let pair = || c.post(format!("{base}pair")).json(&json!({}));
    assert_eq!(pair().send().await.unwrap().status(), 403);
    assert_eq!(command(&a, "prepare_copy", "").await["url"], url);
    assert_eq!(command(&a, "copy", &url).await["url"], url);
    assert_eq!(c.get(&url).send().await.unwrap().status(), 200);
    for (k, v) in [
        ("Host", "localhost"),
        ("Host", "127.0.0.1"),
        ("origin", "null"),
        ("origin", "https://example.org"),
        ("Sec-Fetch-Site", "cross-site"),
    ] {
        assert_eq!(pair().header(k, v).send().await.unwrap().status(), 403)
    }
    assert_eq!(
        c.post(format!("{base}pair")).send().await.unwrap().status(),
        415
    );
    assert_eq!(
        c.get(format!("{base}context"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let p = pair().send().await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(pair().send().await.unwrap().status(), 429);
    let session = || {
        c.post(format!("{base}session"))
            .bearer_auth(p["request_token"].as_str().unwrap())
            .json(&json!({}))
    };
    assert_eq!(session().send().await.unwrap().status(), 202);
    let s = command(&a, "status", "").await;
    assert_eq!(s["pending"][0]["code"], p["code"]);
    assert!(!s.to_string().contains(p["request_token"].as_str().unwrap()));
    let approval = command(&a, "allow", s["pending"][0]["id"].as_str().unwrap()).await;
    let token = session()
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(session().send().await.unwrap().status(), 401);
    let token = token["access_token"].as_str().unwrap();
    let context = || c.get(format!("{base}context")).bearer_auth(token);
    let v = context()
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(v["kernel"], "stopped", "{v}");
    assert!(!v.to_string().contains(token));
    assert_eq!(
        c.post(format!("{base}allow"))
            .bearer_auth(token)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let check = |target: &str| {
        c.post(format!("{base}checks"))
            .bearer_auth(token)
            .json(&json!({"target":target,"control":"claude.ai","request_id":"retry"}))
    };
    assert_eq!(check("chatgpt.com").send().await.unwrap().status(), 200);
    let conflict = check("gemini.google.com").send().await.unwrap();
    assert_eq!(conflict.status(), 409);
    assert_eq!(
        conflict.json::<Value>().await.unwrap()["error"],
        "request_conflict"
    );
    let sessions = command(&a, "status", "").await;
    assert_eq!(sessions["sessions"][0]["id"], approval["sessions"][0]["id"]);
    assert_eq!(sessions["sessions"][0]["awaiting_exchange"], false);
    assert_eq!(sessions["sessions"][0]["proposals"], true);
    assert_eq!(sessions["pending"].as_array().unwrap().len(), 1);
    command(
        &a,
        "revoke",
        sessions["sessions"][0]["id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(context().send().await.unwrap().status(), 401);
    assert_eq!(command(&a, "status", "").await["pending"], json!([]));
    command(&a, "prepare_copy", "").await;
    command(&a, "disable", "").await;
    assert_eq!(a.desktop("copy", &url, false, false).await, Err("disabled"));
    assert!(command(&a, "status", "").await["url"].is_null());
    tokio::task::yield_now().await;
    assert!(c.get(url).send().await.is_err());
    let b = Access::new(a.0.orch.clone(), a.0.paths.clone(), || {});
    assert_eq!(b.desktop("copy", "", false, false).await, Err("disabled"));
    assert_eq!(
        b.desktop("prepare_copy", "", false, false).await,
        Err("disabled")
    );
    let path = b.0.paths.root.join("ai-access.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(b.desktop("enable", "", false, false).await, Err("storage"));
    let status = command(&b, "status", "").await;
    assert_eq!(status["disabled"], true);
    assert!(status["url"].is_null());
}
#[tokio::test]
#[ignore = "local socket"]
async fn ipc_register_bind_restart_and_revoke() {
    let (_dir, a) = fixture();
    let p = &a.0.paths;
    let s = command(&a, "register", "Test").await;
    let client = s["clients"][0]["id"].as_str().unwrap();
    let req = json!({"client":client,"name":"get_capabilities","arguments":{}});
    let v = ipc::request(&p.root, &req).await.unwrap();
    assert_eq!(v["error"], "confirm_client_in_desktop_then_retry", "{v}");
    let s = command(&a, "status", "").await;
    command(&a, "allow", s["pending"][0]["id"].as_str().unwrap()).await;
    let v = ipc::request(&p.root, &req).await.unwrap();
    assert_eq!(v["checks"], true, "{v}");
    let rpc = |name: &str| {
        mcp::rpc(
            &p.root,
            client,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name}}),
        )
    };
    let response = rpc("get_context").await.unwrap();
    let data: Value =
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(data["kernel"], "stopped");
    assert_eq!(data["expected_revision"], v["expected_revision"]);
    assert_eq!(rpc("allow").await.unwrap()["result"]["isError"], true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            p.root
                .join(".ai.sock")
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    a.0.state.lock().await.ipc.take().unwrap().abort();
    tokio::task::yield_now().await;
    let b = Access::new(a.0.orch.clone(), p.clone(), || {});
    b.resume().await;
    assert_eq!(ipc::request(&p.root, &req).await.unwrap()["checks"], true);
    command(&b, "revoke", client).await;
    tokio::task::yield_now().await;
    assert!(ipc::request(&p.root, &req).await.is_err());
}

#[tokio::test]
#[ignore = "local TLS and sing-box"]
async fn real_node_review_retest_and_rollback() {
    #[cfg(target_os = "macos")]
    repair::FIXTURE_PF
        .scope(false, loopback_repairs(false))
        .await;
    #[cfg(not(target_os = "macos"))]
    loopback_repairs(false).await;
}
#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "local git, TLS and sing-box"]
async fn real_git_process_route() {
    repair::FIXTURE_PF
        .scope(false, loopback_repairs(true))
        .await;
}
async fn loopback_repairs(real_git: bool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    let (_dir, mut a) = fixture();
    let server = crate::test_https::Server::new();
    std::fs::write(server.dir.path().join("test.srs"), b"ok").unwrap();
    let tls_port = url::Url::parse(&server.origin).unwrap().port().unwrap();
    Arc::get_mut(&mut a.0).unwrap().cert = Some(server.cert.clone());
    let app = &a.0.orch;
    app.register_kernel(
        "test".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = allocate_loopback_port().unwrap();
    #[cfg(target_os = "macos")]
    let port = settings.mixed_port;
    settings.ai_core_stability = false;
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();
    let mut outs = vec![json!({"type":"selector","tag":"Choice","outbounds":["A","B","C"]})];
    let fail_control = Arc::new(std::sync::atomic::AtomicBool::new(!real_git));
    for tag in ["A", "B", "C", "direct"] {
        let fail_control = fail_control.clone();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        outs.push(json!({"type":"http","tag":tag,"server":"127.0.0.1","server_port":listener.local_addr().unwrap().port()}));
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let fail_control = fail_control.load(std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut head = vec![];
                    while !head.ends_with(b"\r\n\r\n") && head.len() < 4096 {
                        let Ok(b) = s.read_u8().await else { return };
                        head.push(b)
                    }
                    let Ok(head) = String::from_utf8(head) else {
                        return;
                    };
                    if !head.starts_with("CONNECT ") {
                        return;
                    }
                    s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(340)).await;
                    if tag == "direct" {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        return;
                    }
                    if fail_control
                        || matches!(tag, "A" | "C") && head.contains("profile.example.org")
                    {
                        return;
                    }
                    let mut next = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut next).await;
                });
            }
        });
    }
    let profile=app.import_profile_text("test".into(),json!({"outbounds":outs,"route":{"find_process":true,"rules":[{"domain":["profile.example.org","control.example.org"],"outbound":"Choice"}],"final":"Choice"}}).to_string(),None).await.unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    let g = grant(&a).await;
    let banner = app
        .active_api_client()
        .await
        .unwrap()
        .probe_version()
        .await
        .unwrap();
    if let Some(version) = banner.strip_prefix("sing-box ")
        && version.split('.').count() == 3
        && version.split('.').all(|n| n.parse::<u16>().is_ok())
    {
        let context = a.call(&g, "get_context", json!({})).await.unwrap();
        assert_eq!(context["kernel_version"], version);
    }
    {
        let mut d = app.data.write().await;
        assert!(repair::eligible(&d, "select_node").is_ok());
        #[cfg(target_os = "macos")]
        assert_eq!(
            repair::FIXTURE_PF
                .scope(true, async { repair::eligible(&d, "select_node") })
                .await,
            Err("kill_switch")
        );
        d.state.settings.ai_guard.auto_switch = true;
        assert_eq!(
            repair::eligible(&d, "select_node"),
            Err("protection_or_automation")
        );
        d.state.settings.ai_guard.auto_switch = false;
        d.snapshot.tun = TunState::Installing;
        assert_eq!(
            repair::eligible(&d, "set_app_proxy"),
            Err("tun_unsupported")
        );
        d.snapshot.tun = TunState::Disabled;
        let conflict = d.paths.root.join("chain-recovery.json");
        std::fs::write(&conflict, b"malformed").unwrap();
        assert_eq!(repair::eligible(&d, "select_node"), Err("recovery_pending"));
        std::fs::remove_file(conflict).unwrap();
    }
    if !real_git {
        // Both requests followed the expected chain, but neither completed TLS.
        let check = a.call(&g, "run_check", json!({
            "request_id":id(), "target":"profile.example.org", "control":"control.example.org"
        })).await.unwrap();
        let jid = check["job_id"].as_str().unwrap();
        command(&a, "allow", jid).await;
        let job = wait(&a, &g, jid).await;
        assert_eq!(job["status"], "checked", "{job}");
        assert_eq!(job["result"]["same_path_verified"], true);
        assert_eq!(job["result"]["control_status"], "transport");
        assert_eq!(job["result"].get("evidence_for"), Some(&Value::Null));
        let rev = a.rev(&g.owner).await;
        let proposal = json!({"request_id":id(),"expected_revision":rev,"action":"select_node",
            "group_ref":tools::reference(&rev,"out","Choice"),"node_ref":tools::reference(&rev,"out","B"),"evidence_refs":[jid]});
        assert_eq!(
            a.call(&g, "propose_change", proposal).await,
            Err("missing_evidence")
        );
        fail_control.store(false, std::sync::atomic::Ordering::SeqCst);
        for (next, expected, event) in [
            ("C", "rolled_back", ""),
            ("B", "rolled_back", "quit"),
            ("B", "failed", "network_changed"),
            ("B", "failed", "manual_choice"),
            ("B", "succeeded", ""),
        ] {
            a.0.state.lock().await.last_check = None;
            a.0.state.lock().await.last_compile = None;
            let check=a.call(&g,"run_check",json!({"request_id":id(),"target":"profile.example.org","control":"control.example.org"})).await.unwrap();
            let jid = check["job_id"].as_str().unwrap();
            command(&a, "allow", jid).await;
            let job = wait(&a, &g, jid).await;
            assert_eq!(job["status"], "checked", "{job}");
            assert_eq!(job["result"]["same_path_verified"], true, "{job}");
            assert_eq!(job["result"]["evidence_for"], "select_node");
            let rev = a.rev(&g.owner).await;
            let proposal=a.call(&g,"propose_change",json!({"request_id":id(),"expected_revision":rev,"action":"select_node","group_ref":tools::reference(&rev,"out","Choice"),"node_ref":tools::reference(&rev,"out",next),"evidence_refs":[jid]})).await.unwrap();
            let pid = proposal["job_id"].as_str().unwrap();
            let review = || a.call(&g, "request_review", json!({"job_id":pid}));
            assert_eq!(review().await.unwrap(), review().await.unwrap());
            if event == "network_changed" {
                app.invalidate_eval_route(&mut *app.data.write().await);
            }
            command(&a, "allow", pid).await;
            assert_eq!(a.desktop("allow", pid, true, true).await, Err("expired"));
            if matches!(event, "quit" | "manual_choice") {
                tokio::time::timeout(Duration::from_secs(3), async {
                    while !a
                        .0
                        .state
                        .lock()
                        .await
                        .jobs
                        .iter()
                        .any(|j| j.id == pid && j.status == "verifying")
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                if event == "quit" {
                    a.prepare_exit().await;
                } else {
                    // Emulate a concurrent controller change without invoking any OS proxy hooks.
                    app.active_api_client()
                        .await
                        .unwrap()
                        .select_proxy("Choice", "C")
                        .await
                        .unwrap();
                }
            }
            let job = wait(&a, &g, pid).await;
            assert_eq!(job["status"], expected, "{job}");
            let api = app.active_api_client().await.unwrap();
            if event == "manual_choice" {
                assert_eq!(job["result"]["error"], "recovery_pending");
                assert!(repair::owns(&api, "Choice", "C").await);
                assert!(pending(&a.0.paths));
                command(&a, "acknowledge", "").await;
                assert!(repair::owns(&api, "Choice", "C").await);
                api.select_proxy("Choice", "A").await.unwrap();
            } else if event == "network_changed" {
                assert_eq!(job["result"]["error"], "stale");
            }
            assert!(!pending(&a.0.paths));
            let selected = if expected == "succeeded" { next } else { "A" };
            assert!(repair::owns(&api, "Choice", selected).await);
        }
        // This fixture runs the real preflight, settings commit, restart and probes.
        // Process metadata isn't provided by all host kernels, so inject only those samples.
        {
            let mut settings = app.get_settings().await;
            settings.app_route_rules.push(core_model::AppRouteRule {
                id: "sample".into(),
                enabled: true,
                process_name: "SampleApp".into(),
                action: core_model::AppRouteAction::Direct,
                note: Some("never-include-note".into()),
            });
            app.update_settings(settings).await.unwrap();
            app.start_or_reload_profile(&profile.id).await.unwrap();
            for case in [
                "failed_reload",
                "rollback_missing_profile",
                "conflicting_samples",
                "default_path",
                "success",
            ] {
                let conflict = case != "success";
                a.0.state.lock().await.last_check = None;
                a.0.state.lock().await.last_compile = None;
                let check=a.call(&g,"run_check",json!({"request_id":id(),"target":"profile.example.org","control":"control.example.org"})).await.unwrap();
                let jid = check["job_id"].as_str().unwrap();
                command(&a, "allow", jid).await;
                let job = wait(&a, &g, jid).await;
                assert_eq!(job["result"]["target_status"], "reachable", "{job}");
                let rev = a.rev(&g.owner).await;
                *a.0.fixture_connections.lock().await = Some(vec![sample(&["direct"])]);
                let request = json!({"action":"set_app_proxy","request_id":id(),"expected_revision":rev,"rule_ref":tools::reference(&rev,"rule","sample"),"evidence_refs":[jid]});
                let proposal = a.call(&g, "propose_change", request).await;
                let proposal = proposal.unwrap();
                assert!(!proposal.to_string().contains("never-include-note"));
                let pid = proposal["job_id"].as_str().unwrap();
                a.call(&g, "request_review", json!({"job_id":pid}))
                    .await
                    .unwrap();
                let fail = a.0.paths.root.join("simulate-reload-failure");
                if case == "failed_reload" {
                    std::fs::write(&fail, b"").unwrap();
                }
                command(&a, "allow", pid).await;
                let job = wait(&a, &g, pid).await;
                if case == "failed_reload" {
                    std::fs::remove_file(&fail).unwrap();
                    assert_eq!(job["status"], "rolled_back", "{job}");
                    assert_eq!(job["result"]["reason"], "reload_failed");
                    assert_eq!(
                        app.get_settings().await.app_route_rules[0].action,
                        core_model::AppRouteAction::Direct
                    );
                    assert!(!pending(&a.0.paths));
                    continue;
                }
                assert_eq!(job["status"], "retry", "{job}");
                // Force a real rollback preflight failure after a successful
                // reload. Only the disposable test profile is moved.
                let raw = a.0.paths.profile_raw_path(&profile.id);
                let unavailable = raw.with_extension("unavailable");
                if case == "rollback_missing_profile" {
                    std::fs::rename(&raw, &unavailable).unwrap();
                }
                let mut rows = vec![sample(&["B", "Choice"]), sample(&["B", "Choice"])];
                if case == "default_path" {
                    rows[0].rule = "domain=profile.example.org => route(Choice)".into();
                } else if conflict {
                    rows.push(sample(&["direct"]));
                }
                *a.0.fixture_connections.lock().await = Some(rows);
                tokio::time::sleep(Duration::from_millis(3000)).await;
                let job = wait(&a, &g, pid).await;
                if case == "rollback_missing_profile" {
                    assert_eq!(job["status"], "failed", "{job}");
                    assert_eq!(job["result"]["error"], "recovery_pending");
                    assert_eq!(command(&a, "status", "").await["recovery"], true);
                    let mut d = app.data.write().await;
                    assert_eq!(repair::eligible(&d, "select_node"), Err("recovery_pending"));
                    assert_eq!(repair::reconcile(&mut d), Err("inspect_recovery"));
                    drop(d);
                    std::fs::rename(&unavailable, &raw).unwrap();
                    app.start_or_reload_profile(&profile.id).await.unwrap();
                    assert_eq!(
                        app.get_settings().await.app_route_rules[0].action,
                        core_model::AppRouteAction::Direct
                    );
                    assert!(pending(&a.0.paths));
                    command(&a, "acknowledge", "").await;
                    assert!(!pending(&a.0.paths));
                    continue;
                }
                assert_eq!(
                    job["status"],
                    if conflict { "rolled_back" } else { "succeeded" },
                    "{job}"
                );
                if case == "default_path" {
                    assert_eq!(
                        job["result"]["application"]["status"],
                        "process_rule_unverified"
                    );
                }
                let expected = if conflict {
                    core_model::AppRouteAction::Direct
                } else {
                    core_model::AppRouteAction::Proxy
                };
                assert_eq!(app.get_settings().await.app_route_rules[0].action, expected);
                let disk: AppSettings =
                    vault::load_json_or_default(&a.0.paths.settings_file).unwrap();
                assert_eq!(disk.app_route_rules[0].action, expected);
                assert!(!pending(&a.0.paths));
            }
        }
    }
    #[cfg(target_os = "macos")]
    if real_git {
        app.active_api_client()
            .await
            .unwrap()
            .select_proxy("Choice", "B")
            .await
            .unwrap();
        let process = "git-remote-http";
        let mut s = app.get_settings().await;
        s.app_route_rules.push(core_model::AppRouteRule {
            id: "git".into(),
            enabled: true,
            process_name: process.into(),
            action: core_model::AppRouteAction::Direct,
            note: None,
        });
        app.update_settings(s).await.unwrap();
        app.start_or_reload_profile(&profile.id).await.unwrap();
        let git = || {
            let mut cmd = tokio::process::Command::new("/usr/bin/git");
            cmd.current_dir(server.dir.path())
                .env_clear()
                .env("HOME", server.dir.path())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("GIT_SSL_CAINFO", server.dir.path().join("cert.pem"))
                .args([
                    "-c",
                    &format!("http.proxy=http://127.0.0.1:{port}"),
                    "ls-remote",
                    "https://profile.example.org/demo.git",
                ])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap()
        };
        a.0.state.lock().await.last_check = None;
        a.0.state.lock().await.last_compile = None;
        let check = a.call(&g, "run_check", json!({"request_id":id(),"target":"profile.example.org","control":"control.example.org"})).await.unwrap();
        let jid = check["job_id"].as_str().unwrap();
        command(&a, "allow", jid).await;
        let job = wait(&a, &g, jid).await;
        assert_eq!(job["result"]["target_status"], "reachable");
        assert_eq!(job["result"]["evidence_for"], "set_app_proxy");
        let inspect = a
            .call(&g, "inspect_path", json!({"target":"profile.example.org"}))
            .await
            .unwrap();
        assert_eq!(inspect["prediction"]["outbound"], Value::Null);
        assert_eq!(inspect["group"]["source"], "probe_config");
        assert_eq!(
            inspect["group"]["group_ref"],
            job["result"]["verified_group_ref"]
        );
        assert_eq!(
            inspect["group"]["current"],
            job["result"]["verified_node_ref"]
        );
        assert_eq!(inspect["group"]["nodes"].as_array().unwrap().len(), 3);
        let mut before = git();
        let deadline = Instant::now() + Duration::from_secs(5);
        let path = loop {
            let path = a
                .call(
                    &g,
                    "inspect_path",
                    json!({"target":"profile.example.org","process":process}),
                )
                .await
                .unwrap();
            if path["observed"]["status"] == "observed"
                || before.try_wait().unwrap().is_some()
                || Instant::now() >= deadline
            {
                break path;
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        };
        assert!(path["group"].is_null());
        assert_eq!(
            path["observed"]["path"],
            json!(["direct"]),
            "{path} {:?}",
            app.get_connections().await
        );
        let proposal = a.call(&g,"propose_change",json!({"action":"set_app_proxy","request_id":id(),"expected_revision":path["expected_revision"],"rule_ref":path["app_rules"][0]["rule_ref"],"evidence_refs":[jid]})).await.unwrap();
        assert!(!before.wait_with_output().await.unwrap().status.success());
        let pid = proposal["job_id"].as_str().unwrap();
        a.call(&g, "request_review", json!({"job_id":pid}))
            .await
            .unwrap();
        command(&a, "allow", pid).await;
        let retry = wait(&a, &g, pid).await;
        assert_eq!(retry["status"], "retry", "{retry}");
        let after = git().wait_with_output().await.unwrap();
        assert!(
            after.status.success(),
            "{}",
            String::from_utf8_lossy(&after.stderr)
        );
        assert!(String::from_utf8_lossy(&after.stdout).contains("refs/heads/main"));
        tokio::time::sleep(Duration::from_secs(3)).await;
        let done = wait(&a, &g, pid).await;
        assert_eq!(done["status"], "succeeded", "{done}");
        assert_eq!(
            done["result"]["application"]["status"],
            "proxy_rule_verified"
        );
        let disk: AppSettings = vault::load_json_or_default(&a.0.paths.settings_file).unwrap();
        assert_eq!(
            disk.app_route_rules[0].action,
            core_model::AppRouteAction::Proxy
        );
        assert!(!pending(&a.0.paths));
    }
    app.stop_kernel().await.unwrap();
}
async fn wait(a: &Access, g: &Grant, jid: &str) -> Value {
    for _ in 0..200 {
        let j = a
            .call(g, "get_result", json!({"job_id":jid}))
            .await
            .unwrap();
        if !matches!(
            j["status"].as_str(),
            Some("applying" | "verifying" | "checking")
        ) {
            return j;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timeout")
}

fn sample(chain: &[&str]) -> core_model::ConnectionRecord {
    let target = chain.last().unwrap();
    serde_json::from_value(json!({"id":id(),"process":"/Applications/SampleApp","host":"profile.example.org","network":"tcp","destination_ip":"","destination_port":"443","rule":format!("process_name=SampleApp => route({target})"),"rule_payload":"","chains":chain,"upload":0,"download":0,"start":Utc::now()})).unwrap()
}
