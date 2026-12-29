use super::*;

#[test]
fn exact_https_source_consent_and_unique_tag() {
    let item = json!({"type":"remote", "tag":"test", "format":"binary",
        "url":"https://example.invalid/a.srs?token=sensitive", "http_client":{"detour":"Proxy"}});
    let selected = source(&item).unwrap();
    assert!(selected.proxy);
    assert!(
        !serde_json::to_string(&selected)
            .unwrap()
            .contains("sensitive")
    );
    for url in [
        "http://example.invalid/a.srs",
        "https://example.invalid/a.json",
        "https://name:password@example.invalid/a.srs",
    ] {
        let mut changed = item.clone();
        changed["url"] = json!(url);
        assert!(source(&changed).is_none());
    }
    let mut changed = item.clone();
    changed["url"] = json!("https://example.invalid/b.srs");
    assert_ne!(source(&changed).unwrap().identity, selected.identity);
    assert!(sources(&json!({"route":{"rule_set":[item,changed]}})).is_empty());
    changed["http_client"] = json!({"headers":{"Authorization":"secret"}});
    assert!(source(&changed).is_none());
}

#[test]
fn managed_ad_source_survives_shield_and_runtime_compilation() {
    let temp = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(temp.path().to_owned()).unwrap();
    let id = "profile";
    let item = json!({"type":"remote","tag":"my-ads","format":"binary",
        "url":singbox_compiler::ads::URL,"http_client":{"detour":"node"}});
    let input = json!({
        "outbounds":[{"type":"socks","tag":"node","server":"127.0.0.1","server_port":1}],
        "dns":{"servers":[{"type":"udp","server":"127.0.0.1","tag":"remote","detour":"node"}]},
        "route":{"final":"node","rule_set":[item],"rules":[{"rule_set":["my-ads"],"action":"reject"}]}
    });
    let mut seeded = input.clone();
    rule_seeds::install(temp.path(), &mut seeded).unwrap();
    let bytes = std::fs::read(sets(&seeded)[0]["initial_path"].as_str().unwrap()).unwrap();
    let path = revision_path(&paths, id, &digest(&bytes)).unwrap();
    vault::write_bytes_atomic(&path, &bytes).unwrap();
    let record = Record {
        source: source(&item).unwrap(),
        token: "fixture".into(),
        current: Some(Revision {
            sha256: digest(&bytes),
            bytes: bytes.len(),
            hit: "a.invalid".into(),
            miss: "b.invalid".into(),
            verified_at: 1,
        }),
        previous: None,
        staged: None,
        automatic: false,
        checked_at: 1,
        applied_at: Some(1),
        next_check: 0,
        failures: 0,
        last_failure: None,
        etag: None,
    };
    vault::save_json_atomic(&manifest(&paths, id), &record).unwrap();
    for enable_tun in [false, true] {
        let runtime = singbox_compiler::RuntimeInjection {
            mixed_port: 1090,
            allow_lan: false,
            clash_api_addr: "127.0.0.1:1091".into(),
            clash_api_secret: generate_session_secret(),
            cache_file_path: None,
            enable_tun,
            lan_dns: Some(singbox_compiler::LanDns::HostsOnly),
            tun_stack: "system".into(),
            routing_mode: Default::default(),
        };
        for block_ads_telemetry in [false, true] {
            let settings = AppSettings {
                block_ads_telemetry,
                ..Default::default()
            };
            let compiled = singbox_compiler::compile_profile(
                id,
                &input.to_string(),
                SourceKind::SingBoxJson,
                &[],
                &settings,
                Some(&runtime),
                None,
            )
            .unwrap();
            assert!(source_matches(&compiled.compiled_json, &record));
            assert_eq!(sets(&compiled.compiled_json), std::slice::from_ref(&item));
            let resolved = resolve(&paths, id, compiled, None).unwrap();
            assert_eq!(sets(&resolved.compiled_json)[0]["path"], json!(path));
        }
    }
    let mut duplicate = item.clone();
    duplicate["tag"] = json!("other");
    assert!(sources(&json!({"route":{"rule_set":[item,duplicate]}})).is_empty());
}

#[test]
fn invalid_path_tampering_and_interrupted_manifest_are_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().join("vault")).unwrap();
    assert!(active_digest(&paths, "../profile").is_err());
    assert!(revision_path(&paths, "profile", "../elsewhere").is_err());
    let sha = digest(b"SRS1");
    let path = revision_path(&paths, "profile", &sha).unwrap();
    let rev = Revision {
        sha256: sha,
        bytes: 4,
        hit: "a.invalid".into(),
        miss: "b.invalid".into(),
        verified_at: 1,
    };
    vault::write_bytes_atomic(&path, b"SRS1").unwrap();
    assert_eq!(read_verified(&path, &rev).unwrap(), b"SRS1");
    for invalid in [b"SRS2".as_slice(), b"SRS", b"SRS12"] {
        vault::write_bytes_atomic(&path, invalid).unwrap();
        assert!(read_verified(&path, &rev).is_err());
    }
    let another = dir.path().join("original");
    std::fs::write(&another, b"SRS1").unwrap();
    std::fs::remove_file(&path).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(another, &path).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(another, &path).unwrap();
    assert!(read_verified(&path, &rev).is_err());
    assert!(active_digest(&paths, "profile").unwrap().is_none());
    vault::write_bytes_atomic(&manifest(&paths, "profile"), b"{").unwrap();
    assert!(active_digest(&paths, "profile").is_err());
}

use crate::test_https::Server;

#[tokio::test]
#[ignore = "requires local TLS loopback, OpenSSL, Python 3 and NODAL_ROUTE_TEST_SING_BOX"]
async fn tls_download_limits_cache_and_stale_completion() {
    let server = Server::new();
    let dir = server.dir.path();
    for path in [
        "redirect",
        "oversized",
        "chunked",
        "truncated",
        "unrequested-304",
    ] {
        let url = format!("{}/{path}.srs?token=secret", server.origin);
        let err = download(server.client(), &url, None, None)
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("secret"));
    }
    assert!(!dir.join("followed").exists());
    let slow = format!("{}/slow.srs", server.origin);
    assert!(
        download(
            server.client().timeout(Duration::from_millis(150)),
            &slow,
            None,
            None
        )
        .await
        .is_err()
    );
    let url = format!("{}/sample.srs", server.origin);
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    std::fs::write(
        dir.join("test.json"),
        json!({"version":3,"rules":[{"domain":["abc.invalid"]}]}).to_string(),
    )
    .unwrap();
    assert!(
        std::process::Command::new(&binary)
            .current_dir(dir)
            .args(["rule-set", "compile", "test.json"])
            .status()
            .unwrap()
            .success()
    );
    let paths = VaultPaths::from_root(dir.join("vault")).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    app.register_kernel("test".into(), binary, KernelSource::CustomBinary)
        .await
        .unwrap();
    let raw = json!({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct","rule_set":[{"tag":"sample","type":"remote","format":"binary","url":url}]}});
    let id = app
        .import_profile_text("test".into(), raw.to_string(), None)
        .await
        .unwrap()
        .id;
    let info = app.managed_rule_status(&id).await.unwrap();
    let request = |token: Option<String>| StageRequest {
        token,
        source: info.sources[0].identity.clone(),
        hit: "abc.invalid".into(),
        miss: "control.invalid".into(),
        automatic: true,
        pause: false,
    };
    // Force rename failure at the content-addressed target. A failed write
    // must leave the manifest absent and permit the next manual attempt.
    let sha = digest(&std::fs::read(dir.join("test.srs")).unwrap());
    let blocked = revision_path(&paths, &id, &sha).unwrap();
    std::fs::create_dir(&blocked).unwrap();
    let err = app
        .stage_with_client(&id, request(None), server.client())
        .await
        .unwrap_err();
    assert!(matches!(err.stage, FailureStage::StorageIo));
    assert!(load(&paths, &id).unwrap().is_none());
    std::fs::remove_dir(&blocked).unwrap();
    app.stage_with_client(&id, request(None), server.client())
        .await
        .unwrap();
    let record = load(&paths, &id).unwrap().unwrap();
    assert!(record.current.is_none());
    let mut proposed = record.clone();
    proposed.current = proposed.staged.take();
    let template = app.preview_compile(&id).await.unwrap();
    let resolved = resolve(&paths, &id, template.clone(), Some(&proposed)).unwrap();
    assert_eq!(digest(resolved.compiled_pretty.as_bytes()), resolved.sha256);
    assert_ne!(resolved.sha256, template.sha256);
    // Interrupted between runtime and manifest commit: reject orphan mappings.
    assert!(
        preview_route(
            &paths,
            &id,
            &template.compiled_json,
            Some(&resolved.compiled_json)
        )
        .is_err()
    );
    let revision = record.staged.unwrap();
    let file = revision_path(&paths, &id, &revision.sha256).unwrap();
    assert_eq!(
        read_verified(&file, &revision).unwrap(),
        std::fs::read(dir.join("test.srs")).unwrap()
    );
    app.stage_with_client(&id, request(Some(record.token)), server.client())
        .await
        .unwrap();
    assert!(dir.join("matched-etag").exists());
    let record = load(&paths, &id).unwrap().unwrap();
    // The response has started, but the user removes consent before it returns.
    std::fs::write(dir.join("hold"), "").unwrap();
    let request1 = request(Some(record.token.clone()));
    let task = tokio::spawn({
        let app = app.clone();
        let id = id.clone();
        let client = server.client();
        async move { app.stage_with_client(&id, request1, client).await }
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while !dir.join("seen").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        app.stage_with_client(&id, request(Some(record.token.clone())), server.client())
            .await
            .is_err()
    );
    app.remove_managed_rule(&id, &record.token).await.unwrap();
    std::fs::remove_file(dir.join("hold")).unwrap();
    assert!(task.await.unwrap().is_err());
    assert!(load(&paths, &id).unwrap().is_none());
    assert!(!file.exists());
}

#[test]
fn a_mixed_port_is_not_proof_of_a_proxy_detour() {
    let entry = json!({"download_detour":"P","url":"https://example.invalid/a.srs"});
    let mut doc = json!({"route":{"final":"P"},"outbounds":[
        {"type":"selector","tag":"P","outbounds":["proxy"]},
        {"type":"http","tag":"proxy","server":"127.0.0.1"},
        {"type":"direct","tag":"direct"}]});
    assert!(proxy_path_matches(&doc, &entry, RoutingMode::Rule));
    assert!(!proxy_path_matches(&doc, &entry, RoutingMode::Direct));
    doc["outbounds"][0]["outbounds"] = json!(["proxy", "direct"]);
    assert!(!proxy_path_matches(&doc, &entry, RoutingMode::Rule));
    doc["outbounds"][0]["outbounds"] = json!(["proxy"]);
    doc["route"]["rules"] = json!([{"domain_suffix":["example.invalid"],"outbound":"direct"}]);
    assert!(!proxy_path_matches(&doc, &entry, RoutingMode::Rule));
    doc["route"]["rules"] = json!([{"process_name":"nodalroute","outbound":"direct"}]);
    assert!(!proxy_path_matches(&doc, &entry, RoutingMode::Rule));
    doc["route"]["rules"] = json!([{"rule_set":"other","outbound":"direct"}]);
    assert!(!proxy_path_matches(&doc, &entry, RoutingMode::Rule));
}

#[test]
fn managed_retry_caps_at_an_hour_and_resets_after_success() {
    for (failures, delay) in [(1, 300), (2, 900), (3, 1800), (4, 3600), (255, 3600)] {
        let before = Utc::now().timestamp();
        let due = next_check(failures);
        assert!((before + delay..=Utc::now().timestamp() + delay).contains(&due));
    }
    let before = Utc::now().timestamp();
    let due = next_check(0);
    assert!((before + 86400..Utc::now().timestamp() + 86700).contains(&due));
}
