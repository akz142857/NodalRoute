use super::*;
use serde_json::json;
use std::fs;
use std::time::Duration;

const SOURCE: &str = "sub://aHR0cHM6Ly9wcm9maWxlLmV4YW1wbGUub3JnL3N0YXJ0P3ByaXZhdGU";
const NODE: &str = "trojan://fixture@127.0.0.1:8443?peer=test.example.org#A";
const NEXT: &str = "trojan://fixture@127.0.0.1:9443?peer=test.example.org#A";

fn setup() -> (tempfile::TempDir, VaultPaths, Orchestrator) {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    (dir, paths, app)
}

struct Cleanup(PathBuf, String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        sync_backup::delete_secret(&self.0, &self.1)
    }
}

#[tokio::test]
async fn encoded_vless_preview_and_save_are_offline() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
    let (_temp, paths, app) = setup();
    let id = "11111111-2222-3333-4444-555555555555";
    let key = BASE64.encode([7u8; 32]);
    let a = BASE64.encode(format!("none:{id}@192.0.2.1:443"));
    let b = BASE64.encode(format!(":{id}@192.0.2.2:443"));
    let raw = format!(
        "vless://{a}?remarks=one&tls=1&xtls=2&peer=example.org&pbk={key}&fingerprint=chrome\n\
         vless://{b}?remarks=two&tls=1&peer=example.net&obfs=h2&pbk={key}"
    );
    let preview = app.preview_import(raw, false, false).await.unwrap();
    assert_eq!(
        (preview.nodes, preview.blocked, preview.unsupported),
        (2, 0, 0)
    );
    let summary = serde_json::to_string(&preview).unwrap();
    for private in [&a, &b, &key, id] {
        assert!(!summary.contains(private));
    }
    let profile = app
        .save_import(&preview.token.unwrap(), "local".into(), true, false)
        .await
        .unwrap();
    assert_eq!(profile.proxy_count, 2);
    let chain = serde_json::to_value(app.chain_preview(&profile.id).await.unwrap()).unwrap();
    let nodes = chain["outbounds"].as_array().unwrap();
    for tag in ["one", "two"] {
        assert!(
            nodes
                .iter()
                .any(|n| n["tag"] == tag && n["type"] == "vless")
        );
    }
    let encoded = chain.to_string();
    for private in [&a, &b, &key, id, "192.0.2.1", "example.net"] {
        assert!(!encoded.contains(private));
    }
    assert!(!profile.has_remote_url);
    assert!(!app.get_snapshot().await.kernel_ready);
    assert!(!paths.recovery_ledger.exists());
}

#[tokio::test]
async fn preview_is_offline_single_use_and_never_echoes_input() {
    let (_temp, paths, app) = setup();
    let before = app.get_snapshot().await;
    let source = app
        .preview_import(format!("shadowrocket://add/{SOURCE}#remark"), true, false)
        .await
        .unwrap();
    assert_eq!(
        source.origin.as_deref(),
        Some("https://profile.example.org/***")
    );
    assert!(source.wrapped && source.token.is_none());
    let partial = app
        .preview_import(
            format!("{NODE}\nhysteria://secret\nhy2://private@example.org?pinSHA256=abc"),
            false,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        (partial.blocked, partial.unsupported, partial.nodes),
        (1, 1, 1)
    );
    let serialized = serde_json::to_string(&partial).unwrap();
    for needle in ["secret", "private", "fixture", "example.org", "abc"] {
        assert!(!serialized.contains(needle))
    }
    let token = partial.token.unwrap();
    assert!(
        app.save_import(&token, "label".into(), false, true)
            .await
            .is_err()
    );
    assert!(!paths.profiles_index.exists());
    let item = app
        .preview_import(format!("{NODE}\nhysteria://secret"), false, false)
        .await
        .unwrap();
    let token = item.token.unwrap();
    let saved = app
        .save_import(&token, "label".into(), true, true)
        .await
        .unwrap();
    assert_eq!(saved.proxy_count, 1);
    assert!(!saved.has_remote_url);
    assert!(
        app.save_import(&token, "replay".into(), true, true)
            .await
            .is_err()
    );
    let after = app.get_snapshot().await;
    assert!(!after.kernel_ready && !after.traffic_routed);
    assert_eq!(after.tun, before.tun);
    assert_eq!(after.system_proxy, before.system_proxy);
    assert!(!paths.recovery_ledger.exists());
}

#[tokio::test]
async fn restart_restores_all_private_files_after_interrupted_write() {
    let (_temp, paths, app) = setup();
    let p = app
        .import_profile_text("fixture".into(), NODE.into(), None)
        .await
        .unwrap();
    let id = &p.id;
    let files = [
        paths.profile_raw_path(id),
        paths.profile_compiled_path(id),
        paths.profile_lkg_path(id),
        paths.profiles_index.clone(),
    ];
    vault::write_bytes_atomic(&files[2], b"previous-lkg").unwrap();
    let before = files.each_ref().map(|f| fs::read(f).unwrap());
    for n in 1..=4 {
        vault::begin_refresh(&paths, id, None).unwrap();
        assert!(vault::begin_refresh(&paths, id, None).is_err());
        for file in files.iter().take(n) {
            vault::write_bytes_atomic(file, b"incomplete").unwrap()
        }
        let recovered = Orchestrator::open_with_paths(paths.clone()).unwrap();
        assert_eq!(recovered.list_profiles().await[0].id, p.id);
        assert_eq!(files.each_ref().map(|f| fs::read(f).unwrap()), before);
    }
}

#[tokio::test]
async fn a_second_process_cannot_undo_or_overwrite_the_running_desktop() {
    let (_temp, paths, app) = setup();
    let id = app.import_profile_text("fixture".into(), NODE.into(), None).await.unwrap().id;
    let raw = paths.profile_raw_path(&id);
    let before = fs::read(&raw).unwrap();
    let desktop = vault::lock_desktop(&paths).unwrap();
    vault::begin_refresh(&paths, &id, None).unwrap();
    vault::write_bytes_atomic(&raw, b"half of a refresh").unwrap();

    let (reader, lock) = Orchestrator::open_beside_desktop(paths.clone(), false).unwrap();
    assert!(lock.is_none());
    assert_eq!(reader.list_profiles().await.len(), 1);
    assert!(Orchestrator::open_beside_desktop(paths.clone(), true).is_err());
    assert_eq!(fs::read(&raw).unwrap(), b"half of a refresh");

    // After the desktop is gone, the next writer finishes the recovery.
    drop(desktop);
    let (_app, lock) = Orchestrator::open_beside_desktop(paths.clone(), true).unwrap();
    assert_eq!(fs::read(&raw).unwrap(), before);
    assert!(vault::lock_desktop(&paths).is_err());
    drop(lock);
    assert!(vault::lock_desktop(&paths).is_ok());
}

#[tokio::test]
async fn a_command_that_only_reads_leaves_every_file_alone() {
    let (_temp, paths, app) = setup();
    app.import_profile_text("fixture".into(), NODE.into(), None).await.unwrap();
    // The desktop is running a check. Opening the store normally clears that.
    let running = json!({"version": 1, "entries": {"gone": {}}});
    vault::save_json_atomic(&paths.self_hosted_patrol, &running).unwrap();
    vault::write_bytes_atomic(&paths.traffic_stats_file, b"unreadable").unwrap();
    let _ = fs::remove_file(&paths.settings_file);
    let files = || {
        let mut all: Vec<_> = fs::read_dir(&paths.root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .map(|p| (p.clone(), fs::read(p).unwrap()))
            .collect();
        all.sort();
        all
    };
    let before = files();
    let (reader, _) = Orchestrator::open_beside_desktop(paths.clone(), false).unwrap();
    assert_eq!(reader.list_profiles().await.len(), 1);
    assert_eq!(files(), before);
    // A fresh directory stays fresh, so the desktop still runs its first setup.
    let empty = tempfile::tempdir().unwrap();
    let fresh = VaultPaths::from_root(empty.path().into()).unwrap();
    Orchestrator::open_beside_desktop(fresh.clone(), false).unwrap();
    assert!(!fresh.settings_file.exists());
}

#[tokio::test]
async fn restored_and_downgraded_sources_require_local_consent() {
    let (_temp, paths, app) = setup();
    let bundle = sync_backup::BackupBundle {
        version: 1,
        exported_at: String::new(),
        settings: serde_json::to_value(AppSettings::default()).unwrap(),
        overrides: json!([]),
        profiles: json!([{"name":"test","raw":NODE,"remote_url":SOURCE,"download_via_proxy":true,"update_interval_secs":300}]),
    };
    app.restore_bundle(bundle).await.unwrap();
    let mut p = app.list_profiles().await.remove(0);
    let _cleanup = Cleanup(paths.root.clone(), format!("sub-url-{}", p.id));
    assert!(p.wrapped && p.update_interval_secs.is_none() && p.download_via_proxy == Some(true));
    assert_eq!(
        p.remote_url_display.as_deref(),
        Some("https://profile.example.org/***")
    );
    let mut legacy = serde_json::to_value(&p).unwrap();
    legacy.as_object_mut().unwrap().remove("download_via_proxy");
    legacy.as_object_mut().unwrap().remove("wrapped");
    legacy["update_interval_secs"] = json!(300);
    legacy["last_updated_at"] = Value::Null;
    vault::save_json_atomic(&paths.profiles_index, &[legacy]).unwrap();
    let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
    assert!(
        reopened
            .refresh_checked(&p.id, false, true, None)
            .await
            .is_err()
    );
    p = Orchestrator::open_with_paths(paths)
        .unwrap()
        .list_profiles()
        .await
        .remove(0);
    assert!(p.wrapped && p.refresh_paused && p.update_interval_secs.is_none());
}

#[tokio::test]
async fn proxy_failure_backs_off_without_falling_back() {
    let (_temp, paths, app) = setup();
    let p = app
        .import_profile_text("test".into(), NODE.into(), Some(SOURCE.into()))
        .await
        .unwrap();
    let _cleanup = Cleanup(paths.root.clone(), format!("sub-url-{}", p.id));
    app.set_download_policy(&p.id, Some(300), Some(true))
        .await
        .unwrap();
    for i in 1..=5 {
        app.data
            .write()
            .await
            .edit_profile(&p.id, |p| {
                p.retry_after = None;
                p.last_updated_at = None
            })
            .unwrap();
        // Measure from before the attempt. A loaded machine may delay the assertion.
        let begun = Utc::now();
        let e = app
            .refresh_checked(&p.id, false, true, None)
            .await
            .unwrap_err();
        assert!(e.message.contains("代理"));
        let p = app.list_profiles().await.remove(0);
        assert_eq!(p.refresh_failures, i);
        assert_eq!(p.refresh_paused, i == 5);
        if i < 5 {
            assert!((p.retry_after.unwrap() - begun).num_seconds() >= (60 << i) - 2)
        }
        assert!(app.refresh_checked(&p.id, false, true, None).await.is_err());
        assert_eq!(app.list_profiles().await[0].refresh_failures, i);
    }
    assert_eq!(app.get_profile_raw(&p.id).await.unwrap(), NODE);
}

#[tokio::test]
#[ignore = "requires OpenSSL, Python 3, local TLS sockets and NODAL_ROUTE_TEST_SING_BOX"]
async fn https_migration_and_user_kernel_refresh() {
    let (_temp, paths, app) = setup();
    let server = crate::test_https::Server::new();
    let addr = server
        .origin
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();
    let client = (server.cert.clone(), addr);
    let fixture = server.dir.path();
    let requests = fixture.join("requests");
    let nodes = fixture.join("nodes");
    fs::write(&nodes, format!("{NODE}\nhysteria://legacy")).unwrap();
    subscription::FIXTURE
        .scope(client, async {
            let input = format!("shadowrocket://add/{SOURCE}#remark");
            app.preview_import(input.clone(), false, false)
                .await
                .unwrap();
            assert!(!requests.exists());
            let ordinary =
                subscription::fetch_subscription("https://profile.example.org/nodes", None)
                    .await
                    .unwrap();
            assert!(ordinary.body.starts_with("proxies:"));
            assert_eq!(
                fs::read_to_string(&requests).unwrap(),
                "/nodes clash-verge/v2.0.0\n"
            );
            fs::write(&requests, "").unwrap();
            let slow = "sub://aHR0cHM6Ly9wcm9maWxlLmV4YW1wbGUub3JnL3Nsb3c";
            assert!(subscription::fetch_profile(slow, None).await.is_err());
            let cross = "sub://aHR0cHM6Ly9wcm9maWxlLmV4YW1wbGUub3JnL290aGVy";
            let e = subscription::fetch_profile(cross, None).await.unwrap_err();
            assert!(e.message.contains("another.example.org") && !e.message.contains("private"));
            let first = app.preview_import(input, false, true).await.unwrap();
            assert_eq!((first.nodes, first.unsupported), (1, 1));
            let p = app
                .save_import(&first.token.unwrap(), String::new(), false, true)
                .await
                .unwrap();
            let account = format!("sub-url-{}", p.id);
            let _cleanup = Cleanup(paths.root.clone(), account.clone());
            let id = &p.id;
            assert_eq!(
                sync_backup::load_secret(&paths.root, &account)
                    .unwrap()
                    .as_deref(),
                Some(SOURCE)
            );
            let index = fs::read_to_string(&paths.profiles_index).unwrap();
            for s in [SOURCE, "remark", "private", "fixture"] {
                assert!(!index.contains(s))
            }
            let prev = app.get_profile_raw(id).await.unwrap();
            fs::write(&nodes, "proxies: []").unwrap();
            assert!(app.refresh_saved(id, None).await.is_err());
            fs::write(
                &nodes,
                format!("{NODE}\nhy2://private@test.example.org?pinSHA256=abc"),
            )
            .unwrap();
            assert!(app.refresh_saved(id, None).await.is_err());
            assert_eq!(app.get_profile_raw(id).await.unwrap(), prev);
            fs::write(&nodes, NEXT).unwrap();
            fs::write(fixture.join("delay"), "").unwrap();
            let edit = async {
                for _ in 0..100 {
                    if fixture.join("inflight").exists() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert!(
                    app.refresh_saved(id, None)
                        .await
                        .unwrap_err()
                        .message
                        .contains("正在刷新")
                );
                app.update_profile_info(id, "edited".into(), None)
                    .await
                    .unwrap();
            };
            let (result, _) = tokio::join!(app.refresh_saved(id, None), edit);
            assert!(result.unwrap_err().message.contains("已变化"));
            fs::remove_file(fixture.join("delay")).unwrap();
            assert_eq!(app.get_profile_raw(id).await.unwrap(), prev);
            let bin = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
            app.register_kernel("test".into(), bin, KernelSource::CustomBinary)
                .await
                .unwrap();
            let mut settings = app.get_settings().await;
            settings.mixed_port = allocate_loopback_port().unwrap();
            // No external download dependencies in this loopback-only fixture.
            settings.block_ads_telemetry = false;
            app.update_settings(settings).await.unwrap();
            app.start_or_reload_profile(id).await.unwrap();
            let files = [
                paths.profile_raw_path(id),
                paths.profile_compiled_path(id),
                paths.profile_lkg_path(id),
            ];
            let before = files.each_ref().map(|f| fs::read(f).unwrap());
            let inject = paths.root.join("fail-after-refresh-raw");
            fs::write(&inject, "").unwrap();
            assert!(app.refresh_saved(id, None).await.unwrap_err().rolled_back);
            fs::remove_file(inject).unwrap();
            assert_eq!(files.each_ref().map(|f| fs::read(f).unwrap()), before);
            assert!(app.get_snapshot().await.kernel_ready);
            let epoch = app.data.read().await.eval_route;
            app.refresh_saved(id, None).await.unwrap();
            assert!(app.get_snapshot().await.kernel_ready);
            assert_ne!(app.data.read().await.eval_route, epoch);
            let epoch = app.data.read().await.eval_route;
            app.refresh_saved(id, None).await.unwrap();
            assert_eq!(app.data.read().await.eval_route, epoch);
            fs::write(&nodes, NEXT.replace("#A", "#B")).unwrap();
            // An unapplied source edit already removed A. Only the running
            // configuration proves that a refresh can drop the current choice.
            let src = app.profile_source(id).await.unwrap();
            app.save_profile_raw(id, NODE.replace("#A", "#B"), &src.version)
                .await
                .unwrap();
            let before = files.each_ref().map(|f| fs::read(f).unwrap());
            let original = {
                let mut g = app.data.write().await;
                let api = &mut g.active_kernel.as_mut().unwrap().api_client;
                std::mem::replace(api, ClashApiClient::new("127.0.0.1:0", "fixture").unwrap())
            };
            let err = app.refresh_saved(id, None).await.unwrap_err();
            assert!(err.message.contains("无法确认当前选中的节点"));
            assert_eq!(files.each_ref().map(|f| fs::read(f).unwrap()), before);
            {
                let mut g = app.data.write().await;
                assert_eq!(g.eval_route, epoch);
                g.active_kernel.as_mut().unwrap().api_client = original;
            }
            app.data
                .write()
                .await
                .edit_profile(id, |p| {
                    p.update_interval_secs = Some(300);
                    p.last_updated_at = None;
                })
                .unwrap();
            assert!(app.refresh_checked(id, false, true, None).await.is_err());
            assert!(app.list_profiles().await[0].refresh_paused);
            let stale = app.refresh_saved(id, None).await.unwrap_err().detail;
            fs::write(&nodes, NEXT.replace("#A", "#C")).unwrap();
            assert!(app.refresh_saved(id, stale).await.is_err());
            fs::write(&nodes, NEXT.replace("#A", "#B")).unwrap();
            let confirmation = app.refresh_saved(id, None).await.unwrap_err();
            assert!(confirmation.message.starts_with("Selection changed"));
            app.refresh_saved(id, confirmation.detail).await.unwrap();
            assert!(app.get_profile_raw(id).await.unwrap().contains("#B"));
            let runtime = fs::read(paths.profile_runtime_path(id)).unwrap();
            app.stop_kernel().await.unwrap();
            assert!(!paths.recovery_ledger.exists());
            fs::write(paths.run_dir.join(format!("{id}.tun.json")), runtime).unwrap();
            // A data-only TUN owner, no privileged operation or OS change.
            let epoch = {
                let mut g = app.data.write().await;
                g.snapshot.tun = TunState::Active {
                    interface_name: "simulation".into(),
                    stack: "system".into(),
                    provider: "simulation".into(),
                    pid: None,
                    mixed_port: None,
                    profile_id: Some(id.clone()),
                };
                app.publish_locked(&mut g);
                g.eval_route
            };
            fs::write(&nodes, NODE).unwrap();
            let before = app.get_profile_raw(id).await.unwrap();
            let err = app.refresh_saved(id, None).await.unwrap_err();
            assert!(err.message.contains("无法确认当前选中的节点"));
            assert_eq!(app.get_profile_raw(id).await.unwrap(), before);
            // Same membership, changed endpoint. No choice can disappear.
            fs::write(&nodes, NODE.replace("#A", "#B")).unwrap();
            app.refresh_saved(id, None).await.unwrap();
            let g = app.data.read().await;
            assert!(g.active_kernel.is_none() && g.eval_route == epoch);
            assert_eq!(
                g.profile(id).unwrap().refresh_notice.as_deref(),
                Some("tun_rebuild")
            );
            assert!(
                fs::read_to_string(requests)
                    .unwrap()
                    .lines()
                    .all(|s| s.ends_with("Shadowrocket/2070"))
            );
        })
        .await;
}

#[tokio::test]
async fn wrapped_source_uses_proxy_connect_without_exposing_path() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // No fixture client or DNS override. A failing local CONNECT endpoint
    // observes exactly what the production downloader sends before TLS.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap().to_string();
    let observe = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 8192);
            header.push(socket.read_u8().await.unwrap());
        }
        assert!(header.starts_with(b"CONNECT profile.example.org:443 HTTP/1."));
        let text = String::from_utf8(header).unwrap();
        assert!(!text.contains("private") && !text.contains("/start") && !text.contains(SOURCE));
        socket
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    tokio::time::timeout(Duration::from_secs(4), async {
        let ((), request) =
            tokio::join!(observe, subscription::fetch_profile(SOURCE, Some(&proxy)));
        let error = request.unwrap_err();
        assert!(!format!("{error:?}").contains("private"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn i56_fixable_save_error_preserves_preview_token_until_valid_commit() {
    let (_temp, _paths, app) = setup();
    let preview = app
        .preview_import(NODE.into(), false, false)
        .await
        .unwrap();
    let token = preview.token.unwrap();
    // Fixable name error must NOT consume the single-use preview token.
    assert!(
        app.save_import(&token, "https://bad-label".into(), true, false)
            .await
            .is_err()
    );
    let saved = app
        .save_import(&token, "Clean Label".into(), true, false)
        .await
        .unwrap();
    assert_eq!(saved.name, "Clean Label");
    // Replay after valid commit must still be rejected.
    assert!(
        app.save_import(&token, "Replay".into(), true, false)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn i58_legacy_audit_persists_checked_state_across_restarts() {
    let (_temp, paths, app) = setup();
    let p = app
        .import_profile_text("legacy".into(), NODE.into(), None)
        .await
        .unwrap();
    // Simulate a v1.0.7 profiles.json lacking `source_checked`.
    let mut legacy = serde_json::to_value(&p).unwrap();
    legacy.as_object_mut().unwrap().remove("source_checked");
    vault::save_json_atomic(&paths.profiles_index, &[legacy]).unwrap();

    let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let listed = reopened.list_profiles().await;
    assert!(listed[0].source_checked);

    // Reopen again and inspect raw profiles.json before calling list_profiles:
    // source_checked must already be persisted on disk.
    let on_disk: Vec<ProfileMeta> = vault::load_json_or_default(&paths.profiles_index).unwrap();
    assert!(on_disk[0].source_checked);
}

#[tokio::test]
async fn i54_multibyte_http_host_is_recognized_as_remote_preview() {
    let (_temp, _paths, app) = setup();
    let preview = app
        .preview_import("http://中文.example/sub".into(), false, false)
        .await
        .unwrap();
    assert!(preview.origin.is_some());
    assert!(preview.token.is_none());
}

#[tokio::test]
async fn v1_inline_refresh_undo_record_recovers_cleanly_on_open() {
    let (_temp, paths, app) = setup();
    let p = app
        .import_profile_text("v1-undo".into(), NODE.into(), None)
        .await
        .unwrap();
    let orig_raw = fs::read_to_string(paths.profile_raw_path(&p.id)).unwrap();
    let orig_compiled = fs::read_to_string(paths.profile_compiled_path(&p.id)).unwrap();
    let orig_index = fs::read_to_string(&paths.profiles_index).unwrap();
    let v1_record = json!({
        "id": p.id,
        "raw": orig_raw,
        "compiled": orig_compiled,
        "lkg": null,
        "index": orig_index
    });
    vault::save_json_atomic(&paths.root.join("refresh-undo.json"), &v1_record).unwrap();
    vault::write_bytes_atomic(&paths.profile_raw_path(&p.id), b"corrupted").unwrap();
    let recovered = Orchestrator::open_with_paths(paths.clone()).unwrap();
    assert_eq!(recovered.get_profile_raw(&p.id).await.unwrap(), orig_raw);
    assert!(!paths.root.join("refresh-undo.json").exists());
}

#[tokio::test]
async fn stale_protocol_notices_are_rechecked_once_without_network_or_source_changes() {
    let (_temp, paths, app) = setup();
    let mut stale = Vec::new();
    let mut originals = Vec::new();
    for (label, settings) in [
        ("anytls", "skip-cert-verify: true".into()),
        ("hysteria2", format!("fingerprint: '{}'", "aa".repeat(32))),
    ] {
        let raw = format!(
            "proxies: [{{name: fixture, type: {label}, server: 127.0.0.1, port: 443, password: fixture, {settings}}}]"
        );
        let mut p = app
            .import_profile_text(label.into(), raw.clone(), None)
            .await
            .unwrap();
        originals.push((p.id.clone(), raw));
        p.source_checked = true;
        p.source_revision = 0;
        p.proxy_count = 20;
        p.requires_certificate_probe = false;
        p.migration_notice = Some("Proxy 1: unsupported".into());
        stale.push(p);
    }
    vault::save_json_atomic(&paths.profiles_index, &stale).unwrap();
    let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let profiles = reopened.list_profiles().await;
    assert_eq!(profiles.len(), 2);
    let persisted: Vec<ProfileMeta> = vault::load_json_or_default(&paths.profiles_index).unwrap();
    for (i, (id, raw)) in originals.iter().enumerate() {
        assert_eq!(reopened.get_profile_raw(id).await.unwrap(), *raw);
        for list in [&profiles, &persisted] {
            let p = list.iter().find(|p| p.id == *id).unwrap();
            assert_eq!(p.source_revision, imports::SOURCE_REVISION);
            assert!(p.source_checked && p.migration_notice.is_none());
            assert_eq!(p.proxy_count, 1);
            assert_eq!(p.requires_certificate_probe, i == 1);
        }
    }
}

#[tokio::test]
async fn unbound_source_edits_roll_back_compilation_and_index_failures() {
    let (_temp, paths, app) = setup();
    let p = app
        .import_profile_text("local".into(), NODE.into(), None)
        .await
        .unwrap();
    let src = app.profile_source(&p.id).await.unwrap();
    let files = [
        paths.profile_raw_path(&p.id),
        paths.profile_compiled_path(&p.id),
        paths.profiles_index.clone(),
    ];
    let before = files.each_ref().map(|f| fs::read(f).unwrap());
    for injection in ["fail-edit-compiled", "fail-edit-index"] {
        let marker = paths.root.join(injection);
        fs::write(&marker, "").unwrap();
        let error = app
            .save_profile_raw(&p.id, NEXT.into(), &src.version)
            .await
            .unwrap_err();
        assert_eq!(error.stage, FailureStage::StorageIo);
        fs::remove_file(marker).unwrap();
        assert_eq!(files.each_ref().map(|f| fs::read(f).unwrap()), before);
        let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
        for current in [&app, &reopened] {
            assert_eq!(current.get_profile_raw(&p.id).await.unwrap(), NODE);
            assert_eq!(
                current.list_profiles().await[0].last_compiled_hash,
                p.last_compiled_hash
            );
        }
    }
    // An edit can also repair a missing compilation, preserving absence on rollback.
    fs::remove_file(&files[1]).unwrap();
    let marker = paths.root.join("fail-edit-index");
    fs::write(&marker, "").unwrap();
    assert!(
        app.save_profile_raw(&p.id, NEXT.into(), &src.version)
            .await
            .is_err()
    );
    assert!(!files[1].exists());
    fs::remove_file(marker).unwrap();
    app.save_profile_raw(&p.id, NEXT.into(), &src.version)
        .await
        .unwrap();
    assert!(files[1].is_file());
}

#[tokio::test]
async fn preflight_must_not_overwrite_an_externally_restored_source() {
    let (_temp, paths, app) = setup();
    let p = app
        .import_profile_text("local".into(), NODE.into(), None)
        .await
        .unwrap();
    let first = app.profile_source(&p.id).await.unwrap();
    vault::write_bytes_atomic(&paths.profile_raw_path(&p.id), NEXT.as_bytes()).unwrap();
    let err = vault::begin_refresh(&paths, &p.id, Some(&first.version)).unwrap_err();
    assert_eq!(err.code.as_deref(), Some("source_changed"));
    assert!(!paths.root.join("refresh-undo.json").exists());
    assert_eq!(app.get_profile_raw(&p.id).await.unwrap(), NEXT);
}

#[tokio::test]
async fn two_source_editors_can_commit_only_one_version() {
    let (_temp, paths, app) = setup();
    let p = app
        .import_profile_text("local".into(), NODE.into(), None)
        .await
        .unwrap();
    let first = app.profile_source(&p.id).await.unwrap();
    let other = app.profile_source(&p.id).await.unwrap();
    let draft = NODE.replace("#A", "#C");
    let (a, b) = tokio::join!(
        app.save_profile_raw(&p.id, NEXT.into(), &first.version),
        app.save_profile_raw(&p.id, draft.clone(), &other.version)
    );
    let winner = if a.is_ok() { NEXT } else { &draft };
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(
        a.err().or_else(|| b.err()).unwrap().code.as_deref(),
        Some("source_changed")
    );
    let index = fs::read(&paths.profiles_index).unwrap();
    let err = app
        .save_profile_raw(&p.id, first.raw, &first.version)
        .await
        .unwrap_err();
    assert_eq!(err.code.as_deref(), Some("source_changed"));
    let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
    assert_eq!(reopened.get_profile_raw(&p.id).await.unwrap(), winner);
    assert_eq!(fs::read(&paths.profiles_index).unwrap(), index);
}

#[tokio::test]
async fn subscription_policy_upgrade_and_explicit_off_survive_restart() {
    let (_temp, paths, app) = setup();
    let local = app
        .import_profile_text("local".into(), NODE.into(), None)
        .await
        .unwrap();
    assert_eq!(local.update_interval_secs, None);
    let mut legacy = serde_json::to_value(&local).unwrap();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("refresh_policy_initialized");
    legacy["has_remote_url"] = json!(true);
    for (wrapped, paused, interval, expected) in [
        (true, false, None, None),
        (false, true, None, None),
        (false, false, Some(2700), Some(2700)),
        (false, false, None, None),
    ] {
        legacy["wrapped"] = json!(wrapped);
        legacy["refresh_paused"] = json!(paused);
        legacy["update_interval_secs"] = json!(interval);
        vault::save_json_atomic(&paths.profiles_index, &[&legacy]).unwrap();
        let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
        assert_eq!(
            reopened.list_profiles().await[0].update_interval_secs,
            expected
        );
    }
    for interval in [Some(1020), None] {
        let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
        reopened
            .set_profile_update_interval(&local.id, interval)
            .await
            .unwrap();
        let next = Orchestrator::open_with_paths(paths.clone()).unwrap();
        assert_eq!(next.list_profiles().await[0].update_interval_secs, interval);
    }
}

#[tokio::test]
async fn subscription_clipboard_uses_private_source_and_redacts_writer_errors() {
    let (_temp, paths, app) = setup();
    let local = app
        .import_profile_text("local".into(), NODE.into(), None)
        .await
        .unwrap();
    let err = app
        .copy_subscription_url(local.id, |_| panic!())
        .await
        .unwrap_err();
    assert_eq!(err.message, "此配置没有远程订阅。");
    for url in [
        SOURCE,
        "https://profile.example.org/路径?token=fixture%2B&x=1",
    ] {
        let p = app
            .import_profile_text("remote".into(), NODE.into(), Some(url.into()))
            .await
            .unwrap();
        let _cleanup = Cleanup(paths.root.clone(), format!("sub-url-{}", p.id));
        assert!(!serde_json::to_string(&p).unwrap().contains(url));
        assert_eq!(p.update_interval_secs, (!p.wrapped).then_some(3600));
        app.copy_subscription_url(p.id.clone(), move |value| {
            assert!(value == url);
            Ok(())
        })
        .await
        .unwrap();
        let err = app
            .copy_subscription_url(p.id, |value| Err(value.into()))
            .await
            .unwrap_err();
        assert!(
            err.message.contains("剪贴板") && !err.message.contains(url) && err.detail.is_none()
        );
    }
}

#[tokio::test]
#[ignore = "requires OpenSSL, Python 3 and loopback TLS sockets"]
async fn scheduled_refresh_updates_inactive_subscription_and_usage_only_when_due() {
    let (_temp, paths, app) = setup();
    let selected = app
        .import_profile_text("current".into(), NODE.into(), None)
        .await
        .unwrap();
    let server = crate::test_https::Server::new();
    let addr = server
        .origin
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();
    let fixture = server.dir.path();
    let requests = fixture.join("requests");
    subscription::FIXTURE
        .scope((server.cert.clone(), addr), async {
            let preview = app
                .preview_import("https://profile.example.org/nodes".into(), false, true)
                .await
                .unwrap();
            let p = app
                .save_import(&preview.token.unwrap(), "other".into(), false, false)
                .await
                .unwrap();
            let _cleanup = Cleanup(paths.root.clone(), format!("sub-url-{}", p.id));
            assert_eq!(p.update_interval_secs, Some(3600));
            // The old index could not distinguish a manual choice from an unset interval.
            let mut legacy = serde_json::to_value(app.list_profiles().await).unwrap();
            legacy[1]
                .as_object_mut()
                .unwrap()
                .remove("refresh_policy_initialized");
            legacy[1]["update_interval_secs"] = Value::Null;
            legacy[1]["last_updated_at"] = Value::Null;
            vault::save_json_atomic(&paths.profiles_index, &legacy).unwrap();
            let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
            fs::write(&requests, "").unwrap();
            app.refresh_due_subscriptions().await;
            assert!(fs::read(&requests).unwrap().is_empty());
            app.set_profile_update_interval(&p.id, Some(3600))
                .await
                .unwrap();
            let make_due = || async {
                app.data
                    .write()
                    .await
                    .edit_profile(&p.id, |p| {
                        p.last_updated_at = Some(Utc::now() - chrono::Duration::hours(2));
                    })
                    .unwrap();
            };
            fs::write(&requests, "").unwrap();
            fs::write(
                fixture.join("ordinary"),
                "proxies: [{name: normal, type: socks5, server: localhost, port: 9001}]",
            )
            .unwrap();
            fs::write(
                fixture.join("usage"),
                "download=42; total=123; expire=2000000000",
            )
            .unwrap();
            make_due().await;
            app.refresh_due_subscriptions().await;
            assert!(app.get_profile_raw(&p.id).await.unwrap().contains("9001"));
            let other = app.list_profiles().await.remove(1);
            assert!(other.pending_activation);
            assert_eq!(other.subscription_userinfo.unwrap().download_bytes, 42);
            fs::write(fixture.join("usage"), "download=77; total=123").unwrap();
            app.refresh_due_subscriptions().await;
            assert_eq!(fs::read_to_string(&requests).unwrap().lines().count(), 1);
            make_due().await;
            app.refresh_due_subscriptions().await;
            app.set_profile_update_interval(&p.id, None).await.unwrap();
            make_due().await;
            app.refresh_due_subscriptions().await;
            assert_eq!(fs::read_to_string(&requests).unwrap().lines().count(), 2);
            assert_eq!(
                app.get_snapshot().await.active_profile_id,
                Some(selected.id)
            );
            let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
            let other = reopened.list_profiles().await.remove(1);
            assert_eq!(other.subscription_userinfo.unwrap().download_bytes, 77);
            assert_eq!(other.update_interval_secs, None);
        })
        .await;
}

#[tokio::test]
async fn mobile_profile_backup_only_appends_without_resetting_settings() {
    let (_temp, _, app) = setup();
    let bundle = sync_backup::BackupBundle {
        version: 2,
        exported_at: String::new(),
        settings: json!({"profiles_only":true}),
        overrides: json!([]),
        profiles: json!([{"name":"Phone","raw":"ss://aes-128-gcm:synthetic@node.test:443#Phone"}]),
    };
    let mut invalid = bundle.clone();
    invalid.profiles[0]["remote_url"] = json!(SOURCE);
    assert!(app.restore_bundle(invalid).await.is_err());
    let mut invalid = bundle.clone();
    invalid.profiles[0]["raw"] = json!(r#"{"outbounds":[],"route":{}}"#);
    assert!(app.restore_bundle(invalid).await.is_err());
    assert!(app.list_profiles().await.is_empty());
    app.data.write().await.state.settings.auto_update_kernel = false;
    assert_eq!(app.restore_bundle(bundle).await.unwrap(), (1, 0));
    assert!(!app.data.read().await.state.settings.auto_update_kernel);
    assert_eq!(app.list_profiles().await.len(), 1);
}
