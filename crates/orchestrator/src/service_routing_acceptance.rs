//! Independent acceptance fixtures. No network settings, launchd or PF mutations.
use super::*;
use ServiceRouteId::Claude;
use core_model::{ServiceRouteAction, ServiceRouteId, ServiceRouteRecoveryAction};
use serde_json::json;
use std::fs;

fn open() -> (tempfile::TempDir, VaultPaths, Orchestrator) {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    (dir, paths, app)
}

async fn block_preview(app: &Orchestrator) -> core_model::ServiceRoutePreview {
    app.preview_service_route(Claude, ServiceRouteAction::BlockService { reason: None })
        .await
        .unwrap()
}

#[tokio::test]
async fn service_routing_preview_cannot_outlive_protection_change() {
    let (_tmp, paths, app) = open();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    let initial_mode = app.data.read().await.snapshot.routing_mode;
    let token = block_preview(&app).await.token.unwrap();
    let active = TunState::Active {
        interface_name: "utun-test".into(),
        stack: "system".into(),
        provider: "fixture".into(),
        pid: Some(42),
        mixed_port: Some(7890),
        profile_id: Some("a".into()),
    };
    for (tun, pf) in [
        (TunState::Installing, false),
        (active.clone(), false),
        (active, true),
        (
            TunState::ResidualDetected {
                detail: "fixture".into(),
            },
            false,
        ),
        (
            TunState::Error {
                message: "fixture".into(),
            },
            false,
        ),
        (TunState::Disabled, true),
    ] {
        {
            let mut data = app.data.write().await;
            data.snapshot.tun = tun;
            data.snapshot.routing_mode = RoutingMode::Global;
            data.service_routing.kill_switch_override = Some(pf);
        }
        let before = serde_json::to_value(&app.data.read().await.snapshot).unwrap();
        let preview = block_preview(&app).await;
        assert!(preview.token.is_none());
        assert_eq!(preview.blocker_code.as_deref(), Some("protection_conflict"));
        let err = app
            .apply_service_route(token.clone(), "delayed".into(), true)
            .await
            .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("protection_conflict"));
        let err = app
            .recover_service_route(ServiceRouteRecoveryAction::ClearCorrupted, 0)
            .await
            .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("protection_conflict"));
        assert!(!paths.service_routes_file.exists());
        assert_eq!(
            before,
            serde_json::to_value(&app.data.read().await.snapshot).unwrap()
        );
    }
    {
        let mut data = app.data.write().await;
        data.snapshot.tun = TunState::Disabled;
        data.snapshot.routing_mode = initial_mode;
        data.service_routing.kill_switch_override = Some(false);
    }
    let err = app
        .apply_service_route(token, "delayed".into(), true)
        .await
        .unwrap_err();
    assert_eq!(err.code.as_deref(), Some("stale_preview"));
    assert!(!paths.service_routes_file.exists());
}

#[tokio::test]
async fn service_routing_retry_requires_same_preview_and_current_protection() {
    let (_tmp, paths, app) = open();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    let token = block_preview(&app).await.token.unwrap();
    let apply = |token| app.apply_service_route(token, "same-op".into(), true);
    let first = apply(token.clone()).await.unwrap();
    let original = fs::read(&paths.service_routes_file).unwrap();
    assert_eq!(apply(token.clone()).await.unwrap().stage, first.stage);
    let other = block_preview(&app).await.token.unwrap();
    assert_eq!(
        apply(other).await.unwrap_err().code.as_deref(),
        Some("stale_preview")
    );
    app.data.write().await.service_routing.kill_switch_override = Some(true);
    assert_eq!(
        apply(token).await.unwrap_err().code.as_deref(),
        Some("protection_conflict")
    );
    assert_eq!(fs::read(paths.service_routes_file).unwrap(), original);
}

#[tokio::test]
async fn service_routing_apply_never_overwrites_external_change() {
    let (_tmp, paths, app) = open();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    let token = block_preview(&app).await.token.unwrap();
    fs::write(&paths.service_routes_file, b"{incomplete").unwrap();
    let err = app
        .apply_service_route(token, "changed".into(), true)
        .await
        .unwrap_err();
    assert_eq!(err.code.as_deref(), Some("stale_preview"));
    assert_eq!(
        fs::read(&paths.service_routes_file).unwrap(),
        b"{incomplete"
    );
    assert!(!app.data.read().await.service_routing.has_active_bindings());
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn service_routing_prevents_tun_and_every_pf_scope_before_authorization() {
    use tun_provider::protection::{Mode, Options};
    let (_tmp, paths, app) = open();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    let token = block_preview(&app).await.token.unwrap();
    app.apply_service_route(token, "freeze".into(), false)
        .await
        .unwrap();
    let bytes = fs::read(&paths.service_routes_file).unwrap();
    let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let snapshot = serde_json::to_value(reopened.get_snapshot().await).unwrap();
    // No configured core or TUN. Even if a guard regresses these fixtures
    // cannot reach a launch or a valid privileged authorization step.
    for allow in [false, true] {
        let err = reopened
            .enable_tun_after_confirmation(allow)
            .await
            .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("protection_conflict"));
    }
    for mode in [Mode::Proxy, Mode::Region, Mode::Node] {
        let options = Options {
            mode,
            ..Default::default()
        };
        let err = reopened
            .protection_preview(options.clone())
            .await
            .err()
            .unwrap();
        assert_eq!(err.code.as_deref(), Some("protection_conflict"));
        let err = reopened
            .change_protection("arm".into(), Some(options), Some("invalid".into()))
            .await
            .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("protection_conflict"));
    }
    assert_eq!(
        snapshot,
        serde_json::to_value(reopened.get_snapshot().await).unwrap()
    );
    assert_eq!(bytes, fs::read(paths.service_routes_file).unwrap());
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "read-only observation requires a host with the NodalRoute PF marker"]
async fn service_routing_live_pf_marker_blocks_preview_and_forged_submit() {
    let (_tmp, paths, app) = open();
    assert!(tun_provider::kill_switch::installed());
    let preview = block_preview(&app).await;
    assert_eq!(preview.blocker_code.as_deref(), Some("protection_conflict"));
    assert!(preview.token.is_none());
    let err = app
        .apply_service_route("invalid".into(), "read-only".into(), true)
        .await
        .unwrap_err();
    assert_eq!(err.code.as_deref(), Some("protection_conflict"));
    assert!(!paths.service_routes_file.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn unsafe_service_store_is_quarantined_without_following_links() {
    for kind in ["dangling", "symlink", "hardlink", "directory"] {
        let (_tmp, paths, _app) = open();
        let target = paths.root.join("untouched.json");
        let path = &paths.service_routes_file;
        let valid = serde_json::to_vec(&core_model::ServiceRouteStore::default()).unwrap();
        fs::write(&target, &valid).unwrap();
        match kind {
            "dangling" => std::os::unix::fs::symlink("absent", path).unwrap(),
            "symlink" => std::os::unix::fs::symlink(&target, path).unwrap(),
            "hardlink" => fs::hard_link(&target, path).unwrap(),
            _ => fs::create_dir(path).unwrap(),
        }
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        app.data.write().await.service_routing.kill_switch_override = Some(false);
        assert!(
            app.service_routes_status(None)
                .await
                .unwrap()
                .recovery_required,
            "{kind}"
        );
        assert!(block_preview(&app).await.token.is_none());
        assert!(service_routing::ensure_tun_launch_compatible(&*app.data.read().await).is_err());
        assert_eq!(fs::read(&target).unwrap(), valid);
        assert!(path.symlink_metadata().is_ok());
    }
}

#[tokio::test]
async fn service_routing_corrupt_store_cannot_reconcile_as_empty() {
    let (_tmp, paths, _app) = open();
    fs::write(&paths.service_routes_file, b"{").unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    assert!(
        app.service_routes_status(None)
            .await
            .unwrap()
            .recovery_required
    );
    for action in [
        ServiceRouteRecoveryAction::Reconcile,
        ServiceRouteRecoveryAction::BlockAffected,
    ] {
        assert!(app.recover_service_route(action, 0).await.is_err());
    }
    assert_eq!(fs::read(&paths.service_routes_file).unwrap(), b"{");
}

#[tokio::test]
#[ignore = "requires isolated loopback sockets and NODAL_ROUTE_TEST_SING_BOX"]
async fn service_routing_real_kernel_preserves_borrowed_credentials_boundary() {
    let (_tmp, paths, app) = open();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    app.register_kernel(
        "fixture".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = allocate_loopback_port().unwrap();
    settings.tailscale.enabled = false;
    settings.dns_override.enabled = false;
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();
    let raw = |pw: &str| {
        json!({"outbounds":[{"type":"http","tag":"same","server":"127.0.0.1","server_port":1,"username":"test","password":pw}],"route":{"final":"same"}}).to_string()
    };
    let a = app
        .import_profile_text("base".into(), raw("base"), None)
        .await
        .unwrap();
    let secret = "synthetic-b-only";
    let b = app
        .import_profile_text("source".into(), raw(secret), None)
        .await
        .unwrap();
    app.start_or_reload_profile(&a.id).await.unwrap();
    let candidates = app
        .service_route_candidates(Claude, Some(b.id.clone()), None, None, None)
        .await
        .unwrap();
    assert!(!serde_json::to_string(&candidates).unwrap().contains(secret));
    let action = ServiceRouteAction::BindNode {
        ref_id: candidates.items[0].ref_id.clone(),
    };
    let preview = app.preview_service_route(Claude, action).await.unwrap();
    assert!(preview.reload_required, "{preview:?}");
    let token = preview.token.unwrap();
    assert!(
        app.apply_service_route(token.clone(), "one".into(), false)
            .await
            .is_err()
    );
    let applied = app
        .apply_service_route(token, "one".into(), true)
        .await
        .unwrap();
    assert_eq!(applied.stage, "applied");
    let runtime = paths.profile_runtime_path(&a.id);
    assert!(fs::read_to_string(&runtime).unwrap().contains(secret));
    for path in [
        paths.profile_compiled_path(&a.id),
        paths.profile_lkg_path(&a.id),
        paths.service_routes_file.clone(),
    ] {
        assert!(!fs::read_to_string(path).unwrap().contains(secret));
    }
    assert!(app.delete_profile(&b.id).await.is_err());
    let version = app.profile_source(&b.id).await.unwrap().version;
    assert!(
        app.save_profile_raw(&b.id, raw("changed"), &version)
            .await
            .is_err()
    );
    app.restart_kernel().await.unwrap();
    assert!(fs::read_to_string(&runtime).unwrap().contains(secret));
    let preview = app
        .preview_service_route(Claude, ServiceRouteAction::Inherit)
        .await
        .unwrap();
    app.apply_service_route(preview.token.unwrap(), "two".into(), true)
        .await
        .unwrap();
    assert!(!fs::read_to_string(&runtime).unwrap().contains(secret));
    app.stop_kernel().await.unwrap();
}

#[tokio::test]
async fn service_routing_refresh_crash_restores_source_and_approval_together() {
    let (_tmp, paths, app) = open();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    let profile = app.import_profile_text("a".into(),json!({"outbounds":[{"type":"http","tag":"test","server":"127.0.0.1","server_port":1}]}).to_string(),None).await.unwrap();
    let token = block_preview(&app).await.token.unwrap();
    app.apply_service_route(token, "approved".into(), false)
        .await
        .unwrap();
    let raw = paths.profile_raw_path(&profile.id);
    let before = fs::read(&raw).unwrap();
    let approved = fs::read(&paths.service_routes_file).unwrap();
    vault::begin_refresh(&paths, &profile.id, None).unwrap();
    // Historical v2 journals predate write ownership. Keep their recovery path covered.
    let record = paths.root.join("refresh-undo.json");
    let mut legacy: serde_json::Value =
        serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    legacy["version"] = json!(2);
    legacy.as_object_mut().unwrap().remove("compiled_missing");
    vault::save_json_atomic(&record, &legacy).unwrap();
    fs::write(&raw, b"partial").unwrap();
    fs::write(&paths.service_routes_file, b"partial").unwrap();
    #[cfg(unix)]
    let replaced = {
        let target = paths.root.join("outside.json");
        fs::rename(&paths.service_routes_file, &target).unwrap();
        std::os::unix::fs::symlink(&target, &paths.service_routes_file).unwrap();
        target
    };
    for _ in 0..2 {
        let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
        assert_eq!(
            reopened
                .service_routes_status(None)
                .await
                .unwrap()
                .active_binding_count,
            1
        );
        assert_eq!(fs::read(&raw).unwrap(), before);
        assert_eq!(fs::read(&paths.service_routes_file).unwrap(), approved);
        #[cfg(unix)]
        assert_eq!(fs::read(&replaced).unwrap(), b"partial");
    }
}

#[tokio::test]
async fn service_routing_competing_previews_can_commit_only_once() {
    let (_tmp, paths, app) = open();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    let first = block_preview(&app).await.token.unwrap();
    let second = block_preview(&app).await.token.unwrap();
    let (a, b) = tokio::join!(
        app.apply_service_route(first, "a".into(), false),
        app.apply_service_route(second, "b".into(), false)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(
        a.err().or_else(|| b.err()).unwrap().code.as_deref(),
        Some("stale_preview")
    );
    let store: core_model::ServiceRouteStore =
        vault::load_json_or_default(&paths.service_routes_file).unwrap();
    assert_eq!(store.revision, 1);
    assert!(store.pending.is_none());
}

#[tokio::test]
async fn service_routing_startup_leaves_unverified_tun_and_proxy_ledger_alone() {
    let (_tmp, paths, app) = open();
    app.data.write().await.service_routing.kill_switch_override = Some(false);
    let token = block_preview(&app).await.token.unwrap();
    app.apply_service_route(token, "offline".into(), false)
        .await
        .unwrap();
    let before = fs::read(&paths.service_routes_file).unwrap();
    for (pid, interfaces, pf) in [
        (None, vec!["utun-fixture".into()], false),
        (Some(99), vec![], false),
        (None, vec![], true),
    ] {
        let other = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let resume = paths.root.join("launch-session.json");
        let update = paths.root.join("update-session.json");
        fs::write(&resume, b"null").unwrap();
        fs::write(&update, b"null").unwrap();
        other
            .data
            .write()
            .await
            .service_routing
            .kill_switch_override = Some(pf);
        let status = other
            .initialize_with_tun(move || TunComponentStatus {
                provider: "test".into(),
                installed: true,
                plist_path: String::new(),
                running_pid: pid,
                active_utun: interfaces.clone(),
                verified_binary_path: None,
            })
            .await
            .unwrap();
        assert_eq!(
            status.last_error.unwrap().code.as_deref(),
            Some("protection_conflict")
        );
        assert!(!status.kernel_ready && !status.tun_proxy_ready);
        assert!(!resume.exists() && !update.exists());
        assert!(!paths.recovery_ledger.exists());
        assert_eq!(fs::read(&paths.service_routes_file).unwrap(), before);
    }
}
