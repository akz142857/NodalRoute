//! Local mock unit tests for managed macOS TUN coexistence with Service Routing.
//! Temporary files and isolated loopback fixtures only. No PF or launchd changes.
#![cfg(target_os = "macos")]

use super::*;
#[cfg(feature = "service-tun-preview")]
use core_model::{OverrideKind, OverrideScope, ServiceRouteRecoveryAction};
use core_model::{ServiceRouteAction, ServiceRouteId};
use serde_json::json;
#[cfg(feature = "service-tun-preview")]
use std::sync::{Arc, Mutex as StdMutex};
#[cfg(feature = "service-tun-preview")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "service-tun-preview")]
use tokio::net::TcpListener;

const TUN_BORROWED_SECRET: &str = "TUN-SENTINEL-BORROWED-SECRET-7788";

fn write_mock_singbox(dir: &Path, version: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join(format!("mock-sing-box-{version}"));
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"version\" ]; then\n\
           echo \"sing-box version {version}\"\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"check\" ]; then\n\
           exit 0\n\
         fi\n\
         exit 1\n"
    );
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

fn fixture_tun_profile_a() -> String {
    json!({
        "log": {"disabled": true},
        "dns": {
            "servers": [
                {"tag": "remote-dns", "type": "https", "server": "1.1.1.1", "detour": "Proxy"},
                {"tag": "local-dns", "type": "udp", "server": "223.5.5.5"}
            ],
            "final": "remote-dns"
        },
        "outbounds": [
            {"type": "selector", "tag": "Proxy", "outbounds": ["A1", "A2"]},
            {"type": "http", "tag": "A1", "server": "198.51.100.11", "server_port": 8080},
            {"type": "http", "tag": "A2", "server": "198.51.100.12", "server_port": 8080},
            {"type": "direct", "tag": "direct"}
        ],
        "route": {"final": "Proxy", "rules": []}
    })
    .to_string()
}

fn fixture_tun_profile_b() -> String {
    json!({
        "outbounds": [
            {"type": "selector", "tag": "ProxyB", "outbounds": ["B1"]},
            {
                "type": "socks",
                "tag": "B1",
                "server": "203.0.113.21",
                "server_port": 1080,
                "username": "tun-u",
                "password": TUN_BORROWED_SECRET
            },
            {"type": "direct", "tag": "direct"}
        ],
        "route": {"final": "ProxyB", "rules": []}
    })
    .to_string()
}

async fn setup_tun_test_env() -> (tempfile::TempDir, VaultPaths, Orchestrator, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();
    orch.data.write().await.service_routing.kill_switch_override = Some(false);

    let bin = write_mock_singbox(dir.path(), "1.14.9");
    orch.register_kernel(
        "mock-1.14.9".into(),
        bin.to_string_lossy().to_string(),
        KernelSource::CustomBinary,
    )
    .await
    .unwrap();

    let mut settings = orch.get_settings().await;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    settings.tailscale.enabled = false;
    settings.dns_override.enabled = false;
    orch.update_settings(settings).await.unwrap();

    let prof_a = orch
        .import_profile_text("Sub-A".into(), fixture_tun_profile_a(), None)
        .await
        .unwrap();
    let prof_b = orch
        .import_profile_text("Sub-B".into(), fixture_tun_profile_b(), None)
        .await
        .unwrap();

    (dir, paths, orch, prof_a.id, prof_b.id)
}

async fn prebind_claude_and_block_openai(orch: &Orchestrator, prof_b: &str) {
    let cands = orch
        .service_route_candidates(
            ServiceRouteId::Claude,
            Some(prof_b.to_string()),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let b1 = cands.items.iter().find(|c| c.tag == "B1").unwrap();
    assert!(b1.selectable);
    let prev_claude = orch
        .preview_service_route(
            ServiceRouteId::Claude,
            ServiceRouteAction::BindNode {
                ref_id: b1.ref_id.clone(),
            },
        )
        .await
        .unwrap();
    assert!(prev_claude.blocker_code.is_none());
    let applied = orch
        .apply_service_route(
            prev_claude.token.unwrap(),
            "op-prebind-claude".into(),
            false,
        )
        .await
        .unwrap();
    assert_eq!(applied.stage, "saved_pending_start");

    let prev_openai = orch
        .preview_service_route(
            ServiceRouteId::Openai,
            ServiceRouteAction::BlockService {
                reason: Some("test-block".into()),
            },
        )
        .await
        .unwrap();
    let applied2 = orch
        .apply_service_route(
            prev_openai.token.unwrap(),
            "op-preblock-openai".into(),
            false,
        )
        .await
        .unwrap();
    assert_eq!(applied2.stage, "saved_pending_start");
}

#[cfg(not(feature = "service-tun-preview"))]
#[tokio::test]
async fn default_build_rejects_tun_start_when_service_routes_active() {
    let (_dir, _paths, orch, _prof_a, prof_b) = setup_tun_test_env().await;
    prebind_claude_and_block_openai(&orch, &prof_b).await;
    let err = orch
        .enable_tun_with(None, |_, _, _| {
            panic!("TUN launch must remain gated off without service-tun-preview feature")
        })
        .await
        .unwrap_err();
    assert_eq!(err.code.as_deref(), Some("protection_conflict"));
}

#[cfg(feature = "service-tun-preview")]
#[tokio::test]
async fn tun_cold_start_candidate_has_sr_rules_isolates_credentials_and_cleans_up_on_cancel() {
    let (_dir, paths, orch, prof_a, prof_b) = setup_tun_test_env().await;
    prebind_claude_and_block_openai(&orch, &prof_b).await;

    // Cold start: NO user-mode kernel is running!
    assert!(orch.data.read().await.active_kernel.is_none());

    let captured: Arc<StdMutex<Option<(Value, String)>>> = Arc::new(StdMutex::new(None));
    let captured_in_launch = Arc::clone(&captured);

    // Exercise the full `enable_tun_with` -> `start_tun_locked` -> compilation -> SR injection ->
    // `guard_dns` -> `exit_protection` -> `retention::stage` -> `verify_tun_runtime_config` ->
    // `preflight_check_config` -> commit `<prof_a>.tun.json` pipeline, then simulate auth cancel.
    let err = orch
        .enable_tun_with(None, move |_bin, config_path, _run_dir| {
            let raw_bytes = std::fs::read(config_path).unwrap();
            let sha = hex::encode(Sha256::digest(&raw_bytes));
            let doc: Value = serde_json::from_slice(&raw_bytes).unwrap();
            *captured_in_launch.lock().unwrap() = Some((doc, sha));
            Err(RouteError::new(
                FailureStage::TunStart,
                "simulated_auth_cancel",
            ))
        })
        .await
        .unwrap_err();
    assert_eq!(err.message, "simulated_auth_cancel");

    let (tun_doc, _tun_sha) = captured
        .lock()
        .unwrap()
        .clone()
        .expect("TUN candidate must reach launch with real committed .tun.json");

    // 1. Committed TUN config truly has managed `tun-in`, loopback `mixed-in`, DNS hijack/probe,
    //    `guard_dns`, isolated `__nr_svc_claude_*` outbound, and SR routing rules!
    let inbounds = tun_doc["inbounds"].as_array().unwrap();
    assert!(
        inbounds
            .iter()
            .any(|i| i["type"] == "tun" && i["tag"] == "tun-in")
    );
    assert!(
        inbounds
            .iter()
            .any(|i| i["type"] == "mixed" && i["listen"] == "127.0.0.1")
    );
    assert_eq!(tun_doc["route"]["rules"][0]["inbound"], "tun-in");
    assert_eq!(tun_doc["route"]["rules"][0]["action"], "hijack-dns");
    assert_eq!(
        tun_doc["dns"]["rules"][0]["domain"],
        "nodalroute-health.invalid"
    );
    assert!(
        tun_doc["route"]["rule_set"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["tag"] == "nr-protected-dns")
    );

    let claude_tag = tun_doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["tag"].as_str())
        .find(|t| t.starts_with("__nr_svc_claude_"))
        .expect("TUN candidate must contain isolated Claude outbound")
        .to_string();
    let claude_ob = tun_doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == claude_tag)
        .unwrap();
    assert_eq!(claude_ob["password"], TUN_BORROWED_SECRET);
    assert_eq!(claude_ob["server"], "203.0.113.21");

    // Borrowed outbound never leaks into GLOBAL or Proxy selectors.
    let layout = singbox_compiler::selection::Layout::from_config(&tun_doc);
    assert!(layout.is_internal(&claude_tag));
    assert!(!layout.global_candidates.contains(&claude_tag));

    // Real traffic simulation on the ACTUAL committed TUN config in Rule, Global, Direct modes:
    let trace = |host: &str, mode: RoutingMode| {
        singbox_compiler::rule_lab::simulate_rule_lab_in_mode(
            &tun_doc,
            &[],
            &RuleLabInput {
                target: host.into(),
                port: Some(443),
                network: "tcp".into(),
                process_name: None,
            },
            mode,
        )
        .final_outbound
    };
    assert_eq!(trace("api.anthropic.com", RoutingMode::Rule), claude_tag);
    assert_eq!(trace("claude.ai", RoutingMode::Global), claude_tag);
    assert_eq!(
        trace("api.anthropic.com", RoutingMode::Direct),
        "action:reject"
    );
    assert_eq!(trace("api.openai.com", RoutingMode::Rule), "action:reject");
    assert_eq!(
        trace("api.openai.com", RoutingMode::Global),
        "action:reject"
    );
    assert_eq!(trace("gemini.google.com", RoutingMode::Rule), "Proxy");
    assert_eq!(trace("gemini.google.com", RoutingMode::Global), "GLOBAL");
    assert_eq!(trace("gemini.google.com", RoutingMode::Direct), "direct");

    // 2. Credential isolation & cleanup on launch failure:
    //    `<prof_a>.tun.json` must be deleted on error, and base archives must stay clean!
    assert!(!paths.run_dir.join(format!("{prof_a}.tun.json")).exists());
    for path in [
        paths.profile_raw_path(&prof_a),
        paths.profile_compiled_path(&prof_a),
        paths.service_routes_file.clone(),
    ] {
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            !content.contains(TUN_BORROWED_SECRET),
            "credential leaked into {}",
            path.display()
        );
        assert!(!content.contains("__nr_svc_"));
    }
    assert!(!paths.profile_lkg_path(&prof_a).exists());
    let preview_a = orch.preview_compile(&prof_a).await.unwrap();
    assert!(!preview_a.compiled_pretty.contains(TUN_BORROWED_SECRET));
    assert!(
        orch.data
            .read()
            .await
            .service_routing
            .applied_plan
            .is_none()
    );
}

#[cfg(feature = "service-tun-preview")]
#[tokio::test]
async fn tun_runtime_state_read_only_guards_and_ownership_separation() {
    let (_dir, paths, orch, prof_a, prof_b) = setup_tun_test_env().await;
    prebind_claude_and_block_openai(&orch, &prof_b).await;

    let claude_tag = "__nr_svc_claude_0123456789ab".to_string();
    let mut tags = std::collections::BTreeMap::new();
    tags.insert(ServiceRouteId::Claude, claude_tag.clone());

    let compiled_base = orch.preview_compile(&prof_a).await.unwrap();
    let policy = orch.data.read().await.exit.policy.clone();
    let plan = exit_protection::Plan::prepare(&compiled_base.compiled_json, policy, true);
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = ClashApiClient::new(
        &socket.local_addr().unwrap().to_string(),
        generate_session_secret(),
    )
    .unwrap();

    // Attach verified TUN session + AppliedPlanOwner::Tun.
    {
        let mut data = orch.data.write().await;
        let rev = data.service_routing.store.revision;
        data.snapshot.tun = TunState::Active {
            interface_name: "utun99".into(),
            stack: "mixed".into(),
            provider: "mock-tun".into(),
            pid: Some(42420),
            mixed_port: Some(7890),
            profile_id: Some(prof_a.clone()),
        };
        data.exit.tun = Some(plan);
        data.exit.tun_client = Some(client);
        data.exit.tun_unverified = false;
        data.service_routing.applied_plan = Some(service_routing::AppliedServicePlan {
            owner: service_routing::AppliedPlanOwner::Tun,
            store_revision: rev,
            profile_id: prof_a.clone(),
            service_outbound_tags: tags,
            runtime_sha256: "a".repeat(64),
        });
        orch.publish_locked(&mut data);
    }

    // 1. Retiring user kernel (`detach_kernel`) MUST NOT wipe `AppliedPlanOwner::Tun`!
    {
        let mut data = orch.data.write().await;
        let _ = data.detach_kernel();
        assert!(data.service_routing.applied_plan.is_some());
        assert_eq!(
            data.service_routing.applied_plan.as_ref().unwrap().owner,
            service_routing::AppliedPlanOwner::Tun
        );
    }

    // 2. Runtime status accurately reflects applied TUN SR while keeping edits read-only.
    let status = orch.service_routes_status(None).await.unwrap();
    assert!(status.tun_active);
    assert!(status.protection_blocked);
    assert_eq!(
        status
            .services
            .iter()
            .find(|s| s.service == ServiceRouteId::Claude)
            .unwrap()
            .execution_state,
        "applied"
    );
    assert_eq!(
        status
            .services
            .iter()
            .find(|s| s.service == ServiceRouteId::Openai)
            .unwrap()
            .execution_state,
        "rejected_configured"
    );
    assert_eq!(
        status
            .services
            .iter()
            .find(|s| s.service == ServiceRouteId::Gemini)
            .unwrap()
            .execution_state,
        "inherited"
    );

    // Direct mode on verified TUN reports Claude `paused_direct`, OpenAI `rejected_configured`.
    {
        let mut data = orch.data.write().await;
        data.snapshot.routing_mode = RoutingMode::Direct;
        orch.publish_locked(&mut data);
    }
    let st_direct = orch.service_routes_status(None).await.unwrap();
    assert_eq!(st_direct.paused_in_direct_count, 1);
    assert_eq!(
        st_direct
            .services
            .iter()
            .find(|s| s.service == ServiceRouteId::Claude)
            .unwrap()
            .execution_state,
        "paused_direct"
    );

    // 3. SR mutations remain strictly read-only while TUN is active.
    let before_store = std::fs::read(&paths.service_routes_file).unwrap();
    let prev = orch
        .preview_service_route(
            ServiceRouteId::Gemini,
            ServiceRouteAction::BlockService { reason: None },
        )
        .await
        .unwrap();
    assert!(prev.token.is_none());
    assert_eq!(prev.blocker_code.as_deref(), Some("protection_conflict"));
    assert_eq!(
        orch.apply_service_route("tok".into(), "op-ro".into(), true)
            .await
            .unwrap_err()
            .code
            .as_deref(),
        Some("protection_conflict")
    );
    assert_eq!(
        orch.recover_service_route(ServiceRouteRecoveryAction::ClearCorrupted, 0)
            .await
            .unwrap_err()
            .code
            .as_deref(),
        Some("protection_conflict")
    );
    assert_eq!(
        std::fs::read(&paths.service_routes_file).unwrap(),
        before_store
    );

    // 4. Unverified TUN MUST reject `set_routing_mode` and NEVER clear `tun_unverified`.
    {
        let mut data = orch.data.write().await;
        data.exit.tun_unverified = true;
        data.service_routing.clear_tun_runtime_plan();
        orch.publish_locked(&mut data);
    }
    let mode_err = orch.set_routing_mode(RoutingMode::Rule).await.unwrap_err();
    assert_eq!(mode_err.code.as_deref(), Some("protection_conflict"));
    assert!(orch.data.read().await.exit.tun_unverified);

    // 5. Disabling TUN clears `AppliedPlanOwner::Tun` via `publish_locked`.
    {
        let mut data = orch.data.write().await;
        data.snapshot.tun = TunState::Disabled;
        orch.publish_locked(&mut data);
    }
    assert!(
        orch.data
            .read()
            .await
            .service_routing
            .applied_plan
            .is_none()
    );
}

#[tokio::test]
async fn tun_restart_refuses_unproven_residual_takeover_fail_closed() {
    let (_dir, paths, orch, prof_a, prof_b) = setup_tun_test_env().await;
    prebind_claude_and_block_openai(&orch, &prof_b).await;

    // Plant a realistic saved `.tun.json` in `run_dir` to simulate a surviving root TUN daemon.
    let saved_path = paths.run_dir.join(format!("{prof_a}.tun.json"));
    vault::save_json_atomic(
        &saved_path,
        &json!({
            "inbounds": [
                {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
                {"type": "tun", "tag": "tun-in", "stack": "mixed"}
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct", "rules": []}
        }),
    )
    .unwrap();

    let live_status = TunComponentStatus {
        provider: "mock-tun".into(),
        installed: true,
        plist_path: String::new(),
        running_pid: Some(51510),
        active_utun: vec!["utun88".into()],
        verified_binary_path: None,
    };

    // Without the originating process, a mutable saved file cannot attest loaded rules.
    // Both `initialize_with_tun` and `recover_tun` MUST fail closed (with and without Kill Switch).
    for ks in [false, true] {
        let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
        reopened
            .data
            .write()
            .await
            .service_routing
            .kill_switch_override = Some(ks);
        let st_clone = live_status.clone();
        let snap = reopened
            .initialize_with_tun(move || st_clone.clone())
            .await
            .unwrap();
        assert!(matches!(snap.tun, TunState::ResidualDetected { .. }));
        assert_eq!(
            snap.last_error.as_ref().and_then(|e| e.code.as_deref()),
            Some("protection_conflict")
        );
        assert!(!snap.tun_proxy_ready && !snap.kernel_ready);
        assert!(
            reopened
                .data
                .read()
                .await
                .service_routing
                .applied_plan
                .is_none()
        );

        let direct_rec = reopened
            .recover_tun(Some(live_status.clone()), "mixed".into())
            .await
            .unwrap();
        assert!(matches!(
            direct_rec.state,
            TunState::ResidualDetected { .. }
        ));
        assert!(direct_rec.controller.is_none());
        assert!(direct_rec.plan.is_none());
    }
}

#[cfg(feature = "service-tun-preview")]
#[tokio::test]
async fn tun_admission_guards_reject_unsafe_states_and_keep_protection_guard_intact() {
    let (dir, paths, orch, _prof_a, prof_b) = setup_tun_test_env().await;
    prebind_claude_and_block_openai(&orch, &prof_b).await;

    // 1. Existing `ensure_tun_or_protection_compatible` remains untouched for `protection.rs`.
    let prot_err =
        service_routing::ensure_tun_or_protection_compatible(&*orch.data.read().await).unwrap_err();
    assert_eq!(prot_err.code.as_deref(), Some("protection_conflict"));

    // 2. Independent `ensure_tun_launch_compatible` admits clean macOS pre-bound cold start,
    //    and rejects every unsafe state fail-closed.
    service_routing::ensure_tun_launch_compatible(&*orch.data.read().await).unwrap();

    // A matching revision does not authorize an externally edited store.
    let approved = orch.data.read().await.service_routing.store.clone();
    let mut edited = approved.clone();
    edited.bindings.clear();
    vault::save_json_atomic(&paths.service_routes_file, &edited).unwrap();
    assert_eq!(
        service_routing::ensure_tun_launch_compatible(&*orch.data.read().await)
            .unwrap_err()
            .code
            .as_deref(),
        Some("protection_conflict")
    );
    vault::save_json_atomic(&paths.service_routes_file, &approved).unwrap();

    // Kill Switch active -> protection_conflict.
    orch.data.write().await.service_routing.kill_switch_override = Some(true);
    assert_eq!(
        service_routing::ensure_tun_launch_compatible(&*orch.data.read().await)
            .unwrap_err()
            .code
            .as_deref(),
        Some("protection_conflict")
    );
    orch.data.write().await.service_routing.kill_switch_override = Some(false);

    // recovery_required -> recovery_required.
    orch.data.write().await.service_routing.recovery_required = true;
    assert_eq!(
        service_routing::ensure_tun_launch_compatible(&*orch.data.read().await)
            .unwrap_err()
            .code
            .as_deref(),
        Some("recovery_required")
    );
    orch.data.write().await.service_routing.recovery_required = false;

    // Residual / Installing / Error / Unproven Active TUN -> protection_conflict.
    for state in [
        TunState::ResidualDetected {
            detail: "stale".into(),
        },
        TunState::Installing,
        TunState::Error {
            message: "prev-error".into(),
        },
        TunState::Active {
            interface_name: "utun1".into(),
            stack: "mixed".into(),
            provider: "test".into(),
            pid: Some(1234),
            mixed_port: Some(7890),
            profile_id: Some("unknown".into()),
        },
    ] {
        orch.data.write().await.snapshot.tun = state;
        assert_eq!(
            service_routing::ensure_tun_launch_compatible(&*orch.data.read().await)
                .unwrap_err()
                .code
                .as_deref(),
            Some("protection_conflict")
        );
    }
    orch.data.write().await.snapshot.tun = TunState::Disabled;

    // allow_lan enabled -> unsupported_dependency.
    orch.data.write().await.state.settings.allow_lan = true;
    assert_eq!(
        service_routing::ensure_tun_launch_compatible(&*orch.data.read().await)
            .unwrap_err()
            .code
            .as_deref(),
        Some("unsupported_dependency")
    );
    orch.data.write().await.state.settings.allow_lan = false;

    // JS override enabled -> unsupported_dependency.
    orch.data.write().await.state.overrides.push(OverrideLayer {
        id: "js-1".into(),
        name: "js".into(),
        scope: OverrideScope::Global,
        profile_id: None,
        kind: OverrideKind::JsScript,
        enabled: true,
        order: 1,
        content: "function main(c){return c;}".into(),
        remote_url: None,
        updated_at: Utc::now(),
    });
    assert_eq!(
        service_routing::ensure_tun_launch_compatible(&*orch.data.read().await)
            .unwrap_err()
            .code
            .as_deref(),
        Some("unsupported_dependency")
    );
    orch.data.write().await.state.overrides.clear();

    // Unknown / old kernel version (< 1.14) -> unsupported_dependency.
    let old_bin = write_mock_singbox(dir.path(), "1.12.0");
    let old_rec = orch
        .register_kernel(
            "old-1.12.0".into(),
            old_bin.to_string_lossy().to_string(),
            KernelSource::CustomBinary,
        )
        .await
        .unwrap();
    assert_eq!(
        service_routing::ensure_tun_launch_compatible(&*orch.data.read().await)
            .unwrap_err()
            .code
            .as_deref(),
        Some("unsupported_dependency")
    );
    let prev = orch.rollback_kernel().await.unwrap();
    assert_ne!(prev, old_rec.id);
}

#[cfg(feature = "service-tun-preview")]
#[tokio::test]
#[ignore = "requires local loopback TCP connect"]
async fn tun_cold_start_live_loopback_controller_mode_switch_and_evidence() {
    struct MockApiState {
        mode: String,
        secret: String,
        proxies_body: Value,
        connections: Vec<Value>,
        closed_all_count: usize,
    }
    struct MockTunDaemon {
        tasks: Vec<tokio::task::JoinHandle<()>>,
        state: Arc<StdMutex<MockApiState>>,
    }
    impl Drop for MockTunDaemon {
        fn drop(&mut self) {
            for t in self.tasks.drain(..) {
                t.abort();
            }
        }
    }

    let (_dir, paths, orch, prof_a, prof_b) = setup_tun_test_env().await;
    prebind_claude_and_block_openai(&orch, &prof_b).await;

    let handle = tokio::runtime::Handle::current();
    let daemon_slot: Arc<StdMutex<Option<MockTunDaemon>>> = Arc::new(StdMutex::new(None));
    let daemon_slot_launch = Arc::clone(&daemon_slot);

    let snap = orch
        .enable_tun_with(None, move |_bin, config_path, _run_dir| {
            let doc: Value = vault::load_json_or_default(config_path)?;
            let api_addr = doc["experimental"]["clash_api"]["external_controller"]
                .as_str()
                .unwrap()
                .to_string();
            let secret = doc["experimental"]["clash_api"]["secret"]
                .as_str()
                .unwrap()
                .to_string();
            let mode = doc["experimental"]["clash_api"]["default_mode"]
                .as_str()
                .unwrap_or("rule")
                .to_string();
            let mixed_port = doc["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["type"] == "mixed")
                .unwrap()["listen_port"]
                .as_u64()
                .unwrap() as u16;
            let claude_tag = doc["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|o| o["tag"].as_str())
                .find(|t| t.starts_with("__nr_svc_claude_"))
                .unwrap()
                .to_string();
            let mut map = serde_json::Map::new();
            for ob in doc["outbounds"].as_array().unwrap() {
                if let Some(tag) = ob["tag"].as_str() {
                    let ty = ob["type"].as_str().unwrap_or("http");
                    let mut entry = json!({"name": tag, "type": ty});
                    if matches!(ty, "selector" | "urltest") {
                        entry["type"] =
                            json!(if ty == "selector" { "Selector" } else { "URLTest" });
                        entry["all"] = ob["outbounds"].clone();
                        entry["now"] = json!(
                            ob["default"]
                                .as_str()
                                .or_else(|| ob["outbounds"][0].as_str())
                                .unwrap_or("")
                        );
                    }
                    map.insert(tag.to_string(), entry);
                }
            }
            let state = Arc::new(StdMutex::new(MockApiState {
                mode,
                secret,
                proxies_body: json!({"proxies": map}),
                connections: vec![json!({
                    "id": "conn-claude-1",
                    "metadata": {
                        "host": "api.anthropic.com",
                        "destinationIP": "198.51.100.50",
                        "destinationPort": "443",
                        "network": "tcp",
                        "processPath": "/Applications/Claude.app/Contents/MacOS/Claude"
                    },
                    "chains": [claude_tag],
                    "upload": 128,
                    "download": 512,
                    "start": "2026-12-22T00:00:00Z",
                    "rule": "domain_regex"
                })],
                closed_all_count: 0,
            }));
            let _guard = handle.enter();
            let api_std = std::net::TcpListener::bind(&api_addr).unwrap();
            api_std.set_nonblocking(true).unwrap();
            let socks_std = std::net::TcpListener::bind(("127.0.0.1", mixed_port)).unwrap();
            socks_std.set_nonblocking(true).unwrap();
            let api_listener = TcpListener::from_std(api_std).unwrap();
            let socks_listener = TcpListener::from_std(socks_std).unwrap();
            let state_api = Arc::clone(&state);
            let api_task = tokio::spawn(async move {
                while let Ok((mut stream, _)) = api_listener.accept().await {
                    let st = Arc::clone(&state_api);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let Ok(n) = stream.read(&mut buf).await else { return; };
                        if n == 0 { return; }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let expected = format!("Bearer {}", st.lock().unwrap().secret);
                        let auth_ok = req.lines().any(|l| {
                            l.to_ascii_lowercase().starts_with("authorization:")
                                && l.contains(&expected)
                        });
                        if !auth_ok {
                            let _ = stream
                                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            return;
                        }
                        let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                        let (status, resp_body) = match (method, path) {
                            ("GET", "/configs") => (
                                "200 OK",
                                json!({"mode": st.lock().unwrap().mode}).to_string(),
                            ),
                            ("PATCH", "/configs") => {
                                if let Ok(v) = serde_json::from_str::<Value>(body)
                                    && let Some(m) = v["mode"].as_str()
                                {
                                    st.lock().unwrap().mode = m.to_string();
                                }
                                ("204 No Content", String::new())
                            }
                            ("GET", "/proxies") => {
                                ("200 OK", st.lock().unwrap().proxies_body.to_string())
                            }
                            ("GET", "/connections") => (
                                "200 OK",
                                json!({"downloadTotal":0,"uploadTotal":0,"connections":st.lock().unwrap().connections}).to_string(),
                            ),
                            ("DELETE", "/connections") => {
                                let mut g = st.lock().unwrap();
                                g.closed_all_count += 1;
                                g.connections.clear();
                                ("204 No Content", String::new())
                            }
                            _ => ("404 Not Found", "{}".to_string()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            });
            let socks_task = tokio::spawn(async move {
                while let Ok((mut s, _)) = socks_listener.accept().await {
                    tokio::spawn(async move {
                        let mut req = [0u8; 3];
                        if s.read_exact(&mut req).await.is_ok() && req == [5, 1, 0] {
                            let _ = s.write_all(&[5, 0]).await;
                        }
                    });
                }
            });
            *daemon_slot_launch.lock().unwrap() = Some(MockTunDaemon {
                tasks: vec![api_task, socks_task],
                state,
            });
            Ok(TunState::Active {
                interface_name: "utun99".into(),
                stack: "mixed".into(),
                provider: "mock-tun".into(),
                pid: Some(42420),
                mixed_port: None,
                profile_id: None,
            })
        })
        .await
        .unwrap();

    assert!(snap.tun_proxy_ready && !snap.kernel_ready && snap.traffic_routed);
    let tun_cfg_path = paths.run_dir.join(format!("{prof_a}.tun.json"));
    let expected_sha = hex::encode(Sha256::digest(std::fs::read(&tun_cfg_path).unwrap()));
    {
        let data = orch.data.read().await;
        let plan = data.service_routing.applied_plan.as_ref().unwrap();
        assert_eq!(plan.owner, service_routing::AppliedPlanOwner::Tun);
        assert_eq!(plan.runtime_sha256, expected_sha);
        assert!(
            plan.service_outbound_tags
                .contains_key(&ServiceRouteId::Claude)
        );
    }

    let status = orch.service_routes_status(None).await.unwrap();
    let claude = status
        .services
        .iter()
        .find(|s| s.service == ServiceRouteId::Claude)
        .unwrap();
    assert_eq!(claude.execution_state, "applied");
    assert_eq!(claude.observed_connections, 1);

    let verification = orch
        .verify_service_route(ServiceRouteId::Claude)
        .await
        .unwrap();
    assert_eq!(verification.execution_state, "applied");
    assert_eq!(
        verification
            .hosts
            .iter()
            .find(|h| h.host == "api.anthropic.com")
            .unwrap()
            .status,
        "observed_on_bound_exit"
    );

    orch.set_routing_mode(RoutingMode::Direct).await.unwrap();
    assert_eq!(
        daemon_slot
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .state
            .lock()
            .unwrap()
            .closed_all_count,
        1
    );
    let st_direct = orch.service_routes_status(None).await.unwrap();
    assert_eq!(st_direct.paused_in_direct_count, 1);

    let daemon = daemon_slot.lock().unwrap().take();
    orch.stop_tun_locked(false, move || {
        drop(daemon);
        Ok(())
    })
    .await
    .unwrap();
    assert!(!tun_cfg_path.exists());
    assert!(
        orch.data
            .read()
            .await
            .service_routing
            .applied_plan
            .is_none()
    );
}
