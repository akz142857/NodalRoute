//! Exercise the desktop command boundary with a temporary vault and no listeners.
use super::*;
use serde_json::{Value, json};
use tauri::{
    ipc::{CallbackFn, InvokeBody},
    test,
    webview::InvokeRequest,
};

fn desktop(dir: &tempfile::TempDir) -> impl Fn(&str, Value) -> Result<Value, Value> {
    desktop_as(dir, "main")
}

fn desktop_as(dir: &tempfile::TempDir, label: &str) -> impl Fn(&str, Value) -> Result<Value, Value> {
    let paths = orchestrator::vault::VaultPaths::from_root(dir.path().into()).unwrap();
    let app = test::mock_builder()
        .manage(AppState {
            orch: Orchestrator::open_with_paths(paths).unwrap(),
            tray_reg: Arc::default(),
            app_icons: Arc::default(),
        })
        .invoke_handler(guarded(tauri::generate_handler![
            get_snapshot,
            import_profile_text,
            save_profile_raw,
            exit_protection,
            set_exit_protection,
            get_eval_state,
            get_traffic_stats,
            reset_traffic_stats,
            get_app_icons,
            chain_preview,
            change_chain,
            apply_network_hardening,
            self_hosted::list_self_hosted_nodes,
            self_hosted::get_self_hosted_node_status,
            self_hosted::mark_self_hosted_node,
            self_hosted::unbind_self_hosted_node
        ]))
        .build(test::mock_context(test::noop_assets()))
        .unwrap();
    let window = tauri::WebviewWindowBuilder::new(&app, label, Default::default())
        .build()
        .unwrap();
    move |cmd, body| {
        let _keep_alive = &app;
        test::get_ipc_response(
            &window,
            InvokeRequest {
                cmd: cmd.into(),
                callback: CallbackFn(0),
                error: CallbackFn(1),
                url: if cfg!(windows) {
                    "http://tauri.localhost"
                } else {
                    "tauri://localhost"
                }
                .parse()
                .unwrap(),
                body: InvokeBody::Json(body),
                headers: Default::default(),
                invoke_key: test::INVOKE_KEY.into(),
            },
        )
        .map(|response| response.deserialize().unwrap())
    }
}

#[test]
fn tray_popover_reaches_only_its_allowlisted_commands() {
    let dir = tempfile::tempdir().unwrap();
    let tray = desktop_as(&dir, tray::TRAY_POPOVER_LABEL);
    assert!(tray("get_snapshot", json!({})).is_ok());
    for (cmd, args) in [
        ("get_traffic_stats", json!({})),
        ("reset_traffic_stats", json!({})),
        ("local_ai_access", json!({"action":"allow","item":"untrusted","checks":true,"proposals":true})),
        ("set_exit_protection", json!({"policy":{"mode":"block","services":[]},"revision":0,"reload":false})),
    ] {
        let err = tray(cmd, args).unwrap_err();
        assert_eq!(err["stage"], "Permission", "{cmd}");
    }
    let other = desktop_as(&dir, "injected");
    assert_eq!(other("get_snapshot", json!({})).unwrap_err()["stage"], "Permission");
    assert!(desktop(&dir)("get_traffic_stats", json!({})).is_ok());
}

#[test]
fn tray_allowlist_names_only_registered_commands() {
    let source = include_str!("main.rs");
    for cmd in TRAY_COMMANDS {
        assert!(source.contains(&format!("fn {cmd}(")), "{cmd}");
        let registered = format!("            {cmd},");
        assert!(
            source.lines().any(|line| line == registered),
            "{cmd} not registered"
        );
    }
}

#[test]
fn policy_and_evaluation_share_a_route_and_reject_stale_edits() {
    let dir = tempfile::tempdir().unwrap();
    let invoke = desktop(&dir);
    let current = invoke("exit_protection", json!({})).unwrap();
    let change = json!({"policy":{"mode":"block","services":["claude"]},
        "revision":current["revision"],"reload":false});
    let updated = invoke("set_exit_protection", change.clone()).unwrap();
    let eval = invoke("get_eval_state", json!({})).unwrap();
    let runtime = invoke("get_snapshot", json!({})).unwrap();
    assert_ne!(updated["route"], current["route"]);
    assert_eq!(updated["route"], eval["route"]);
    assert_eq!(runtime["instance_id"], eval["instance_id"]);
    assert!(eval["report"].is_null() && updated["applied"].is_null());
    let err = invoke("set_exit_protection", change).unwrap_err();
    assert!(err["message"].is_string());
    drop(invoke);
    let restored = desktop(&dir)("exit_protection", json!({})).unwrap();
    assert_eq!(restored["policy"], updated["policy"]);
    assert!(restored["applied"].is_null());
}

#[test]
fn chain_preview_and_save_survive_desktop_restart_without_starting_a_core() {
    let dir = tempfile::tempdir().unwrap();
    let invoke = desktop(&dir);
    let raw = json!({"outbounds":[
        {"type":"selector","tag":"AI","outbounds":["Base","Exit"]},
        {"type":"http","tag":"Base","server":"127.0.0.1","server_port":1},
        {"type":"http","tag":"Exit","server":"127.0.0.1","server_port":2,"password":"fixture-only"},
        {"type":"http","tag":"Relay","server":"127.0.0.1","server_port":3}
    ],"route":{"final":"AI"}});
    let profile = invoke(
        "import_profile_text",
        json!({"name":"offline","rawContent":raw.to_string()}),
    )
    .unwrap();
    let args = json!({"profile":profile["id"]});
    let preview = invoke("chain_preview", args.clone()).unwrap();
    assert!(!preview.to_string().contains("fixture-only"));
    let mut change = json!({"change":{"profile":profile["id"],"version":preview["version"],
        "group":"","landing":"Exit","transit":"Relay","action":"draft"}});
    assert_eq!(
        invoke("change_chain", change.clone()).unwrap()["status"],
        "draft"
    );
    change["change"]["action"] = json!("apply");
    change["change"]["group"] = json!("AI");
    let stale = invoke("change_chain", change.clone()).unwrap_err();
    assert_eq!(stale["stage"], "SchemaGuard");
    let next = invoke("chain_preview", args.clone()).unwrap();
    assert_eq!(next["draft"]["landing"], "Exit");
    assert_eq!(next["rules"], json!([]));
    change["change"]["version"] = next["version"].clone();
    let saved = invoke("change_chain", change.clone()).unwrap();
    assert_eq!(saved["status"], "pending");
    assert_eq!(saved["snapshot"]["kernel_ready"], false);
    assert!(saved["verification"].is_null());
    assert!(
        invoke(
            "apply_network_hardening",
            json!({"autoSelectChainLanding":true})
        )
        .is_err()
    );
    drop(invoke);
    let invoke = desktop(&dir);
    let restored = invoke("chain_preview", args.clone()).unwrap();
    assert_eq!(restored["running"], false);
    assert_eq!(restored["offline_removals"], json!([]));
    assert!(restored["draft"].is_null() && restored["recovery"].is_null());
    assert_eq!(restored["rules"][0]["transit_tag"], "Relay");
    assert!(
        restored["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["tag"] == "Exit" && node["detour"] == "Relay")
    );

    // Disabled rules do not affect compilation. After a subscription rename
    // the previous landing no longer belongs to any selectable group.
    change["change"]["version"] = restored["version"].clone();
    let mut unscoped = change.clone();
    unscoped["change"]["action"] = json!("remove");
    unscoped["change"]["group"] = json!("");
    assert!(invoke("change_chain", unscoped).is_err());
    change["change"]["action"] = json!("disable");
    invoke("change_chain", change.clone()).unwrap();
    invoke(
        "save_profile_raw",
        json!({
            "profileId":profile["id"], "rawContent":raw.to_string().replace("Exit","Renamed")
        }),
    )
    .unwrap();
    let renamed = invoke("chain_preview", args.clone()).unwrap();
    assert_eq!(renamed["repair_only"], false);
    assert_eq!(renamed["rules"][0]["enabled"], false);
    assert_eq!(renamed["offline_removals"], json!(["Exit"]));
    change["change"]["version"] = renamed["version"].clone();
    change["change"]["action"] = json!("remove");
    change["change"]["group"] = json!("");
    assert_eq!(invoke("change_chain", change).unwrap()["status"], "removed");
    assert_eq!(invoke("chain_preview", args).unwrap()["rules"], json!([]));
}

#[test]
fn traffic_stats_and_app_icons_ipc_work_offline() {
    let dir = tempfile::tempdir().unwrap();
    let invoke = desktop(&dir);
    for range in ["today", "last_3d", "last_7d", "last_14d", "last_30d", "all"] {
        let snap = invoke("get_traffic_stats", json!({"range": range})).unwrap();
        assert_eq!(snap["range"], range);
        assert_eq!(snap["lifetime"]["upload"], 0);
        assert_eq!(snap["last_3d"]["upload"], 0);
        assert_eq!(snap["last_14d"]["upload"], 0);
        assert_eq!(snap["daily_30d"].as_array().unwrap().len(), 30);
    }
    // Legacy camel-less snake_case aliases remain accepted for compatibility.
    for (alias, expected) in [
        ("last3d", "last_3d"),
        ("last7d", "last_7d"),
        ("last14d", "last_14d"),
        ("last30d", "last_30d"),
    ] {
        assert_eq!(
            invoke("get_traffic_stats", json!({"range": alias})).unwrap()["range"],
            expected
        );
    }
    let cleared = invoke("reset_traffic_stats", json!({"range":"last_30d"})).unwrap();
    assert_eq!(cleared["range"], "last_30d");
    let icons = invoke("get_app_icons", json!({"apps":["../etc/passwd"]})).unwrap();
    assert_eq!(icons, json!({}));
}

#[test]
fn self_hosted_ipc_enforces_main_window_and_validates_ssh_parameters() {
    let dir = tempfile::tempdir().unwrap();
    let paths = orchestrator::vault::VaultPaths::from_root(dir.path().into()).unwrap();
    let app = test::mock_builder()
        .manage(AppState {
            orch: Orchestrator::open_with_paths(paths).unwrap(),
            tray_reg: Arc::default(),
            app_icons: Arc::default(),
        })
        .invoke_handler(tauri::generate_handler![
            import_profile_text,
            self_hosted::list_self_hosted_nodes,
            self_hosted::get_self_hosted_node_status,
            self_hosted::mark_self_hosted_node,
            self_hosted::unbind_self_hosted_node,
            self_hosted::connect_self_hosted_node,
            self_hosted::forget_missing_self_hosted_node,
            self_hosted::audit_self_hosted_node,
            self_hosted::apply_self_hosted_hardening,
            self_hosted::rollback_self_hosted_hardening,
            self_hosted::monitor_self_hosted_node,
            self_hosted::diagnose_self_hosted_llm,
            self_hosted::get_self_hosted_fleet_overview,
            self_hosted::set_self_hosted_patrol_policy,
            self_hosted::patrol_self_hosted_node,
            self_hosted::patrol_all_self_hosted_nodes,
            self_hosted::assess_self_hosted_upgrade,
        ])
        .build(test::mock_context(test::noop_assets()))
        .unwrap();
    let main_win = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .unwrap();
    let tray_win = tauri::WebviewWindowBuilder::new(&app, "tray-popover", Default::default())
        .build()
        .unwrap();

    let call = |win: &tauri::WebviewWindow<tauri::test::MockRuntime>, cmd: &str, body: Value| -> Result<Value, Value> {
        test::get_ipc_response(
            win,
            InvokeRequest {
                cmd: cmd.into(),
                callback: CallbackFn(0),
                error: CallbackFn(1),
                url: if cfg!(windows) {
                    "http://tauri.localhost"
                } else {
                    "tauri://localhost"
                }
                .parse()
                .unwrap(),
                body: InvokeBody::Json(body),
                headers: Default::default(),
                invoke_key: test::INVOKE_KEY.into(),
            },
        )
        .map(|response| response.deserialize().unwrap())
    };

    let raw = json!({
        "outbounds": [
            {"type": "selector", "tag": "Proxy", "outbounds": ["My-HY2", "Other-HTTP"]},
            {
                "type": "hysteria2",
                "tag": "My-HY2",
                "server": "198.51.100.30",
                "server_port": 443,
                "password": "fixture-only-password",
                "tls": {"enabled": true, "server_name": "cdn.example.com", "insecure": true}
            },
            {
                "type": "http",
                "tag": "Other-HTTP",
                "server": "198.51.100.31",
                "server_port": 8080
            },
            {"type": "direct", "tag": "direct"}
        ],
        "route": {"final": "Proxy"}
    });
    let profile = call(
        &main_win,
        "import_profile_text",
        json!({"name": "sh-ipc", "rawContent": raw.to_string()}),
    )
    .unwrap();
    let pid = profile["id"].as_str().unwrap();

    // Non-main window MUST be rejected on every self-hosted command (P0 + P1 + P2).
    let tray_err = call(&tray_win, "list_self_hosted_nodes", json!({"profileId": pid})).unwrap_err();
    assert_eq!(tray_err["stage"], "SchemaGuard");
    let connect = call(
        &tray_win,
        "connect_self_hosted_node",
        json!({"profileId":pid, "nodeTag":"My-HY2",
            "ssh":{"user":"root","host":"192.0.2.88","port":22},
            "endpoint":{"protocol":"hysteria2","server":"192.0.2.88","server_port":443}}),
    ).unwrap_err();
    assert_eq!(connect["stage"], "SchemaGuard");
    let forget = call(&tray_win, "forget_missing_self_hosted_node", json!({"bindingId":"demo"})).unwrap_err();
    assert_eq!(forget["stage"], "SchemaGuard");
    let tray_audit = call(
        &tray_win,
        "audit_self_hosted_node",
        json!({"profileId": pid, "nodeTag": "My-HY2"}),
    )
    .unwrap_err();
    assert_eq!(tray_audit["stage"], "SchemaGuard");
    let tray_apply = call(
        &tray_win,
        "apply_self_hosted_hardening",
        json!({"planId": "plan-x", "confirm": true, "progress": "__CHANNEL__:42"}),
    )
    .unwrap_err();
    assert_eq!(tray_apply["stage"], "SchemaGuard");
    let tray_rb = call(
        &tray_win,
        "rollback_self_hosted_hardening",
        json!({"profileId": pid, "nodeTag": "My-HY2", "backupId": "test", "auditId": "test"}),
    )
    .unwrap_err();
    assert_eq!(tray_rb["stage"], "SchemaGuard");
    let tray_mon = call(
        &tray_win,
        "monitor_self_hosted_node",
        json!({"profileId": pid, "nodeTag": "My-HY2"}),
    )
    .unwrap_err();
    assert_eq!(tray_mon["stage"], "SchemaGuard");
    let tray_diag = call(
        &tray_win,
        "diagnose_self_hosted_llm",
        json!({"profileId": pid, "nodeTag": "My-HY2"}),
    )
    .unwrap_err();
    assert_eq!(tray_diag["stage"], "SchemaGuard");

    // Non-main window MUST be rejected on all P2 self-hosted commands as well.
    let tray_fleet = call(&tray_win, "get_self_hosted_fleet_overview", json!({})).unwrap_err();
    assert_eq!(tray_fleet["stage"], "SchemaGuard");
    let tray_pol = call(
        &tray_win,
        "set_self_hosted_patrol_policy",
        json!({"bindingId": "sh-x", "enabled": true, "intervalMins": 60}),
    )
    .unwrap_err();
    assert_eq!(tray_pol["stage"], "SchemaGuard");
    let tray_patrol = call(
        &tray_win,
        "patrol_self_hosted_node",
        json!({"bindingId": "sh-x"}),
    )
    .unwrap_err();
    assert_eq!(tray_patrol["stage"], "SchemaGuard");
    let tray_all = call(&tray_win, "patrol_all_self_hosted_nodes", json!({})).unwrap_err();
    assert_eq!(tray_all["stage"], "SchemaGuard");
    let tray_upg = call(
        &tray_win,
        "assess_self_hosted_upgrade",
        json!({"profileId": pid, "nodeTag": "My-HY2", "refreshAudit": false}),
    )
    .unwrap_err();
    assert_eq!(tray_upg["stage"], "SchemaGuard");

    // Unbound node MUST be rejected offline on monitor & diagnose without spawning SSH.
    let unbound_mon = call(
        &main_win,
        "monitor_self_hosted_node",
        json!({"profileId": pid, "nodeTag": "My-HY2"}),
    )
    .unwrap_err();
    assert_eq!(unbound_mon["stage"], "SchemaGuard");
    let unbound_diag = call(
        &main_win,
        "diagnose_self_hosted_llm",
        json!({"profileId": pid, "nodeTag": "My-HY2"}),
    )
    .unwrap_err();
    assert_eq!(unbound_diag["stage"], "SchemaGuard");

    // Option-injection SSH host MUST be rejected.
    let bad_ssh = call(
        &main_win,
        "mark_self_hosted_node",
        json!({
            "profileId": pid,
            "nodeTag": "My-HY2",
            "ssh": {"user": "root", "host": "-oProxyCommand=id", "port": 22}
        }),
    )
    .unwrap_err();
    assert_eq!(bad_ssh["stage"], "SchemaGuard");

    // Valid main-window bind & unbind succeed offline without running SSH.
    let marked = call(
        &main_win,
        "mark_self_hosted_node",
        json!({
            "profileId": pid,
            "nodeTag": "My-HY2",
            "ssh": {"user": "admin", "host": "198.51.100.30", "port": 2222}
        }),
    )
    .unwrap();
    assert_eq!(marked["binding"]["ssh"]["port"], 2222);
    assert_eq!(marked["tls_pin_supported"], true);

    let list = call(&main_win, "list_self_hosted_nodes", json!({"profileId": pid})).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    let hy2_bid = marked["binding"]["id"].as_str().unwrap().to_string();

    // P2 fleet overview, patrol opt-in / invalid interval rejection, & read-only upgrade assessment work offline.
    let fleet = call(&main_win, "get_self_hosted_fleet_overview", json!({})).unwrap();
    assert_eq!(fleet["project_locked_singbox_version"], "1.14.9");
    assert_eq!(fleet["items"].as_array().unwrap().len(), 1);
    assert_eq!(fleet["items"][0]["patrol_policy"]["enabled"], false);

    let bad_interval = call(
        &main_win,
        "set_self_hosted_patrol_policy",
        json!({"bindingId": hy2_bid, "enabled": true, "intervalMins": 7}),
    )
    .unwrap_err();
    assert_eq!(bad_interval["stage"], "SchemaGuard");

    let enabled_patrol = call(
        &main_win,
        "set_self_hosted_patrol_policy",
        json!({"bindingId": hy2_bid, "enabled": true, "intervalMins": 60}),
    )
    .unwrap();
    assert_eq!(enabled_patrol["patrol_policy"]["enabled"], true);
    assert!(enabled_patrol["patrol_state"]["next_check_at"].is_string());

    let upgrade_plan = call(
        &main_win,
        "assess_self_hosted_upgrade",
        json!({"profileId": pid, "nodeTag": "My-HY2", "refreshAudit": false}),
    )
    .unwrap();
    assert_eq!(upgrade_plan["execution_supported"], false);
    assert_eq!(upgrade_plan["project_locked_version"], "1.14.9");
    assert_eq!(upgrade_plan["readiness"], "audit_required");
    assert!(!upgrade_plan["unverified_items"].as_array().unwrap().is_empty());

    // Unsupported protocol even when bound with SSH MUST be rejected offline on monitor & diagnose.
    call(
        &main_win,
        "mark_self_hosted_node",
        json!({
            "profileId": pid,
            "nodeTag": "Other-HTTP",
            "ssh": {"user": "admin", "host": "198.51.100.31", "port": 22}
        }),
    )
    .unwrap();
    let unsup_mon = call(
        &main_win,
        "monitor_self_hosted_node",
        json!({"profileId": pid, "nodeTag": "Other-HTTP"}),
    )
    .unwrap_err();
    assert_eq!(unsup_mon["stage"], "SchemaGuard");
    let unsup_diag = call(
        &main_win,
        "diagnose_self_hosted_llm",
        json!({"profileId": pid, "nodeTag": "Other-HTTP"}),
    )
    .unwrap_err();
    assert_eq!(unsup_diag["stage"], "SchemaGuard");
    call(
        &main_win,
        "unbind_self_hosted_node",
        json!({"profileId": pid, "nodeTag": "Other-HTTP"}),
    )
    .unwrap();

    call(
        &main_win,
        "unbind_self_hosted_node",
        json!({"profileId": pid, "nodeTag": "My-HY2"}),
    )
    .unwrap();
    let after = call(&main_win, "list_self_hosted_nodes", json!({"profileId": pid})).unwrap();
    assert_eq!(after.as_array().unwrap().len(), 0);
}
