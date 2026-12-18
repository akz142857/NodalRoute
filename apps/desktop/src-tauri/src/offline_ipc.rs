//! Exercise the desktop command boundary with a temporary vault and no listeners.
use super::*;
use serde_json::{Value, json};
use tauri::{
    ipc::{CallbackFn, InvokeBody},
    test,
    webview::InvokeRequest,
};

fn desktop(dir: &tempfile::TempDir) -> impl Fn(&str, Value) -> Result<Value, Value> {
    let paths = orchestrator::vault::VaultPaths::from_root(dir.path().into()).unwrap();
    let app = test::mock_builder()
        .manage(AppState {
            orch: Orchestrator::open_with_paths(paths).unwrap(),
            tray_reg: Arc::default(),
            app_icons: Arc::default(),
        })
        .invoke_handler(tauri::generate_handler![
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
        ])
        .build(test::mock_context(test::noop_assets()))
        .unwrap();
    let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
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
    let snap = invoke("get_traffic_stats", json!({"range":"today"})).unwrap();
    assert_eq!(snap["range"], "today");
    assert_eq!(snap["lifetime"]["upload"], 0);
    assert_eq!(snap["daily_30d"].as_array().unwrap().len(), 30);
    let cleared = invoke("reset_traffic_stats", json!({"range":"all"})).unwrap();
    assert_eq!(cleared["range"], "all");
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
            {"type": "selector", "tag": "Proxy", "outbounds": ["My-HY2"]},
            {
                "type": "hysteria2",
                "tag": "My-HY2",
                "server": "198.51.100.30",
                "server_port": 443,
                "password": "fixture-only-password",
                "tls": {"enabled": true, "server_name": "cdn.example.com", "insecure": true}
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

    // Non-main window MUST be rejected on every self-hosted command.
    let tray_err = call(&tray_win, "list_self_hosted_nodes", json!({"profileId": pid})).unwrap_err();
    assert_eq!(tray_err["stage"], "SchemaGuard");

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

    call(
        &main_win,
        "unbind_self_hosted_node",
        json!({"profileId": pid, "nodeTag": "My-HY2"}),
    )
    .unwrap();
    let after = call(&main_win, "list_self_hosted_nodes", json!({"profileId": pid})).unwrap();
    assert_eq!(after.as_array().unwrap().len(), 0);
}
