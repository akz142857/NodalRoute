#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use core_model::{
    AppSettings, CompilationOutput, ConnectionsSnapshot, DoctorReport, KernelSource,
    KernelVersionRecord, LogEntry, NetworkServiceProxy, OverrideLayer, ProfileMeta,
    ProxiesSnapshot, RecoveryReport, RoutingMode, RuleLabInput, RuleLabTrace, RuleSetStatus,
    RuntimeSnapshot,
};
use orchestrator::{DiagnosticBundle, Orchestrator};
use serde::Serialize;
use tauri::{
    AppHandle, Emitter, Manager, State,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tun_provider::TunComponentStatus;

struct AppState {
    orch: Orchestrator,
}

#[derive(Debug, Clone, Serialize)]
struct ApiError {
    stage: String,
    message: String,
    detail: Option<String>,
    rolled_back: bool,
}

impl From<core_model::RouteError> for ApiError {
    fn from(e: core_model::RouteError) -> Self {
        Self {
            stage: format!("{:?}", e.stage),
            message: e.message,
            detail: e.detail,
            rolled_back: e.rolled_back,
        }
    }
}

type CmdResult<T> = Result<T, ApiError>;

#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    Ok(state.orch.get_snapshot().await)
}

#[tauri::command]
async fn list_profiles(state: State<'_, AppState>) -> CmdResult<Vec<ProfileMeta>> {
    Ok(state.orch.list_profiles().await)
}

#[tauri::command]
async fn import_profile_text(
    state: State<'_, AppState>,
    name: String,
    raw_content: String,
) -> CmdResult<ProfileMeta> {
    state
        .orch
        .import_profile_text(name, raw_content, None)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn import_profile_url(
    state: State<'_, AppState>,
    name: String,
    url: String,
    use_local_proxy: bool,
) -> CmdResult<ProfileMeta> {
    state
        .orch
        .import_profile_url(name, url, use_local_proxy)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn refresh_subscription(
    state: State<'_, AppState>,
    profile_id: String,
    use_local_proxy: bool,
) -> CmdResult<CompilationOutput> {
    state
        .orch
        .refresh_subscription(&profile_id, use_local_proxy)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn list_overrides(state: State<'_, AppState>) -> CmdResult<Vec<OverrideLayer>> {
    Ok(state.orch.list_overrides().await)
}

#[tauri::command]
async fn save_override(
    state: State<'_, AppState>,
    layer: OverrideLayer,
) -> CmdResult<Vec<OverrideLayer>> {
    state.orch.save_override(layer).await.map_err(Into::into)
}

#[tauri::command]
async fn delete_override(state: State<'_, AppState>, id: String) -> CmdResult<Vec<OverrideLayer>> {
    state.orch.delete_override(&id).await.map_err(Into::into)
}

#[tauri::command]
async fn preview_compile(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<CompilationOutput> {
    state
        .orch
        .preview_compile(&profile_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn get_profile_raw(state: State<'_, AppState>, profile_id: String) -> CmdResult<String> {
    state
        .orch
        .get_profile_raw(&profile_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn save_profile_raw(
    state: State<'_, AppState>,
    profile_id: String,
    raw_content: String,
) -> CmdResult<ProfileMeta> {
    state
        .orch
        .save_profile_raw(&profile_id, raw_content)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn update_profile_info(
    state: State<'_, AppState>,
    profile_id: String,
    name: String,
    remote_url: Option<String>,
) -> CmdResult<ProfileMeta> {
    state
        .orch
        .update_profile_info(&profile_id, name, remote_url)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn delete_profile(state: State<'_, AppState>, profile_id: String) -> CmdResult<()> {
    state
        .orch
        .delete_profile(&profile_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn list_kernels(state: State<'_, AppState>) -> CmdResult<Vec<KernelVersionRecord>> {
    Ok(state.orch.list_kernels().await)
}

#[tauri::command]
async fn register_kernel(
    state: State<'_, AppState>,
    name: String,
    path: String,
    source: KernelSource,
) -> CmdResult<KernelVersionRecord> {
    state
        .orch
        .register_kernel(name, path, source)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn switch_kernel(state: State<'_, AppState>, kernel_id: String) -> CmdResult<()> {
    state
        .orch
        .switch_kernel(&kernel_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn rollback_kernel(state: State<'_, AppState>) -> CmdResult<String> {
    state.orch.rollback_kernel().await.map_err(Into::into)
}

#[tauri::command]
async fn start_profile(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .start_or_reload_profile(&profile_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn stop_kernel(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state.orch.stop_kernel().await.map_err(Into::into)
}

#[tauri::command]
async fn enable_system_proxy(
    state: State<'_, AppState>,
    services: Vec<String>,
) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .enable_system_proxy(services)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn disable_system_proxy(
    state: State<'_, AppState>,
) -> CmdResult<(RuntimeSnapshot, RecoveryReport)> {
    state.orch.disable_system_proxy().await.map_err(Into::into)
}

#[tauri::command]
async fn panic_reset(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state.orch.panic_reset().await.map_err(Into::into)
}

#[tauri::command]
async fn list_network_services(state: State<'_, AppState>) -> CmdResult<Vec<NetworkServiceProxy>> {
    state.orch.list_network_services().await.map_err(Into::into)
}

#[tauri::command]
async fn tun_status(state: State<'_, AppState>) -> CmdResult<TunComponentStatus> {
    Ok(state.orch.tun_status().await)
}

#[tauri::command]
async fn enable_tun(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state.orch.enable_tun().await.map_err(Into::into)
}

#[tauri::command]
async fn disable_tun(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state.orch.disable_tun().await.map_err(Into::into)
}

#[tauri::command]
async fn uninstall_tun(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state.orch.uninstall_tun().await.map_err(Into::into)
}

#[tauri::command]
async fn get_proxies(state: State<'_, AppState>) -> CmdResult<ProxiesSnapshot> {
    state.orch.get_proxies().await.map_err(Into::into)
}

#[tauri::command]
async fn select_proxy(state: State<'_, AppState>, group: String, node: String) -> CmdResult<()> {
    state
        .orch
        .select_proxy(&group, &node)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn test_proxy_delay(state: State<'_, AppState>, name: String) -> CmdResult<u64> {
    state.orch.test_proxy_delay(&name).await.map_err(Into::into)
}

#[tauri::command]
async fn get_connections(state: State<'_, AppState>) -> CmdResult<ConnectionsSnapshot> {
    state.orch.get_connections().await.map_err(Into::into)
}

#[tauri::command]
async fn close_connection(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.orch.close_connection(&id).await.map_err(Into::into)
}

#[tauri::command]
async fn set_routing_mode(
    state: State<'_, AppState>,
    mode: RoutingMode,
) -> CmdResult<RuntimeSnapshot> {
    state.orch.set_routing_mode(mode).await.map_err(Into::into)
}

#[tauri::command]
async fn get_recent_logs(state: State<'_, AppState>) -> CmdResult<Vec<LogEntry>> {
    Ok(state.orch.get_recent_logs().await)
}

#[tauri::command]
async fn inspect_rule_sets(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<Vec<RuleSetStatus>> {
    state
        .orch
        .inspect_rule_sets(&profile_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn simulate_rule_lab(
    state: State<'_, AppState>,
    profile_id: String,
    input: RuleLabInput,
) -> CmdResult<RuleLabTrace> {
    state
        .orch
        .simulate_rule_lab(&profile_id, input)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn run_doctor(state: State<'_, AppState>) -> CmdResult<DoctorReport> {
    state.orch.run_doctor().await.map_err(Into::into)
}

#[tauri::command]
async fn export_redacted_diagnostics(state: State<'_, AppState>) -> CmdResult<DiagnosticBundle> {
    state
        .orch
        .export_redacted_diagnostics()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn get_settings(state: State<'_, AppState>) -> CmdResult<AppSettings> {
    Ok(state.orch.get_settings().await)
}

#[tauri::command]
async fn update_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
) -> CmdResult<AppSettings> {
    state
        .orch
        .update_settings(settings)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn import_clash_party_dir(
    state: State<'_, AppState>,
    dir_path: String,
) -> CmdResult<(usize, usize)> {
    state
        .orch
        .import_clash_party_dir(&dir_path)
        .await
        .map_err(Into::into)
}

fn setup_tray(app: &AppHandle, orch: Orchestrator) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "打开 NodalRoute 控制台", true, None::<&str>)?;
    let mode_rule = MenuItem::with_id(app, "mode_rule", "模式: 规则分流 (Rule)", true, None::<&str>)?;
    let mode_global = MenuItem::with_id(app, "mode_global", "模式: 全局代理 (Global)", true, None::<&str>)?;
    let mode_direct = MenuItem::with_id(app, "mode_direct", "模式: 全局直连 (Direct)", true, None::<&str>)?;
    let sysproxy_on = MenuItem::with_id(app, "proxy_on", "开启系统代理", true, None::<&str>)?;
    let sysproxy_off = MenuItem::with_id(app, "proxy_off", "关闭系统代理并恢复", true, None::<&str>)?;
    let panic_item = MenuItem::with_id(app, "panic", "Panic Reset（强制还原网络）", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "安全退出 NodalRoute", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &show_item,
            &PredefinedMenuItem::separator(app)?,
            &mode_rule,
            &mode_global,
            &mode_direct,
            &PredefinedMenuItem::separator(app)?,
            &sysproxy_on,
            &sysproxy_off,
            &panic_item,
            &PredefinedMenuItem::separator(app)?,
            &quit_item,
        ],
    )?;

    let icon = build_tray_icon();

    TrayIconBuilder::with_id("nodalroute-tray")
        .icon(icon)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if let Some(win) = tray.app_handle().get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            }
        })
        .on_menu_event(move |app_handle, event| {
            let o = orch.clone();
            let handle = app_handle.clone();
            match event.id().as_ref() {
                "show" => {
                    if let Some(win) = handle.get_webview_window("main") {
                        let _ = win.show();
                        let _ = win.set_focus();
                    }
                }
                "mode_rule" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.set_routing_mode(RoutingMode::Rule).await;
                    });
                }
                "mode_global" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.set_routing_mode(RoutingMode::Global).await;
                    });
                }
                "mode_direct" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.set_routing_mode(RoutingMode::Direct).await;
                    });
                }
                "proxy_on" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.enable_system_proxy(Vec::new()).await;
                    });
                }
                "proxy_off" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.disable_system_proxy().await;
                    });
                }
                "panic" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.panic_reset().await;
                    });
                }
                "quit" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.stop_kernel().await;
                        handle.exit(0);
                    });
                }
                _ => {}
            }
        })
        .build(app)?;

    Ok(())
}

fn build_tray_icon() -> tauri::image::Image<'static> {
    let size = 18u32;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    let c = size as f32 / 2.0;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 + 0.5 - c;
            let dy = y as f32 + 0.5 - c;
            let d = (dx * dx + dy * dy).sqrt();
            if (3.5..=7.8).contains(&d) {
                rgba.extend_from_slice(&[16, 185, 129, 255]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    tauri::image::Image::new_owned(rgba, size, size)
}

fn main() {
    let orch = Orchestrator::open().expect("Failed initializing NodalRoute orchestrator");
    let orch_setup = orch.clone();
    let orch_exit = orch.clone();

    let app = tauri::Builder::default()
        .manage(AppState { orch })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            list_profiles,
            import_profile_text,
            import_profile_url,
            refresh_subscription,
            list_overrides,
            save_override,
            delete_override,
            preview_compile,
            get_profile_raw,
            save_profile_raw,
            update_profile_info,
            delete_profile,
            list_kernels,
            register_kernel,
            switch_kernel,
            rollback_kernel,
            start_profile,
            stop_kernel,
            enable_system_proxy,
            disable_system_proxy,
            panic_reset,
            list_network_services,
            tun_status,
            enable_tun,
            disable_tun,
            uninstall_tun,
            get_proxies,
            select_proxy,
            test_proxy_delay,
            get_connections,
            close_connection,
            set_routing_mode,
            get_recent_logs,
            inspect_rule_sets,
            simulate_rule_lab,
            run_doctor,
            export_redacted_diagnostics,
            get_settings,
            update_settings,
            import_clash_party_dir,
        ])
        .setup(move |app| {
            let app_handle = app.handle().clone();
            let o1 = orch_setup.clone();
            setup_tray(&app_handle, orch_setup.clone())?;

            // Forward runtime snapshot events to frontend
            let mut rx = o1.subscribe_snapshots();
            let emit_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Ok(snap) = rx.recv().await {
                    let _ = emit_handle.emit("nodalroute://snapshot", snap);
                }
            });

            // Forward real-time sing-box WebSocket telemetry (/traffic & /logs) to frontend
            let mut tel_rx = o1.subscribe_telemetry();
            let tel_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Ok(evt) = tel_rx.recv().await {
                    let _ = tel_handle.emit("nodalroute://telemetry", evt);
                }
            });

            // Startup self-healing & SCDynamicStore network change listener
            let o_init = o1.clone();
            tauri::async_runtime::spawn(async move {
                let _ = o_init.initialize_and_reconcile().await;
            });

            let (net_tx, mut net_rx) = tokio::sync::mpsc::unbounded_channel();
            macos_net::watcher::spawn_network_watcher(net_tx);
            let o_net = o1;
            tauri::async_runtime::spawn(async move {
                while let Some(evt) = net_rx.recv().await {
                    o_net.handle_network_change(evt).await;
                }
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Failed building NodalRoute Tauri application");

    app.run(move |_app_handle, event| {
        if let tauri::RunEvent::ExitRequested { .. } = event {
            let o = orch_exit.clone();
            tauri::async_runtime::block_on(async move {
                let _ = o.stop_kernel().await;
            });
        }
    });
}
