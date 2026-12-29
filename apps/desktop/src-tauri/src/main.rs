#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app_icons;
#[cfg(target_os = "macos")]
mod instance;
mod managed_rules;
#[cfg(test)]
mod offline_ipc;
mod self_hosted;
#[cfg(target_os = "macos")]
mod titlebar;
mod tray;
mod updates;
#[cfg(target_os = "macos")]
mod wake;
#[cfg(target_os = "macos")]
mod recovery;

use std::sync::Arc;

use core_model::{
    AiReadinessReport, AiServiceDetailReport, AppRouteAction, AppSettings, AutoGuardConfig,
    ChainProxyRule, CloudflareDiagnosticsReport, CompilationOutput, ConnectionsSnapshot,
    ConnectivityMatrixReport, DnsCompareReport, EvalHistorySnapshot, EvalStateSnapshot,
    ExitSummaryReport, FirewallStatus, IntelApiKeysStatus, IpIntelReport, KernelSource,
    KernelUpdateInfo, KernelVersionRecord, LanRadarReport, LeakDiagnosticsReport,
    LocalNetworkSnapshot, LogEntry, NetworkCommandResult, NetworkInitPreset, NetworkServiceProxy,
    NetworkToolchainReport, OverrideLayer, OverrideScope, ProfileMeta, ProxiesSnapshot,
    RdapLookupReport, RecoveryReport, RoutingMode, RuleLabInput, RuleLabLiveProbe, RuleSetStatus,
    RuntimeSnapshot, ScoringPolicyDocument, ScoringProfileMode, ServiceRouteAction,
    ServiceRouteApplyResult, ServiceRouteCandidatesPage, ServiceRouteId, ServiceRoutePreview,
    ServiceRouteRecoveryAction, ServiceRouteVerification, ServiceRoutesStatus,
    ServiceStatusBoardReport, SocketsSnapshot, SpeedTestResult, StealthAuditReport,
    TailscalePingResult, TailscaleStatusReport, TlsInspectReport, TracerouteReport,
    TrafficAppDetailSnapshot, TrafficAppTarget, TrafficRange, TrafficStatsSnapshot,
};
use orchestrator::exit_protection::{Policy as ExitPolicy, Service as ExitService, Status as ExitStatus};
use orchestrator::{DiagnosticBundle, LocalOverviewBundle, Orchestrator};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tun_provider::TunComponentStatus;

struct AppState {
    orch: Orchestrator,
    tray_reg: Arc<tray::TrayMenuRegistry>,
    app_icons: Arc<app_icons::AppIconCache>,
}

#[derive(Debug, Clone, Serialize)]
struct ApiError {
    stage: String,
    message: String,
    detail: Option<String>,
    rolled_back: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
}

impl From<core_model::RouteError> for ApiError {
    fn from(e: core_model::RouteError) -> Self {
        Self {
            stage: format!("{:?}", e.stage),
            message: e.message,
            detail: e.detail,
            rolled_back: e.rolled_back,
            code: e.code,
        }
    }
}

type CmdResult<T> = Result<T, ApiError>;

/// Commands the tray popover may call. Every command is available to `main`;
/// any other webview label is denied. Keep in sync with `TrayPopover.tsx` and
/// the parts of `evalStore.ts` it uses.
const TRAY_COMMANDS: &[&str] = &[
    "get_snapshot",
    "list_profiles",
    "get_settings",
    "get_eval_state",
    "probe_ai_readiness",
    "start_profile",
    "stop_kernel",
    "set_routing_mode",
    "enable_system_proxy",
    "disable_system_proxy",
    "enable_tun",
    "disable_tun",
    "copy_proxy_env_vars",
    "open_data_dir",
    "show_main_window",
    "hide_tray_popover",
];

/// Central IPC authorization (I64). Previously only a handful of commands checked
/// the caller's label, so the popover could reach process kills, kernel
/// registration and TUN uninstall.
fn may_invoke(window: &str, command: &str) -> bool {
    window == "main" || (window == tray::TRAY_POPOVER_LABEL && TRAY_COMMANDS.contains(&command))
}

fn guarded<R: tauri::Runtime>(
    handler: impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static,
) -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
    move |invoke| {
        if !may_invoke(invoke.message.webview_ref().label(), invoke.message.command()) {
            invoke.resolver.reject(ApiError {
                stage: "Permission".into(),
                message: "This window cannot use this command".into(),
                detail: None,
                rolled_back: false,
                code: None,
            });
            return true;
        }
        handler(invoke)
    }
}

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
async fn preview_import(
    state: State<'_, AppState>,
    input: String,
    via: bool,
    fetch: bool,
) -> CmdResult<orchestrator::imports::Preview> {
    state
        .orch
        .preview_import(input, via, fetch)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn save_import(
    state: State<'_, AppState>,
    token: String,
    name: String,
    local: bool,
    accept_skip: bool,
) -> CmdResult<ProfileMeta> {
    state
        .orch
        .save_import(&token, name, local, accept_skip)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn discard_import(state: State<'_, AppState>, token: String) -> CmdResult<()> {
    state.orch.discard_import(&token).await;
    Ok(())
}

#[tauri::command]
async fn copy_subscription_url(state: State<'_, AppState>, profile_id: String) -> CmdResult<()> {
    state
        .orch
        .copy_subscription_url(profile_id, tray::copy_text_to_clipboard)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn refresh_subscription(
    state: State<'_, AppState>,
    profile_id: String,
    confirmation: Option<String>,
) -> CmdResult<usize> {
    state
        .orch
        .refresh_saved(&profile_id, confirmation)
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
async fn reorder_overrides(state: State<'_, AppState>, ids: Vec<String>) -> CmdResult<()> {
    state.orch.reorder_overrides(ids).await.map_err(Into::into)
}

#[tauri::command]
async fn delete_override(state: State<'_, AppState>, id: String) -> CmdResult<Vec<OverrideLayer>> {
    state.orch.delete_override(&id).await.map_err(Into::into)
}

#[tauri::command]
async fn import_override_url(
    state: State<'_, AppState>,
    name: String,
    url: String,
    scope: OverrideScope,
    profile_id: Option<String>,
    use_local_proxy: bool,
) -> CmdResult<OverrideLayer> {
    state
        .orch
        .import_override_url(name, url, scope, profile_id, use_local_proxy)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn refresh_override(
    state: State<'_, AppState>,
    id: String,
    use_local_proxy: bool,
) -> CmdResult<OverrideLayer> {
    state
        .orch
        .refresh_override(&id, use_local_proxy)
        .await
        .map_err(Into::into)
}

#[derive(Serialize)]
struct CompilationPreview {
    #[serde(flatten)]
    output: CompilationOutput,
    requires_certificate_probe: bool,
}

#[tauri::command]
async fn preview_compile(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<CompilationPreview> {
    let output = state.orch.preview_compile(&profile_id).await?;
    Ok(CompilationPreview {
        requires_certificate_probe: orchestrator::pinning::required(&output.compiled_json),
        output,
    })
}

#[tauri::command]
async fn get_profile_raw(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<orchestrator::ProfileSource> {
    state
        .orch
        .profile_source(&profile_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn save_profile_raw(
    state: State<'_, AppState>,
    profile_id: String,
    raw_content: String,
    expected_version: String,
) -> CmdResult<ProfileMeta> {
    state
        .orch
        .save_profile_raw(&profile_id, raw_content, &expected_version)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn update_profile_info(
    state: State<'_, AppState>,
    profile_id: String,
    name: String,
    remote_url: Option<String>,
    interval_secs: Option<u64>,
    via: Option<bool>,
) -> CmdResult<ProfileMeta> {
    state
        .orch
        .edit_subscription(&profile_id, name, remote_url, Some((interval_secs, via)))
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
    _source: Option<KernelSource>,
) -> CmdResult<KernelVersionRecord> {
    // Server-side enforcement: user-supplied paths over IPC are always CustomBinary.
    state
        .orch
        .register_kernel(name, path, KernelSource::CustomBinary)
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
async fn delete_kernel(
    state: State<'_, AppState>,
    kernel_id: String,
) -> CmdResult<Vec<KernelVersionRecord>> {
    state
        .orch
        .delete_kernel(&kernel_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn check_kernel_update(state: State<'_, AppState>) -> CmdResult<KernelUpdateInfo> {
    state
        .orch
        .check_kernel_update()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn download_latest_kernel(
    state: State<'_, AppState>,
    use_local_proxy: bool,
) -> CmdResult<KernelVersionRecord> {
    state
        .orch
        .download_latest_kernel(use_local_proxy)
        .await
        .map_err(Into::into)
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
async fn restart_kernel(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state.orch.restart_kernel().await.map_err(Into::into)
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
async fn abandon_system_proxy_conflict(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .abandon_system_proxy_conflict()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn panic_reset(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    let result = state.orch.panic_reset().await.map_err(Into::into);
    #[cfg(target_os = "macos")]
    recovery::sync();
    result
}

#[tauri::command]
async fn list_network_services(state: State<'_, AppState>) -> CmdResult<Vec<NetworkServiceProxy>> {
    state.orch.list_network_services().await.map_err(Into::into)
}

#[tauri::command]
fn kill_switch_session() -> bool {
    #[cfg(target_os = "macos")]
    { tun_provider::kill_switch::installed() }
    #[cfg(not(target_os = "macos"))]
    { false }
}

#[tauri::command]
async fn protection_status(state: State<'_, AppState>) -> CmdResult<serde_json::Value> {
    #[cfg(target_os = "macos")]
    { Ok(serde_json::json!(state.orch.protection_status().await)) }
    #[cfg(not(target_os = "macos"))]
    { let _ = state; Ok(serde_json::Value::Null) }
}

#[tauri::command]
async fn protection_preview(state: State<'_, AppState>, options: tun_provider::protection::Options) -> CmdResult<serde_json::Value> {
    #[cfg(target_os = "macos")]
    { Ok(serde_json::json!(state.orch.protection_preview(options).await?)) }
    #[cfg(not(target_os = "macos"))]
    { let _ = (state, options); Ok(serde_json::Value::Null) }
}

#[tauri::command]
async fn kill_switch(
    window: tauri::WebviewWindow, state: State<'_, AppState>, action: String,
    options: Option<tun_provider::protection::Options>, stamp: Option<String>,
) -> CmdResult<()> {
    #[cfg(target_os = "macos")]
    if window.label() == "main" {
        let result = state.orch.change_protection(action, options, stamp).await.map_err(Into::into);
        recovery::sync();
        return result;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (window, state, action, options, stamp);
    Err(core_model::RouteError::new(core_model::FailureStage::TunStart, "Kill Switch requires the macOS main window").into())
}

#[tauri::command]
async fn tun_status(state: State<'_, AppState>) -> CmdResult<TunComponentStatus> {
    Ok(state.orch.tun_status().await)
}

#[tauri::command]
async fn enable_tun(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    allow_unverified: Option<bool>,
) -> CmdResult<RuntimeSnapshot> {
    let confirmed = window.label() == "main" && allow_unverified == Some(true);
    state
        .orch
        .enable_tun_after_confirmation(confirmed)
        .await
        .map_err(|error| {
            let error = ApiError::from(error);
            if window.label() == tray::TRAY_POPOVER_LABEL && error.message.contains("Tailscale") {
                tray::show_main_window(window.app_handle(), None);
                let _ = window.emit_to("main", "nodalroute://tun-start-error", &error);
            }
            error
        })
}

#[tauri::command]
async fn disable_tun(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state.orch.disable_tun().await.map_err(Into::into)
}

#[tauri::command]
async fn reload_tun(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state.orch.reload_tun().await.map_err(Into::into)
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
async fn overview_selection(
    state: State<'_, AppState>,
) -> CmdResult<Option<Vec<core_model::probe::LinkStep>>> {
    Ok(state.orch.overview_selection().await)
}

#[tauri::command]
async fn probe_target_path(
    state: State<'_, AppState>,
    target: core_model::probe::PathTarget,
) -> CmdResult<core_model::probe::TargetPath> {
    state
        .orch
        .probe_target_path(target)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn select_proxy(
    state: State<'_, AppState>,
    controller_id: String,
    group: String,
    node: String,
) -> CmdResult<()> {
    // The snapshot worker serializes tray updates, including this selection.
    state
        .orch
        .select_proxy_for_controller(&controller_id, &group, &node)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn test_proxy_delay(state: State<'_, AppState>, name: String) -> CmdResult<u64> {
    state.orch.test_proxy_delay(&name).await.map_err(Into::into)
}

#[tauri::command]
async fn test_proxies_batch(
    state: State<'_, AppState>,
    names: Vec<String>,
) -> CmdResult<std::collections::HashMap<String, Option<u64>>> {
    state
        .orch
        .test_proxies_batch(names)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn get_connection_count(state: State<'_, AppState>) -> CmdResult<usize> {
    state.orch.get_connection_count().await.map_err(Into::into)
}

#[tauri::command]
async fn get_traffic_stats(
    state: State<'_, AppState>,
    range: Option<TrafficRange>,
) -> CmdResult<TrafficStatsSnapshot> {
    Ok(state
        .orch
        .get_traffic_stats(range.unwrap_or_default())
        .await)
}

#[tauri::command]
async fn get_traffic_app_detail(
    state: State<'_, AppState>,
    target: TrafficAppTarget,
    range: Option<TrafficRange>,
    refresh: Option<bool>,
    include_connections: Option<bool>,
    controller_id: Option<String>,
) -> CmdResult<TrafficAppDetailSnapshot> {
    if let Err(msg) = target.validate() {
        return Err(core_model::RouteError::new(core_model::FailureStage::SchemaGuard, msg).into());
    }
    state
        .orch
        .get_traffic_app_detail(
            target,
            range.unwrap_or_default(),
            refresh.unwrap_or(false),
            include_connections.unwrap_or(false),
            controller_id.as_deref(),
        )
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn reset_traffic_stats(
    state: State<'_, AppState>,
    range: Option<TrafficRange>,
) -> CmdResult<TrafficStatsSnapshot> {
    state
        .orch
        .reset_traffic_stats(range.unwrap_or_default())
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn get_app_icons(
    state: State<'_, AppState>,
    apps: Vec<String>,
    size: Option<u32>,
) -> CmdResult<std::collections::HashMap<String, String>> {
    let bounded: Vec<String> = apps
        .into_iter()
        .filter(|a| !a.is_empty() && a.len() <= 256 && !a.chars().any(char::is_control))
        .take(64)
        .collect();
    let trusted_bundles = state.orch.traffic_bundle_paths(&bounded);
    Ok(state
        .app_icons
        .resolve_batch(bounded, trusted_bundles, size)
        .await)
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
async fn close_all_connections(state: State<'_, AppState>) -> CmdResult<()> {
    state.orch.close_all_connections().await.map_err(Into::into)
}

#[tauri::command]
async fn set_webdav_password(state: State<'_, AppState>, password: String) -> CmdResult<()> {
    state
        .orch
        .set_webdav_password(&password)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn upload_encrypted_backup(
    state: State<'_, AppState>,
    passphrase: String,
) -> CmdResult<()> {
    state
        .orch
        .upload_encrypted_backup(&passphrase)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn restore_encrypted_backup(
    state: State<'_, AppState>,
    passphrase: String,
) -> CmdResult<(usize, usize)> {
    state
        .orch
        .restore_encrypted_backup(&passphrase)
        .await
        .map_err(Into::into)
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
) -> CmdResult<orchestrator::diagnostics::PathReport> {
    state
        .orch
        .inspect_path(&profile_id, input)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn run_doctor(state: State<'_, AppState>) -> CmdResult<orchestrator::diagnostics::Diagnosis> {
    state.orch.doctor_with_plan().await.map_err(Into::into)
}

#[tauri::command]
async fn apply_doctor_repair(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.orch.apply_doctor_repair(id).await.map_err(Into::into)
}

#[tauri::command]
async fn check_embedded_support(
    state: State<'_, AppState>,
) -> CmdResult<orchestrator::diagnostics::EmbeddedCheck> {
    state
        .orch
        .check_embedded_support()
        .await
        .map_err(Into::into)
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
        .update_preferences(settings)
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

#[tauri::command]
async fn probe_exit_summary(state: State<'_, AppState>) -> CmdResult<ExitSummaryReport> {
    state.orch.probe_exit_summary().await.map_err(Into::into)
}

#[tauri::command]
async fn verify_rule_lab_live(
    state: State<'_, AppState>,
    target: String,
    port: Option<u16>,
) -> CmdResult<RuleLabLiveProbe> {
    state
        .orch
        .verify_rule_lab_live(target, port)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn probe_connectivity_matrix(
    state: State<'_, AppState>,
) -> CmdResult<ConnectivityMatrixReport> {
    state
        .orch
        .probe_connectivity_matrix()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn probe_cloudflare_diagnostics(
    state: State<'_, AppState>,
) -> CmdResult<CloudflareDiagnosticsReport> {
    state
        .orch
        .probe_cloudflare_diagnostics()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn run_cloudflare_speedtest(
    state: State<'_, AppState>,
    download_mb: u32,
    upload_mb: u32,
) -> CmdResult<SpeedTestResult> {
    state
        .orch
        .run_cloudflare_speedtest(download_mb, upload_mb)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn probe_ai_readiness<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
) -> CmdResult<AiReadinessReport> {
    let report = state.orch.probe_ai_readiness().await?;
    if window.label() == tray::TRAY_POPOVER_LABEL {
        Ok(report.redact_for_tray())
    } else {
        Ok(report)
    }
}

#[tauri::command]
async fn exit_protection(state: State<'_, AppState>) -> CmdResult<ExitStatus> {
    Ok(state.orch.exit_protection().await)
}

#[tauri::command]
async fn set_exit_protection(
    state: State<'_, AppState>,
    policy: ExitPolicy,
    revision: u64,
    reload: bool,
) -> CmdResult<ExitStatus> {
    Ok(state.orch.set_exit_protection(policy, revision, reload).await?)
}

#[tauri::command]
async fn allow_exit(
    state: State<'_, AppState>,
    route: u64,
    service: ExitService,
) -> CmdResult<ExitStatus> {
    Ok(state.orch.allow_exit(route, service).await?)
}

#[tauri::command]
async fn revoke_exit(state: State<'_, AppState>) -> CmdResult<ExitStatus> {
    Ok(state.orch.revoke_exit().await?)
}

fn require_service_window<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) -> CmdResult<()> {
    if window.label() != "main" {
        return Err(ApiError {
            stage: "Permission".into(),
            message: "This window cannot use this command".into(),
            detail: None,
            rolled_back: false,
            code: None,
        });
    }
    Ok(())
}

#[tauri::command]
async fn service_routes_status<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
    service: Option<ServiceRouteId>,
) -> CmdResult<ServiceRoutesStatus> {
    require_service_window(&window)?;
    state
        .orch
        .service_routes_status(service)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn service_route_candidates<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
    service: ServiceRouteId,
    profile_id: Option<String>,
    query: Option<String>,
    cursor: Option<usize>,
    limit: Option<usize>,
) -> CmdResult<ServiceRouteCandidatesPage> {
    require_service_window(&window)?;
    state
        .orch
        .service_route_candidates(service, profile_id, query, cursor, limit)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn preview_service_route<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
    service: ServiceRouteId,
    action: ServiceRouteAction,
) -> CmdResult<ServiceRoutePreview> {
    require_service_window(&window)?;
    state
        .orch
        .preview_service_route(service, action)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn apply_service_route<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
    token: String,
    op_id: String,
    confirm_reload: bool,
) -> CmdResult<ServiceRouteApplyResult> {
    require_service_window(&window)?;
    state
        .orch
        .apply_service_route(token, op_id, confirm_reload)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn verify_service_route<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
    service: ServiceRouteId,
) -> CmdResult<ServiceRouteVerification> {
    require_service_window(&window)?;
    state
        .orch
        .verify_service_route(service)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn recover_service_route<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
    action: ServiceRouteRecoveryAction,
    expected_revision: u64,
) -> CmdResult<ServiceRoutesStatus> {
    require_service_window(&window)?;
    state
        .orch
        .recover_service_route(action, expected_revision)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn get_eval_state<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
    state: State<'_, AppState>,
) -> CmdResult<Arc<EvalStateSnapshot>> {
    let snapshot = state.orch.latest_eval_state();
    if window.label() == tray::TRAY_POPOVER_LABEL {
        Ok(Arc::new(snapshot.redact_for_tray()))
    } else {
        Ok(snapshot)
    }
}

#[tauri::command]
async fn set_eval_interval(
    state: State<'_, AppState>,
    interval_mins: u32,
) -> CmdResult<EvalStateSnapshot> {
    state
        .orch
        .set_eval_interval(interval_mins)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn get_scoring_policy(state: State<'_, AppState>) -> CmdResult<ScoringPolicyDocument> {
    Ok(state.orch.get_scoring_policy().await)
}

#[tauri::command]
async fn update_scoring_policy_json(
    state: State<'_, AppState>,
    raw_json: String,
) -> CmdResult<ScoringPolicyDocument> {
    state
        .orch
        .update_scoring_policy_json(raw_json)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn update_scoring_policy_from_url(
    state: State<'_, AppState>,
    url: String,
    use_local_proxy: bool,
) -> CmdResult<ScoringPolicyDocument> {
    state
        .orch
        .update_scoring_policy_from_url(url, use_local_proxy)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn reset_scoring_policy(state: State<'_, AppState>) -> CmdResult<ScoringPolicyDocument> {
    state
        .orch
        .reset_scoring_policy()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn set_scoring_profile_mode(
    state: State<'_, AppState>,
    mode: ScoringProfileMode,
) -> CmdResult<EvalStateSnapshot> {
    state
        .orch
        .set_scoring_profile_mode(mode)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn set_ai_guard_config(
    state: State<'_, AppState>,
    guard: AutoGuardConfig,
) -> CmdResult<EvalStateSnapshot> {
    state
        .orch
        .set_ai_guard_config(guard)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn get_eval_history(state: State<'_, AppState>) -> CmdResult<Arc<EvalHistorySnapshot>> {
    Ok(state.orch.latest_eval_history().await)
}

#[tauri::command]
async fn clear_eval_history(state: State<'_, AppState>) -> CmdResult<EvalHistorySnapshot> {
    state
        .orch
        .clear_eval_history()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn probe_ai_service_detail(
    state: State<'_, AppState>,
    service_id: String,
    force: bool,
) -> CmdResult<AiServiceDetailReport> {
    state
        .orch
        .probe_ai_service_detail(service_id, force)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn switch_ai_group_to_best_node(
    state: State<'_, AppState>,
    expected: String,
) -> CmdResult<String> {
    state
        .orch
        .switch_ai_group_to_best_node(&expected)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn get_intel_api_keys_status(state: State<'_, AppState>) -> CmdResult<IntelApiKeysStatus> {
    Ok(state.orch.get_intel_api_keys_status().await)
}

#[tauri::command]
async fn set_intel_api_keys(
    state: State<'_, AppState>,
    ipapi_is_key: Option<String>,
    abuseipdb_key: Option<String>,
) -> CmdResult<IntelApiKeysStatus> {
    state
        .orch
        .set_intel_api_keys(ipapi_is_key, abuseipdb_key)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn chain_preview(state: State<'_, AppState>, profile: String) -> CmdResult<orchestrator::chain::Preview> {
    state.orch.chain_preview(&profile).await.map_err(Into::into)
}

#[tauri::command]
async fn change_chain(
    state: State<'_, AppState>,
    change: orchestrator::chain::Change,
) -> CmdResult<orchestrator::chain::Outcome> {
    state.orch.change_chain(change).await.map_err(Into::into)
}

#[tauri::command]
async fn apply_network_hardening(
    state: State<'_, AppState>,
    enable_dns_override: Option<bool>,
    enable_block_quic: Option<bool>,
    enable_tcp_fast_open: Option<bool>,
    disable_ipv6: Option<bool>,
    chain_rule: Option<ChainProxyRule>,
    auto_select_chain_landing: Option<bool>,
) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .apply_network_hardening(
            enable_dns_override,
            enable_block_quic,
            enable_tcp_fast_open,
            disable_ipv6,
            chain_rule,
            auto_select_chain_landing,
        )
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn set_interface_preferences(
    app: AppHandle,
    state: State<'_, AppState>,
    appearance: &str,
    english: bool,
) -> CmdResult<()> {
    let theme = match appearance {
        "light" => Some(tauri::Theme::Light),
        "dark" => Some(tauri::Theme::Dark),
        "system" => None,
        _ => {
            return Err(ApiError {
                stage: "Preferences".into(),
                message: "Unsupported appearance".into(),
                detail: None,
                code: None,
                rolled_back: false,
            });
        }
    };
    app.set_theme(theme);
    // A hidden WKWebView can retain the last forced color scheme. Send the
    // effective AppKit appearance to both views when restoring System.
    if theme.is_none()
        && let Some(current) = app.get_webview_window("main").and_then(|w| w.theme().ok())
    {
        let _ = app.emit("nodalroute://system-dark", current == tauri::Theme::Dark);
    }
    if state.tray_reg.set_english(english) {
        state.tray_reg.request_rebuild();
    }
    Ok(())
}

#[tauri::command]
async fn get_launch_at_login(state: State<'_, AppState>) -> CmdResult<bool> {
    let orch = state.orch.clone();
    tokio::task::spawn_blocking(move || orch.get_launch_at_login())
        .await
        .map_err(|e| ApiError {
            stage: "StorageIo".into(),
            message: e.to_string(),
            detail: None,
            rolled_back: false,
            code: None,
        })
}

#[tauri::command]
async fn set_launch_at_login(state: State<'_, AppState>, enabled: bool) -> CmdResult<bool> {
    state
        .tray_reg
        .set_login(&state.orch, Some(enabled))
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn set_ads_telemetry_shield(
    state: State<'_, AppState>,
    enabled: bool,
) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .set_ads_telemetry_shield(enabled)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn apply_ai_apps_proxy_preset(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .apply_ai_apps_proxy_preset()
        .await
        .map_err(Into::into)
}

async fn open_public_page(url: &'static str) -> Result<(), &'static str> {
    #[cfg(windows)]
    let opener =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("missing Windows folder")?)
            .join("explorer.exe");
    #[cfg(not(windows))]
    let opener = "/usr/bin/open";
    let status = tokio::process::Command::new(opener)
        .arg(url)
        .status()
        .await
        .map_err(|_| "open failed")?;
    status.success().then_some(()).ok_or("open failed")
}

#[tauri::command]
async fn open_service_status(window: tauri::WebviewWindow, id: String) -> Result<(), &'static str> {
    if window.label() != "main" {
        return Err("main window required");
    }
    let url = orchestrator::service_status_url(&id).ok_or("unknown service")?;
    open_public_page(url).await
}

#[tauri::command]
async fn probe_service_statuses(
    state: State<'_, AppState>,
    models_only: Option<bool>,
) -> CmdResult<ServiceStatusBoardReport> {
    state
        .orch
        .probe_service_statuses(models_only.unwrap_or(false))
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn check_browser(
    state: State<'_, AppState>,
    id: String,
    link: tauri::ipc::Channel<String>,
) -> CmdResult<orchestrator::BrowserReport> {
    state.orch.check_browser(id, move |url| link.send(url).is_ok()).await.map_err(Into::into)
}

#[tauri::command]
async fn cancel_browser_check(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.orch.cancel_browser_check(&id).await;
    Ok(())
}

#[tauri::command]
fn privacy_zone() -> &'static str {
    orchestrator::privacy_zone()
}

#[tauri::command]
async fn privacy_routes(state: State<'_, AppState>) -> CmdResult<orchestrator::PrivacyRoutes> {
    Ok(state.orch.privacy_routes().await)
}

#[tauri::command]
async fn probe_leaks(state: State<'_, AppState>) -> CmdResult<LeakDiagnosticsReport> {
    state.orch.probe_leaks().await.map_err(Into::into)
}

#[tauri::command]
async fn offline_ip_lookup(query: String) -> Result<Option<orchestrator::offline_ip::Estimate>, &'static str> {
    if query.len() > 64 { return Ok(None); }
    tokio::task::spawn_blocking(move || orchestrator::offline_ip::lookup(&query))
        .await.map_err(|_| "Offline IP lookup unavailable")
}

#[tauri::command]
async fn probe_ip_intel(
    state: State<'_, AppState>,
    query: Option<String>,
) -> CmdResult<IpIntelReport> {
    state.orch.probe_ip_intel(query).await.map_err(Into::into)
}

#[tauri::command]
async fn probe_rdap(state: State<'_, AppState>, query: String) -> CmdResult<RdapLookupReport> {
    state.orch.probe_rdap(query).await.map_err(Into::into)
}

#[tauri::command]
async fn get_local_overview_bundle(state: State<'_, AppState>) -> CmdResult<LocalOverviewBundle> {
    state
        .orch
        .get_local_overview_bundle()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn inspect_local_network(
    state: State<'_, AppState>,
    force: Option<bool>,
) -> CmdResult<LocalNetworkSnapshot> {
    state
        .orch
        .inspect_local_network(force.unwrap_or(false))
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn inspect_local_sockets(
    state: State<'_, AppState>,
    force: Option<bool>,
) -> CmdResult<SocketsSnapshot> {
    state
        .orch
        .inspect_local_sockets(force.unwrap_or(false))
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn inspect_port_conflict(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    request: String,
) -> CmdResult<orchestrator::port_conflict::Inspection> {
    if window.label() != "main" {
        return Err(core_model::RouteError::new(core_model::FailureStage::NetProbe, "Main window required").into());
    }
    state.orch.inspect_port_conflict(request).await.map_err(Into::into)
}

#[tauri::command]
async fn release_port_conflict(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    request: String,
    ticket: String,
    force: bool,
) -> CmdResult<orchestrator::port_conflict::Inspection> {
    if window.label() != "main" {
        return Err(core_model::RouteError::new(core_model::FailureStage::NetProbe, "Main window required").into());
    }
    state.orch.release_port_conflict(request, ticket, force).await.map_err(Into::into)
}

#[tauri::command]
async fn kill_local_process(state: State<'_, AppState>, pid: u32, name: String) -> CmdResult<()> {
    state.orch.kill_local_process(pid, &name).await.map_err(Into::into)
}

#[tauri::command]
async fn scan_lan_devices(state: State<'_, AppState>) -> CmdResult<LanRadarReport> {
    state.orch.scan_lan_devices().await.map_err(Into::into)
}

#[tauri::command]
async fn inspect_tailscale(
    state: State<'_, AppState>,
    force: Option<bool>,
) -> CmdResult<TailscaleStatusReport> {
    state
        .orch
        .inspect_tailscale(force.unwrap_or(false))
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn tailscale_ping_peer(
    state: State<'_, AppState>,
    target: String,
) -> CmdResult<TailscalePingResult> {
    state
        .orch
        .tailscale_ping_peer(target)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn tailscale_set_exit_node(
    state: State<'_, AppState>,
    exit_node: Option<String>,
) -> CmdResult<TailscaleStatusReport> {
    state
        .orch
        .tailscale_set_exit_node(exit_node)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn tailscale_set_connected(
    state: State<'_, AppState>,
    connect: bool,
) -> CmdResult<TailscaleStatusReport> {
    state
        .orch
        .tailscale_set_connected(connect)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn apply_tailscale_coexistence(
    state: State<'_, AppState>,
    magic_dns_suffix: Option<String>,
) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .apply_tailscale_coexistence(magic_dns_suffix)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn audit_local_stealth(
    state: State<'_, AppState>,
    force: Option<bool>,
) -> CmdResult<StealthAuditReport> {
    state
        .orch
        .audit_local_stealth(force.unwrap_or(false))
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn set_macos_stealth_firewall(
    state: State<'_, AppState>,
    enable_firewall: bool,
    enable_stealth: bool,
) -> CmdResult<FirewallStatus> {
    state
        .orch
        .set_macos_stealth_firewall(enable_firewall, enable_stealth)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn apply_public_wifi_shield(state: State<'_, AppState>) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .apply_public_wifi_shield()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn upsert_app_route_rule(
    state: State<'_, AppState>,
    process_name: String,
    action: AppRouteAction,
    note: Option<String>,
) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .upsert_app_route_rule(process_name, action, note)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn delete_app_route_rule(
    state: State<'_, AppState>,
    rule_id: String,
) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .delete_app_route_rule(rule_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn run_traceroute(
    state: State<'_, AppState>,
    target: String,
) -> CmdResult<TracerouteReport> {
    state.orch.run_traceroute(target).await.map_err(Into::into)
}

#[tauri::command]
async fn inspect_tls_cert(
    state: State<'_, AppState>,
    host: String,
    port: Option<u16>,
) -> CmdResult<TlsInspectReport> {
    state
        .orch
        .inspect_tls_cert(host, port)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn compare_dns_resolvers(
    state: State<'_, AppState>,
    domain: String,
) -> CmdResult<DnsCompareReport> {
    state
        .orch
        .compare_dns_resolvers(domain)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn inspect_network_toolchain(
    state: State<'_, AppState>,
) -> CmdResult<NetworkToolchainReport> {
    state
        .orch
        .inspect_network_toolchain()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn flush_system_dns_cache(state: State<'_, AppState>) -> CmdResult<NetworkCommandResult> {
    state
        .orch
        .flush_system_dns_cache()
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn apply_network_init_preset(
    state: State<'_, AppState>,
    preset: NetworkInitPreset,
) -> CmdResult<RuntimeSnapshot> {
    state
        .orch
        .apply_network_init_preset(preset)
        .await
        .map_err(Into::into)
}

#[tauri::command]
async fn show_main_window(app: AppHandle, tab: Option<String>) -> CmdResult<()> {
    tray::show_main_window(&app, tab.as_deref());
    Ok(())
}

#[tauri::command]
async fn hide_tray_popover(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    state.tray_reg.set_popover_visible(false);
    if let Some(pop) = app.get_webview_window(tray::TRAY_POPOVER_LABEL) {
        let _ = pop.hide();
    }
    Ok(())
}

#[tauri::command]
async fn copy_proxy_env_vars(state: State<'_, AppState>) -> CmdResult<String> {
    let port = state.orch.effective_mixed_port().await;
    let cmd = tray::build_proxy_env_export(port);
    let cmd_clone = cmd.clone();
    tokio::task::spawn_blocking(move || tray::copy_text_to_clipboard(&cmd_clone))
        .await
        .map_err(|e| ApiError {
            stage: "Clipboard".into(),
            message: e.to_string(),
            detail: None,
            rolled_back: false,
            code: None,
        })?
        .map_err(|msg| ApiError {
            stage: "Clipboard".into(),
            message: msg,
            detail: None,
            rolled_back: false,
            code: None,
        })?;
    Ok(cmd)
}

#[tauri::command]
async fn open_data_dir(state: State<'_, AppState>) -> CmdResult<()> {
    let dir = state.orch.data_dir().await;
    tokio::task::spawn_blocking(move || tray::open_directory_in_os(&dir))
        .await
        .map_err(|e| ApiError {
            stage: "OpenDir".into(),
            message: e.to_string(),
            detail: None,
            rolled_back: false,
            code: None,
        })?
        .map_err(|msg| ApiError {
            stage: "OpenDir".into(),
            message: msg,
            detail: None,
            rolled_back: false,
            code: None,
        })
}

#[cfg(target_os = "macos")]
pub(crate) fn sync_dock_icon(app: &AppHandle) {
    let theme = app.get_webview_window("main").and_then(|w| w.theme().ok());
    apply_dock_icon_for_theme(app, theme);
}

#[cfg(target_os = "macos")]
fn update_dock_icon(app: &AppHandle, event: &tauri::RunEvent) {
    // Tauri installs its development ICNS just before delivering Ready.
    let theme = match event {
        tauri::RunEvent::Ready => app.get_webview_window("main").and_then(|w| w.theme().ok()),
        tauri::RunEvent::WindowEvent {
            label,
            event: tauri::WindowEvent::ThemeChanged(theme),
            ..
        } if label == "main" => {
            let _ = app.emit("nodalroute://system-dark", *theme == tauri::Theme::Dark);
            Some(*theme)
        }
        _ => return,
    };
    apply_dock_icon_for_theme(app, theme);
}

#[cfg(target_os = "macos")]
fn apply_dock_icon_for_theme(app: &AppHandle, theme: Option<tauri::Theme>) {
    use objc2::{AllocAnyThread, MainThreadMarker};
    use objc2_app_kit::{NSApplication, NSImage};
    use objc2_foundation::NSData;

    // A packaged app on macOS 26+ should respect the user's separate icon style.
    if !tauri::is_dev()
        && objc2::available!(macos = 26.0)
        && app
            .path()
            .resource_dir()
            .is_ok_and(|dir| dir.join("Assets.car").is_file())
    {
        return;
    }

    let bytes: &[u8] = match theme {
        Some(tauri::Theme::Dark) => include_bytes!("../icons/route/icon-dark.png"),
        Some(tauri::Theme::Light) => include_bytes!("../icons/route/icon.png"),
        _ => return,
    };
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    if let Some(image) = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(bytes)) {
        let application = NSApplication::sharedApplication(mtm);
        // SAFETY: AppKit receives a non-null NSImage on the main thread.
        unsafe { application.setApplicationIconImage(Some(&image)) };
    }
}

#[tauri::command]
async fn local_ai_access(
    window: tauri::WebviewWindow, state: State<'_, orchestrator::local_ai::Access>,
    action: String, item: String, checks: bool, proposals: bool,
) -> Result<serde_json::Value, &'static str> {
    if window.label() != "main" { return Err("forbidden"); }
    state.desktop(&action, &item, checks, proposals).await
}

fn main() {
    #[cfg(target_os = "macos")]
    if orchestrator::self_hosted::maintenance_helper(recovery::relaunch) { return; }
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("--mcp")) {
        if let Some(client) = args.next().and_then(|a| a.into_string().ok())
            && let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build()
        {
            rt.block_on(orchestrator::local_ai::stdio(client));
        }
        return;
    }
    #[cfg(target_os = "macos")]
    if recovery::helper() { return; }
    // A second Windows launch must not reconcile the first instance's live proxy ledger.
    #[cfg(windows)]
    let (_instance_lock, orch) = {
        let paths = orchestrator::vault::VaultPaths::resolve().expect("Cannot resolve user vault");
        let guard = std::fs::File::options()
            .create(true).truncate(false).read(true).write(true)
            .open(paths.root.join(".desktop.lock")).expect("Cannot open desktop lock");
        match guard.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return,
            Err(err) => panic!("Cannot lock desktop vault: {err}"),
        }
        (guard, Orchestrator::open_with_paths(paths).expect("Failed initializing NodalRoute orchestrator"))
    };
    #[cfg(target_os = "macos")]
    let (instance, orch) = {
        let paths = orchestrator::vault::VaultPaths::resolve().expect("Cannot resolve user vault");
        let Some(instance) = instance::acquire(&paths.root) else { return };
        (instance, Orchestrator::open_with_paths(paths).expect("Failed initializing NodalRoute orchestrator"))
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let orch = Orchestrator::open().expect("Failed initializing NodalRoute orchestrator");
    let tray_reg = Arc::new(tray::TrayMenuRegistry::default());
    let orch_setup = orch.clone();
    let tray_reg_setup = tray_reg.clone();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(AppState {
            orch,
            tray_reg,
            app_icons: Arc::new(app_icons::AppIconCache::default()),
        })
        .invoke_handler(guarded(tauri::generate_handler![
            local_ai_access,
            updates::app_update_status,
            updates::check_app_update,
            updates::download_app_update,
            updates::cancel_app_update,
            updates::install_app_update,
            updates::open_app_releases,
            get_snapshot,
            list_profiles,
            import_profile_text,
            preview_import,
            save_import,
            discard_import,
            copy_subscription_url,
            refresh_subscription,
            list_overrides,
            save_override,
            delete_override,
            reorder_overrides,
            import_override_url,
            refresh_override,
            preview_compile,
            get_profile_raw,
            save_profile_raw,
            update_profile_info,
            delete_profile,
            list_kernels,
            register_kernel,
            switch_kernel,
            rollback_kernel,
            delete_kernel,
            check_kernel_update,
            download_latest_kernel,
            start_profile,
            stop_kernel,
            restart_kernel,
            enable_system_proxy,
            disable_system_proxy,
            abandon_system_proxy_conflict,
            panic_reset,
            list_network_services,
            protection_status,
            protection_preview,
            kill_switch_session,
            kill_switch,
            tun_status,
            enable_tun,
            disable_tun,
            reload_tun,
            uninstall_tun,
            get_proxies,
            overview_selection,
            probe_target_path,
            select_proxy,
            test_proxy_delay,
            test_proxies_batch,
            get_connection_count,
            get_connections,
            get_traffic_stats,
            get_traffic_app_detail,
            reset_traffic_stats,
            get_app_icons,
            close_connection,
            close_all_connections,
            set_routing_mode,
            get_recent_logs,
            inspect_rule_sets,
            managed_rules::managed_rule_status,
            managed_rules::stage_managed_rule,
            managed_rules::apply_managed_rule,
            managed_rules::remove_managed_rule,
            self_hosted::list_self_hosted_nodes,
            self_hosted::get_self_hosted_node_status,
            self_hosted::connect_self_hosted_node,
            self_hosted::mark_self_hosted_node,
            self_hosted::forget_missing_self_hosted_node,
            self_hosted::unbind_self_hosted_node,
            self_hosted::audit_self_hosted_node,
            self_hosted::verify_self_hosted_cert_pin,
            self_hosted::apply_self_hosted_cert_pin,
            self_hosted::revoke_self_hosted_cert_pin,
            self_hosted::preview_self_hosted_hardening,
            self_hosted::apply_self_hosted_hardening,
            self_hosted::rollback_self_hosted_hardening,
            self_hosted::monitor_self_hosted_node,
            self_hosted::diagnose_self_hosted_llm,
            self_hosted::get_self_hosted_fleet_overview,
            self_hosted::set_self_hosted_patrol_policy,
            self_hosted::patrol_self_hosted_node,
            self_hosted::patrol_all_self_hosted_nodes,
            self_hosted::assess_self_hosted_upgrade,
            simulate_rule_lab,
            run_doctor,
            apply_doctor_repair,
            check_embedded_support,
            export_redacted_diagnostics,
            get_settings,
            update_settings,
            import_clash_party_dir,
            set_webdav_password,
            upload_encrypted_backup,
            restore_encrypted_backup,
            probe_exit_summary,
            verify_rule_lab_live,
            probe_connectivity_matrix,
            probe_cloudflare_diagnostics,
            run_cloudflare_speedtest,
            probe_ai_readiness,
            exit_protection,
            set_exit_protection,
            allow_exit,
            revoke_exit,
            service_routes_status,
            service_route_candidates,
            preview_service_route,
            apply_service_route,
            verify_service_route,
            recover_service_route,
            get_eval_state,
            set_eval_interval,
            get_scoring_policy,
            update_scoring_policy_json,
            update_scoring_policy_from_url,
            reset_scoring_policy,
            set_scoring_profile_mode,
            set_ai_guard_config,
            get_eval_history,
            clear_eval_history,
            probe_ai_service_detail,
            switch_ai_group_to_best_node,
            get_intel_api_keys_status,
            set_intel_api_keys,
            chain_preview,
            change_chain,
            apply_network_hardening,
            probe_service_statuses,
            open_service_status,
            check_browser,
            cancel_browser_check,
            privacy_zone,
            privacy_routes,
            probe_leaks,
            offline_ip_lookup,
            probe_ip_intel,
            probe_rdap,
            get_local_overview_bundle,
            inspect_local_network,
            inspect_local_sockets,
            inspect_port_conflict,
            release_port_conflict,
            kill_local_process,
            scan_lan_devices,
            inspect_tailscale,
            tailscale_ping_peer,
            tailscale_set_exit_node,
            tailscale_set_connected,
            apply_tailscale_coexistence,
            audit_local_stealth,
            set_macos_stealth_firewall,
            apply_public_wifi_shield,
            set_ads_telemetry_shield,
            apply_ai_apps_proxy_preset,
            set_interface_preferences,
            get_launch_at_login,
            set_launch_at_login,
            upsert_app_route_rule,
            delete_app_route_rule,
            run_traceroute,
            inspect_tls_cert,
            compare_dns_resolvers,
            inspect_network_toolchain,
            flush_system_dns_cache,
            apply_network_init_preset,
            show_main_window,
            hide_tray_popover,
            copy_proxy_env_vars,
            open_data_dir,
        ]))
        .setup(move |app| {
            app.manage(updates::Updates::new(app.package_info().version.to_string()));
            let app_handle = app.handle().clone();
            let ai_handle = app_handle.clone();
            let ai = orchestrator::local_ai::Access::new(
                orch_setup.clone(), orchestrator::vault::VaultPaths::resolve()?,
                move || { let _ = ai_handle.emit_to("main", "nodalroute://ai-access", ()); },
            );
            app.manage(ai.clone());
            tauri::async_runtime::spawn(async move { ai.resume().await; });
            let o1 = orch_setup.clone();
            // Fresh installs open at login by default. Dev builds never register their binary.
            if orch_setup.is_first_run() && !cfg!(debug_assertions)
                && let Err(err) = orch_setup.set_launch_at_login(true)
            {
                tracing::warn!("Failed enabling launch at login on first run: {}", err.message);
            }
            tray::setup_tray(&app_handle, orch_setup.clone(), tray_reg_setup.clone())?;

            // Intercept red close button on "main" so closing hides to tray instead of
            // permanently destroying the main window (Invariant I29). On macOS, switch to
            // Accessory activation policy so the Dock shows the app as closed and Cmd+Tab
            // hides it while the menu bar icon and proxy keep running.
            if let Some(main_win) = app.get_webview_window("main") {
                let win_clone = main_win.clone();
                #[cfg(target_os = "macos")]
                let close_app = app_handle.clone();
                main_win.on_window_event(move |evt| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = evt
                        && !tray::is_quitting()
                    {
                        api.prevent_close();
                        let _ = win_clone.hide();
                        #[cfg(target_os = "macos")]
                        let _ = close_app.set_activation_policy(tauri::ActivationPolicy::Accessory);
                    }
                });
            }

            // Forward runtime snapshot events to frontend without head-of-line blocking on tray rebuilds
            let mut rx = o1.watch_snapshots();
            let emit_handle = app_handle.clone();
            let reg_tray_sync = tray_reg_setup.clone();
            tauri::async_runtime::spawn(async move {
                let mut last_conflict = None;
                while rx.changed().await.is_ok() {
                    let snap = rx.borrow_and_update().clone();
                    let conflict = snap.last_error.as_ref().and_then(|e| e.port_conflict.as_ref())
                        .filter(|c| c.profile_id.is_some()).map(|c| c.id.clone());
                    if conflict.is_some() && conflict != last_conflict {
                        tray::show_main_window(&emit_handle, None);
                    }
                    last_conflict = conflict;
                    let _ = emit_handle.emit("nodalroute://snapshot", snap);
                    reg_tray_sync.request_rebuild();
                }
            });

            // No URLs, request contents or raw debug lines cross this boundary.
            let mut denied = o1.subscribe_exit_denials();
            let guard_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    match denied.recv().await {
                        Ok(event) => {
                            let _ = guard_handle.emit_to("main", "nodalroute://exit-denied", event);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            // Forward real-time sing-box WebSocket telemetry (/traffic & /logs) to visible windows only
            let mut tel_rx = o1.subscribe_telemetry();
            let tel_handle = app_handle.clone();
            let tel_reg = tray_reg_setup.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    let evt = match tel_rx.recv().await {
                        Ok(value) => value,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    let main_visible = tel_handle
                        .get_webview_window("main")
                        .and_then(|w| w.is_visible().ok())
                        .unwrap_or(false);
                    if evt.is_log_batch() {
                        if main_visible {
                            let _ = tel_handle.emit_to("main", "nodalroute://core-logs", evt);
                        }
                    } else {
                        if main_visible {
                            let _ = tel_handle.emit_to("main", "nodalroute://telemetry", &evt);
                        }
                        if tel_reg.is_popover_visible() {
                            let _ = tel_handle.emit_to(
                                tray::TRAY_POPOVER_LABEL,
                                "nodalroute://telemetry",
                                evt.into_latest(),
                            );
                        }
                    }
                }
            });

            // Forward unified evaluation state (running / interval / engine version / report) to all windows
            let mut eval_rx = o1.watch_eval_state();
            let eval_handle = app_handle.clone();
            let eval_tray = tray_reg_setup.clone();
            let mut last_route = eval_rx.borrow().route;
            tauri::async_runtime::spawn(async move {
                while eval_rx.changed().await.is_ok() {
                    let state = eval_rx.borrow_and_update().clone();
                    // An automatic selection or rollback can change the route
                    // without changing the runtime snapshot.
                    if last_route != state.route {
                        last_route = state.route;
                        eval_tray.request_rebuild();
                    }
                    let _ = eval_handle.emit_to("main", "nodalroute://eval-state", state.as_ref());
                    let _ = eval_handle.emit_to(
                        tray::TRAY_POPOVER_LABEL,
                        "nodalroute://eval-state",
                        state.redact_for_tray(),
                    );
                }
            });

            // Forward self-hosted periodic patrol alerts & state updates strictly to main window
            let mut sh_alerts = o1.subscribe_self_hosted_patrol_alerts();
            let sh_alert_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    match sh_alerts.recv().await {
                        Ok(evt) => {
                            let _ = sh_alert_handle.emit_to(
                                "main",
                                "nodalroute://self-hosted-patrol-alert",
                                evt,
                            );
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            let mut sh_updates = o1.subscribe_self_hosted_patrol_updates();
            let sh_update_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    match sh_updates.recv().await {
                        Ok(()) => {
                            let _ = sh_update_handle.emit_to(
                                "main",
                                "nodalroute://self-hosted-patrol-updated",
                                (),
                            );
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            // Startup self-healing, subscription scheduler, kernel updater, & continuous AI readiness monitor
            let o_init = o1.clone();
            let reg_init = tray_reg_setup.clone();
            let update_app = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                let _ = o_init.initialize_and_reconcile().await;
                #[cfg(target_os = "macos")]
                recovery::sync();
                reg_init.request_rebuild();
                // These helpers call tokio::spawn. Tauri's synchronous setup
                // callback runs on the AppKit thread, outside the Tokio runtime.
                let _retention = o_init.spawn_retention();
                let _sched = o_init.spawn_subscription_scheduler();
                let _upd = o_init.spawn_kernel_auto_updater();
                let _eval = o_init.spawn_ai_readiness_monitor();
                let _link = o_init.spawn_link_monitor();
                let _global_auto = o_init.spawn_global_auto();
                let _sh_patrol = o_init.spawn_self_hosted_patrol_scheduler();
                let _traffic = o_init.spawn_traffic_monitor();
                if !cfg!(debug_assertions) {
                    if o_init.get_settings().await.check_app_updates_on_startup {
                        let _ = updates::check(&update_app, true).await;
                    }
                    let _app_upd = updates::spawn_periodic_checker(update_app, o_init.clone());
                }
            });

            let (net_tx, mut net_rx) = tokio::sync::mpsc::unbounded_channel();
            macos_net::watcher::spawn_network_watcher(net_tx);
            let o_net = o1;
            let network_ui = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                use macos_net::watcher::NetworkChangeEvent::{
                    InterfaceOrWifiChanged, ProxiesChanged, WifiMetadataChanged,
                };
                let mut last_notice: Option<std::time::Instant> = None;
                while let Some(evt) = net_rx.recv().await {
                    // One SC callback may contain route, DNS and proxy changes.
                    // Drain the current burst without sleeping through a route change.
                    let mut interfaces = Vec::new();
                    let mut proxy = false;
                    let mut metadata = false;
                    for item in std::iter::once(evt)
                        .chain(std::iter::from_fn(|| net_rx.try_recv().ok()))
                        .take(64)
                    {
                        match item {
                            InterfaceOrWifiChanged(keys) => interfaces.extend(keys),
                            ProxiesChanged(_) => proxy = true,
                            WifiMetadataChanged => metadata = true,
                        }
                    }
                    if !interfaces.is_empty() {
                        let route_changed = interfaces.iter().any(|s| !s.ends_with("/DNS"));
                        o_net
                            .handle_network_change(InterfaceOrWifiChanged(interfaces))
                            .await;
                        if route_changed && last_notice.is_none_or(|t| t.elapsed().as_secs() >= 60)
                        {
                            let dns = o_net.get_settings().await.dns_override;
                            if dns.internal.enabled && !dns.internal.saved.is_empty() {
                                last_notice = Some(std::time::Instant::now());
                                let _ = network_ui.emit_to(
                                    "main",
                                    "nodalroute://navigate",
                                    "dns-scene-review",
                                );
                            }
                        }
                    } else if metadata {
                        o_net.handle_network_change(WifiMetadataChanged).await;
                    }
                    if proxy {
                        o_net.handle_network_change(ProxiesChanged(vec![])).await;
                    }
                }
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Failed building NodalRoute Tauri application");

    let shutdown = Arc::new(Shutdown {
        #[cfg(target_os = "macos")]
        instance,
        finished: std::sync::Mutex::new(false),
    });
    #[cfg(target_os = "macos")]
    let mut titlebar = None;
    #[cfg(target_os = "macos")]
    let mut wake = None;
    #[cfg(target_os = "macos")]
    let mut handoff = None;
    app.run(move |app_handle, event| {
        #[cfg(target_os = "macos")]
        match &event {
            tauri::RunEvent::Ready => {
                let handle = app_handle.clone();
                let quit = shutdown.clone();
                instance::install_native_quit(move || quit.request(&handle, false));
                let handle = app_handle.clone();
                let quit = shutdown.clone();
                handoff = instance::HandoffObserver::install(move || {
                    if quit.request(&handle, true) {
                        handle.exit(0);
                    }
                });
                wake = Some(wake::Observer::install(app_handle.state::<AppState>().orch.clone()));
                titlebar = app_handle
                    .get_webview_window("main")
                    .and_then(|w| titlebar::Observers::install(&w));
                if recovery::is_relaunch() {
                    tray::show_main_window(app_handle, None);
                }
            }
            tauri::RunEvent::Exit => {
                drop(handoff.take());
                drop(wake.take());
                drop(titlebar.take());
            }
            _ => {}
        }

        #[cfg(target_os = "macos")]
        update_dock_icon(app_handle, &event);

        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = event {
            tray::show_main_window(app_handle, None);
        }

        if let tauri::RunEvent::ExitRequested { api, .. } = event
            && !shutdown.request(app_handle, false)
        {
            api.prevent_exit();
        }
    });
}

struct Shutdown {
    #[cfg(target_os = "macos")]
    instance: instance::Instance,
    finished: std::sync::Mutex<bool>,
}

impl Shutdown {
    // Both Tauri and AppKit can initiate termination. An authorization
    // prompt may re-enter the main loop while a handoff is in progress.
    fn request(&self, app: &AppHandle, handoff_only: bool) -> bool {
        let Ok(mut finished) = self.finished.try_lock() else {
            return false;
        };
        #[cfg(target_os = "macos")]
        let version = self.instance.replacement_version();
        #[cfg(target_os = "macos")]
        if handoff_only && version.is_none() {
            return false;
        }
        #[cfg(not(target_os = "macos"))]
        debug_assert!(!handoff_only);
        if *finished {
            return true;
        }
        let updates = app.state::<updates::Updates>();
        match updates.exit_action() {
            updates::ExitAction::Cancel => return false,
            updates::ExitAction::Prepared => return true,
            updates::ExitAction::Prepare => {}
        }
        #[cfg(target_os = "macos")]
        recovery::stop();
        let o = &app.state::<AppState>().orch;
        let ai = app.state::<orchestrator::local_ai::Access>();
        #[cfg(target_os = "macos")]
        if let Some(version) = version {
            let guard = tauri::async_runtime::block_on(async {
                ai.prepare_exit().await;
                o.reserve_app_update(&version).await
            });
            if let Some(guard) = guard {
                // A permission prompt can outlast the waiting replacement.
                if self.instance.replacement_version().as_ref() == Some(&version) {
                    updates.hold_handoff(guard);
                    *finished = true;
                    return true;
                }
                tauri::async_runtime::block_on(guard.rollback());
            }
            tray::cancel_quitting();
            recovery::sync();
            return false;
        }
        // After a failed automatic restart the user may have changed or
        // stopped the restored route. Hand off that latest choice on quit.
        #[cfg(target_os = "macos")]
        if let Some(version) = updates.pending_manual_restart()
            && let Some(guard) = tauri::async_runtime::block_on(async {
                ai.prepare_exit().await;
                o.reserve_app_update(&version).await
            })
        {
            updates.hold_handoff(guard);
            *finished = true;
            return true;
        }
        let clean = tauri::async_runtime::block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(4), async {
                ai.prepare_exit().await;
                o.shutdown_on_exit().await;
            })
            .await
            .is_ok()
        });
        if !clean {
            o.kill_kernel_now();
        }
        *finished = true;
        true
    }
}
