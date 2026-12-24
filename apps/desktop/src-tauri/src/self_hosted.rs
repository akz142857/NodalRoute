//! Main-window-only Tauri IPC commands for self-hosted sing-box node management.

use core_model::{
    CertPinApplyResult, CertPinRevokeResult, CertPinVerification, HardeningApplyResult, HardeningPreview,
    HardeningRollbackResult, RemoteUpgradeAssessment, SelfHostedAuditReport,
    SelfHostedFleetNodeItem, SelfHostedFleetOverview, SelfHostedLlmDiagnosisReport,
    SelfHostedMonitorSample, SelfHostedNodeRecord, SelfHostedNodeStatus,
    SelfHostedPatrolAllReport, SshTargetConfig,
};
use tauri::{Runtime, State, WebviewWindow};

use super::{ApiError, AppState, CmdResult};

fn require_main_window<R: Runtime>(window: &WebviewWindow<R>) -> CmdResult<()> {
    if window.label() != "main" {
        return Err(ApiError {
            stage: "SchemaGuard".into(),
            message: "自建节点管理、SSH 体检与加固仅允许在主窗口执行。".into(),
            detail: None,
            rolled_back: false,
            code: None,
        });
    }
    Ok(())
}

#[tauri::command]
pub(super) async fn list_self_hosted_nodes<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<Vec<SelfHostedNodeRecord>> {
    require_main_window(&window)?;
    state
        .orch
        .list_self_hosted_nodes(&profile_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn get_self_hosted_node_status<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
) -> CmdResult<SelfHostedNodeStatus> {
    require_main_window(&window)?;
    state
        .orch
        .get_self_hosted_node_status(&profile_id, &node_tag)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn connect_self_hosted_node<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
    ssh: SshTargetConfig,
    endpoint: core_model::SelfHostedEndpoint,
) -> CmdResult<SelfHostedNodeStatus> {
    require_main_window(&window)?;
    state
        .orch
        .connect_self_hosted_node(&profile_id, &node_tag, ssh, endpoint)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn mark_self_hosted_node<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
    ssh: Option<SshTargetConfig>,
) -> CmdResult<SelfHostedNodeStatus> {
    require_main_window(&window)?;
    state
        .orch
        .mark_self_hosted_node(&profile_id, &node_tag, ssh)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn forget_missing_self_hosted_node<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    binding_id: String,
) -> CmdResult<()> {
    require_main_window(&window)?;
    state.orch.forget_missing_self_hosted_node(&binding_id).await.map_err(Into::into)
}

#[tauri::command]
pub(super) async fn unbind_self_hosted_node<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
) -> CmdResult<()> {
    require_main_window(&window)?;
    state
        .orch
        .unbind_self_hosted_node(&profile_id, &node_tag)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn audit_self_hosted_node<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
) -> CmdResult<SelfHostedAuditReport> {
    require_main_window(&window)?;
    state
        .orch
        .audit_self_hosted_node(&profile_id, &node_tag)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn verify_self_hosted_cert_pin<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
) -> CmdResult<CertPinVerification> {
    require_main_window(&window)?;
    state
        .orch
        .verify_self_hosted_cert_pin(&profile_id, &node_tag)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn apply_self_hosted_cert_pin<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    verification_token: String,
    confirm: bool,
    reload_if_active: bool,
) -> CmdResult<CertPinApplyResult> {
    require_main_window(&window)?;
    state
        .orch
        .apply_self_hosted_cert_pin(&verification_token, confirm, reload_if_active)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn revoke_self_hosted_cert_pin<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
    reload_if_active: bool,
) -> CmdResult<CertPinRevokeResult> {
    require_main_window(&window)?;
    state
        .orch
        .revoke_self_hosted_cert_pin(&profile_id, &node_tag, reload_if_active)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn preview_self_hosted_hardening<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
    rollback_window_secs: Option<u64>,
) -> CmdResult<HardeningPreview> {
    require_main_window(&window)?;
    state
        .orch
        .preview_self_hosted_hardening(&profile_id, &node_tag, rollback_window_secs)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn apply_self_hosted_hardening<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    plan_id: String,
    confirm: bool,
    progress: tauri::ipc::Channel<String>,
) -> CmdResult<HardeningApplyResult> {
    require_main_window(&window)?;
    state
        .orch
        .apply_hardening_with_progress(&plan_id, confirm, |stage| {
            let _ = progress.send(stage.to_owned());
        })
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn rollback_self_hosted_hardening<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
    backup_id: String,
    audit_id: String,
) -> CmdResult<HardeningRollbackResult> {
    require_main_window(&window)?;
    state
        .orch
        .rollback_self_hosted_hardening(&profile_id, &node_tag, backup_id, &audit_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn monitor_self_hosted_node<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
    reset_baseline: Option<bool>,
) -> CmdResult<SelfHostedMonitorSample> {
    require_main_window(&window)?;
    state
        .orch
        .monitor_self_hosted_node(&profile_id, &node_tag, reset_baseline.unwrap_or(false))
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn diagnose_self_hosted_llm<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
) -> CmdResult<SelfHostedLlmDiagnosisReport> {
    require_main_window(&window)?;
    state
        .orch
        .diagnose_self_hosted_llm(&profile_id, &node_tag)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn get_self_hosted_fleet_overview<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
) -> CmdResult<SelfHostedFleetOverview> {
    require_main_window(&window)?;
    state
        .orch
        .get_self_hosted_fleet_overview()
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn set_self_hosted_patrol_policy<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    binding_id: String,
    enabled: bool,
    interval_mins: u32,
) -> CmdResult<SelfHostedFleetNodeItem> {
    require_main_window(&window)?;
    state
        .orch
        .set_self_hosted_patrol_policy(&binding_id, enabled, interval_mins)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn patrol_self_hosted_node<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    binding_id: String,
) -> CmdResult<SelfHostedFleetNodeItem> {
    require_main_window(&window)?;
    state
        .orch
        .patrol_self_hosted_node(&binding_id)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn patrol_all_self_hosted_nodes<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
) -> CmdResult<SelfHostedPatrolAllReport> {
    require_main_window(&window)?;
    state
        .orch
        .patrol_all_self_hosted_nodes()
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn assess_self_hosted_upgrade<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
    refresh_audit: Option<bool>,
) -> CmdResult<RemoteUpgradeAssessment> {
    require_main_window(&window)?;
    state
        .orch
        .assess_self_hosted_upgrade(&profile_id, &node_tag, refresh_audit.unwrap_or(false))
        .await
        .map_err(Into::into)
}
