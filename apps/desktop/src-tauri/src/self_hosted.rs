//! Main-window-only Tauri IPC commands for self-hosted sing-box node management.

use core_model::{
    CertPinApplyResult, CertPinVerification, HardeningApplyResult, HardeningPreview,
    HardeningRollbackResult, SelfHostedAuditReport, SelfHostedNodeRecord, SelfHostedNodeStatus,
    SshTargetConfig,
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
) -> CmdResult<SelfHostedNodeStatus> {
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
) -> CmdResult<HardeningApplyResult> {
    require_main_window(&window)?;
    state
        .orch
        .apply_self_hosted_hardening(&plan_id, confirm)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(super) async fn rollback_self_hosted_hardening<R: Runtime>(
    window: WebviewWindow<R>,
    state: State<'_, AppState>,
    profile_id: String,
    node_tag: String,
    backup_id: Option<String>,
) -> CmdResult<HardeningRollbackResult> {
    require_main_window(&window)?;
    state
        .orch
        .rollback_self_hosted_hardening(&profile_id, &node_tag, backup_id)
        .await
        .map_err(Into::into)
}
