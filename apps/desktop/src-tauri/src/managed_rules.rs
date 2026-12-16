use super::{AppState, CmdResult};
use orchestrator::managed_rules::{ManagedStatus, StageRequest};
use tauri::State;

#[tauri::command]
pub(super) async fn managed_rule_status(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<ManagedStatus> {
    Ok(state.orch.managed_rule_status(&profile_id).await?)
}

#[tauri::command]
pub(super) async fn stage_managed_rule(
    state: State<'_, AppState>,
    profile_id: String,
    request: StageRequest,
) -> CmdResult<()> {
    Ok(state.orch.stage_managed_rule(&profile_id, request).await?)
}

#[tauri::command]
pub(super) async fn apply_managed_rule(
    state: State<'_, AppState>,
    profile_id: String,
    token: String,
    rollback: bool,
    route: u64,
) -> CmdResult<()> {
    Ok(state
        .orch
        .apply_managed_rule(&profile_id, &token, rollback, route)
        .await?)
}

#[tauri::command]
pub(super) async fn remove_managed_rule(
    state: State<'_, AppState>,
    profile_id: String,
    token: String,
) -> CmdResult<()> {
    Ok(state.orch.remove_managed_rule(&profile_id, &token).await?)
}
