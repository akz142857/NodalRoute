//! Self-hosted sing-box node management: local profile+endpoint binding,
//! hardened OpenSSH read-only audit, verified Hysteria2 leaf-cert SHA-256 pinning,
//! and minimal reversible systemd drop-in hardening with server-side timed rollback.

pub mod audit;
pub mod diagnose;
mod maintenance;
#[cfg(target_os="macos")]
mod guardian;
#[cfg(target_os="macos")]
pub use guardian::helper as maintenance_helper;
pub mod monitor;
pub mod patrol;
pub mod scripts;
pub mod ssh;
pub mod upgrade_plan;
#[cfg(all(test, unix))]
mod script_tests;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use core_model::{
    AuditSeverity, CertPinApplyResult, CertPinRevokeResult, CertPinVerification, DiagnosisLocalContext,
    DiagnosisServerSummary, FailureStage, HardeningApplyResult, HardeningOutcomeStatus,
    HardeningPreview, HardeningRollbackResult, IsolationSummary, LlmServiceId,
    LocalProbeAttribution, LocalServiceProbeSnapshot, LocalTrustedCertPin,
    PROJECT_LOCKED_SINGBOX_VERSION, PatrolBatchItemOutcome, PatrolHealthStatus,
    PatrolHistoryEntry, PatrolTriggerKind, RemoteUpgradeAssessment, RouteError, RouteResult,
    RoutingMode, SelfHostedAuditReport, SelfHostedEndpoint, SelfHostedFleetNodeItem,
    SelfHostedFleetOverview, SelfHostedLlmDiagnosisReport, SelfHostedMonitorSample,
    SelfHostedNodeRecord, SelfHostedNodeStatus, SelfHostedPatrolAlertEvent,
    SelfHostedPatrolAlertKind, SelfHostedPatrolAllItemResult, SelfHostedPatrolAllReport,
    SelfHostedPatrolNodeState, SelfHostedPatrolPolicy, SelfHostedProtocol,
    ServerServiceProbeSnapshot, SshTargetConfig, TrustedCertPin, TunState, normalize_sha256_hex,
    validate_backup_id,
};
#[cfg(test)]
use core_model::ServiceStatusBoardReport;
use futures_util::future::join_all;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{Mutex, Notify, Semaphore, broadcast};

use crate::exit_protection::{Mode as ExitMode, PathKind, Service as ExitService};
use crate::pinning::{self, LeafHandshakeVerification};
use crate::{Orchestrator, OrchestratorData, vault};

use self::audit::{build_hardening_preview, check_mode_token, parse_and_evaluate_audit};
use self::diagnose::{
    LocalSnapshotContext, PlannedEndpointRoute, assemble_local_service_snapshot,
    evaluate_service_diagnosis, map_official_status, parse_remote_diagnose_payload,
    plan_endpoint_routes, probe_local_endpoints_live, redact_diagnosis_text,
    running_config_matches_endpoint, untested_endpoints,
};
use self::monitor::{MonitorBaseline, evaluate_monitor_sample};
use self::patrol::{
    ScheduleDecision, StoredPatrolRecord, compute_next_check_at, evaluate_alert_transition,
    evaluate_schedule_slot, extract_offline_anomaly_for, extract_patrol_anomalies_from_audit,
    push_bounded_history, sanitize_patrol_text, validate_patrol_interval_mins,
};
use self::scripts::{
    AUDIT_SCRIPT, CERT_FETCH_SCRIPT, DIAGNOSE_SCRIPT, HARDENING_DISARM_SCRIPT,
    HARDENING_ROLLBACK_SCRIPT, MONITOR_SCRIPT, build_hardening_apply_script,
};
use self::ssh::{
    AUDIT_TIMEOUT, DIAGNOSE_TIMEOUT, HARDENING_TIMEOUT, MONITOR_TIMEOUT, OpenSshExecutor,
    SshCommandRequest, SshExecutor, sanitize_ssh_message,
};
use self::upgrade_plan::{build_remote_upgrade_assessment, compare_version_to_baseline};

const AUDIT_FRESHNESS_SECS: i64 = 300;
const TOKEN_TTL_SECS: i64 = 300;

type HandshakeHook =
    Arc<dyn Fn(&Value, &str) -> RouteResult<LeafHandshakeVerification> + Send + Sync>;
type ForwardingHook = Arc<dyn Fn(&str) -> RouteResult<u64> + Send + Sync>;
#[cfg(test)]
type StatusBoardHook = Arc<dyn Fn() -> RouteResult<ServiceStatusBoardReport> + Send + Sync>;
#[cfg(test)]
type LocalDiagnosisHook = Arc<
    dyn Fn(&str) -> (DiagnosisLocalContext, HashMap<LlmServiceId, LocalServiceProbeSnapshot>)
        + Send
        + Sync,
>;

#[derive(Clone)]
struct CachedAudit {
    report: SelfHostedAuditReport,
    ssh_target: SshTargetConfig,
}

#[derive(Clone)]
struct PendingPinVerification {
    binding_id: String,
    profile_id: String,
    node_tag: String,
    endpoint: SelfHostedEndpoint,
    ssh_target: SshTargetConfig,
    leaf_sha256: String,
    pin_only: bool,
    subject_cn: Option<String>,
    not_after: Option<String>,
    expires_at: DateTime<Utc>,
}

#[derive(Clone)]
struct PendingHardeningPlan {
    binding_id: String,
    profile_id: String,
    node_tag: String,
    endpoint: SelfHostedEndpoint,
    ssh_target: SshTargetConfig,
    audit_id: String,
    audit_digest: String,
    state_digest: String,
    recovery_digest: Option<String>,
    check_mode: &'static str,
    rollback_window_secs: u64,
    dropin_content: String,
    expected_directives: Vec<String>,
    expires_at: DateTime<Utc>,
}

pub(crate) struct SelfHostedRuntime {
    ssh: Arc<dyn SshExecutor>,
    handshake_override: Option<HandshakeHook>,
    forwarding_override: Option<ForwardingHook>,
    #[cfg(test)]
    status_board_override: Option<StatusBoardHook>,
    #[cfg(test)]
    local_diagnosis_override: Option<LocalDiagnosisHook>,
    audits: Mutex<HashMap<String, CachedAudit>>,
    pending_pins: Mutex<HashMap<String, PendingPinVerification>>,
    pending_plans: Mutex<HashMap<String, PendingHardeningPlan>>,
    monitor_baselines: Mutex<HashMap<String, MonitorBaseline>>,
    monitor_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    mutate_lock: Mutex<()>,
    patrol_in_flight: std::sync::Mutex<HashSet<String>>,
    patrol_all_in_progress: AtomicBool,
    binding_generations: std::sync::Mutex<HashMap<String, u64>>,
    patrol_trigger: Arc<Notify>,
    patrol_alerts_tx: broadcast::Sender<SelfHostedPatrolAlertEvent>,
    patrol_updates_tx: broadcast::Sender<()>,
}

impl Default for SelfHostedRuntime {
    fn default() -> Self {
        let (patrol_alerts_tx, _) = broadcast::channel(64);
        let (patrol_updates_tx, _) = broadcast::channel(64);
        Self {
            ssh: Arc::new(OpenSshExecutor),
            handshake_override: None,
            forwarding_override: None,
            #[cfg(test)]
            status_board_override: None,
            #[cfg(test)]
            local_diagnosis_override: None,
            audits: Mutex::new(HashMap::new()),
            pending_pins: Mutex::new(HashMap::new()),
            pending_plans: Mutex::new(HashMap::new()),
            monitor_baselines: Mutex::new(HashMap::new()),
            monitor_locks: Mutex::new(HashMap::new()),
            mutate_lock: Mutex::new(()),
            patrol_in_flight: std::sync::Mutex::new(HashSet::new()),
            patrol_all_in_progress: AtomicBool::new(false),
            binding_generations: std::sync::Mutex::new(HashMap::new()),
            patrol_trigger: Arc::new(Notify::new()),
            patrol_alerts_tx,
            patrol_updates_tx,
        }
    }
}

impl SelfHostedRuntime {
    fn binding_generation(&self, binding_id: &str) -> u64 {
        self.binding_generations
            .lock()
            .unwrap()
            .get(binding_id)
            .copied()
            .unwrap_or(0)
    }

    fn bump_binding_generation(&self, binding_id: &str) -> u64 {
        let mut map = self.binding_generations.lock().unwrap();
        let entry = map.entry(binding_id.to_string()).or_insert(0);
        *entry = entry.wrapping_add(1);
        *entry
    }

    fn is_patrol_in_flight(&self, binding_id: &str) -> bool {
        self.patrol_in_flight.lock().unwrap().contains(binding_id)
    }

    fn try_enter_patrol(&self, binding_id: &str) -> Option<PatrolFlightGuard<'_>> {
        let mut set = self.patrol_in_flight.lock().unwrap();
        if set.insert(binding_id.to_string()) {
            let _ = self.patrol_updates_tx.send(());
            Some(PatrolFlightGuard {
                runtime: self,
                binding_id: binding_id.to_string(),
            })
        } else {
            None
        }
    }
}

struct PatrolFlightGuard<'a> {
    runtime: &'a SelfHostedRuntime,
    binding_id: String,
}

impl Drop for PatrolFlightGuard<'_> {
    fn drop(&mut self) {
        self.runtime
            .patrol_in_flight
            .lock()
            .unwrap()
            .remove(&self.binding_id);
        let _ = self.runtime.patrol_updates_tx.send(());
    }
}

struct PatrolAllGuard<'a>(&'a SelfHostedRuntime);

impl Drop for PatrolAllGuard<'_> {
    fn drop(&mut self) {
        self.0
            .patrol_all_in_progress
            .store(false, Ordering::Release);
        let _ = self.0.patrol_updates_tx.send(());
    }
}

#[cfg(test)]
impl SelfHostedRuntime {
    pub(crate) fn with_mocks(
        ssh: Arc<dyn SshExecutor>,
        handshake_override: Option<HandshakeHook>,
        forwarding_override: Option<ForwardingHook>,
    ) -> Self {
        let (patrol_alerts_tx, _) = broadcast::channel(64);
        let (patrol_updates_tx, _) = broadcast::channel(64);
        Self {
            ssh,
            handshake_override,
            forwarding_override,
            status_board_override: None,
            local_diagnosis_override: None,
            audits: Mutex::new(HashMap::new()),
            pending_pins: Mutex::new(HashMap::new()),
            pending_plans: Mutex::new(HashMap::new()),
            monitor_baselines: Mutex::new(HashMap::new()),
            monitor_locks: Mutex::new(HashMap::new()),
            mutate_lock: Mutex::new(()),
            patrol_in_flight: std::sync::Mutex::new(HashSet::new()),
            patrol_all_in_progress: AtomicBool::new(false),
            binding_generations: std::sync::Mutex::new(HashMap::new()),
            patrol_trigger: Arc::new(Notify::new()),
            patrol_alerts_tx,
            patrol_updates_tx,
        }
    }

    pub(crate) fn with_diagnosis_mocks(
        mut self,
        status_board_override: Option<StatusBoardHook>,
        local_diagnosis_override: Option<LocalDiagnosisHook>,
    ) -> Self {
        self.status_board_override = status_board_override;
        self.local_diagnosis_override = local_diagnosis_override;
        self
    }
}

#[derive(Debug, Clone)]
struct ResolvedOutbound {
    endpoint: SelfHostedEndpoint,
    raw_outbound: Value,
    has_salamander: bool,
    outbound_insecure: bool,
}

#[derive(Debug, Deserialize)]
struct RemoteCertFetchPayload {
    #[allow(dead_code)]
    cert_path: Option<String>,
    leaf_sha256: String,
    spki_sha256_b64: Option<String>,
    subject_cn: Option<String>,
    not_after: Option<String>,
    days_until_expiry: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RemoteApplyPayload {
    ok: bool,
    #[serde(default)]
    rolled_back: bool,
    #[serde(default)]
    backup_id: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RemoteDisarmPayload {
    ok: bool,
    backup_id: Option<String>,
    #[serde(default)]
    disarmed: bool,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RemoteRollbackPayload {
    ok: bool,
    backup_id: Option<String>,
    #[serde(default)]
    restored: bool,
    #[serde(default)]
    error: Option<String>,
}

impl RemoteRollbackPayload {
    fn confirms(&self, backup_id: &str) -> bool {
        self.ok && self.restored && self.backup_id.as_deref() == Some(backup_id)
    }
}

// A response from an interrupted write is not permission to operate on a
// different backup. Preserve the locally generated ID for recovery checks.
fn parse_apply_response(stdout: &str, backup_id: &str) -> RouteResult<RemoteApplyPayload> {
    let payload: RemoteApplyPayload = serde_json::from_str(stdout.trim()).map_err(|_| {
        schema_err("无法解析远端加固执行结果。")
    })?;
    let changed = payload.ok || payload.rolled_back
        || payload.error.as_deref().is_some_and(|code| code.ends_with("rollback_failed"));
    if (changed || payload.backup_id.is_some()) && payload.backup_id.as_deref() != Some(backup_id) {
        return Err(schema_err("服务器返回的备份标识与本次操作不一致，未解除回滚保护。"));
    }
    Ok(payload)
}

fn verify_applied_directives(isolation: &IsolationSummary, expected: &[String]) -> bool {
    expected.iter().all(|dir| match dir.as_str() {
        "NoNewPrivileges=yes" => isolation.no_new_privileges == Some(true),
        "PrivateTmp=yes" => isolation.private_tmp == Some(true),
        "PrivateDevices=yes" => isolation.private_devices == Some(true),
        "ProtectHome=yes" => matches!(isolation.protect_home.as_deref(), Some("yes" | "true")),
        "ProtectSystem=strict" => isolation.protect_system.as_deref() == Some("strict"),
        "ProtectKernelTunables=yes" => isolation.protect_kernel_tunables == Some(true),
        "ProtectKernelModules=yes" => isolation.protect_kernel_modules == Some(true),
        "ProtectKernelLogs=yes" => isolation.protect_kernel_logs == Some(true),
        "ProtectControlGroups=yes" => isolation.protect_control_groups == Some(true),
        "RestrictSUIDSGID=yes" => isolation.restrict_suid_sgid == Some(true),
        "LockPersonality=yes" => isolation.lock_personality == Some(true),
        "RestrictNamespaces=yes" => isolation.restrict_namespaces == Some(true),
        "SystemCallArchitectures=native" => {
            isolation.system_call_architectures.as_deref() == Some("native")
        }
        "UMask=0077" => matches!(isolation.umask.as_deref(), Some("0077" | "077")),
        _ => false,
    })
}

fn schema_err(msg: impl Into<String>) -> RouteError {
    RouteError::new(FailureStage::SchemaGuard, msg)
}

fn validate_node_tag(node_tag: &str) -> RouteResult<&str> {
    let trimmed = node_tag.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(schema_err("节点名称无效。"));
    }
    Ok(trimmed)
}

fn parse_outbound_value(ob: &Value) -> Option<ResolvedOutbound> {
    let ty = ob["type"].as_str()?;
    if matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest") {
        return None;
    }
    let server = ob["server"].as_str().map(str::trim).filter(|s| !s.is_empty())?;
    let port = ob["server_port"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&p| p > 0)?;
    let sni = ob["tls"]["server_name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let protocol = SelfHostedProtocol::from_outbound_type(ty);
    let has_salamander = ob
        .pointer("/obfs/type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("salamander"));
    let outbound_insecure = ob["tls"]["insecure"] == true;
    Some(ResolvedOutbound {
        endpoint: SelfHostedEndpoint::new(protocol, server, port, sni),
        raw_outbound: ob.clone(),
        has_salamander,
        outbound_insecure,
    })
}

fn extract_outbound(compiled: &Value, node_tag: &str) -> RouteResult<ResolvedOutbound> {
    let obs = compiled["outbounds"]
        .as_array()
        .ok_or_else(|| schema_err("当前配置中未找到出站节点列表。"))?;
    let ob = obs
        .iter()
        .find(|o| o["tag"].as_str() == Some(node_tag))
        .ok_or_else(|| schema_err(format!("当前配置中未找到节点「{node_tag}」。")))?;
    let ty = ob["type"]
        .as_str()
        .ok_or_else(|| schema_err("节点协议类型缺失。"))?;
    if matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest") {
        return Err(schema_err("策略组或内置出站不能标记为自建节点。"));
    }
    if ob["server"].as_str().map(str::trim).filter(|s| !s.is_empty()).is_none() {
        return Err(schema_err("该节点缺少服务器地址，无法绑定真实端点。"));
    }
    parse_outbound_value(ob)
        .ok_or_else(|| schema_err("该节点缺少有效的服务器端口，无法绑定真实端点。"))
}

fn find_outbound_by_endpoint(
    compiled: &Value,
    target: &SelfHostedEndpoint,
) -> Option<(String, ResolvedOutbound)> {
    let obs = compiled["outbounds"].as_array()?;
    for ob in obs {
        let Some(tag) = ob["tag"].as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(resolved) = parse_outbound_value(ob) else {
            continue;
        };
        if resolved.endpoint.matches_endpoint(target) {
            return Some((tag.to_string(), resolved));
        }
    }
    None
}

pub(crate) fn build_local_trusted_pin_map(
    records: &[SelfHostedNodeRecord],
) -> std::collections::BTreeMap<String, Vec<LocalTrustedCertPin>> {
    let mut map: std::collections::BTreeMap<String, Vec<LocalTrustedCertPin>> = Default::default();
    for rec in records {
        if rec.endpoint.protocol != SelfHostedProtocol::Hysteria2 {
            continue;
        }
        let Some(pin) = &rec.trusted_cert_pin else {
            continue;
        };
        let Ok(hex) = normalize_sha256_hex(&pin.leaf_sha256) else {
            continue;
        };
        map.entry(rec.profile_id.clone()).or_default().push(LocalTrustedCertPin {
            protocol: SelfHostedProtocol::Hysteria2,
            server: rec.endpoint.server.clone(),
            server_port: rec.endpoint.server_port,
            leaf_sha256: hex,
            pin_only: pin.pin_only,
        });
    }
    map
}

pub(crate) fn sync_local_trusted_pins_locked(guard: &mut OrchestratorData) -> RouteResult<()> {
    let expected = build_local_trusted_pin_map(&guard.self_hosted_records);
    if guard.state.settings.local_trusted_cert_pins != expected {
        guard.edit_settings(|s| {
            s.local_trusted_cert_pins = expected;
        })?;
    }
    Ok(())
}

pub(crate) fn cleanup_profile_records_locked(
    guard: &mut OrchestratorData,
    profile_id: &str,
) -> RouteResult<Vec<String>> {
    let mut removed_ids = Vec::new();
    guard.self_hosted_records.retain(|r| {
        if r.profile_id == profile_id {
            removed_ids.push(r.id.clone());
            false
        } else {
            true
        }
    });
    if !removed_ids.is_empty() {
        vault::save_json_atomic(&guard.paths.self_hosted_nodes, &guard.self_hosted_records)?;
        sync_local_trusted_pins_locked(guard)?;
        let mut patrol_changed = false;
        for id in &removed_ids {
            if guard.self_hosted_patrol.entries.remove(id).is_some() {
                patrol_changed = true;
            }
        }
        if patrol_changed {
            vault::save_json_compact_atomic(
                &guard.paths.self_hosted_patrol,
                &guard.self_hosted_patrol,
            )?;
        }
    }
    Ok(removed_ids)
}

fn find_matching_binding<'a>(
    records: &'a [SelfHostedNodeRecord],
    profile_id: &str,
    endpoint: &SelfHostedEndpoint,
) -> Option<&'a SelfHostedNodeRecord> {
    records
        .iter()
        .find(|r| r.profile_id == profile_id && r.endpoint.matches_endpoint(endpoint))
}

fn ensure_ssh_scope(target: &SshTargetConfig, endpoint: &SelfHostedEndpoint) -> RouteResult<()> {
    if target.direct_management && target.host != SelfHostedEndpoint::normalize_server(&endpoint.server) {
        return Err(schema_err("SSH 直连仅限当前节点的同一 IP，无法用于其他管理主机。"));
    }
    Ok(())
}

fn make_backup_id() -> String {
    let ts = Utc::now().format("%Y%m%d%H%M%S");
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    format!("nr_{ts}_{suffix}")
}

impl Orchestrator {
    async fn resolve_profile_outbound(
        &self,
        profile_id: &str,
        node_tag: &str,
    ) -> RouteResult<ResolvedOutbound> {
        let tag = validate_node_tag(node_tag)?;
        let compiled = self.preview_compile_cached(profile_id).await?;
        extract_outbound(&compiled.output().compiled_json, tag)
    }

    /// Lists all locally persisted self-hosted node bindings for a specific profile.
    pub async fn list_self_hosted_nodes(
        &self,
        profile_id: &str,
    ) -> RouteResult<Vec<SelfHostedNodeRecord>> {
        let guard = self.data.read().await;
        guard.profile(profile_id)?;
        Ok(guard
            .self_hosted_records
            .iter()
            .filter(|r| r.profile_id == profile_id)
            .cloned()
            .collect())
    }

    /// Returns the resolved endpoint and local self-hosted binding status for a selected node.
    pub async fn get_self_hosted_node_status(
        &self,
        profile_id: &str,
        node_tag: &str,
    ) -> RouteResult<SelfHostedNodeStatus> {
        let tag = validate_node_tag(node_tag)?;
        let resolved = self.resolve_profile_outbound(profile_id, tag).await?;
        let guard = self.data.read().await;
        let binding =
            find_matching_binding(&guard.self_hosted_records, profile_id, &resolved.endpoint)
                .cloned();
        drop(guard);
        let cached_audit = if let Some(rec) = &binding {
            self.self_hosted.audits.lock().await.get(&rec.id)
                .filter(|cached| rec.ssh.as_ref() == Some(&cached.ssh_target)
                    && cached.report.endpoint.matches_endpoint(&resolved.endpoint))
                .map(|cached| cached.report.clone())
        } else {
            None
        };
        let protocol_supported_for_audit = matches!(
            resolved.endpoint.protocol,
            SelfHostedProtocol::Shadowsocks | SelfHostedProtocol::Hysteria2
        );
        let tls_pin_supported = resolved.endpoint.protocol == SelfHostedProtocol::Hysteria2;
        Ok(SelfHostedNodeStatus {
            cached_audit,
            profile_id: profile_id.to_string(),
            node_tag: tag.to_string(),
            endpoint: Some(resolved.endpoint),
            protocol_supported_for_audit,
            tls_pin_supported,
            has_salamander: resolved.has_salamander,
            outbound_insecure: resolved.outbound_insecure,
            binding,
        })
    }

    /// Manually marks a node as self-hosted and optionally binds/updates its SSH target.
    /// Persisted strictly by local profile ID + real endpoint (protocol, server, port).
    pub async fn mark_self_hosted_node(
        &self,
        profile_id: &str,
        node_tag: &str,
        ssh: Option<SshTargetConfig>,
    ) -> RouteResult<SelfHostedNodeStatus> {
        self.save_node_binding(profile_id, node_tag, ssh, None).await
    }

    /// Probe the proposed SSH target before persisting anything. A failed login never
    /// replaces a working binding or disables that binding's patrol policy.
    pub async fn connect_self_hosted_node(
        &self,
        profile_id: &str,
        node_tag: &str,
        ssh: SshTargetConfig,
        expected_endpoint: SelfHostedEndpoint,
    ) -> RouteResult<SelfHostedNodeStatus> {
        let target = ssh.normalized()?;
        let status = self.get_self_hosted_node_status(profile_id, node_tag).await?;
        if !status.protocol_supported_for_audit || status.endpoint.as_ref() != Some(&expected_endpoint) {
            return Err(schema_err("节点已变更或不支持体检，请重新选择节点。"));
        }
        ensure_ssh_scope(&target, &expected_endpoint)?;
        let now = Utc::now();
        let candidate = status.binding.clone().unwrap_or_else(|| SelfHostedNodeRecord {
            id: format!("sh-{}", uuid::Uuid::new_v4()),
            profile_id: profile_id.to_owned(),
            last_node_tag: node_tag.to_owned(),
            endpoint: expected_endpoint.clone(),
            ssh: Some(target.clone()),
            trusted_cert_pin: None,
            last_backup_id: None,
            marked_at: now,
            updated_at: now,
        });
        let report = self.run_readonly_audit_with_target(
            &candidate, &expected_endpoint, node_tag, &target,
        ).await?;
        self.save_node_binding(profile_id, node_tag, Some(target), Some((status.binding, report))).await
    }

    async fn save_node_binding(
        &self,
        profile_id: &str,
        node_tag: &str,
        ssh: Option<SshTargetConfig>,
        verified: Option<(Option<SelfHostedNodeRecord>, SelfHostedAuditReport)>,
    ) -> RouteResult<SelfHostedNodeStatus> {
        let tag = validate_node_tag(node_tag)?.to_string();
        let normalized_ssh = match ssh {
            Some(cfg) => Some(cfg.normalized()?),
            None => None,
        };
        let _mutate = self.self_hosted.mutate_lock.lock().await;
        let _op = self.op_lock.lock().await;
        let resolved = self.resolve_profile_outbound(profile_id, &tag).await?;

        if let Some(target) = &normalized_ssh {
            ensure_ssh_scope(target, &resolved.endpoint)?;
        }
        let (record, ssh_changed) = {
            let mut guard = self.data.write().await;
            guard.profile(profile_id)?;
            let now = Utc::now();
            let mut records = guard.self_hosted_records.clone();
            if let Some((expected, report)) = &verified
                && (report.endpoint != resolved.endpoint
                    || find_matching_binding(&records, profile_id, &resolved.endpoint) != expected.as_ref())
            {
                return Err(schema_err("连接期间节点或绑定已更改，请重新打开服务器设置。"));
            }
            let mut ssh_changed = false;
            let saved = if let Some(existing) = records
                .iter_mut()
                .find(|r| r.profile_id == profile_id && r.endpoint.matches_endpoint(&resolved.endpoint))
            {
                existing.last_node_tag = tag.clone();
                existing.endpoint = resolved.endpoint.clone();
                if normalized_ssh.is_some() {
                    if existing.ssh != normalized_ssh {
                        ssh_changed = true;
                        existing.last_backup_id = None;
                    }
                    existing.ssh = normalized_ssh;
                }
                existing.updated_at = now;
                existing.clone()
            } else {
                let rec = SelfHostedNodeRecord {
                    id: verified.as_ref().map(|(_, report)| report.binding_id.clone())
                        .unwrap_or_else(|| format!("sh-{}", uuid::Uuid::new_v4())),
                    profile_id: profile_id.to_string(),
                    last_node_tag: tag.clone(),
                    endpoint: resolved.endpoint.clone(),
                    ssh: normalized_ssh,
                    trusted_cert_pin: None,
                    last_backup_id: None,
                    marked_at: now,
                    updated_at: now,
                };
                records.push(rec.clone());
                rec
            };
            vault::save_json_atomic(&guard.paths.self_hosted_nodes, &records)?;
            guard.self_hosted_records = records;

            // Safely auto-disable periodic patrol and completely reset prior-host patrol state on SSH rebind
            // so stale `health`, anomaly counts, or old-host history never bleed onto the new SSH server.
            if ssh_changed
                && let Some(entry) = guard.self_hosted_patrol.entries.get_mut(&saved.id)
            {
                entry.disable_for_reason("ssh_rebound", now);
                entry.state = SelfHostedPatrolNodeState::default();
                vault::save_json_compact_atomic(
                    &guard.paths.self_hosted_patrol,
                    &guard.self_hosted_patrol,
                )?;
            }
            (saved, ssh_changed)
        };

        // Invalidate cached audit/plan/pin/monitor baseline and bump binding generation on SSH change.
        if ssh_changed {
            self.self_hosted.bump_binding_generation(&record.id);
        }
        {
            let mut audits = self.self_hosted.audits.lock().await;
            audits.remove(&record.id);
            if let (Some((_, report)), Some(ssh_target)) = (verified, record.ssh.clone()) {
                audits.insert(record.id.clone(), CachedAudit { report, ssh_target });
            }
        }
        self.self_hosted
            .monitor_baselines
            .lock()
            .await
            .remove(&record.id);
        self.self_hosted
            .pending_pins
            .lock()
            .await
            .retain(|_, p| p.binding_id != record.id);
        self.self_hosted
            .pending_plans
            .lock()
            .await
            .retain(|_, p| p.binding_id != record.id);
        let _ = self.self_hosted.patrol_updates_tx.send(());

        self.get_self_hosted_node_status(profile_id, &tag).await
    }

    /// Unbinds a self-hosted node from this local profile & endpoint, also clearing any local pin and patrol state.
    pub async fn unbind_self_hosted_node(
        &self,
        profile_id: &str,
        node_tag: &str,
    ) -> RouteResult<()> {
        let tag = validate_node_tag(node_tag)?.to_string();
        let _mutate = self.self_hosted.mutate_lock.lock().await;
        let _op = self.op_lock.lock().await;
        let resolved_ep = self
            .resolve_profile_outbound(profile_id, &tag)
            .await
            .ok()
            .map(|r| r.endpoint);

        self.data.read().await.profile(profile_id)?;
        self.remove_local_bindings(|r| {
            r.profile_id == profile_id && match &resolved_ep {
                Some(ep) => r.endpoint.matches_endpoint(ep),
                None => r.last_node_tag == tag,
            }
        }).await
    }

    /// Remove only the selected orphan, never a replacement node reusing its tag.
    pub async fn forget_missing_self_hosted_node(&self, binding_id: &str) -> RouteResult<()> {
        let _mutate = self.self_hosted.mutate_lock.lock().await;
        let _op = self.op_lock.lock().await;
        let (rec, profile_exists) = {
            let guard = self.data.read().await;
            let rec = guard.self_hosted_records.iter().find(|r| r.id == binding_id)
                .ok_or_else(|| schema_err("绑定已移除，请刷新列表。"))?;
            (rec.clone(), guard.state.profiles.iter().any(|p| p.id == rec.profile_id))
        };
        if profile_exists {
            let compiled = self.preview_compile_cached(&rec.profile_id).await?;
            if find_outbound_by_endpoint(&compiled.output().compiled_json, &rec.endpoint).is_some() {
                return Err(schema_err("节点已重新出现，请刷新列表。"));
            }
        }
        self.remove_local_bindings(|r| r.id == binding_id).await
    }

    async fn remove_local_bindings(&self, matches: impl Fn(&SelfHostedNodeRecord) -> bool) -> RouteResult<()> {
        let removed_ids: Vec<String> = {
            let mut guard = self.data.write().await;
            let mut records = guard.self_hosted_records.clone();
            let mut removed = Vec::new();
            records.retain(|r| {
                let matches = matches(r);
                if matches {
                    removed.push(r.id.clone());
                }
                !matches
            });
            if removed.is_empty() {
                return Err(schema_err("该节点尚未标记为自建节点。"));
            }
            vault::save_json_atomic(&guard.paths.self_hosted_nodes, &records)?;
            guard.self_hosted_records = records;
            sync_local_trusted_pins_locked(&mut guard)?;
            let mut patrol_changed = false;
            for id in &removed {
                if guard.self_hosted_patrol.entries.remove(id).is_some() {
                    patrol_changed = true;
                }
            }
            if patrol_changed {
                vault::save_json_compact_atomic(
                    &guard.paths.self_hosted_patrol,
                    &guard.self_hosted_patrol,
                )?;
            }
            removed
        };

        self.clear_self_hosted_runtime_for(&removed_ids).await;
        Ok(())
    }

    pub(crate) async fn clear_self_hosted_runtime_for(&self, removed_ids: &[String]) {
        for id in removed_ids {
            self.self_hosted.bump_binding_generation(id);
            self.self_hosted.audits.lock().await.remove(id);
            self.self_hosted.monitor_baselines.lock().await.remove(id);
            self.self_hosted.monitor_locks.lock().await.remove(id);
            self.self_hosted
                .pending_pins
                .lock()
                .await
                .retain(|_, p| p.binding_id != *id);
            self.self_hosted
                .pending_plans
                .lock()
                .await
                .retain(|_, p| p.binding_id != *id);
        }
        if !removed_ids.is_empty() {
            let _ = self.self_hosted.patrol_updates_tx.send(());
        }
    }

    async fn require_bound_ssh(
        &self,
        profile_id: &str,
        node_tag: &str,
    ) -> RouteResult<(ResolvedOutbound, SelfHostedNodeRecord, SshTargetConfig)> {
        let tag = validate_node_tag(node_tag)?;
        let resolved = self.resolve_profile_outbound(profile_id, tag).await?;
        let guard = self.data.read().await;
        let binding =
            find_matching_binding(&guard.self_hosted_records, profile_id, &resolved.endpoint)
                .cloned()
                .ok_or_else(|| schema_err("请先将此节点标记为自建节点并绑定 SSH 主机。"))?;
        let ssh = binding
            .ssh
            .clone()
            .ok_or_else(|| schema_err("请先为该自建节点配置 SSH 用户名、主机和端口。"))?
            .normalized()?;
        ensure_ssh_scope(&ssh, &resolved.endpoint)?;
        Ok((resolved, binding, ssh))
    }

    /// Runs a read-only security audit over hardened system OpenSSH for a bound self-hosted node.
    /// Never modifies remote state and never retrieves passwords or private keys.
    pub async fn audit_self_hosted_node(
        &self,
        profile_id: &str,
        node_tag: &str,
    ) -> RouteResult<SelfHostedAuditReport> {
        let (resolved, binding, ssh_target) = self.require_bound_ssh(profile_id, node_tag).await?;
        if !matches!(
            resolved.endpoint.protocol,
            SelfHostedProtocol::Shadowsocks | SelfHostedProtocol::Hysteria2
        ) {
            return Err(schema_err(
                "当前安全体检仅支持 Shadowsocks 2022（TCP）与 Hysteria2（UDP）自建节点。",
            ));
        }

        let gen_before = self.self_hosted.binding_generation(&binding.id);
        let report = self
            .run_readonly_audit_with_target(&binding, &resolved.endpoint, node_tag, &ssh_target)
            .await?;

        // Post-SSH re-verification prevents stale audit caching after concurrent unbind/rebind.
        let (post_resolved, post_binding, post_ssh) = self
            .require_bound_ssh(profile_id, node_tag)
            .await
            .map_err(|_| schema_err("体检期间该自建节点已解绑或 SSH 绑定已移除，已丢弃过期结果。"))?;
        if self.self_hosted.binding_generation(&binding.id) != gen_before
            || post_binding.id != binding.id
            || post_ssh != ssh_target
            || !post_resolved.endpoint.matches_endpoint(&resolved.endpoint)
        {
            return Err(schema_err(
                "体检期间该自建节点的绑定、真实端点或 SSH 目标已变更，已丢弃过期结果。",
            ));
        }

        // Re-verify generation INSIDE the audits lock so concurrent unbind/rebind
        // (which bumps generation BEFORE removing from `audits`) cannot suffer TOCTOU.
        {
            let mut audits = self.self_hosted.audits.lock().await;
            if self.self_hosted.binding_generation(&binding.id) != gen_before {
                return Err(schema_err(
                    "体检期间该自建节点的绑定、真实端点或 SSH 目标已变更，已丢弃过期结果。",
                ));
            }
            audits.insert(
                binding.id.clone(),
                CachedAudit {
                    report: report.clone(),
                    ssh_target,
                },
            );
        }
        let _ = self.self_hosted.patrol_updates_tx.send(());
        Ok(report)
    }

    async fn run_readonly_audit_with_target(
        &self,
        binding: &SelfHostedNodeRecord,
        endpoint: &SelfHostedEndpoint,
        node_tag: &str,
        ssh_target: &SshTargetConfig,
    ) -> RouteResult<SelfHostedAuditReport> {
        let remote_command = format!(
            "sh -s -- audit {} {}",
            endpoint.protocol.as_str(),
            endpoint.server_port
        );
        let output = self
            .self_hosted
            .ssh
            .execute(SshCommandRequest {
                target: ssh_target.clone(),
                remote_command,
                stdin_script: AUDIT_SCRIPT.to_string(),
                timeout: AUDIT_TIMEOUT,
            })
            .await?;
        parse_and_evaluate_audit(
            &output.stdout,
            &binding.id,
            &binding.profile_id,
            node_tag,
            endpoint,
        )
    }

    /// Step 1 of trusted cert fingerprint binding (Hysteria2 only):
    /// 1) Fetches the leaf cert SHA-256 over verified SSH (public cert file only).
    /// 2) Performs an actual QUIC (+ Salamander) TLS 1.3 handshake against the selected node.
    /// 3) Only issues a single-use `verification_token` when SSH fingerprint and handshake MATCH.
    pub async fn verify_self_hosted_cert_pin(
        &self,
        profile_id: &str,
        node_tag: &str,
    ) -> RouteResult<CertPinVerification> {
        let (resolved, binding, ssh_target) = self.require_bound_ssh(profile_id, node_tag).await?;
        if resolved.endpoint.protocol != SelfHostedProtocol::Hysteria2 {
            return Err(schema_err(
                "Shadowsocks 或非 Hysteria2 节点不套用 TLS，不支持可信证书指纹绑定。",
            ));
        }
        if resolved.raw_outbound.get("detour").is_some()
            || resolved.raw_outbound["tls"]["disable_sni"] == true
            || ["certificate_path", "utls", "reality"]
                .iter()
                .any(|k| resolved.raw_outbound["tls"].get(*k).is_some())
        {
            return Err(schema_err(
                "该 Hysteria2 节点包含不兼容的 detour 或 TLS 参数，无法应用叶证书指纹固定。",
            ));
        }

        let remote_command = format!("sh -s -- cert-fetch {}", resolved.endpoint.server_port);
        let output = self
            .self_hosted
            .ssh
            .execute(SshCommandRequest {
                target: ssh_target.clone(),
                remote_command,
                stdin_script: CERT_FETCH_SCRIPT.to_string(),
                timeout: AUDIT_TIMEOUT,
            })
            .await?;

        let fetched: RemoteCertFetchPayload =
            serde_json::from_str(output.stdout.trim()).map_err(|e| {
                RouteError::new(
                    FailureStage::NetProbe,
                    "无法解析远端叶证书指纹响应。",
                )
                .with_detail(sanitize_ssh_message(&e.to_string(), 200))
            })?;
        let ssh_leaf_sha256 = normalize_sha256_hex(&fetched.leaf_sha256)?;

        let handshake = match &self.self_hosted.handshake_override {
            Some(hook) => hook(&resolved.raw_outbound, &ssh_leaf_sha256)?,
            None => pinning::verify_leaf_handshake(&resolved.raw_outbound, &ssh_leaf_sha256).await?,
        };

        let existing_pin_sha256 = binding
            .trusted_cert_pin
            .as_ref()
            .map(|p| p.leaf_sha256.clone());
        let drift_detected = existing_pin_sha256
            .as_deref()
            .is_some_and(|old| !old.eq_ignore_ascii_case(&ssh_leaf_sha256));

        let verification_token = format!("pinv-{}", uuid::Uuid::new_v4());
        let expires_at = Utc::now() + chrono::Duration::seconds(TOKEN_TTL_SECS);
        let subject_cn = fetched
            .subject_cn
            .map(|s| sanitize_ssh_message(&s, 120))
            .filter(|s| !s.is_empty());
        let not_after = fetched
            .not_after
            .map(|s| sanitize_ssh_message(&s, 64))
            .filter(|s| !s.is_empty());

        let mut pending = self.self_hosted.pending_pins.lock().await;
        let now = Utc::now();
        pending.retain(|_, v| v.expires_at > now);
        pending.insert(
            verification_token.clone(),
            PendingPinVerification {
                binding_id: binding.id.clone(),
                profile_id: profile_id.to_string(),
                node_tag: node_tag.to_string(),
                endpoint: resolved.endpoint.clone(),
                ssh_target,
                leaf_sha256: ssh_leaf_sha256.clone(),
                pin_only: handshake.pin_only,
                subject_cn: subject_cn.clone(),
                not_after: not_after.clone(),
                expires_at,
            },
        );

        Ok(CertPinVerification {
            verification_token,
            profile_id: profile_id.to_string(),
            node_tag: node_tag.to_string(),
            endpoint: resolved.endpoint,
            ssh_leaf_sha256,
            spki_sha256_b64: fetched
                .spki_sha256_b64
                .map(|s| sanitize_ssh_message(&s, 64))
                .filter(|s| !s.is_empty()),
            handshake_matched: true,
            name_matched: handshake.name_matched,
            pin_only: handshake.pin_only,
            subject_cn,
            not_after,
            days_until_expiry: fetched.days_until_expiry,
            existing_pin_sha256,
            drift_detected,
            expires_at,
        })
    }

    /// Step 2 of trusted cert fingerprint binding: explicitly commits a verified single-use token.
    /// Never auto-replaces on drift; requires explicit user confirmation.
    pub async fn apply_self_hosted_cert_pin(
        &self,
        verification_token: &str,
        confirm: bool,
        reload_if_active: bool,
    ) -> RouteResult<CertPinApplyResult> {
        if !confirm {
            return Err(schema_err("应用可信证书指纹需要显式确认。"));
        }
        let pending = {
            let mut map = self.self_hosted.pending_pins.lock().await;
            let now = Utc::now();
            map.retain(|_, v| v.expires_at > now);
            map.remove(verification_token.trim())
                .ok_or_else(|| schema_err("证书核验凭证已过期或不存在，请重新核验指纹。"))?
        };
        if pending.endpoint.protocol != SelfHostedProtocol::Hysteria2 {
            return Err(schema_err("仅 Hysteria2 节点支持可信证书指纹绑定。"));
        }

        // Re-verify the outbound in this local profile still points to the same real endpoint.
        let resolved = self
            .resolve_profile_outbound(&pending.profile_id, &pending.node_tag)
            .await?;
        if !resolved.endpoint.matches_endpoint(&pending.endpoint) {
            return Err(schema_err(
                "节点端点在核验后已发生变化，已中止应用，请重新核验。",
            ));
        }

        let updated_binding = {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            let mut records = guard.self_hosted_records.clone();
            let rec = records
                .iter_mut()
                .find(|r| {
                    r.id == pending.binding_id
                        && r.profile_id == pending.profile_id
                        && r.endpoint.matches_endpoint(&pending.endpoint)
                })
                .ok_or_else(|| schema_err("自建节点绑定已变更，请重新核验。"))?;
            if rec.ssh.as_ref() != Some(&pending.ssh_target) {
                return Err(schema_err("SSH 绑定信息已变更，请重新核验。"));
            }
            let now = Utc::now();
            rec.trusted_cert_pin = Some(TrustedCertPin {
                leaf_sha256: pending.leaf_sha256.clone(),
                pin_only: pending.pin_only,
                bound_at: now,
                verified_via_ssh_host: pending.ssh_target.host.clone(),
                subject_cn: pending.subject_cn.clone(),
                not_after: pending.not_after.clone(),
            });
            rec.updated_at = now;
            let saved = rec.clone();
            vault::save_json_atomic(&guard.paths.self_hosted_nodes, &records)?;
            guard.self_hosted_records = records;
            sync_local_trusted_pins_locked(&mut guard)?;
            let _ = guard.edit_profile(&pending.profile_id, |p| {
                p.requires_certificate_probe = true;
            });
            self.publish_locked(&mut guard);
            saved
        };

        let (reloaded, reload_note) = if reload_if_active {
            self.reload_after_pin_change(&pending.profile_id, "已保存").await
        } else {
            (false, None)
        };

        Ok(CertPinApplyResult {
            binding: updated_binding,
            reloaded,
            reload_note,
        })
    }

    /// Revokes a previously bound local trusted cert pin for this node.
    pub async fn revoke_self_hosted_cert_pin(
        &self,
        profile_id: &str,
        node_tag: &str,
        reload_if_active: bool,
    ) -> RouteResult<CertPinRevokeResult> {
        let tag = validate_node_tag(node_tag)?.to_string();
        let resolved = self.resolve_profile_outbound(profile_id, &tag).await?;

        {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            let mut records = guard.self_hosted_records.clone();
            let rec = records
                .iter_mut()
                .find(|r| {
                    r.profile_id == profile_id && r.endpoint.matches_endpoint(&resolved.endpoint)
                })
                .ok_or_else(|| schema_err("未找到该节点的自建绑定记录。"))?;
            if rec.trusted_cert_pin.is_none() {
                return Err(schema_err("该节点当前未绑定本地可信证书指纹。"));
            }
            rec.trusted_cert_pin = None;
            rec.updated_at = Utc::now();
            vault::save_json_atomic(&guard.paths.self_hosted_nodes, &records)?;
            guard.self_hosted_records = records;
            sync_local_trusted_pins_locked(&mut guard)?;
            self.publish_locked(&mut guard);
        }

        // Recompute requires_certificate_probe cleanly via zero-copy cached compile.
        if let Ok(compiled) = self.preview_compile_cached(profile_id).await {
            let requires_probe = pinning::required(&compiled.output().compiled_json);
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            let _ = guard.edit_profile(profile_id, |p| {
                p.requires_certificate_probe = requires_probe;
            });
            self.publish_locked(&mut guard);
        }

        let (reloaded, reload_note) = if reload_if_active {
            self.reload_after_pin_change(profile_id, "已撤销").await
        } else {
            (false, None)
        };
        Ok(CertPinRevokeResult {
            status: self.get_self_hosted_node_status(profile_id, &tag).await?,
            reloaded,
            reload_note,
        })
    }

    /// A running kernel keeps the pins it was started with. Say so whenever the
    /// change has not reached it.
    async fn reload_after_pin_change(&self, profile_id: &str, change: &str) -> (bool, Option<String>) {
        let (user, tun) = {
            let guard = self.data.read().await;
            (
                guard.active_kernel.as_ref().is_some_and(|k| k.profile_id == profile_id),
                matches!(
                    &guard.snapshot.tun,
                    TunState::Active { profile_id: Some(pid), .. } if pid == profile_id
                ),
            )
        };
        if user {
            match self.start_or_reload_profile(profile_id).await {
                Ok(_) => (true, None),
                Err(e) => (
                    false,
                    Some(format!(
                        "指纹{change}，但自动重载运行内核失败（{}）；重启内核后将生效。",
                        e.message
                    )),
                ),
            }
        } else if tun {
            (false, Some(format!("指纹{change}；当前由 TUN 接管流量，请重新开启 TUN 使更改生效。")))
        } else {
            (false, None)
        }
    }

    /// The retest goes through the running kernel by node name. That proves the
    /// maintained server works only if the running configuration still maps the
    /// name to this endpoint, which an edited but not reloaded profile may not.
    async fn local_kernel_serves(
        &self,
        profile_id: &str,
        node_tag: &str,
        endpoint: &SelfHostedEndpoint,
    ) -> bool {
        if self.self_hosted.forwarding_override.is_some() {
            return true;
        }
        let path = {
            let guard = self.data.read().await;
            let tun_ready = guard.snapshot.tun_proxy_ready
                && matches!(
                    &guard.snapshot.tun,
                    TunState::Active { profile_id: Some(pid), .. } if pid == profile_id
                );
            let user_ready = guard.snapshot.kernel_ready
                && guard
                    .active_kernel
                    .as_ref()
                    .is_some_and(|k| k.profile_id == profile_id);
            if tun_ready {
                guard.paths.run_dir.join(format!("{profile_id}.tun.json"))
            } else if user_ready {
                guard.paths.profile_runtime_path(profile_id)
            } else {
                return false;
            }
        };
        let running = tokio::task::spawn_blocking(move || {
            vault::reject_symlink(&path).ok()?;
            serde_json::from_slice::<Value>(&std::fs::read(&path).ok()?).ok()
        })
        .await
        .ok()
        .flatten();
        running.is_some_and(|doc| running_config_matches_endpoint(&doc, node_tag, endpoint))
    }

    async fn retest_selected_node_forwarding(&self, node_tag: &str) -> RouteResult<u64> {
        if let Some(hook) = &self.self_hosted.forwarding_override {
            return hook(node_tag);
        }
        match self.test_proxy_delay(node_tag).await {
            Ok(ms) if ms > 0 => Ok(ms),
            _ => {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                let ms = self.test_proxy_delay(node_tag).await?;
                if ms == 0 {
                    return Err(RouteError::new(
                        FailureStage::ApiProbe,
                        "选定节点转发复测未返回有效延迟。",
                    ));
                }
                Ok(ms)
            }
        }
    }

    /// Generates a deterministic minimal-scope hardening preview bound to a fresh read-only audit.
    pub async fn preview_self_hosted_hardening(
        &self,
        profile_id: &str,
        node_tag: &str,
        rollback_window_secs: Option<u64>,
    ) -> RouteResult<HardeningPreview> {
        let (resolved, binding, ssh_target) = self.require_bound_ssh(profile_id, node_tag).await?;
        let cached = {
            let map = self.self_hosted.audits.lock().await;
            map.get(&binding.id).cloned()
        }
        .ok_or_else(|| schema_err("请先执行一次只读安全体检，再预览一键加固方案。"))?;

        let age_secs = (Utc::now() - cached.report.audited_at).num_seconds();
        if !(-30..=AUDIT_FRESHNESS_SECS).contains(&age_secs) {
            return Err(schema_err(
                "上次体检结果已过期（超过 5 分钟），请重新执行只读体检后再预览加固。",
            ));
        }
        if cached.ssh_target != ssh_target || !cached.report.endpoint.matches_endpoint(&resolved.endpoint) {
            return Err(schema_err(
                "节点端点或 SSH 绑定在上次体检后已变化，请重新执行只读体检。",
            ));
        }

        let kernel_ready = self.local_kernel_serves(profile_id, node_tag, &resolved.endpoint).await;
        let (preview, dropin_content, expected_directives) =
            build_hardening_preview(&cached.report, rollback_window_secs, kernel_ready)?;

        if preview.eligible {
            let check_mode = check_mode_token(&cached.report.deployment)
                .ok_or_else(|| schema_err("无法确认远端 sing-box 启动配置模式，已拒绝加固。"))?;
            let state_digest = cached
                .report
                .deployment
                .state_digest
                .clone()
                .ok_or_else(|| schema_err("缺少远端配置与 unit 状态摘要，请重新体检。"))?;
            let mut plans = self.self_hosted.pending_plans.lock().await;
            let now = Utc::now();
            plans.retain(|_, p| p.expires_at > now);
            plans.insert(
                preview.plan_id.clone(),
                PendingHardeningPlan {
                    binding_id: binding.id,
                    profile_id: profile_id.to_string(),
                    node_tag: node_tag.to_string(),
                    endpoint: resolved.endpoint,
                    ssh_target,
                    audit_id: cached.report.audit_id,
                    audit_digest: cached.report.audit_digest,
                    state_digest,
                    recovery_digest: cached.report.deployment.recovery_digest,
                    check_mode,
                    rollback_window_secs: preview.rollback_window_secs,
                    dropin_content,
                    expected_directives,
                    expires_at: preview.expires_at,
                },
            );
        }

        Ok(preview)
    }

    async fn persist_last_backup_id(&self, binding_id: &str, backup_id: &str) {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        let mut records = guard.self_hosted_records.clone();
        if let Some(rec) = records.iter_mut().find(|r| r.id == binding_id) {
            rec.last_backup_id = Some(backup_id.to_string());
            rec.updated_at = Utc::now();
            if vault::save_json_atomic(&guard.paths.self_hosted_nodes, &records).is_ok() {
                guard.self_hosted_records = records;
            }
        }
    }

    /// Executes an explicitly confirmed, fresh-audit-bound minimal hardening plan with:
    /// 1) Backup + `sing-box check` + server-side independent timed rollback armed BEFORE change
    /// 2) Service-exclusive systemd drop-in + optional config chmod + reload/restart
    /// 3) Post-apply SSH audit verification + actual selected node forwarding retest
    /// 4) Disarm timer ONLY if both pass; immediate rollback or server auto-rollback on failure/disconnect
    pub async fn apply_self_hosted_hardening(
        &self,
        plan_id: &str,
        confirm: bool,
    ) -> RouteResult<HardeningApplyResult> {
        self.apply_hardening_with_progress(plan_id, confirm, |_| {}).await
    }

    pub async fn apply_hardening_with_progress(
        &self,
        plan_id: &str,
        confirm: bool,
        progress: impl Fn(&'static str) + Send + Sync,
    ) -> RouteResult<HardeningApplyResult> {
        if !confirm {
            return Err(schema_err("一键加固必须经过明确预览与显式确认后方可执行。"));
        }

        let _mutate = self.self_hosted.mutate_lock.lock().await;
        let plan = {
            let mut plans = self.self_hosted.pending_plans.lock().await;
            let now = Utc::now();
            plans.retain(|_, p| p.expires_at > now);
            plans
                .remove(plan_id.trim())
                .ok_or_else(|| schema_err("加固预览已过期或无效，请重新体检并生成预览。"))?
        };

        // Re-verify fresh audit binding and current target before sending any SSH command.
        let (resolved, binding, ssh_target) = self
            .require_bound_ssh(&plan.profile_id, &plan.node_tag)
            .await?;
        if binding.id != plan.binding_id
            || ssh_target != plan.ssh_target
            || !resolved.endpoint.matches_endpoint(&plan.endpoint)
        {
            return Err(schema_err("自建节点绑定或端点已发生变化，已取消执行加固。"));
        }
        let audited_at = {
            let audits = self.self_hosted.audits.lock().await;
            let cached = audits
                .get(&plan.binding_id)
                .ok_or_else(|| schema_err("缺少关联的新鲜体检记录，请重新执行只读体检。"))?;
            let age_secs = (Utc::now() - cached.report.audited_at).num_seconds();
            if cached.report.audit_id != plan.audit_id
                || cached.report.audit_digest != plan.audit_digest
                || cached.report.deployment.state_digest.as_deref() != Some(plan.state_digest.as_str())
                || !(-30..=AUDIT_FRESHNESS_SECS).contains(&age_secs)
            {
                return Err(schema_err("体检记录已过期或已更新，请重新生成加固预览。"));
            }
            cached.report.audited_at
        };
        if !self.local_kernel_serves(&plan.profile_id, &plan.node_tag, &plan.endpoint).await {
            return Err(schema_err(
                "本地内核未按当前配置运行该节点，无法执行转发复测，已拒绝执行加固。请重新加载配置后重试。",
            ));
        }

        #[cfg(target_os="macos")]
        progress("protect");
        let backup_id = make_backup_id();
        let intent = maintenance::Intent {
            backup_id:&backup_id, digest:plan.recovery_digest.as_deref(), window:plan.rollback_window_secs,
        };
        let lease = self.begin_maintenance(&plan.profile_id, &plan.node_tag, &plan.endpoint, &binding, &ssh_target,intent).await?;
        let lease = self.prepare_maintenance_write(lease, audited_at, Some(plan.expires_at)).await?;
        let mut transport = ssh_target.clone();
        if lease.is_some() { transport.direct_management = false; }
        let started = tokio::time::Instant::now();
        let mut result = self.execute_hardening(&plan, &binding, transport.clone(), backup_id, &progress).await;
        if let Some(lease) = lease {
            let mut restore = false;
            if let Ok(res) = &mut result {
                use HardeningOutcomeStatus::*;
                match res.status {
                    AppliedVerified => restore = res.ssh_verified && res.forwarding_verified,
                    AbortedBeforeChange => restore = self.retest_selected_node_forwarding(&plan.node_tag).await.is_ok(),
                    PendingServerAutoRollback | RolledBackAfterFailure => {
                        if res.status == PendingServerAutoRollback {
                            progress("waiting");
                            tokio::time::sleep_until(started + Duration::from_secs(plan.rollback_window_secs + 3)).await;
                        }
                        progress("verify_recovery");
                        for attempt in 0..3 {
                            if attempt > 0 { tokio::time::sleep(Duration::from_secs(5)).await; }
                            if let Ok(report) = self.run_readonly_audit_with_target(&binding, &plan.endpoint, &plan.node_tag, &transport).await
                                && let Some(digest) = plan.recovery_digest.as_deref()
                                && maintenance::restored(&report, res.backup_id.as_deref(), digest)
                                && let Ok(ms) = self.retest_selected_node_forwarding(&plan.node_tag).await
                            {
                                restore = true;
                                res.status = RolledBackAfterFailure;
                                res.summary = "已核实本次备份回滚，原配置、服务和节点转发均已恢复。".into();
                                res.ssh_verified = true;
                                res.forwarding_verified = true;
                                res.forwarding_delay_ms = Some(ms);
                                res.disarmed_auto_rollback = true;
                                self.self_hosted.audits.lock().await.insert(binding.id.clone(), CachedAudit {
                                    report: report.clone(), ssh_target: ssh_target.clone()
                                });
                                res.post_audit = Some(report);
                                break;
                            }
                        }
                        if !restore {
                            res.summary = "尚未核实本次备份回滚和原线路状态，请重新体检。".into();
                            res.ssh_verified = false;
                            res.forwarding_verified = false;
                            res.forwarding_delay_ms = None;
                        }
                    }
                }
            }
            progress("restore_route");
            let note = lease.finish(self,restore).await;
            match &mut result {
                Ok(res) => res.summary.push_str(&note),
                Err(e) => e.message.push_str(&note),
            }
        }
        result
    }

    // System authorization and backup route verification may outlive the audit.
    // No remote write has occurred yet, so an expired request can safely return.
    async fn prepare_maintenance_write(
        &self,
        mut lease: Option<maintenance::Lease>,
        audited_at: DateTime<Utc>,
        plan_expiry: Option<DateTime<Utc>>,
    ) -> RouteResult<Option<maintenance::Lease>> {
        let fresh = || {
            let now = Utc::now();
            (-30..=AUDIT_FRESHNESS_SECS).contains(&(now - audited_at).num_seconds())
                && plan_expiry.is_none_or(|deadline| now < deadline)
        };
        if fresh() {
            if let Some(active) = &mut lease {
                active.mark_write().await?;
            }
            if fresh() {
                return Ok(lease);
            }
        }
        let mut err = schema_err("体检或预览已过期，未修改服务器。请重新体检。");
        if let Some(lease) = lease {
            err.message.push_str(&lease.finish(self, true).await);
        }
        Err(err)
    }

    async fn execute_hardening(
        &self, plan: &PendingHardeningPlan, binding: &SelfHostedNodeRecord, ssh_target: SshTargetConfig,
        backup_id: String,
        progress: &(impl Fn(&'static str) + Send + Sync),
    ) -> RouteResult<HardeningApplyResult> {
        validate_backup_id(&backup_id)?;
        self.self_hosted.audits.lock().await.remove(&binding.id);
        let apply_script = build_hardening_apply_script(&plan.dropin_content);
        let apply_cmd = format!(
            "sh -s -- apply {} {} {} {}",
            backup_id, plan.rollback_window_secs, plan.check_mode, plan.state_digest
        );

        progress("apply");
        let apply_exec = self
            .self_hosted
            .ssh
            .execute(SshCommandRequest {
                target: ssh_target.clone(),
                remote_command: apply_cmd,
                stdin_script: apply_script,
                timeout: HARDENING_TIMEOUT,
            })
            .await;

        let apply_payload = match apply_exec.and_then(|out| parse_apply_response(&out.stdout, &backup_id)) {
            Ok(payload) => payload,
            Err(err) => {
                // Connection dropped or timed out mid-apply; server-side independent timer
                // protects recovery if it had already been armed.
                self.persist_last_backup_id(&binding.id, &backup_id).await;
                return Ok(HardeningApplyResult {
                    status: HardeningOutcomeStatus::PendingServerAutoRollback,
                    backup_id: Some(backup_id),
                    rollback_window_secs: plan.rollback_window_secs,
                    ssh_verified: false,
                    forwarding_verified: false,
                    forwarding_delay_ms: None,
                    disarmed_auto_rollback: false,
                    summary: format!(
                        "未能确认加固结果。若服务端已启动保护计时器，将在 {} 秒内独立自动回滚。",
                        plan.rollback_window_secs
                    ),
                    detail: Some(err.to_string()),
                    post_audit: None,
                });
            }
        };

        if !apply_payload.ok {
            let err_code = apply_payload.error.as_deref().unwrap_or("aborted");
            let rollback_failed = err_code.contains("rollback_failed");
            if apply_payload.rolled_back || rollback_failed {
                let effective_backup = backup_id;
                self.persist_last_backup_id(&binding.id, &effective_backup)
                    .await;
                return Ok(HardeningApplyResult {
                    status: if rollback_failed {
                        HardeningOutcomeStatus::PendingServerAutoRollback
                    } else {
                        HardeningOutcomeStatus::RolledBackAfterFailure
                    },
                    backup_id: Some(effective_backup),
                    rollback_window_secs: plan.rollback_window_secs,
                    ssh_verified: false,
                    forwarding_verified: false,
                    forwarding_delay_ms: None,
                    disarmed_auto_rollback: apply_payload.rolled_back && !rollback_failed,
                    summary: if rollback_failed {
                        "远端应用失败且立即回滚未能确认恢复。服务端定时器到期后会再试一次，请稍后重新体检；仍未恢复时执行手动恢复。".into()
                    } else {
                        "远端配置校验或服务重启失败，服务端已自动回滚至变更前状态。".into()
                    },
                    detail: apply_payload.error,
                    post_audit: None,
                });
            }
            return Ok(HardeningApplyResult {
                status: HardeningOutcomeStatus::AbortedBeforeChange,
                backup_id: None,
                rollback_window_secs: plan.rollback_window_secs,
                ssh_verified: false,
                forwarding_verified: false,
                forwarding_delay_ms: None,
                disarmed_auto_rollback: true,
                summary: match err_code {
                    "remote_state_changed" => {
                        "远端配置或 systemd 单元在体检后已变化，已中止加固且未作任何修改。".into()
                    }
                    "operation_in_progress" | "rollback_already_pending" => {
                        "远端存在进行中的加固或待触发的回滚任务，已拒绝并发执行。".into()
                    }
                    "rollback_timer_arm_failed" | "rollback_timer_not_ready" => {
                        "服务端独立回滚定时器未能就绪，已在修改前安全中止。".into()
                    }
                    "backup_not_newest" => {
                        "服务器上已有时间更晚的备份，通常是本机时间偏慢。请校准时间后重试，未作任何修改。".into()
                    }
                    _ => "远端前置条件校验未通过，未对服务进行修改。".into(),
                },
                detail: apply_payload.error,
                post_audit: None,
            });
        }

        let effective_backup = backup_id;
        self.persist_last_backup_id(&binding.id, &effective_backup)
            .await;

        progress("ssh");
        // Post-apply Step 1: SSH read-only audit verification
        let post_audit_res = self
            .run_readonly_audit_with_target(binding, &plan.endpoint, &plan.node_tag, &ssh_target)
            .await;
        let (ssh_verified, post_audit, ssh_err) = match post_audit_res {
            Ok(report) => {
                let ok = report.deployment.unit_active_state == "active"
                    && report.isolation.nodalroute_dropin_present
                    && verify_applied_directives(&report.isolation, &plan.expected_directives);
                let err = (!ok).then(|| {
                    "SSH 复核未确认 sing-box.service 处于启用并生效全部新增安全指令。".to_string()
                });
                (ok, Some(report), err)
            }
            Err(e) => (false, None, Some(e.to_string())),
        };

        progress("forward");
        // Post-apply Step 2: Actual selected node forwarding retest
        let (forwarding_verified, forwarding_delay_ms, fwd_err) =
            match self.retest_selected_node_forwarding(&plan.node_tag).await {
                Ok(ms) => (true, Some(ms), None),
                Err(e) => (false, None, Some(e.to_string())),
            };

        if ssh_verified && forwarding_verified {
            // Both verified -> disarm server-side timed rollback under lock & deadline check!
            progress("disarm");
            // The reply may be lost after the server committed. The script answers a
            // repeated commit of the same backup, so ask once more before reporting.
            let mut attempt = 0;
            let (disarm_res, parsed_disarm) = loop {
                attempt += 1;
                let res = self
                    .self_hosted
                    .ssh
                    .execute(SshCommandRequest {
                        target: ssh_target.clone(),
                        remote_command: format!("sh -s -- disarm {effective_backup}"),
                        stdin_script: HARDENING_DISARM_SCRIPT.to_string(),
                        timeout: AUDIT_TIMEOUT,
                    })
                    .await;
                let parsed = res
                    .as_ref()
                    .ok()
                    .and_then(|o| serde_json::from_str::<RemoteDisarmPayload>(o.stdout.trim()).ok());
                if parsed.is_some() || attempt == 2 {
                    break (res, parsed);
                }
            };
            let disarmed = parsed_disarm.as_ref().is_some_and(|p| p.ok && p.disarmed && p.backup_id.as_deref() == Some(effective_backup.as_str()));

            if disarmed {
                // The commit moves the change to its permanent file, so the earlier
                // report no longer describes the server. Read it back.
                let post_audit = self
                    .run_readonly_audit_with_target(binding, &plan.endpoint, &plan.node_tag, &ssh_target)
                    .await
                    .ok()
                    .filter(|r| {
                        r.deployment.unit_active_state == "active"
                            && verify_applied_directives(&r.isolation, &plan.expected_directives)
                    });
                if let Some(ref report) = post_audit {
                    self.self_hosted.audits.lock().await.insert(
                        binding.id.clone(),
                        CachedAudit {
                            report: report.clone(),
                            ssh_target: plan.ssh_target.clone(),
                        },
                    );
                }
                return Ok(HardeningApplyResult {
                    status: HardeningOutcomeStatus::AppliedVerified,
                    backup_id: Some(effective_backup),
                    rollback_window_secs: plan.rollback_window_secs,
                    ssh_verified: true,
                    forwarding_verified: true,
                    forwarding_delay_ms,
                    disarmed_auto_rollback: true,
                    summary: if post_audit.is_some() {
                        "最小范围加固已应用，SSH 与维护目标节点的实际转发复测均已通过，服务端定时回滚已解除。".into()
                    } else {
                        "加固已通过复测并提交，但提交后的回读未确认。请重新体检。".into()
                    },
                    detail: None,
                    post_audit,
                });
            }

            let disarm_err_code = parsed_disarm.as_ref().and_then(|p| p.error.as_deref());
            let already_rolled = disarm_err_code == Some("already_rolled_back");
            return Ok(HardeningApplyResult {
                status: if already_rolled {
                    HardeningOutcomeStatus::RolledBackAfterFailure
                } else {
                    HardeningOutcomeStatus::PendingServerAutoRollback
                },
                backup_id: Some(effective_backup),
                rollback_window_secs: plan.rollback_window_secs,
                ssh_verified: true,
                forwarding_verified: true,
                forwarding_delay_ms,
                disarmed_auto_rollback: false,
                summary: if already_rolled {
                    "提交确认已超过回滚窗口，服务端定时器已自动回滚至变更前状态。".into()
                } else {
                    format!(
                        "复测通过，但未能确认解除服务端定时回滚。{} 秒窗口到期后请重新体检，核对加固是否保留。",
                        plan.rollback_window_secs
                    )
                },
                detail: disarm_err_code
                    .map(str::to_owned)
                    .or_else(|| disarm_res.err().map(|e| e.to_string())),
                post_audit,
            });
        }

        // Verification failed -> attempt immediate rollback over SSH (never kills running rollback service)
        let failure_detail = [ssh_err, fwd_err]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" | ");
        progress("rollback");
        let rb_res = self
            .self_hosted
            .ssh
            .execute(SshCommandRequest {
                target: ssh_target.clone(),
                remote_command: format!("sh -s -- rollback {effective_backup} post_fail"),
                stdin_script: HARDENING_ROLLBACK_SCRIPT.to_string(),
                timeout: HARDENING_TIMEOUT,
            })
            .await;
        let rolled_back_now = rb_res
            .as_ref()
            .ok()
            .and_then(|o| serde_json::from_str::<RemoteRollbackPayload>(o.stdout.trim()).ok())
            .is_some_and(|p| p.confirms(&effective_backup));

        if rolled_back_now {
            let refreshed = self
                .run_readonly_audit_with_target(binding, &plan.endpoint, &plan.node_tag, &ssh_target)
                .await
                .ok();
            if let Some(ref r) = refreshed {
                self.self_hosted.audits.lock().await.insert(
                    binding.id.clone(),
                    CachedAudit {
                        report: r.clone(),
                        ssh_target: plan.ssh_target.clone(),
                    },
                );
            }
            return Ok(HardeningApplyResult {
                status: HardeningOutcomeStatus::RolledBackAfterFailure,
                backup_id: Some(effective_backup),
                rollback_window_secs: plan.rollback_window_secs,
                ssh_verified,
                forwarding_verified,
                forwarding_delay_ms,
                disarmed_auto_rollback: true,
                summary: "变更后复测未通过，已通过 SSH 立即回滚至备份状态并恢复 sing-box.service。".into(),
                detail: Some(failure_detail),
                post_audit: refreshed,
            });
        }

        Ok(HardeningApplyResult {
            status: HardeningOutcomeStatus::PendingServerAutoRollback,
            backup_id: Some(effective_backup),
            rollback_window_secs: plan.rollback_window_secs,
            ssh_verified,
            forwarding_verified,
            forwarding_delay_ms,
            disarmed_auto_rollback: false,
            summary: format!(
                "变更后复测失败且无法经 SSH 立即回滚，服务器独立定时回滚将在 {} 秒内自动恢复原配置。",
                plan.rollback_window_secs
            ),
            detail: Some(failure_detail),
            post_audit,
        })
    }

    /// Manually restores a backed-up hardening snapshot on the remote server and re-verifies.
    pub async fn rollback_self_hosted_hardening(
        &self,
        profile_id: &str,
        node_tag: &str,
        target_backup: String,
        audit_id: &str,
    ) -> RouteResult<HardeningRollbackResult> {
        let _mutate = self.self_hosted.mutate_lock.lock().await;
        let (resolved, binding, ssh_target) = self.require_bound_ssh(profile_id, node_tag).await?;
        validate_backup_id(&target_backup)?;
        // The confirmation belongs to one observed backup on one verified SSH target.
        let audited_at = {
            let mut audits = self.self_hosted.audits.lock().await;
            let cached = audits.get(&binding.id).ok_or_else(|| schema_err("请重新体检以核实服务器备份。"))?;
            let report = &cached.report;
            if cached.ssh_target != ssh_target
                || !report.endpoint.matches_endpoint(&resolved.endpoint)
                || report.audit_id != audit_id
                || report.isolation.restorable_backup_id.as_deref() != Some(target_backup.as_str())
                || !(-30..=AUDIT_FRESHNESS_SECS).contains(&(Utc::now() - report.audited_at).num_seconds())
            {
                return Err(schema_err("服务器或备份状态已变化，请重新体检并确认最新备份。"));
            }
            let audited_at = report.audited_at;
            audits.remove(&binding.id);
            audited_at
        };

        let intent = maintenance::Intent { backup_id:&target_backup, digest:None, window:0 };
        let lease = self.begin_maintenance(profile_id, node_tag, &resolved.endpoint, &binding, &ssh_target,intent).await?;
        let lease = self.prepare_maintenance_write(lease, audited_at, None).await?;
        let mut transport = ssh_target.clone();
        if lease.is_some() { transport.direct_management = false; }
        let mut result = self.execute_restore(&binding, &resolved.endpoint, node_tag, transport, target_backup).await;
        if let Some(lease) = lease {
            let restore = result.as_ref().is_ok_and(|res| res.restored && res.ssh_verified && res.forwarding_verified == Some(true));
            let note = lease.finish(self, restore).await;
            match &mut result {
                Ok(res) => res.summary.push_str(&note),
                Err(e) => e.message.push_str(&note),
            }
        }
        result
    }

    async fn execute_restore(&self, binding: &SelfHostedNodeRecord, endpoint:&SelfHostedEndpoint, node_tag:&str,
        ssh_target:SshTargetConfig, target_backup:String) -> RouteResult<HardeningRollbackResult> {
        let profile_id = &binding.profile_id;
        let out = self
            .self_hosted
            .ssh
            .execute(SshCommandRequest {
                target: ssh_target.clone(),
                remote_command: format!("sh -s -- rollback {target_backup} manual"),
                stdin_script: HARDENING_ROLLBACK_SCRIPT.to_string(),
                timeout: HARDENING_TIMEOUT,
            })
            .await?;
        let parsed: RemoteRollbackPayload =
            serde_json::from_str(out.stdout.trim()).map_err(|e| {
                RouteError::new(FailureStage::Rollback, "无法解析远端手动恢复结果。")
                    .with_detail(sanitize_ssh_message(&e.to_string(), 200))
            })?;
        if !parsed.confirms(&target_backup) {
            let reason = match parsed.error.as_deref() {
                Some("stale_backup_rejected") => "该备份不是当前生效的加固，未执行恢复。请重新体检后重试。",
                Some("dropin_changed") => "加固文件在应用后被其他程序或人员修改，已保留现有内容，未执行恢复。请在服务器上核对。",
                Some("backup_already_restored") => "该备份已恢复过，请勿重复回滚。",
                _ => "远端手动恢复未确认成功，请在服务器本机检查 /var/backups/nodalroute-sing-box。",
            };
            let mut err = RouteError::new(FailureStage::Rollback, reason);
            if let Some(code) = parsed.error {
                err = err.with_detail(code);
            }
            return Err(err);
        }

        let post_audit = self
            .run_readonly_audit_with_target(binding, endpoint, node_tag, &ssh_target)
            .await
            .ok();
        let restored =
            post_audit.as_ref().is_some_and(|r| r.isolation.backup_restored(&target_backup));
        let ssh_verified = restored && post_audit
            .as_ref()
            .is_some_and(|r| r.deployment.unit_active_state == "active");
        if let Some(ref report) = post_audit {
            self.self_hosted.audits.lock().await.insert(
                binding.id.clone(),
                CachedAudit {
                    report: report.clone(),
                    ssh_target: binding.ssh.clone().unwrap_or(ssh_target),
                },
            );
        }

        let (forwarding_verified, forwarding_delay_ms) =
            if self.local_kernel_serves(profile_id, node_tag, endpoint).await {
                match self.retest_selected_node_forwarding(node_tag).await {
                    Ok(ms) => (Some(true), Some(ms)),
                    Err(_) => (Some(false), None),
                }
            } else {
                (None, None)
            };

        Ok(HardeningRollbackResult {
            backup_id: target_backup,
            restored,
            ssh_verified,
            forwarding_verified,
            forwarding_delay_ms,
            summary: if ssh_verified {
                "已按备份恢复 sing-box.service 配置并确认服务运行正常。".into()
            } else {
                "已执行恢复脚本，但未能确认本次备份已恢复且服务正常，请重新体检核对。".into()
            },
            post_audit,
        })
    }

    async fn monitor_lock_for(&self, binding_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.self_hosted.monitor_locks.lock().await;
        locks
            .entry(binding_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Collects a strictly read-only server monitoring sample over hardened system OpenSSH
    /// for an explicitly bound self-hosted node (SS2022 TCP / Hysteria2 UDP).
    /// Never modifies remote state, never installs agents, and never reads passwords/private keys.
    pub async fn monitor_self_hosted_node(
        &self,
        profile_id: &str,
        node_tag: &str,
        reset_baseline: bool,
    ) -> RouteResult<SelfHostedMonitorSample> {
        let tag = validate_node_tag(node_tag)?.to_string();
        let (resolved, binding, ssh_target) = self.require_bound_ssh(profile_id, &tag).await?;
        if !matches!(
            resolved.endpoint.protocol,
            SelfHostedProtocol::Shadowsocks | SelfHostedProtocol::Hysteria2
        ) {
            return Err(schema_err(
                "当前服务器监控仅支持 Shadowsocks 2022（TCP）与 Hysteria2（UDP）自建节点。",
            ));
        }

        // Serialize per-binding monitor calls so overlapping requests never corrupt counter baselines.
        let binding_lock = self.monitor_lock_for(&binding.id).await;
        let _guard = binding_lock.lock().await;
        let gen_before = self.self_hosted.binding_generation(&binding.id);

        // Re-verify binding, real endpoint, and SSH target AFTER acquiring the lock so a queued
        // request never executes an outdated SSH target or unbound node.
        let (pre_resolved, pre_binding, pre_ssh) = self
            .require_bound_ssh(profile_id, &tag)
            .await
            .map_err(|_| {
                schema_err("监控等待期间该自建节点已解绑或 SSH 绑定已移除，已中止采样。")
            })?;
        if pre_binding.id != binding.id
            || pre_ssh != ssh_target
            || !pre_resolved.endpoint.matches_endpoint(&resolved.endpoint)
        {
            return Err(schema_err(
                "监控等待期间该自建节点的绑定、真实端点或 SSH 目标已变更，已中止旧 SSH 采样。",
            ));
        }

        let remote_command = format!(
            "sh -s -- monitor {} {}",
            resolved.endpoint.protocol.as_str(),
            resolved.endpoint.server_port
        );
        let output = self
            .self_hosted
            .ssh
            .execute(SshCommandRequest {
                target: ssh_target.clone(),
                remote_command,
                stdin_script: MONITOR_SCRIPT.to_string(),
                timeout: MONITOR_TIMEOUT,
            })
            .await?;

        // Re-verify binding generation, real endpoint, and SSH target AFTER SSH completes so a
        // stale sample (including A->B->A rebinds) never overwrites baselines or returns stale data.
        let (post_resolved, post_binding, post_ssh) = self
            .require_bound_ssh(profile_id, &tag)
            .await
            .map_err(|_| {
                schema_err("监控采样期间该自建节点已解绑或 SSH 绑定已移除，已丢弃过期样本。")
            })?;
        if self.self_hosted.binding_generation(&binding.id) != gen_before
            || post_binding.id != binding.id
            || post_ssh != ssh_target
            || !post_resolved.endpoint.matches_endpoint(&resolved.endpoint)
        {
            return Err(schema_err(
                "监控采样期间该自建节点的绑定、真实端点或 SSH 目标已变更，已丢弃过期样本。",
            ));
        }

        let prev_baseline = if reset_baseline {
            None
        } else {
            self.self_hosted
                .monitor_baselines
                .lock()
                .await
                .get(&binding.id)
                .cloned()
        };

        let (sample, next_baseline) = evaluate_monitor_sample(
            &output.stdout,
            prev_baseline.as_ref(),
            &binding.id,
            &binding.profile_id,
            &tag,
            &resolved.endpoint,
            &ssh_target,
            Utc::now(),
        )?;

        {
            let mut baselines = self.self_hosted.monitor_baselines.lock().await;
            if self.self_hosted.binding_generation(&binding.id) != gen_before {
                return Err(schema_err(
                    "监控采样期间该自建节点的绑定、真实端点或 SSH 目标已变更，已丢弃过期样本。",
                ));
            }
            if let Some(base) = next_baseline {
                baselines.insert(binding.id, base);
            } else {
                baselines.remove(&binding.id);
            }
        }

        Ok(sample)
    }

    /// Manually triggered read-only LLM joint diagnostics (OpenAI/ChatGPT, Claude, Gemini, Antigravity)
    /// for a bound self-hosted node.
    /// - Reuses existing official status sources (with Google feed coverage caveats).
    /// - Compares server availability/resources, server-side fixed official HTTPS reachability,
    ///   and live local probes verified through THIS selected self-hosted node.
    /// - Never switches nodes, never bypasses AI Exit Protection, never accepts arbitrary URLs,
    ///   never leaks server/client addresses or tokens, and never attributes another node's results.
    pub async fn diagnose_self_hosted_llm(
        &self,
        profile_id: &str,
        node_tag: &str,
    ) -> RouteResult<SelfHostedLlmDiagnosisReport> {
        let tag = validate_node_tag(node_tag)?.to_string();
        let (resolved, binding, ssh_target) = self.require_bound_ssh(profile_id, &tag).await?;
        if !matches!(
            resolved.endpoint.protocol,
            SelfHostedProtocol::Shadowsocks | SelfHostedProtocol::Hysteria2
        ) {
            return Err(schema_err(
                "当前大模型联合诊断仅支持 Shadowsocks 2022（TCP）与 Hysteria2（UDP）自建节点。",
            ));
        }

        let checked_at = Utc::now();
        let gen_before = self.self_hosted.binding_generation(&binding.id);
        let eval_route_before = self.data.read().await.eval_route;
        let expected_family = match resolved.endpoint.protocol {
            SelfHostedProtocol::Hysteria2 => "udp",
            SelfHostedProtocol::Shadowsocks => "tcp",
            SelfHostedProtocol::Other => "unknown",
        };

        // Run official status board, read-only SSH server diagnose, and read-only local probe concurrently.
        let official_fut = async {
            #[cfg(test)]
            if let Some(hook) = &self.self_hosted.status_board_override {
                return hook().ok();
            }
            self.probe_service_statuses(true).await.ok()
        };

        let remote_cmd = format!(
            "sh -s -- diagnose {} {}",
            resolved.endpoint.protocol.as_str(),
            resolved.endpoint.server_port
        );
        let ssh_fut = self.self_hosted.ssh.execute(SshCommandRequest {
            target: ssh_target.clone(),
            remote_command: remote_cmd,
            stdin_script: DIAGNOSE_SCRIPT.to_string(),
            timeout: DIAGNOSE_TIMEOUT,
        });

        let local_fut =
            self.collect_local_llm_evidence(profile_id, &tag, &resolved.endpoint, checked_at);

        let (official_board, ssh_res, (local_context, mut local_map)) =
            tokio::join!(official_fut, ssh_fut, local_fut);

        // Re-verify binding, real endpoint, and SSH target after the entire diagnosis completes
        // so stale results are discarded if the node was unbound or re-targeted mid-flight.
        let (post_resolved, post_binding, post_ssh) = self
            .require_bound_ssh(profile_id, &tag)
            .await
            .map_err(|_| {
                schema_err("联合诊断期间该自建节点已解绑或 SSH 绑定已移除，已丢弃过期结果。")
            })?;
        if self.self_hosted.binding_generation(&binding.id) != gen_before
            || post_binding.id != binding.id
            || post_ssh != ssh_target
            || !post_resolved.endpoint.matches_endpoint(&resolved.endpoint)
        {
            return Err(schema_err(
                "联合诊断期间该自建节点的绑定、真实端点或 SSH 目标已变更，已丢弃过期结果。",
            ));
        }

        // Discard local observations if `eval_route` changed at any point before the whole task finished.
        if self.data.read().await.eval_route != eval_route_before {
            for svc in LlmServiceId::ALL {
                if let Some(snap) = local_map.get_mut(&svc) {
                    snap.attribution = LocalProbeAttribution::Unverified;
                    snap.observed_chain.clear();
                    snap.endpoints = untested_endpoints(svc, checked_at);
                    snap.note =
                        Some("联合诊断期间本地路由、内核或节点选择发生变化，已丢弃过期本地样本。".into());
                }
            }
        }

        let forbidden_hosts = [ssh_target.host.as_str(), resolved.endpoint.server.as_str()];
        let (server_summary, server_map) = match ssh_res {
            Ok(out) => match parse_remote_diagnose_payload(&out.stdout, &resolved.endpoint, checked_at)
            {
                Ok(parsed) => parsed,
                Err(err) => {
                    let safe_err = redact_diagnosis_text(&err.message, &forbidden_hosts, 240);
                    unreachable_server_state(expected_family, safe_err, checked_at)
                }
            },
            Err(err) => {
                let safe_err = redact_diagnosis_text(&err.message, &forbidden_hosts, 240);
                unreachable_server_state(expected_family, safe_err, checked_at)
            }
        };

        let mut services = Vec::with_capacity(LlmServiceId::ALL.len());
        for svc in LlmServiceId::ALL {
            let official = map_official_status(svc, official_board.as_ref(), checked_at);
            let server_probe = server_map.get(&svc).cloned().unwrap_or_else(|| {
                ServerServiceProbeSnapshot {
                    ssh_reachable: server_summary.ssh_reachable,
                    endpoints: untested_endpoints(svc, checked_at),
                    note: Some("未返回服务端探测结果。".into()),
                    checked_at,
                }
            });
            let local_probe = local_map.get(&svc).cloned().unwrap_or_else(|| {
                LocalServiceProbeSnapshot {
                    attribution: LocalProbeAttribution::Unverified,
                    expected_node_tag: tag.clone(),
                    observed_chain: Vec::new(),
                    routing_mode: local_context.routing_mode.clone(),
                    via_tun: local_context.via_tun,
                    exit_protection_mode: local_context.exit_protection_mode.clone(),
                    exit_protection_path: None,
                    endpoints: untested_endpoints(svc, checked_at),
                    note: Some("未能获取本地代理探测状态。".into()),
                    checked_at,
                }
            });
            services.push(evaluate_service_diagnosis(
                svc,
                &server_summary,
                &official,
                &server_probe,
                &local_probe,
                &local_context,
                checked_at,
            ));
        }

        Ok(SelfHostedLlmDiagnosisReport {
            diagnosis_id: format!("diag-{}", uuid::Uuid::new_v4()),
            binding_id: binding.id,
            profile_id: binding.profile_id,
            node_tag: tag,
            endpoint: resolved.endpoint,
            generated_at: checked_at,
            server: server_summary,
            local_context,
            services,
        })
    }

    async fn collect_local_llm_evidence(
        &self,
        profile_id: &str,
        node_tag: &str,
        bound_endpoint: &SelfHostedEndpoint,
        checked_at: DateTime<Utc>,
    ) -> (
        DiagnosisLocalContext,
        HashMap<LlmServiceId, LocalServiceProbeSnapshot>,
    ) {
        #[cfg(test)]
        if let Some(hook) = &self.self_hosted.local_diagnosis_override {
            return hook(node_tag);
        }

        let exit_status = self.exit_protection().await;
        let exit_mode_str = match exit_status.policy.mode {
            ExitMode::Notify => "notify",
            ExitMode::Confirm => "confirm",
            ExitMode::Block => "block",
        }
        .to_string();

        let (
            eval_route_before,
            routing_mode,
            via_tun,
            kernel_ready,
            active_profile_matches,
            node_isolated,
            proxy_port,
            exit_probe_allowed,
            tun_interface,
            controller,
            running_config_path,
        ) = {
            let data = self.data.read().await;
            let via_tun = matches!(data.snapshot.tun, TunState::Active { .. });
            let active_profile_matches = if via_tun {
                matches!(
                    &data.snapshot.tun,
                    TunState::Active { profile_id: Some(pid), .. } if pid == profile_id
                )
            } else {
                data.active_kernel
                    .as_ref()
                    .is_some_and(|k| k.profile_id == profile_id)
            };
            let kernel_ready = if via_tun {
                data.snapshot.tun_proxy_ready
            } else {
                data.snapshot.kernel_ready
            };
            // Only read isolation state for THIS running profile & active transport path so an
            // identically-named node isolated in a different profile never triggers a false NodeLink verdict.
            let node_isolated = if kernel_ready && active_profile_matches {
                if via_tun {
                    data.snapshot.tun_isolated_nodes.iter().any(|n| n == node_tag)
                } else {
                    data.snapshot.isolated_nodes.iter().any(|n| n == node_tag)
                }
            } else {
                false
            };
            let proxy_port = if kernel_ready {
                data.proxy_port()
            } else {
                None
            };
            let exit_probe_allowed = data.check_ai_probe(None, proxy_port).is_ok();
            let tun_interface = match &data.snapshot.tun {
                TunState::Active { interface_name, .. } => Some(interface_name.clone()),
                _ => None,
            };
            let controller = data.proxy_client().ok();
            let running_config_path = if via_tun {
                data.paths.run_dir.join(format!("{profile_id}.tun.json"))
            } else {
                data.paths.profile_runtime_path(profile_id)
            };
            (
                data.eval_route,
                data.snapshot.routing_mode,
                via_tun,
                kernel_ready,
                active_profile_matches,
                node_isolated,
                proxy_port,
                exit_probe_allowed,
                tun_interface,
                controller,
                running_config_path,
            )
        };

        let routing_mode_str = match routing_mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        }
        .to_string();

        let exit_path_for = |svc: LlmServiceId| -> Option<PathKind> {
            let target = match svc {
                LlmServiceId::Openai => ExitService::Openai,
                LlmServiceId::Claude => ExitService::Claude,
                LlmServiceId::Gemini => ExitService::Gemini,
                LlmServiceId::Antigravity => ExitService::Antigravity,
            };
            exit_status
                .paths
                .iter()
                .find(|p| p.service == target)
                .map(|p| p.path)
        };

        let path_kind_label = |pk: PathKind| -> String {
            match pk {
                PathKind::Proxy => "proxy",
                PathKind::Direct => "direct",
                PathKind::Mixed => "mixed",
                PathKind::Unknown => "unknown",
                PathKind::Rejected => "rejected",
            }
            .to_string()
        };

        // Read live selector choices (read-only) to identify which groups select `node_tag`.
        let mut selected_in_groups = Vec::new();
        let mut now_map: HashMap<String, String> = HashMap::new();
        if kernel_ready
            && active_profile_matches
            && let Some(ctrl) = &controller
            && let Ok(proxies) = ctrl.get_proxies().await
        {
            for g in proxies.groups {
                if let Some(now) = g.now {
                    if now == node_tag {
                        selected_in_groups.push(g.name.clone());
                    }
                    now_map.insert(g.name, now);
                }
            }
        }

        let local_context = DiagnosisLocalContext {
            kernel_ready,
            active_profile_matches,
            routing_mode: routing_mode_str.clone(),
            via_tun,
            node_isolated,
            exit_protection_mode: exit_mode_str.clone(),
            exit_protection_uncertain: exit_status.uncertain,
            selected_in_groups,
        };

        let make_blocked = |svc: LlmServiceId,
                            attribution: LocalProbeAttribution,
                            observed_chain: Vec<String>,
                            note: String| {
            LocalServiceProbeSnapshot {
                attribution,
                expected_node_tag: node_tag.to_string(),
                observed_chain,
                routing_mode: routing_mode_str.clone(),
                via_tun,
                exit_protection_mode: exit_mode_str.clone(),
                exit_protection_path: exit_path_for(svc).map(path_kind_label),
                endpoints: untested_endpoints(svc, checked_at),
                note: Some(note),
                checked_at,
            }
        };

        // Global pre-conditions — never switch nodes, never bypass exit protection, never fall back to direct.
        if !kernel_ready || proxy_port.is_none() || controller.is_none() {
            let map = LlmServiceId::ALL
                .into_iter()
                .map(|svc| {
                    (
                        svc,
                        make_blocked(
                            svc,
                            LocalProbeAttribution::KernelNotRunning,
                            Vec::new(),
                            "本机内核未运行或代理控制端口未就绪，未发送本地探测。".into(),
                        ),
                    )
                })
                .collect();
            return (local_context, map);
        }
        if !active_profile_matches {
            let map = LlmServiceId::ALL
                .into_iter()
                .map(|svc| {
                    (
                        svc,
                        make_blocked(
                            svc,
                            LocalProbeAttribution::DifferentProfileActive,
                            Vec::new(),
                            "当前运行的是其他订阅配置，未将其他配置的结果归给本节点。".into(),
                        ),
                    )
                })
                .collect();
            return (local_context, map);
        }
        if node_isolated {
            let map = LlmServiceId::ALL
                .into_iter()
                .map(|svc| {
                    (
                        svc,
                        make_blocked(
                            svc,
                            LocalProbeAttribution::NodeIsolated,
                            Vec::new(),
                            "该自建节点当前处于本地隔离状态（如证书指纹验证失败）。".into(),
                        ),
                    )
                })
                .collect();
            return (local_context, map);
        }
        if routing_mode == RoutingMode::Direct {
            let map = LlmServiceId::ALL
                .into_iter()
                .map(|svc| {
                    (
                        svc,
                        make_blocked(
                            svc,
                            LocalProbeAttribution::RoutingModeDirect,
                            vec!["direct".into()],
                            "当前处于全局直连模式，未执行经该自建节点的探测。".into(),
                        ),
                    )
                })
                .collect();
            return (local_context, map);
        }
        if !exit_probe_allowed || exit_status.uncertain {
            let map = LlmServiceId::ALL
                .into_iter()
                .map(|svc| {
                    (
                        svc,
                        make_blocked(
                            svc,
                            LocalProbeAttribution::ExitProtectionBlocked,
                            Vec::new(),
                            "出口保护状态未确认或已暂停探测；诊断严格遵守出口保护且绝不绕过。".into(),
                        ),
                    )
                })
                .collect();
            return (local_context, map);
        }

        // Verify the RUNNING sing-box config JSON off the Tokio worker thread (rejecting symlinks)
        // and ensure `node_tag` resolves to the EXACT currently bound real endpoint.
        let running_doc = tokio::task::spawn_blocking(move || {
            vault::reject_symlink(&running_config_path).ok()?;
            let raw = std::fs::read_to_string(&running_config_path).ok()?;
            serde_json::from_str::<Value>(&raw).ok()
        })
        .await
        .ok()
        .flatten();
        let Some(running_doc) = running_doc else {
            let map = LlmServiceId::ALL
                .into_iter()
                .map(|svc| {
                    (
                        svc,
                        make_blocked(
                            svc,
                            LocalProbeAttribution::Unverified,
                            Vec::new(),
                            "无法读取运行中 sing-box 配置以核验真实节点端点，已跳过本地探测。".into(),
                        ),
                    )
                })
                .collect();
            return (local_context, map);
        };
        if !running_config_matches_endpoint(&running_doc, node_tag, bound_endpoint) {
            let map = LlmServiceId::ALL
                .into_iter()
                .map(|svc| {
                    (
                        svc,
                        make_blocked(
                            svc,
                            LocalProbeAttribution::DifferentProfileActive,
                            Vec::new(),
                            "运行中内核里该节点配置的真实端点与当前绑定不一致（配置可能已更新但尚未重载），已跳过本地探测。"
                                .into(),
                        ),
                    )
                })
                .collect();
            return (local_context, map);
        }

        // Independently simulate EACH of the 8 fixed official HTTPS endpoints by host against the
        // running sing-box config + live selector `now_map`. Only endpoints that deterministically
        // resolve their real concrete outbound to `node_tag` are probed; unknown/other-outbound/
        // exit-protected endpoints are NEVER requested.
        let blocked_services: Vec<LlmServiceId> = LlmServiceId::ALL
            .into_iter()
            .filter(|svc| exit_path_for(*svc) == Some(PathKind::Rejected))
            .collect();
        let planned = plan_endpoint_routes(
            &running_doc,
            routing_mode,
            &now_map,
            node_tag,
            &blocked_services,
        );
        let eligible_endpoint_ids: Vec<&'static str> = diagnose::FIXED_LLM_ENDPOINTS
            .iter()
            .filter(|def| {
                matches!(
                    planned.get(def.endpoint_id),
                    Some(PlannedEndpointRoute::TargetNode { .. })
                )
            })
            .map(|def| def.endpoint_id)
            .collect();

        let live_results = if eligible_endpoint_ids.is_empty() {
            HashMap::new()
        } else {
            let port = proxy_port.expect("checked above");
            let ctrl = controller.expect("checked above");
            probe_local_endpoints_live(
                &ctrl,
                port,
                tun_interface.as_deref(),
                &eligible_endpoint_ids,
                checked_at,
            )
            .await
        };

        // Discard live local probe results if the route/selection changed mid-flight.
        let route_changed = self.data.read().await.eval_route != eval_route_before;
        let mut result_map: HashMap<LlmServiceId, LocalServiceProbeSnapshot> = HashMap::new();

        for svc in LlmServiceId::ALL {
            if route_changed {
                result_map.insert(
                    svc,
                    make_blocked(
                        svc,
                        LocalProbeAttribution::Unverified,
                        Vec::new(),
                        "诊断期间本地路由或节点选择发生变化，已丢弃过期本地样本。".into(),
                    ),
                );
                continue;
            }
            let ctx = LocalSnapshotContext {
                node_tag,
                routing_mode: &routing_mode_str,
                via_tun,
                exit_protection_mode: &exit_mode_str,
                exit_protection_path: exit_path_for(svc).map(path_kind_label),
                checked_at,
            };
            result_map.insert(
                svc,
                assemble_local_service_snapshot(svc, &planned, &live_results, &ctx),
            );
        }

        (local_context, result_map)
    }

    // -----------------------------------------------------------------------
    // P2: Multi-Server Fleet Overview, Periodic Read-Only Patrol, &
    //     Read-Only Remote Kernel Upgrade / Rollback Assessment
    // -----------------------------------------------------------------------

    pub fn subscribe_self_hosted_patrol_alerts(
        &self,
    ) -> broadcast::Receiver<SelfHostedPatrolAlertEvent> {
        self.self_hosted.patrol_alerts_tx.subscribe()
    }

    pub fn subscribe_self_hosted_patrol_updates(&self) -> broadcast::Receiver<()> {
        self.self_hosted.patrol_updates_tx.subscribe()
    }

    /// Reconciles periodic patrol policies after a profile's raw content or remote subscription
    /// updates: safely disables patrol whenever a bound endpoint disappears or its identity
    /// (tag / SNI / endpoint) changed in the subscription.
    pub(crate) async fn reconcile_self_hosted_profile_change(
        &self,
        profile_id: &str,
        compiled_json: &Value,
    ) {
        let mut bumped_ids = Vec::new();
        {
            let mut guard = self.data.write().await;
            let matching_records: Vec<SelfHostedNodeRecord> = guard
                .self_hosted_records
                .iter()
                .filter(|r| r.profile_id == profile_id)
                .cloned()
                .collect();
            if matching_records.is_empty() {
                return;
            }
            let now = Utc::now();
            let mut changed = false;
            for rec in &matching_records {
                let found = find_outbound_by_endpoint(compiled_json, &rec.endpoint);
                let identity_changed = match found {
                    None => true,
                    Some((ref tag, ref resolved)) => {
                        let entry = guard.self_hosted_patrol.entries.get(&rec.id);
                        let expected_tag = entry
                            .and_then(|e| e.policy.bound_node_tag.as_deref())
                            .unwrap_or(rec.last_node_tag.as_str());
                        let expected_sni = entry
                            .and_then(|e| e.policy.bound_endpoint.as_ref())
                            .map_or(&rec.endpoint.sni, |ep| &ep.sni);
                        expected_tag != tag || expected_sni != &resolved.endpoint.sni
                    }
                };
                if identity_changed {
                    bumped_ids.push(rec.id.clone());
                    if let Some(entry) = guard.self_hosted_patrol.entries.get_mut(&rec.id)
                        && entry.disable_for_reason("subscription_node_changed", now)
                    {
                        changed = true;
                    }
                }
            }
            if changed {
                let _ = vault::save_json_compact_atomic(
                    &guard.paths.self_hosted_patrol,
                    &guard.self_hosted_patrol,
                );
            }
        }
        for id in &bumped_ids {
            self.self_hosted.bump_binding_generation(id);
            self.self_hosted.audits.lock().await.remove(id);
            self.self_hosted.monitor_baselines.lock().await.remove(id);
            self.self_hosted
                .pending_pins
                .lock()
                .await
                .retain(|_, p| p.binding_id != *id);
            self.self_hosted
                .pending_plans
                .lock()
                .await
                .retain(|_, p| p.binding_id != *id);
        }
        if !bumped_ids.is_empty() {
            let _ = self.self_hosted.patrol_updates_tx.send(());
        }
    }

    /// Safely disables periodic patrol for all self-hosted bindings belonging to `profile_id`
    /// when the subscription source URL is removed or changed (unsubscribe / source switch).
    pub(crate) async fn disable_self_hosted_patrol_for_profile(
        &self,
        profile_id: &str,
        reason: &str,
    ) {
        let mut bumped_ids = Vec::new();
        {
            let mut guard = self.data.write().await;
            let binding_ids: Vec<String> = guard
                .self_hosted_records
                .iter()
                .filter(|r| r.profile_id == profile_id)
                .map(|r| r.id.clone())
                .collect();
            if binding_ids.is_empty() {
                return;
            }
            let now = Utc::now();
            let mut changed = false;
            for id in binding_ids {
                if let Some(entry) = guard.self_hosted_patrol.entries.get_mut(&id)
                    && entry.disable_for_reason(reason, now)
                {
                    bumped_ids.push(id);
                    changed = true;
                }
            }
            if changed {
                let _ = vault::save_json_compact_atomic(
                    &guard.paths.self_hosted_patrol,
                    &guard.self_hosted_patrol,
                );
            }
        }
        for id in &bumped_ids {
            self.self_hosted.bump_binding_generation(id);
        }
        if !bumped_ids.is_empty() {
            let _ = self.self_hosted.patrol_updates_tx.send(());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_fleet_item(
        &self,
        binding: SelfHostedNodeRecord,
        profile_name: String,
        profile_exists: bool,
        active_profile_id: Option<&str>,
        compiled_json: Option<&Value>,
        stored: Option<&StoredPatrolRecord>,
        cached_version: Option<&str>,
    ) -> SelfHostedFleetNodeItem {
        let matched = compiled_json.and_then(|doc| find_outbound_by_endpoint(doc, &binding.endpoint));
        let current_node_tag = matched.as_ref().map(|(tag, _)| tag.clone());
        let endpoint_present_in_profile = matched.is_some();
        let protocol_supported_for_audit = matches!(
            binding.endpoint.protocol,
            SelfHostedProtocol::Shadowsocks | SelfHostedProtocol::Hysteria2
        );
        let patrol_policy = stored.map(|s| s.policy.clone()).unwrap_or_default();
        let mut patrol_state = stored.map(|s| s.state.clone()).unwrap_or_default();
        patrol_state.in_progress = self.self_hosted.is_patrol_in_flight(&binding.id);

        let version_raw = patrol_state
            .sing_box_version
            .as_deref()
            .or(cached_version);
        let (installed_version, version_comparison) =
            compare_version_to_baseline(version_raw, PROJECT_LOCKED_SINGBOX_VERSION);

        SelfHostedFleetNodeItem {
            is_active_profile: active_profile_id == Some(binding.profile_id.as_str()),
            binding,
            profile_name,
            profile_exists,
            current_node_tag,
            endpoint_present_in_profile,
            protocol_supported_for_audit,
            patrol_policy,
            patrol_state,
            installed_version,
            version_comparison,
        }
    }

    /// Returns a centralized overview of ALL locally persisted self-hosted node bindings
    /// across all profiles, strictly distinguishing SSH endpoints, profiles, and nodes.
    pub async fn get_self_hosted_fleet_overview(&self) -> RouteResult<SelfHostedFleetOverview> {
        let (records, profile_names, active_profile_id, patrol_entries) = {
            let guard = self.data.read().await;
            let names: HashMap<String, String> = guard
                .state
                .profiles
                .iter()
                .map(|p| (p.id.clone(), p.name.clone()))
                .collect();
            (
                guard.self_hosted_records.clone(),
                names,
                guard.state.active_profile_id.clone(),
                guard.self_hosted_patrol.entries.clone(),
            )
        };

        // Resolve distinct profiles concurrently via zero-copy `preview_compile_cached`.
        let distinct_profiles: Vec<String> = {
            let mut seen = HashSet::new();
            records
                .iter()
                .filter(|r| profile_names.contains_key(&r.profile_id))
                .filter(|r| seen.insert(r.profile_id.clone()))
                .map(|r| r.profile_id.clone())
                .collect()
        };
        let compiled_by_profile: HashMap<String, Arc<_>> = join_all(
            distinct_profiles
                .into_iter()
                .map(|pid| async move {
                    let out = self.preview_compile_cached(&pid).await.ok();
                    (pid, out)
                }),
        )
        .await
        .into_iter()
        .filter_map(|(pid, out)| out.map(|arc| (pid, arc)))
        .collect();

        // Only surface cached audit versions whose SSH target still matches the binding's current SSH.
        let cached_versions: HashMap<String, String> = {
            let audits = self.self_hosted.audits.lock().await;
            records
                .iter()
                .filter_map(|rec| {
                    let c = audits.get(&rec.id)?;
                    if rec.ssh.as_ref() != Some(&c.ssh_target)
                        || !c.report.endpoint.matches_endpoint(&rec.endpoint)
                    {
                        return None;
                    }
                    c.report
                        .version
                        .sing_box_version
                        .as_ref()
                        .map(|v| (rec.id.clone(), v.clone()))
                })
                .collect()
        };

        let items = records
            .into_iter()
            .map(|rec| {
                let profile_exists = profile_names.contains_key(&rec.profile_id);
                let profile_name = profile_names
                    .get(&rec.profile_id)
                    .cloned()
                    .unwrap_or_else(|| rec.profile_id.clone());
                let compiled = compiled_by_profile
                    .get(&rec.profile_id)
                    .map(|a| &a.output().compiled_json);
                let stored = patrol_entries.get(&rec.id);
                let cached_ver = cached_versions.get(&rec.id).map(String::as_str);
                self.build_fleet_item(
                    rec,
                    profile_name,
                    profile_exists,
                    active_profile_id.as_deref(),
                    compiled,
                    stored,
                    cached_ver,
                )
            })
            .collect();

        Ok(SelfHostedFleetOverview {
            generated_at: Utc::now(),
            project_locked_singbox_version: PROJECT_LOCKED_SINGBOX_VERSION.to_string(),
            patrol_all_in_progress: self
                .self_hosted
                .patrol_all_in_progress
                .load(Ordering::Acquire),
            items,
        })
    }

    async fn build_single_fleet_item(&self, binding_id: &str) -> RouteResult<SelfHostedFleetNodeItem> {
        let (binding, profile_name, profile_exists, active_profile_id, stored) = {
            let guard = self.data.read().await;
            let rec = guard
                .self_hosted_records
                .iter()
                .find(|r| r.id == binding_id)
                .cloned()
                .ok_or_else(|| schema_err("未找到该自建节点绑定记录。"))?;
            let p_meta = guard.state.profiles.iter().find(|p| p.id == rec.profile_id);
            (
                rec,
                p_meta
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| "已删除配置".into()),
                p_meta.is_some(),
                guard.state.active_profile_id.clone(),
                guard.self_hosted_patrol.entries.get(binding_id).cloned(),
            )
        };

        let compiled = if profile_exists {
            self.preview_compile_cached(&binding.profile_id).await.ok()
        } else {
            None
        };
        let cached_ver = self
            .self_hosted
            .audits
            .lock()
            .await
            .get(binding_id)
            .filter(|c| {
                binding.ssh.as_ref() == Some(&c.ssh_target)
                    && c.report.endpoint.matches_endpoint(&binding.endpoint)
            })
            .and_then(|c| c.report.version.sing_box_version.clone());

        Ok(self.build_fleet_item(
            binding,
            profile_name,
            profile_exists,
            active_profile_id.as_deref(),
            compiled.as_ref().map(|a| &a.output().compiled_json),
            stored.as_ref(),
            cached_ver.as_deref(),
        ))
    }

    /// Explicitly enables or disables periodic read-only security patrol for a single binding.
    /// Default is OFF; enabling validates SSH binding, supported protocol, and current real endpoint.
    pub async fn set_self_hosted_patrol_policy(
        &self,
        binding_id: &str,
        enabled: bool,
        interval_mins: u32,
    ) -> RouteResult<SelfHostedFleetNodeItem> {
        let interval_mins = validate_patrol_interval_mins(interval_mins)?;
        let bid = binding_id.trim();
        if bid.is_empty() || bid.len() > 128 {
            return Err(schema_err("自建节点绑定标识无效。"));
        }

        let binding = {
            let guard = self.data.read().await;
            guard
                .self_hosted_records
                .iter()
                .find(|r| r.id == bid)
                .cloned()
                .ok_or_else(|| schema_err("未找到该自建节点绑定记录。"))?
        };

        let validated_enable = if enabled {
            let ssh = binding
                .ssh
                .clone()
                .ok_or_else(|| schema_err("启用定期巡检前请先绑定该节点的 SSH 主机信息。"))?
                .normalized()?;
            if !matches!(
                binding.endpoint.protocol,
                SelfHostedProtocol::Shadowsocks | SelfHostedProtocol::Hysteria2
            ) {
                return Err(schema_err(
                    "定期巡检仅支持 Shadowsocks 2022（TCP）与 Hysteria2（UDP）自建节点。",
                ));
            }
            let compiled = self.preview_compile_cached(&binding.profile_id).await?;
            let (tag, resolved) =
                find_outbound_by_endpoint(&compiled.output().compiled_json, &binding.endpoint)
                    .ok_or_else(|| {
                        schema_err("当前订阅配置中已不存在该自建节点端点，无法启用定期巡检。")
                    })?;
            Some((tag, resolved.endpoint, ssh))
        } else {
            None
        };

        {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            let current = guard
                .self_hosted_records
                .iter()
                .find(|r| r.id == bid)
                .cloned()
                .ok_or_else(|| schema_err("自建节点绑定在操作期间已移除。"))?;
            let now = Utc::now();

            if let Some((ref tag, ref ep, ref ssh)) = validated_enable {
                if current.ssh.as_ref() != Some(ssh) || !current.endpoint.matches_endpoint(ep) {
                    return Err(schema_err("节点绑定或 SSH 目标已变更，请刷新后重试。"));
                }
                let entry = guard
                    .self_hosted_patrol
                    .entries
                    .entry(bid.to_string())
                    .or_default();
                entry.policy = SelfHostedPatrolPolicy {
                    enabled: true,
                    interval_mins,
                    disabled_reason: None,
                    bound_node_tag: Some(tag.clone()),
                    bound_endpoint: Some(ep.clone()),
                    bound_ssh: Some(ssh.clone()),
                    updated_at: Some(now),
                    revision: entry.policy.revision.saturating_add(1),
                };
                entry.state.next_check_at = Some(compute_next_check_at(now, interval_mins));
            } else {
                let entry = guard
                    .self_hosted_patrol
                    .entries
                    .entry(bid.to_string())
                    .or_default();
                let was_enabled = entry.policy.enabled;
                entry.policy.enabled = false;
                entry.policy.interval_mins = interval_mins;
                // Only clear `disabled_reason` when transitioning from enabled -> disabled by user;
                // changing the interval dropdown while already auto-disabled preserves the warning.
                if was_enabled {
                    entry.policy.disabled_reason = None;
                }
                entry.policy.updated_at = Some(now);
                entry.policy.revision = entry.policy.revision.saturating_add(1);
                entry.state.next_check_at = None;
            }

            vault::save_json_compact_atomic(
                &guard.paths.self_hosted_patrol,
                &guard.self_hosted_patrol,
            )?;
        }

        self.self_hosted.patrol_trigger.notify_one();
        let _ = self.self_hosted.patrol_updates_tx.send(());
        self.build_single_fleet_item(bid).await
    }

    /// Manually triggers a single strictly read-only security patrol (P0 audit + necessary P1 monitor)
    /// for one bound self-hosted node.
    pub async fn patrol_self_hosted_node(
        &self,
        binding_id: &str,
    ) -> RouteResult<SelfHostedFleetNodeItem> {
        let bid = binding_id.trim();
        if bid.is_empty() || bid.len() > 128 {
            return Err(schema_err("自建节点绑定标识无效。"));
        }
        self.execute_patrol_for_binding(bid, PatrolTriggerKind::Manual)
            .await?;
        self.build_single_fleet_item(bid).await
    }

    /// Manually triggers read-only security patrol across all eligible bound self-hosted nodes.
    /// Runs distinct SSH servers with bounded concurrency (max 3), keeps bindings sharing the same
    /// SSH server sequential, skips ineligible/in-flight nodes, and reports partial failures cleanly.
    pub async fn patrol_all_self_hosted_nodes(&self) -> RouteResult<SelfHostedPatrolAllReport> {
        if self
            .self_hosted
            .patrol_all_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(schema_err("批量巡检正在进行中，请等待当前批次完成。"));
        }
        let _all_guard = PatrolAllGuard(&self.self_hosted);
        let _ = self.self_hosted.patrol_updates_tx.send(());

        let started_at = Utc::now();
        let records = self.data.read().await.self_hosted_records.clone();
        let total = records.len();

        let mut results: Vec<SelfHostedPatrolAllItemResult> = Vec::with_capacity(total);
        let mut by_server: BTreeMap<String, Vec<SelfHostedNodeRecord>> = BTreeMap::new();

        for rec in records {
            let Some(ref ssh) = rec.ssh else {
                results.push(SelfHostedPatrolAllItemResult {
                    binding_id: rec.id,
                    profile_id: rec.profile_id,
                    node_tag: rec.last_node_tag,
                    outcome: PatrolBatchItemOutcome::Skipped,
                    health: PatrolHealthStatus::NeverChecked,
                    error: Some("未绑定 SSH 主机信息，已跳过。".into()),
                });
                continue;
            };
            if !matches!(
                rec.endpoint.protocol,
                SelfHostedProtocol::Shadowsocks | SelfHostedProtocol::Hysteria2
            ) {
                results.push(SelfHostedPatrolAllItemResult {
                    binding_id: rec.id,
                    profile_id: rec.profile_id,
                    node_tag: rec.last_node_tag,
                    outcome: PatrolBatchItemOutcome::Skipped,
                    health: PatrolHealthStatus::NeverChecked,
                    error: Some("协议暂不支持自动安全巡检，已跳过。".into()),
                });
                continue;
            }
            let server_key = format!("{}@{}:{}", ssh.user, ssh.host, ssh.port);
            by_server.entry(server_key).or_default().push(rec);
        }

        let sem = Arc::new(Semaphore::new(3));
        let mut handles = Vec::with_capacity(by_server.len());

        for (_server_key, group) in by_server {
            let orch = self.clone();
            let sem = sem.clone();
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire_owned().await;
                let mut group_results = Vec::with_capacity(group.len());
                for rec in group {
                    let bid = rec.id.clone();
                    let pid = rec.profile_id.clone();
                    let fallback_tag = rec.last_node_tag.clone();
                    if orch.self_hosted.is_patrol_in_flight(&bid) {
                        group_results.push(SelfHostedPatrolAllItemResult {
                            binding_id: bid,
                            profile_id: pid,
                            node_tag: fallback_tag,
                            outcome: PatrolBatchItemOutcome::Skipped,
                            health: PatrolHealthStatus::NeverChecked,
                            error: Some("该节点已有巡检任务在进行中，已跳过并发重叠。".into()),
                        });
                        continue;
                    }
                    match orch
                        .execute_patrol_for_binding(&bid, PatrolTriggerKind::ManualAll)
                        .await
                    {
                        Ok(Some(item)) => {
                            let is_failed = item.patrol_state.health == PatrolHealthStatus::Offline;
                            group_results.push(SelfHostedPatrolAllItemResult {
                                binding_id: bid,
                                profile_id: pid,
                                node_tag: item
                                    .current_node_tag
                                    .unwrap_or(item.binding.last_node_tag),
                                outcome: if is_failed {
                                    PatrolBatchItemOutcome::Failed
                                } else {
                                    PatrolBatchItemOutcome::Succeeded
                                },
                                health: item.patrol_state.health,
                                error: item.patrol_state.last_error,
                            });
                        }
                        Ok(None) => {
                            group_results.push(SelfHostedPatrolAllItemResult {
                                binding_id: bid,
                                profile_id: pid,
                                node_tag: fallback_tag,
                                outcome: PatrolBatchItemOutcome::Skipped,
                                health: PatrolHealthStatus::NeverChecked,
                                error: Some("节点绑定已变更或已有巡检进行中，已跳过。".into()),
                            });
                        }
                        Err(err) => {
                            group_results.push(SelfHostedPatrolAllItemResult {
                                binding_id: bid,
                                profile_id: pid,
                                node_tag: fallback_tag,
                                outcome: PatrolBatchItemOutcome::Failed,
                                health: PatrolHealthStatus::Offline,
                                error: Some(err.message),
                            });
                        }
                    }
                }
                group_results
            }));
        }

        for handle in handles {
            if let Ok(mut part) = handle.await {
                results.append(&mut part);
            }
        }

        let succeeded = results
            .iter()
            .filter(|r| r.outcome == PatrolBatchItemOutcome::Succeeded)
            .count();
        let failed = results
            .iter()
            .filter(|r| r.outcome == PatrolBatchItemOutcome::Failed)
            .count();
        let skipped = results
            .iter()
            .filter(|r| r.outcome == PatrolBatchItemOutcome::Skipped)
            .count();

        Ok(SelfHostedPatrolAllReport {
            started_at,
            finished_at: Utc::now(),
            total,
            succeeded,
            failed,
            skipped,
            results,
        })
    }

    /// Core read-only patrol runner for a single binding:
    /// - Single-flight per binding (`PatrolFlightGuard`) prevents concurrent overlapping SSH calls.
    /// - Reuses ONLY P0 read-only audit + necessary P1 read-only monitor (NEVER writes, hardens,
    ///   switches nodes, or runs LLM diagnostics).
    /// - Re-verifies binding generation, SSH target, endpoint, subscription identity, and scheduled
    ///   policy enabled state & revision before EVERY SSH call (before audit, after audit / before
    ///   monitor) and atomically before committing results.
    async fn execute_patrol_for_binding(
        &self,
        binding_id: &str,
        trigger: PatrolTriggerKind,
    ) -> RouteResult<Option<SelfHostedFleetNodeItem>> {
        let Some(_flight) = self.self_hosted.try_enter_patrol(binding_id) else {
            return stale_patrol_abort(trigger, "该自建节点正在巡检中，请稍候。");
        };

        let gen_before = self.self_hosted.binding_generation(binding_id);
        let (binding, profile_name, policy_before) = {
            let guard = self.data.read().await;
            let Some(rec) = guard
                .self_hosted_records
                .iter()
                .find(|r| r.id == binding_id)
                .cloned()
            else {
                return stale_patrol_abort(trigger, "未找到该自建节点绑定记录。");
            };
            let p_name = guard
                .state
                .profiles
                .iter()
                .find(|p| p.id == rec.profile_id)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| rec.profile_id.clone());
            let policy = guard
                .self_hosted_patrol
                .entries
                .get(binding_id)
                .map(|e| e.policy.clone())
                .unwrap_or_default();
            (rec, p_name, policy)
        };

        if trigger == PatrolTriggerKind::Scheduled && !policy_before.enabled {
            return Ok(None);
        }

        let Some(ssh_raw) = binding.ssh.clone() else {
            if trigger == PatrolTriggerKind::Scheduled {
                self.auto_disable_binding_patrol(
                    binding_id,
                    gen_before,
                    policy_before.revision,
                    "ssh_unbound",
                )
                .await;
                return Ok(None);
            }
            return Err(schema_err("请先为该自建节点配置 SSH 用户名、主机和端口。"));
        };
        let ssh_target = ssh_raw.normalized()?;
        if !matches!(
            binding.endpoint.protocol,
            SelfHostedProtocol::Shadowsocks | SelfHostedProtocol::Hysteria2
        ) {
            if trigger == PatrolTriggerKind::Scheduled {
                self.auto_disable_binding_patrol(
                    binding_id,
                    gen_before,
                    policy_before.revision,
                    "protocol_unsupported",
                )
                .await;
                return Ok(None);
            }
            return Err(schema_err(
                "当前安全巡检仅支持 Shadowsocks 2022（TCP）与 Hysteria2（UDP）自建节点。",
            ));
        }

        if trigger == PatrolTriggerKind::Scheduled
            && (policy_before.bound_ssh.as_ref() != Some(&ssh_target)
                || policy_before
                    .bound_endpoint
                    .as_ref()
                    .is_none_or(|ep| !ep.matches_endpoint(&binding.endpoint)))
        {
            self.auto_disable_binding_patrol(
                binding_id,
                gen_before,
                policy_before.revision,
                "binding_changed",
            )
            .await;
            return Ok(None);
        }

        // Verify the real endpoint is still present in the local profile before touching SSH.
        let compiled_before = self.preview_compile_cached(&binding.profile_id).await.ok();
        let matched_before = compiled_before
            .as_ref()
            .and_then(|c| find_outbound_by_endpoint(&c.output().compiled_json, &binding.endpoint));
        let Some((node_tag, resolved_before)) = matched_before else {
            if trigger == PatrolTriggerKind::Scheduled {
                self.auto_disable_binding_patrol(
                    binding_id,
                    gen_before,
                    policy_before.revision,
                    "subscription_node_changed",
                )
                .await;
                return Ok(None);
            }
            return Err(schema_err(
                "当前订阅配置中已不存在该自建节点端点，请先在代理节点页核对节点配置。",
            ));
        };
        if trigger == PatrolTriggerKind::Scheduled {
            let tag_drifted = policy_before
                .bound_node_tag
                .as_deref()
                .is_some_and(|t| t != node_tag);
            let sni_drifted = policy_before
                .bound_endpoint
                .as_ref()
                .is_some_and(|ep| ep.sni != resolved_before.endpoint.sni);
            if tag_drifted || sni_drifted {
                self.auto_disable_binding_patrol(
                    binding_id,
                    gen_before,
                    policy_before.revision,
                    "subscription_node_changed",
                )
                .await;
                return Ok(None);
            }
        }

        let ctx = PatrolExecutionContext {
            binding_id: binding.id.clone(),
            profile_id: binding.profile_id.clone(),
            node_tag: node_tag.clone(),
            binding_endpoint: binding.endpoint.clone(),
            resolved_endpoint: resolved_before.endpoint.clone(),
            ssh_target: ssh_target.clone(),
            generation: gen_before,
            policy_revision: policy_before.revision,
            trigger,
        };

        // Pre-SSH #1 guard (after preview_compile, before read-only audit SSH):
        // Abort without sending any SSH command if binding, endpoint, SSH target, or policy drifted.
        if !self.check_patrol_state(&ctx).await {
            return stale_patrol_abort(
                trigger,
                "巡检启动前节点绑定、真实端点、SSH 目标或定时策略已变更，已中止旧 SSH 采样。",
            );
        }

        // Step 1 (Read-only P0 audit): never writes, never hardens, never reads secrets.
        let audit_res = self
            .run_readonly_audit_with_target(&binding, &ctx.resolved_endpoint, &ctx.node_tag, &ctx.ssh_target)
            .await;

        // Pre-SSH #2 guard (after audit SSH, before monitor SSH):
        // Re-verify binding generation, SSH, endpoint, subscription identity, and scheduled policy
        // so unbind/rebind/subscription-change/disable mid-flight NEVER fires a second SSH call.
        if !self.verify_patrol_context(&ctx).await {
            return stale_patrol_abort(
                trigger,
                "巡检期间节点绑定、真实端点、SSH 目标、订阅配置或定时策略已变更，已中止后续 SSH 采样并丢弃过期结果。",
            );
        }

        // Step 2 (Necessary read-only P1 monitor): only if SSH audit succeeded; non-fatal if unavailable.
        let monitor_sample: Option<SelfHostedMonitorSample> = if audit_res.is_ok() {
            let mon_cmd = format!(
                "sh -s -- monitor {} {}",
                ctx.resolved_endpoint.protocol.as_str(),
                ctx.resolved_endpoint.server_port
            );
            match self
                .self_hosted
                .ssh
                .execute(SshCommandRequest {
                    target: ctx.ssh_target.clone(),
                    remote_command: mon_cmd,
                    stdin_script: MONITOR_SCRIPT.to_string(),
                    timeout: MONITOR_TIMEOUT,
                })
                .await
            {
                Ok(out) => evaluate_monitor_sample(
                    &out.stdout,
                    None,
                    &binding.id,
                    &binding.profile_id,
                    &ctx.node_tag,
                    &ctx.resolved_endpoint,
                    &ctx.ssh_target,
                    Utc::now(),
                )
                .ok()
                .map(|(sample, _)| sample),
                Err(_) => None,
            }
        } else {
            None
        };

        // Post-SSH #2 guard (before commit): verify subscription identity & state without holding op_lock.
        if audit_res.is_ok() && !self.verify_patrol_context(&ctx).await {
            return stale_patrol_abort(
                trigger,
                "巡检期间节点绑定、真实端点、SSH 目标、订阅配置或定时策略已变更，已丢弃过期巡检结果。",
            );
        }

        // Commit under op_lock + data.write() with final atomic binding, generation & policy re-verification!
        let checked_at = Utc::now();
        let alert_event = {
            let _op = self.op_lock.lock().await;
            let (event, cache_audit) = {
                let mut guard = self.data.write().await;

                if !self.patrol_state_valid_locked(&guard, &ctx) {
                    return stale_patrol_abort(
                        trigger,
                        "巡检期间节点绑定、真实端点、SSH 目标或定时策略已变更，已丢弃过期结果。",
                    );
                }

                let current_binding = guard
                    .self_hosted_records
                    .iter()
                    .find(|r| r.id == binding_id)
                    .cloned()
                    .expect("checked above");
                let entry = guard
                    .self_hosted_patrol
                    .entries
                    .entry(binding_id.to_string())
                    .or_default();

                let forbidden_hosts = [
                    ssh_target.host.as_str(),
                    current_binding.endpoint.server.as_str(),
                ];
                let (
                    health,
                    anomalies,
                    cert_drifted,
                    crit_count,
                    warn_count,
                    hist_summary,
                    last_error,
                    cache_audit,
                ) = match audit_res {
                    Ok(report) => {
                        let (h, anoms, drifted) = extract_patrol_anomalies_from_audit(
                            &current_binding,
                            &report,
                            monitor_sample.as_ref(),
                        );
                        let c_cnt = anoms
                            .iter()
                            .filter(|a| a.severity == AuditSeverity::Critical)
                            .count() as u32;
                        let w_cnt = anoms
                            .iter()
                            .filter(|a| a.severity == AuditSeverity::Warn)
                            .count() as u32;
                        entry.state.sing_box_version = report.version.sing_box_version.clone();
                        entry.state.binary_path = report.version.binary_path.clone();
                        entry.state.unit_active_state = monitor_sample
                            .as_ref()
                            .map(|m| m.process.active_state.clone())
                            .filter(|s| !s.is_empty() && s != "unknown")
                            .or_else(|| Some(report.deployment.unit_active_state.clone()));
                        entry.state.inbound_port_listening = monitor_sample
                            .as_ref()
                            .and_then(|m| m.process.inbound_port_listening)
                            .or_else(|| {
                                let family = match current_binding.endpoint.protocol {
                                    SelfHostedProtocol::Hysteria2 => "udp",
                                    SelfHostedProtocol::Shadowsocks => "tcp",
                                    SelfHostedProtocol::Other => "",
                                };
                                (!family.is_empty() && !report.listeners.listening_ports.is_empty())
                                    .then(|| {
                                        report.listeners.listening_ports.iter().any(|lp| {
                                            lp.port == current_binding.endpoint.server_port
                                                && lp.proto.eq_ignore_ascii_case(family)
                                        })
                                    })
                            });
                        entry.state.cert_days_until_expiry = if report.tls.applicable {
                            report.tls.days_until_expiry
                        } else {
                            None
                        };
                        entry.state.cert_fingerprint_drifted = drifted;

                        let summary = if anoms.is_empty() {
                            "服务在线 · 安全与监听正常".into()
                        } else {
                            anoms
                                .iter()
                                .take(2)
                                .map(|a| a.title.as_str())
                                .collect::<Vec<_>>()
                                .join("；")
                        };
                        (h, anoms, drifted, c_cnt, w_cnt, summary, None, Some(report))
                    }
                    Err(err) => {
                        let safe_err = sanitize_patrol_text(&err.message, &forbidden_hosts, 200);
                        let (h, anoms) = extract_offline_anomaly_for(&safe_err, &forbidden_hosts);
                        entry.state.unit_active_state = None;
                        entry.state.inbound_port_listening = None;
                        entry.state.cert_fingerprint_drifted = false;
                        (
                            h,
                            anoms,
                            false,
                            1,
                            0,
                            "SSH 巡检失败或服务器不可达".into(),
                            Some(safe_err),
                            None,
                        )
                    }
                };

                let (next_alert_state, alert_kind) =
                    evaluate_alert_transition(&entry.state.alert_state, &anomalies, checked_at);
                entry.state.health = health;
                entry.state.last_checked_at = Some(checked_at);
                entry.state.next_check_at = if entry.policy.enabled {
                    Some(compute_next_check_at(checked_at, entry.policy.interval_mins))
                } else {
                    None
                };
                entry.state.critical_count = crit_count;
                entry.state.warn_count = warn_count;
                entry.state.active_anomalies = anomalies.clone();
                entry.state.last_error = last_error.clone();
                entry.state.last_trigger = Some(trigger);
                entry.state.alert_state = next_alert_state;
                entry.state.cert_fingerprint_drifted = cert_drifted;

                let anomaly_keys: Vec<String> = anomalies.iter().map(|a| a.key.clone()).collect();
                let history_entry = PatrolHistoryEntry {
                    checked_at,
                    trigger,
                    health,
                    sing_box_version: entry.state.sing_box_version.clone(),
                    unit_active_state: entry.state.unit_active_state.clone(),
                    inbound_port_listening: entry.state.inbound_port_listening,
                    critical_count: crit_count,
                    warn_count,
                    anomaly_keys: anomaly_keys.clone(),
                    summary: hist_summary,
                    error: last_error,
                };
                push_bounded_history(&mut entry.state, history_entry);

                vault::save_json_compact_atomic(
                    &guard.paths.self_hosted_patrol,
                    &guard.self_hosted_patrol,
                )?;

                let event = alert_kind.map(|kind| {
                    let (title, detail) = match kind {
                        SelfHostedPatrolAlertKind::AnomalyDetected => (
                            if health == PatrolHealthStatus::Warning {
                                format!("自建节点巡检告警：{}", node_tag)
                            } else {
                                format!("自建节点巡检异常：{}", node_tag)
                            },
                            anomalies
                                .iter()
                                .take(3)
                                .map(|a| format!("{}（{}）", a.title, a.detail))
                                .collect::<Vec<_>>()
                                .join("；"),
                        ),
                        SelfHostedPatrolAlertKind::AnomalyChanged => (
                            format!("自建节点出现新风险：{}", node_tag),
                            anomalies
                                .iter()
                                .take(3)
                                .map(|a| format!("{}（{}）", a.title, a.detail))
                                .collect::<Vec<_>>()
                                .join("；"),
                        ),
                        SelfHostedPatrolAlertKind::Recovered => (
                            format!("自建节点巡检已恢复：{}", node_tag),
                            format!("{}（{}）先前告警或异常已消除。", node_tag, profile_name),
                        ),
                    };
                    SelfHostedPatrolAlertEvent {
                        event_id: format!("patrol-evt-{}", uuid::Uuid::new_v4()),
                        kind,
                        binding_id: binding.id.clone(),
                        profile_id: binding.profile_id.clone(),
                        profile_name: profile_name.clone(),
                        node_tag: node_tag.clone(),
                        // Never broadcast raw `user@host:port` over the event bus; keep wire field empty.
                        ssh_label: String::new(),
                        health,
                        title,
                        detail: sanitize_patrol_text(&detail, &forbidden_hosts, 240),
                        anomaly_keys,
                        occurred_at: checked_at,
                    }
                });

                (event, cache_audit)
            };

            if let Some(report) = cache_audit {
                let mut audits = self.self_hosted.audits.lock().await;
                if self.self_hosted.binding_generation(&ctx.binding_id) == ctx.generation {
                    audits.insert(
                        binding.id.clone(),
                        CachedAudit {
                            report,
                            ssh_target,
                        },
                    );
                }
            }

            event
        };

        if let Some(evt) = alert_event {
            let _ = self.self_hosted.patrol_alerts_tx.send(evt);
        }
        let _ = self.self_hosted.patrol_updates_tx.send(());

        Ok(Some(self.build_single_fleet_item(binding_id).await?))
    }

    fn patrol_state_valid_locked(
        &self,
        guard: &OrchestratorData,
        ctx: &PatrolExecutionContext,
    ) -> bool {
        if self.self_hosted.binding_generation(&ctx.binding_id) != ctx.generation {
            return false;
        }
        let binding_ok = guard.self_hosted_records.iter().any(|r| {
            r.id == ctx.binding_id
                && r.profile_id == ctx.profile_id
                && r.endpoint.matches_endpoint(&ctx.binding_endpoint)
                && r.endpoint.sni == ctx.binding_endpoint.sni
                && r.ssh
                    .as_ref()
                    .and_then(|s| s.normalized().ok())
                    .as_ref()
                    == Some(&ctx.ssh_target)
        });
        if !binding_ok {
            return false;
        }
        if ctx.trigger == PatrolTriggerKind::Scheduled {
            return guard
                .self_hosted_patrol
                .entries
                .get(&ctx.binding_id)
                .is_some_and(|e| {
                    e.policy.enabled
                        && e.policy.revision == ctx.policy_revision
                        && e.policy.bound_ssh.as_ref() == Some(&ctx.ssh_target)
                        && e.policy.bound_endpoint.as_ref().is_some_and(|ep| {
                            ep.matches_endpoint(&ctx.resolved_endpoint)
                                && ep.sni == ctx.resolved_endpoint.sni
                        })
                        && e.policy
                            .bound_node_tag
                            .as_deref()
                            .is_none_or(|t| t == ctx.node_tag)
                });
        }
        true
    }

    async fn check_patrol_state(&self, ctx: &PatrolExecutionContext) -> bool {
        let guard = self.data.read().await;
        self.patrol_state_valid_locked(&guard, ctx)
    }

    async fn verify_patrol_context(&self, ctx: &PatrolExecutionContext) -> bool {
        if !self.check_patrol_state(ctx).await {
            return false;
        }
        let compiled = self.preview_compile_cached(&ctx.profile_id).await.ok();
        let subscription_ok = compiled
            .as_ref()
            .and_then(|c| {
                find_outbound_by_endpoint(&c.output().compiled_json, &ctx.binding_endpoint)
            })
            .is_some_and(|(tag, resolved)| {
                tag == ctx.node_tag && resolved.endpoint.sni == ctx.resolved_endpoint.sni
            });
        if !subscription_ok {
            return false;
        }
        self.check_patrol_state(ctx).await
    }

    async fn auto_disable_binding_patrol(
        &self,
        binding_id: &str,
        expected_generation: u64,
        expected_revision: u64,
        reason: &str,
    ) {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        if self.self_hosted.binding_generation(binding_id) != expected_generation {
            return;
        }
        if !guard.self_hosted_records.iter().any(|r| r.id == binding_id) {
            return;
        }
        if let Some(entry) = guard.self_hosted_patrol.entries.get_mut(binding_id)
            && entry.policy.enabled
            && entry.policy.revision == expected_revision
        {
            entry.disable_for_reason(reason, Utc::now());
            let _ = vault::save_json_compact_atomic(
                &guard.paths.self_hosted_patrol,
                &guard.self_hosted_patrol,
            );
            let _ = self.self_hosted.patrol_updates_tx.send(());
        }
    }

    /// Executes one scheduler evaluation pass at timestamp `now`:
    /// - Fast-exits under a read lock (zero `op_lock` contention, zero disk writes) when nothing is due.
    /// - Skips any missed intervals cleanly without firing catch-up bursts.
    /// - Runs due enabled nodes without overlapping concurrent patrols or hammering the same SSH server.
    pub(crate) async fn run_scheduled_patrol_tick(&self, now: DateTime<Utc>) -> usize {
        // Lock-free fast check: avoid acquiring global `op_lock` + `data.write()` unless at least
        // one enabled binding is due, missed, or has drifted from its record.
        let needs_write = {
            let guard = self.data.read().await;
            guard.self_hosted_patrol.entries.iter().any(|(bid, entry)| {
                if !entry.policy.enabled {
                    return false;
                }
                let Some(rec) = guard.self_hosted_records.iter().find(|r| &r.id == bid) else {
                    return true;
                };
                let Some(ref ssh) = rec.ssh else {
                    return true;
                };
                if entry.policy.bound_ssh.as_ref() != Some(ssh)
                    || entry
                        .policy
                        .bound_endpoint
                        .as_ref()
                        .is_none_or(|ep| !ep.matches_endpoint(&rec.endpoint))
                {
                    return true;
                }
                !matches!(
                    evaluate_schedule_slot(
                        entry.state.next_check_at,
                        entry.policy.interval_mins,
                        now
                    ),
                    ScheduleDecision::NotDue
                )
            })
        };
        if !needs_write {
            return 0;
        }

        let mut due_by_server: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut skipped_any = false;
        let mut reserved_any = false;

        {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            let records_by_id: HashMap<String, SelfHostedNodeRecord> = guard
                .self_hosted_records
                .iter()
                .map(|r| (r.id.clone(), r.clone()))
                .collect();

            for (binding_id, entry) in &mut guard.self_hosted_patrol.entries {
                if !entry.policy.enabled {
                    continue;
                }
                let Some(rec) = records_by_id.get(binding_id) else {
                    entry.disable_for_reason("binding_removed", now);
                    skipped_any = true;
                    continue;
                };
                let Some(ref ssh) = rec.ssh else {
                    entry.disable_for_reason("ssh_unbound", now);
                    skipped_any = true;
                    continue;
                };
                if entry.policy.bound_ssh.as_ref() != Some(ssh)
                    || entry
                        .policy
                        .bound_endpoint
                        .as_ref()
                        .is_none_or(|ep| !ep.matches_endpoint(&rec.endpoint))
                {
                    entry.disable_for_reason("binding_changed", now);
                    skipped_any = true;
                    continue;
                }

                match evaluate_schedule_slot(
                    entry.state.next_check_at,
                    entry.policy.interval_mins,
                    now,
                ) {
                    ScheduleDecision::NotDue => {}
                    ScheduleDecision::SkipMissed { rescheduled_to } => {
                        entry.state.next_check_at = Some(rescheduled_to);
                        skipped_any = true;
                    }
                    ScheduleDecision::RunNow { next_after } => {
                        // Reserve next slot immediately so slow SSH cannot cause overlapping ticks.
                        entry.state.next_check_at = Some(next_after);
                        reserved_any = true;
                        if !self.self_hosted.is_patrol_in_flight(binding_id) {
                            let server_key = format!("{}@{}:{}", ssh.user, ssh.host, ssh.port);
                            due_by_server
                                .entry(server_key)
                                .or_default()
                                .push(binding_id.clone());
                        }
                    }
                }
            }

            if skipped_any || reserved_any {
                let _ = vault::save_json_compact_atomic(
                    &guard.paths.self_hosted_patrol,
                    &guard.self_hosted_patrol,
                );
            }
        }

        if skipped_any {
            let _ = self.self_hosted.patrol_updates_tx.send(());
        }
        if due_by_server.is_empty() {
            return 0;
        }

        let sem = Arc::new(Semaphore::new(2));
        let mut handles = Vec::with_capacity(due_by_server.len());
        let mut scheduled_count = 0usize;

        for (_server_key, ids) in due_by_server {
            scheduled_count += ids.len();
            let orch = self.clone();
            let sem = sem.clone();
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire_owned().await;
                for bid in ids {
                    let _ = orch
                        .execute_patrol_for_binding(&bid, PatrolTriggerKind::Scheduled)
                        .await;
                }
            }));
        }

        for handle in handles {
            let _ = handle.await;
        }
        scheduled_count
    }

    /// Computes how long the periodic patrol scheduler should sleep before its next check.
    /// Returns `None` when zero bindings have periodic patrol enabled (zero-idle-polling:
    /// parks completely on `patrol_trigger` with 0 wakeups/hour and 0 lock acquisitions).
    async fn next_patrol_sleep_duration(&self) -> Option<Duration> {
        let now = Utc::now();
        let guard = self.data.read().await;
        let mut earliest: Option<DateTime<Utc>> = None;
        let mut any_enabled = false;
        for entry in guard.self_hosted_patrol.entries.values() {
            if !entry.policy.enabled {
                continue;
            }
            any_enabled = true;
            match entry.state.next_check_at {
                Some(due) => {
                    earliest = Some(earliest.map_or(due, |cur| cur.min(due)));
                }
                None => return Some(Duration::from_secs(1)),
            }
        }
        if !any_enabled {
            return None;
        }
        let secs = earliest
            .map(|due| (due - now).num_seconds().clamp(1, 60))
            .unwrap_or(30);
        Some(Duration::from_secs(secs as u64))
    }

    /// Spawns the app-lifetime periodic read-only self-hosted security patrol loop.
    /// Strictly zero-idle-polling: parks completely when no bindings have patrol enabled,
    /// and otherwise sleeps until the next due slot (capped at 60s to detect system sleep/wake).
    pub fn spawn_self_hosted_patrol_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let orch = self.clone();
        tokio::spawn(async move {
            loop {
                match orch.next_patrol_sleep_duration().await {
                    None => {
                        orch.self_hosted.patrol_trigger.notified().await;
                        continue;
                    }
                    Some(wait) => {
                        tokio::select! {
                            _ = tokio::time::sleep(wait) => {}
                            _ = orch.self_hosted.patrol_trigger.notified() => {}
                        }
                    }
                }
                let _ = orch.run_scheduled_patrol_tick(Utc::now()).await;
            }
        })
    }

    /// Read-only remote sing-box kernel upgrade & rollback assessment and planning.
    /// Strictly read-only: NEVER writes remote files, NEVER downloads binaries, NEVER executes
    /// upgrades or rollbacks, and always returns `execution_supported = false`.
    pub async fn assess_self_hosted_upgrade(
        &self,
        profile_id: &str,
        node_tag: &str,
        refresh_audit: bool,
    ) -> RouteResult<RemoteUpgradeAssessment> {
        let tag = validate_node_tag(node_tag)?.to_string();
        let audit_report = if refresh_audit {
            Some(self.audit_self_hosted_node(profile_id, &tag).await?)
        } else {
            None
        };

        // Read binding & co-hosted counts AFTER any optional refresh_audit so assessment reflects
        // the latest binding state and freshly cached audit snapshot.
        let resolved = self.resolve_profile_outbound(profile_id, &tag).await?;
        let (binding, co_hosted_bindings_count, persisted_ver, persisted_bin) = {
            let guard = self.data.read().await;
            let rec = find_matching_binding(&guard.self_hosted_records, profile_id, &resolved.endpoint)
                .cloned()
                .ok_or_else(|| schema_err("请先将该节点标记为自建节点后再进行升级评估。"))?;
            let co_hosted = match &rec.ssh {
                Some(ssh) => guard
                    .self_hosted_records
                    .iter()
                    .filter(|other| {
                        other
                            .ssh
                            .as_ref()
                            .is_some_and(|s| s.host == ssh.host && s.port == ssh.port)
                    })
                    .count(),
                None => 1,
            };
            let stored = guard.self_hosted_patrol.entries.get(&rec.id);
            (
                rec,
                co_hosted,
                stored.and_then(|s| s.state.sing_box_version.clone()),
                stored.and_then(|s| s.state.binary_path.clone()),
            )
        };

        let audit_report = match audit_report {
            Some(fresh) => Some(fresh),
            None => {
                let audits = self.self_hosted.audits.lock().await;
                audits
                    .get(&binding.id)
                    .filter(|c| {
                        binding.ssh.as_ref() == Some(&c.ssh_target)
                            && c.report.endpoint.matches_endpoint(&resolved.endpoint)
                    })
                    .map(|c| c.report.clone())
            }
        };

        Ok(build_remote_upgrade_assessment(
            &binding,
            &tag,
            audit_report.as_ref(),
            persisted_ver.as_deref(),
            persisted_bin.as_deref(),
            co_hosted_bindings_count,
            Utc::now(),
        ))
    }
}

struct PatrolExecutionContext {
    binding_id: String,
    profile_id: String,
    node_tag: String,
    binding_endpoint: SelfHostedEndpoint,
    resolved_endpoint: SelfHostedEndpoint,
    ssh_target: SshTargetConfig,
    generation: u64,
    policy_revision: u64,
    trigger: PatrolTriggerKind,
}

fn stale_patrol_abort(
    trigger: PatrolTriggerKind,
    msg: &'static str,
) -> RouteResult<Option<SelfHostedFleetNodeItem>> {
    if trigger == PatrolTriggerKind::Scheduled {
        Ok(None)
    } else {
        Err(schema_err(msg))
    }
}

fn unreachable_server_state(
    expected_family: &str,
    safe_err: String,
    checked_at: DateTime<Utc>,
) -> (
    DiagnosisServerSummary,
    HashMap<LlmServiceId, ServerServiceProbeSnapshot>,
) {
    let summary = DiagnosisServerSummary {
        ssh_reachable: false,
        ssh_error: Some(safe_err.clone()),
        unit_active_state: None,
        unit_sub_state: None,
        inbound_port_listening: None,
        inbound_protocol_family: expected_family.to_string(),
        host_cpu_percent: None,
        host_cpu_cores: None,
        load_avg_1m: None,
        host_mem_used_percent: None,
        process_rss_bytes: None,
        process_uptime_secs: None,
        resource_pressure: false,
    };
    let map = LlmServiceId::ALL
        .into_iter()
        .map(|svc| {
            (
                svc,
                ServerServiceProbeSnapshot {
                    ssh_reachable: false,
                    endpoints: untested_endpoints(svc, checked_at),
                    note: Some(format!("SSH 未连上服务器（{safe_err}），服务端探测未执行。")),
                    checked_at,
                },
            )
        })
        .collect();
    (summary, map)
}

#[cfg(test)]
mod patrol_race_tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use core_model::{
        FailureStage, PatrolHealthStatus, PatrolTriggerKind, RouteError, RouteResult,
        SelfHostedEndpoint, SelfHostedProtocol, SshTargetConfig,
    };
    use serde_json::{Value, json};
    use tokio::sync::Notify;

    use crate::Orchestrator;
    use crate::vault::VaultPaths;

    use super::SelfHostedRuntime;
    use super::audit::parse_and_evaluate_audit;
    use super::ssh::{SshCommandOutput, SshCommandRequest, SshExecFuture, SshExecutor};

    type GatedResponse = (bool, RouteResult<SshCommandOutput>);

    struct GatedPatrolSshExecutor {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        responses: Mutex<VecDeque<GatedResponse>>,
        recorded: Mutex<Vec<(SshTargetConfig, String)>>,
    }

    impl GatedPatrolSshExecutor {
        fn new(
            entered: Arc<Notify>,
            release: Arc<Notify>,
            responses: Vec<GatedResponse>,
        ) -> Self {
            Self {
                entered,
                release,
                responses: Mutex::new(responses.into()),
                recorded: Mutex::new(Vec::new()),
            }
        }

        fn commands(&self) -> Vec<String> {
            self.recorded
                .lock()
                .unwrap()
                .iter()
                .map(|(_, cmd)| cmd.clone())
                .collect()
        }
    }

    impl SshExecutor for GatedPatrolSshExecutor {
        fn execute<'a>(&'a self, request: SshCommandRequest) -> SshExecFuture<'a> {
            self.recorded
                .lock()
                .unwrap()
                .push((request.target, request.remote_command));
            let (should_gate, next) =
                self.responses.lock().unwrap().pop_front().unwrap_or_else(|| {
                    (
                        false,
                        Err(RouteError::new(
                            FailureStage::NetProbe,
                            "unexpected ssh call",
                        )),
                    )
                });
            let entered = self.entered.clone();
            let release = self.release.clone();
            Box::pin(async move {
                if should_gate {
                    entered.notify_one();
                    release.notified().await;
                }
                next
            })
        }
    }

    fn ok_json(v: Value) -> RouteResult<SshCommandOutput> {
        Ok(SshCommandOutput {
            exit_code: 0,
            stdout: v.to_string(),
            stderr: String::new(),
            truncated: false,
        })
    }

    fn sample_ss_profile_json() -> String {
        json!({
            "outbounds": [
                {"type": "selector", "tag": "Proxy", "outbounds": ["Self-SS"]},
                {
                    "type": "shadowsocks",
                    "tag": "Self-SS",
                    "server": "198.51.100.20",
                    "server_port": 8080,
                    "method": "2022-blake3-aes-128-gcm",
                    "password": "Zml4dHVyZS1zcy1rZXktMTY="
                },
                {"type": "direct", "tag": "direct"}
            ],
            "route": {"final": "Proxy"}
        })
        .to_string()
    }

    fn mock_ss_audit_json() -> Value {
        json!({
            "deployment": {
                "os_id": "debian",
                "os_pretty": "Debian GNU/Linux 13 (trixie)",
                "is_debian": true,
                "systemd_available": true,
                "unit_name": "sing-box.service",
                "unit_load_state": "loaded",
                "unit_active_state": "active",
                "unit_sub_state": "running",
                "unit_fragment_path": "/usr/lib/systemd/system/sing-box.service",
                "unit_dropins": ["/etc/systemd/system/sing-box.service.d/90-nodalroute-hardening.conf"],
                "dropin_details": [],
                "config_path": "/etc/sing-box/config.json",
                "config_exists": true,
                "config_mode": "single_file",
                "has_state_dir_flag": false,
                "config_dir_extra_json": [],
                "single_file_deployment": true,
                "other_singbox_units": [],
                "exec_start_summary": "{ path=/usr/bin/sing-box ; argv[]=/usr/bin/sing-box run -c /etc/sing-box/config.json }",
                "state_digest": "c".repeat(64),
                "can_privilege_escalate": true
            },
            "version": {
                "sing_box_version": "sing-box version 1.14.9",
                "binary_path": "/usr/bin/sing-box"
            },
            "isolation": {
                "service_user": "sing-box",
                "service_group": "sing-box",
                "runs_as_root": false,
                "no_new_privileges": true,
                "protect_system": "strict",
                "protect_home": "yes",
                "private_tmp": true,
                "private_devices": true,
                "protect_kernel_tunables": true,
                "protect_kernel_modules": true,
                "protect_kernel_logs": true,
                "protect_control_groups": true,
                "restrict_suid_sgid": true,
                "lock_personality": true,
                "restrict_namespaces": true,
                "system_call_architectures": "native",
                "umask": "0077",
                "capability_bounding_set": "",
                "nodalroute_dropin_present": true,
                "nodalroute_backup_count": 1,
                "latest_backup_id": "nr_20261218010101_abcd1234"
            },
            "permissions": [{
                "role": "config",
                "path": "/etc/sing-box/config.json",
                "exists": true,
                "mode_octal": "0640",
                "owner": "root",
                "group": "sing-box",
                "world_readable": false,
                "world_writable": false,
                "group_writable": false
            }],
            "firewall": {
                "backend": "ufw",
                "active": true,
                "default_incoming": "deny",
                "note": null
            },
            "listeners": {
                "matched_inbound": {
                    "inbound_type": "shadowsocks",
                    "tag": "ss-in",
                    "listen": "::",
                    "listen_port": 8080,
                    "protocol_family": "tcp",
                    "ss_method": "2022-blake3-aes-128-gcm",
                    "is_ss_2022": true,
                    "has_salamander_obfs": null,
                    "has_masquerade": null
                },
                "all_inbounds": [{
                    "inbound_type": "shadowsocks",
                    "tag": "ss-in",
                    "listen_port": 8080,
                    "protocol_family": "tcp"
                }],
                "listening_ports": [{
                    "proto": "tcp",
                    "bind_addr": "::",
                    "port": 8080,
                    "is_loopback": false,
                    "process_matches_singbox": true
                }],
                "clash_api_enabled": false,
                "clash_api_listen": null,
                "clash_api_has_secret": null,
                "clash_api_exposed_externally": false
            },
            "tls": {
                "applicable": false,
                "enabled": null,
                "cert_path": null,
                "key_path_configured": false,
                "leaf_sha256": null,
                "spki_sha256_b64": null,
                "subject_cn": null,
                "san_dns_names": [],
                "not_before": null,
                "not_after": null,
                "days_until_expiry": null,
                "self_signed": null,
                "is_ca": null
            },
            "auth": {
                "protocol": "shadowsocks",
                "ss_method": "2022-blake3-aes-128-gcm",
                "ss_2022_enabled": true,
                "user_count": 1,
                "salamander_enabled": null,
                "password_present": true,
                "password_length_ok": true,
                "weak_findings": []
            }
        })
    }

    fn mock_monitor_json() -> Value {
        json!({
            "mono_ns": 10_000_000_000u64,
            "active_state": "active",
            "sub_state": "running",
            "main_pid": 401,
            "inbound_port_listening": true,
            "inbound_protocol_family": "tcp"
        })
    }

    fn ssh_target(host: &str) -> SshTargetConfig {
        SshTargetConfig {
            direct_management: false,
            user: "admin".into(),
            host: host.into(),
            port: 2222,
        }
    }

    #[tokio::test]
    async fn patrol_mid_flight_rebind_aborts_before_second_ssh_monitor_call() {
        let audit_payload = mock_ss_audit_json();
        let sanity_ep = SelfHostedEndpoint::new(
            SelfHostedProtocol::Shadowsocks,
            "198.51.100.20",
            8080,
            None,
        );
        assert!(
            parse_and_evaluate_audit(&audit_payload.to_string(), "b1", "p1", "Self-SS", &sanity_ep)
                .is_ok(),
            "mock audit payload must parse cleanly so monitor SSH would run without the race guard"
        );

        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let ssh = Arc::new(GatedPatrolSshExecutor::new(
            entered.clone(),
            release.clone(),
            vec![
                (true, ok_json(audit_payload)),
                (false, ok_json(mock_monitor_json())),
            ],
        ));
        let orch = Arc::new(
            Orchestrator::open_with_paths(paths)
                .unwrap()
                .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh.clone(), None, None)),
        );
        let profile = orch
            .import_profile_text("patrol-rebind".into(), sample_ss_profile_json(), None)
            .await
            .unwrap();
        let status = orch
            .mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_target("198.51.100.20")))
            .await
            .unwrap();
        let binding_id = status.binding.expect("binding created").id;

        let orch_task = orch.clone();
        let bid_task = binding_id.clone();
        let patrol_task =
            tokio::spawn(async move { orch_task.patrol_self_hosted_node(&bid_task).await });

        // Wait until SSH #1 (read-only audit) is in flight, then rebind SSH to a different host.
        entered.notified().await;
        orch.mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_target("203.0.113.99")))
            .await
            .unwrap();
        release.notify_one();

        let outcome = patrol_task.await.unwrap();
        assert!(
            outcome.is_err(),
            "patrol must abort and discard stale results after mid-flight SSH rebind"
        );
        let cmds = ssh.commands();
        assert_eq!(
            cmds.len(),
            1,
            "mid-flight SSH rebind must prevent the second (monitor) SSH call, got: {cmds:?}"
        );
        assert!(cmds[0].contains("audit"));
        assert!(!cmds.iter().any(|c| c.contains("monitor")));

        assert!(
            orch.self_hosted.audits.lock().await.is_empty(),
            "stale audit must NOT be cached after rebind"
        );
        let overview = orch.get_self_hosted_fleet_overview().await.unwrap();
        let item = overview
            .items
            .iter()
            .find(|i| i.binding.id == binding_id)
            .expect("binding present");
        assert_eq!(item.patrol_state.health, PatrolHealthStatus::NeverChecked);
        assert!(item.patrol_state.last_checked_at.is_none());
        assert!(item.patrol_state.history.is_empty());
    }

    #[tokio::test]
    async fn scheduled_patrol_mid_flight_policy_change_skips_second_ssh_and_preserves_new_policy() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let ssh = Arc::new(GatedPatrolSshExecutor::new(
            entered.clone(),
            release.clone(),
            vec![
                (true, ok_json(mock_ss_audit_json())),
                (false, ok_json(mock_monitor_json())),
            ],
        ));
        let orch = Arc::new(
            Orchestrator::open_with_paths(paths)
                .unwrap()
                .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh.clone(), None, None)),
        );
        let profile = orch
            .import_profile_text("patrol-policy-race".into(), sample_ss_profile_json(), None)
            .await
            .unwrap();
        let status = orch
            .mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_target("198.51.100.20")))
            .await
            .unwrap();
        let binding_id = status.binding.expect("binding created").id;
        orch.set_self_hosted_patrol_policy(&binding_id, true, 60)
            .await
            .unwrap();

        let orch_task = orch.clone();
        let bid_task = binding_id.clone();
        let scheduled_task = tokio::spawn(async move {
            orch_task
                .execute_patrol_for_binding(&bid_task, PatrolTriggerKind::Scheduled)
                .await
        });

        // Wait until SSH #1 (audit) is in flight, then disable & re-enable patrol (bumping revision).
        entered.notified().await;
        orch.set_self_hosted_patrol_policy(&binding_id, false, 60)
            .await
            .unwrap();
        orch.set_self_hosted_patrol_policy(&binding_id, true, 30)
            .await
            .unwrap();
        release.notify_one();

        let outcome = scheduled_task.await.unwrap().unwrap();
        assert!(
            outcome.is_none(),
            "stale scheduled patrol must return Ok(None) after policy revision changed"
        );
        let cmds = ssh.commands();
        assert_eq!(
            cmds.len(),
            1,
            "policy revision change during audit must prevent monitor SSH, got: {cmds:?}"
        );
        assert!(cmds[0].contains("audit"));

        let overview = orch.get_self_hosted_fleet_overview().await.unwrap();
        let item = overview
            .items
            .iter()
            .find(|i| i.binding.id == binding_id)
            .expect("binding present");
        assert!(item.patrol_policy.enabled);
        assert_eq!(item.patrol_policy.interval_mins, 30);
        assert!(item.patrol_policy.disabled_reason.is_none());
        assert!(item.patrol_state.last_checked_at.is_none());
        assert!(item.patrol_state.history.is_empty());
        assert!(orch.self_hosted.audits.lock().await.is_empty());
    }

    #[tokio::test]
    async fn stale_auto_disable_does_not_disable_newer_patrol_policy() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let ssh = Arc::new(GatedPatrolSshExecutor::new(entered, release, vec![]));
        let orch = Orchestrator::open_with_paths(paths)
            .unwrap()
            .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh, None, None));
        let profile = orch
            .import_profile_text("patrol-autodisable".into(), sample_ss_profile_json(), None)
            .await
            .unwrap();
        let status = orch
            .mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_target("198.51.100.20")))
            .await
            .unwrap();
        let binding_id = status.binding.expect("binding created").id;
        let enabled_item = orch
            .set_self_hosted_patrol_policy(&binding_id, true, 60)
            .await
            .unwrap();
        let gen_now = orch.self_hosted.binding_generation(&binding_id);
        let rev_now = enabled_item.patrol_policy.revision;

        // Stale revision must NOT disable the current policy.
        orch.auto_disable_binding_patrol(
            &binding_id,
            gen_now,
            rev_now.saturating_sub(1),
            "subscription_node_changed",
        )
        .await;
        // Stale generation must NOT disable the current policy.
        orch.auto_disable_binding_patrol(
            &binding_id,
            gen_now.wrapping_add(1),
            rev_now,
            "binding_changed",
        )
        .await;

        let still_enabled = orch.build_single_fleet_item(&binding_id).await.unwrap();
        assert!(still_enabled.patrol_policy.enabled);
        assert_eq!(still_enabled.patrol_policy.revision, rev_now);
        assert!(still_enabled.patrol_policy.disabled_reason.is_none());

        // Matching generation + revision MUST disable cleanly and bump revision.
        orch.auto_disable_binding_patrol(
            &binding_id,
            gen_now,
            rev_now,
            "subscription_node_changed",
        )
        .await;
        let disabled = orch.build_single_fleet_item(&binding_id).await.unwrap();
        assert!(!disabled.patrol_policy.enabled);
        assert_eq!(disabled.patrol_policy.revision, rev_now + 1);
        assert_eq!(
            disabled.patrol_policy.disabled_reason.as_deref(),
            Some("subscription_node_changed")
        );
    }
}
