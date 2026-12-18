//! Self-hosted sing-box node management: local profile+endpoint binding,
//! hardened OpenSSH read-only audit, verified Hysteria2 leaf-cert SHA-256 pinning,
//! and minimal reversible systemd drop-in hardening with server-side timed rollback.

pub mod audit;
pub mod scripts;
pub mod ssh;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use core_model::{
    CertPinApplyResult, CertPinVerification, FailureStage, HardeningApplyResult,
    HardeningOutcomeStatus, HardeningPreview, HardeningRollbackResult, IsolationSummary,
    LocalTrustedCertPin, RouteError, RouteResult, SelfHostedAuditReport, SelfHostedEndpoint,
    SelfHostedNodeRecord, SelfHostedNodeStatus, SelfHostedProtocol, SshTargetConfig,
    TrustedCertPin, TunState, normalize_sha256_hex, validate_backup_id,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::pinning::{self, LeafHandshakeVerification};
use crate::{Orchestrator, OrchestratorData, vault};

use self::audit::{build_hardening_preview, check_mode_token, parse_and_evaluate_audit};
use self::scripts::{
    AUDIT_SCRIPT, CERT_FETCH_SCRIPT, HARDENING_DISARM_SCRIPT, HARDENING_ROLLBACK_SCRIPT,
    build_hardening_apply_script,
};
use self::ssh::{
    AUDIT_TIMEOUT, HARDENING_TIMEOUT, OpenSshExecutor, SshCommandRequest, SshExecutor,
    sanitize_ssh_message,
};

const AUDIT_FRESHNESS_SECS: i64 = 300;
const TOKEN_TTL_SECS: i64 = 300;

type HandshakeHook =
    Arc<dyn Fn(&Value, &str) -> RouteResult<LeafHandshakeVerification> + Send + Sync>;
type ForwardingHook = Arc<dyn Fn(&str) -> RouteResult<u64> + Send + Sync>;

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
    audits: Mutex<HashMap<String, CachedAudit>>,
    pending_pins: Mutex<HashMap<String, PendingPinVerification>>,
    pending_plans: Mutex<HashMap<String, PendingHardeningPlan>>,
    mutate_lock: Mutex<()>,
}

impl Default for SelfHostedRuntime {
    fn default() -> Self {
        Self {
            ssh: Arc::new(OpenSshExecutor),
            handshake_override: None,
            forwarding_override: None,
            audits: Mutex::new(HashMap::new()),
            pending_pins: Mutex::new(HashMap::new()),
            pending_plans: Mutex::new(HashMap::new()),
            mutate_lock: Mutex::new(()),
        }
    }
}

#[cfg(test)]
impl SelfHostedRuntime {
    pub(crate) fn with_mocks(
        ssh: Arc<dyn SshExecutor>,
        handshake_override: Option<HandshakeHook>,
        forwarding_override: Option<ForwardingHook>,
    ) -> Self {
        Self {
            ssh,
            handshake_override,
            forwarding_override,
            audits: Mutex::new(HashMap::new()),
            pending_pins: Mutex::new(HashMap::new()),
            pending_plans: Mutex::new(HashMap::new()),
            mutate_lock: Mutex::new(()),
        }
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
    #[serde(default)]
    disarmed: bool,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RemoteRollbackPayload {
    ok: bool,
    #[serde(default)]
    restored: bool,
    #[serde(default)]
    error: Option<String>,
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
    let server = ob["server"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| schema_err("该节点缺少服务器地址，无法绑定真实端点。"))?;
    let port = ob["server_port"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&p| p > 0)
        .ok_or_else(|| schema_err("该节点缺少有效的服务器端口，无法绑定真实端点。"))?;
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
    Ok(ResolvedOutbound {
        endpoint: SelfHostedEndpoint::new(protocol, server, port, sni),
        raw_outbound: ob.clone(),
        has_salamander,
        outbound_insecure,
    })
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
) -> RouteResult<()> {
    let before = guard.self_hosted_records.len();
    guard
        .self_hosted_records
        .retain(|r| r.profile_id != profile_id);
    if guard.self_hosted_records.len() != before {
        vault::save_json_atomic(&guard.paths.self_hosted_nodes, &guard.self_hosted_records)?;
        sync_local_trusted_pins_locked(guard)?;
    }
    Ok(())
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
        let compiled = self.preview_compile(profile_id).await?;
        extract_outbound(&compiled.compiled_json, tag)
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
        let protocol_supported_for_audit = matches!(
            resolved.endpoint.protocol,
            SelfHostedProtocol::Shadowsocks | SelfHostedProtocol::Hysteria2
        );
        let tls_pin_supported = resolved.endpoint.protocol == SelfHostedProtocol::Hysteria2;
        Ok(SelfHostedNodeStatus {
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
        let tag = validate_node_tag(node_tag)?.to_string();
        let normalized_ssh = match ssh {
            Some(cfg) => Some(cfg.normalized()?),
            None => None,
        };
        let resolved = self.resolve_profile_outbound(profile_id, &tag).await?;

        let _op = self.op_lock.lock().await;
        let record = {
            let mut guard = self.data.write().await;
            guard.profile(profile_id)?;
            let now = Utc::now();
            let mut records = guard.self_hosted_records.clone();
            let saved = if let Some(existing) = records
                .iter_mut()
                .find(|r| r.profile_id == profile_id && r.endpoint.matches_endpoint(&resolved.endpoint))
            {
                existing.last_node_tag = tag.clone();
                existing.endpoint = resolved.endpoint.clone();
                if normalized_ssh.is_some() {
                    existing.ssh = normalized_ssh;
                }
                existing.updated_at = now;
                existing.clone()
            } else {
                let rec = SelfHostedNodeRecord {
                    id: format!("sh-{}", uuid::Uuid::new_v4()),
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
            saved
        };

        // Invalidate cached audit/plan for this binding whenever SSH target or mark changes.
        self.self_hosted.audits.lock().await.remove(&record.id);
        self.self_hosted
            .pending_plans
            .lock()
            .await
            .retain(|_, p| p.binding_id != record.id);

        self.get_self_hosted_node_status(profile_id, &tag).await
    }

    /// Unbinds a self-hosted node from this local profile & endpoint, also clearing any local pin.
    pub async fn unbind_self_hosted_node(
        &self,
        profile_id: &str,
        node_tag: &str,
    ) -> RouteResult<()> {
        let tag = validate_node_tag(node_tag)?.to_string();
        let resolved_ep = self
            .resolve_profile_outbound(profile_id, &tag)
            .await
            .ok()
            .map(|r| r.endpoint);

        let _op = self.op_lock.lock().await;
        let removed_ids: Vec<String> = {
            let mut guard = self.data.write().await;
            guard.profile(profile_id)?;
            let mut records = guard.self_hosted_records.clone();
            let mut removed = Vec::new();
            records.retain(|r| {
                let matches = r.profile_id == profile_id
                    && match &resolved_ep {
                        Some(ep) => r.endpoint.matches_endpoint(ep),
                        None => r.last_node_tag == tag,
                    };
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
            removed
        };

        for id in removed_ids {
            self.self_hosted.audits.lock().await.remove(&id);
            self.self_hosted
                .pending_pins
                .lock()
                .await
                .retain(|_, p| p.binding_id != id);
            self.self_hosted
                .pending_plans
                .lock()
                .await
                .retain(|_, p| p.binding_id != id);
        }
        Ok(())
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

        let report = self
            .run_readonly_audit_with_target(&binding, &resolved.endpoint, node_tag, &ssh_target)
            .await?;

        self.self_hosted.audits.lock().await.insert(
            binding.id.clone(),
            CachedAudit {
                report: report.clone(),
                ssh_target,
            },
        );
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

        let (updated_binding, active_user_profile, active_tun_profile) = {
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

            let active_user = guard
                .active_kernel
                .as_ref()
                .is_some_and(|k| k.profile_id == pending.profile_id);
            let active_tun = matches!(
                &guard.snapshot.tun,
                TunState::Active { profile_id: Some(pid), .. } if pid == &pending.profile_id
            );
            (saved, active_user, active_tun)
        };

        let mut reloaded = false;
        let mut reload_note = None;
        if reload_if_active {
            if active_user_profile {
                match self.start_or_reload_profile(&pending.profile_id).await {
                    Ok(_) => reloaded = true,
                    Err(e) => {
                        reload_note = Some(format!(
                            "指纹已保存，但自动重载运行内核失败（{}）；重启内核后将生效。",
                            e.message
                        ));
                    }
                }
            } else if active_tun_profile {
                reload_note = Some(
                    "指纹已保存；当前由 TUN 接管流量，请重新开启 TUN 使新指纹生效。".into(),
                );
            }
        }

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
    ) -> RouteResult<SelfHostedNodeStatus> {
        let tag = validate_node_tag(node_tag)?.to_string();
        let resolved = self.resolve_profile_outbound(profile_id, &tag).await?;

        let active_user_profile = {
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

            guard
                .active_kernel
                .as_ref()
                .is_some_and(|k| k.profile_id == profile_id)
        };

        // Recompute requires_certificate_probe cleanly via offline preview compile.
        if let Ok(compiled) = self.preview_compile(profile_id).await {
            let requires_probe = pinning::required(&compiled.compiled_json);
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            let _ = guard.edit_profile(profile_id, |p| {
                p.requires_certificate_probe = requires_probe;
            });
            self.publish_locked(&mut guard);
        }

        if reload_if_active && active_user_profile {
            let _ = self.start_or_reload_profile(profile_id).await;
        }

        self.get_self_hosted_node_status(profile_id, &tag).await
    }

    async fn is_local_kernel_ready_for_profile(&self, profile_id: &str) -> bool {
        if self.self_hosted.forwarding_override.is_some() {
            return true;
        }
        let guard = self.data.read().await;
        let user_ready = guard.snapshot.kernel_ready
            && guard
                .active_kernel
                .as_ref()
                .is_some_and(|k| k.profile_id == profile_id);
        let tun_ready = guard.snapshot.tun_proxy_ready
            && matches!(
                &guard.snapshot.tun,
                TunState::Active { profile_id: Some(pid), .. } if pid == profile_id
            );
        user_ready || tun_ready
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

        let kernel_ready = self.is_local_kernel_ready_for_profile(profile_id).await;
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
        {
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
        }
        if !self.is_local_kernel_ready_for_profile(&plan.profile_id).await {
            return Err(schema_err(
                "本地内核未在当前配置上运行，无法执行选定节点转发复测，已拒绝执行加固。",
            ));
        }

        let backup_id = make_backup_id();
        validate_backup_id(&backup_id)?;
        let apply_script = build_hardening_apply_script(&plan.dropin_content);
        let apply_cmd = format!(
            "sh -s -- apply {} {} {} {}",
            backup_id, plan.rollback_window_secs, plan.check_mode, plan.state_digest
        );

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

        let apply_out = match apply_exec {
            Ok(out) => out,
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
                        "加固执行期间 SSH 中断或超时；若服务端已启动保护计时器，将在 {} 秒内独立自动回滚。",
                        plan.rollback_window_secs
                    ),
                    detail: Some(err.to_string()),
                    post_audit: None,
                });
            }
        };

        let apply_payload: RemoteApplyPayload = serde_json::from_str(apply_out.stdout.trim())
            .map_err(|e| {
                RouteError::new(FailureStage::NetProbe, "无法解析远端加固执行结果。")
                    .with_detail(sanitize_ssh_message(&e.to_string(), 200))
            })?;

        if !apply_payload.ok {
            let err_code = apply_payload.error.as_deref().unwrap_or("aborted");
            let rollback_failed = err_code.contains("rollback_failed");
            if apply_payload.rolled_back || rollback_failed {
                let effective_backup = apply_payload
                    .backup_id
                    .clone()
                    .filter(|id| validate_backup_id(id).is_ok())
                    .unwrap_or_else(|| backup_id.clone());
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
                        "远端应用失败且立即回滚未能确认恢复，请检查服务器服务状态并执行手动恢复。".into()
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
                    _ => "远端前置条件校验未通过，未对服务进行修改。".into(),
                },
                detail: apply_payload.error,
                post_audit: None,
            });
        }

        let effective_backup = apply_payload
            .backup_id
            .clone()
            .filter(|id| validate_backup_id(id).is_ok())
            .unwrap_or_else(|| backup_id.clone());
        self.persist_last_backup_id(&binding.id, &effective_backup)
            .await;

        // Post-apply Step 1: SSH read-only audit verification
        let post_audit_res = self
            .run_readonly_audit_with_target(&binding, &plan.endpoint, &plan.node_tag, &ssh_target)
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

        // Post-apply Step 2: Actual selected node forwarding retest
        let (forwarding_verified, forwarding_delay_ms, fwd_err) =
            match self.retest_selected_node_forwarding(&plan.node_tag).await {
                Ok(ms) => (true, Some(ms), None),
                Err(e) => (false, None, Some(e.to_string())),
            };

        if ssh_verified && forwarding_verified {
            // Both verified -> disarm server-side timed rollback under lock & deadline check!
            let disarm_res = self
                .self_hosted
                .ssh
                .execute(SshCommandRequest {
                    target: ssh_target.clone(),
                    remote_command: format!("sh -s -- disarm {effective_backup}"),
                    stdin_script: HARDENING_DISARM_SCRIPT.to_string(),
                    timeout: AUDIT_TIMEOUT,
                })
                .await;
            let parsed_disarm = disarm_res
                .as_ref()
                .ok()
                .and_then(|o| serde_json::from_str::<RemoteDisarmPayload>(o.stdout.trim()).ok());
            let disarmed = parsed_disarm.as_ref().is_some_and(|p| p.ok && p.disarmed);

            if disarmed {
                if let Some(ref report) = post_audit {
                    self.self_hosted.audits.lock().await.insert(
                        binding.id.clone(),
                        CachedAudit {
                            report: report.clone(),
                            ssh_target,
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
                    summary: "最小范围加固已应用，SSH 与当前选中节点实际转发复测均已通过，服务端定时回滚已解除。".into(),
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
                        "复测通过但未能确认解除服务端定时回滚，服务器将在 {} 秒窗口到期后自动回滚。",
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
            .is_some_and(|p| p.ok && p.restored);

        if rolled_back_now {
            let refreshed = self
                .run_readonly_audit_with_target(&binding, &plan.endpoint, &plan.node_tag, &ssh_target)
                .await
                .ok();
            if let Some(ref r) = refreshed {
                self.self_hosted.audits.lock().await.insert(
                    binding.id.clone(),
                    CachedAudit {
                        report: r.clone(),
                        ssh_target,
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
        backup_id: Option<String>,
    ) -> RouteResult<HardeningRollbackResult> {
        let _mutate = self.self_hosted.mutate_lock.lock().await;
        let (resolved, binding, ssh_target) = self.require_bound_ssh(profile_id, node_tag).await?;

        let target_backup = match backup_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        {
            Some(id) => id,
            None => {
                if let Some(id) = binding.last_backup_id.clone() {
                    id
                } else {
                    let cached_id = self
                        .self_hosted
                        .audits
                        .lock()
                        .await
                        .get(&binding.id)
                        .and_then(|c| c.report.isolation.latest_backup_id.clone());
                    cached_id.ok_or_else(|| {
                        schema_err("未找到可恢复的备份标识，请先执行体检确认远端备份。")
                    })?
                }
            }
        };
        validate_backup_id(&target_backup)?;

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
        if !parsed.ok || !parsed.restored {
            let reason = match parsed.error.as_deref() {
                Some("stale_backup_rejected") => "拒绝恢复非最新备份，请先重新体检确认最新备份标识。",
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
            .run_readonly_audit_with_target(&binding, &resolved.endpoint, node_tag, &ssh_target)
            .await
            .ok();
        let ssh_verified = post_audit
            .as_ref()
            .is_some_and(|r| r.deployment.unit_active_state == "active");
        if let Some(ref report) = post_audit {
            self.self_hosted.audits.lock().await.insert(
                binding.id.clone(),
                CachedAudit {
                    report: report.clone(),
                    ssh_target,
                },
            );
        }

        let (forwarding_verified, forwarding_delay_ms) =
            if self.is_local_kernel_ready_for_profile(profile_id).await {
                match self.retest_selected_node_forwarding(node_tag).await {
                    Ok(ms) => (Some(true), Some(ms)),
                    Err(_) => (Some(false), None),
                }
            } else {
                (None, None)
            };

        Ok(HardeningRollbackResult {
            backup_id: target_backup,
            restored: true,
            ssh_verified,
            forwarding_verified,
            forwarding_delay_ms,
            summary: if ssh_verified {
                "已按备份恢复 sing-box.service 配置并确认服务运行正常。".into()
            } else {
                "已执行恢复脚本，但未能经 SSH 确认服务状态，请重新体检核对。".into()
            },
            post_audit,
        })
    }
}
