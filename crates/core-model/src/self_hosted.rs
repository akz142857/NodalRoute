use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{FailureStage, RouteError, RouteResult};

pub const DEFAULT_SSH_PORT: u16 = 22;
pub const MIN_ROLLBACK_WINDOW_SECS: u64 = 60;
pub const DEFAULT_ROLLBACK_WINDOW_SECS: u64 = 90;
pub const MAX_ROLLBACK_WINDOW_SECS: u64 = 180;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfHostedProtocol {
    Shadowsocks,
    Hysteria2,
    Other,
}

impl SelfHostedProtocol {
    pub fn from_outbound_type(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "shadowsocks" | "ss" => Self::Shadowsocks,
            "hysteria2" | "hy2" => Self::Hysteria2,
            _ => Self::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
            Self::Other => "other",
        }
    }
}

/// Real endpoint identity used to bind self-hosted management and trusted cert pins
/// strictly to a local profile and actual remote endpoint rather than mutable display tags alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SelfHostedEndpoint {
    pub protocol: SelfHostedProtocol,
    pub server: String,
    pub server_port: u16,
    #[serde(default)]
    pub sni: Option<String>,
}

impl SelfHostedEndpoint {
    pub fn normalize_server(raw: &str) -> String {
        let trimmed = raw.trim();
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        unbracketed.trim_end_matches('.').to_ascii_lowercase()
    }

    pub fn new(
        protocol: SelfHostedProtocol,
        server: impl AsRef<str>,
        server_port: u16,
        sni: Option<String>,
    ) -> Self {
        Self {
            protocol,
            server: Self::normalize_server(server.as_ref()),
            server_port,
            sni: sni
                .map(|s| Self::normalize_server(&s))
                .filter(|s| !s.is_empty()),
        }
    }

    pub fn matches_endpoint(&self, other: &Self) -> bool {
        self.protocol == other.protocol
            && self.server_port == other.server_port
            && Self::normalize_server(&self.server) == Self::normalize_server(&other.server)
    }

    pub fn canonical_key(&self) -> String {
        format!(
            "{}:{}:{}",
            self.protocol.as_str(),
            Self::normalize_server(&self.server),
            self.server_port
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTargetConfig {
    pub user: String,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
}

fn default_ssh_port() -> u16 {
    DEFAULT_SSH_PORT
}

impl SshTargetConfig {
    pub fn normalized(&self) -> RouteResult<Self> {
        let user = self.user.trim().to_string();
        let host = SelfHostedEndpoint::normalize_server(&self.host);
        let port = self.port;
        validate_ssh_user(&user)?;
        validate_ssh_host(&host)?;
        if port == 0 {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "SSH 端口必须在 1–65535 之间。",
            ));
        }
        Ok(Self { user, host, port })
    }
}

pub fn validate_ssh_user(user: &str) -> RouteResult<()> {
    if user.is_empty()
        || user.len() > 64
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "SSH 用户名格式无效，仅支持字母、数字、点、下划线和连字符，且不能以连字符开头。",
        ));
    }
    Ok(())
}

pub fn validate_ssh_host(host: &str) -> RouteResult<()> {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('-')
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "SSH 主机地址无效，请输入合法的域名或 IP 地址。",
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let disallowed = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_link_local()
                    || v4.is_broadcast()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if disallowed {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "SSH 主机不能是回环、未指定、组播或链路本地地址。",
            ));
        }
        return Ok(());
    }
    if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "SSH 主机不能是 localhost。",
        ));
    }
    let labels: Vec<&str> = host.split('.').collect();
    let valid_labels = !labels.is_empty()
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !valid_labels {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "SSH 主机名包含非法字符或格式不正确。",
        ));
    }
    Ok(())
}

pub fn validate_backup_id(backup_id: &str) -> RouteResult<()> {
    if backup_id.len() < 8
        || backup_id.len() > 64
        || backup_id.starts_with('-')
        || !backup_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "备份标识格式无效。",
        ));
    }
    Ok(())
}

pub fn normalize_sha256_hex(raw: &str) -> RouteResult<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("SHA256 Fingerprint=")
        .or_else(|| trimmed.strip_prefix("sha256 Fingerprint="))
        .unwrap_or(trimmed)
        .trim();
    let hex_only: String = stripped
        .chars()
        .filter(|&c| c != ':' && c != ' ')
        .collect();
    if hex_only.len() != 64 || !hex_only.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "证书 SHA-256 指纹格式无效。",
        ));
    }
    Ok(hex_only.to_ascii_lowercase())
}

/// Compiler-visible local trusted leaf certificate pin for a single profile's Hysteria2 endpoint.
/// Stored locally only; never synced in WebDAV backups or accepted from untrusted settings IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTrustedCertPin {
    pub protocol: SelfHostedProtocol,
    pub server: String,
    pub server_port: u16,
    pub leaf_sha256: String,
    #[serde(default)]
    pub pin_only: bool,
}

impl LocalTrustedCertPin {
    pub fn matches_outbound(&self, outbound_type: &str, server: &str, port: u16) -> bool {
        self.protocol == SelfHostedProtocol::Hysteria2
            && SelfHostedProtocol::from_outbound_type(outbound_type) == SelfHostedProtocol::Hysteria2
            && self.server_port == port
            && SelfHostedEndpoint::normalize_server(&self.server)
                == SelfHostedEndpoint::normalize_server(server)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedCertPin {
    pub leaf_sha256: String,
    #[serde(default)]
    pub pin_only: bool,
    pub bound_at: DateTime<Utc>,
    pub verified_via_ssh_host: String,
    #[serde(default)]
    pub subject_cn: Option<String>,
    #[serde(default)]
    pub not_after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedNodeRecord {
    pub id: String,
    pub profile_id: String,
    pub last_node_tag: String,
    pub endpoint: SelfHostedEndpoint,
    #[serde(default)]
    pub ssh: Option<SshTargetConfig>,
    #[serde(default)]
    pub trusted_cert_pin: Option<TrustedCertPin>,
    #[serde(default)]
    pub last_backup_id: Option<String>,
    pub marked_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedNodeStatus {
    pub profile_id: String,
    pub node_tag: String,
    pub endpoint: Option<SelfHostedEndpoint>,
    pub protocol_supported_for_audit: bool,
    pub tls_pin_supported: bool,
    pub has_salamander: bool,
    pub outbound_insecure: bool,
    pub binding: Option<SelfHostedNodeRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Pass,
    Info,
    Warn,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub id: String,
    pub category: String,
    pub severity: AuditSeverity,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropInAuditSummary {
    pub path: String,
    pub compatible_pure_hardening: bool,
    #[serde(default)]
    pub directives: Vec<String>,
    #[serde(default)]
    pub rejected_reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeploymentSummary {
    pub os_id: String,
    pub os_pretty: String,
    pub is_debian: bool,
    pub systemd_available: bool,
    pub unit_name: String,
    pub unit_load_state: String,
    pub unit_active_state: String,
    pub unit_sub_state: String,
    #[serde(default)]
    pub unit_fragment_path: Option<String>,
    #[serde(default)]
    pub unit_dropins: Vec<String>,
    #[serde(default)]
    pub dropin_details: Vec<DropInAuditSummary>,
    pub config_path: String,
    pub config_exists: bool,
    /// `"single_file"` (`-c /etc/sing-box/config.json`) or `"config_dir_single_json"` (`-C /etc/sing-box` with sole `config.json`) or `"unsupported"`.
    #[serde(default)]
    pub config_mode: String,
    #[serde(default)]
    pub has_state_dir_flag: bool,
    #[serde(default)]
    pub config_dir_extra_json: Vec<String>,
    pub single_file_deployment: bool,
    #[serde(default)]
    pub other_singbox_units: Vec<String>,
    #[serde(default)]
    pub exec_start_summary: Option<String>,
    #[serde(default)]
    pub state_digest: Option<String>,
    pub can_privilege_escalate: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VersionSummary {
    #[serde(default)]
    pub sing_box_version: Option<String>,
    #[serde(default)]
    pub binary_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IsolationSummary {
    #[serde(default)]
    pub service_user: Option<String>,
    #[serde(default)]
    pub service_group: Option<String>,
    pub runs_as_root: bool,
    #[serde(default)]
    pub no_new_privileges: Option<bool>,
    #[serde(default)]
    pub protect_system: Option<String>,
    #[serde(default)]
    pub protect_home: Option<String>,
    #[serde(default)]
    pub private_tmp: Option<bool>,
    #[serde(default)]
    pub private_devices: Option<bool>,
    #[serde(default)]
    pub protect_kernel_tunables: Option<bool>,
    #[serde(default)]
    pub protect_kernel_modules: Option<bool>,
    #[serde(default)]
    pub protect_kernel_logs: Option<bool>,
    #[serde(default)]
    pub protect_control_groups: Option<bool>,
    #[serde(default)]
    pub restrict_suid_sgid: Option<bool>,
    #[serde(default)]
    pub lock_personality: Option<bool>,
    #[serde(default)]
    pub restrict_namespaces: Option<bool>,
    #[serde(default)]
    pub system_call_architectures: Option<String>,
    #[serde(default)]
    pub umask: Option<String>,
    #[serde(default)]
    pub capability_bounding_set: Option<String>,
    pub nodalroute_dropin_present: bool,
    pub nodalroute_backup_count: u32,
    #[serde(default)]
    pub latest_backup_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePermissionSummary {
    pub role: String,
    pub path: String,
    pub exists: bool,
    #[serde(default)]
    pub mode_octal: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    pub world_readable: bool,
    pub world_writable: bool,
    pub group_writable: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallSummary {
    pub backend: String,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub default_incoming: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedInboundSummary {
    pub inbound_type: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub listen: Option<String>,
    pub listen_port: u16,
    pub protocol_family: String,
    #[serde(default)]
    pub ss_method: Option<String>,
    #[serde(default)]
    pub is_ss_2022: Option<bool>,
    #[serde(default)]
    pub has_salamander_obfs: Option<bool>,
    #[serde(default)]
    pub has_masquerade: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPortSummary {
    pub proto: String,
    pub bind_addr: String,
    pub port: u16,
    pub is_loopback: bool,
    pub process_matches_singbox: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoHostedInboundSummary {
    pub inbound_type: String,
    #[serde(default)]
    pub tag: Option<String>,
    pub listen_port: u16,
    pub protocol_family: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListenersSummary {
    #[serde(default)]
    pub matched_inbound: Option<MatchedInboundSummary>,
    #[serde(default)]
    pub all_inbounds: Vec<CoHostedInboundSummary>,
    #[serde(default)]
    pub listening_ports: Vec<ListeningPortSummary>,
    pub clash_api_enabled: bool,
    #[serde(default)]
    pub clash_api_listen: Option<String>,
    #[serde(default)]
    pub clash_api_has_secret: Option<bool>,
    pub clash_api_exposed_externally: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsAuditSummary {
    pub applicable: bool,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub cert_path: Option<String>,
    pub key_path_configured: bool,
    #[serde(default)]
    pub leaf_sha256: Option<String>,
    #[serde(default)]
    pub spki_sha256_b64: Option<String>,
    #[serde(default)]
    pub subject_cn: Option<String>,
    #[serde(default)]
    pub san_dns_names: Vec<String>,
    #[serde(default)]
    pub not_before: Option<String>,
    #[serde(default)]
    pub not_after: Option<String>,
    #[serde(default)]
    pub days_until_expiry: Option<i64>,
    #[serde(default)]
    pub self_signed: Option<bool>,
    #[serde(default)]
    pub is_ca: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthAuditSummary {
    pub protocol: String,
    #[serde(default)]
    pub ss_method: Option<String>,
    #[serde(default)]
    pub ss_2022_enabled: Option<bool>,
    #[serde(default)]
    pub user_count: Option<u32>,
    #[serde(default)]
    pub salamander_enabled: Option<bool>,
    pub password_present: bool,
    #[serde(default)]
    pub password_length_ok: Option<bool>,
    #[serde(default)]
    pub weak_findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedAuditReport {
    pub audit_id: String,
    pub audit_digest: String,
    pub binding_id: String,
    pub profile_id: String,
    pub node_tag: String,
    pub endpoint: SelfHostedEndpoint,
    pub audited_at: DateTime<Utc>,
    pub deployment: DeploymentSummary,
    pub version: VersionSummary,
    pub isolation: IsolationSummary,
    pub permissions: Vec<FilePermissionSummary>,
    pub firewall: FirewallSummary,
    pub listeners: ListenersSummary,
    pub tls: TlsAuditSummary,
    pub auth: AuthAuditSummary,
    pub findings: Vec<AuditFinding>,
    pub hardening_eligible: bool,
    pub hardening_blockers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertPinVerification {
    pub verification_token: String,
    pub profile_id: String,
    pub node_tag: String,
    pub endpoint: SelfHostedEndpoint,
    pub ssh_leaf_sha256: String,
    #[serde(default)]
    pub spki_sha256_b64: Option<String>,
    pub handshake_matched: bool,
    pub name_matched: bool,
    pub pin_only: bool,
    #[serde(default)]
    pub subject_cn: Option<String>,
    #[serde(default)]
    pub not_after: Option<String>,
    #[serde(default)]
    pub days_until_expiry: Option<i64>,
    #[serde(default)]
    pub existing_pin_sha256: Option<String>,
    pub drift_detected: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertPinApplyResult {
    pub binding: SelfHostedNodeRecord,
    pub reloaded: bool,
    #[serde(default)]
    pub reload_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningActionPreview {
    pub kind: String,
    pub target_path: String,
    pub summary: String,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningPreview {
    pub plan_id: String,
    pub audit_id: String,
    pub binding_id: String,
    pub profile_id: String,
    pub node_tag: String,
    pub eligible: bool,
    pub blockers: Vec<String>,
    pub rollback_window_secs: u64,
    pub backup_dir_preview: String,
    pub dropin_path: String,
    pub dropin_content: String,
    pub actions: Vec<HardeningActionPreview>,
    #[serde(default)]
    pub co_hosted_inbounds: Vec<CoHostedInboundSummary>,
    #[serde(default)]
    pub restart_impact_notice: Option<String>,
    pub explicit_exclusions: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardeningOutcomeStatus {
    AppliedVerified,
    RolledBackAfterFailure,
    PendingServerAutoRollback,
    AbortedBeforeChange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningApplyResult {
    pub status: HardeningOutcomeStatus,
    #[serde(default)]
    pub backup_id: Option<String>,
    pub rollback_window_secs: u64,
    pub ssh_verified: bool,
    pub forwarding_verified: bool,
    #[serde(default)]
    pub forwarding_delay_ms: Option<u64>,
    pub disarmed_auto_rollback: bool,
    pub summary: String,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub post_audit: Option<SelfHostedAuditReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningRollbackResult {
    pub backup_id: String,
    pub restored: bool,
    pub ssh_verified: bool,
    #[serde(default)]
    pub forwarding_verified: Option<bool>,
    #[serde(default)]
    pub forwarding_delay_ms: Option<u64>,
    pub summary: String,
    #[serde(default)]
    pub post_audit: Option<SelfHostedAuditReport>,
}
