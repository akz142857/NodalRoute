use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{FailureStage, RouteError, RouteResult};

pub const DEFAULT_SSH_PORT: u16 = 22;
pub const MIN_ROLLBACK_WINDOW_SECS: u64 = 60;
pub const DEFAULT_ROLLBACK_WINDOW_SECS: u64 = 90;
pub const MAX_ROLLBACK_WINDOW_SECS: u64 = 180;

/// Project-locked sing-box baseline version (referenced in docs/SELF-HOSTED-SING-BOX.md).
/// Represents NodalRoute's project baseline and is NOT guaranteed to be the latest upstream release.
pub const PROJECT_LOCKED_SINGBOX_VERSION: &str = "1.14.9";
pub const DEFAULT_PATROL_INTERVAL_MINS: u32 = 60;
pub const ALLOWED_PATROL_INTERVAL_MINS: &[u32] = &[15, 30, 60, 180, 360, 720, 1440];
pub const MAX_PATROL_HISTORY_PER_NODE: usize = 12;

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
        let cleaned = unbracketed.trim_end_matches('.');
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            return ip.to_canonical().to_string();
        }
        cleaned.to_ascii_lowercase()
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
    /// Explicit per-binding opt-in. Never applies to other traffic or proxy probes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct_management: bool,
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
        if self.direct_management && (!cfg!(target_os = "macos") || host.parse::<std::net::Ipv4Addr>().is_err()) {
            return Err(RouteError::new(FailureStage::SchemaGuard, "SSH 直连仅支持 macOS 上的节点 IPv4 地址。"));
        }
        Ok(Self { user, host, port, direct_management: self.direct_management })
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
        // Canonicalize IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
        // so dual-stack stacks cannot bypass loopback / link-local / 0.0.0.0/8 restrictions.
        let disallowed = match ip.to_canonical() {
            IpAddr::V4(v4) => {
                v4.octets()[0] == 0
                    || v4.is_loopback()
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
    // Reject alternate IPv4 inet_aton representations (e.g. "2130706433", "127.1",
    // "0x7f000001", "0177.0.0.1") that bypass IpAddr::parse yet resolve to loopback
    // or link-local via libc getaddrinfo. RFC 1123 / WHATWG forbid all-numeric TLDs
    // and numeric/hex/octal dotted-number hosts.
    let is_inet_aton_part = |s: &str| {
        s.bytes().all(|b| b.is_ascii_digit())
            || s.strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let last_label = labels.last().copied().unwrap_or_default();
    if is_inet_aton_part(last_label) || (labels.len() <= 4 && labels.iter().all(|l| is_inet_aton_part(l))) {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "SSH 主机地址无效，请使用标准点分 IPv4、IPv6 或合法域名。",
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
    #[serde(default)]
    pub cached_audit: Option<SelfHostedAuditReport>,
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
    /// Same files and launch arguments without the systemd runtime PID and timestamps.
    #[serde(default)]
    pub recovery_digest: Option<String>,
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
    #[serde(default)]
    pub latest_backup_restored: Option<bool>,
    /// The newest change still in effect. Skips attempts that were rolled back.
    #[serde(default)]
    pub restorable_backup_id: Option<String>,
    #[serde(default)]
    pub restored_backup_ids: Vec<String>,
}

impl IsolationSummary {
    pub fn backup_restored(&self, backup_id: &str) -> bool {
        (self.latest_backup_id.as_deref() == Some(backup_id) && self.latest_backup_restored == Some(true))
            || self.restored_backup_ids.iter().any(|id| id == backup_id)
    }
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
pub struct CertPinRevokeResult {
    pub status: SelfHostedNodeStatus,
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

// ---------------------------------------------------------------------------
// P1: Read-Only Server Monitoring (Debian 13 systemd sing-box)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorSamplingState {
    /// First sample or counter baseline reset: instantaneous values are present,
    /// while rate/delta metrics (CPU %, RX/TX B/s) are unknown (`None`).
    BaselineOnly,
    /// Delta metrics computed against a valid previous monotonic baseline.
    Computed,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerProcessStatus {
    pub unit_name: String,
    pub active_state: String,
    pub sub_state: String,
    #[serde(default)]
    pub main_pid: Option<u32>,
    /// Uptime of `sing-box.service` process (seconds); `None` when inactive or unknown.
    #[serde(default)]
    pub process_uptime_secs: Option<u64>,
    /// Uptime of the host OS (seconds); `None` when unknown.
    #[serde(default)]
    pub host_uptime_secs: Option<u64>,
    #[serde(default)]
    pub restart_count: Option<u64>,
    /// Whether the bound node's inbound port is actively listening on the server.
    #[serde(default)]
    pub inbound_port_listening: Option<bool>,
    /// `"tcp"` for SS2022, `"udp"` for Hysteria2, or `"unknown"`.
    pub inbound_protocol_family: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerResourceMetrics {
    /// Host-wide CPU usage percentage (0..=100) computed from `/proc/stat` delta.
    #[serde(default)]
    pub host_cpu_percent: Option<f64>,
    #[serde(default)]
    pub host_cpu_cores: Option<u32>,
    #[serde(default)]
    pub load_avg_1m: Option<f64>,
    #[serde(default)]
    pub load_avg_5m: Option<f64>,
    #[serde(default)]
    pub load_avg_15m: Option<f64>,
    /// `sing-box` process CPU percentage (100% = 1 full core) from cgroup/proc delta.
    #[serde(default)]
    pub process_cpu_percent: Option<f64>,
    #[serde(default)]
    pub host_mem_total_bytes: Option<u64>,
    #[serde(default)]
    pub host_mem_used_bytes: Option<u64>,
    #[serde(default)]
    pub host_mem_available_bytes: Option<u64>,
    #[serde(default)]
    pub host_mem_used_percent: Option<f64>,
    /// `sing-box` process resident set size (`VmRSS` in bytes).
    #[serde(default)]
    pub process_rss_bytes: Option<u64>,
    /// `sing-box.service` systemd cgroup `MemoryCurrent` in bytes.
    #[serde(default)]
    pub process_memory_current_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerNetworkMetrics {
    /// Explicit measurement scope: `"host_nic"` (host NIC total, NOT single inbound).
    pub scope: String,
    #[serde(default)]
    pub interface_name: Option<String>,
    /// Host NIC receive rate (bytes/sec) from monotonic counter delta; `None` if unknown/baseline.
    #[serde(default)]
    pub rx_bytes_per_sec: Option<f64>,
    /// Host NIC transmit rate (bytes/sec) from monotonic counter delta; `None` if unknown/baseline.
    #[serde(default)]
    pub tx_bytes_per_sec: Option<f64>,
    #[serde(default)]
    pub rx_bytes_total: Option<u64>,
    #[serde(default)]
    pub tx_bytes_total: Option<u64>,
    #[serde(default)]
    pub delta_window_secs: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerConnectionMetrics {
    pub inbound_port: u16,
    /// `"tcp"` for SS2022, `"udp"` for Hysteria2.
    pub inbound_protocol_family: String,
    /// Established TCP connections on the bound inbound port (SS2022 TCP only).
    #[serde(default)]
    pub inbound_tcp_established: Option<u64>,
    /// Bound UDP sockets on the bound inbound port (Hysteria2 UDP; socket count != QUIC streams).
    #[serde(default)]
    pub inbound_udp_sockets: Option<u64>,
    /// All non-listening TCP sockets owned by `sing-box` PID (inbound + outbound).
    #[serde(default)]
    pub process_tcp_connections: Option<u64>,
    /// All UDP sockets owned by `sing-box` PID.
    #[serde(default)]
    pub process_udp_sockets: Option<u64>,
    /// Host-wide TCP established connections (`/proc/net/tcp*`).
    #[serde(default)]
    pub host_tcp_established: Option<u64>,
    /// Host-wide UDP sockets (`/proc/net/udp*`).
    #[serde(default)]
    pub host_udp_sockets: Option<u64>,
    /// Explicit note clarifying UDP/QUIC socket semantics vs TCP connections.
    #[serde(default)]
    pub udp_metric_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedMonitorSample {
    pub binding_id: String,
    pub profile_id: String,
    pub node_tag: String,
    pub endpoint: SelfHostedEndpoint,
    pub sampled_at: DateTime<Utc>,
    pub sampling_state: MonitorSamplingState,
    #[serde(default)]
    pub delta_window_secs: Option<f64>,
    pub process: ServerProcessStatus,
    pub resources: ServerResourceMetrics,
    pub network: ServerNetworkMetrics,
    pub connections: ServerConnectionMetrics,
    #[serde(default)]
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------
// P1: Read-Only LLM Joint Diagnostics (OpenAI, Claude, Gemini, Antigravity)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmServiceId {
    Openai,
    Claude,
    Gemini,
    Antigravity,
}

impl LlmServiceId {
    pub const ALL: [Self; 4] = [Self::Openai, Self::Claude, Self::Gemini, Self::Antigravity];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::Claude => "claude",
            Self::Gemini => "gemini",
            Self::Antigravity => "antigravity",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Openai => "OpenAI / ChatGPT",
            Self::Claude => "Claude",
            Self::Gemini => "Gemini",
            Self::Antigravity => "Antigravity",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeEndpointOutcome {
    /// 2xx/3xx response without WAF/geo block.
    Ok,
    /// HTTP 401 Unauthorized — endpoint responded over HTTPS and expects credentials; not outage.
    AuthRequired,
    /// HTTP 400 Bad Request — probe request rejected; host responded, neither AuthRequired nor outage nor verified usable.
    BadRequest,
    /// HTTP 404 Not Found — probe path does not exist; host responded, neither AuthRequired nor outage nor verified usable.
    NotFound,
    /// HTTP 405 Method Not Allowed — probe HTTP method rejected; host responded, neither AuthRequired nor outage nor verified usable.
    MethodNotAllowed,
    /// HTTP 429 rate limit — reachable, NEVER misreported as service outage.
    RateLimited,
    /// Cloudflare WAF / challenge (`cf-mitigated`) — reachable, egress IP challenged.
    WafChallenge,
    /// Explicit regional restriction marker in response.
    GeoBlocked,
    /// Plain HTTP 403 Forbidden (without explicit WAF/geo evidence) — cause uncertain
    /// (credentials/permissions or access policy), consistent across web & API; NEVER outage.
    AccessRestricted,
    /// Upstream HTTP 5xx response.
    ServerError5xx,
    DnsError,
    TlsError,
    ConnectError,
    Timeout,
    /// Not probed or attribution unavailable — NEVER misreported as failure or outage.
    Untested,
}

impl ProbeEndpointOutcome {
    /// 2xx/3xx or HTTP 401 Unauthorized: confirmed reachable without restriction or probe mismatch.
    pub fn is_healthy_reachable(self) -> bool {
        matches!(self, Self::Ok | Self::AuthRequired)
    }

    /// Any non-5xx HTTP response proving the host answered over HTTPS (not a transport failure or outage).
    pub fn is_non_outage_http_response(self) -> bool {
        matches!(
            self,
            Self::Ok
                | Self::AuthRequired
                | Self::BadRequest
                | Self::NotFound
                | Self::MethodNotAllowed
                | Self::RateLimited
                | Self::WafChallenge
                | Self::GeoBlocked
                | Self::AccessRestricted
        )
    }

    /// HTTP 400/404/405: host responded over HTTPS (not outage), NOT AuthRequired, and NOT proof of usability.
    pub fn is_probe_indeterminate_4xx(self) -> bool {
        matches!(
            self,
            Self::BadRequest | Self::NotFound | Self::MethodNotAllowed
        )
    }

    /// Confirmed upstream egress restriction backed by explicit evidence (WAF challenge, geo marker, or HTTP 429).
    pub fn is_confirmed_egress_restricted(self) -> bool {
        matches!(
            self,
            Self::GeoBlocked | Self::WafChallenge | Self::RateLimited
        )
    }

    pub fn is_transport_failure(self) -> bool {
        matches!(
            self,
            Self::DnsError | Self::TlsError | Self::ConnectError | Self::Timeout
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointProbeObservation {
    pub endpoint_id: String,
    pub label: String,
    /// Fixed official domain only (never arbitrary URLs or credentials).
    pub host: String,
    pub is_api: bool,
    pub reachable: bool,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    pub outcome: ProbeEndpointOutcome,
    #[serde(default)]
    pub error_kind: Option<String>,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficialServiceSnapshot {
    /// Status source IDs from `net_probe::ai::status` (usable with `open_service_status`).
    #[serde(default)]
    pub source_ids: Vec<String>,
    /// `"none"`, `"minor"`, `"major"`, `"critical"`, `"maintenance"`, or `"unknown"`.
    pub indicator: String,
    pub description: String,
    #[serde(default)]
    pub active_incidents: Vec<String>,
    #[serde(default)]
    pub affected_components: Vec<String>,
    /// Explicit coverage caveat (e.g. Google feeds exclude AI Studio / consumer accounts).
    #[serde(default)]
    pub coverage_note: Option<String>,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalProbeAttribution {
    /// Live sing-box `/connections` socket tuple confirmed traversal through this selected node.
    SelectedNodeVerified,
    /// Live routing/connections showed this service went to `direct` or a DIFFERENT node.
    RoutedToOtherOutbound,
    /// Local routing mode is `direct`.
    RoutingModeDirect,
    /// Local sing-box kernel/TUN is not running.
    KernelNotRunning,
    /// Running kernel belongs to a different profile than this self-hosted binding.
    DifferentProfileActive,
    /// Selected node is currently isolated locally (e.g. cert pin validation failure).
    NodeIsolated,
    /// Local AI Exit Protection paused or blocked probing (never bypassed).
    ExitProtectionBlocked,
    /// Probe ran via local proxy, but live socket chain could not be confirmed.
    Unverified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalServiceProbeSnapshot {
    pub attribution: LocalProbeAttribution,
    pub expected_node_tag: String,
    #[serde(default)]
    pub observed_chain: Vec<String>,
    pub routing_mode: String,
    pub via_tun: bool,
    pub exit_protection_mode: String,
    #[serde(default)]
    pub exit_protection_path: Option<String>,
    #[serde(default)]
    pub endpoints: Vec<EndpointProbeObservation>,
    #[serde(default)]
    pub note: Option<String>,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerServiceProbeSnapshot {
    pub ssh_reachable: bool,
    #[serde(default)]
    pub endpoints: Vec<EndpointProbeObservation>,
    #[serde(default)]
    pub note: Option<String>,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosisVerdict {
    Healthy,
    OfficialIncident,
    ServerEgress,
    NodeLink,
    LocalIssue,
    Uncertain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosisConfidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmJointServiceDiagnosis {
    pub service_id: LlmServiceId,
    pub service_name: String,
    pub verdict: DiagnosisVerdict,
    pub confidence: DiagnosisConfidence,
    pub summary: String,
    #[serde(default)]
    pub possible_causes: Vec<String>,
    #[serde(default)]
    pub suggestions: Vec<String>,
    pub official: OfficialServiceSnapshot,
    pub server_probe: ServerServiceProbeSnapshot,
    pub local_probe: LocalServiceProbeSnapshot,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiagnosisServerSummary {
    pub ssh_reachable: bool,
    #[serde(default)]
    pub ssh_error: Option<String>,
    #[serde(default)]
    pub unit_active_state: Option<String>,
    #[serde(default)]
    pub unit_sub_state: Option<String>,
    #[serde(default)]
    pub inbound_port_listening: Option<bool>,
    pub inbound_protocol_family: String,
    #[serde(default)]
    pub host_cpu_percent: Option<f64>,
    #[serde(default)]
    pub host_cpu_cores: Option<u32>,
    #[serde(default)]
    pub load_avg_1m: Option<f64>,
    #[serde(default)]
    pub host_mem_used_percent: Option<f64>,
    #[serde(default)]
    pub process_rss_bytes: Option<u64>,
    #[serde(default)]
    pub process_uptime_secs: Option<u64>,
    pub resource_pressure: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiagnosisLocalContext {
    pub kernel_ready: bool,
    pub active_profile_matches: bool,
    pub routing_mode: String,
    pub via_tun: bool,
    pub node_isolated: bool,
    pub exit_protection_mode: String,
    pub exit_protection_uncertain: bool,
    #[serde(default)]
    pub selected_in_groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedLlmDiagnosisReport {
    pub diagnosis_id: String,
    pub binding_id: String,
    pub profile_id: String,
    pub node_tag: String,
    pub endpoint: SelfHostedEndpoint,
    pub generated_at: DateTime<Utc>,
    pub server: DiagnosisServerSummary,
    pub local_context: DiagnosisLocalContext,
    pub services: Vec<LlmJointServiceDiagnosis>,
}

// ---------------------------------------------------------------------------
// P2: Multi-Server Fleet Management, Periodic Read-Only Patrol, &
//     Read-Only Remote Kernel Upgrade / Rollback Assessment
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatrolHealthStatus {
    #[default]
    NeverChecked,
    Healthy,
    Warning,
    Critical,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatrolTriggerKind {
    Manual,
    ManualAll,
    Scheduled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatrolAnomalyKind {
    SshUnreachable,
    ServiceInactive,
    InboundNotListening,
    CriticalSecurityRisk,
    SecurityWarning,
    CertExpired,
    CertExpiringSoon,
    CertFingerprintDrift,
    CertMissing,
    ResourcePressure,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatrolAnomalySummary {
    /// Stable deduplication key (excludes volatile counts/timestamps within the same severity tier).
    pub key: String,
    pub kind: PatrolAnomalyKind,
    pub severity: AuditSeverity,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedPatrolPolicy {
    /// Explicit per-node opt-in; ALWAYS defaults to `false`.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_patrol_interval_mins")]
    pub interval_mins: u32,
    /// Non-null when patrol was automatically disabled for safety (e.g. `ssh_rebound`,
    /// `subscription_node_changed`, `subscription_source_changed`, `binding_invalid`).
    #[serde(default)]
    pub disabled_reason: Option<String>,
    #[serde(default)]
    pub bound_node_tag: Option<String>,
    #[serde(default)]
    pub bound_endpoint: Option<SelfHostedEndpoint>,
    #[serde(default)]
    pub bound_ssh: Option<SshTargetConfig>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub revision: u64,
}

fn default_patrol_interval_mins() -> u32 {
    DEFAULT_PATROL_INTERVAL_MINS
}

impl Default for SelfHostedPatrolPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_mins: DEFAULT_PATROL_INTERVAL_MINS,
            disabled_reason: None,
            bound_node_tag: None,
            bound_endpoint: None,
            bound_ssh: None,
            updated_at: None,
            revision: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatrolAlertState {
    #[serde(default)]
    pub in_alert_state: bool,
    #[serde(default)]
    pub active_signature: Option<String>,
    #[serde(default)]
    pub active_keys: Vec<String>,
    #[serde(default)]
    pub active_max_severity: Option<AuditSeverity>,
    #[serde(default)]
    pub last_notified_signature: Option<String>,
    #[serde(default)]
    pub last_notified_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatrolHistoryEntry {
    pub checked_at: DateTime<Utc>,
    pub trigger: PatrolTriggerKind,
    pub health: PatrolHealthStatus,
    #[serde(default)]
    pub sing_box_version: Option<String>,
    #[serde(default)]
    pub unit_active_state: Option<String>,
    #[serde(default)]
    pub inbound_port_listening: Option<bool>,
    #[serde(default)]
    pub critical_count: u32,
    #[serde(default)]
    pub warn_count: u32,
    #[serde(default)]
    pub anomaly_keys: Vec<String>,
    pub summary: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SelfHostedPatrolNodeState {
    #[serde(default)]
    pub in_progress: bool,
    #[serde(default)]
    pub health: PatrolHealthStatus,
    #[serde(default)]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub next_check_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub sing_box_version: Option<String>,
    #[serde(default)]
    pub binary_path: Option<String>,
    #[serde(default)]
    pub unit_active_state: Option<String>,
    #[serde(default)]
    pub inbound_port_listening: Option<bool>,
    #[serde(default)]
    pub cert_days_until_expiry: Option<i64>,
    #[serde(default)]
    pub cert_fingerprint_drifted: bool,
    #[serde(default)]
    pub critical_count: u32,
    #[serde(default)]
    pub warn_count: u32,
    #[serde(default)]
    pub active_anomalies: Vec<PatrolAnomalySummary>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub last_trigger: Option<PatrolTriggerKind>,
    #[serde(default)]
    pub alert_state: PatrolAlertState,
    #[serde(default)]
    pub history: Vec<PatrolHistoryEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfHostedPatrolAlertKind {
    AnomalyDetected,
    AnomalyChanged,
    Recovered,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedPatrolAlertEvent {
    pub event_id: String,
    pub kind: SelfHostedPatrolAlertKind,
    pub binding_id: String,
    pub profile_id: String,
    pub profile_name: String,
    pub node_tag: String,
    pub ssh_label: String,
    pub health: PatrolHealthStatus,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub anomaly_keys: Vec<String>,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteVersionComparison {
    BehindBaseline,
    MatchesBaseline,
    AheadOfBaseline,
    PrereleaseOrCustom,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedFleetNodeItem {
    pub binding: SelfHostedNodeRecord,
    pub profile_name: String,
    pub profile_exists: bool,
    pub is_active_profile: bool,
    #[serde(default)]
    pub current_node_tag: Option<String>,
    pub endpoint_present_in_profile: bool,
    pub protocol_supported_for_audit: bool,
    pub patrol_policy: SelfHostedPatrolPolicy,
    pub patrol_state: SelfHostedPatrolNodeState,
    #[serde(default)]
    pub installed_version: Option<String>,
    pub version_comparison: RemoteVersionComparison,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedFleetOverview {
    pub generated_at: DateTime<Utc>,
    pub project_locked_singbox_version: String,
    pub patrol_all_in_progress: bool,
    pub items: Vec<SelfHostedFleetNodeItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatrolBatchItemOutcome {
    Succeeded,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedPatrolAllItemResult {
    pub binding_id: String,
    pub profile_id: String,
    pub node_tag: String,
    pub outcome: PatrolBatchItemOutcome,
    pub health: PatrolHealthStatus,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedPatrolAllReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped: usize,
    pub results: Vec<SelfHostedPatrolAllItemResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradePlanReadiness {
    ReadyForManualPlan,
    Blocked,
    NoUpgradeNeeded,
    DowngradeWarning,
    AuditRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeImpactScope {
    pub unit_name: String,
    pub config_mode: String,
    pub config_path: String,
    #[serde(default)]
    pub co_hosted_inbounds: Vec<CoHostedInboundSummary>,
    pub co_hosted_bindings_count: usize,
    pub restart_required: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteUpgradeAssessment {
    pub binding_id: String,
    pub profile_id: String,
    pub node_tag: String,
    pub endpoint: SelfHostedEndpoint,
    pub assessed_at: DateTime<Utc>,
    #[serde(default)]
    pub source_audit_id: Option<String>,
    #[serde(default)]
    pub source_audited_at: Option<DateTime<Utc>>,
    pub audit_stale: bool,
    /// Strictly `false` in P2: remote kernel upgrade/rollback execution is disabled pending real-host acceptance.
    pub execution_supported: bool,
    pub execution_disabled_reason: String,
    #[serde(default)]
    pub installed_version_raw: Option<String>,
    #[serde(default)]
    pub installed_version_parsed: Option<String>,
    #[serde(default)]
    pub binary_path: Option<String>,
    pub project_locked_version: String,
    pub baseline_is_not_latest_note: String,
    pub version_comparison: RemoteVersionComparison,
    pub readiness: UpgradePlanReadiness,
    #[serde(default)]
    pub blockers: Vec<String>,
    #[serde(default)]
    pub risks: Vec<String>,
    pub impact_scope: UpgradeImpactScope,
    #[serde(default)]
    pub backup_preparation: Vec<String>,
    #[serde(default)]
    pub rollback_preparation: Vec<String>,
    #[serde(default)]
    pub verification_steps: Vec<String>,
    #[serde(default)]
    pub unverified_items: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_host_rejects_alternate_ipv4_encodings_and_canonicalizes_ipv6() {
        for bad in [
            "2130706433",
            "127.1",
            "0x7f000001",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "::ffff:127.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "localhost",
        ] {
            assert!(
                validate_ssh_host(bad).is_err(),
                "expected validate_ssh_host to reject {bad:?}"
            );
        }
        assert!(validate_ssh_host("198.51.100.10").is_ok());
        assert!(validate_ssh_host("node1.example.com").is_ok());
        assert_eq!(
            SelfHostedEndpoint::normalize_server("2001:0db8:0000::0001"),
            "2001:db8::1"
        );
        assert_eq!(
            SelfHostedEndpoint::normalize_server("::ffff:198.51.100.10"),
            "198.51.100.10"
        );
    }
}
