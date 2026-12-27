use serde::{Deserialize, Serialize};

use crate::observability::CheckStatus;

pub const EXIT_EVIDENCE_SCHEMA_VERSION: u32 = 1;
pub const SHADOW_SCORING_VERSION: &str = "shadow-dedup-v1";

/// No other service has a verified representative trace endpoint.
pub fn service_trace_host(service_id: &str) -> Option<&'static str> {
    match service_id {
        "claude" => Some("claude.ai"),
        "openai" => Some("chatgpt.com"),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationTargetKind {
    DefaultProbe,
    DirectComparison,
    ServiceHost,
    ManualQuery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
    #[default]
    Unknown,
}

impl AddressFamily {
    pub fn from_ip_str(ip: &str) -> Self {
        match ip.trim().parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => Self::Ipv4,
            Ok(std::net::IpAddr::V6(v6)) => {
                if v6.to_ipv4_mapped().is_some() {
                    Self::Ipv4
                } else {
                    Self::Ipv6
                }
            }
            Err(_) => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGranularity {
    Ip,
    Prefix,
    Asn,
    ServiceEndpoint,
    OfficialStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceOrigin {
    Provider,
    LocalHeuristic,
    DirectObservation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceOutcome {
    Value,
    ExplicitNegative,
    Disabled,
    Unsupported,
    Timeout,
    RateLimited,
    InvalidResponse,
    Failed,
}

impl SourceOutcome {
    pub fn is_answered(self) -> bool {
        matches!(self, Self::Value | Self::ExplicitNegative)
    }

    pub fn is_failure(self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::RateLimited | Self::InvalidResponse | Self::Failed
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpkiValidationState {
    Valid,
    Invalid,
    NotFound,
    MissingPrefix,
    RequestFailed,
    Unknown,
}

impl RpkiValidationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::NotFound => "not_found",
            Self::MissingPrefix => "missing_prefix",
            Self::RequestFailed => "request_failed",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationTarget {
    pub kind: ObservationTargetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default)]
    pub address_family: AddressFamily,
    pub probe_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_generation: Option<u64>,
    #[serde(default)]
    pub proves_live_exit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSourceRecord {
    pub source: String,
    pub granularity: EvidenceGranularity,
    pub origin: EvidenceOrigin,
    pub outcome: SourceOutcome,
    pub observed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_window_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCoverage {
    pub total_sources: usize,
    pub answered_sources: usize,
    pub positive_sources: usize,
    pub negative_sources: usize,
    pub failed_sources: usize,
    pub timeout_sources: usize,
    pub disabled_sources: usize,
    pub unsupported_sources: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MergedNetworkType {
    #[default]
    Unknown,
    UnconfirmedNonHosting,
    IspUnconfirmed,
    Residential,
    Hosting,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTypeVerdict {
    #[serde(default)]
    pub kind: MergedNetworkType,
    pub label: String,
    #[serde(default)]
    pub conflict: bool,
    #[serde(default)]
    pub supporting_sources: Vec<String>,
    #[serde(default)]
    pub coverage: EvidenceCoverage,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyAttributeVerdict {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_or_proxy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tor_exit: Option<bool>,
    #[serde(default)]
    pub conflict: bool,
    /// Sources that positively flagged VPN/proxy/Tor (strict subset of `supporting_sources`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub positive_sources: Vec<String>,
    #[serde(default)]
    pub supporting_sources: Vec<String>,
    #[serde(default)]
    pub coverage: EvidenceCoverage,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationVerdict {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_country_code: Option<String>,
    /// Registration country differing from deployment country is informational only, never drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_differs: Option<bool>,
    #[serde(default)]
    pub observed_location_conflict: bool,
    #[serde(default)]
    pub supporting_sources: Vec<String>,
    #[serde(default)]
    pub coverage: EvidenceCoverage,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationVerdict {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_risk_signal: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnsbl_hits: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnsbl_answered: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnsbl_queried: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxycheck_risk: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipapi_abuser: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abuseipdb_confidence: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpki_state: Option<RpkiValidationState>,
    #[serde(default)]
    pub conflict: bool,
    /// Set when a risk source confirmed a hit in the previous sample on the same
    /// IP, path, epoch, and scoring version, but failed to reconfirm on recheck.
    #[serde(default)]
    pub prior_risk_unconfirmed: bool,
    /// Risk sources whose prior confirmed hit could not be reconfirmed on recheck.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_risk_sources: Vec<String>,
    #[serde(default)]
    pub supporting_sources: Vec<String>,
    #[serde(default)]
    pub coverage: EvidenceCoverage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceResponseVerdict {
    pub endpoints_total: usize,
    pub endpoints_reachable: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_challenged: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_blocked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub official_indicator: Option<String>,
    #[serde(default)]
    pub exit_observed: bool,
    #[serde(default)]
    pub exit_address_family: AddressFamily,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedEvidenceVerdict {
    pub network_type: NetworkTypeVerdict,
    pub proxy_attribute: ProxyAttributeVerdict,
    pub location: LocationVerdict,
    pub reputation: ReputationVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_response: Option<ServiceResponseVerdict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitEvidenceSummary {
    #[serde(default)]
    pub schema_version: u32,
    pub target: ObservationTarget,
    #[serde(default)]
    pub sources: Vec<EvidenceSourceRecord>,
    #[serde(default)]
    pub coverage: EvidenceCoverage,
    pub verdict: MergedEvidenceVerdict,
    #[serde(default)]
    pub stale: bool,
}

impl ExitEvidenceSummary {
    pub fn stamp_generation(&mut self, route: u64, auth: u64) {
        self.target.route_generation = Some(route);
        self.target.auth_generation = Some(auth);
    }

    pub fn mark_stale(&mut self) {
        self.stale = true;
        for src in &mut self.sources {
            src.stale = true;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyExitObservation {
    pub family: AddressFamily,
    pub host: String,
    pub path: String, // "proxy" | "direct"
    pub outcome: SourceOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub checked_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<IpGeoSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualStackExitObservation {
    pub path: String, // "proxy" | "direct"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<FamilyExitObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<FamilyExitObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_stack_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpGeoSummary {
    pub ip: String,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    pub timezone: Option<String>,
    pub is_hosting: Option<bool>,
    pub is_proxy: Option<bool>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitExitEntry {
    pub id: String,
    pub label: String,
    pub category: String,
    pub target: String,
    pub path: String, // "direct" | "proxy"
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub org: Option<String>,
    pub colo: Option<String>,
    pub latency_ms: Option<u64>,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitSummaryReport {
    pub proxy_running: bool,
    pub mixed_port: Option<u16>,
    pub direct_exit: Option<IpGeoSummary>,
    pub proxy_exit: Option<IpGeoSummary>,
    pub cloudflare_colo: Option<String>,
    pub split_checks: Vec<SplitExitEntry>,
    pub unique_exit_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dual_stack_exit: Option<DualStackExitObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_evidence: Option<ExitEvidenceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_evidence: Option<ExitEvidenceSummary>,
    pub generated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyTier {
    Excellent,
    Good,
    Slow,
    Timeout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteProbeResult {
    pub id: String,
    pub name: String,
    pub group: String,
    pub url: String,
    pub reachable: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    pub tier: LatencyTier,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectivityGroupSummary {
    pub group: String,
    pub total: usize,
    pub reachable: usize,
    pub avg_latency_ms: Option<u64>,
    pub items: Vec<SiteProbeResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectivityMatrixReport {
    pub via_proxy: bool,
    pub groups: Vec<ConnectivityGroupSummary>,
    pub total_reachable: usize,
    pub total_tested: usize,
    pub generated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareTierTrace {
    pub label: String,
    pub tier: String,
    pub host: String,
    pub ok: bool,
    pub ip: Option<String>,
    pub loc: Option<String>,
    pub colo: Option<String>,
    pub colo_location: Option<String>,
    pub http_version: Option<String>,
    pub tls_version: Option<String>,
    pub sni: Option<String>,
    pub kex: Option<String>,
    pub warp: Option<String>,
    pub gateway: Option<String>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareDiagnosticsReport {
    pub via_proxy: bool,
    pub primary_ip: Option<String>,
    pub primary_colo: Option<String>,
    pub primary_colo_location: Option<String>,
    pub primary_loc: Option<String>,
    pub protocol_summary: Option<String>,
    pub warp_status: Option<String>,
    pub routing_consistent: bool,
    pub consistency_note: String,
    pub tiers: Vec<CloudflareTierTrace>,
    pub generated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedTestResult {
    pub via_proxy: bool,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub rtt_ms: u64,
    pub jitter_ms: u64,
    pub downloaded_bytes: u64,
    pub uploaded_bytes: u64,
    pub colo: Option<String>,
    pub colo_location: Option<String>,
    pub exit_ip: Option<String>,
    pub generated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub label: String,
    pub value: String,
    pub status: CheckStatus,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointTiming {
    /// First redirect status only. Final status stays on AiEndpointProbe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_redirect: Option<u16>,
    /// Only true for the known same-origin login destination. Never export a URL.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub login_page: bool,
    /// True only if the final URL differs from the requested one.
    #[serde(default)]
    pub redirected: bool,
    /// Same TCP socket as the successful same-origin exit trace. Missing
    /// means no comparison was possible. No socket address leaves the probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_trace_connection: Option<bool>,
    pub attempts: usize,
    /// Includes queueing, trace wait, earlier failed attempts and backoff.
    pub wait_ms: u64,
    /// Only measured when the local public resolver ran.
    pub dns_ms: Option<u64>,
    /// Includes DNS, TCP, optional proxy CONNECT and TLS across redirects.
    /// None on a successful request means no new connector started.
    pub connection_ms: Option<u64>,
    /// Time to final HTTP headers, including connection setup.
    pub headers_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiEndpointProbe {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<EndpointTiming>,
    pub name: String,
    pub host: String,
    pub reachable: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub cf_mitigated: Option<String>,
    #[serde(default)]
    pub geo_blocked: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceFailure {
    Timeout,
    Unavailable,
    InvalidResponse,
}

/// An observation of one HTTPS host, never a claim about every service endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceExitTrace {
    pub host: String,
    pub checked_at: String,
    /// Raw trace location, independent of any geolocation fallback.
    #[serde(default)]
    pub country_code: Option<String>,
    /// Actually observed address family for this representative host (never fabricated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family: Option<AddressFamily>,
    pub error: Option<TraceFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiServiceReadiness {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub score: u8,
    #[serde(default)]
    pub score_label: String,
    /// Older reports and services without their own trace have no attributable exit.
    #[serde(default)]
    pub exit_trace: Option<ServiceExitTrace>,
    #[serde(default)]
    pub exit_ip: Option<String>,
    #[serde(default)]
    pub exit_country_code: Option<String>,
    #[serde(default)]
    pub exit_colo: Option<String>,
    #[serde(default)]
    pub ip_type: String,
    #[serde(default)]
    pub risk_source_score: Option<u8>,
    #[serde(default)]
    pub subnet_devices: Option<u64>,
    #[serde(default)]
    pub cf_challenged: bool,
    #[serde(default)]
    pub dnsbl_hits: usize,
    #[serde(default)]
    pub dnsbl_total: usize,
    #[serde(default)]
    pub tor_exit: bool,
    #[serde(default)]
    pub ptr_hostname: Option<String>,
    #[serde(default)]
    pub evidence_items: Vec<EvidenceItem>,
    #[serde(default)]
    pub score_reasons: Vec<String>,
    #[serde(default)]
    pub breakdown: Option<ScoreBreakdown>,
    pub region_supported: Option<bool>,
    pub region_note: String,
    pub status: CheckStatus,
    pub official_status: Option<String>,
    pub official_indicator: Option<String>,
    pub endpoints: Vec<AiEndpointProbe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_evidence: Option<ExitEvidenceSummary>,
    /// Shadow deduplicated score comparison (parallel to live display score; never used for auto-guard).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_score: Option<ShadowScoreComparison>,
    /// Smoothed performance-only latency across same-path/same-epoch samples (raw endpoint timings stay untouched).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smoothed_latency_ms: Option<u64>,
}

impl AiServiceReadiness {
    pub fn measured_exit(&self) -> Option<&str> {
        let trace = self.exit_trace.as_ref()?;
        let expected = service_trace_host(&self.id)?;
        let ip = self.exit_ip.as_deref()?;
        let family = AddressFamily::from_ip_str(ip);
        if trace.address_family.is_some_and(|v| v != family) {
            return None;
        }
        if let Some(evidence) = &self.exit_evidence {
            let target = &evidence.target;
            if evidence.stale
                || evidence.schema_version != EXIT_EVIDENCE_SCHEMA_VERSION
                || target.kind != ObservationTargetKind::ServiceHost
                || !target.proves_live_exit
                || target.service_id.as_deref() != Some(self.id.as_str())
                || target.host.as_deref() != Some(expected)
                || target.ip.as_deref() != Some(ip)
                || target.address_family != family
            {
                return None;
            }
        }
        if trace.error.is_some() || trace.host != expected
            || chrono::DateTime::parse_from_rfc3339(&trace.checked_at).is_err()
        {
            return None;
        }
        self.exit_ip.as_deref().filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
    }
}

/// Scenario-specific scoring weight profile (Engine v2.0+).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScoringProfileMode {
    #[default]
    Balanced,
    AiRiskFirst,
    LowLatencyDev,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyEndpointDef {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub is_api_endpoint: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServicePolicyDef {
    pub id: String,
    pub name: String,
    pub endpoints: Vec<PolicyEndpointDef>,
}

/// Hot-updatable, JSON-serializable scoring policy (`scoring-policy.json`, Engine v2.0/v3.0).
/// All fields have safe defaults so partial JSON overrides remain valid and forward-compatible.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScoringPolicy {
    // Missing wire versions must not inherit the built-in policy's version.
    #[serde(default)]
    pub version: String,
    pub restricted_ai_countries: Vec<String>,
    pub extra_hosting_keywords: Vec<String>,
    pub services: Vec<ServicePolicyDef>,
    pub latency_free_ms: u64,
    pub latency_max_ms: u64,
    pub network_latency_max_penalty: i32,
    pub service_latency_max_penalty: i32,
    pub jitter_free_ms: u64,
    pub jitter_max_ms: u64,
    pub jitter_max_penalty: i32,
    pub proxy_disabled_penalty: i32,
    pub cf_trace_failed_penalty: i32,
    pub cf_waf_challenge_penalty: i32,
    pub geo_blocked_penalty: i32,
    pub region_unsupported_penalty: i32,
    pub region_unknown_penalty: i32,
    pub claude_hosting_penalty: i32,
    pub default_hosting_penalty: i32,
    pub proxy_or_tor_penalty: i32,
    pub dnsbl_per_hit_penalty: i32,
    pub dnsbl_max_penalty: i32,
    pub proxycheck_network_max_penalty: i32,
    pub proxycheck_service_max_penalty: i32,
    pub unreachable_endpoint_penalty: i32,
    pub unreachable_max_penalty: i32,
    pub official_degraded_penalty: i32,
    pub timezone_mismatch_penalty: i32,
    pub same_ip_ema_alpha: f64,
}

impl Default for ScoringPolicy {
    fn default() -> Self {
        Self::builtin_v3()
    }
}

impl ScoringPolicy {
    pub fn builtin_v3() -> Self {
        Self {
            version: "v3.1".to_string(),
            restricted_ai_countries: vec![
                "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "VE", "AF",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            extra_hosting_keywords: Vec::new(),
            services: Self::default_services(),
            latency_free_ms: 400,
            latency_max_ms: 2600,
            network_latency_max_penalty: 14,
            service_latency_max_penalty: 12,
            jitter_free_ms: 40,
            jitter_max_ms: 300,
            jitter_max_penalty: 6,
            proxy_disabled_penalty: 20,
            cf_trace_failed_penalty: 15,
            cf_waf_challenge_penalty: 18,
            geo_blocked_penalty: 60,
            region_unsupported_penalty: 55,
            region_unknown_penalty: 20,
            claude_hosting_penalty: 20,
            default_hosting_penalty: 16,
            proxy_or_tor_penalty: 32,
            dnsbl_per_hit_penalty: 12,
            dnsbl_max_penalty: 36,
            proxycheck_network_max_penalty: 30,
            proxycheck_service_max_penalty: 24,
            unreachable_endpoint_penalty: 15,
            unreachable_max_penalty: 40,
            official_degraded_penalty: 8,
            timezone_mismatch_penalty: 4,
            same_ip_ema_alpha: 0.65,
        }
    }

    pub fn default_services() -> Vec<ServicePolicyDef> {
        vec![
            ServicePolicyDef {
                id: "claude".into(),
                name: "Claude · Claude Code".into(),
                endpoints: vec![
                    PolicyEndpointDef {
                        name: "Claude Web".into(),
                        url: "https://claude.ai/".into(),
                        is_api_endpoint: false,
                    },
                    PolicyEndpointDef {
                        name: "Anthropic API / Claude Code".into(),
                        url: "https://api.anthropic.com/v1/messages".into(),
                        is_api_endpoint: true,
                    },
                    PolicyEndpointDef {
                        name: "Anthropic Console".into(),
                        // The old origin redirects permanently here. Probe the
                        // destination the guard actually needs to attribute.
                        url: "https://platform.claude.com/".into(),
                        is_api_endpoint: false,
                    },
                ],
            },
            ServicePolicyDef {
                id: "openai".into(),
                name: "ChatGPT · Codex".into(),
                endpoints: vec![
                    PolicyEndpointDef {
                        name: "ChatGPT Web".into(),
                        url: "https://chatgpt.com/".into(),
                        is_api_endpoint: false,
                    },
                    PolicyEndpointDef {
                        name: "OpenAI API / Codex".into(),
                        url: "https://api.openai.com/v1/models".into(),
                        is_api_endpoint: true,
                    },
                    PolicyEndpointDef {
                        name: "OpenAI Auth".into(),
                        url: "https://auth.openai.com/".into(),
                        is_api_endpoint: false,
                    },
                ],
            },
            ServicePolicyDef {
                id: "gemini".into(),
                name: "Google Gemini".into(),
                endpoints: vec![
                    PolicyEndpointDef {
                        name: "Gemini Web".into(),
                        url: "https://gemini.google.com/".into(),
                        is_api_endpoint: false,
                    },
                    PolicyEndpointDef {
                        name: "Gemini API".into(),
                        url: "https://generativelanguage.googleapis.com/v1beta/models".into(),
                        is_api_endpoint: true,
                    },
                    PolicyEndpointDef {
                        name: "Google AI Studio".into(),
                        url: "https://aistudio.google.com/".into(),
                        is_api_endpoint: false,
                    },
                ],
            },
            ServicePolicyDef {
                id: "antigravity".into(),
                name: "Antigravity · Google AI".into(),
                endpoints: vec![
                    PolicyEndpointDef {
                        name: "Antigravity Core".into(),
                        url: "https://antigravity.google/".into(),
                        is_api_endpoint: false,
                    },
                    PolicyEndpointDef {
                        name: "Cloud Code API".into(),
                        url: "https://cloudcode-pa.googleapis.com/".into(),
                        is_api_endpoint: true,
                    },
                    PolicyEndpointDef {
                        name: "Google OAuth2".into(),
                        url: "https://oauth2.googleapis.com/tokeninfo".into(),
                        is_api_endpoint: true,
                    },
                ],
            },
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringPolicyDocument {
    pub policy: ScoringPolicy,
    /// "builtin" | "local_custom" | "remote_updated"
    pub source: String,
    pub remote_url: Option<String>,
    pub updated_at: Option<String>,
}

/// Smart Guard closed-loop configuration (Engine v3.0).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AutoGuardConfig {
    pub enabled: bool,
    pub auto_switch: bool,
    /// Transient approval for the currently displayed verified selector.
    #[serde(skip_serializing)]
    pub approve_advice: Option<String>,
    pub threshold: u8,
    pub consecutive_breaches: u8,
}

impl Default for AutoGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_switch: false,
            approve_advice: None,
            threshold: 60,
            consecutive_breaches: 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoGuardEvent {
    pub id: String,
    /// "alert" | "auto_switched" | "rolled_back" | "paused"
    pub kind: String,
    pub group_name: Option<String>,
    pub from_node: Option<String>,
    pub to_node: Option<String>,
    pub worst_service: String,
    pub worst_score: u8,
    pub threshold: u8,
    pub message: String,
    pub timestamp: String,
}

/// Per-service measurements, before display smoothing. Missing evidence is never a zero.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceSample {
    pub service: String,
    pub score: u8,
    /// Pure transport-layer score (endpoint reachability and latency only), isolated from
    /// IP reputation, GeoIP, hosting, DNSBL, and WAF signals for auto-guard decisions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_score: Option<u8>,
    pub phase: String,
    pub reachable: usize,
    pub total: usize,
    pub p50_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    pub verified: bool,
}

/// Display-only statistics. Never persisted, used in scoring or accepted
/// as authorization to change the active route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EndpointTrend {
    pub responses: usize,
    pub challenges: usize,
    pub p50_ms: Option<u64>,
    pub p95_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceTrend {
    pub service: String,
    pub samples: usize,
    pub endpoints: Vec<EndpointTrend>,
    pub comparison: Option<NodeComparison>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeComparison {
    pub node: String,
    pub samples: usize,
    pub p95_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuardAdvice {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trends: Vec<ServiceTrend>,
    pub id: String,
    pub group: Option<String>,
    pub current: Option<String>,
    pub candidate: Option<String>,
    pub candidate_samples: usize,
    pub candidate_score: Option<u8>,
    pub service: Option<String>,
    pub reason: String,
    pub armed: bool,
    pub samples: Vec<ServiceSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalHistoryPoint {
    /// Opaque per-network, runtime, profile, group, scoring policy and member identity.
    #[serde(default)]
    pub node_key: Option<String>,
    #[serde(default)]
    pub samples: Vec<ServiceSample>,
    pub timestamp: String,
    pub exit_ip: Option<String>,
    pub country_code: Option<String>,
    pub active_ai_node: Option<String>,
    pub network_score: u8,
    pub claude_score: u8,
    pub gpt_score: u8,
    pub gemini_score: u8,
    pub antigravity_score: u8,
    pub avg_latency_ms: Option<u64>,
    pub cf_challenged: bool,
    #[serde(default)]
    pub scoring_mode: ScoringProfileMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeEvalStats {
    pub node_name: String,
    pub exit_ip: Option<String>,
    pub sample_count: usize,
    pub avg_ai_score: u8,
    pub avg_network_score: u8,
    pub waf_trigger_rate: f64,
    pub last_ai_score: u8,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EvalHistorySnapshot {
    pub points: Vec<EvalHistoryPoint>,
    pub node_stats: Vec<NodeEvalStats>,
    pub guard_events: Vec<AutoGuardEvent>,
}

/// Transparent sub-score breakdown separating static IP purity from live gate/WAF & link speed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScoreBreakdown {
    pub ip_purity_score: u8,
    pub gate_waf_score: u8,
    pub link_quality_score: u8,
    #[serde(default)]
    pub deductions: Vec<String>,
}

/// One fact-deduplicated penalty category produced by the PR 3 shadow scorer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShadowCategoryPenalty {
    pub category: String,
    pub applied_penalty: u8,
    pub cap: u8,
    #[serde(default)]
    pub sources: Vec<String>,
}

/// Parallel shadow-score comparison computed from merged evidence without altering
/// live display scores or automatic control decisions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShadowScoreComparison {
    pub algorithm_version: String,
    pub policy_version: String,
    #[serde(default)]
    pub scoring_mode: ScoringProfileMode,
    pub legacy_score: u8,
    pub shadow_score: u8,
    pub delta: i16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_purity_score: Option<u8>,
    pub gate_waf_score: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_quality_score: Option<u8>,
    #[serde(default)]
    pub categories: Vec<ShadowCategoryPenalty>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub display_only_signals: Vec<String>,
}

/// A reachability comparison, independent of AI scoring and routing decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkStatus {
    Reachable,
    PortUnavailable,
    ProxyFailed,
    DirectFailed,
    BothFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkCheck {
    pub status: LinkStatus,
    pub since: chrono::DateTime<chrono::Utc>,
}

/// Independent of service evaluation. The comparison above only describes Apple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkCondition {
    Checking,
    Healthy,
    PortUnavailable,
    Failed,
    DirectOnly,
    Unverified,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkTiming {
    pub latency_ms: u64,
    /// Absolute change from the previous request on this same path and host.
    pub variation_ms: Option<u64>,
    pub partial: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LinkSource {
    Kernel {
        pid: u32,
        started_at: chrono::DateTime<chrono::Utc>,
    },
    Tun {
        pid: Option<u32>,
        interface_name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkStep {
    pub tag: String,
    pub kind: LinkStepKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkStepKind {
    Group,
    Proxy,
    Direct,
    Outbound,
}

/// One socket's policy chain, never combined with a different target's IP data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedPath {
    pub host: String,
    pub steps: Vec<LinkStep>,
    pub country_code: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathTarget {
    Gpt,
    Claude,
    Gemini,
    Direct,
}

#[derive(Debug, Serialize)]
pub struct TargetPath {
    /// Same identity as the eval-state event, even if IPC responses overtake it.
    pub instance_id: String,
    pub route: u64,
    pub path: ObservedPath,
    pub checked_at: chrono::DateTime<chrono::Utc>,
    pub http_status: u16,
    pub latency_ms: u64,
    pub port: u16,
    pub tun_interface: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkHealth {
    pub condition: LinkCondition,
    pub checked_at: chrono::DateTime<chrono::Utc>,
    pub mode: crate::RoutingMode,
    pub source: LinkSource,
    pub port: u16,
    pub host: Option<String>,
    #[serde(default)]
    pub observed: Option<ObservedPath>,
    /// Newest first. Shared by the main window and tray, never persisted.
    pub samples: Vec<LinkTiming>,
}

/// Unified global evaluation state broadcast across all desktop windows & tray surfaces.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalStateSnapshot {
    #[serde(default)]
    pub instance_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub route: u64,
    pub running: bool,
    pub interval_mins: u32,
    pub engine_version: String,
    #[serde(default)]
    pub profile_mode: ScoringProfileMode,
    #[serde(default)]
    pub policy_source: String,
    #[serde(default)]
    pub guard: AutoGuardConfig,
    #[serde(default)]
    pub consecutive_breaches: u8,
    #[serde(default)]
    pub last_guard_event: Option<AutoGuardEvent>,
    #[serde(default)]
    pub guard_advice: Option<GuardAdvice>,
    pub report: Option<AiReadinessReport>,
    /// Display only. Never use as input to diagnostics, guard or exit protection.
    #[serde(default)]
    pub previous_report: Option<AiReadinessReport>,
    #[serde(default)]
    pub link_check: Option<LinkCheck>,
    #[serde(default)]
    pub link_health: Option<LinkHealth>,
    #[serde(default)]
    pub link_monitor_enabled: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvConsistencyCheck {
    pub local_timezone: Option<String>,
    pub exit_timezone: Option<String>,
    pub timezone_match: Option<bool>,
    pub local_locale: Option<String>,
    pub exit_country_code: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiReadinessReport {
    pub via_proxy: bool,
    #[serde(default)]
    pub scoring_version: String,
    #[serde(default)]
    pub scoring_mode: ScoringProfileMode,
    #[serde(default)]
    pub network_breakdown: Option<ScoreBreakdown>,
    pub exit_geo: Option<IpGeoSummary>,
    #[serde(default)]
    pub direct_exit: Option<IpGeoSummary>,
    #[serde(default)]
    pub cloudflare_colo: Option<String>,
    #[serde(default)]
    pub avg_latency_ms: Option<u64>,
    #[serde(default)]
    pub jitter_ms: Option<u64>,
    #[serde(default)]
    pub dnsbl_hits: usize,
    #[serde(default)]
    pub dnsbl_total: usize,
    #[serde(default)]
    pub tor_exit: bool,
    #[serde(default)]
    pub proxycheck_risk: Option<u8>,
    #[serde(default)]
    pub proxycheck_type: Option<String>,
    #[serde(default)]
    pub subnet_devices: Option<u64>,
    #[serde(default)]
    pub ptr_hostname: Option<String>,
    #[serde(default)]
    pub ipapi_abuser: Option<bool>,
    #[serde(default)]
    pub abuseipdb_confidence: Option<u8>,
    #[serde(default)]
    pub evidence_items: Vec<EvidenceItem>,
    #[serde(default)]
    pub action_hints: Vec<String>,
    #[serde(default)]
    pub network_score: u8,
    #[serde(default)]
    pub network_label: String,
    #[serde(default)]
    pub network_reasons: Vec<String>,
    #[serde(default)]
    pub claude_score: u8,
    #[serde(default)]
    pub gpt_score: u8,
    #[serde(default)]
    pub gemini_score: u8,
    #[serde(default)]
    pub antigravity_score: u8,
    pub risk_score: u8,
    pub risk_label: String,
    pub risk_reasons: Vec<String>,
    pub services: Vec<AiServiceReadiness>,
    pub env_consistency: EnvConsistencyCheck,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_evidence: Option<ExitEvidenceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_evidence: Option<ExitEvidenceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dual_stack_exit: Option<DualStackExitObservation>,
    /// Shadow deduplicated network score comparison (parallel to live display score).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_score: Option<ShadowScoreComparison>,
    pub generated_at: String,
}

impl AiReadinessReport {
    pub fn stamp_evidence_generation(&mut self, route: u64, auth: u64) {
        if let Some(ev) = &mut self.exit_evidence {
            ev.stamp_generation(route, auth);
        }
        if let Some(ev) = &mut self.direct_evidence {
            ev.stamp_generation(route, auth);
        }
        for svc in &mut self.services {
            if let Some(ev) = &mut svc.exit_evidence {
                ev.stamp_generation(route, auth);
            }
        }
    }

    pub fn mark_evidence_stale(&mut self) {
        if let Some(ev) = &mut self.exit_evidence {
            ev.mark_stale();
        }
        if let Some(ev) = &mut self.direct_evidence {
            ev.mark_stale();
        }
        for svc in &mut self.services {
            if let Some(ev) = &mut svc.exit_evidence {
                ev.mark_stale();
            }
        }
    }

    /// Produces a minimal, redacted summary for the tray popover window (E13).
    /// Raw exit IPs, direct comparison IPs, PTR hostnames, full evidence envelopes,
    /// endpoint lists, and shadow scores are stripped before crossing the tray IPC boundary.
    pub fn redact_for_tray(&self) -> Self {
        let mut out = self.clone();
        if let Some(g) = &mut out.exit_geo {
            g.ip = mask_ip_for_tray(&g.ip);
            g.region = None;
            g.city = None;
            g.asn = None;
            g.org = None;
            g.timezone = None;
        }
        out.direct_exit = None;
        out.ptr_hostname = None;
        out.evidence_items.clear();
        out.action_hints.clear();
        out.network_reasons.clear();
        out.risk_reasons.clear();
        out.exit_evidence = None;
        out.direct_evidence = None;
        out.dual_stack_exit = None;
        out.shadow_score = None;
        out.env_consistency.local_timezone = None;
        out.env_consistency.exit_timezone = None;
        out.env_consistency.local_locale = None;
        out.env_consistency.notes.clear();
        for svc in &mut out.services {
            svc.exit_ip = None;
            svc.exit_trace = None;
            svc.ptr_hostname = None;
            svc.evidence_items.clear();
            svc.score_reasons.clear();
            // Keep minimal sanitized status stubs so TrayPopover can render reachability /
            // geo-block / HTTP status without exposing hosts, URLs, timings, or raw errors.
            svc.endpoints = svc
                .endpoints
                .iter()
                .map(|ep| AiEndpointProbe {
                    name: String::new(),
                    host: String::new(),
                    reachable: ep.reachable,
                    status_code: ep.status_code,
                    latency_ms: None,
                    timing: None,
                    cf_mitigated: None,
                    geo_blocked: ep.geo_blocked,
                    error: None,
                })
                .collect();
            svc.exit_evidence = None;
            svc.shadow_score = None;
            svc.smoothed_latency_ms = None;
        }
        out
    }
}

fn mask_ip_for_tray(raw: &str) -> String {
    match raw.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let [a, b, _, _] = v4.octets();
            format!("{a}.{b}.*.*")
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let [a, b, _, _] = v4.octets();
                return format!("{a}.{b}.*.*");
            }
            let segs = v6.segments();
            format!("{:x}:{:x}::*", segs[0], segs[1])
        }
        Err(_) => "***".to_string(),
    }
}

impl EvalStateSnapshot {
    /// Returns a tray-safe projection with redacted reports and without internal guard details.
    pub fn redact_for_tray(&self) -> Self {
        let mut out = self.clone();
        out.report = out.report.as_ref().map(AiReadinessReport::redact_for_tray);
        out.previous_report = out
            .previous_report
            .as_ref()
            .map(AiReadinessReport::redact_for_tray);
        if let Some(health) = &mut out.link_health {
            health.observed = None;
        }
        out.guard_advice = None;
        out.last_guard_event = None;
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceIncidentItem {
    pub name: String,
    pub status: String,
    pub impact: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalServiceStatus {
    pub id: String,
    pub name: String,
    pub category: String,
    pub indicator: String, // "none" | "minor" | "major" | "critical" | "maintenance" | "unknown"
    pub description: String,
    pub status_url: String,
    pub latency_ms: Option<u64>,
    pub active_incidents: Vec<ServiceIncidentItem>,
    #[serde(default)]
    pub affected_components: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusBoardReport {
    pub via_proxy: bool,
    pub services: Vec<ExternalServiceStatus>,
    pub degraded_count: usize,
    pub generated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsResolverObservation {
    pub resolver_ip: String,
    pub geo: Option<String>,
    pub path: String, // "direct" | "proxy"
    pub matches_exit: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StunObservation {
    pub path: String, // "direct_udp" | "proxy_socks5_udp"
    pub server: String,
    pub mapped_ip: Option<String>,
    pub mapped_port: Option<u16>,
    pub latency_ms: Option<u64>,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeakCoverage {
    pub system_path: String,
    pub dns_target: String,
    pub local_public_available: bool,
    pub address_families: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeakDiagnosticsReport {
    /// Missing on legacy reports. "direct" fields refer to ordinary OS sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<LeakCoverage>,
    pub proxy_running: bool,
    pub proxy_exit_ip: Option<String>,
    pub proxy_exit_country: Option<String>,
    pub direct_exit_ip: Option<String>,
    pub system_dns_servers: Vec<String>,
    pub dns_observations: Vec<DnsResolverObservation>,
    pub dns_verdict: CheckStatus,
    pub dns_summary: String,
    pub stun_observations: Vec<StunObservation>,
    pub udp_verdict: CheckStatus,
    pub udp_summary: String,
    pub generated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsblEntry {
    pub name: String,
    pub zone: String,
    pub category: String,
    pub listed: bool,
    pub return_code: Option<String>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpIntelReport {
    pub query: String,
    pub resolved_ip: String,
    pub geo: Option<IpGeoSummary>,
    pub ptr: Option<String>,
    pub is_bogon: bool,
    pub trust_score: Option<u8>,
    pub trust_label: String,
    pub dnsbl_listed_count: usize,
    /// Successful answers only. The full list also includes failed queries.
    pub dnsbl_total_count: usize,
    pub dnsbl: Vec<DnsblEntry>,
    pub rdap_handle: Option<String>,
    pub rdap_cidr: Option<String>,
    pub rdap_rir: Option<String>,
    pub rdap_abuse_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_evidence: Option<ExitEvidenceSummary>,
    pub generated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdapLookupReport {
    pub query: String,
    pub kind: String, // "domain" | "ip" | "asn"
    pub handle: Option<String>,
    pub name: Option<String>,
    pub registrar_or_rir: Option<String>,
    pub country: Option<String>,
    pub cidr: Option<String>,
    pub statuses: Vec<String>,
    pub nameservers: Vec<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub expires_at: Option<String>,
    pub abuse_email: Option<String>,
    pub raw_json: String,
    pub generated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleLabLiveProbe {
    pub target: String,
    pub port: u16,
    pub direct_reachable: bool,
    pub direct_status_code: Option<u16>,
    pub direct_latency_ms: Option<u64>,
    pub direct_error: Option<String>,
    pub proxy_running: bool,
    pub proxy_reachable: Option<bool>,
    pub proxy_status_code: Option<u16>,
    pub proxy_latency_ms: Option<u64>,
    pub proxy_error: Option<String>,
    pub proxy_exit_ip: Option<String>,
    pub proxy_exit_country: Option<String>,
    pub generated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpUpstreamPeer {
    pub asn: u32,
    pub name: String,
    pub power: u32,
    pub share_pct: f64,
    pub is_tier1: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpTopologyReport {
    pub source_asn: u32,
    pub source_name: String,
    pub prefix: Option<String>,
    /// "valid" | "invalid" | "not_found" | "missing_prefix" | "request_failed" (legacy: "unknown")
    pub rpki_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpki_state: Option<RpkiValidationState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpki_reason: Option<String>,
    pub observed_paths: u32,
    pub upstreams: Vec<BgpUpstreamPeer>,
    pub peers_count: usize,
    pub queried_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoSourcePoint {
    pub source: String,
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub note: Option<String>,
}

/// Deep, per-AI-service empirical diagnostics report combining RDAP native/broadcast IP check,
/// RIPEstat RPKI + BGP upstream topology, 13-source DNSBL matrix, multi-source geo cross-check,
/// and live DNS/UDP leak diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiServiceDetailReport {
    pub service_id: String,
    pub exit_ip: Option<String>,
    pub is_bogon: bool,
    /// `Some(true)` = RDAP registration country matches GeoIP country (Native IP);
    /// `Some(false)` = Broadcast/Announced IP (RDAP country differs from GeoIP country).
    pub ip_native: Option<bool>,
    pub rdap_country: Option<String>,
    pub rdap_handle: Option<String>,
    pub rdap_name: Option<String>,
    pub rdap_cidr: Option<String>,
    pub rdap_rir: Option<String>,
    pub rdap_created_at: Option<String>,
    pub rdap_abuse_email: Option<String>,
    pub ptr: Option<String>,
    pub rpki_status: Option<String>,
    pub bgp_topology: Option<BgpTopologyReport>,
    pub geo_sources: Vec<GeoSourcePoint>,
    pub dnsbl: Vec<DnsblEntry>,
    pub dnsbl_listed_count: usize,
    /// Successful answers only. The full list also includes failed queries.
    pub dnsbl_total_count: usize,
    pub leaks: Option<LeakDiagnosticsReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_evidence: Option<ExitEvidenceSummary>,
    pub generated_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e10_legacy_reports_deserialize_with_unknown_optional_evidence() {
        let legacy_ai: AiReadinessReport = serde_json::from_value(serde_json::json!({
            "via_proxy": true,
            "network_score": 82,
            "risk_score": 80,
            "risk_label": "良好",
            "risk_reasons": [],
            "services": [{
                "id": "claude",
                "name": "Claude",
                "exit_ip": "198.51.100.10",
                "exit_country_code": "US",
                "region_note": "",
                "status": "ok",
                "endpoints": [],
                "exit_trace": {
                    "host": "claude.ai",
                    "checked_at": "2026-12-16T06:34:10Z",
                    "error": null
                }
            }],
            "env_consistency": { "notes": [] },
            "generated_at": "2026-12-16T06:34:11Z"
        }))
        .unwrap();
        assert!(legacy_ai.exit_evidence.is_none());
        assert!(legacy_ai.direct_evidence.is_none());
        assert!(legacy_ai.dual_stack_exit.is_none());
        assert!(legacy_ai.shadow_score.is_none());
        assert!(legacy_ai.services[0].exit_evidence.is_none());
        assert!(legacy_ai.services[0].shadow_score.is_none());
        assert!(legacy_ai.services[0].smoothed_latency_ms.is_none());
        assert!(legacy_ai.services[0].exit_trace.as_ref().unwrap().address_family.is_none());

        let legacy_rep: ReputationVerdict = serde_json::from_value(serde_json::json!({
            "has_risk_signal": false,
            "conflict": false,
            "supporting_sources": ["dnsbl"]
        }))
        .unwrap();
        assert!(!legacy_rep.prior_risk_unconfirmed);
        assert!(legacy_rep.prior_risk_sources.is_empty());

        let legacy_exit: ExitSummaryReport = serde_json::from_value(serde_json::json!({
            "proxy_running": true,
            "mixed_port": 7890,
            "direct_exit": null,
            "proxy_exit": null,
            "cloudflare_colo": null,
            "split_checks": [],
            "unique_exit_ips": [],
            "generated_at": "2026-12-16T06:34:11Z"
        }))
        .unwrap();
        assert!(legacy_exit.dual_stack_exit.is_none());
        assert!(legacy_exit.proxy_evidence.is_none());
        assert!(legacy_exit.direct_evidence.is_none());

        let legacy_detail: AiServiceDetailReport = serde_json::from_value(serde_json::json!({
            "service_id": "claude",
            "exit_ip": "198.51.100.10",
            "is_bogon": false,
            "ip_native": null,
            "rdap_country": null,
            "rdap_handle": null,
            "rdap_name": null,
            "rdap_cidr": null,
            "rdap_rir": null,
            "rdap_created_at": null,
            "rdap_abuse_email": null,
            "ptr": null,
            "rpki_status": "unknown",
            "bgp_topology": {
                "source_asn": 20473,
                "source_name": "Vultr",
                "prefix": null,
                "rpki_status": "unknown",
                "observed_paths": 0,
                "upstreams": [],
                "peers_count": 0,
                "queried_at": "2026-12-16T06:34:11Z"
            },
            "geo_sources": [],
            "dnsbl": [],
            "dnsbl_listed_count": 0,
            "dnsbl_total_count": 0,
            "leaks": null,
            "generated_at": "2026-12-16T06:34:11Z"
        }))
        .unwrap();
        assert!(legacy_detail.exit_evidence.is_none());
        assert!(legacy_detail.bgp_topology.as_ref().unwrap().rpki_state.is_none());
        assert_eq!(legacy_detail.rpki_status.as_deref(), Some("unknown"));

        let legacy_intel: IpIntelReport = serde_json::from_value(serde_json::json!({
            "query": "1.1.1.1",
            "resolved_ip": "1.1.1.1",
            "geo": null,
            "ptr": null,
            "is_bogon": false,
            "trust_score": null,
            "trust_label": "证据不足",
            "dnsbl_listed_count": 0,
            "dnsbl_total_count": 0,
            "dnsbl": [],
            "rdap_handle": null,
            "rdap_cidr": null,
            "rdap_rir": null,
            "rdap_abuse_email": null,
            "generated_at": "2026-12-16T06:34:11Z"
        }))
        .unwrap();
        assert!(legacy_intel.exit_evidence.is_none());
    }

    #[test]
    fn address_family_canonicalizes_ipv4_ipv6_and_unknown() {
        assert_eq!(AddressFamily::from_ip_str("1.1.1.1"), AddressFamily::Ipv4);
        assert_eq!(
            AddressFamily::from_ip_str("::ffff:1.1.1.1"),
            AddressFamily::Ipv4
        );
        assert_eq!(
            AddressFamily::from_ip_str("2606:4700:4700::1111"),
            AddressFamily::Ipv6
        );
        assert_eq!(AddressFamily::from_ip_str("not-an-ip"), AddressFamily::Unknown);
    }

    #[test]
    fn e13_tray_redaction_strips_raw_ips_ptr_direct_and_evidence_envelopes() {
        let report: AiReadinessReport = serde_json::from_value(serde_json::json!({
            "via_proxy": true,
            "network_score": 88,
            "claude_score": 84,
            "gpt_score": 86,
            "gemini_score": 90,
            "antigravity_score": 92,
            "risk_score": 88,
            "risk_label": "良好",
            "risk_reasons": ["secret reason"],
            "exit_geo": {
                "ip": "198.51.100.42",
                "country": "Singapore",
                "country_code": "SG",
                "region": "Central",
                "city": "Singapore",
                "asn": "AS20473",
                "org": "Vultr",
                "timezone": "Asia/Singapore",
                "is_hosting": true,
                "is_proxy": false,
                "source": "ipwho.is"
            },
            "direct_exit": {
                "ip": "203.0.113.99",
                "country": "China",
                "country_code": "CN",
                "region": null, "city": null, "asn": null, "org": null,
                "timezone": null, "is_hosting": null, "is_proxy": null, "source": "ipwho.is"
            },
            "ptr_hostname": "host-198-51-100-42.example.net",
            "services": [{
                "id": "claude",
                "name": "Claude",
                "score": 84,
                "exit_ip": "198.51.100.42",
                "exit_country_code": "SG",
                "ptr_hostname": "host-198-51-100-42.example.net",
                "region_note": "",
                "status": "ok",
                "endpoints": [{
                    "name": "Web", "host": "claude.ai", "reachable": true,
                    "status_code": 200, "latency_ms": 120, "error": null,
                    "timing": {"attempts":1, "wait_ms":9, "connection_ms":80, "headers_ms":120}
                }]
            }],
            "env_consistency": { "local_timezone": "Asia/Shanghai", "notes": ["note"] },
            "generated_at": "2026-12-23T10:00:00Z"
        }))
        .unwrap();
        let snap = EvalStateSnapshot {
            instance_id: "inst".into(),
            revision: 3,
            route: 1,
            running: false,
            interval_mins: 5,
            engine_version: "v3.1".into(),
            profile_mode: ScoringProfileMode::Balanced,
            policy_source: "builtin".into(),
            guard: AutoGuardConfig::default(),
            consecutive_breaches: 0,
            last_guard_event: Some(AutoGuardEvent {
                id: "1".into(),
                kind: "alert".into(),
                group_name: Some("AI".into()),
                from_node: Some("Node-198.51.100.42".into()),
                to_node: None,
                worst_service: "claude".into(),
                worst_score: 40,
                threshold: 60,
                message: "alert".into(),
                timestamp: "2026-12-23T10:00:00Z".into(),
            }),
            guard_advice: Some(GuardAdvice {
                id: "adv".into(),
                candidate: Some("SecretNode".into()),
                ..Default::default()
            }),
            report: Some(report),
            previous_report: None,
            link_check: None,
            link_health: Some(LinkHealth {
                condition: LinkCondition::Healthy,
                checked_at: chrono::Utc::now(),
                mode: crate::RoutingMode::Rule,
                source: LinkSource::Kernel {
                    pid: 1,
                    started_at: chrono::Utc::now(),
                },
                port: 7890,
                host: Some("www.gstatic.com".into()),
                observed: Some(ObservedPath {
                    host: "www.gstatic.com".into(),
                    steps: vec![LinkStep {
                        tag: "Node-198.51.100.42".into(),
                        kind: LinkStepKind::Proxy,
                    }],
                    country_code: Some("SG".into()),
                }),
                samples: vec![],
            }),
            link_monitor_enabled: true,
            last_error: None,
        };
        let redacted = snap.redact_for_tray();
        let wire = serde_json::to_string(&redacted).unwrap();
        assert!(!wire.contains("198.51.100.42"));
        assert!(!wire.contains("203.0.113.99"));
        assert!(!wire.contains("host-198-51-100-42.example.net"));
        assert!(!wire.contains("SecretNode"));
        assert!(!wire.contains("headers_ms"));
        assert!(!wire.contains("claude.ai"));
        let rep = redacted.report.unwrap();
        assert_eq!(rep.exit_geo.as_ref().unwrap().ip, "198.51.*.*");
        assert_eq!(rep.exit_geo.as_ref().unwrap().country_code.as_deref(), Some("SG"));
        assert_eq!(rep.network_score, 88);
        assert_eq!(rep.claude_score, 84);
        assert!(rep.direct_exit.is_none());
        assert!(rep.services[0].exit_ip.is_none());
        // Sanitized endpoint status stub is retained so TrayPopover does not show "待检测".
        assert_eq!(rep.services[0].endpoints.len(), 1);
        assert!(rep.services[0].endpoints[0].reachable);
        assert_eq!(rep.services[0].endpoints[0].status_code, Some(200));
        assert!(rep.services[0].endpoints[0].host.is_empty());
        assert!(redacted.link_health.as_ref().unwrap().observed.is_none());
        assert!(redacted.guard_advice.is_none());
        assert!(redacted.last_guard_event.is_none());
        assert_eq!(mask_ip_for_tray("2001:db8:abcd::1"), "2001:db8::*");
    }
}
