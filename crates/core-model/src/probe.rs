use serde::{Deserialize, Serialize};

use crate::observability::CheckStatus;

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
pub struct AiEndpointProbe {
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
}

impl AiServiceReadiness {
    pub fn measured_exit(&self) -> Option<&str> {
        let trace = self.exit_trace.as_ref()?;
        let expected = match self.id.as_str() {
            "claude" => "claude.ai",
            "openai" => "chatgpt.com",
            _ => return None,
        };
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
                        url: "https://console.anthropic.com/".into(),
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuardAdvice {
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
    pub generated_at: String,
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
    /// "valid" | "invalid" | "unknown"
    pub rpki_status: String,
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
    pub generated_at: String,
}
