//! Read-only LLM joint diagnostics (OpenAI/ChatGPT, Claude, Gemini, Antigravity).
//! Combines:
//! 1) Official status feeds (reusing `net_probe::ai::probe_status_board`, with explicit Google coverage notes)
//! 2) Server resources/availability + fixed official HTTPS probes from the VPS over hardened SSH
//! 3) Live local HTTPS probes strictly verified through THIS selected self-hosted node via sing-box `/connections`
//!    plus local proxy, routing, and AI exit protection evidence.
//!
//! Strict invariants:
//! - Never switches nodes or modifies routing mode / exit protection.
//! - Never bypasses AI Exit Protection or falls back to direct networking when protected.
//! - Never accepts arbitrary URLs; only fixed official HTTPS endpoints.
//! - Never leaks server/client IP addresses, SSH host strings, passwords, or tokens in evidence.
//! - Never infers actual exit from latency; never attributes another node's probe to this node.
//! - Never misreports 401/403/429/auth-required/untested as service outage.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use core_model::{
    DiagnosisConfidence, DiagnosisLocalContext, DiagnosisServerSummary, DiagnosisVerdict,
    EndpointProbeObservation, ExternalServiceStatus, FailureStage, LlmJointServiceDiagnosis,
    LlmServiceId, LocalProbeAttribution, LocalServiceProbeSnapshot, OfficialServiceSnapshot,
    ProbeEndpointOutcome, RouteError, RouteResult, RoutingMode, RuleLabInput, SelfHostedEndpoint,
    SelfHostedProtocol, ServerServiceProbeSnapshot, ServiceStatusBoardReport, redaction,
};
use futures_util::future::join_all;
use hyper_util::client::legacy::connect::HttpInfo;
use serde::Deserialize;
use serde_json::Value;
use singbox_manager::{ClashApiClient, clash_api::ProbeConnection};
use tokio::time::timeout;

#[derive(Debug, Clone, Copy)]
pub struct FixedLlmEndpoint {
    pub service: LlmServiceId,
    pub endpoint_id: &'static str,
    pub label: &'static str,
    pub host: &'static str,
    pub url: &'static str,
    pub is_api: bool,
}

/// Hardcoded allowlist of official HTTPS endpoints for the 4 supported LLM providers.
/// Matches `DIAGNOSE_SCRIPT` 1:1. Arbitrary URLs are never accepted.
pub const FIXED_LLM_ENDPOINTS: &[FixedLlmEndpoint] = &[
    FixedLlmEndpoint {
        service: LlmServiceId::Openai,
        endpoint_id: "openai_web",
        label: "ChatGPT Web",
        host: "chatgpt.com",
        url: "https://chatgpt.com/",
        is_api: false,
    },
    FixedLlmEndpoint {
        service: LlmServiceId::Openai,
        endpoint_id: "openai_api",
        label: "OpenAI API",
        host: "api.openai.com",
        url: "https://api.openai.com/v1/models",
        is_api: true,
    },
    FixedLlmEndpoint {
        service: LlmServiceId::Claude,
        endpoint_id: "claude_web",
        label: "Claude Web",
        host: "claude.ai",
        url: "https://claude.ai/",
        is_api: false,
    },
    FixedLlmEndpoint {
        service: LlmServiceId::Claude,
        endpoint_id: "claude_api",
        label: "Anthropic API",
        host: "api.anthropic.com",
        url: "https://api.anthropic.com/v1/messages",
        is_api: true,
    },
    FixedLlmEndpoint {
        service: LlmServiceId::Gemini,
        endpoint_id: "gemini_web",
        label: "Gemini Web",
        host: "gemini.google.com",
        url: "https://gemini.google.com/",
        is_api: false,
    },
    FixedLlmEndpoint {
        service: LlmServiceId::Gemini,
        endpoint_id: "gemini_api",
        label: "Gemini API",
        host: "generativelanguage.googleapis.com",
        url: "https://generativelanguage.googleapis.com/v1beta/models",
        is_api: true,
    },
    FixedLlmEndpoint {
        service: LlmServiceId::Antigravity,
        endpoint_id: "antigravity_web",
        label: "Antigravity Web",
        host: "antigravity.google",
        url: "https://antigravity.google/",
        is_api: false,
    },
    FixedLlmEndpoint {
        service: LlmServiceId::Antigravity,
        endpoint_id: "antigravity_api",
        label: "Cloud Code API",
        host: "cloudcode-pa.googleapis.com",
        url: "https://cloudcode-pa.googleapis.com/",
        is_api: true,
    },
];

const GEO_MARKERS: &[&str] = &[
    "unsupported_country_region_territory",
    "country, region, or territory not supported",
    "not available in your country",
    "region is not supported",
    "user location is not supported",
];

#[derive(Debug, Deserialize)]
struct RawRemoteDiagnosePayload {
    #[serde(default)]
    server: RawRemoteServerInfo,
    #[serde(default)]
    probes: Vec<RawRemoteEndpointProbe>,
}

#[derive(Debug, Default, Deserialize)]
struct RawRemoteServerInfo {
    #[serde(default)]
    unit_active_state: Option<String>,
    #[serde(default)]
    unit_sub_state: Option<String>,
    #[serde(default)]
    inbound_port_listening: Option<bool>,
    #[serde(default)]
    inbound_protocol_family: Option<String>,
    #[serde(default)]
    host_cpu_percent: Option<f64>,
    #[serde(default)]
    host_cpu_cores: Option<u32>,
    #[serde(default)]
    load_avg_1m: Option<f64>,
    #[serde(default)]
    host_mem_used_percent: Option<f64>,
    #[serde(default)]
    process_rss_bytes: Option<u64>,
    #[serde(default)]
    process_uptime_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RawRemoteEndpointProbe {
    endpoint_id: String,
    #[serde(default)]
    http_status: Option<u16>,
    #[serde(default)]
    latency_ms: Option<u64>,
    #[serde(default)]
    cf_mitigated: Option<String>,
    #[serde(default)]
    geo_blocked: bool,
    #[serde(default)]
    error_kind: Option<String>,
}

pub fn endpoints_for(service: LlmServiceId) -> impl Iterator<Item = &'static FixedLlmEndpoint> {
    FIXED_LLM_ENDPOINTS
        .iter()
        .filter(move |ep| ep.service == service)
}

/// Strictly classifies an HTTP status + WAF/geo headers into a semantic outcome.
/// Consistent across Web and API endpoints:
/// - Explicit WAF (`cf-mitigated`) and geo-restriction evidence take priority.
/// - 401 -> `AuthRequired` (unauthorized; endpoint alive, expects credentials).
/// - Plain 403 -> `AccessRestricted` (forbidden; credential/permission or policy cause uncertain).
/// - 400 -> `BadRequest`, 404 -> `NotFound`, 405 -> `MethodNotAllowed`
///   (NOT `AuthRequired`, NOT service outage, and NOT proof of actual usability).
/// - 429 -> `RateLimited` (reachable, not outage).
pub fn classify_http_outcome(
    _is_api: bool,
    status_code: u16,
    cf_mitigated: Option<&str>,
    geo_blocked: bool,
) -> ProbeEndpointOutcome {
    if cf_mitigated.is_some_and(|v| !v.trim().is_empty()) {
        return ProbeEndpointOutcome::WafChallenge;
    }
    if geo_blocked {
        return ProbeEndpointOutcome::GeoBlocked;
    }
    match status_code {
        200..=399 => ProbeEndpointOutcome::Ok,
        400 => ProbeEndpointOutcome::BadRequest,
        401 => ProbeEndpointOutcome::AuthRequired,
        403 => ProbeEndpointOutcome::AccessRestricted,
        404 => ProbeEndpointOutcome::NotFound,
        405 => ProbeEndpointOutcome::MethodNotAllowed,
        429 => ProbeEndpointOutcome::RateLimited,
        500..=599 => ProbeEndpointOutcome::ServerError5xx,
        _ => ProbeEndpointOutcome::AccessRestricted,
    }
}

pub fn classify_error_kind(kind: Option<&str>) -> ProbeEndpointOutcome {
    match kind.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("dns" | "dns_error") => ProbeEndpointOutcome::DnsError,
        Some("tls" | "tls_error") => ProbeEndpointOutcome::TlsError,
        Some("timeout") => ProbeEndpointOutcome::Timeout,
        Some("connect" | "connect_error") => ProbeEndpointOutcome::ConnectError,
        _ => ProbeEndpointOutcome::ConnectError,
    }
}

fn clean_short(raw: &str, max_len: usize) -> String {
    let redacted = redaction::redact_diagnostic_text(raw);
    let trimmed = redacted.trim();
    if trimmed.chars().count() <= max_len {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_len).collect()
    }
}

/// Strips IPv4/IPv6 literals and SSH host strings (case-insensitively) in addition to standard
/// secret/URL redaction so diagnostic output never leaks server/client addresses or tokens.
pub fn redact_diagnosis_text(raw: &str, forbidden_hosts: &[&str], max_len: usize) -> String {
    super::patrol::redact_sensitive_text(raw, forbidden_hosts, false, max_len)
}

pub fn untested_endpoints(
    service: LlmServiceId,
    checked_at: DateTime<Utc>,
) -> Vec<EndpointProbeObservation> {
    endpoints_for(service)
        .map(|ep| EndpointProbeObservation {
            endpoint_id: ep.endpoint_id.to_string(),
            label: ep.label.to_string(),
            host: ep.host.to_string(),
            is_api: ep.is_api,
            reachable: false,
            http_status: None,
            latency_ms: None,
            outcome: ProbeEndpointOutcome::Untested,
            error_kind: None,
            checked_at,
        })
        .collect()
}

pub fn parse_remote_diagnose_payload(
    stdout: &str,
    endpoint: &SelfHostedEndpoint,
    checked_at: DateTime<Utc>,
) -> RouteResult<(
    DiagnosisServerSummary,
    HashMap<LlmServiceId, ServerServiceProbeSnapshot>,
)> {
    let raw: RawRemoteDiagnosePayload = serde_json::from_str(stdout.trim()).map_err(|e| {
        RouteError::new(
            FailureStage::NetProbe,
            "无法解析服务端联合诊断结果（返回格式不符合预期）。",
        )
        .with_detail(clean_short(&e.to_string(), 200))
    })?;

    let expected_family = match endpoint.protocol {
        SelfHostedProtocol::Hysteria2 => "udp",
        SelfHostedProtocol::Shadowsocks => "tcp",
        SelfHostedProtocol::Other => "unknown",
    };
    let family = raw
        .server
        .inbound_protocol_family
        .as_deref()
        .filter(|s| matches!(*s, "tcp" | "udp"))
        .unwrap_or(expected_family)
        .to_string();

    let host_cpu = raw
        .server
        .host_cpu_percent
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v.clamp(0.0, 100.0));
    let host_mem = raw
        .server
        .host_mem_used_percent
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v.clamp(0.0, 100.0));
    let load_1m = raw
        .server
        .load_avg_1m
        .filter(|v| v.is_finite() && *v >= 0.0);
    let cores = raw.server.host_cpu_cores.filter(|&c| c > 0 && c <= 1024);

    let resource_pressure = host_cpu.is_some_and(|c| c >= 90.0)
        || host_mem.is_some_and(|m| m >= 92.0)
        || match (load_1m, cores) {
            (Some(l), Some(c)) => l >= f64::from(c) * 2.0,
            _ => false,
        };

    let server_summary = DiagnosisServerSummary {
        ssh_reachable: true,
        ssh_error: None,
        unit_active_state: raw
            .server
            .unit_active_state
            .map(|s| clean_short(&s, 32))
            .filter(|s| !s.is_empty()),
        unit_sub_state: raw
            .server
            .unit_sub_state
            .map(|s| clean_short(&s, 32))
            .filter(|s| !s.is_empty()),
        inbound_port_listening: raw.server.inbound_port_listening,
        inbound_protocol_family: family,
        host_cpu_percent: host_cpu,
        host_cpu_cores: cores,
        load_avg_1m: load_1m,
        host_mem_used_percent: host_mem,
        process_rss_bytes: raw.server.process_rss_bytes.filter(|&b| b < u64::MAX),
        process_uptime_secs: raw.server.process_uptime_secs,
        resource_pressure,
    };

    let mut raw_by_id: HashMap<&str, &RawRemoteEndpointProbe> = HashMap::new();
    for p in &raw.probes {
        raw_by_id.insert(p.endpoint_id.as_str(), p);
    }

    let mut by_service = HashMap::new();
    for svc in LlmServiceId::ALL {
        let mut obs = Vec::new();
        for def in endpoints_for(svc) {
            if let Some(p) = raw_by_id.get(def.endpoint_id) {
                let (reachable, outcome, error_kind) = if let Some(code) = p.http_status {
                    let out = classify_http_outcome(
                        def.is_api,
                        code,
                        p.cf_mitigated.as_deref(),
                        p.geo_blocked,
                    );
                    (true, out, None)
                } else {
                    let ek = p
                        .error_kind
                        .as_deref()
                        .map(|s| clean_short(s, 32))
                        .filter(|s| !s.is_empty());
                    (false, classify_error_kind(ek.as_deref()), ek)
                };
                obs.push(EndpointProbeObservation {
                    endpoint_id: def.endpoint_id.to_string(),
                    label: def.label.to_string(),
                    host: def.host.to_string(),
                    is_api: def.is_api,
                    reachable,
                    http_status: p.http_status,
                    latency_ms: p.latency_ms,
                    outcome,
                    error_kind,
                    checked_at,
                });
            } else {
                obs.push(EndpointProbeObservation {
                    endpoint_id: def.endpoint_id.to_string(),
                    label: def.label.to_string(),
                    host: def.host.to_string(),
                    is_api: def.is_api,
                    reachable: false,
                    http_status: None,
                    latency_ms: None,
                    outcome: ProbeEndpointOutcome::Untested,
                    error_kind: None,
                    checked_at,
                });
            }
        }
        by_service.insert(
            svc,
            ServerServiceProbeSnapshot {
                ssh_reachable: true,
                endpoints: obs,
                note: None,
                checked_at,
            },
        );
    }

    Ok((server_summary, by_service))
}

fn indicator_rank(indicator: &str) -> u8 {
    match indicator {
        "critical" => 5,
        "major" => 4,
        "minor" => 3,
        "maintenance" => 2,
        "none" => 1,
        _ => 0,
    }
}

/// Maps existing `ServiceStatusBoardReport` from `net_probe::ai::probe_status_board`
/// into per-service snapshots, preserving Google's exact feed coverage boundaries.
pub fn map_official_status(
    service: LlmServiceId,
    board: Option<&ServiceStatusBoardReport>,
    checked_at: DateTime<Utc>,
) -> OfficialServiceSnapshot {
    let (wanted_ids, coverage_note): (&[&str], Option<&str>) = match service {
        LlmServiceId::Openai => (&["openai"], None),
        LlmServiceId::Claude => (&["claude"], None),
        LlmServiceId::Gemini => (
            &["gemini", "vertex-gemini"],
            Some(
                "Google 官方 JSON 状态源仅覆盖 Gemini Workspace 与 Vertex AI，不含 Gemini API (AI Studio) 或个人消费版事件；如需核对 AI Studio 请点击官方状态页。",
            ),
        ),
        LlmServiceId::Antigravity => (
            &["antigravity"],
            Some(
                "Google Cloud 官方 JSON 状态源仅覆盖 Antigravity 企业版（Enterprise），不覆盖个人账号或未公开边缘波动。",
            ),
        ),
    };

    let matched: Vec<&ExternalServiceStatus> = board
        .map(|b| {
            b.services
                .iter()
                .filter(|s| wanted_ids.contains(&s.id.as_str()))
                .collect()
        })
        .unwrap_or_default();

    if matched.is_empty() {
        return OfficialServiceSnapshot {
            source_ids: wanted_ids.iter().map(|s| (*s).to_string()).collect(),
            indicator: "unknown".into(),
            description: "官方状态源未返回可用数据（未知，不代表服务宕机）".into(),
            active_incidents: Vec::new(),
            affected_components: Vec::new(),
            coverage_note: coverage_note.map(str::to_owned),
            checked_at,
        };
    }

    // Worst known severity wins; if all sources are `unknown`, stay `unknown`.
    let mut best_indicator = "unknown";
    let mut best_rank = 0u8;
    let mut descriptions = Vec::new();
    let mut incidents = Vec::new();
    let mut components = Vec::new();
    for s in &matched {
        let r = indicator_rank(&s.indicator);
        if r > best_rank {
            best_rank = r;
            best_indicator = s.indicator.as_str();
        }
        if !s.description.trim().is_empty() {
            let label = if matched.len() > 1 {
                format!("{}: {}", s.name, clean_short(&s.description, 120))
            } else {
                clean_short(&s.description, 160)
            };
            descriptions.push(label);
        }
        for inc in &s.active_incidents {
            if incidents.len() < 4 {
                incidents.push(format!("[{}] {}", inc.status, clean_short(&inc.name, 140)));
            }
        }
        for comp in &s.affected_components {
            if components.len() < 6 && !components.contains(comp) {
                components.push(clean_short(comp, 64));
            }
        }
    }

    OfficialServiceSnapshot {
        source_ids: matched.iter().map(|s| s.id.clone()).collect(),
        indicator: best_indicator.to_string(),
        description: if descriptions.is_empty() {
            "状态未知".into()
        } else {
            descriptions.join(" · ")
        },
        active_incidents: incidents,
        affected_components: components,
        coverage_note: coverage_note.map(str::to_owned),
        checked_at,
    }
}

fn official_has_active_incident(official: &OfficialServiceSnapshot) -> bool {
    matches!(
        official.indicator.as_str(),
        "minor" | "major" | "critical" | "maintenance"
    )
}

fn outcome_brief_zh(outcome: ProbeEndpointOutcome) -> &'static str {
    match outcome {
        ProbeEndpointOutcome::Ok => "可达",
        ProbeEndpointOutcome::AuthRequired => "未经授权（需认证）",
        ProbeEndpointOutcome::BadRequest => "请求错误",
        ProbeEndpointOutcome::NotFound => "路径不存在",
        ProbeEndpointOutcome::MethodNotAllowed => "方法不允许",
        ProbeEndpointOutcome::RateLimited => "限流",
        ProbeEndpointOutcome::WafChallenge => "WAF 验证挑战",
        ProbeEndpointOutcome::GeoBlocked => "地区限制",
        ProbeEndpointOutcome::AccessRestricted => "禁止访问（凭据/权限或策略原因不确定）",
        ProbeEndpointOutcome::ServerError5xx => "上游 5xx",
        ProbeEndpointOutcome::DnsError => "DNS 异常",
        ProbeEndpointOutcome::TlsError => "TLS 异常",
        ProbeEndpointOutcome::ConnectError => "连接失败",
        ProbeEndpointOutcome::Timeout => "超时",
        ProbeEndpointOutcome::Untested => "未测试",
    }
}

fn describe_endpoints(
    endpoints: &[EndpointProbeObservation],
    predicate: impl Fn(&EndpointProbeObservation) -> bool,
) -> String {
    endpoints
        .iter()
        .filter(|ep| predicate(ep))
        .map(|ep| match ep.http_status {
            Some(code) => format!("{}（HTTP {} {}）", ep.host, code, outcome_brief_zh(ep.outcome)),
            None => format!("{}（{}）", ep.host, outcome_brief_zh(ep.outcome)),
        })
        .collect::<Vec<_>>()
        .join("、")
}

/// Pure, deterministic joint diagnosis decision engine for one LLM service.
/// Strictly distinguishes Official Incident / Server Egress / Node Link / Local Issue / Healthy / Uncertain.
pub fn evaluate_service_diagnosis(
    service: LlmServiceId,
    server: &DiagnosisServerSummary,
    official: &OfficialServiceSnapshot,
    server_probe: &ServerServiceProbeSnapshot,
    local_probe: &LocalServiceProbeSnapshot,
    local_ctx: &DiagnosisLocalContext,
    checked_at: DateTime<Utc>,
) -> LlmJointServiceDiagnosis {
    let mut causes: Vec<String> = Vec::new();
    let mut suggestions: Vec<String> = Vec::new();

    let official_incident = official_has_active_incident(official);
    let official_confirmed_none = official.indicator == "none";

    let srv_eps = &server_probe.endpoints;
    let srv_any_healthy = srv_eps.iter().any(|e| e.outcome.is_healthy_reachable());
    let srv_all_healthy =
        !srv_eps.is_empty() && srv_eps.iter().all(|e| e.outcome.is_healthy_reachable());
    let srv_any_http_responded = srv_eps
        .iter()
        .any(|e| e.outcome.is_non_outage_http_response());
    let srv_any_geo = srv_eps
        .iter()
        .any(|e| e.outcome == ProbeEndpointOutcome::GeoBlocked);
    let srv_any_waf = srv_eps
        .iter()
        .any(|e| e.outcome == ProbeEndpointOutcome::WafChallenge);
    let srv_any_429 = srv_eps
        .iter()
        .any(|e| e.outcome == ProbeEndpointOutcome::RateLimited);
    let srv_any_confirmed_egress = srv_any_geo || srv_any_waf || srv_any_429;
    let srv_all_confirmed_egress = !srv_eps.is_empty()
        && srv_eps
            .iter()
            .all(|e| e.outcome.is_confirmed_egress_restricted());
    let srv_any_restricted = srv_eps
        .iter()
        .any(|e| e.outcome == ProbeEndpointOutcome::AccessRestricted);
    let srv_any_indeterminate_4xx = srv_eps
        .iter()
        .any(|e| e.outcome.is_probe_indeterminate_4xx());
    let srv_any_5xx = srv_eps
        .iter()
        .any(|e| e.outcome == ProbeEndpointOutcome::ServerError5xx);
    let srv_any_transport_fail = srv_eps
        .iter()
        .any(|e| e.outcome.is_transport_failure());
    let srv_all_untested = srv_eps
        .iter()
        .all(|e| e.outcome == ProbeEndpointOutcome::Untested);

    let loc_eps = &local_probe.endpoints;
    let loc_verified = local_probe.attribution == LocalProbeAttribution::SelectedNodeVerified;
    let loc_kernel_not_running = local_probe.attribution == LocalProbeAttribution::KernelNotRunning;
    let loc_any_healthy = loc_eps.iter().any(|e| e.outcome.is_healthy_reachable());
    let loc_all_healthy =
        !loc_eps.is_empty() && loc_eps.iter().all(|e| e.outcome.is_healthy_reachable());
    let loc_any_transport_fail = loc_eps.iter().any(|e| e.outcome.is_transport_failure());
    let loc_all_transport_fail =
        !loc_eps.is_empty() && loc_eps.iter().all(|e| e.outcome.is_transport_failure());
    // Per-endpoint correlation: a verified local transport failure only proves `NodeLink` when
    // the server itself received a non-outage HTTPS response on THAT SAME endpoint (avoiding
    // cross-endpoint attribution fallacy when e.g. Web succeeded on both and API timed out on both).
    let has_same_endpoint_node_link_divergence = loc_eps.iter().any(|loc_ep| {
        loc_ep.outcome.is_transport_failure()
            && srv_eps.iter().any(|srv_ep| {
                srv_ep.endpoint_id == loc_ep.endpoint_id
                    && srv_ep.outcome.is_non_outage_http_response()
            })
    });
    let loc_any_confirmed_egress = loc_eps
        .iter()
        .any(|e| e.outcome.is_confirmed_egress_restricted());
    let loc_all_confirmed_egress = !loc_eps.is_empty()
        && loc_eps
            .iter()
            .all(|e| e.outcome.is_confirmed_egress_restricted());
    let loc_any_restricted = loc_eps
        .iter()
        .any(|e| e.outcome == ProbeEndpointOutcome::AccessRestricted);
    let loc_any_indeterminate_4xx = loc_eps
        .iter()
        .any(|e| e.outcome.is_probe_indeterminate_4xx());
    let loc_any_5xx = loc_eps
        .iter()
        .any(|e| e.outcome == ProbeEndpointOutcome::ServerError5xx);

    let singbox_down = server.ssh_reachable
        && server
            .unit_active_state
            .as_deref()
            .is_some_and(|st| st != "active" && st != "unknown");
    let inbound_not_listening = server.ssh_reachable && server.inbound_port_listening == Some(false);

    // Only active local routing/blocking states indicate a local configuration/routing issue;
    // `KernelNotRunning` means local probing was simply not executed and must NOT be misclassified
    // as a high-confidence local fault.
    let local_routing_blocked = matches!(
        local_probe.attribution,
        LocalProbeAttribution::DifferentProfileActive
            | LocalProbeAttribution::RoutingModeDirect
            | LocalProbeAttribution::RoutedToOtherOutbound
            | LocalProbeAttribution::ExitProtectionBlocked
    );

    let (verdict, confidence, summary) = if official_incident {
        // 1. Official incident reported by provider status feed.
        let conf = if srv_any_5xx
            || srv_any_transport_fail
            || (loc_verified && (loc_any_5xx || loc_any_transport_fail))
        {
            DiagnosisConfidence::High
        } else {
            DiagnosisConfidence::Medium
        };
        causes.push(format!(
            "官方状态源报告 {}（{}）。",
            official.indicator, official.description
        ));
        if !official.active_incidents.is_empty() {
            causes.push(format!(
                "进行中的官方事件：{}。",
                official.active_incidents.join("；")
            ));
        }
        if !official.affected_components.is_empty() {
            causes.push(format!(
                "受影响官方组件：{}。",
                official.affected_components.join("、")
            ));
        }
        if singbox_down || inbound_not_listening {
            causes.push("同时检测到自建服务器 sing-box 服务或入站监听异常。".into());
        }
        suggestions.push("请先点击服务官方状态页关注恢复进度，无需盲目修改本地代理或服务器配置。".into());
        if local_routing_blocked {
            suggestions.push("本机当前未通过该自建节点路由此服务，官方恢复后如需验证本节点请在策略组手动选择它。".into());
        } else if loc_kernel_not_running {
            causes.push("本机 sing-box 内核未运行，未执行经此自建节点的本地实测。".into());
        }
        (
            DiagnosisVerdict::OfficialIncident,
            conf,
            "官方状态源存在进行中的服务事件或维护，优先判断为官方侧影响。".into(),
        )
    } else if singbox_down || inbound_not_listening || local_ctx.node_isolated {
        // 2. Server sing-box service down, inbound port missing, or locally isolated (e.g. cert pin drift).
        if singbox_down {
            causes.push(format!(
                "服务器 sing-box.service 当前处于 {} 状态（未正常运行）。",
                server.unit_active_state.as_deref().unwrap_or("unknown")
            ));
            suggestions.push("请通过 SSH 检查服务器 `systemctl status sing-box` 与日志并恢复服务。".into());
        }
        if inbound_not_listening {
            causes.push(format!(
                "服务器未检测到该节点的 {} 入站监听端口。",
                server.inbound_protocol_family.to_ascii_uppercase()
            ));
            suggestions.push("请核对 `/etc/sing-box/config.json` 中的监听端口、协议与防火墙规则。".into());
        }
        if local_ctx.node_isolated {
            causes.push("该自建节点在本地已被隔离（如 Hysteria2 叶证书指纹漂移或预检未通过）。".into());
            suggestions.push("请先在「安全管理」中核验叶证书指纹或重启内核复测隔离状态。".into());
        }
        if server.resource_pressure {
            causes.push("服务器当前存在较高 CPU/内存或负载压力。".into());
        }
        (
            DiagnosisVerdict::NodeLink,
            DiagnosisConfidence::High,
            "自建节点服务不可用、入站未监听或已在本地隔离，属于节点链路/自建服务问题。".into(),
        )
    } else if server.ssh_reachable
        && loc_verified
        && loc_all_transport_fail
        && has_same_endpoint_node_link_divergence
    {
        // 2b. Every verified local probe failed transport while the server reached matching
        // official HTTPS endpoints — prioritize `NodeLink` even if one VPS web endpoint saw WAF.
        causes.push(
            "服务器侧直连官方 HTTPS 端点有响应，但本机经此自建节点转发的全部端点均发生传输/TLS/超时失败。"
                .into(),
        );
        if srv_any_confirmed_egress {
            let restricted = describe_endpoints(srv_eps, |e| {
                e.outcome.is_confirmed_egress_restricted()
            });
            causes.push(format!(
                "另检测到服务器出口访问 {restricted} 存在限制/验证，请先恢复节点转发链路后再复测出口。"
            ));
        }
        if server.resource_pressure {
            causes.push("服务器当前 CPU/内存或负载偏高，可能导致转发拥塞或丢包。".into());
        }
        if server.inbound_protocol_family == "udp" {
            suggestions.push("Hysteria2 基于 UDP/QUIC：请检查本地运营商 UDP QoS/限速、客户端混淆与叶证书指纹及服务器防火墙 UDP 端口。".into());
        } else {
            suggestions.push("Shadowsocks 2022 基于 TCP：请检查客户端到服务器 TCP 链路丢包、加密/PSK 一致性及服务器防火墙 TCP 端口。".into());
        }
        (
            DiagnosisVerdict::NodeLink,
            DiagnosisConfidence::High,
            "服务器出口有 HTTPS 响应，但本机经此自建节点的转发链路全部失败，优先判断为节点链路问题。"
                .into(),
        )
    } else if server.ssh_reachable && srv_any_confirmed_egress {
        // 3a. Confirmed server-side egress restriction with explicit evidence (WAF / Geo / 429).
        // Explicit WAF/Geo/429 evidence takes priority over untested local kernel or 400/404/405.
        if srv_any_geo {
            let eps = describe_endpoints(srv_eps, |e| e.outcome == ProbeEndpointOutcome::GeoBlocked);
            causes.push(format!(
                "服务器直连 {eps} 返回明确地区限制（非服务宕机）。"
            ));
            suggestions.push("服务器出口地区不在该服务支持范围内；可更换受支持地区服务器或通过链式落地代理分流。".into());
        }
        if srv_any_waf {
            let eps = describe_endpoints(srv_eps, |e| e.outcome == ProbeEndpointOutcome::WafChallenge);
            causes.push(format!(
                "服务器出口 IP 访问 {eps} 时触发 Cloudflare WAF 验证（cf-mitigated，非服务宕机）。"
            ));
            suggestions.push("机房/数据中心 IP 易触发网页端 WAF 挑战；单端点受限不代表全部服务掉线，网页访问可考虑更纯净的落地出口。".into());
        }
        if srv_any_429 {
            let eps = describe_endpoints(srv_eps, |e| e.outcome == ProbeEndpointOutcome::RateLimited);
            causes.push(format!(
                "服务器出口访问 {eps} 收到 HTTP 429 限流响应（服务可达，并非宕机）。"
            ));
            suggestions.push("该服务器出口 IP 可能触发了上游速率限制，请降低请求频率或稍后重试。".into());
        }
        if !srv_all_confirmed_egress {
            let other_http = describe_endpoints(srv_eps, |e| {
                e.outcome.is_non_outage_http_response()
                    && !e.outcome.is_confirmed_egress_restricted()
            });
            if !other_http.is_empty() {
                causes.push(format!(
                    "单端点受限不代表全部服务掉线：其余端点 {other_http} 仍有 HTTPS 响应。"
                ));
            }
            if srv_any_indeterminate_4xx {
                let eps_4xx =
                    describe_endpoints(srv_eps, |e| e.outcome.is_probe_indeterminate_4xx());
                causes.push(format!(
                    "{eps_4xx} 仅表示当前无凭据探测的请求方法或路径不被该接口接受，不属于认证要求、非宕机，亦不代表已验证可实际使用。"
                ));
            }
            if srv_any_restricted {
                let eps_403 = describe_endpoints(srv_eps, |e| {
                    e.outcome == ProbeEndpointOutcome::AccessRestricted
                });
                causes.push(format!(
                    "{eps_403} 返回普通 HTTP 403（无 WAF/地区证据，凭据/权限或策略原因不确定，非宕机）。"
                ));
            }
        }
        if local_routing_blocked {
            causes.push(
                "同时检测到本机当前未通过此自建节点路由该服务（本地配置/分流或出口保护限制）。"
                    .into(),
            );
            suggestions.push("如需验证本机经此自建节点的端到端链路，请调整本地策略组或路由模式后复测。".into());
        } else if loc_kernel_not_running {
            causes.push("本机 sing-box 内核未运行，未执行经此自建节点的本地实测（不据此判定为本地故障）。".into());
            suggestions.push("如需验证本机经此自建节点的端到端链路，请先启动当前配置并选中该节点后重新诊断。".into());
        }
        let restricted_hosts = describe_endpoints(srv_eps, |e| {
            e.outcome.is_confirmed_egress_restricted()
        });
        let summary = if srv_all_confirmed_egress {
            "服务本身可达且并非官方宕机，但服务器出口触发地区限制、WAF 验证或限流。".into()
        } else {
            format!(
                "服务并非官方宕机，仅部分端点（{restricted_hosts}）在服务器出口触发限制或验证，不代表全部服务掉线。"
            )
        };
        (DiagnosisVerdict::ServerEgress, DiagnosisConfidence::High, summary)
    } else if server.ssh_reachable && srv_any_transport_fail && !srv_any_http_responded {
        // 3b. Server itself cannot establish DNS/TLS/TCP to the official endpoints at all.
        if official_confirmed_none {
            causes.push("官方状态源无进行中事件，但服务器直连该服务固定官方 HTTPS 端点全部失败。".into());
            if let Some(note) = &official.coverage_note {
                causes.push(note.clone());
            }
            suggestions.push("请检查服务器侧 DNS 解析、出站防火墙、IPv4/IPv6 路由及上游云商网络连通性。".into());
            (
                DiagnosisVerdict::ServerEgress,
                if official.coverage_note.is_some() {
                    DiagnosisConfidence::Medium
                } else {
                    DiagnosisConfidence::High
                },
                "服务器出口无法连向官方 HTTPS 端点，判断为服务器出口网络或 DNS 异常。".into(),
            )
        } else {
            causes.push("服务器直连官方端点传输失败，但官方状态源当前未知，无法排除上游突发事件。".into());
            suggestions.push("请先核对官方状态页，并在服务器侧检查 DNS 与出站路由。".into());
            (
                DiagnosisVerdict::Uncertain,
                DiagnosisConfidence::Low,
                "服务器直连失败且官方状态未知，暂无法区分是官方事件还是服务器出口故障。".into(),
            )
        }
    } else if local_routing_blocked {
        // 4. Active local profile/routing/exit-protection prevented probing through THIS selected node.
        match local_probe.attribution {
            LocalProbeAttribution::DifferentProfileActive => {
                if local_ctx.active_profile_matches {
                    causes.push("运行中内核里该节点的真实端点与当前绑定不一致（配置可能已更新但尚未重载），未执行本地探测。".into());
                    suggestions.push("请先重启或重载本地内核以应用最新配置，再重新执行联合诊断。".into());
                } else {
                    causes.push("本机当前运行的是其他订阅配置，而非该自建节点所属的本地配置。".into());
                    suggestions.push("请切换到该自建节点所属的配置并启动内核后再诊断。".into());
                }
            }
            LocalProbeAttribution::RoutingModeDirect => {
                causes.push("本机当前处于「全局直连」模式，流量不会经过此自建节点。".into());
                suggestions.push("请切换回「规则分流」或「全局代理」并手动选中此自建节点后重试。".into());
            }
            LocalProbeAttribution::RoutedToOtherOutbound => {
                let chain_txt = if local_probe.observed_chain.is_empty() {
                    "其他出站".to_string()
                } else {
                    local_probe.observed_chain.join(" → ")
                };
                causes.push(format!(
                    "本机当前将该服务路由至「{chain_txt}」，而非选中的自建节点「{}」；未将其他节点的结果归因给本节点。",
                    local_probe.expected_node_tag
                ));
                suggestions.push(format!(
                    "诊断不会自动切换节点；如需实测此节点，请在策略组中手动选择「{}」后重新诊断。",
                    local_probe.expected_node_tag
                ));
            }
            LocalProbeAttribution::ExitProtectionBlocked => {
                causes.push("本机 AI 出口保护已暂停或拦截探测（诊断严格遵守且绝不绕过出口保护）。".into());
                suggestions.push("请检查「出口保护」页中的当前模式与路由预测，确保该服务走代理后重试。".into());
            }
            _ => {}
        }
        if server.ssh_reachable && srv_all_healthy {
            causes.push("服务器侧直连该服务官方 HTTPS 端点正常，排除了服务器出口阻断。".into());
        } else if server.ssh_reachable && srv_any_http_responded {
            let eps = describe_endpoints(srv_eps, |e| e.outcome.is_non_outage_http_response());
            causes.push(format!("服务器侧直连观察到：{eps}（无传输层或 5xx 故障）。"));
        }
        (
            DiagnosisVerdict::LocalIssue,
            if server.ssh_reachable && srv_any_healthy {
                DiagnosisConfidence::High
            } else {
                DiagnosisConfidence::Medium
            },
            "本机代理状态、分流路由或出口保护导致流量未经过此自建节点，属于本地配置或路由问题。".into(),
        )
    } else if server.ssh_reachable && loc_verified && has_same_endpoint_node_link_divergence {
        // 5. Server reached a matching official HTTPS endpoint, yet local probe through THIS
        // selected node failed transport on THAT SAME endpoint!
        causes.push("服务器侧直连对应官方 HTTPS 端点有正常 HTTPS 响应，但本机经此自建节点转发探测该端点发生传输/TLS/超时失败。".into());
        if server.resource_pressure {
            causes.push("服务器当前 CPU/内存或负载偏高，可能导致转发拥塞或丢包。".into());
        }
        if server.inbound_protocol_family == "udp" {
            suggestions.push("Hysteria2 基于 UDP/QUIC：请检查本地运营商 UDP QoS/限速、客户端混淆与叶证书指纹及服务器防火墙 UDP 端口。".into());
        } else {
            suggestions.push("Shadowsocks 2022 基于 TCP：请检查客户端到服务器 TCP 链路丢包、加密/PSK 一致性及服务器防火墙 TCP 端口。".into());
        }
        (
            DiagnosisVerdict::NodeLink,
            DiagnosisConfidence::High,
            "服务器出口可达，但本机经此自建节点的转发链路异常，判断为节点链路问题。".into(),
        )
    } else if server.ssh_reachable
        && srv_any_http_responded
        && loc_verified
        && loc_any_confirmed_egress
    {
        // 5b. Verified through THIS selected node, local saw explicit WAF/Geo/429.
        let restricted = describe_endpoints(loc_eps, |e| {
            e.outcome.is_confirmed_egress_restricted()
        });
        causes.push(format!(
            "经此自建节点访问 {restricted} 时触发地区限制、WAF 验证或 429 限流（服务可达，并非宕机）。"
        ));
        if !loc_all_confirmed_egress {
            causes.push("仅部分端点触发限制，不代表全部服务掉线。".into());
        }
        suggestions.push("服务端直连与 sing-box 转发可能走了不同出口（如 IPv6 优先、链式代理或服务端分流规则），请核对 sing-box 出站策略。".into());
        (
            DiagnosisVerdict::ServerEgress,
            DiagnosisConfidence::Medium,
            "经此节点转发后部分或全部端点触发上游访问限制或验证（非服务宕机），请检查节点出站策略与 IP 出口。".into(),
        )
    } else if server.ssh_reachable && srv_all_healthy && loc_verified && loc_all_healthy {
        // 6. Both server-side and verified selected-node local probes succeeded (2xx/3xx or 401)!
        if server.resource_pressure {
            causes.push("各层探测均正常，但检测到服务器资源压力偏高。".into());
            suggestions.push("建议在「服务器监控」观察 CPU/内存与连接趋势，避免高负载引发抖动。".into());
        } else {
            suggestions.push("端到端链路与服务器出口均正常；若客户端仍报错，请检查账号登录态、API Key 或余额配额。".into());
        }
        if let Some(note) = &official.coverage_note {
            causes.push(note.clone());
        }
        (
            DiagnosisVerdict::Healthy,
            DiagnosisConfidence::High,
            "官方状态无异常事件，服务器出口与本机经此自建节点的实际探测均正常可达。".into(),
        )
    } else {
        // 7. Uncertain / partial / untested evidence — never over-claim outage, usability, or local fault!
        if !server.ssh_reachable {
            causes.push("SSH 未能连接服务器，缺少服务器资源状态与服务端直连官方端点证据。".into());
            suggestions.push("请先核对 SSH 绑定主机/端口、known_hosts 与本机密钥/ssh-agent 后重新诊断。".into());
        }
        if srv_any_5xx || loc_any_5xx {
            causes.push("探测收到上游 HTTP 5xx 响应，但官方状态源未确认进行中事件（或状态未知/覆盖不全）。".into());
            if let Some(note) = &official.coverage_note {
                causes.push(note.clone());
            }
            suggestions.push("可能是未通报的上游短暂波动或边缘节点错误，请稍后复测并查看官方状态页。".into());
        }
        if server.ssh_reachable && srv_all_healthy {
            let healthy_eps = describe_endpoints(srv_eps, |e| e.outcome.is_healthy_reachable());
            causes.push(format!(
                "服务器侧直连 {healthy_eps} 均正常响应（2xx/3xx 或 401 需认证），未见服务器出口阻断。"
            ));
        } else if server.ssh_reachable && srv_any_healthy {
            let healthy_eps = describe_endpoints(srv_eps, |e| e.outcome.is_healthy_reachable());
            causes.push(format!("服务器侧直连 {healthy_eps} 正常响应。"));
        }
        if server.ssh_reachable && srv_any_restricted {
            let eps_403 = describe_endpoints(srv_eps, |e| {
                e.outcome == ProbeEndpointOutcome::AccessRestricted
            });
            causes.push(format!(
                "服务器侧访问 {eps_403} 返回普通 HTTP 403（无 WAF/地区限制证据）：可能因未携带凭据/权限不足，也可能受策略限制，原因不确定（非服务宕机，单端点受限不代表全部服务掉线）。"
            ));
            suggestions.push("普通 HTTP 403 在无 WAF/地区证据时无法区分凭据权限或访问策略，请结合带凭据的实际请求确认。".into());
        } else if loc_verified && loc_any_restricted {
            let eps_403 = describe_endpoints(loc_eps, |e| {
                e.outcome == ProbeEndpointOutcome::AccessRestricted
            });
            causes.push(format!(
                "本机经此节点访问 {eps_403} 返回普通 HTTP 403（无 WAF/地区限制证据，凭据/权限或策略原因不确定，非服务宕机）。"
            ));
            suggestions.push("请结合带凭据的实际请求确认 403 是否仅因未认证或权限配置引起。".into());
        }
        if server.ssh_reachable && srv_any_indeterminate_4xx {
            let eps_4xx =
                describe_endpoints(srv_eps, |e| e.outcome.is_probe_indeterminate_4xx());
            causes.push(format!(
                "服务器侧访问 {eps_4xx}：主机已返回 HTTPS 响应（非服务宕机），但不属于认证要求，也不代表该接口已验证可实际使用。"
            ));
            suggestions.push("HTTP 400/404/405 仅反映无凭据探测的请求格式、路径或方法不被该接口直接接受，请以实际客户端业务请求为准。".into());
        } else if loc_verified && loc_any_indeterminate_4xx {
            let eps_4xx =
                describe_endpoints(loc_eps, |e| e.outcome.is_probe_indeterminate_4xx());
            causes.push(format!(
                "本机经此节点访问 {eps_4xx}：主机有响应且非宕机，但不属于认证要求，亦不代表接口已验证可用。"
            ));
            suggestions.push("请结合实际客户端业务请求验证该接口的真实可用性。".into());
        }
        if loc_kernel_not_running {
            causes.push("本机 sing-box 内核未运行，未执行经该自建节点的实际探测（本地未测试，不据此判定为本地故障）。".into());
            suggestions.push("如需验证本机经此自建节点的端到端链路，请先启动当前配置并在策略组选中该节点后重新诊断。".into());
        } else if local_probe.attribution == LocalProbeAttribution::Unverified {
            if loc_any_transport_fail {
                causes.push("本机探测发生传输/TLS/超时失败，但未能从 sing-box 实时连接表核实实际出站链路，暂不断言节点链路故障。".into());
                suggestions.push("请确认内核运行状态、本地代理连通性与策略组选中此节点后复测（无实测链证据时不据此断言节点故障）。".into());
            } else {
                causes.push("未能通过 sing-box 实时连接表证实该服务全部官方端点确实以本节点作为真实出站（含路由规则不确定或连接已提前关闭）。".into());
                suggestions.push("请确认内核运行稳定并在策略组中固定此节点后重试（诊断不会凭延迟或未核实端点推断出口）。".into());
            }
        }
        if srv_all_untested && server.ssh_reachable {
            causes.push("服务端未返回该服务的固定端点探测结果。".into());
        }
        if server.ssh_reachable && srv_any_transport_fail && srv_any_http_responded {
            causes.push("服务端仅部分官方端点有 HTTPS 响应，其余端点发生网络或 TLS 异常。".into());
            suggestions.push("请检查服务器 DNS（特别是 AAAA/IPv6 解析）与对应域名的连通性。".into());
        }
        if loc_verified && loc_any_healthy && !server.ssh_reachable {
            causes.push("本机经此自建节点的探测有响应，但因 SSH 不可达无法交叉核验服务器侧资源与直连状态。".into());
        }
        if causes.is_empty() {
            causes.push("当前收集到的官方状态、服务器侧与本地侧证据不足以做出唯一归因。".into());
        }
        if suggestions.is_empty() {
            suggestions.push("请查看下方逐层证据，确认 SSH 连通与本地所选节点后重新触发联合诊断。".into());
        }

        let summary = if loc_kernel_not_running && server.ssh_reachable && srv_all_healthy {
            "服务器侧直连官方端点正常，但本机内核未运行且未经实测，暂无法确认端到端状态（不判为本地故障）。".into()
        } else if loc_kernel_not_running
            && server.ssh_reachable
            && (srv_any_restricted || srv_any_indeterminate_4xx)
        {
            "服务器侧已收到非宕机 HTTPS 响应，但存在原因不确定的 HTTP 403 或 400/404/405 且本机内核未运行未经实测，暂不强行归因。".into()
        } else if server.ssh_reachable
            && loc_verified
            && !srv_any_5xx
            && !loc_any_5xx
            && !srv_any_transport_fail
            && !loc_any_transport_fail
            && (srv_any_restricted
                || srv_any_indeterminate_4xx
                || loc_any_restricted
                || loc_any_indeterminate_4xx)
        {
            "服务端与本机经此节点均有 HTTPS 响应（非服务宕机），但部分端点返回普通 HTTP 403 或 400/404/405（原因不确定或未证实可实际使用），暂不判为完全正常或故障。".into()
        } else {
            "现有证据不足或存在未核验项，暂不强行归因（请结合逐层证据排查）。".into()
        };
        (DiagnosisVerdict::Uncertain, DiagnosisConfidence::Low, summary)
    };

    LlmJointServiceDiagnosis {
        service_id: service,
        service_name: service.display_name().to_string(),
        verdict,
        confidence,
        summary,
        possible_causes: causes,
        suggestions,
        official: official.clone(),
        server_probe: server_probe.clone(),
        local_probe: local_probe.clone(),
        checked_at,
    }
}

fn host_matches(observed: &str, expected: &str) -> bool {
    observed
        .trim_end_matches('.')
        .eq_ignore_ascii_case(expected)
}

fn ip_matches(observed: &str, expected: IpAddr) -> bool {
    observed.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()) == Some(expected.to_canonical())
}

fn match_connection_chain<'a>(
    rows: &'a [ProbeConnection],
    local_addr: std::net::SocketAddr,
    remote_addr: std::net::SocketAddr,
    host: &str,
    tun: bool,
) -> Option<&'a [String]> {
    let mut matched = rows.iter().filter(|row| {
        let Some(m) = &row.metadata else {
            return false;
        };
        let inbound = m.inbound.split('/').next().unwrap_or("");
        m.network.eq_ignore_ascii_case("tcp")
            && m.destination_port == 443
            && m.source_port == local_addr.port()
            && ip_matches(&m.source_ip, local_addr.ip())
            && if tun {
                inbound.eq_ignore_ascii_case("tun")
                    && match m.host.as_deref() {
                        Some("") | None => m
                            .destination_ip
                            .as_deref()
                            .is_some_and(|ip| ip_matches(ip, remote_addr.ip())),
                        Some(h) => host_matches(h, host),
                    }
            } else {
                inbound.eq_ignore_ascii_case("mixed")
                    && m.host.as_deref().is_some_and(|h| host_matches(h, host))
            }
    });
    let chain = matched.next()?.chains.as_deref()?;
    (matched.next().is_none() && !chain.is_empty()).then_some(chain)
}

fn classify_reqwest_error(err: &reqwest::Error) -> &'static str {
    use std::error::Error;
    let mut source = err.source();
    while let Some(cause) = source {
        let msg = cause.to_string().to_ascii_lowercase();
        if ["certificate", "tls", "ssl"].iter().any(|s| msg.contains(s)) {
            return "tls_error";
        }
        if ["dns error", "lookup address", "name resolution"]
            .iter()
            .any(|s| msg.contains(s))
        {
            return "dns_error";
        }
        source = cause.source();
    }
    if err.is_timeout() {
        "timeout"
    } else {
        "connect_error"
    }
}

fn build_local_routed_client(port: u16, interface: Option<&str>) -> Option<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(6))
        .pool_idle_timeout(Duration::from_secs(6))
        .user_agent("NodalRoute-Diag/1.0");
    if let Some(iface) = interface {
        #[cfg(target_os = "macos")]
        {
            builder = builder.interface(iface);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = iface;
            return None;
        }
    } else {
        builder = builder.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).ok()?);
    }
    builder.build().ok()
}

pub struct LiveLocalProbeOutcome {
    pub observation: EndpointProbeObservation,
    /// Exact chain observed in sing-box `/connections` for this probe's socket tuple (if captured),
    /// ordered `[entry_group, ..., real_final_outbound]`.
    pub observed_chain: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedEndpointRoute {
    /// Per-host rule simulation + live selector `now_map` explicitly resolve this endpoint's
    /// real concrete outbound to `node_tag` (NOT merely a same-name group or detour/transit hop).
    TargetNode { chain: Vec<String> },
    /// Per-host rule simulation + live selector `now_map` explicitly resolve this endpoint to
    /// another concrete outbound (including `direct`, another proxy, or a chained landing node
    /// whose `detour` happens to pass through `node_tag`).
    OtherOutbound { chain: Vec<String> },
    /// Blocked by AI Exit Protection or a `reject`/`block` rule.
    ExitProtectionBlocked,
    /// Route cannot be deterministically resolved (runtime-only rule, missing selector state in
    /// `now_map`, unknown outbound tag, or cycle). Never probed.
    Unknown,
}

pub struct LocalSnapshotContext<'a> {
    pub node_tag: &'a str,
    pub routing_mode: &'a str,
    pub via_tun: bool,
    pub exit_protection_mode: &'a str,
    pub exit_protection_path: Option<String>,
    pub checked_at: DateTime<Utc>,
}

/// Verifies that the active running sing-box JSON contains `node_tag` as a unique concrete
/// outbound matching the currently bound real endpoint (protocol, normalized server, server_port).
/// Never relies on `node_tag` string equality alone.
pub fn running_config_matches_endpoint(
    running_doc: &Value,
    node_tag: &str,
    bound_endpoint: &SelfHostedEndpoint,
) -> bool {
    let Some(obs) = running_doc["outbounds"].as_array() else {
        return false;
    };
    let mut matched = obs
        .iter()
        .filter(|o| o["tag"].as_str() == Some(node_tag));
    let Some(ob) = matched.next() else {
        return false;
    };
    if matched.next().is_some() {
        return false;
    }
    let Some(ty) = ob["type"].as_str() else {
        return false;
    };
    if matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest") {
        return false;
    }
    let Some(server) = ob["server"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Some(port) = ob["server_port"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&p| p > 0)
    else {
        return false;
    };
    let sni = ob["tls"]["server_name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let running_ep = SelfHostedEndpoint::new(
        SelfHostedProtocol::from_outbound_type(ty),
        server,
        port,
        sni,
    );
    running_ep.matches_endpoint(bound_endpoint)
}

fn resolve_outbound_entry(
    entry: &str,
    outbound_types: &HashMap<&str, &str>,
    now_map: &HashMap<String, String>,
    node_tag: &str,
) -> PlannedEndpointRoute {
    if entry.is_empty() || entry == "unknown" {
        return PlannedEndpointRoute::Unknown;
    }
    if entry == "action:reject" || entry == "action:reject-drop" {
        return PlannedEndpointRoute::ExitProtectionBlocked;
    }
    if entry.starts_with("action:") {
        return PlannedEndpointRoute::Unknown;
    }

    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = entry.to_string();
    loop {
        if !seen.insert(cur.clone()) {
            return PlannedEndpointRoute::Unknown;
        }
        match outbound_types.get(cur.as_str()).copied() {
            None => return PlannedEndpointRoute::Unknown,
            Some("selector" | "urltest") => {
                chain.push(cur.clone());
                if let Some(next) = now_map.get(&cur).filter(|s| !s.is_empty()) {
                    cur = next.clone();
                } else {
                    return PlannedEndpointRoute::Unknown;
                }
            }
            Some("block") => return PlannedEndpointRoute::ExitProtectionBlocked,
            Some("dns") => return PlannedEndpointRoute::Unknown,
            Some(_) => {
                chain.push(cur.clone());
                if cur == node_tag {
                    return PlannedEndpointRoute::TargetNode { chain };
                }
                return PlannedEndpointRoute::OtherOutbound { chain };
            }
        }
    }
}

fn json_str_values(v: &Value) -> Vec<&str> {
    if let Some(s) = v.as_str() {
        vec![s]
    } else if let Some(arr) = v.as_array() {
        arr.iter().filter_map(Value::as_str).collect()
    } else {
        Vec::new()
    }
}

fn ipv4_cidr_within(addr: Ipv4Addr, prefix: u32, block: Ipv4Addr, block_prefix: u32) -> bool {
    if !(block_prefix..=32).contains(&prefix) {
        return false;
    }
    let mask = if block_prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - block_prefix)
    };
    (u32::from(addr) & mask) == (u32::from(block) & mask)
}

fn ipv6_cidr_within(addr: Ipv6Addr, prefix: u32, block: Ipv6Addr, block_prefix: u32) -> bool {
    if !(block_prefix..=128).contains(&prefix) {
        return false;
    }
    let mask = if block_prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - block_prefix)
    };
    (u128::from(addr) & mask) == (u128::from(block) & mask)
}

/// Returns true ONLY when `cidr` falls strictly inside local/private/CGNAT ranges
/// that public official LLM HTTPS endpoints do not use (e.g. RFC1918, loopback, link-local,
/// ULA, Tailscale CGNAT `100.64.0.0/10` / `fd7a:115c:a1e0::/48`).
fn is_strictly_private_cidr(cidr: &str) -> bool {
    let (ip_str, prefix_opt) = match cidr.trim().split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (cidr.trim(), None),
    };
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let prefix = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 32 => v,
                    _ => return false,
                },
                None => 32,
            };
            ipv4_cidr_within(v4, prefix, Ipv4Addr::new(0, 0, 0, 0), 8)
                || ipv4_cidr_within(v4, prefix, Ipv4Addr::new(10, 0, 0, 0), 8)
                || ipv4_cidr_within(v4, prefix, Ipv4Addr::new(100, 64, 0, 0), 10)
                || ipv4_cidr_within(v4, prefix, Ipv4Addr::new(127, 0, 0, 0), 8)
                || ipv4_cidr_within(v4, prefix, Ipv4Addr::new(169, 254, 0, 0), 16)
                || ipv4_cidr_within(v4, prefix, Ipv4Addr::new(172, 16, 0, 0), 12)
                || ipv4_cidr_within(v4, prefix, Ipv4Addr::new(192, 168, 0, 0), 16)
        }
        IpAddr::V6(v6) => {
            let prefix = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 128 => v,
                    _ => return false,
                },
                None => 128,
            };
            ipv6_cidr_within(v6, prefix, Ipv6Addr::UNSPECIFIED, 128)
                || ipv6_cidr_within(v6, prefix, Ipv6Addr::LOCALHOST, 128)
                || ipv6_cidr_within(v6, prefix, Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)
                || ipv6_cidr_within(v6, prefix, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10)
        }
    }
}

fn rule_allows_https_443(
    map: &serde_json::Map<String, Value>,
    routing_mode: RoutingMode,
) -> bool {
    if let Some(v) = map.get("clash_mode") {
        let mode_name = match routing_mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        };
        if !v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(mode_name)) {
            return false;
        }
    }
    if let Some(v) = map.get("network")
        && !json_str_values(v).iter().any(|n| n.eq_ignore_ascii_case("tcp"))
    {
        return false;
    }
    if let Some(v) = map.get("protocol") {
        let protos = json_str_values(v);
        if !protos.is_empty() && protos.iter().all(|p| p.eq_ignore_ascii_case("dns")) {
            return false;
        }
    }
    let port = map.get("port");
    let range = map.get("port_range");
    if port.is_some() || range.is_some() {
        let port_hit = port.is_some_and(|v| {
            v.as_u64() == Some(443)
                || v.as_array()
                    .is_some_and(|a| a.iter().any(|x| x.as_u64() == Some(443)))
        });
        let range_hit = range.is_some_and(|v| {
            json_str_values(v).iter().any(|r| match r.split_once(':') {
                Some((a, b)) => {
                    let lo = if a.is_empty() {
                        0u16
                    } else {
                        a.parse::<u16>().unwrap_or(u16::MAX)
                    };
                    let hi = if b.is_empty() {
                        u16::MAX
                    } else {
                        b.parse::<u16>().unwrap_or(0)
                    };
                    (lo..=hi).contains(&443)
                }
                None => r.parse::<u16>().ok() == Some(443),
            })
        });
        if !port_hit && !range_hit {
            return false;
        }
    }
    true
}

/// Conservatively checks whether a rule contains a runtime-IP matcher (`ip_cidr` covering
/// non-private IPs, or an inverted IP rule) that `rule_lab::predictor` evaluates as false when
/// tracing a domain name without `target_ip`, yet could match a public official HTTPS endpoint
/// at runtime after DNS resolution.
fn rule_has_public_runtime_ip_match(rule: &Value, routing_mode: RoutingMode) -> bool {
    if singbox_compiler::is_global_lan_rule(rule)
        || singbox_compiler::is_global_lan_predicate(rule)
        || singbox_compiler::is_stale_fakeip_guard(rule)
    {
        return false;
    }
    let Some(map) = rule.as_object() else {
        return false;
    };
    if map.get("type").and_then(Value::as_str) == Some("logical") {
        let Some(sub_rules) = map.get("rules").and_then(Value::as_array) else {
            return false;
        };
        if sub_rules.is_empty() {
            return false;
        }
        let inverted = map.get("invert").and_then(Value::as_bool) == Some(true);
        if inverted {
            return sub_rules.iter().any(|sub| {
                sub.as_object().is_some_and(|m| {
                    m.get("ip_cidr").is_some()
                        || m.get("ip_is_private").and_then(Value::as_bool) == Some(true)
                }) || rule_has_public_runtime_ip_match(sub, routing_mode)
            });
        }
        return match map.get("mode").and_then(Value::as_str) {
            Some("or") => sub_rules
                .iter()
                .any(|sub| rule_has_public_runtime_ip_match(sub, routing_mode)),
            Some("and") => {
                let all_possible = sub_rules.iter().all(|sub| {
                    sub.as_object()
                        .is_some_and(|m| rule_allows_https_443(m, routing_mode))
                });
                all_possible
                    && sub_rules
                        .iter()
                        .any(|sub| rule_has_public_runtime_ip_match(sub, routing_mode))
            }
            _ => false,
        };
    }

    let inverted = map.get("invert").and_then(Value::as_bool) == Some(true);
    // An inverted rule with `ip_cidr` / `ip_is_private` matches when its inner conjunction is false
    // (including when non-443 port/network fields differ), so check inverted IP rules BEFORE
    // short-circuiting on `rule_allows_https_443`.
    if inverted {
        if map.get("ip_is_private").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        if map
            .get("ip_cidr")
            .is_some_and(|v| !json_str_values(v).is_empty())
        {
            return true;
        }
    }

    if !rule_allows_https_443(map, routing_mode) {
        return false;
    }

    if let Some(ip_cidr) = map.get("ip_cidr") {
        let cidrs = json_str_values(ip_cidr);
        if cidrs.is_empty() {
            return false;
        }
        return cidrs.iter().any(|c| !is_strictly_private_cidr(c));
    }
    false
}

fn route_outcome_matches(a: &PlannedEndpointRoute, b: &PlannedEndpointRoute) -> bool {
    match (a, b) {
        (PlannedEndpointRoute::TargetNode { .. }, PlannedEndpointRoute::TargetNode { .. }) => true,
        (
            PlannedEndpointRoute::ExitProtectionBlocked,
            PlannedEndpointRoute::ExitProtectionBlocked,
        ) => true,
        (
            PlannedEndpointRoute::OtherOutbound { chain: ca },
            PlannedEndpointRoute::OtherOutbound { chain: cb },
        ) => ca.last().is_some() && ca.last() == cb.last(),
        _ => false,
    }
}

fn preceding_runtime_ip_may_change_route(
    running_doc: &Value,
    matched_route_rule: Option<&str>,
    routing_mode: RoutingMode,
    outbound_types: &HashMap<&str, &str>,
    now_map: &HashMap<String, String>,
    node_tag: &str,
    resolved: &PlannedEndpointRoute,
) -> bool {
    let Some(rules) = running_doc
        .pointer("/route/rules")
        .and_then(Value::as_array)
    else {
        return false;
    };
    let limit = match matched_route_rule {
        Some(matched_str) => serde_json::from_str::<Value>(matched_str)
            .ok()
            .and_then(|matched| rules.iter().position(|r| r == &matched))
            .unwrap_or(rules.len()),
        None => rules.len(),
    };
    for rule in &rules[..limit] {
        let action = rule.get("action").and_then(Value::as_str);
        let outbound = rule.get("outbound").and_then(Value::as_str);
        if matches!(action, Some("sniff" | "resolve")) && outbound.is_none() {
            continue;
        }
        if !rule_has_public_runtime_ip_match(rule, routing_mode) {
            continue;
        }
        let rule_entry = if let Some(ob) = outbound
            && matches!(action, None | Some("route"))
        {
            Some(ob.to_string())
        } else {
            action.map(|act| format!("action:{act}"))
        };
        let rule_route = rule_entry.as_deref().map_or(
            PlannedEndpointRoute::Unknown,
            |e| resolve_outbound_entry(e, outbound_types, now_map, node_tag),
        );
        if !route_outcome_matches(resolved, &rule_route) {
            return true;
        }
    }
    false
}

/// Simulates EACH of the 8 fixed official HTTPS endpoints independently by its own `host`
/// against the running sing-box config and live selector `now_map`.
/// - Follows ONLY selector/urltest groups via `now_map` (never `detour` transit hops).
/// - Returns `TargetNode` ONLY when the real final concrete outbound equals `node_tag`.
/// - Conservatively yields `Unknown` when a preceding runtime-IP rule (`ip_cidr` covering
///   non-private IPs or inverted IP matcher) could change this endpoint's route at runtime,
///   while preserving earlier matched domain rules and standard private/LAN bypass rules.
/// - Any unknown/runtime-dependent rule, missing group state, or cycle yields `Unknown` (never probed).
pub fn plan_endpoint_routes(
    running_doc: &Value,
    routing_mode: RoutingMode,
    now_map: &HashMap<String, String>,
    node_tag: &str,
    blocked_services: &[LlmServiceId],
) -> HashMap<&'static str, PlannedEndpointRoute> {
    let outbound_types: HashMap<&str, &str> = running_doc["outbounds"]
        .as_array()
        .map(|obs| {
            obs.iter()
                .filter_map(|o| Some((o["tag"].as_str()?, o["type"].as_str()?)))
                .collect()
        })
        .unwrap_or_default();

    let predict = singbox_compiler::rule_lab::predictor(running_doc);
    let mut plan = HashMap::with_capacity(FIXED_LLM_ENDPOINTS.len());

    for def in FIXED_LLM_ENDPOINTS {
        if blocked_services.contains(&def.service) {
            plan.insert(def.endpoint_id, PlannedEndpointRoute::ExitProtectionBlocked);
            continue;
        }
        let trace = predict(
            &RuleLabInput {
                target: def.host.to_string(),
                port: Some(443),
                network: "tcp".into(),
                process_name: None,
            },
            routing_mode,
        );
        let resolved =
            resolve_outbound_entry(&trace.final_outbound, &outbound_types, now_map, node_tag);
        let final_route = if resolved != PlannedEndpointRoute::Unknown
            && preceding_runtime_ip_may_change_route(
                running_doc,
                trace.matched_route_rule.as_deref(),
                routing_mode,
                &outbound_types,
                now_map,
                node_tag,
                &resolved,
            ) {
            PlannedEndpointRoute::Unknown
        } else {
            resolved
        };
        plan.insert(def.endpoint_id, final_route);
    }

    plan
}

fn untested_one(def: &FixedLlmEndpoint, checked_at: DateTime<Utc>) -> EndpointProbeObservation {
    EndpointProbeObservation {
        endpoint_id: def.endpoint_id.to_string(),
        label: def.label.to_string(),
        host: def.host.to_string(),
        is_api: def.is_api,
        reachable: false,
        http_status: None,
        latency_ms: None,
        outcome: ProbeEndpointOutcome::Untested,
        error_kind: None,
        checked_at,
    }
}

/// Assembles a strictly attributed `LocalServiceProbeSnapshot` from per-endpoint plans and
/// live `/connections`-checked probe results:
/// - `SelectedNodeVerified` requires EVERY endpoint of the service to resolve to `node_tag` AND
///   have live `/connections` proof whose real final outbound (`observed_chain.last()`) is `node_tag`.
/// - Split Web/API routing or a chain ending at another outbound (even if `node_tag` appears as an
///   earlier transit/group hop) is NEVER attributed to `node_tag` -> `RoutedToOtherOutbound`.
/// - Transport failures without live `/connections` proof remain `Unverified` (never `SelectedNodeVerified`).
pub fn assemble_local_service_snapshot(
    service: LlmServiceId,
    planned: &HashMap<&'static str, PlannedEndpointRoute>,
    live_results: &HashMap<&'static str, LiveLocalProbeOutcome>,
    ctx: &LocalSnapshotContext<'_>,
) -> LocalServiceProbeSnapshot {
    let mut endpoints = Vec::new();
    let mut verified_count = 0usize;
    let mut verified_chain: Option<Vec<String>> = None;
    let mut other_chains: Vec<Vec<String>> = Vec::new();
    let mut any_other_outbound = false;
    let mut any_exit_blocked = false;
    let mut any_unknown_plan = false;
    let mut any_unverified_transport_fail = false;
    let mut any_unverified_http = false;
    let mut any_unverified_missing = false;

    for def in endpoints_for(service) {
        let route = planned
            .get(def.endpoint_id)
            .unwrap_or(&PlannedEndpointRoute::Unknown);
        match route {
            PlannedEndpointRoute::ExitProtectionBlocked => {
                any_exit_blocked = true;
                endpoints.push(untested_one(def, ctx.checked_at));
            }
            PlannedEndpointRoute::OtherOutbound { chain } => {
                any_other_outbound = true;
                other_chains.push(chain.clone());
                endpoints.push(untested_one(def, ctx.checked_at));
            }
            PlannedEndpointRoute::Unknown => {
                any_unknown_plan = true;
                endpoints.push(untested_one(def, ctx.checked_at));
            }
            PlannedEndpointRoute::TargetNode { .. } => {
                if let Some(res) = live_results.get(def.endpoint_id) {
                    if let Some(chain) = &res.observed_chain {
                        if chain.last().map(String::as_str) == Some(ctx.node_tag) {
                            verified_count += 1;
                            if verified_chain.is_none() {
                                verified_chain = Some(chain.clone());
                            }
                            endpoints.push(res.observation.clone());
                        } else {
                            // Live `/connections` proved the real final outbound was NOT `node_tag`
                            // (even if `node_tag` appeared earlier as a transit/group name).
                            any_other_outbound = true;
                            other_chains.push(chain.clone());
                            endpoints.push(untested_one(def, ctx.checked_at));
                        }
                    } else if res.observation.outcome.is_transport_failure() {
                        // Transport failed without `/connections` chain proof: keep as Unverified
                        // so diagnostics never falsely assert a verified node-link fault.
                        any_unverified_transport_fail = true;
                        endpoints.push(res.observation.clone());
                    } else {
                        any_unverified_http = true;
                        endpoints.push(untested_one(def, ctx.checked_at));
                    }
                } else {
                    any_unverified_missing = true;
                    endpoints.push(untested_one(def, ctx.checked_at));
                }
            }
        }
    }

    let total_eps = endpoints.len();
    let (attribution, observed_chain, note) = if verified_count == total_eps && total_eps > 0 {
        (
            LocalProbeAttribution::SelectedNodeVerified,
            verified_chain.unwrap_or_default(),
            None,
        )
    } else if any_other_outbound {
        let note = if verified_count > 0 {
            "该服务的网页与 API 端点分流不一致：部分端点经由其他出站，未将其归因给本节点，也未将整个服务判为已核实。"
        } else {
            "分流/策略组或实测连接链显示该服务的真实出站为其他节点，未将其他节点结果归给本节点。"
        };
        (
            LocalProbeAttribution::RoutedToOtherOutbound,
            other_chains.into_iter().next().unwrap_or_default(),
            Some(note.to_string()),
        )
    } else if any_exit_blocked
        && verified_count == 0
        && !any_unknown_plan
        && !any_unverified_transport_fail
        && !any_unverified_http
        && !any_unverified_missing
    {
        (
            LocalProbeAttribution::ExitProtectionBlocked,
            Vec::new(),
            Some("该服务被本机出口保护或拒绝规则拦截，诊断已跳过本地探测。".to_string()),
        )
    } else {
        let note = if any_unverified_transport_fail {
            "本地探测发生传输失败，但未能从 sing-box 实时连接表证实实际出站链，已保留为未证实（不据此断言节点故障）。"
        } else if any_unknown_plan && verified_count > 0 {
            "该服务仅部分端点可确定路由至本节点，其余端点路由规则不确定已跳过请求，整体保留为未证实。"
        } else if any_unknown_plan {
            "本机分流规则或策略组当前选择无法唯一确定该服务出站，已跳过本地探测（未知不放行）。"
        } else if any_exit_blocked {
            "该服务部分端点被出口保护或拒绝规则拦截，未能完整核实。"
        } else {
            "未能通过 sing-box 实时连接表证实该服务全部端点确实以本节点作为真实出站，已保留为未证实。"
        };
        (
            LocalProbeAttribution::Unverified,
            verified_chain.unwrap_or_default(),
            Some(note.to_string()),
        )
    };

    LocalServiceProbeSnapshot {
        attribution,
        expected_node_tag: ctx.node_tag.to_string(),
        observed_chain,
        routing_mode: ctx.routing_mode.to_string(),
        via_tun: ctx.via_tun,
        exit_protection_mode: ctx.exit_protection_mode.to_string(),
        exit_protection_path: ctx.exit_protection_path.clone(),
        endpoints,
        note,
        checked_at: ctx.checked_at,
    }
}

/// Probes ONLY the explicitly pre-verified `eligible_endpoint_ids` through the running local
/// proxy/TUN and captures live sing-box `/connections` chain proof for each socket before closing.
/// Never falls back to direct, never probes unknown/other-outbound/exit-protected endpoints,
/// and never switches any proxy selector.
pub async fn probe_local_endpoints_live(
    controller: &ClashApiClient,
    port: u16,
    interface: Option<&str>,
    eligible_endpoint_ids: &[&'static str],
    checked_at: DateTime<Utc>,
) -> HashMap<&'static str, LiveLocalProbeOutcome> {
    if eligible_endpoint_ids.is_empty() {
        return HashMap::new();
    }
    let Some(client) = build_local_routed_client(port, interface) else {
        return HashMap::new();
    };
    let tun = interface.is_some();

    let futs = FIXED_LLM_ENDPOINTS
        .iter()
        .filter(|def| eligible_endpoint_ids.contains(&def.endpoint_id))
        .map(|def| {
        let client = client.clone();
        async move {
            let start = Instant::now();
            let req = if def.is_api {
                client.get(def.url)
            } else {
                client.head(def.url)
            };
            match req.send().await {
                Ok(mut resp) => {
                    let latency_ms = start.elapsed().as_millis() as u64;
                    let status_code = resp.status().as_u16();
                    let cf_mit = resp
                        .headers()
                        .get("cf-mitigated")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| clean_short(s, 32))
                        .filter(|s| !s.is_empty());

                    // Query `/connections` BEFORE reading body so short-lived sockets stay visible.
                    let observed_chain = if let Some(info) = resp.extensions().get::<HttpInfo>() {
                        let ports = [info.local_addr().port()];
                        timeout(
                            Duration::from_secs(2),
                            controller.probe_connections_for(&ports),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .and_then(|rows| {
                            match_connection_chain(
                                &rows,
                                info.local_addr(),
                                info.remote_addr(),
                                def.host,
                                tun,
                            )
                            .map(|c| c.iter().rev().cloned().collect::<Vec<_>>())
                        })
                    } else {
                        None
                    };

                    // Read at most 2 KiB ONLY on 400/403 without cf-mitigated to check geo markers,
                    // then immediately discard body (never persisted or returned).
                    // HTTP HEAD returns no body, so fall back to a bounded GET on 400/403 for web
                    // endpoints when already verified through this node.
                    let mut geo_blocked = false;
                    if matches!(status_code, 400 | 403) && cf_mit.is_none() {
                        let mut buf = Vec::new();
                        if def.is_api {
                            while let Ok(Some(chunk)) = resp.chunk().await {
                                let rem = 2048usize.saturating_sub(buf.len());
                                if rem == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                                if buf.len() >= 2048 {
                                    break;
                                }
                            }
                        } else if observed_chain.is_some()
                            && let Ok(mut get_resp) = client.get(def.url).send().await
                        {
                            while let Ok(Some(chunk)) = get_resp.chunk().await {
                                let rem = 2048usize.saturating_sub(buf.len());
                                if rem == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                                if buf.len() >= 2048 {
                                    break;
                                }
                            }
                        }
                        let lower = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                        geo_blocked = GEO_MARKERS.iter().any(|m| lower.contains(m));
                    }

                    let outcome = classify_http_outcome(
                        def.is_api,
                        status_code,
                        cf_mit.as_deref(),
                        geo_blocked,
                    );
                    (
                        def.endpoint_id,
                        LiveLocalProbeOutcome {
                            observation: EndpointProbeObservation {
                                endpoint_id: def.endpoint_id.to_string(),
                                label: def.label.to_string(),
                                host: def.host.to_string(),
                                is_api: def.is_api,
                                reachable: true,
                                http_status: Some(status_code),
                                latency_ms: Some(latency_ms),
                                outcome,
                                error_kind: None,
                                checked_at,
                            },
                            observed_chain,
                        },
                    )
                }
                Err(err) => {
                    let kind = classify_reqwest_error(&err);
                    (
                        def.endpoint_id,
                        LiveLocalProbeOutcome {
                            observation: EndpointProbeObservation {
                                endpoint_id: def.endpoint_id.to_string(),
                                label: def.label.to_string(),
                                host: def.host.to_string(),
                                is_api: def.is_api,
                                reachable: false,
                                http_status: None,
                                latency_ms: None,
                                outcome: classify_error_kind(Some(kind)),
                                error_kind: Some(kind.to_string()),
                                checked_at,
                            },
                            observed_chain: None,
                        },
                    )
                }
            }
        }
    });

    join_all(futs).await.into_iter().collect()
}
