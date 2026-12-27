pub(crate) mod timing;

use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use core_model::{
    AddressFamily, AiEndpointProbe, AiReadinessReport, AiServiceReadiness, CheckStatus,
    EnvConsistencyCheck, EvidenceItem, ExternalServiceStatus, IpGeoSummary, ObservationTarget,
    ObservationTargetKind, PolicyEndpointDef, RouteResult, ScoreBreakdown, ScoringPolicy,
    ScoringProfileMode, ServiceExitTrace, SourceOutcome, TraceFailure,
};
use futures_util::future::join_all;
use tokio::sync::Semaphore;

use crate::{
    INTEL_MAX_BODY_BYTES, build_strict_https_client, checked_public_geo_ip,
    detect_hosting_by_asn_or_org, detect_hosting_ptr, detect_local_locale, detect_local_timezone,
    evidence::{
        ABUSEIPDB_WINDOW_DAYS, DEFAULT_TTL_SECS, DnsblSignal, EvidenceMergeInput, IpApiIsSignal,
        ProxyCheckSignal, ServiceEndpointsSignal, SourceObservation, TraceSignal,
        merge_exit_evidence,
    },
    fetch_ip_geo_detailed, fetch_verified_https_json_detailed,
    intel::{check_all_dnsbl, doh_lookup_ptr_detailed},
    is_bogon_ip, is_public_routable_ip, probe_dual_stack_exit,
    scoring::{NetworkScoreInput, ScoringEngine, ServiceScoreInput},
};

/// Safety and privacy controls for AI readiness probes.
/// Defaults fail closed: bypass-direct comparison and heavy deep intel (ProxyCheck + 13-source DNSBL)
/// are off in fast readiness mode unless explicitly enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiProbeControl {
    pub allow_direct_comparison: bool,
    pub external_intel_enabled: bool,
    pub deep_intel_enabled: bool,
}

impl Default for AiProbeControl {
    fn default() -> Self {
        Self {
            allow_direct_comparison: false,
            external_intel_enabled: true,
            deep_intel_enabled: false,
        }
    }
}

/// Optional user-supplied (BYOK) commercial threat-intel API keys loaded from macOS Keychain.
#[derive(Debug, Default, Clone)]
pub struct ThreatIntelKeys {
    pub ipapi_is_key: Option<String>,
    pub abuseipdb_key: Option<String>,
}

mod status;
pub use status::{probe_service_statuses, probe_status_board, service_status_url};
use status::fetch_single_status;

#[derive(Clone)]
struct CfTraceInfo {
    connection: Option<timing::Connection>,
    ip: String,
    loc: Option<String>,
    colo: Option<String>,
    latency_ms: u64,
    jitter_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct ProxyCheckInfo {
    risk_score: Option<u8>,
    ip_type: Option<String>,
    is_proxy: Option<bool>,
    subnet_devices: Option<u64>,
    organisation: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct IpApiIsInfo {
    is_datacenter: Option<bool>,
    is_vpn: Option<bool>,
    is_proxy: Option<bool>,
    is_tor: Option<bool>,
    is_abuser: Option<bool>,
    asn_type: Option<String>,
}

#[derive(Debug, Clone)]
struct IpThreatBundle {
    ptr: Option<String>,
    ptr_outcome: SourceOutcome,
    ptr_reason: Option<String>,
    dnsbl_hits: usize,
    /// Sources that returned an answer (not timed out or refused).
    dnsbl_total: usize,
    /// Sources queried. Zero means DNSBL does not apply (IPv6 or no IP).
    dnsbl_queried: usize,
    dnsbl_outcome: SourceOutcome,
    dnsbl_reason: Option<String>,
    dnsbl_tor_answered: bool,
    dnsbl_tor_hit: bool,
    tor_exit: bool,
    proxycheck: Option<ProxyCheckInfo>,
    proxycheck_outcome: SourceOutcome,
    proxycheck_reason: Option<String>,
    ipapi_is: Option<IpApiIsInfo>,
    ipapi_outcome: SourceOutcome,
    ipapi_reason: Option<String>,
    abuseipdb_confidence: Option<u8>,
    abuseipdb_outcome: SourceOutcome,
    abuseipdb_reason: Option<String>,
}

impl Default for IpThreatBundle {
    fn default() -> Self {
        Self {
            ptr: None,
            ptr_outcome: SourceOutcome::Disabled,
            ptr_reason: None,
            dnsbl_hits: 0,
            dnsbl_total: 0,
            dnsbl_queried: 0,
            dnsbl_outcome: SourceOutcome::Disabled,
            dnsbl_reason: None,
            dnsbl_tor_answered: false,
            dnsbl_tor_hit: false,
            tor_exit: false,
            proxycheck: None,
            proxycheck_outcome: SourceOutcome::Disabled,
            proxycheck_reason: None,
            ipapi_is: None,
            ipapi_outcome: SourceOutcome::Disabled,
            ipapi_reason: None,
            abuseipdb_confidence: None,
            abuseipdb_outcome: SourceOutcome::Disabled,
            abuseipdb_reason: None,
        }
    }
}

struct ServiceTrace {
    source: ServiceExitTrace,
    sample: Option<CfTraceInfo>,
}

impl ServiceTrace {
    fn new(host: &str, result: Result<CfTraceInfo, TraceFailure>) -> Self {
        Self {
            source: ServiceExitTrace {
                host: host.into(),
                checked_at: Utc::now().to_rfc3339(),
                country_code: result.as_ref().ok().and_then(|t| t.loc.clone()),
                address_family: result
                    .as_ref()
                    .ok()
                    .map(|t| AddressFamily::from_ip_str(&t.ip)),
                error: result.as_ref().err().copied(),
            },
            sample: result.ok(),
        }
    }
}

/// ISO 3166-1 alpha-3 and alpha-2 lookup tables cached once from ICU's list.
struct CountryTables {
    alpha3_to_2: HashMap<&'static str, &'static str>,
    alpha2: HashMap<&'static str, &'static str>,
}

fn country_tables() -> &'static CountryTables {
    static TABLES: std::sync::OnceLock<CountryTables> = std::sync::OnceLock::new();
    TABLES.get_or_init(|| {
        let mut alpha3_to_2 = HashMap::with_capacity(260);
        let mut alpha2 = HashMap::with_capacity(260);
        for (three, two) in include_str!("iso3166.txt")
            .split_ascii_whitespace()
            .filter_map(|pair| pair.split_once(':'))
        {
            alpha3_to_2.insert(three, two);
            alpha2.insert(two, two);
        }
        CountryTables {
            alpha3_to_2,
            alpha2,
        }
    })
}

pub fn country_from_alpha3(code: &str) -> Option<String> {
    country_tables()
        .alpha3_to_2
        .get(code)
        .map(|two| (*two).to_owned())
}

fn region(code: &str) -> Option<String> {
    if code.len() != 2 || !code.is_ascii() {
        return None;
    }
    let upper = [
        code.as_bytes()[0].to_ascii_uppercase(),
        code.as_bytes()[1].to_ascii_uppercase(),
    ];
    let key = std::str::from_utf8(&upper).ok()?;
    country_tables()
        .alpha2
        .get(key)
        .map(|two| (*two).to_owned())
}

/// Never accept partial content or a challenge page as region evidence.
pub fn complete_probe_response(response: &reqwest::Response) -> bool {
    response.status() == reqwest::StatusCode::OK
        && !response.headers().contains_key("cf-mitigated")
        && !response.headers().contains_key(reqwest::header::CONTENT_RANGE)
}

/// The overview may display the region of this request without retaining its IP.
/// Apply the same host, public address and uniqueness checks as service readiness.
pub fn trace_country(host: &str, bytes: &[u8]) -> Option<String> {
    parse_trace(std::str::from_utf8(bytes).ok()?, host, 0).ok()?.loc
}

fn parse_trace(body: &str, host: &str, latency_ms: u64) -> Result<CfTraceInfo, TraceFailure> {
    // Parse the four fields once, reject ambiguous or mismatched echoes.
    let mut map = HashMap::new();
    for (key, value) in body.lines().filter_map(|line| line.split_once('=')) {
        let key = key.trim();
        if matches!(key, "ip" | "h" | "loc" | "colo") && map.insert(key, value.trim()).is_some() {
            return Err(TraceFailure::InvalidResponse);
        }
    }
    if map.get("h").is_some_and(|h| !h.eq_ignore_ascii_case(host)) {
        return Err(TraceFailure::InvalidResponse);
    }
    let ip = map
        .get("ip")
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|addr| addr.to_canonical())
        .filter(|addr| {
            !is_bogon_ip(*addr)
                && match addr {
                    IpAddr::V4(v4) => {
                        let [a, b, c, d] = v4.octets();
                        !matches!(a, 0 | 240..=255)
                            && ([a, b, c] != [192, 0, 0] || matches!(d, 9 | 10))
                    }
                    IpAddr::V6(v6) => {
                        let [a, b, c, ..] = v6.segments();
                        a & 0xe000 == 0x2000
                            && [a, b, c] != [0x2001, 2, 0] // benchmarking
                            && !(a == 0x3fff && b < 0x1000) // documentation
                    }
                }
        })
        .ok_or(TraceFailure::InvalidResponse)?;
    let code = |key: &str, size| {
        map.get(key)
            .filter(|s| s.len() == size && s.bytes().all(|c| c.is_ascii_alphabetic()))
            .map(|s| s.to_ascii_uppercase())
    };
    Ok(CfTraceInfo {
        connection: None,
        ip: ip.to_string(),
        loc: map.get("loc").and_then(|s| region(s)),
        colo: code("colo", 3),
        latency_ms,
        jitter_ms: None,
    })
}

// A challenge or an HTTP refusal is a completed exchange, not a dropped
// packet. Do not send a second request into that refusal after 150 ms.
async fn trace_attempt(
    client: &reqwest::Client,
    url: &str,
) -> Result<CfTraceInfo, (TraceFailure, bool)> {
    use TraceFailure::{InvalidResponse, Timeout, Unavailable};
    let start = Instant::now();
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| (if e.is_timeout() { Timeout } else { Unavailable }, true))?;
    if !complete_probe_response(&resp) || resp.url().as_str() != url {
        let transient = matches!(resp.status().as_u16(), 408 | 500 | 502 | 503 | 504)
            && !resp.headers().contains_key("cf-mitigated")
            && !resp.headers().contains_key(reqwest::header::RETRY_AFTER)
            && resp.url().as_str() == url;
        return Err((Unavailable, transient));
    }
    let host = resp
        .url()
        .host_str()
        .ok_or((InvalidResponse, false))?
        .to_owned();
    let connection = timing::connection(&resp);
    let bytes = crate::probe_body(resp, 512 * 1024)
        .await
        .map_err(|err| match err {
            crate::ProbeBodyError::Read(e) if e.is_timeout() => (Timeout, true),
            crate::ProbeBodyError::Read(_) => (Unavailable, true),
            crate::ProbeBodyError::TooLarge => (InvalidResponse, false),
        })?;
    let body = std::str::from_utf8(&bytes).map_err(|_| (InvalidResponse, false))?;
    let mut sample = parse_trace(body, &host, start.elapsed().as_millis() as u64)
        .map_err(|e| (e, false))?;
    sample.connection = connection;
    Ok(sample)
}

async fn fetch_cf_trace_once(
    client: &reqwest::Client,
    url: &str,
) -> Result<CfTraceInfo, TraceFailure> {
    trace_attempt(client, url).await.map_err(|(error, _)| error)
}

async fn fetch_cf_trace(client: &reqwest::Client, url: &str) -> Result<CfTraceInfo, TraceFailure> {
    match trace_attempt(client, url).await {
        Ok(info) => Ok(info),
        Err((error, false)) => Err(error),
        Err((_, true)) => {
            tokio::time::sleep(Duration::from_millis(150)).await;
            fetch_cf_trace_once(client, url).await
        }
    }
}

/// Warm up the client, then measure the difference between two HTTP HEAD timings.
async fn fetch_cf_trace_with_jitter(
    client: &reqwest::Client,
    url: &str,
) -> Option<(CfTraceInfo, &'static str)> {
    // Only the generic network probe may use a different host as fallback.
    let (mut first, active_url, active_host) = match fetch_cf_trace(client, url).await {
        Ok(info) => (info, url, "www.cloudflare.com"),
        Err(_) => {
            let fallback = "https://1.1.1.1/cdn-cgi/trace";
            let info = fetch_cf_trace_once(client, fallback).await.ok()?;
            (info, fallback, "1.1.1.1")
        }
    };
    let mut warm_samples = Vec::with_capacity(2);
    for _ in 0..2 {
        let t0 = Instant::now();
        if client.head(active_url).send().await.is_ok() {
            warm_samples.push(t0.elapsed().as_millis() as u64);
        }
    }
    if warm_samples.len() == 2 {
        let hi = warm_samples[0].max(warm_samples[1]);
        let lo = warm_samples[0].min(warm_samples[1]);
        first.jitter_ms = Some(hi - lo);
        first.latency_ms = (warm_samples[0] + warm_samples[1]) / 2;
    }
    Some((first, active_host))
}

/// Queries `proxycheck.io` (zero-key public tier) for real IP risk score (0-100),
/// infrastructure type (`Hosting`/`VPN`/`Residential`), and subnet neighbor proxy count.
async fn fetch_proxycheck_detailed(
    client: &reqwest::Client,
    ip: &str,
) -> (Option<ProxyCheckInfo>, SourceOutcome, Option<String>) {
    fetch_proxycheck_from_detailed(client, "https://proxycheck.io", "proxycheck.io", ip).await
}

#[cfg(test)]
async fn fetch_proxycheck_from(
    client: &reqwest::Client,
    base_url: &str,
    expected_host: &str,
    ip: &str,
) -> Option<ProxyCheckInfo> {
    fetch_proxycheck_from_detailed(client, base_url, expected_host, ip)
        .await
        .0
}

async fn fetch_proxycheck_from_detailed(
    client: &reqwest::Client,
    base_url: &str,
    expected_host: &str,
    ip: &str,
) -> (Option<ProxyCheckInfo>, SourceOutcome, Option<String>) {
    let Some(target) = ip
        .trim()
        .parse::<IpAddr>()
        .ok()
        .map(|a| a.to_canonical())
        .filter(|a| is_public_routable_ip(*a))
    else {
        return (None, SourceOutcome::Unsupported, Some("non_public_ip".into()));
    };
    let ip_norm = target.to_string();
    let url = format!(
        "{}/v2/{ip_norm}?vpn=1&asn=1&risk=1",
        base_url.trim_end_matches('/')
    );
    let val = match fetch_verified_https_json_detailed(
        client,
        url.as_str(),
        expected_host,
        &[],
        INTEL_MAX_BODY_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err((outcome, reason)) => return (None, outcome, Some(reason.into())),
    };
    if val.get("status").and_then(|v| v.as_str()) != Some("ok") {
        let status_str = val.get("status").and_then(|v| v.as_str()).unwrap_or("error");
        let outcome = if status_str.eq_ignore_ascii_case("denied") {
            SourceOutcome::RateLimited
        } else {
            SourceOutcome::InvalidResponse
        };
        return (None, outcome, Some(status_str.to_string()));
    }
    let Some(rec) = val.get(&ip_norm) else {
        return (
            None,
            SourceOutcome::InvalidResponse,
            Some("missing_ip_entry".into()),
        );
    };
    (
        Some(ProxyCheckInfo {
            risk_score: rec
                .get("risk")
                .and_then(|v| v.as_u64())
                .map(|n| n.min(100) as u8),
            ip_type: rec
                .get("type")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            is_proxy: rec
                .get("proxy")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case("yes")),
            subnet_devices: rec.pointer("/devices/subnet").and_then(|v| v.as_u64()),
            organisation: rec
                .get("organisation")
                .or_else(|| rec.get("provider"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
        }),
        SourceOutcome::Value,
        None,
    )
}

/// Optional BYOK `ipapi.is` deep threat-intel lookup (1000/day free key).
async fn fetch_ipapi_is_detailed(
    client: &reqwest::Client,
    ip: &str,
    key: &str,
) -> (Option<IpApiIsInfo>, SourceOutcome, Option<String>) {
    fetch_ipapi_is_from_detailed(client, "https://api.ipapi.is", "api.ipapi.is", ip, key).await
}

#[cfg(test)]
async fn fetch_ipapi_is_from(
    client: &reqwest::Client,
    base_url: &str,
    expected_host: &str,
    ip: &str,
    key: &str,
) -> Option<IpApiIsInfo> {
    fetch_ipapi_is_from_detailed(client, base_url, expected_host, ip, key)
        .await
        .0
}

async fn fetch_ipapi_is_from_detailed(
    client: &reqwest::Client,
    base_url: &str,
    expected_host: &str,
    ip: &str,
    key: &str,
) -> (Option<IpApiIsInfo>, SourceOutcome, Option<String>) {
    let Some(target) = ip
        .trim()
        .parse::<IpAddr>()
        .ok()
        .map(|a| a.to_canonical())
        .filter(|a| is_public_routable_ip(*a))
    else {
        return (None, SourceOutcome::Unsupported, Some("non_public_ip".into()));
    };
    let ip_norm = target.to_string();
    let Ok(mut url) = url::Url::parse(base_url) else {
        return (None, SourceOutcome::InvalidResponse, Some("invalid_url".into()));
    };
    url.query_pairs_mut()
        .append_pair("q", &ip_norm)
        .append_pair("key", key);
    let val = match fetch_verified_https_json_detailed(
        client,
        url.as_str(),
        expected_host,
        &[],
        INTEL_MAX_BODY_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err((outcome, reason)) => return (None, outcome, Some(reason.into())),
    };
    if val
        .get("ip")
        .and_then(|v| v.as_str())
        .and_then(|s| checked_public_geo_ip(s, Some(&ip_norm)))
        .is_none()
    {
        return (None, SourceOutcome::InvalidResponse, Some("ip_echo_mismatch".into()));
    }
    (
        Some(IpApiIsInfo {
            is_datacenter: val.get("is_datacenter").and_then(|v| v.as_bool()),
            is_vpn: val.get("is_vpn").and_then(|v| v.as_bool()),
            is_proxy: val.get("is_proxy").and_then(|v| v.as_bool()),
            is_tor: val.get("is_tor").and_then(|v| v.as_bool()),
            is_abuser: val.get("is_abuser").and_then(|v| v.as_bool()),
            asn_type: val
                .pointer("/asn/type")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
        }),
        SourceOutcome::Value,
        None,
    )
}

/// Optional BYOK `AbuseIPDB` v2 lookup returning real 0-100 `abuseConfidenceScore`.
async fn fetch_abuseipdb_detailed(
    client: &reqwest::Client,
    ip: &str,
    key: &str,
) -> (Option<u8>, SourceOutcome, Option<String>) {
    fetch_abuseipdb_from_detailed(
        client,
        "https://api.abuseipdb.com",
        "api.abuseipdb.com",
        ip,
        key,
    )
    .await
}

#[cfg(test)]
async fn fetch_abuseipdb_from(
    client: &reqwest::Client,
    base_url: &str,
    expected_host: &str,
    ip: &str,
    key: &str,
) -> Option<u8> {
    fetch_abuseipdb_from_detailed(client, base_url, expected_host, ip, key)
        .await
        .0
}

async fn fetch_abuseipdb_from_detailed(
    client: &reqwest::Client,
    base_url: &str,
    expected_host: &str,
    ip: &str,
    key: &str,
) -> (Option<u8>, SourceOutcome, Option<String>) {
    let Some(target) = ip
        .trim()
        .parse::<IpAddr>()
        .ok()
        .map(|a| a.to_canonical())
        .filter(|a| is_public_routable_ip(*a))
    else {
        return (None, SourceOutcome::Unsupported, Some("non_public_ip".into()));
    };
    let ip_norm = target.to_string();
    let url = format!(
        "{}/api/v2/check?ipAddress={ip_norm}&maxAgeInDays=90",
        base_url.trim_end_matches('/')
    );
    let val = match fetch_verified_https_json_detailed(
        client,
        &url,
        expected_host,
        &[("Key", key), ("Accept", "application/json")],
        INTEL_MAX_BODY_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err((outcome, reason)) => return (None, outcome, Some(reason.into())),
    };
    if val
        .pointer("/data/ipAddress")
        .and_then(|v| v.as_str())
        .and_then(|s| checked_public_geo_ip(s, Some(&ip_norm)))
        .is_none()
    {
        return (None, SourceOutcome::InvalidResponse, Some("ip_echo_mismatch".into()));
    }
    match val
        .pointer("/data/abuseConfidenceScore")
        .and_then(|v| v.as_u64())
        .map(|n| n.min(100) as u8)
    {
        Some(score) => (Some(score), SourceOutcome::Value, None),
        None => (
            None,
            SourceOutcome::InvalidResponse,
            Some("missing_confidence_score".into()),
        ),
    }
}

pub async fn probe_ai_readiness(proxy_port: Option<u16>) -> RouteResult<AiReadinessReport> {
    probe_ai_readiness_with_options(
        proxy_port,
        &ThreatIntelKeys::default(),
        &ScoringPolicy::default(),
        ScoringProfileMode::Balanced,
    )
    .await
}

fn endpoints_for_service(policy: &ScoringPolicy, service_id: &str) -> Vec<PolicyEndpointDef> {
    policy
        .services
        .iter()
        .find(|s| s.id == service_id && !s.endpoints.is_empty())
        .map(|s| s.endpoints.clone())
        .unwrap_or_else(|| {
            ScoringPolicy::default_services()
                .into_iter()
                .find(|s| s.id == service_id)
                .map(|s| s.endpoints)
                .unwrap_or_default()
        })
}

async fn fetch_trace_and_notify(
    client: &reqwest::Client,
    trace: &str,
    ready: &tokio::sync::Notify,
    trace_connection: &std::sync::OnceLock<timing::Connection>,
) -> Result<CfTraceInfo, TraceFailure> {
    let result = fetch_cf_trace(client, trace).await;
    if let Some(connection) = result.as_ref().ok().and_then(|info| info.connection) {
        let _ = trace_connection.set(connection);
    }
    ready.notify_one();
    result
}

async fn probe_traced_service_endpoints(
    client: &reqwest::Client,
    sem: &Arc<Semaphore>,
    trace: &str,
    defs: &[PolicyEndpointDef],
    ready: &tokio::sync::Notify,
    trace_connection: &std::sync::OnceLock<timing::Connection>,
) -> Vec<AiEndpointProbe> {
    let origin = url::Url::parse(trace).ok().map(|u| u.origin());
    let web = defs.iter().position(|ep| {
        !ep.is_api_endpoint && url::Url::parse(&ep.url).is_ok_and(|u| Some(u.origin()) == origin)
    });
    let endpoints = defs.iter().enumerate().map(|(index, ep)| async move {
        // The first same-origin endpoint can reuse the connection once the trace body drains.
        // Don't occupy a semaphore slot or delay API requests on another host.
        let queued = Instant::now();
        let connection = if Some(index) == web {
            let _ = tokio::time::timeout(Duration::from_millis(1200), ready.notified()).await;
            trace_connection.get().copied()
        } else {
            None
        };
        probe_ai_endpoint_since(
            client,
            sem,
            &ep.name,
            &ep.url,
            endpoint_request(ep, trace),
            queued,
            connection,
        )
        .await
    });
    join_all(endpoints).await
}

// Share only within one evaluation. A new round must re-establish path
// ownership even if a proxy port and node label both look unchanged.
#[cfg(test)]
async fn traced_endpoints(
    client: &reqwest::Client,
    sem: &Arc<Semaphore>,
    trace: &str,
    defs: &[PolicyEndpointDef],
) -> (Result<CfTraceInfo, TraceFailure>, Vec<AiEndpointProbe>) {
    let ready = tokio::sync::Notify::new();
    let trace_connection = std::sync::OnceLock::new();
    tokio::join!(
        fetch_trace_and_notify(client, trace, &ready, &trace_connection),
        probe_traced_service_endpoints(client, sem, trace, defs, &ready, &trace_connection),
    )
}

fn readiness_client(proxy_port: Option<u16>) -> RouteResult<reqwest::Client> {
    // Keep the shared pool for endpoint checks. A second connection to the
    // same host can make live route attribution ambiguous for the guard.
    // Enforce public HTTPS-only redirects (max 5 hops) and PublicOnlyResolver against SSRF.
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if attempt
            .previous()
            .first()
            .is_some_and(|u| matches!(u.path(), "/cdn-cgi/trace" | "/api/v2/summary.json"))
        {
            return attempt.stop();
        }
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        if crate::validate_https_public_redirect_url(attempt.url()).is_ok() {
            timing::followed(attempt.status());
            attempt.follow()
        } else {
            attempt.error("disallowed redirect target")
        }
    });
    let builder = crate::http_builder(proxy_port, 10, redirects, true, None, false)?;
    crate::build_client(builder.connector_layer(timing::Measure {
        proxied: proxy_port.is_some(),
    }))
}

/// 5-layer real empirical evaluation for Network quality, Claude/Claude Code, ChatGPT/Codex, Gemini & Antigravity:
/// 1) Real HTTP/WAF/Geo-gate probing (`cf-mitigated: challenge`, `401` vs `403` geo-block)
/// 2) Real HTTPS-only GeoIP & threat-intel APIs (`ipwho.is`/`ipinfo.io` + `proxycheck.io` + optional BYOK `ipapi.is`/`AbuseIPDB`)
/// 3) Real DoH PTR reverse-DNS + per-service `/cdn-cgi/trace` split-tunnel exit IP tracing
/// 4) 13-source concurrent DNSBL + Tor Exit Node verification
/// 5) 3-sample RTT/Jitter + official Statuspage + macOS timezone consistency.
///
/// Driven by hot-updatable `ScoringPolicy` and scenario `ScoringProfileMode`.
pub async fn probe_ai_readiness_with_options(
    proxy_port: Option<u16>,
    keys: &ThreatIntelKeys,
    policy: &ScoringPolicy,
    mode: ScoringProfileMode,
) -> RouteResult<AiReadinessReport> {
    probe_ai_readiness_with_control(proxy_port, keys, policy, mode, AiProbeControl::default()).await
}

pub async fn probe_ai_readiness_with_control(
    proxy_port: Option<u16>,
    keys: &ThreatIntelKeys,
    policy: &ScoringPolicy,
    mode: ScoringProfileMode,
    control: AiProbeControl,
) -> RouteResult<AiReadinessReport> {
    let client = readiness_client(proxy_port)?;
    let geo_client = if control.external_intel_enabled {
        Some(build_strict_https_client(proxy_port, 4)?)
    } else {
        None
    };
    let intel_client = if control.external_intel_enabled {
        Some(build_strict_https_client(proxy_port, 8)?)
    } else {
        None
    };
    // Direct comparison may expose the host's public IP; only run when explicitly allowed
    // by the orchestrator (unprotected, verified non-TUN session) and external intel is enabled.
    let direct_geo_client = if proxy_port.is_some()
        && control.allow_direct_comparison
        && control.external_intel_enabled
    {
        Some(build_strict_https_client(None, 4)?)
    } else {
        None
    };
    // Cap concurrent TLS handshakes to prevent self-inflicted timeout bursts on high-RTT links
    let sem = Arc::new(Semaphore::new(6));

    let geo_fut = async {
        match geo_client.as_ref() {
            Some(c) => fetch_ip_geo_detailed(c, None).await,
            None => (
                None,
                SourceOutcome::Disabled,
                Some("external_intel_disabled".into()),
            ),
        }
    };
    let direct_geo_fut = async {
        match direct_geo_client.as_ref() {
            Some(c) => fetch_ip_geo_detailed(c, None).await,
            None => (
                None,
                SourceOutcome::Disabled,
                Some(
                    if !control.external_intel_enabled {
                        "external_intel_disabled"
                    } else {
                        "direct_comparison_disabled"
                    }
                    .into(),
                ),
            ),
        }
    };
    let dual_stack_fut = async {
        let c = intel_client.as_ref()?;
        let path = if proxy_port.is_some() {
            "proxy"
        } else {
            "direct"
        };
        Some(probe_dual_stack_exit(c, path).await)
    };
    let cf_default_fut =
        fetch_cf_trace_with_jitter(&client, "https://www.cloudflare.com/cdn-cgi/trace");
    let claude_defs = endpoints_for_service(policy, "claude");
    let openai_defs = endpoints_for_service(policy, "openai");
    let gemini_defs = endpoints_for_service(policy, "gemini");
    let antigravity_defs = endpoints_for_service(policy, "antigravity");
    let claude_ready = tokio::sync::Notify::new();
    let claude_conn = std::sync::OnceLock::new();
    let gpt_ready = tokio::sync::Notify::new();
    let gpt_conn = std::sync::OnceLock::new();

    // Pipeline per-IP geo and threat-intel lookups immediately after exit traces
    // finish so Phase 2 overlaps with slower endpoint, jitter and status probes.
    let trace_and_intel_fut = async {
        let ((exit_geo, exit_geo_outcome, exit_geo_reason), claude_trace_res, gpt_trace_res) =
            tokio::join!(
                geo_fut,
                fetch_trace_and_notify(
                    &client,
                    "https://claude.ai/cdn-cgi/trace",
                    &claude_ready,
                    &claude_conn,
                ),
                fetch_trace_and_notify(
                    &client,
                    "https://chatgpt.com/cdn-cgi/trace",
                    &gpt_ready,
                    &gpt_conn,
                ),
            );
        let claude_trace = ServiceTrace::new("claude.ai", claude_trace_res);
        let gpt_trace = ServiceTrace::new("chatgpt.com", gpt_trace_res);
        let default_ip = exit_geo.as_ref().map(|g| g.ip.clone());
        let mut extra_ips: Vec<String> = Vec::new();
        for tr in [&claude_trace.sample, &gpt_trace.sample] {
            if let Some(ip) = tr.as_ref().map(|t| t.ip.as_str())
                && default_ip.as_deref() != Some(ip)
                && !extra_ips.iter().any(|x| x == ip)
            {
                extra_ips.push(ip.to_string());
            }
        }
        let geo_requests = join_all(extra_ips.iter().map(|ip| {
            let geo_c = geo_client.as_ref();
            async move {
                let res = match geo_c {
                    Some(c) => fetch_ip_geo_detailed(c, Some(ip)).await,
                    None => (
                        None,
                        SourceOutcome::Disabled,
                        Some("external_intel_disabled".into()),
                    ),
                };
                (ip.clone(), res)
            }
        }));
        let mut all_ips: Vec<String> = Vec::new();
        if control.external_intel_enabled {
            if let Some(ref ip) = default_ip {
                all_ips.push(ip.clone());
            }
            for ip in &extra_ips {
                if !all_ips.contains(ip) {
                    all_ips.push(ip.clone());
                }
            }
        }
        // Concurrent multi-source threat intelligence for every unique observed exit IP
        let intel_requests = join_all(all_ips.iter().map(|ip_s| {
            let intel_client_ref = intel_client.as_ref();
            let ipapi_key = keys.ipapi_is_key.clone();
            let abuse_key = keys.abuseipdb_key.clone();
            async move {
                let Some(strict_client) = intel_client_ref else {
                    return (ip_s.clone(), IpThreatBundle::default());
                };
                let parsed = IpAddr::from_str(ip_s).ok();
                let non_public = parsed.is_none_or(|ip| !is_public_routable_ip(ip));
                if non_public {
                    return (ip_s.clone(), IpThreatBundle::default());
                }

                let ptr_fut = async {
                    match parsed {
                        Some(addr) => doh_lookup_ptr_detailed(strict_client, addr).await,
                        None => (None, SourceOutcome::Unsupported, Some("invalid_ip".into())),
                    }
                };
                let dnsbl_fut = async {
                    if !control.deep_intel_enabled {
                        return Vec::new();
                    }
                    match parsed {
                        Some(IpAddr::V4(v4)) => check_all_dnsbl(strict_client, v4).await,
                        _ => Vec::new(),
                    }
                };
                let pc_fut = async {
                    if !control.deep_intel_enabled {
                        return (
                            None,
                            SourceOutcome::Disabled,
                            Some("deferred_to_deep_mode".into()),
                        );
                    }
                    fetch_proxycheck_detailed(strict_client, ip_s).await
                };
                let ipapi_fut = async {
                    match ipapi_key.as_deref().filter(|k| !k.trim().is_empty()) {
                        Some(k) => fetch_ipapi_is_detailed(strict_client, ip_s, k.trim()).await,
                        None => (None, SourceOutcome::Disabled, Some("missing_api_key".into())),
                    }
                };
                let abuse_fut = async {
                    match abuse_key.as_deref().filter(|k| !k.trim().is_empty()) {
                        Some(k) => fetch_abuseipdb_detailed(strict_client, ip_s, k.trim()).await,
                        None => (None, SourceOutcome::Disabled, Some("missing_api_key".into())),
                    }
                };

                let (
                    (ptr, ptr_outcome, ptr_reason),
                    dnsbl_entries,
                    (proxycheck, proxycheck_outcome, proxycheck_reason),
                    (ipapi_is, ipapi_outcome, ipapi_reason),
                    (abuseipdb_confidence, abuseipdb_outcome, abuseipdb_reason),
                ) = tokio::join!(ptr_fut, dnsbl_fut, pc_fut, ipapi_fut, abuse_fut);

                let dnsbl_total = crate::intel::answered(&dnsbl_entries);
                let dnsbl_queried = dnsbl_entries.len();
                let dnsbl_hits = dnsbl_entries.iter().filter(|d| d.listed).count();
                let tor_entry = dnsbl_entries
                    .iter()
                    .find(|d| d.zone == crate::intel::TOR_EXIT_DNSBL_ZONE);
                let dnsbl_tor_answered = tor_entry.is_some_and(|e| e.error.is_none());
                let dnsbl_tor_hit = tor_entry.is_some_and(|e| e.listed);
                let tor_exit = dnsbl_tor_hit
                    || ipapi_is.as_ref().and_then(|x| x.is_tor) == Some(true);
                let (dnsbl_outcome, dnsbl_reason) = if !control.deep_intel_enabled {
                    (
                        SourceOutcome::Disabled,
                        Some("deferred_to_deep_mode".into()),
                    )
                } else if matches!(parsed, Some(IpAddr::V6(_))) {
                    (SourceOutcome::Unsupported, Some("ipv6_unsupported".into()))
                } else if dnsbl_total == 0 {
                    (SourceOutcome::Failed, Some("all_dnsbl_failed".into()))
                } else if dnsbl_hits > 0 {
                    (SourceOutcome::Value, None)
                } else {
                    (SourceOutcome::ExplicitNegative, None)
                };

                (
                    ip_s.clone(),
                    IpThreatBundle {
                        ptr,
                        ptr_outcome,
                        ptr_reason,
                        dnsbl_hits,
                        dnsbl_total,
                        dnsbl_queried,
                        dnsbl_outcome,
                        dnsbl_reason,
                        dnsbl_tor_answered,
                        dnsbl_tor_hit,
                        tor_exit,
                        proxycheck,
                        proxycheck_outcome,
                        proxycheck_reason,
                        ipapi_is,
                        ipapi_outcome,
                        ipapi_reason,
                        abuseipdb_confidence,
                        abuseipdb_outcome,
                        abuseipdb_reason,
                    },
                )
            }
        }));
        let (extra_geos_vec, intel_vec) = tokio::join!(geo_requests, intel_requests);
        (
            exit_geo,
            exit_geo_outcome,
            exit_geo_reason,
            claude_trace,
            gpt_trace,
            default_ip,
            extra_geos_vec,
            intel_vec,
        )
    };

    let claude_eps_fut = probe_traced_service_endpoints(
        &client,
        &sem,
        "https://claude.ai/cdn-cgi/trace",
        &claude_defs,
        &claude_ready,
        &claude_conn,
    );
    let openai_eps_fut = probe_traced_service_endpoints(
        &client,
        &sem,
        "https://chatgpt.com/cdn-cgi/trace",
        &openai_defs,
        &gpt_ready,
        &gpt_conn,
    );
    let gemini_eps_fut = join_all(
        gemini_defs
            .iter()
            .map(|ep| probe_ai_endpoint(&client, &sem, &ep.name, &ep.url, ep.is_api_endpoint)),
    );
    let antigravity_eps_fut = join_all(
        antigravity_defs
            .iter()
            .map(|ep| probe_ai_endpoint(&client, &sem, &ep.name, &ep.url, ep.is_api_endpoint)),
    );
    let claude_status_fut = fetch_single_status(&client, &status::CLAUDE);
    let openai_status_fut = fetch_single_status(&client, &status::OPENAI);

    let (
        (
            mut exit_geo,
            exit_geo_outcome,
            exit_geo_reason,
            claude_trace,
            gpt_trace,
            default_ip,
            extra_geos_vec,
            intel_vec,
        ),
        (direct_exit, direct_geo_outcome, direct_geo_reason),
        mut dual_stack_exit,
        cf_default,
        claude_eps,
        openai_eps,
        gemini_eps,
        antigravity_eps,
        claude_status,
        openai_status,
    ) = tokio::join!(
        trace_and_intel_fut,
        direct_geo_fut,
        dual_stack_fut,
        cf_default_fut,
        claude_eps_fut,
        openai_eps_fut,
        gemini_eps_fut,
        antigravity_eps_fut,
        claude_status_fut,
        openai_status_fut
    );

    let (direct_exit, direct_outcome, direct_reason) = if proxy_port.is_some() {
        (direct_exit, direct_geo_outcome, direct_geo_reason)
    } else {
        (exit_geo.clone(), exit_geo_outcome, exit_geo_reason.clone())
    };

    let mut extra_geos: HashMap<String, IpGeoSummary> = HashMap::new();
    let mut extra_geo_status: HashMap<String, (SourceOutcome, Option<String>)> = HashMap::new();
    for (k, (g_opt, outcome, reason)) in extra_geos_vec {
        extra_geo_status.insert(k.clone(), (outcome, reason));
        if let Some(g) = g_opt {
            extra_geos.insert(k, g);
        }
    }

    let engine = ScoringEngine::with_policy_and_mode(policy.clone(), mode);
    let mut intel_map: HashMap<String, IpThreatBundle> = HashMap::new();
    for (ip_s, bundle) in intel_vec {
        let merge = |g: &mut IpGeoSummary| {
            let extra = engine.matches_extra_hosting_keyword(g.asn.as_deref(), g.org.as_deref());
            let classification = classify_ip_signals(Some(g), &bundle, extra);
            if classification.is_hosting {
                g.is_hosting = Some(true);
            }
            if classification.is_proxy {
                g.is_proxy = Some(true);
            }
        };
        if let Some(g) = exit_geo.as_mut().filter(|g| g.ip == ip_s) {
            merge(g);
        }
        if let Some(g) = extra_geos.get_mut(&ip_s) {
            merge(g);
        }
        intel_map.insert(ip_s, bundle);
    }

    if let Some(ref mut ds) = dual_stack_exit {
        for slot in [&mut ds.ipv4, &mut ds.ipv6] {
            if let Some(f) = slot
                && let Some(ref ip) = f.ip
            {
                let matched = exit_geo
                    .as_ref()
                    .filter(|g| &g.ip == ip)
                    .or_else(|| extra_geos.get(ip));
                if let Some(g) = matched {
                    f.geo = Some(g.clone());
                }
            }
        }
    }

    let local_timezone = detect_local_timezone();
    let local_locale = detect_local_locale();
    let exit_timezone = exit_geo.as_ref().and_then(|g| g.timezone.clone());
    let timezone_match = match (&local_timezone, &exit_timezone) {
        (Some(a), Some(b)) => Some(a.eq_ignore_ascii_case(b)),
        _ => None,
    };

    let resolve_service_geo = |trace: &ServiceTrace| {
        let ip = &trace.sample.as_ref()?.ip;
        extra_geos
            .get(ip)
            .or(exit_geo.as_ref())
            .filter(|g| g.ip == *ip)
    };

    let empty_bundle = IpThreatBundle::default();
    let bundle_for = |trace: &ServiceTrace| {
        trace
            .sample
            .as_ref()
            .and_then(|t| intel_map.get(&t.ip))
            .unwrap_or(&empty_bundle)
    };
    // The generic Trace host can itself have a split route. Keep the default
    // address and its threat intelligence together when both are available.
    let default_bundle = default_ip
        .as_ref()
        .and_then(|ip| intel_map.get(ip))
        .unwrap_or(&empty_bundle);

    let resolve_service_geo_status = |trace: &ServiceTrace| -> (SourceOutcome, Option<String>) {
        match trace.sample.as_ref() {
            None => (
                SourceOutcome::Unsupported,
                Some("no_measured_service_exit".into()),
            ),
            Some(t) => {
                if extra_geos.contains_key(&t.ip)
                    || exit_geo.as_ref().is_some_and(|g| g.ip == t.ip)
                {
                    (SourceOutcome::Value, None)
                } else if let Some(st) = extra_geo_status.get(&t.ip) {
                    st.clone()
                } else if !control.external_intel_enabled {
                    (
                        SourceOutcome::Disabled,
                        Some("external_intel_disabled".into()),
                    )
                } else {
                    (exit_geo_outcome, exit_geo_reason.clone())
                }
            }
        }
    };

    let claude_svc = build_ai_service_with_geo_status(
        &engine,
        "claude",
        "Claude · Claude Code",
        resolve_service_geo(&claude_trace),
        resolve_service_geo_status(&claude_trace),
        Some(&claude_trace),
        bundle_for(&claude_trace),
        local_timezone.as_deref(),
        claude_eps,
        Some(&claude_status),
    );
    let gpt_svc = build_ai_service_with_geo_status(
        &engine,
        "openai",
        "ChatGPT · Codex",
        resolve_service_geo(&gpt_trace),
        resolve_service_geo_status(&gpt_trace),
        Some(&gpt_trace),
        bundle_for(&gpt_trace),
        local_timezone.as_deref(),
        openai_eps,
        Some(&openai_status),
    );
    let gemini_svc = build_ai_service(
        &engine,
        "gemini",
        "Google Gemini",
        None,
        None,
        &empty_bundle,
        local_timezone.as_deref(),
        gemini_eps,
        None,
    );
    let antigravity_svc = build_ai_service(
        &engine,
        "antigravity",
        "Antigravity · Google AI",
        None,
        None,
        &empty_bundle,
        local_timezone.as_deref(),
        antigravity_eps,
        None,
    );

    let claude_score = claude_svc.score;
    let gpt_score = gpt_svc.score;
    let gemini_score = gemini_svc.score;
    let antigravity_score = antigravity_svc.score;

    let services = vec![claude_svc, gpt_svc, gemini_svc, antigravity_svc];

    let latencies: Vec<u64> = services
        .iter()
        .flat_map(|s| s.endpoints.iter())
        .filter(|e| e.reachable)
        .filter_map(|e| e.latency_ms)
        .collect();
    let avg_latency_ms = if latencies.is_empty() {
        cf_default.as_ref().map(|(c, _)| c.latency_ms)
    } else {
        Some(latencies.iter().sum::<u64>() / latencies.len() as u64)
    };
    let jitter_ms = cf_default.as_ref().and_then(|(c, _)| c.jitter_ms);

    let generated_at = Utc::now().to_rfc3339();
    let default_trace_pair = cf_default
        .as_ref()
        .filter(|(c, _)| default_ip.is_none() || Some(&c.ip) == default_ip.as_ref());
    let default_trace = default_trace_pair.map(|(c, _)| c);
    let default_trace_host = default_trace_pair.map(|(_, h)| (*h).to_string());
    let default_extra_hosting = exit_geo
        .as_ref()
        .is_some_and(|g| engine.matches_extra_hosting_keyword(g.asn.as_deref(), g.org.as_deref()));
    let default_evidence_ip = default_ip
        .clone()
        .or_else(|| default_trace.map(|t| t.ip.clone()));
    let exit_evidence = Some(build_exit_evidence(
        ObservationTarget {
            kind: ObservationTargetKind::DefaultProbe,
            service_id: None,
            host: default_trace_host,
            ip: default_evidence_ip.clone(),
            address_family: default_evidence_ip
                .as_deref()
                .map(AddressFamily::from_ip_str)
                .unwrap_or_default(),
            probe_method: if proxy_port.is_some() {
                "ai_eval_default_proxy".into()
            } else {
                "ai_eval_default_direct".into()
            },
            route_generation: None,
            auth_generation: None,
            proves_live_exit: default_evidence_ip.is_some(),
        },
        &generated_at,
        exit_geo.as_ref(),
        (exit_geo_outcome, exit_geo_reason.clone()),
        default_trace.map(|t| {
            SourceObservation::value(
                "cf_trace",
                TraceSignal {
                    country_code: t.loc.clone(),
                    colo: t.colo.clone(),
                },
            )
        }),
        default_bundle,
        default_extra_hosting,
        None,
    ));

    let (
        network_score,
        network_label,
        network_breakdown,
        network_reasons,
        net_evidence,
        network_shadow,
    ) = evaluate_network_score(
        &engine,
        proxy_port.is_some(),
        exit_geo.as_ref(),
        direct_exit.as_ref(),
        default_trace,
        avg_latency_ms,
        jitter_ms,
        default_bundle,
        &services,
        exit_evidence.as_ref(),
    );

    // Build actionable network strengthening hints driven strictly by observed real evidence
    let mut action_hints = Vec::new();
    if services.iter().any(|service| service.cf_challenged) {
        action_hints.push(
            "匿名探测收到验证挑战。请在服务详情中查看受影响的端点，并在正常浏览器中确认实际访问情况。".to_string(),
        );
    } else if exit_geo.as_ref().is_some_and(|geo| geo.is_hosting == Some(true)) {
        action_hints.push(
            "默认出口被识别为机房 IP。请在服务详情中单独核对各服务的出口和响应。".to_string(),
        );
    }
    if jitter_ms.is_some_and(|j| j > 80) || avg_latency_ms.is_some_and(|m| m > 900) {
        action_hints.push(
            "检测到较高链路延迟或抖动：建议开启「阻断 UDP/443 QUIC 回落稳定 TCP」与「TCP Fast Open」，并优先使用低延迟中转节点。".to_string(),
        );
    }
    if default_bundle.dnsbl_hits > 0 || default_bundle.tor_exit {
        action_hints
            .push("出口 IP 命中黑名单或 Tor 出口库：建议切换节点并复测出口状态。".to_string());
    }

    let cc = exit_geo
        .as_ref()
        .and_then(|g| g.country_code.as_deref())
        .map(|s| s.to_ascii_uppercase());

    let mut env_notes = Vec::new();
    if timezone_match == Some(false) {
        env_notes.push(format!(
            "本机时区 ({}) 与出口 IP 时区 ({}) 不一致",
            local_timezone.as_deref().unwrap_or("-"),
            exit_timezone.as_deref().unwrap_or("-")
        ));
    } else if timezone_match == Some(true) {
        env_notes.push("本机时区与出口 IP 时区一致".to_string());
    }
    if let (Some(loc), Some(code)) = (&local_locale, &cc)
        && loc.to_ascii_lowercase().starts_with("zh_cn")
        && code != "CN"
    {
        env_notes.push(format!(
            "本机 Locale 为 {loc} 而出口地区为 {code}（API/CLI 无影响，高敏网页风控场景可留意）"
        ));
    }

    let risk_score = ScoringEngine::overall_risk_score(
        claude_score,
        gpt_score,
        gemini_score,
        antigravity_score,
    );
    let risk_label = ScoringEngine::tier_label(risk_score, "核心 AI 环境");
    let mut risk_reasons = Vec::new();
    for s in &services {
        if let Some(first) = s.score_reasons.first() {
            risk_reasons.push(format!("{}: {}", s.name, first));
        }
    }

    let direct_evidence = Some(merge_exit_evidence(&EvidenceMergeInput {
        target: ObservationTarget {
            kind: ObservationTargetKind::DirectComparison,
            service_id: None,
            host: None,
            ip: direct_exit.as_ref().map(|g| g.ip.clone()),
            address_family: direct_exit
                .as_ref()
                .map(|g| AddressFamily::from_ip_str(&g.ip))
                .unwrap_or_default(),
            probe_method: "ai_eval_direct_comparison".into(),
            route_generation: None,
            auth_generation: None,
            proves_live_exit: direct_exit.is_some(),
        },
        observed_at: generated_at.clone(),
        geo: Some(match direct_exit.clone() {
            Some(g) => SourceObservation::value(g.source.clone(), g),
            None => SourceObservation::status("ipwho.is", direct_outcome, direct_reason),
        }),
        trace: None,
        ptr: None,
        dnsbl: None,
        proxycheck: None,
        ipapi_is: None,
        abuseipdb: None,
        rdap: None,
        rpki: None,
        extra_hosting_keyword_matched: false,
        service_endpoints: None,
    }));

    Ok(AiReadinessReport {
        scoring_version: engine.version().to_string(),
        scoring_mode: mode,
        via_proxy: proxy_port.is_some(),
        exit_geo,
        direct_exit,
        cloudflare_colo: default_trace.and_then(|c| c.colo.clone()),
        avg_latency_ms,
        jitter_ms,
        dnsbl_hits: default_bundle.dnsbl_hits,
        dnsbl_total: default_bundle.dnsbl_total,
        tor_exit: default_bundle.tor_exit,
        proxycheck_risk: default_bundle.proxycheck.as_ref().and_then(|p| p.risk_score),
        proxycheck_type: default_bundle
            .proxycheck
            .as_ref()
            .and_then(|p| p.ip_type.clone()),
        subnet_devices: default_bundle
            .proxycheck
            .as_ref()
            .and_then(|p| p.subnet_devices),
        ptr_hostname: default_bundle.ptr.clone(),
        ipapi_abuser: default_bundle.ipapi_is.as_ref().and_then(|i| i.is_abuser),
        abuseipdb_confidence: default_bundle.abuseipdb_confidence,
        evidence_items: net_evidence,
        action_hints,
        network_score,
        network_label,
        network_breakdown: Some(network_breakdown),
        network_reasons,
        claude_score,
        gpt_score,
        gemini_score,
        antigravity_score,
        risk_score,
        risk_label,
        risk_reasons,
        services,
        env_consistency: EnvConsistencyCheck {
            local_timezone,
            exit_timezone,
            timezone_match,
            local_locale,
            exit_country_code: cc,
            notes: env_notes,
        },
        exit_evidence,
        direct_evidence,
        dual_stack_exit,
        shadow_score: Some(network_shadow),
        generated_at,
    })
}

/// Unified IP classification shared by display labels and scoring inputs so unknown,
/// negative-hosting, positive-residential, hosting, proxy/Tor, and cross-source conflicts
/// never contradict each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IpTypeClassification {
    pub label: String,
    pub is_hosting: bool,
    pub is_proxy: bool,
    pub is_tor: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    pub is_residential_confirmed: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    pub conflict: bool,
}

fn classify_ip_signals(
    geo: Option<&IpGeoSummary>,
    bundle: &IpThreatBundle,
    extra_hosting_match: bool,
) -> IpTypeClassification {
    let is_tor = bundle.tor_exit || bundle.ipapi_is.as_ref().and_then(|i| i.is_tor) == Some(true);
    let pc_type_lower = bundle
        .proxycheck
        .as_ref()
        .and_then(|p| p.ip_type.as_deref())
        .map(|s| s.trim().to_ascii_lowercase());

    let is_proxy = geo.is_some_and(|g| g.is_proxy == Some(true))
        || bundle.proxycheck.as_ref().and_then(|p| p.is_proxy) == Some(true)
        || pc_type_lower
            .as_deref()
            .is_some_and(|t| t.contains("vpn") || t.contains("proxy"))
        || bundle.ipapi_is.as_ref().and_then(|i| i.is_vpn) == Some(true)
        || bundle.ipapi_is.as_ref().and_then(|i| i.is_proxy) == Some(true);

    let hosting_by_geo = geo.is_some_and(|g| g.is_hosting == Some(true));
    let hosting_by_local = geo
        .is_some_and(|g| detect_hosting_by_asn_or_org(g.asn.as_deref(), g.org.as_deref()))
        || extra_hosting_match
        || bundle.ptr.as_deref().is_some_and(detect_hosting_ptr);
    let hosting_by_ipapi = bundle.ipapi_is.as_ref().is_some_and(|i| {
        i.is_datacenter == Some(true)
            || i.asn_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("hosting"))
    });
    let hosting_by_pc = pc_type_lower
        .as_deref()
        .is_some_and(|t| t.contains("hosting") || t.contains("datacenter"));
    let hosting_positive = hosting_by_geo || hosting_by_local || hosting_by_ipapi || hosting_by_pc;

    // An ISP ASN may serve businesses and households alike.
    // A bare `is_hosting == Some(false)` or `is_datacenter == Some(false)` never implies residential.
    let isp_signal = bundle.ipapi_is.as_ref().is_some_and(|i| {
        i.asn_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("isp"))
            && i.is_datacenter != Some(true)
            && i.is_vpn != Some(true)
            && i.is_proxy != Some(true)
    });
    let residential_by_pc = bundle
        .proxycheck
        .as_ref()
        .is_some_and(|p| p.is_proxy != Some(true))
        && pc_type_lower.as_deref().is_some_and(|t| t == "residential");
    let residential_positive = residential_by_pc;

    let hosting_negative_only = !hosting_positive
        && !residential_positive
        && (geo.is_some_and(|g| g.is_hosting == Some(false))
            || bundle.ipapi_is.as_ref().and_then(|i| i.is_datacenter) == Some(false));

    let conflict = hosting_positive && (residential_positive || isp_signal);

    let label = if is_tor {
        "Tor 退出节点".to_string()
    } else if is_proxy {
        "VPN / 公开代理".to_string()
    } else if conflict && !residential_positive {
        "类型冲突（机房 / ISP）".to_string()
    } else if conflict {
        "类型冲突（机房 / 住宅）".to_string()
    } else if hosting_positive {
        "机房 / 数据中心".to_string()
    } else if residential_positive {
        "住宅 / 宽带 ISP".to_string()
    } else if isp_signal {
        "ISP（住宅属性未确认）".to_string()
    } else if hosting_negative_only {
        "未标为机房（类型待确认）".to_string()
    } else {
        "类型未知".to_string()
    };

    IpTypeClassification {
        label,
        is_hosting: hosting_positive,
        is_proxy,
        is_tor,
        is_residential_confirmed: residential_positive && !hosting_positive && !is_proxy && !is_tor,
        conflict,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_network_score(
    engine: &ScoringEngine,
    via_proxy: bool,
    exit_geo: Option<&IpGeoSummary>,
    direct_exit: Option<&IpGeoSummary>,
    cf_trace: Option<&CfTraceInfo>,
    avg_latency_ms: Option<u64>,
    jitter_ms: Option<u64>,
    bundle: &IpThreatBundle,
    services: &[AiServiceReadiness],
    exit_evidence: Option<&core_model::ExitEvidenceSummary>,
) -> (
    u8,
    String,
    ScoreBreakdown,
    Vec<String>,
    Vec<EvidenceItem>,
    core_model::ShadowScoreComparison,
) {
    let mut evidence: Vec<EvidenceItem> = Vec::new();

    if let Some(ref pc) = bundle.proxycheck {
        let r = pc.risk_score.unwrap_or(0);
        let sub = pc.subnet_devices.unwrap_or(0);
        let st = if r >= 67 || pc.is_proxy == Some(true) {
            CheckStatus::Error
        } else if r >= 33
            || pc
                .ip_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("hosting"))
        {
            CheckStatus::Warning
        } else {
            CheckStatus::Ok
        };
        evidence.push(EvidenceItem {
            label: "ProxyCheck 真实风险分".to_string(),
            value: format!(
                "Risk {r}/100 · {} · 同网段代理邻居 {sub} 台",
                pc.ip_type.as_deref().unwrap_or("Unknown")
            ),
            status: st,
            source: "proxycheck.io".to_string(),
        });
    }

    if let Some(ref ptr) = bundle.ptr {
        let is_dc = detect_hosting_ptr(ptr);
        evidence.push(EvidenceItem {
            label: "PTR 反向域名".to_string(),
            value: ptr.clone(),
            status: if is_dc {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            source: "DoH PTR".to_string(),
        });
    }

    if bundle.dnsbl_outcome != SourceOutcome::Disabled || bundle.tor_exit {
        evidence.push(EvidenceItem {
            label: "国际 DNSBL / Tor 黑名单".to_string(),
            value: if bundle.dnsbl_outcome == SourceOutcome::Disabled {
                "含 Tor 出口（DNSBL 待深度检测）".to_string()
            } else if bundle.dnsbl_outcome == SourceOutcome::Unsupported {
                if bundle.tor_exit {
                    "IPv6 / 未覆盖 DNSBL · 含 Tor 出口".to_string()
                } else {
                    "IPv6 / 未覆盖 DNSBL".to_string()
                }
            } else if bundle.dnsbl_total == 0 {
                format!(
                    "{} 个源均未应答，检查未完成{}",
                    bundle.dnsbl_queried,
                    if bundle.tor_exit { " · 含 Tor 出口" } else { "" }
                )
            } else {
                format!(
                    "命中 {}/{} 项{}",
                    bundle.dnsbl_hits,
                    bundle.dnsbl_total,
                    if bundle.tor_exit {
                        " · 含 Tor 出口"
                    } else {
                        ""
                    }
                )
            },
            status: if bundle.dnsbl_hits > 0 || bundle.tor_exit {
                CheckStatus::Error
            } else if bundle.dnsbl_total < crate::intel::DNSBL_COUNT {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            source: "13-source DNSBL".to_string(),
        });
    }

    if let Some(ref ipapi) = bundle.ipapi_is {
        let abuser = ipapi.is_abuser == Some(true);
        evidence.push(EvidenceItem {
            label: "ipapi.is 威胁库".to_string(),
            value: format!(
                "ASN={} · DC={} · VPN={} · Abuser={}",
                ipapi.asn_type.as_deref().unwrap_or("-"),
                ipapi.is_datacenter.unwrap_or(false),
                ipapi.is_vpn.unwrap_or(false),
                abuser
            ),
            status: if abuser || ipapi.is_vpn == Some(true) {
                CheckStatus::Error
            } else if ipapi.is_datacenter == Some(true) {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            source: "ipapi.is (BYOK)".to_string(),
        });
    }

    if let Some(conf) = bundle.abuseipdb_confidence {
        evidence.push(EvidenceItem {
            label: "AbuseIPDB 滥用置信度".to_string(),
            value: format!("{conf}%"),
            status: if conf >= 50 {
                CheckStatus::Error
            } else if conf >= 15 {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            source: "AbuseIPDB (BYOK)".to_string(),
        });
    }

    if let Some(ms) = avg_latency_ms {
        let j_str = jitter_ms
            .map(|j| format!(" · 边缘波动 {j} ms"))
            .unwrap_or_default();
        evidence.push(EvidenceItem {
            label: "响应耗时与边缘波动".to_string(),
            value: format!("{ms} ms{j_str}"),
            status: if ms > 1500 || jitter_ms.is_some_and(|j| j > 150) {
                CheckStatus::Error
            } else if ms > 900 || jitter_ms.is_some_and(|j| j > 80) {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            source: if services.iter().flat_map(|s| &s.endpoints).any(|e| e.reachable && e.latency_ms.is_some()) {
                "AI 端点平均耗时 · Cloudflare 请求耗时差"
            } else {
                "Cloudflare HTTP 探测"
            }.to_string(),
        });
    }

    let same_cn_direct_exit = via_proxy
        && exit_geo.zip(direct_exit).is_some_and(|(g, dir)| {
            dir.ip == g.ip
                && g.country_code
                    .as_deref()
                    .map(|c| c.eq_ignore_ascii_case("CN"))
                    == Some(true)
        });

    let total_eps: usize = services.iter().map(|s| s.endpoints.len()).sum();
    let ok_eps: usize = services
        .iter()
        .flat_map(|s| s.endpoints.iter())
        .filter(|e| e.reachable)
        .count();

    let net_extra_hosting = exit_geo
        .is_some_and(|g| engine.matches_extra_hosting_keyword(g.asn.as_deref(), g.org.as_deref()));
    let net_classification = classify_ip_signals(exit_geo, bundle, net_extra_hosting);

    let score_input = NetworkScoreInput {
        via_proxy,
        proxycheck_risk: bundle
            .proxycheck
            .as_ref()
            .and_then(|p| p.risk_score),
        proxycheck_type: bundle.proxycheck.as_ref().and_then(|p| p.ip_type.as_deref()),
        proxycheck_subnet_devices: bundle
            .proxycheck
            .as_ref()
            .and_then(|p| p.subnet_devices)
            .unwrap_or(0),
        geo_is_proxy: net_classification.is_proxy,
        geo_is_hosting: net_classification.is_hosting,
        geo_org_hint: exit_geo.and_then(|g| g.org.as_deref().or(g.asn.as_deref())),
        dnsbl_hits: bundle.dnsbl_hits,
        tor_exit: net_classification.is_tor,
        ipapi_abuser: bundle.ipapi_is.as_ref().and_then(|i| i.is_abuser) == Some(true),
        abuseipdb_confidence: bundle.abuseipdb_confidence,
        avg_latency_ms,
        jitter_ms,
        same_cn_direct_exit,
        cf_trace_ok: cf_trace.is_some(),
        failed_endpoints: total_eps.saturating_sub(ok_eps),
        total_endpoints: total_eps,
    };
    let outcome = engine.score_network(&score_input);
    let shadow = engine.score_network_shadow(&score_input, exit_evidence, outcome.score);

    (
        outcome.score,
        outcome.label,
        outcome.breakdown,
        outcome.reasons,
        evidence,
        shadow,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_exit_evidence(
    target: ObservationTarget,
    observed_at: &str,
    geo: Option<&IpGeoSummary>,
    geo_status: (SourceOutcome, Option<String>),
    trace: Option<SourceObservation<TraceSignal>>,
    bundle: &IpThreatBundle,
    extra_hosting_keyword_matched: bool,
    service_endpoints: Option<ServiceEndpointsSignal>,
) -> core_model::ExitEvidenceSummary {
    let geo_obs = Some(match geo {
        Some(g) => SourceObservation::value(g.source.clone(), g.clone()),
        None => SourceObservation::status("ipwho.is", geo_status.0, geo_status.1),
    });
    let ptr_obs = Some(match &bundle.ptr {
        Some(p) => SourceObservation::value("doh_ptr", p.clone()),
        None => SourceObservation::status("doh_ptr", bundle.ptr_outcome, bundle.ptr_reason.clone()),
    });
    let dnsbl_obs = Some(if bundle.dnsbl_queried > 0 {
        SourceObservation {
            source: "dnsbl".into(),
            outcome: bundle.dnsbl_outcome,
            value: Some(DnsblSignal {
                queried: bundle.dnsbl_queried,
                answered: bundle.dnsbl_total,
                hits: bundle.dnsbl_hits,
                tor_zone_answered: bundle.dnsbl_tor_answered,
                tor_zone_hit: bundle.dnsbl_tor_hit,
            }),
            reason_code: bundle.dnsbl_reason.clone(),
            data_window_days: None,
            ttl_secs: Some(DEFAULT_TTL_SECS),
        }
    } else {
        SourceObservation::status("dnsbl", bundle.dnsbl_outcome, bundle.dnsbl_reason.clone())
    });
    let pc_obs = Some(match &bundle.proxycheck {
        Some(p) => SourceObservation::value(
            "proxycheck.io",
            ProxyCheckSignal {
                risk_score: p.risk_score,
                ip_type: p.ip_type.clone(),
                is_proxy: p.is_proxy,
                subnet_devices: p.subnet_devices,
                organisation: p.organisation.clone(),
            },
        ),
        None => SourceObservation::status(
            "proxycheck.io",
            bundle.proxycheck_outcome,
            bundle.proxycheck_reason.clone(),
        ),
    });
    let ipapi_obs = Some(match &bundle.ipapi_is {
        Some(i) => SourceObservation::value(
            "ipapi.is",
            IpApiIsSignal {
                is_datacenter: i.is_datacenter,
                is_vpn: i.is_vpn,
                is_proxy: i.is_proxy,
                is_tor: i.is_tor,
                is_abuser: i.is_abuser,
                asn_type: i.asn_type.clone(),
            },
        ),
        None => SourceObservation::status(
            "ipapi.is",
            bundle.ipapi_outcome,
            bundle.ipapi_reason.clone(),
        ),
    });
    let abuse_obs = Some(match bundle.abuseipdb_confidence {
        Some(c) => SourceObservation::value("abuseipdb", c).with_window(ABUSEIPDB_WINDOW_DAYS),
        None => SourceObservation::status(
            "abuseipdb",
            bundle.abuseipdb_outcome,
            bundle.abuseipdb_reason.clone(),
        )
        .with_window(ABUSEIPDB_WINDOW_DAYS),
    });
    merge_exit_evidence(&EvidenceMergeInput {
        target,
        observed_at: observed_at.to_string(),
        geo: geo_obs,
        trace,
        ptr: ptr_obs,
        dnsbl: dnsbl_obs,
        proxycheck: pc_obs,
        ipapi_is: ipapi_obs,
        abuseipdb: abuse_obs,
        rdap: None,
        rpki: None,
        extra_hosting_keyword_matched,
        service_endpoints,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_ai_service(
    engine: &ScoringEngine,
    id: &str,
    name: &str,
    geo: Option<&IpGeoSummary>,
    observation: Option<&ServiceTrace>,
    bundle: &IpThreatBundle,
    local_timezone: Option<&str>,
    endpoints: Vec<AiEndpointProbe>,
    official: Option<&ExternalServiceStatus>,
) -> AiServiceReadiness {
    let default_status = if observation.and_then(|o| o.sample.as_ref()).is_some() {
        if geo.is_some() {
            (SourceOutcome::Value, None)
        } else {
            (SourceOutcome::Failed, Some("geo_unavailable".into()))
        }
    } else {
        (
            SourceOutcome::Unsupported,
            Some("no_measured_service_exit".into()),
        )
    };
    build_ai_service_with_geo_status(
        engine,
        id,
        name,
        geo,
        default_status,
        observation,
        bundle,
        local_timezone,
        endpoints,
        official,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_ai_service_with_geo_status(
    engine: &ScoringEngine,
    id: &str,
    name: &str,
    geo: Option<&IpGeoSummary>,
    geo_status: (SourceOutcome, Option<String>),
    observation: Option<&ServiceTrace>,
    bundle: &IpThreatBundle,
    local_timezone: Option<&str>,
    endpoints: Vec<AiEndpointProbe>,
    official: Option<&ExternalServiceStatus>,
) -> AiServiceReadiness {
    let trace = observation.and_then(|o| o.sample.as_ref());
    let exit_ip = trace.map(|t| t.ip.clone());
    let geo = geo.filter(|g| Some(&g.ip) == exit_ip.as_ref());
    let empty = IpThreatBundle::default();
    let bundle = if trace.is_some() { bundle } else { &empty };
    let exit_country_code = trace
        .and_then(|t| t.loc.clone())
        .or_else(|| {
            geo.and_then(|g| g.country_code.as_deref()).and_then(region)
        });
    let exit_colo = trace.and_then(|t| t.colo.clone());

    let region_supported = exit_country_code
        .as_deref()
        .map(|code| !engine.is_country_restricted(code));

    let region_note = match (&exit_country_code, region_supported) {
        (Some(code), Some(true)) => format!("实测出口 {code} 在支持范围内"),
        (Some(code), Some(false)) => {
            format!("实测出口 {code} 位于受限列表")
        }
        _ => "未能识别该服务的实际出口地区".to_string(),
    };

    let extra_hosting = geo
        .is_some_and(|g| engine.matches_extra_hosting_keyword(g.asn.as_deref(), g.org.as_deref()));
    let classification = classify_ip_signals(geo, bundle, extra_hosting);
    let ip_type = classification.label;
    let is_hosting = classification.is_hosting;
    let is_proxy = classification.is_proxy;

    let cf_challenged = endpoints.iter().any(|e| e.cf_mitigated.is_some());
    let any_geo_blocked = endpoints.iter().any(|e| e.geo_blocked);
    let cf_mitigated_val = endpoints.iter().find_map(|e| e.cf_mitigated.as_deref());

    let mut evidence_items: Vec<EvidenceItem> = Vec::new();
    if any_geo_blocked {
        evidence_items.push(EvidenceItem {
            label: "接口地区门禁".to_string(),
            value: "实测拒绝（地区受限）".to_string(),
            status: CheckStatus::Error,
            source: "Live HTTP".to_string(),
        });
    } else if cf_challenged {
        evidence_items.push(EvidenceItem {
            label: "Cloudflare WAF 实测".to_string(),
            value: format!("触发拦截 (cf-mitigated: {})", cf_mitigated_val.unwrap_or("challenge")),
            status: CheckStatus::Warning,
            source: "Live HTTP Header".to_string(),
        });
    } else if endpoints.iter().any(|e| e.reachable) {
        evidence_items.push(EvidenceItem {
            label: "WAF / 地区门禁实测".to_string(),
            value: "未触发 cf-mitigated 拦截".to_string(),
            status: CheckStatus::Ok,
            source: "Live HTTP Header".to_string(),
        });
    }

    let pc_risk = bundle.proxycheck.as_ref().and_then(|p| p.risk_score);
    let subnet_devices = bundle.proxycheck.as_ref().and_then(|p| p.subnet_devices);
    if let Some(r) = pc_risk {
        let sub_txt = subnet_devices
            .map(|n| format!(" · 同段邻居 {n}"))
            .unwrap_or_default();
        evidence_items.push(EvidenceItem {
            label: "ProxyCheck 风险分".to_string(),
            value: format!("{r}/100{sub_txt}"),
            status: if r >= 67 {
                CheckStatus::Error
            } else if r >= 33 {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            source: "proxycheck.io".to_string(),
        });
    }

    let org_hint = bundle
        .proxycheck
        .as_ref()
        .and_then(|p| p.organisation.as_deref())
        .or_else(|| geo.and_then(|g| g.org.as_deref().or(g.asn.as_deref())));
    let timezone_mismatch = matches!(
        (local_timezone, geo.and_then(|g| g.timezone.as_deref())),
        (Some(ltz), Some(etz)) if !ltz.eq_ignore_ascii_case(etz)
    );
    let unreachable_endpoints = endpoints.iter().filter(|e| !e.reachable).count();
    let reachable_ms: Vec<u64> = endpoints
        .iter()
        .filter(|e| e.reachable)
        .filter_map(|e| e.latency_ms)
        .collect();
    let avg_reachable_latency_ms = if reachable_ms.is_empty() {
        None
    } else {
        Some(reachable_ms.iter().sum::<u64>() / reachable_ms.len() as u64)
    };
    let official_degraded = official
        .map(|s| s.indicator != "none" && s.indicator != "unknown")
        .unwrap_or(false);

    let score_input = ServiceScoreInput {
        service_id: id,
        service_name: name,
        any_geo_blocked,
        cf_challenged,
        cf_mitigated_val,
        region_supported,
        exit_country_code: exit_country_code.as_deref(),
        is_proxy_or_tor: is_proxy || bundle.tor_exit,
        is_hosting,
        org_hint,
        proxycheck_risk: pc_risk,
        dnsbl_hits: bundle.dnsbl_hits,
        dnsbl_total: bundle.dnsbl_total,
        ipapi_abuser: bundle.ipapi_is.as_ref().and_then(|i| i.is_abuser) == Some(true),
        abuseipdb_confidence: bundle.abuseipdb_confidence,
        timezone_mismatch,
        unreachable_endpoints,
        avg_reachable_latency_ms,
        official_degraded,
        official_desc: official.map(|s| s.description.as_str()),
    };
    let outcome = engine.score_service(&score_input);

    let final_score = outcome.score;
    let any_ok = endpoints.iter().any(|e| e.reachable);
    let all_ok = endpoints.iter().all(|e| e.reachable);
    let status = ScoringEngine::service_status(
        region_supported,
        any_geo_blocked,
        any_ok,
        all_ok,
        cf_challenged,
        official_degraded,
        final_score,
    );

    let observed_at = observation
        .map(|o| o.source.checked_at.clone())
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    let trace_obs = match observation {
        Some(obs) => match (&obs.sample, obs.source.error) {
            (Some(t), None) => Some(SourceObservation::value(
                format!("cf_trace:{}", obs.source.host),
                TraceSignal {
                    country_code: t.loc.clone(),
                    colo: t.colo.clone(),
                },
            )),
            (_, Some(TraceFailure::Timeout)) => Some(SourceObservation::status(
                format!("cf_trace:{}", obs.source.host),
                SourceOutcome::Timeout,
                Some("trace_timeout".into()),
            )),
            (_, Some(TraceFailure::InvalidResponse)) => Some(SourceObservation::status(
                format!("cf_trace:{}", obs.source.host),
                SourceOutcome::InvalidResponse,
                Some("trace_invalid_response".into()),
            )),
            _ => Some(SourceObservation::status(
                format!("cf_trace:{}", obs.source.host),
                SourceOutcome::Failed,
                Some("trace_unavailable".into()),
            )),
        },
        None => Some(SourceObservation::status(
            "service_trace",
            SourceOutcome::Unsupported,
            Some("no_trace_host".into()),
        )),
    };
    let exit_evidence = Some(build_exit_evidence(
        ObservationTarget {
            kind: ObservationTargetKind::ServiceHost,
            service_id: Some(id.to_string()),
            host: observation.map(|o| o.source.host.clone()),
            ip: exit_ip.clone(),
            address_family: exit_ip
                .as_deref()
                .map(AddressFamily::from_ip_str)
                .unwrap_or_default(),
            probe_method: if observation.is_some() {
                "service_cf_trace".into()
            } else {
                "service_endpoints_only".into()
            },
            route_generation: None,
            auth_generation: None,
            proves_live_exit: exit_ip.is_some(),
        },
        &observed_at,
        geo,
        geo_status,
        trace_obs,
        bundle,
        extra_hosting,
        Some(ServiceEndpointsSignal {
            endpoints_total: endpoints.len(),
            endpoints_reachable: endpoints.iter().filter(|e| e.reachable).count(),
            cf_challenged,
            geo_blocked: any_geo_blocked,
            official_indicator: official.map(|s| s.indicator.clone()),
        }),
    ));
    let shadow_score = Some(engine.score_service_shadow(
        &score_input,
        exit_evidence.as_ref(),
        final_score,
    ));

    AiServiceReadiness {
        id: id.to_string(),
        name: name.to_string(),
        score: final_score,
        score_label: outcome.label,
        breakdown: Some(outcome.breakdown),
        exit_trace: observation.map(|o| o.source.clone()),
        exit_ip,
        exit_country_code,
        exit_colo,
        ip_type,
        risk_source_score: pc_risk,
        subnet_devices,
        cf_challenged,
        dnsbl_hits: bundle.dnsbl_hits,
        dnsbl_total: bundle.dnsbl_total,
        tor_exit: bundle.tor_exit,
        ptr_hostname: bundle.ptr.clone(),
        evidence_items,
        score_reasons: outcome.reasons,
        region_supported,
        region_note,
        status,
        official_status: official.map(|s| s.description.clone()),
        official_indicator: official.map(|s| s.indicator.clone()),
        endpoints,
        exit_evidence,
        shadow_score,
        smoothed_latency_ms: None,
    }
}

/// Probes an AI endpoint with bounded concurrency and a single silent retry on transient
/// network/timeout errors, capturing REAL `cf-mitigated` headers and geo-block responses.
// Retain the failure layer without storing URLs, issuers or upstream details.
fn endpoint_error(error: &reqwest::Error) -> &'static str {
    use std::error::Error;
    let mut source = error.source();
    while let Some(cause) = source {
        let message = cause.to_string().to_ascii_lowercase();
        if ["certificate", "tls", "ssl"].iter().any(|s| message.contains(s)) {
            return "TLS";
        }
        if ["dns error", "lookup address", "name resolution"].iter().any(|s| message.contains(s)) {
            return "DNS";
        }
        source = cause.source();
    }
    if error.is_timeout() { "Timeout" } else if error.is_connect() { "Connect" } else { "Unknown" }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointRequest {
    Headers,
    Api,
    ClaudeWeb,
    ClaudeConsole,
}

// Match the built-ins exactly. The console stays an anonymous HEAD.
fn endpoint_request(ep: &PolicyEndpointDef, trace: &str) -> EndpointRequest {
    if ep.is_api_endpoint {
        EndpointRequest::Api
    } else if trace == "https://claude.ai/cdn-cgi/trace" {
        match (ep.name.as_str(), ep.url.as_str()) {
            ("Claude Web", "https://claude.ai/") => EndpointRequest::ClaudeWeb,
            ("Anthropic Console", "https://platform.claude.com/") => EndpointRequest::ClaudeConsole,
            _ => EndpointRequest::Headers,
        }
    } else {
        EndpointRequest::Headers
    }
}

async fn probe_ai_endpoint(
    client: &reqwest::Client,
    sem: &Arc<Semaphore>,
    name: &str,
    url: &str,
    is_api_endpoint: bool,
) -> AiEndpointProbe {
    probe_ai_endpoint_since(
        client,
        sem,
        name,
        url,
        if is_api_endpoint {
            EndpointRequest::Api
        } else {
            EndpointRequest::Headers
        },
        Instant::now(),
        None,
    )
    .await
}

async fn probe_ai_endpoint_since(
    client: &reqwest::Client,
    sem: &Arc<Semaphore>,
    name: &str,
    url: &str,
    request: EndpointRequest,
    queued: Instant,
    trace_connection: Option<timing::Connection>,
) -> AiEndpointProbe {
    let requested = url::Url::parse(url).ok();
    let host = requested
        .as_ref()
        .and_then(|u| u.host_str().map(|s| s.to_string()))
        .unwrap_or_else(|| url.to_string());

    for attempt in 0..2 {
        let _permit = sem.acquire().await.ok();
        let start = Instant::now();
        let req = match request {
            EndpointRequest::Headers | EndpointRequest::ClaudeConsole => client.head(url),
            EndpointRequest::Api | EndpointRequest::ClaudeWeb => client.get(url),
        };
        // A stalled first tunnel can otherwise cost 8s before the one existing
        // retry. Keep the full timeout on retry and after sending any request.
        let first_tunnel = (request == EndpointRequest::ClaudeConsole && attempt == 0)
            .then_some(Duration::from_secs(3));
        match timing::send(req, attempt, queued, first_tunnel).await {
            Ok((resp, mut timing)) => {
                timing.redirected =
                    timing.first_redirect.is_some() || requested.as_ref() != Some(resp.url());
                timing.login_page = request == EndpointRequest::ClaudeWeb
                    && timing.redirected
                    && requested
                        .as_ref()
                        .is_some_and(|u| u.origin() == resp.url().origin())
                    && resp.url().path().trim_end_matches('/') == "/login";
                timing.same_trace_connection = trace_connection
                    .zip(timing::connection(&resp))
                    .and_then(|(trace, actual)| {
                        let same = trace == actual;
                        // If a redirect opened a new connection, landing back on the pooled
                        // trace socket cannot prove hop 1 shared that socket (I94).
                        if same && timing.redirected && timing.connection_ms.is_some() {
                            None
                        } else {
                            Some(same)
                        }
                    });
                let status_u16 = resp.status().as_u16();
                let cf_mitigated = resp
                    .headers()
                    .get("cf-mitigated")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let mut geo_blocked = false;
                if request == EndpointRequest::Api
                    && matches!(status_u16, 400 | 403)
                    && cf_mitigated.is_none()
                    && let Ok(body) = crate::probe_text(resp).await
                {
                    let lower = body.to_ascii_lowercase();
                    if lower.contains("unsupported_country")
                        || lower.contains("country_not_supported")
                        || lower.contains("user location is not supported")
                        || lower.contains("not available in your country")
                        || lower.contains("not available in your region")
                        || lower.contains("not available in your location")
                        || lower.contains("access from your country")
                        || lower.contains("restricted territory")
                        || lower.contains("geo_blocked")
                    {
                        geo_blocked = true;
                    }
                }
                return AiEndpointProbe {
                    name: name.to_string(),
                    host,
                    reachable: true,
                    status_code: Some(status_u16),
                    latency_ms: Some(start.elapsed().as_millis() as u64),
                    timing: Some(timing),
                    cf_mitigated,
                    geo_blocked,
                    error: None,
                };
            }
            Err(failure) => {
                drop(_permit);
                let error = match failure {
                    // Never replay the original URL or count a failed hop as
                    // a transport failure of the original host in the guard.
                    timing::SendFailure::Redirect => "Redirect",
                    timing::SendFailure::Initial(e) => {
                        if attempt == 0 && !e.is_builder() {
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            continue;
                        }
                        endpoint_error(&e)
                    }
                };
                return AiEndpointProbe {
                    name: name.to_string(),
                    host,
                    reachable: false,
                    status_code: None,
                    latency_ms: Some(start.elapsed().as_millis() as u64),
                    timing: None,
                    cf_mitigated: None,
                    geo_blocked: false,
                    error: Some(error.into()),
                };
            }
        }
    }

    AiEndpointProbe {
        name: name.to_string(),
        host,
        reachable: false,
        status_code: None,
        latency_ms: None,
        timing: None,
        cf_mitigated: None,
        geo_blocked: false,
        error: Some("probe aborted".to_string()),
    }
}

/// Delegates same-IP EMA stabilization to the versioned `ScoringEngine`.
pub fn stabilize_same_ip_report(prev: &AiReadinessReport, curr: &mut AiReadinessReport) {
    ScoringEngine::default().stabilize_same_ip_report(prev, curr);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoring::SCORING_ENGINE_VERSION;

    #[tokio::test]
    async fn trace_preserves_timeout_after_http_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/cdn-cgi/trace", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 1024];
            assert!(socket.read(&mut buffer).await.unwrap() > 0);
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nip=").await.unwrap();
            socket
        });
        let client = reqwest::Client::builder().no_proxy()
            .timeout(Duration::from_millis(500)).build().unwrap();
        let res = fetch_cf_trace_once(&client, &url).await;
        let _socket = server.await.unwrap();
        assert_eq!(res.err(), Some(TraceFailure::Timeout));
    }

    #[test]
    fn partial_or_challenged_responses_and_unknown_regions_are_not_evidence() {
        let response = |status, header| {
            http::Response::builder().status(status).header(header, "test")
                .body("ip=1.1.1.1\nloc=US").unwrap().into()
        };
        assert!(complete_probe_response(&response(200, "server")));
        assert!(!complete_probe_response(&response(206, "server")));
        assert!(!complete_probe_response(&response(200, "content-range")));
        assert!(!complete_probe_response(&response(200, "cf-mitigated")));
        for code in ["ZZ", "XX", "T1", "EU"] {
            let trace = parse_trace(&format!("ip=1.1.1.1\nloc={code}"), "claude.ai", 0).unwrap();
            assert_eq!(trace.ip, "1.1.1.1");
            assert!(trace.loc.is_none());
        }
    }

    #[test]
    fn traces_require_an_unambiguous_public_address_and_matching_host() {
        for body in [
            "colo=SFO",
            "ip=none",
            "ip=127.0.0.1",
            "ip=0.0.0.7",
            "ip=198.18.0.1",
            "ip=192.0.0.8",
            "ip=2001:2::1",
            "ip=3fff:fff::1",
            "ip=::ffff:192.168.0.1",
            "ip=2001:db8::5",
            "ip=fc00::1",
            "ip=1.1.1.1\nip=8.8.8.8",
            "ip=1.1.1.1\nh=chatgpt.com",
        ] {
            assert_eq!(
                parse_trace(body, "claude.ai", 0).err(),
                Some(TraceFailure::InvalidResponse)
            );
        }
        let body = "h=Claude.ai\nip=2606:4700:4700::1111\nloc=us\ncolo=sfo";
        let trace = parse_trace(body, "claude.ai", 12).unwrap();
        assert_eq!(trace.ip, "2606:4700:4700::1111");
        assert_eq!(trace.loc.as_deref(), Some("US"));
        assert_eq!(trace.colo.as_deref(), Some("SFO"));
    }

    #[test]
    fn failed_service_trace_has_a_reason_but_no_default_ip_or_threat_data() {
        let engine = ScoringEngine::with_policy_and_mode(
            ScoringPolicy::default(),
            ScoringProfileMode::default(),
        );
        let failed = ServiceTrace::new("claude.ai", Err(TraceFailure::Timeout));
        let generic = IpThreatBundle {
            tor_exit: true,
            ..Default::default()
        };
        let svc = build_ai_service(
            &engine,
            "claude",
            "Claude",
            None,
            Some(&failed),
            &generic,
            None,
            vec![],
            None,
        );
        assert_eq!(svc.measured_exit(), None);
        assert!(!svc.tor_exit);
        let trace = svc.exit_trace.unwrap();
        assert_eq!(trace.host, "claude.ai");
        assert_eq!(trace.error, Some(TraceFailure::Timeout));
    }

    #[test]
    fn empirical_evidence_scores_vultr_cf_challenge_vs_clean_residential() {
        let us_res = IpGeoSummary {
            ip: "73.15.20.1".into(),
            country: Some("United States".into()),
            country_code: Some("US".into()),
            region: Some("California".into()),
            city: Some("San Jose".into()),
            asn: Some("AS7922".into()),
            org: Some("Comcast Cable Communications".into()),
            timezone: Some("America/Los_Angeles".into()),
            is_hosting: Some(false),
            is_proxy: Some(false),
            source: "ip-api.com".into(),
        };
        let clean_eps = vec![
            AiEndpointProbe {
                name: "Claude Web".into(),
                host: "claude.ai".into(),
                reachable: true,
                status_code: Some(200),
                latency_ms: Some(240),
                timing: None,
                cf_mitigated: None,
                geo_blocked: false,
                error: None,
            },
            AiEndpointProbe {
                name: "Anthropic API".into(),
                host: "api.anthropic.com".into(),
                reachable: true,
                status_code: Some(401),
                latency_ms: Some(210),
                timing: None,
                cf_mitigated: None,
                geo_blocked: false,
                error: None,
            },
        ];
        let clean_bundle = IpThreatBundle {
            ptr: Some("c-73-15-20-1.hsd1.ca.comcast.net".into()),
            dnsbl_hits: 0,
            dnsbl_total: 13,
            dnsbl_queried: 13,
            tor_exit: false,
            proxycheck: Some(ProxyCheckInfo {
                risk_score: Some(0),
                ip_type: Some("Residential".into()),
                is_proxy: Some(false),
                subnet_devices: Some(0),
                organisation: Some("Comcast".into()),
            }),
            ipapi_is: None,
            abuseipdb_confidence: None,
            ..Default::default()
        };
        let engine = ScoringEngine::default();
        let missing = build_ai_service(
            &engine,
            "claude",
            "Claude",
            Some(&us_res),
            None,
            &clean_bundle,
            None,
            clean_eps.clone(),
            None,
        );
        assert_eq!(missing.exit_ip, None, "no service trace, no service exit");
        assert_eq!(missing.exit_country_code, None);
        assert_eq!(missing.ptr_hostname, None);
        assert_eq!(missing.dnsbl_total, 0);
        assert_eq!(missing.endpoints.len(), 2);
        let good = build_ai_service(
            &engine,
            "claude",
            "Claude · Claude Code",
            Some(&us_res),
            Some(&ServiceTrace::new(
                "claude.ai",
                parse_trace(&format!("ip={}", us_res.ip), "claude.ai", 1),
            )),
            &clean_bundle,
            Some("America/Los_Angeles"),
            clean_eps,
            None,
        );
        assert_eq!(good.score, 100);
        assert!(good.ip_type.contains("住宅"));
        assert!(!good.cf_challenged);
        assert_eq!(
            good.breakdown.as_ref().map(|b| b.ip_purity_score),
            Some(100)
        );

        // Real-world Vultr SG VPS returning cf-mitigated: challenge & proxycheck risk=33
        let challenged_eps = vec![
            AiEndpointProbe {
                name: "Claude Web".into(),
                host: "claude.ai".into(),
                reachable: true,
                status_code: Some(403),
                latency_ms: Some(450),
                timing: None,
                cf_mitigated: Some("challenge".into()),
                geo_blocked: false,
                error: None,
            },
            AiEndpointProbe {
                name: "Anthropic API".into(),
                host: "api.anthropic.com".into(),
                reachable: true,
                status_code: Some(401),
                latency_ms: Some(380),
                timing: None,
                cf_mitigated: None,
                geo_blocked: false,
                error: None,
            },
        ];
        let vultr_bundle = IpThreatBundle {
            ptr: Some("192.0.2.1.vultrusercontent.com".into()),
            dnsbl_hits: 0,
            dnsbl_total: 13,
            dnsbl_queried: 13,
            tor_exit: false,
            proxycheck: Some(ProxyCheckInfo {
                risk_score: Some(33),
                ip_type: Some("Hosting".into()),
                is_proxy: Some(false),
                subnet_devices: Some(5),
                organisation: Some("Vultr Holdings, LLC".into()),
            }),
            ipapi_is: None,
            abuseipdb_confidence: None,
            ..Default::default()
        };
        let sg_vultr = IpGeoSummary {
            ip: "149.28.155.247".into(),
            country: Some("Singapore".into()),
            country_code: Some("SG".into()),
            asn: Some("AS20473".into()),
            org: Some("Vultr Holdings, LLC".into()),
            timezone: Some("Asia/Singapore".into()),
            is_hosting: Some(true),
            is_proxy: Some(false),
            ..us_res
        };
        let evaluate = |endpoints| {
            build_ai_service(
                &engine,
                "claude",
                "Claude · Claude Code",
                Some(&sg_vultr),
                Some(&ServiceTrace::new(
                    "claude.ai",
                    parse_trace(&format!("ip={}", sg_vultr.ip), "claude.ai", 1),
                )),
                &vultr_bundle,
                Some("Asia/Singapore"),
                endpoints,
                None,
            )
        };
        let vultr_eval = evaluate(challenged_eps.clone());
        let mut instrumented = challenged_eps;
        instrumented[0].timing = Some(core_model::probe::EndpointTiming {
            attempts: 2,
            redirected: false,
            first_redirect: None,
            login_page: false,
            same_trace_connection: Some(true),
            wait_ms: 1800,
            connection_ms: None,
            dns_ms: None,
            headers_ms: 450,
        });
        let measured_eval = evaluate(instrumented);
        assert_eq!(vultr_eval.score, measured_eval.score);
        assert_eq!(vultr_eval.score_reasons, measured_eval.score_reasons);
        assert_eq!(
            serde_json::to_value(&vultr_eval.breakdown).unwrap(),
            serde_json::to_value(&measured_eval.breakdown).unwrap()
        );
        assert!(vultr_eval.cf_challenged);
        assert!(vultr_eval.ip_type.contains("机房"));
        assert!(
            vultr_eval.score <= 60,
            "Vultr VPS with cf-mitigated: challenge and risk=33 should score <=60, got {}",
            vultr_eval.score
        );
    }

    #[test]
    fn smooth_latency_and_jitter_curves_eliminate_cliff_jumps() {
        let engine = ScoringEngine::default();
        assert_eq!(engine.smooth_latency_penalty(250, 12), 0);
        assert_eq!(engine.smooth_latency_penalty(400, 12), 0);
        let p_1790 = engine.smooth_latency_penalty(1790, 12);
        let p_1810 = engine.smooth_latency_penalty(1810, 12);
        assert!(
            (p_1810 - p_1790).abs() <= 1,
            "crossing 1800ms must not cause a 7-point cliff: {p_1790} vs {p_1810}"
        );
        assert_eq!(engine.smooth_latency_penalty(2600, 12), 12);
        assert_eq!(engine.smooth_latency_penalty(5000, 12), 12);

        assert_eq!(engine.smooth_jitter_penalty(25), 0);
        let j_95 = engine.smooth_jitter_penalty(95);
        let j_105 = engine.smooth_jitter_penalty(105);
        assert!((j_105 - j_95).abs() <= 1);
        assert_eq!(engine.smooth_jitter_penalty(350), 6);
    }

    #[test]
    fn same_ip_stabilizer_dampens_rtt_wobble_without_hiding_risk_or_regressing_status() {
        let engine = ScoringEngine::default();
        let make_report = |ip: &str,
                           latency_ms: u64,
                           jitter_ms: u64,
                           challenged: bool,
                           abuser: Option<bool>|
         -> AiReadinessReport {
            let p = engine.effective_policy();
            let net_lat_pen = engine.smooth_latency_penalty(latency_ms, p.network_latency_max_penalty);
            let net_jit_pen = engine.smooth_jitter_penalty_with_max(jitter_ms, p.jitter_max_penalty);
            let svc_lat_pen = engine.smooth_latency_penalty(latency_ms, p.service_latency_max_penalty);
            let abuse_pen = if abuser == Some(true) { 20 } else { 0 };
            let net_score = (100 - 14 - abuse_pen - net_lat_pen - net_jit_pen).clamp(0, 100) as u8;
            let waf_pen = if challenged { p.cf_waf_challenge_penalty } else { 0 };
            let claude_score = (100 - p.claude_hosting_penalty - waf_pen - svc_lat_pen).clamp(0, 100) as u8;
            let claude_status = ScoringEngine::service_status(
                Some(true),
                false,
                true,
                true,
                challenged,
                false,
                claude_score,
            );
            let risk_score = ScoringEngine::overall_risk_score(claude_score, 90, 88, 92);
            AiReadinessReport {
                scoring_version: SCORING_ENGINE_VERSION.to_string(),
                scoring_mode: ScoringProfileMode::Balanced,
                via_proxy: true,
                network_score: net_score,
                network_label: ScoringEngine::tier_label(net_score, "网络链路"),
                network_breakdown: Some(ScoreBreakdown {
                    ip_purity_score: (100 - 14 - abuse_pen) as u8,
                    gate_waf_score: 100,
                    link_quality_score: (100 - net_lat_pen - net_jit_pen) as u8,
                    deductions: vec![],
                }),
                network_reasons: Vec::new(),
                claude_score,
                gpt_score: 90,
                gemini_score: 88,
                antigravity_score: 92,
                exit_geo: Some(IpGeoSummary {
                    ip: ip.into(),
                    country: Some("Singapore".into()),
                    country_code: Some("SG".into()),
                    region: None,
                    city: None,
                    asn: None,
                    org: None,
                    timezone: None,
                    is_hosting: Some(true),
                    is_proxy: Some(false),
                    source: "test".into(),
                }),
                direct_exit: None,
                cloudflare_colo: Some("SIN".into()),
                avg_latency_ms: Some(latency_ms),
                jitter_ms: Some(jitter_ms),
                ptr_hostname: None,
                proxycheck_risk: None,
                proxycheck_type: Some("Hosting".into()),
                subnet_devices: None,
                ipapi_abuser: abuser,
                abuseipdb_confidence: None,
                dnsbl_hits: 0,
                dnsbl_total: 13,
                tor_exit: false,
                evidence_items: Vec::new(),
                action_hints: Vec::new(),
                risk_score,
                risk_label: ScoringEngine::tier_label(risk_score, "核心 AI 环境"),
                risk_reasons: Vec::new(),
                env_consistency: EnvConsistencyCheck {
                    local_timezone: None,
                    exit_timezone: None,
                    timezone_match: None,
                    local_locale: None,
                    exit_country_code: Some("SG".into()),
                    notes: Vec::new(),
                },
                services: vec![AiServiceReadiness {
                    id: "claude".into(),
                    name: "Claude".into(),
                    score: claude_score,
                    score_label: ScoringEngine::tier_label(claude_score, "Claude"),
                    breakdown: Some(ScoreBreakdown {
                        ip_purity_score: (100 - p.claude_hosting_penalty) as u8,
                        gate_waf_score: (100 - waf_pen) as u8,
                        link_quality_score: (100 - svc_lat_pen) as u8,
                        deductions: vec![],
                    }),
                    exit_trace: Some(ServiceExitTrace {
                        host: "claude.ai".into(),
                        country_code: Some("SG".into()),
                        address_family: Some(AddressFamily::Ipv4),
                        checked_at: Utc::now().to_rfc3339(),
                        error: None,
                    }),
                    exit_ip: Some(ip.into()),
                    exit_country_code: Some("SG".into()),
                    exit_colo: Some("SIN".into()),
                    ip_type: "机房 / 数据中心".into(),
                    cf_challenged: challenged,
                    ptr_hostname: None,
                    risk_source_score: None,
                    subnet_devices: None,
                    dnsbl_hits: 0,
                    dnsbl_total: 13,
                    tor_exit: false,
                    evidence_items: Vec::new(),
                    score_reasons: Vec::new(),
                    region_supported: Some(true),
                    region_note: String::new(),
                    status: claude_status,
                    official_status: None,
                    official_indicator: None,
                    endpoints: vec![AiEndpointProbe {
                        name: "Claude Web".into(),
                        host: "claude.ai".into(),
                        reachable: true,
                        status_code: Some(200),
                        latency_ms: Some(latency_ms),
                        timing: None,
                        cf_mitigated: challenged.then(|| "challenge".into()),
                        geo_blocked: false,
                        error: None,
                    }],
                    exit_evidence: None,
                    shadow_score: None,
                    smoothed_latency_ms: None,
                }],
                exit_evidence: None,
                direct_evidence: None,
                dual_stack_exit: None,
                shadow_score: None,
                generated_at: String::new(),
            }
        };

        // 1) Same IP + identical security state -> ONLY RTT/jitter wobble is smoothed;
        //    Warning status (<75 or cf_challenged) and 4-service mean risk_score are preserved.
        let prev = make_report("149.28.155.247", 400, 40, false, Some(false));
        let mut curr = make_report("149.28.155.247", 2200, 260, false, Some(false));
        let raw_net = curr.network_score;
        let raw_claude = curr.claude_score;
        assert_eq!(curr.services[0].status, CheckStatus::Warning); // score 70 < 75 => Warning
        stabilize_same_ip_report(&prev, &mut curr);
        assert!(curr.avg_latency_ms.unwrap() < 2200 && curr.avg_latency_ms.unwrap() > 400);
        assert!(curr.jitter_ms.unwrap() < 260 && curr.jitter_ms.unwrap() > 40);
        assert!(curr.network_score > raw_net);
        assert!(curr.claude_score > raw_claude);
        // Score is 74 (< 75) -> must remain Warning (NOT overwritten to Ok by old >=70 bug)
        assert_eq!(curr.services[0].score, 74);
        assert_eq!(curr.services[0].status, CheckStatus::Warning);
        // risk_score must remain the 4-service mean, never 5-way min with network_score
        assert_eq!(
            curr.risk_score,
            ScoringEngine::overall_risk_score(curr.claude_score, 90, 88, 92)
        );
        // IP purity & gate subscores are never altered by performance smoothing
        assert_eq!(curr.services[0].breakdown.as_ref().unwrap().ip_purity_score, 80);
        assert_eq!(curr.services[0].breakdown.as_ref().unwrap().gate_waf_score, 100);

        // 2) Missing exit_trace on previous report prevents service smoothing
        let mut legacy = prev.clone();
        legacy.services[0].exit_trace = None;
        let mut fresh = make_report("149.28.155.247", 2200, 260, false, Some(false));
        let expected_fresh_claude = fresh.claude_score;
        stabilize_same_ip_report(&legacy, &mut fresh);
        assert_eq!(fresh.claude_score, expected_fresh_claude);

        // 3) Different exit IP (node switched) -> NO smoothing, reflects new IP immediately
        let mut switched = make_report("73.15.20.1", 2200, 260, false, Some(false));
        let expected_switched = (switched.network_score, switched.claude_score);
        stabilize_same_ip_report(&prev, &mut switched);
        assert_eq!((switched.network_score, switched.claude_score), expected_switched);

        // 4) Same IP but new ipapi_abuser flag -> NO smoothing, immediate reflection
        let mut abused = make_report("149.28.155.247", 2200, 260, false, Some(true));
        let expected_abused_net = abused.network_score;
        stabilize_same_ip_report(&prev, &mut abused);
        assert_eq!(abused.network_score, expected_abused_net);
        assert_eq!(abused.avg_latency_ms, Some(2200));

        // 5) Same IP but WAF challenge newly appeared -> NO smoothing on Claude
        let mut waf_changed = make_report("149.28.155.247", 2200, 260, true, Some(false));
        let expected_waf_claude = waf_changed.claude_score;
        stabilize_same_ip_report(&prev, &mut waf_changed);
        assert_eq!(waf_changed.claude_score, expected_waf_claude);
    }

    #[test]
    fn e01_ip_classification_and_scoring_inputs_are_unified_without_false_residential() {
        let base_geo =
            |is_hosting: Option<bool>, asn: Option<&str>, org: Option<&str>| IpGeoSummary {
                ip: "73.15.20.1".into(),
                country: Some("United States".into()),
                country_code: Some("US".into()),
                region: None,
                city: None,
                asn: asn.map(String::from),
                org: org.map(String::from),
                timezone: Some("America/Los_Angeles".into()),
                is_hosting,
                is_proxy: None,
                source: "ipwho.is".into(),
            };

        // 1) Missing geo / unknown is_hosting -> 类型未知 (never non-hosting or residential)
        let unknown_none = classify_ip_signals(None, &IpThreatBundle::default(), false);
        assert_eq!(unknown_none.label, "类型未知");
        assert!(
            !unknown_none.is_hosting
                && !unknown_none.is_residential_confirmed
                && !unknown_none.conflict
        );

        let g_unknown = base_geo(None, Some("AS7922"), Some("Comcast Cable"));
        let unknown_flag = classify_ip_signals(Some(&g_unknown), &IpThreatBundle::default(), false);
        assert_eq!(unknown_flag.label, "类型未知");
        assert!(!unknown_flag.is_hosting && !unknown_flag.is_residential_confirmed);

        // 2) Bare is_hosting == Some(false) must NOT promote to residential
        let g_neg = base_geo(Some(false), Some("AS7922"), Some("Comcast Cable"));
        let neg_only = classify_ip_signals(Some(&g_neg), &IpThreatBundle::default(), false);
        assert_eq!(neg_only.label, "未标为机房（类型待确认）");
        assert!(!neg_only.label.contains("住宅"));
        assert!(!neg_only.is_hosting && !neg_only.is_residential_confirmed && !neg_only.conflict);

        // 3) Cloud ASN or hosting PTR overrides is_hosting == Some(false)
        let g_vultr = base_geo(Some(false), Some("AS20473"), Some("The Constant Company"));
        let cloud = classify_ip_signals(Some(&g_vultr), &IpThreatBundle::default(), false);
        assert_eq!(cloud.label, "机房 / 数据中心");
        assert!(cloud.is_hosting && !cloud.is_residential_confirmed);

        let ptr_dc = classify_ip_signals(
            Some(&g_neg),
            &IpThreatBundle {
                ptr: Some("192.0.2.1.vultrusercontent.com".into()),
                ..Default::default()
            },
            false,
        );
        assert_eq!(ptr_dc.label, "机房 / 数据中心");
        assert!(ptr_dc.is_hosting);

        // 4) Cross-source conflict (ISP/residential vs hosting/cloud) must be exposed explicitly
        let conflict_bundle = IpThreatBundle {
            ptr: Some("ec2-1-2-3-4.compute.amazonaws.com".into()),
            proxycheck: Some(ProxyCheckInfo {
                ip_type: Some("Residential".into()),
                is_proxy: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        };
        let conflict = classify_ip_signals(Some(&g_neg), &conflict_bundle, false);
        assert_eq!(conflict.label, "类型冲突（机房 / 住宅）");
        assert!(conflict.conflict && conflict.is_hosting && !conflict.is_residential_confirmed);

        // 5) Positive residential evidence without conflict -> 住宅 / 宽带 ISP
        let res_bundle = IpThreatBundle {
            proxycheck: Some(ProxyCheckInfo {
                ip_type: Some("Residential".into()),
                is_proxy: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        };
        let res = classify_ip_signals(Some(&g_neg), &res_bundle, false);
        assert_eq!(res.label, "住宅 / 宽带 ISP");
        assert!(res.is_residential_confirmed && !res.is_hosting && !res.conflict);

        // 6) Proxy & Tor precedence
        let tor = classify_ip_signals(
            Some(&g_neg),
            &IpThreatBundle {
                tor_exit: true,
                ..Default::default()
            },
            false,
        );
        assert_eq!(tor.label, "Tor 退出节点");
        assert!(tor.is_tor && !tor.is_residential_confirmed);

        // 7) Extra hosting keyword from ScoringPolicy aligns both display ip_type and scoring deduction
        let mut policy = ScoringPolicy::default();
        policy.extra_hosting_keywords.push("custom-vps-net".into());
        let engine = ScoringEngine::with_policy_and_mode(policy, ScoringProfileMode::Balanced);
        let g_custom = base_geo(Some(false), Some("AS64512"), Some("Custom-VPS-Net LLC"));
        let svc = build_ai_service(
            &engine,
            "claude",
            "Claude",
            Some(&g_custom),
            Some(&ServiceTrace::new(
                "claude.ai",
                parse_trace("ip=73.15.20.1\nloc=US", "claude.ai", 20),
            )),
            &IpThreatBundle::default(),
            Some("America/Los_Angeles"),
            vec![AiEndpointProbe {
                name: "Claude Web".into(),
                host: "claude.ai".into(),
                reachable: true,
                status_code: Some(200),
                latency_ms: Some(150),
                timing: None,
                cf_mitigated: None,
                geo_blocked: false,
                error: None,
            }],
            None,
        );
        assert_eq!(svc.ip_type, "机房 / 数据中心");
        assert!(
            svc.breakdown
                .as_ref()
                .is_some_and(|b| b.deductions.iter().any(|d| d.contains("机房 IP"))),
            "unified classification must also feed hosting penalty into scoring"
        );

        // 8) No misleading residential/保号 wording in low-tier label
        let low_label = ScoringEngine::tier_label(30, "Claude");
        assert!(!low_label.contains("住宅") && !low_label.contains("保号"));
    }

    #[tokio::test]
    async fn e02_intel_lookups_block_redirects_key_forwarding_bogon_and_mismatch() {
        let fx = crate::test_tls::LoopbackTlsFixture::start();
        let client = fx.strict_client();

        // Redirects must never be followed and API keys must never be forwarded
        assert!(
            fetch_abuseipdb_from(
                &client,
                &format!("{}/redirect", fx.trusted_base),
                "127.0.0.1",
                "1.1.1.1",
                "secret-abuse-key",
            )
            .await
            .is_none()
        );
        assert!(
            fetch_ipapi_is_from(
                &client,
                &format!("{}/redirect", fx.trusted_base),
                "127.0.0.1",
                "1.1.1.1",
                "secret-ipapi-key",
            )
            .await
            .is_none()
        );
        let traps = fx.traps_log();
        assert!(
            traps.is_empty(),
            "redirect trap must not receive API keys, got: {traps}"
        );

        // Bogon targets and plaintext http:// endpoints are rejected before sending
        assert!(
            fetch_proxycheck_from(&client, &fx.http_base, "127.0.0.1", "1.1.1.1")
                .await
                .is_none()
        );
        assert!(
            fetch_abuseipdb_from(
                &client,
                &format!("{}/abuse-ok", fx.trusted_base),
                "127.0.0.1",
                "10.0.0.1",
                "k",
            )
            .await
            .is_none()
        );
        assert!(
            fetch_ipapi_is_from(
                &client,
                &format!("{}/ipapi-ok", fx.trusted_base),
                "127.0.0.1",
                "127.0.0.1",
                "k",
            )
            .await
            .is_none()
        );

        // Mismatched echoed IP is rejected; matching echoed IP succeeds
        assert!(
            fetch_abuseipdb_from(
                &client,
                &format!("{}/abuse-wrong", fx.trusted_base),
                "127.0.0.1",
                "1.1.1.1",
                "k",
            )
            .await
            .is_none()
        );
        assert_eq!(
            fetch_abuseipdb_from(
                &client,
                &format!("{}/abuse-ok", fx.trusted_base),
                "127.0.0.1",
                "1.1.1.1",
                "k",
            )
            .await,
            Some(42)
        );
        assert!(
            fetch_ipapi_is_from(
                &client,
                &format!("{}/ipapi-wrong", fx.trusted_base),
                "127.0.0.1",
                "1.1.1.1",
                "k",
            )
            .await
            .is_none()
        );
        let ok_ipapi = fetch_ipapi_is_from(
            &client,
            &format!("{}/ipapi-ok", fx.trusted_base),
            "127.0.0.1",
            "1.1.1.1",
            "k",
        )
        .await
        .unwrap();
        assert_eq!(ok_ipapi.is_datacenter, Some(true));
        assert_eq!(ok_ipapi.asn_type.as_deref(), Some("hosting"));
        assert!(fx.traps_log().is_empty());
    }
}

#[cfg(test)]
mod exit_evidence_tests {
    use super::*;

    #[test]
    fn hosting_requires_positive_evidence_and_isp_cannot_override_cloud() {
        let mut geo: IpGeoSummary =
            serde_json::from_str(r#"{"ip":"192.0.2.1","source":"fixture"}"#).unwrap();
        let mut bundle = IpThreatBundle::default();
        for (value, expected) in [
            (None, "类型未知"),
            (Some(false), "未标为机房（类型待确认）"),
            (Some(true), "机房 / 数据中心"),
        ] {
            geo.is_hosting = value;
            let result = classify_ip_signals(Some(&geo), &bundle, false);
            assert_eq!(result.label, expected);
            assert_eq!(result.is_hosting, value == Some(true));
        }
        geo.is_hosting = Some(false);
        bundle.ipapi_is = Some(IpApiIsInfo {
            asn_type: Some("isp".into()),
            ..Default::default()
        });
        assert_eq!(
            classify_ip_signals(Some(&geo), &bundle, false).label,
            "ISP（住宅属性未确认）"
        );
        geo.asn = Some("AS20473".into());
        let result = classify_ip_signals(Some(&geo), &bundle, false);
        assert!(result.is_hosting && result.conflict && !result.is_residential_confirmed);
        assert_eq!(result.label, "类型冲突（机房 / ISP）");
        bundle.ipapi_is = None;
        bundle.proxycheck = Some(ProxyCheckInfo {
            ip_type: Some("Business".into()),
            ..Default::default()
        });
        assert!(!classify_ip_signals(None, &bundle, false).is_hosting);
        assert!(classify_ip_signals(None, &bundle, true).is_hosting);
    }

    #[test]
    fn e04_e05_service_host_isolation_and_measured_family_only() {
        let engine = ScoringEngine::default();
        let default_a_geo = IpGeoSummary {
            ip: "1.1.1.1".into(),
            country: Some("Japan".into()),
            country_code: Some("JP".into()),
            region: None,
            city: Some("Tokyo".into()),
            asn: Some("AS13335".into()),
            org: Some("Cloudflare".into()),
            timezone: Some("Asia/Tokyo".into()),
            is_hosting: Some(true),
            is_proxy: Some(true),
            source: "ipwho.is".into(),
        };
        let claude_b_geo = IpGeoSummary {
            ip: "2606:4700:4700::1111".into(),
            country: Some("United States".into()),
            country_code: Some("US".into()),
            region: None,
            city: None,
            asn: Some("AS7922".into()),
            org: Some("Comcast".into()),
            timezone: Some("America/Los_Angeles".into()),
            is_hosting: Some(false),
            is_proxy: Some(false),
            source: "ipwho.is".into(),
        };
        let claude_trace = ServiceTrace::new(
            "claude.ai",
            parse_trace("h=claude.ai\nip=2606:4700:4700::1111\nloc=US\ncolo=SFO", "claude.ai", 30),
        );
        let claude_bundle = IpThreatBundle {
            dnsbl_outcome: SourceOutcome::Unsupported,
            dnsbl_reason: Some("ipv6_unsupported".into()),
            ..Default::default()
        };
        let ep = vec![AiEndpointProbe {
            name: "Endpoint".into(),
            host: "example.invalid".into(),
            reachable: true,
            status_code: Some(200),
            latency_ms: Some(120),
            timing: None,
            cf_mitigated: None,
            geo_blocked: false,
            error: None,
        }];

        let claude = build_ai_service(
            &engine,
            "claude",
            "Claude",
            Some(&claude_b_geo),
            Some(&claude_trace),
            &claude_bundle,
            None,
            ep.clone(),
            None,
        );
        assert_eq!(claude.measured_exit(), Some("2606:4700:4700::1111"));
        assert_eq!(
            claude.exit_trace.as_ref().unwrap().address_family,
            Some(AddressFamily::Ipv6)
        );
        let c_ev = claude.exit_evidence.as_ref().unwrap();
        assert_eq!(c_ev.target.kind, ObservationTargetKind::ServiceHost);
        assert_eq!(c_ev.target.address_family, AddressFamily::Ipv6);
        assert!(c_ev.target.proves_live_exit);
        assert_eq!(
            c_ev.verdict.location.observed_country_code.as_deref(),
            Some("US")
        );
        assert_eq!(c_ev.verdict.reputation.dnsbl_hits, None);

        // Gemini has no trace: must NOT borrow default_a_geo even if passed in
        let gemini = build_ai_service(
            &engine,
            "gemini",
            "Google Gemini",
            Some(&default_a_geo),
            None,
            &IpThreatBundle {
                tor_exit: true,
                ..Default::default()
            },
            None,
            ep,
            None,
        );
        assert_eq!(gemini.measured_exit(), None);
        assert!(gemini.exit_ip.is_none());
        assert!(gemini.exit_country_code.is_none());
        assert!(!gemini.tor_exit);
        let g_ev = gemini.exit_evidence.as_ref().unwrap();
        assert_eq!(g_ev.target.kind, ObservationTargetKind::ServiceHost);
        assert!(!g_ev.target.proves_live_exit);
        assert_eq!(g_ev.target.address_family, AddressFamily::Unknown);
        assert_eq!(g_ev.verdict.location.observed_country_code, None);
        assert_eq!(g_ev.verdict.proxy_attribute.vpn_or_proxy, None);
        let resp = g_ev.verdict.service_response.as_ref().unwrap();
        assert_eq!(resp.endpoints_reachable, 1);
        assert!(!resp.exit_observed);
        assert_eq!(resp.exit_address_family, AddressFamily::Unknown);
    }
}

#[cfg(test)]
mod endpoint_tests;
