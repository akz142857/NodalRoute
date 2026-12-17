use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use core_model::{
    AiEndpointProbe, AiReadinessReport, AiServiceReadiness, CheckStatus, EnvConsistencyCheck,
    EvidenceItem, ExternalServiceStatus, IpGeoSummary, PolicyEndpointDef, RouteResult,
    ScoreBreakdown, ScoringPolicy, ScoringProfileMode, ServiceExitTrace, ServiceIncidentItem,
    ServiceStatusBoardReport, TraceFailure,
};
use futures_util::future::join_all;
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::{
    build_http_client, detect_hosting_by_asn_or_org, detect_hosting_ptr, detect_local_locale,
    detect_local_timezone,
    exit::short_reqwest_err,
    fetch_ip_geo,
    intel::{check_all_dnsbl, doh_lookup_ptr},
    is_bogon_ip,
    scoring::{NetworkScoreInput, ScoringEngine, ServiceScoreInput},
};

/// Optional user-supplied (BYOK) commercial threat-intel API keys loaded from macOS Keychain.
#[derive(Debug, Default, Clone)]
pub struct ThreatIntelKeys {
    pub ipapi_is_key: Option<String>,
    pub abuseipdb_key: Option<String>,
}

struct StatusSource {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    summary_url: &'static str,
    page_url: &'static str,
}

const STATUS_SOURCES: &[StatusSource] = &[
    StatusSource {
        id: "claude",
        name: "Anthropic / Claude",
        category: "AI",
        summary_url: "https://status.anthropic.com/api/v2/summary.json",
        page_url: "https://status.anthropic.com",
    },
    StatusSource {
        id: "openai",
        name: "OpenAI / ChatGPT",
        category: "AI",
        summary_url: "https://status.openai.com/api/v2/summary.json",
        page_url: "https://status.openai.com",
    },
    StatusSource {
        id: "github",
        name: "GitHub",
        category: "开发",
        summary_url: "https://www.githubstatus.com/api/v2/summary.json",
        page_url: "https://www.githubstatus.com",
    },
    StatusSource {
        id: "cloudflare",
        name: "Cloudflare",
        category: "云与网络",
        summary_url: "https://www.cloudflarestatus.com/api/v2/summary.json",
        page_url: "https://www.cloudflarestatus.com",
    },
    StatusSource {
        id: "vercel",
        name: "Vercel",
        category: "云与网络",
        summary_url: "https://www.vercel-status.com/api/v2/summary.json",
        page_url: "https://www.vercel-status.com",
    },
    StatusSource {
        id: "discord",
        name: "Discord",
        category: "社区",
        summary_url: "https://discordstatus.com/api/v2/summary.json",
        page_url: "https://discordstatus.com",
    },
    StatusSource {
        id: "npmjs",
        name: "npm Registry",
        category: "开发",
        summary_url: "https://status.npmjs.org/api/v2/summary.json",
        page_url: "https://status.npmjs.org",
    },
    StatusSource {
        id: "linear",
        name: "Linear",
        category: "开发",
        summary_url: "https://linearstatus.com/api/v2/summary.json",
        page_url: "https://linearstatus.com",
    },
];

#[derive(Debug, Clone)]
struct CfTraceInfo {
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

#[derive(Debug, Clone, Default)]
struct IpThreatBundle {
    ptr: Option<String>,
    dnsbl_hits: usize,
    /// Sources that returned an answer (not timed out or refused).
    dnsbl_total: usize,
    /// Sources queried. Zero means DNSBL does not apply (IPv6 or no IP).
    dnsbl_queried: usize,
    tor_exit: bool,
    proxycheck: Option<ProxyCheckInfo>,
    ipapi_is: Option<IpApiIsInfo>,
    abuseipdb_confidence: Option<u8>,
}

struct ServiceTrace {
    source: ServiceExitTrace,
    sample: Option<CfTraceInfo>,
}

impl ServiceTrace {
    async fn probe(client: &reqwest::Client, host: &str) -> Self {
        let url = format!("https://{host}/cdn-cgi/trace");
        Self::new(host, fetch_cf_trace(client, &url).await)
    }

    fn new(host: &str, result: Result<CfTraceInfo, TraceFailure>) -> Self {
        Self {
            source: ServiceExitTrace {
                host: host.into(),
                checked_at: Utc::now().to_rfc3339(),
                country_code: result.as_ref().ok().and_then(|t| t.loc.clone()),
                error: result.as_ref().err().copied(),
            },
            sample: result.ok(),
        }
    }
}

/// ISO 3166-1 alpha-3 to alpha-2 pairs from ICU's ISO country list.
fn countries() -> impl Iterator<Item = (&'static str, &'static str)> {
    include_str!("iso3166.txt")
        .split_ascii_whitespace()
        .filter_map(|pair| pair.split_once(':'))
}

pub fn country_from_alpha3(code: &str) -> Option<String> {
    countries().find_map(|(three, two)| (code == three).then(|| two.to_owned()))
}

fn region(code: &str) -> Option<String> {
    countries().find_map(|(_, two)| code.eq_ignore_ascii_case(two).then(|| two.to_owned()))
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
        ip: ip.to_string(),
        loc: map.get("loc").and_then(|s| region(s)),
        colo: code("colo", 3),
        latency_ms,
        jitter_ms: None,
    })
}

async fn fetch_cf_trace_once(
    client: &reqwest::Client,
    url: &str,
) -> Result<CfTraceInfo, TraceFailure> {
    let start = Instant::now();
    let resp = client.get(url).send().await.map_err(|e| {
        if e.is_timeout() {
            TraceFailure::Timeout
        } else {
            TraceFailure::Unavailable
        }
    })?;
    if !complete_probe_response(&resp) || resp.url().as_str() != url {
        return Err(TraceFailure::Unavailable);
    }
    let host = resp
        .url()
        .host_str()
        .ok_or(TraceFailure::InvalidResponse)?
        .to_owned();
    let bytes = crate::probe_body(resp, 512 * 1024).await.map_err(|err| match err {
        crate::ProbeBodyError::Read(e) if e.is_timeout() => TraceFailure::Timeout,
        crate::ProbeBodyError::Read(_) => TraceFailure::Unavailable,
        crate::ProbeBodyError::TooLarge => TraceFailure::InvalidResponse,
    })?;
    let body = std::str::from_utf8(&bytes).map_err(|_| TraceFailure::InvalidResponse)?;
    parse_trace(body, &host, start.elapsed().as_millis() as u64)
}

async fn fetch_cf_trace(client: &reqwest::Client, url: &str) -> Result<CfTraceInfo, TraceFailure> {
    if let Ok(info) = fetch_cf_trace_once(client, url).await {
        return Ok(info);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    fetch_cf_trace_once(client, url).await
}

/// Warm up the client, then measure the difference between two HTTP HEAD timings.
async fn fetch_cf_trace_with_jitter(client: &reqwest::Client, url: &str) -> Option<CfTraceInfo> {
    // Only the generic network probe may use a different host as fallback.
    let mut first = match fetch_cf_trace(client, url).await {
        Ok(info) => info,
        Err(_) => fetch_cf_trace_once(client, "https://1.1.1.1/cdn-cgi/trace")
            .await
            .ok()?,
    };
    let mut warm_samples = Vec::with_capacity(2);
    for _ in 0..2 {
        let t0 = Instant::now();
        if client.head(url).send().await.is_ok() {
            warm_samples.push(t0.elapsed().as_millis() as u64);
        }
    }
    if warm_samples.len() == 2 {
        let hi = warm_samples[0].max(warm_samples[1]);
        let lo = warm_samples[0].min(warm_samples[1]);
        first.jitter_ms = Some(hi - lo);
        first.latency_ms = (warm_samples[0] + warm_samples[1]) / 2;
    }
    Some(first)
}

/// Queries `proxycheck.io` (zero-key public tier) for real IP risk score (0-100),
/// infrastructure type (`Hosting`/`VPN`/`Residential`), and subnet neighbor proxy count.
async fn fetch_proxycheck(client: &reqwest::Client, ip: &str) -> Option<ProxyCheckInfo> {
    let url = format!("https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = crate::probe_json(resp).await.ok()?;
    if val.get("status").and_then(|v| v.as_str()) != Some("ok") {
        return None;
    }
    let rec = val.get(ip)?;
    Some(ProxyCheckInfo {
        risk_score: rec
            .get("risk")
            .and_then(|v| v.as_u64())
            .map(|n| n.min(100) as u8),
        ip_type: rec
            .get("type")
            .and_then(|v| v.as_str())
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
            .map(|s| s.to_string()),
    })
}

/// Optional BYOK `ipapi.is` deep threat-intel lookup (1000/day free key).
async fn fetch_ipapi_is(client: &reqwest::Client, ip: &str, key: &str) -> Option<IpApiIsInfo> {
    let url = format!("https://api.ipapi.is/?q={ip}&key={key}");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = crate::probe_json(resp).await.ok()?;
    Some(IpApiIsInfo {
        is_datacenter: val.get("is_datacenter").and_then(|v| v.as_bool()),
        is_vpn: val.get("is_vpn").and_then(|v| v.as_bool()),
        is_proxy: val.get("is_proxy").and_then(|v| v.as_bool()),
        is_tor: val.get("is_tor").and_then(|v| v.as_bool()),
        is_abuser: val.get("is_abuser").and_then(|v| v.as_bool()),
        asn_type: val
            .pointer("/asn/type")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    })
}

/// Optional BYOK `AbuseIPDB` v2 lookup returning real 0-100 `abuseConfidenceScore`.
async fn fetch_abuseipdb(client: &reqwest::Client, ip: &str, key: &str) -> Option<u8> {
    let url = format!("https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90");
    let resp = client
        .get(&url)
        .header("Key", key)
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = crate::probe_json(resp).await.ok()?;
    val.pointer("/data/abuseConfidenceScore")
        .and_then(|v| v.as_u64())
        .map(|n| n.min(100) as u8)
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

pub async fn probe_ai_readiness_with_keys(
    proxy_port: Option<u16>,
    keys: &ThreatIntelKeys,
) -> RouteResult<AiReadinessReport> {
    probe_ai_readiness_with_options(
        proxy_port,
        keys,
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

/// 5-layer real empirical evaluation for Network quality, Claude/Claude Code, ChatGPT/Codex, Gemini & Antigravity:
/// 1) Real HTTP/WAF/Geo-gate probing (`cf-mitigated: challenge`, `401` vs `403` geo-block)
/// 2) Real threat-intel APIs (`proxycheck.io` risk/type/subnet + `ip-api.com` + optional BYOK `ipapi.is`/`AbuseIPDB`)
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
    // Keep the shared pool for endpoint checks. A second connection to the
    // same host can make live route attribution ambiguous for the guard.
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if attempt
            .previous()
            .first()
            .is_some_and(|u| u.path() == "/cdn-cgi/trace")
        {
            attempt.stop()
        } else {
            reqwest::redirect::Policy::default().redirect(attempt)
        }
    });
    let client = crate::build_http_client_with_redirect(proxy_port, 10, redirects)?;
    let direct_client = proxy_port.map(|_| build_http_client(None, 6)).transpose()?;
    // Cap concurrent TLS handshakes to prevent self-inflicted timeout bursts on high-RTT links
    let sem = Arc::new(Semaphore::new(6));

    let geo_fut = fetch_ip_geo(&client, None);
    let direct_geo_fut = async {
        match direct_client.as_ref() {
            Some(client) => fetch_ip_geo(client, None).await,
            None => None,
        }
    };
    let cf_default_fut =
        fetch_cf_trace_with_jitter(&client, "https://www.cloudflare.com/cdn-cgi/trace");
    let claude_trace_fut = ServiceTrace::probe(&client, "claude.ai");
    let gpt_trace_fut = ServiceTrace::probe(&client, "chatgpt.com");

    let claude_defs = endpoints_for_service(policy, "claude");
    let openai_defs = endpoints_for_service(policy, "openai");
    let gemini_defs = endpoints_for_service(policy, "gemini");
    let antigravity_defs = endpoints_for_service(policy, "antigravity");

    let claude_eps_fut = join_all(
        claude_defs
            .iter()
            .map(|ep| probe_ai_endpoint(&client, &sem, &ep.name, &ep.url, ep.is_api_endpoint)),
    );
    let openai_eps_fut = join_all(
        openai_defs
            .iter()
            .map(|ep| probe_ai_endpoint(&client, &sem, &ep.name, &ep.url, ep.is_api_endpoint)),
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
    let claude_status_fut = fetch_single_status(&client, &STATUS_SOURCES[0]);
    let openai_status_fut = fetch_single_status(&client, &STATUS_SOURCES[1]);

    let (
        mut exit_geo,
        direct_exit,
        cf_default,
        claude_trace,
        gpt_trace,
        claude_eps,
        openai_eps,
        gemini_eps,
        antigravity_eps,
        claude_status,
        openai_status,
    ) = tokio::join!(
        geo_fut,
        direct_geo_fut,
        cf_default_fut,
        claude_trace_fut,
        gpt_trace_fut,
        claude_eps_fut,
        openai_eps_fut,
        gemini_eps_fut,
        antigravity_eps_fut,
        claude_status_fut,
        openai_status_fut
    );

    let direct_exit = if proxy_port.is_some() {
        direct_exit
    } else {
        exit_geo.clone()
    };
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
    let geo_requests = join_all(extra_ips.iter().map(|ip| async {
        let g = fetch_ip_geo(&client, Some(ip)).await;
        (ip.clone(), g)
    }));
    let mut all_ips: Vec<String> = Vec::new();
    if let Some(ref ip) = default_ip {
        all_ips.push(ip.clone());
    }
    for ip in &extra_ips {
        if !all_ips.contains(ip) {
            all_ips.push(ip.clone());
        }
    }

    // Concurrent multi-source threat intelligence for every unique observed exit IP
    let intel_requests = join_all(all_ips.iter().map(|ip_s| {
        let client_ref = &client;
        let ipapi_key = keys.ipapi_is_key.clone();
        let abuse_key = keys.abuseipdb_key.clone();
        async move {
            let parsed = IpAddr::from_str(ip_s).ok();
            let bogon = parsed.is_some_and(is_bogon_ip);
            if bogon {
                return (ip_s.clone(), IpThreatBundle::default());
            }

            let ptr_fut = async {
                match parsed {
                    Some(addr) => doh_lookup_ptr(client_ref, addr).await,
                    None => None,
                }
            };
            let dnsbl_fut = async {
                match parsed {
                    Some(IpAddr::V4(v4)) => check_all_dnsbl(client_ref, v4).await,
                    _ => Vec::new(),
                }
            };
            let pc_fut = fetch_proxycheck(client_ref, ip_s);
            let ipapi_fut = async {
                match ipapi_key.as_deref().filter(|k| !k.trim().is_empty()) {
                    Some(k) => fetch_ipapi_is(client_ref, ip_s, k.trim()).await,
                    None => None,
                }
            };
            let abuse_fut = async {
                match abuse_key.as_deref().filter(|k| !k.trim().is_empty()) {
                    Some(k) => fetch_abuseipdb(client_ref, ip_s, k.trim()).await,
                    None => None,
                }
            };

            let (ptr, dnsbl_entries, proxycheck, ipapi_is, abuseipdb_confidence) =
                tokio::join!(ptr_fut, dnsbl_fut, pc_fut, ipapi_fut, abuse_fut);

            let dnsbl_total = crate::intel::answered(&dnsbl_entries);
            let dnsbl_queried = dnsbl_entries.len();
            let dnsbl_hits = dnsbl_entries.iter().filter(|d| d.listed).count();
            let tor_exit = dnsbl_entries
                .iter()
                .any(|d| d.listed && d.zone.contains("tor"))
                || ipapi_is.as_ref().and_then(|x| x.is_tor) == Some(true);

            (
                ip_s.clone(),
                IpThreatBundle {
                    ptr,
                    dnsbl_hits,
                    dnsbl_total,
                    dnsbl_queried,
                    tor_exit,
                    proxycheck,
                    ipapi_is,
                    abuseipdb_confidence,
                },
            )
        }
    }));
    // Both sets depend on exit addresses, neither depends on the other's results.
    let (extra_geos_vec, intel_vec) = tokio::join!(geo_requests, intel_requests);

    let mut extra_geos: HashMap<String, IpGeoSummary> = extra_geos_vec
        .into_iter()
        .filter_map(|(k, v)| v.map(|g| (k, g)))
        .collect();

    let mut intel_map: HashMap<String, IpThreatBundle> = HashMap::new();
    for (ip_s, bundle) in intel_vec {
        let confirmed_hosting = bundle.ptr.as_deref().is_some_and(detect_hosting_ptr)
            || bundle
                .proxycheck
                .as_ref()
                .and_then(|p| p.ip_type.as_deref())
                .is_some_and(|t| t.eq_ignore_ascii_case("hosting"))
            || bundle.ipapi_is.as_ref().and_then(|i| i.is_datacenter) == Some(true);
        let confirmed_proxy = bundle.proxycheck.as_ref().and_then(|p| p.is_proxy) == Some(true)
            || bundle.ipapi_is.as_ref().and_then(|i| i.is_vpn) == Some(true)
            || bundle.ipapi_is.as_ref().and_then(|i| i.is_proxy) == Some(true);

        if confirmed_hosting {
            if let Some(ref mut g) = exit_geo
                && g.ip == ip_s
            {
                g.is_hosting = Some(true);
            }
            if let Some(g) = extra_geos.get_mut(&ip_s) {
                g.is_hosting = Some(true);
            }
        }
        if confirmed_proxy {
            if let Some(ref mut g) = exit_geo
                && g.ip == ip_s
            {
                g.is_proxy = Some(true);
            }
            if let Some(g) = extra_geos.get_mut(&ip_s) {
                g.is_proxy = Some(true);
            }
        }
        intel_map.insert(ip_s, bundle);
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

    let engine = ScoringEngine::with_policy_and_mode(policy.clone(), mode);
    let claude_svc = build_ai_service(
        &engine,
        "claude",
        "Claude · Claude Code",
        resolve_service_geo(&claude_trace),
        Some(&claude_trace),
        bundle_for(&claude_trace),
        local_timezone.as_deref(),
        claude_eps,
        Some(&claude_status),
    );
    let gpt_svc = build_ai_service(
        &engine,
        "openai",
        "ChatGPT · Codex",
        resolve_service_geo(&gpt_trace),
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
        cf_default.as_ref().map(|c| c.latency_ms)
    } else {
        Some(latencies.iter().sum::<u64>() / latencies.len() as u64)
    };
    let jitter_ms = cf_default.as_ref().and_then(|c| c.jitter_ms);

    let default_trace = cf_default.as_ref().filter(|c| Some(&c.ip) == default_ip.as_ref());
    let (network_score, network_label, network_breakdown, network_reasons, net_evidence) =
        evaluate_network_score(
            &engine,
            proxy_port.is_some(),
            exit_geo.as_ref(),
            direct_exit.as_ref(),
            default_trace,
            avg_latency_ms,
            jitter_ms,
            default_bundle,
            &services,
        );

    // Build actionable network strengthening hints driven strictly by observed real evidence
    let mut action_hints = Vec::new();
    let claude_challenged = services.first().is_some_and(|s| s.cf_challenged);
    let any_hosting = exit_geo.as_ref().and_then(|g| g.is_hosting) == Some(true);
    if claude_challenged || any_hosting {
        action_hints.push(
            "当前出口被实测为机房 IP 或触发 Cloudflare `cf-mitigated: challenge`：建议在下方「链式落地代理」中将住宅节点（如 US-Residential）挂载到高速中转节点后方，兼顾低延迟与纯净住宅出口。".to_string(),
        );
    }
    if jitter_ms.is_some_and(|j| j > 80) || avg_latency_ms.is_some_and(|m| m > 900) {
        action_hints.push(
            "检测到较高链路延迟或抖动：建议开启「阻断 UDP/443 QUIC 回落稳定 TCP」与「TCP Fast Open」，并优先使用低延迟中转节点。".to_string(),
        );
    }
    if default_bundle.dnsbl_hits > 0 || default_bundle.tor_exit {
        action_hints.push(
            "出口 IP 命中黑名单或 Tor 出口库：强烈建议立即切换节点或绑定独立住宅落地 IP。".to_string(),
        );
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

    let risk_score = ((u16::from(claude_score)
        + u16::from(gpt_score)
        + u16::from(gemini_score)
        + u16::from(antigravity_score))
        / 4) as u8;
    let risk_label = ScoringEngine::tier_label(risk_score, "核心 AI 环境");
    let mut risk_reasons = Vec::new();
    for s in &services {
        if let Some(first) = s.score_reasons.first() {
            risk_reasons.push(format!("{}: {}", s.name, first));
        }
    }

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
        generated_at: Utc::now().to_rfc3339(),
    })
}

fn classify_ip_type(geo: Option<&IpGeoSummary>, bundle: &IpThreatBundle) -> String {
    if bundle.tor_exit {
        return "Tor 退出节点".to_string();
    }
    if let Some(ref ipapi) = bundle.ipapi_is {
        if ipapi.is_vpn == Some(true) || ipapi.is_proxy == Some(true) {
            return "VPN / 公开代理".to_string();
        }
        if ipapi.is_datacenter == Some(true)
            || ipapi.asn_type.as_deref() == Some("hosting")
        {
            return "机房 / 数据中心".to_string();
        }
        if ipapi.asn_type.as_deref() == Some("isp") && ipapi.is_datacenter == Some(false) {
            return "住宅 / 宽带 ISP".to_string();
        }
    }
    if let Some(ref pc) = bundle.proxycheck {
        if pc.is_proxy == Some(true) {
            return format!(
                "代理 / {}",
                pc.ip_type.as_deref().unwrap_or("VPN")
            );
        }
        if let Some(ref t) = pc.ip_type {
            let lower = t.to_ascii_lowercase();
            if lower.contains("hosting") || lower.contains("business") || lower.contains("vpn") {
                return format!("机房 / {t}");
            }
            if lower.contains("residential") || lower.contains("wireless") {
                return format!("住宅 / {t}");
            }
        }
    }
    let Some(g) = geo else {
        return "未知类型".to_string();
    };
    if g.is_proxy == Some(true) {
        return "公开代理 / VPN".to_string();
    }
    if g.is_hosting == Some(true)
        || detect_hosting_by_asn_or_org(g.asn.as_deref(), g.org.as_deref())
        || bundle.ptr.as_deref().is_some_and(detect_hosting_ptr)
    {
        return "机房 / 数据中心".to_string();
    }
    if g.is_hosting == Some(false) {
        return "住宅 / 宽带 ISP".to_string();
    }
    "待确认（未证实住宅）".to_string()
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
) -> (u8, String, ScoreBreakdown, Vec<String>, Vec<EvidenceItem>) {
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

    evidence.push(EvidenceItem {
        label: "国际 DNSBL / Tor 黑名单".to_string(),
        value: if bundle.dnsbl_queried == 0 {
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

    let outcome = engine.score_network(&NetworkScoreInput {
        via_proxy,
        proxycheck_risk: bundle
            .proxycheck
            .as_ref()
            .map(|p| p.risk_score.unwrap_or(0)),
        proxycheck_type: bundle.proxycheck.as_ref().and_then(|p| p.ip_type.as_deref()),
        proxycheck_subnet_devices: bundle
            .proxycheck
            .as_ref()
            .and_then(|p| p.subnet_devices)
            .unwrap_or(0),
        geo_is_proxy: exit_geo.is_some_and(|g| g.is_proxy == Some(true)),
        geo_is_hosting: exit_geo.is_some_and(|g| g.is_hosting == Some(true)),
        geo_org_hint: exit_geo.and_then(|g| g.org.as_deref().or(g.asn.as_deref())),
        dnsbl_hits: bundle.dnsbl_hits,
        tor_exit: bundle.tor_exit,
        ipapi_abuser: bundle.ipapi_is.as_ref().and_then(|i| i.is_abuser) == Some(true),
        abuseipdb_confidence: bundle.abuseipdb_confidence,
        avg_latency_ms,
        jitter_ms,
        same_cn_direct_exit,
        cf_trace_ok: cf_trace.is_some(),
        failed_endpoints: total_eps.saturating_sub(ok_eps),
        total_endpoints: total_eps,
    });

    (
        outcome.score,
        outcome.label,
        outcome.breakdown,
        outcome.reasons,
        evidence,
    )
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

    let ip_type = classify_ip_type(geo, bundle);
    let is_hosting = geo.is_some_and(|g| {
        g.is_hosting == Some(true)
            || detect_hosting_by_asn_or_org(g.asn.as_deref(), g.org.as_deref())
            || engine.matches_extra_hosting_keyword(g.asn.as_deref(), g.org.as_deref())
    }) || bundle.ptr.as_deref().is_some_and(detect_hosting_ptr)
        || bundle
            .proxycheck
            .as_ref()
            .and_then(|p| p.ip_type.as_deref())
            .is_some_and(|t| t.eq_ignore_ascii_case("hosting"))
        || bundle.ipapi_is.as_ref().and_then(|i| i.is_datacenter) == Some(true);
    let is_proxy = geo.is_some_and(|g| g.is_proxy == Some(true))
        || bundle.proxycheck.as_ref().and_then(|p| p.is_proxy) == Some(true)
        || bundle.ipapi_is.as_ref().and_then(|i| i.is_vpn) == Some(true)
        || bundle.ipapi_is.as_ref().and_then(|i| i.is_proxy) == Some(true);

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

    let outcome = engine.score_service(&ServiceScoreInput {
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
    });

    let final_score = outcome.score;
    let any_ok = endpoints.iter().any(|e| e.reachable);
    let all_ok = endpoints.iter().all(|e| e.reachable);
    let status = if region_supported == Some(false) || any_geo_blocked || !any_ok || final_score < 50 {
        CheckStatus::Error
    } else if !all_ok || cf_challenged || official_degraded || region_supported.is_none() || final_score < 75 {
        CheckStatus::Warning
    } else {
        CheckStatus::Ok
    };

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

async fn probe_ai_endpoint(
    client: &reqwest::Client,
    sem: &Arc<Semaphore>,
    name: &str,
    url: &str,
    is_api_endpoint: bool,
) -> AiEndpointProbe {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_string()))
        .unwrap_or_else(|| url.to_string());

    for attempt in 0..2 {
        let _permit = sem.acquire().await.ok();
        let start = Instant::now();
        let req = if is_api_endpoint {
            client.get(url)
        } else {
            client.head(url)
        };
        match req.send().await {
            Ok(resp) => {
                let status_u16 = resp.status().as_u16();
                let cf_mitigated = resp
                    .headers()
                    .get("cf-mitigated")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let mut geo_blocked = false;
                if is_api_endpoint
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
                    cf_mitigated,
                    geo_blocked,
                    error: None,
                };
            }
            Err(e) => {
                drop(_permit);
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    continue;
                }
                return AiEndpointProbe {
                    name: name.to_string(),
                    host,
                    reachable: false,
                    status_code: None,
                    latency_ms: Some(start.elapsed().as_millis() as u64),
                    cf_mitigated: None,
                    geo_blocked: false,
                    error: Some(endpoint_error(&e).into()),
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
        cf_mitigated: None,
        geo_blocked: false,
        error: Some("probe aborted".to_string()),
    }
}

/// Delegates same-IP EMA stabilization to the versioned `ScoringEngine`.
pub fn stabilize_same_ip_report(prev: &AiReadinessReport, curr: &mut AiReadinessReport) {
    ScoringEngine::default().stabilize_same_ip_report(prev, curr);
}

pub fn stabilize_same_ip_report_with_policy(
    policy: &ScoringPolicy,
    mode: ScoringProfileMode,
    prev: &AiReadinessReport,
    curr: &mut AiReadinessReport,
) {
    ScoringEngine::with_policy_and_mode(policy.clone(), mode).stabilize_same_ip_report(prev, curr);
}

/// Fetches real-time operational status from official public Statuspage v2 JSON APIs.
pub async fn probe_service_statuses(
    proxy_port: Option<u16>,
) -> RouteResult<ServiceStatusBoardReport> {
    let client = build_http_client(proxy_port, 8)?;
    let mut services = join_all(
        STATUS_SOURCES
            .iter()
            .map(|src| fetch_single_status(&client, src)),
    )
    .await;

    services.sort_by_key(|s| match s.indicator.as_str() {
        "critical" => 0,
        "major" => 1,
        "minor" => 2,
        "unknown" => 3,
        _ => 4,
    });

    let degraded_count = services
        .iter()
        .filter(|s| matches!(s.indicator.as_str(), "minor" | "major" | "critical"))
        .count();

    Ok(ServiceStatusBoardReport {
        via_proxy: proxy_port.is_some(),
        services,
        degraded_count,
        generated_at: Utc::now().to_rfc3339(),
    })
}

async fn fetch_single_status(
    client: &reqwest::Client,
    src: &StatusSource,
) -> ExternalServiceStatus {
    let start = Instant::now();
    match client.get(src.summary_url).send().await {
        Ok(resp) if resp.status().is_success() => {
            let ms = start.elapsed().as_millis() as u64;
            match crate::probe_json(resp).await {
                Ok(val) => {
                    let indicator = val
                        .pointer("/status/indicator")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let description = val
                        .pointer("/status/description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("状态未知")
                        .to_string();
                    let active_incidents = val
                        .get("incidents")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .take(3)
                                .map(|inc| ServiceIncidentItem {
                                    name: inc
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("事件")
                                        .to_string(),
                                    status: inc
                                        .get("status")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("unknown")
                                        .to_string(),
                                    impact: inc
                                        .get("impact")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("minor")
                                        .to_string(),
                                    updated_at: inc
                                        .get("updated_at")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_string(),
                                })
                                .collect()
                        })
                        .unwrap_or_default();

                    ExternalServiceStatus {
                        id: src.id.to_string(),
                        name: src.name.to_string(),
                        category: src.category.to_string(),
                        indicator,
                        description,
                        status_url: src.page_url.to_string(),
                        latency_ms: Some(ms),
                        active_incidents,
                    }
                }
                Err(_) => ExternalServiceStatus {
                    id: src.id.to_string(),
                    name: src.name.to_string(),
                    category: src.category.to_string(),
                    indicator: "unknown".to_string(),
                    description: "状态响应解析失败".to_string(),
                    status_url: src.page_url.to_string(),
                    latency_ms: Some(ms),
                    active_incidents: Vec::new(),
                },
            }
        }
        Ok(resp) => ExternalServiceStatus {
            id: src.id.to_string(),
            name: src.name.to_string(),
            category: src.category.to_string(),
            indicator: "unknown".to_string(),
            description: format!("HTTP {}", resp.status().as_u16()),
            status_url: src.page_url.to_string(),
            latency_ms: Some(start.elapsed().as_millis() as u64),
            active_incidents: Vec::new(),
        },
        Err(e) => ExternalServiceStatus {
            id: src.id.to_string(),
            name: src.name.to_string(),
            category: src.category.to_string(),
            indicator: "unknown".to_string(),
            description: short_reqwest_err(&e),
            status_url: src.page_url.to_string(),
            latency_ms: Some(start.elapsed().as_millis() as u64),
            active_incidents: Vec::new(),
        },
    }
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
        assert_eq!(res.unwrap_err(), TraceFailure::Timeout);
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
                parse_trace(body, "claude.ai", 0).unwrap_err(),
                TraceFailure::InvalidResponse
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
                cf_mitigated: None,
                geo_blocked: false,
                error: None,
            },
        ];
        let vultr_bundle = IpThreatBundle {
            ptr: Some("149.28.155.247.vultrusercontent.com".into()),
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
        let vultr_eval = build_ai_service(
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
            challenged_eps,
            None,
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
    fn same_ip_stabilizer_dampens_wobble_without_hiding_real_changes() {
        let make_report = |ip: &str, net: u8, claude: u8, challenged: bool| AiReadinessReport {
            scoring_version: SCORING_ENGINE_VERSION.to_string(),
            scoring_mode: ScoringProfileMode::Balanced,
            via_proxy: true,
            network_score: net,
            network_label: ScoringEngine::tier_label(net, "网络链路"),
            network_breakdown: None,
            network_reasons: Vec::new(),
            claude_score: claude,
            gpt_score: claude,
            gemini_score: claude,
            antigravity_score: claude,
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
            avg_latency_ms: Some(900),
            jitter_ms: Some(40),
            ptr_hostname: None,
            proxycheck_risk: Some(33),
            proxycheck_type: Some("Hosting".into()),
            subnet_devices: None,
            ipapi_abuser: None,
            abuseipdb_confidence: None,
            dnsbl_hits: 0,
            dnsbl_total: 13,
            tor_exit: false,
            evidence_items: Vec::new(),
            action_hints: Vec::new(),
            risk_score: claude,
            risk_label: String::new(),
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
                score: claude,
                score_label: String::new(),
                breakdown: None,
                exit_trace: Some(ServiceExitTrace {
                    host: "claude.ai".into(),
                    country_code: Some("SG".into()),
                    checked_at: Utc::now().to_rfc3339(),
                    error: None,
                }),
                exit_ip: Some(ip.into()),
                exit_country_code: Some("SG".into()),
                exit_colo: Some("SIN".into()),
                ip_type: "机房".into(),
                cf_challenged: challenged,
                ptr_hostname: None,
                risk_source_score: Some(33),
                subnet_devices: None,
                dnsbl_hits: 0,
                dnsbl_total: 13,
                tor_exit: false,
                evidence_items: Vec::new(),
                score_reasons: Vec::new(),
                region_supported: Some(true),
                region_note: String::new(),
                status: CheckStatus::Warning,
                official_status: None,
                official_indicator: None,
                endpoints: vec![AiEndpointProbe {
                    name: "Claude Web".into(),
                    host: "claude.ai".into(),
                    reachable: true,
                    status_code: Some(200),
                    latency_ms: Some(900),
                    cf_mitigated: None,
                    geo_blocked: false,
                    error: None,
                }],
            }],
            generated_at: String::new(),
        };

        // 1) Same IP + identical security state -> small RTT wobble is smoothly damped
        let prev = make_report("149.28.155.247", 54, 52, true);
        let mut curr = make_report("149.28.155.247", 50, 48, true);
        stabilize_same_ip_report(&prev, &mut curr);
        assert_eq!(curr.network_score, 51);
        assert_eq!(curr.claude_score, 49);

        let mut legacy = prev.clone();
        legacy.services[0].exit_trace = None;
        let mut fresh = make_report("149.28.155.247", 50, 48, true);
        stabilize_same_ip_report(&legacy, &mut fresh);
        assert_eq!(fresh.claude_score, 48);

        // 2) Different exit IP (node switched) -> NO smoothing, reflects new IP immediately
        let mut switched = make_report("73.15.20.1", 96, 98, false);
        stabilize_same_ip_report(&prev, &mut switched);
        assert_eq!(switched.network_score, 96);
        assert_eq!(switched.claude_score, 98);

        // 3) Same IP but WAF challenge newly disappeared -> NO smoothing on Claude
        let mut waf_changed = make_report("149.28.155.247", 54, 70, false);
        stabilize_same_ip_report(&prev, &mut waf_changed);
        assert_eq!(waf_changed.claude_score, 70);
    }
}
