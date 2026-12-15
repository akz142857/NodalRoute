use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

use chrono::Utc;
use core_model::{ExitSummaryReport, IpGeoSummary, RouteResult, RuleLabLiveProbe, SplitExitEntry};
use futures_util::future::join_all;

use crate::{build_http_client, colo::lookup_cf_colo, fetch_ip_geo, parse_cf_trace_body};

struct SplitTarget {
    id: &'static str,
    label: &'static str,
    category: &'static str,
    url: &'static str,
    kind: TargetParseKind,
    use_proxy_if_available: bool,
}

#[derive(Clone, Copy)]
enum TargetParseKind {
    CfTrace,
    PlainIp,
    IpifyJson,
    IpipJson,
}

const SPLIT_TARGETS: &[SplitTarget] = &[
    SplitTarget {
        id: "cn-direct",
        label: "国内直连出口",
        category: "国内直连",
        url: "https://myip.ipip.net/json",
        kind: TargetParseKind::IpipJson,
        use_proxy_if_available: false,
    },
    SplitTarget {
        id: "cf-direct",
        label: "Cloudflare 直连",
        category: "国内直连",
        url: "https://www.cloudflare.com/cdn-cgi/trace",
        kind: TargetParseKind::CfTrace,
        use_proxy_if_available: false,
    },
    SplitTarget {
        id: "cf-proxy",
        label: "Cloudflare 代理出口",
        category: "Cloudflare",
        url: "https://www.cloudflare.com/cdn-cgi/trace",
        kind: TargetParseKind::CfTrace,
        use_proxy_if_available: true,
    },
    SplitTarget {
        id: "openai-cf",
        label: "OpenAI / ChatGPT",
        category: "AI 服务",
        url: "https://openai.com/cdn-cgi/trace",
        kind: TargetParseKind::CfTrace,
        use_proxy_if_available: true,
    },
    SplitTarget {
        id: "claude-cf",
        label: "Claude (CF Edge)",
        category: "AI 服务",
        url: "https://claude.ai/cdn-cgi/trace",
        kind: TargetParseKind::CfTrace,
        use_proxy_if_available: true,
    },
    SplitTarget {
        id: "discord-cf",
        label: "Discord",
        category: "国际社交",
        url: "https://discord.com/cdn-cgi/trace",
        kind: TargetParseKind::CfTrace,
        use_proxy_if_available: true,
    },
    SplitTarget {
        id: "ipify-intl",
        label: "国际通用 (ipify)",
        category: "国际通用",
        url: "https://api.ipify.org?format=json",
        kind: TargetParseKind::IpifyJson,
        use_proxy_if_available: true,
    },
    SplitTarget {
        id: "ipsb-intl",
        label: "国际通用 (ip.sb)",
        category: "国际通用",
        url: "https://api-ipv4.ip.sb/ip",
        kind: TargetParseKind::PlainIp,
        use_proxy_if_available: true,
    },
];

/// Probes direct exit IP, proxy exit IP (when sing-box is running), and split-tunneling exits
/// across representative domestic, Cloudflare, AI, and global endpoints.
pub async fn probe_exit_summary(proxy_port: Option<u16>) -> RouteResult<ExitSummaryReport> {
    let direct_client = build_http_client(None, 8)?;
    let proxy_client = match proxy_port {
        Some(port) => Some(build_http_client(Some(port), 10)?),
        None => None,
    };

    // Run primary direct geo, primary proxy geo, and split targets concurrently
    let direct_geo_fut = fetch_ip_geo(&direct_client, None);
    let proxy_geo_fut = async {
        match &proxy_client {
            Some(c) => fetch_ip_geo(c, None).await,
            None => None,
        }
    };

    let split_futs = SPLIT_TARGETS.iter().map(|t| {
        let client = if t.use_proxy_if_available {
            proxy_client
                .as_ref()
                .unwrap_or(&direct_client)
                .clone()
        } else {
            direct_client.clone()
        };
        let path = if t.use_proxy_if_available && proxy_client.is_some() {
            "proxy".to_string()
        } else {
            "direct".to_string()
        };
        async move { run_split_target(t, &client, path).await }
    });

    let (direct_exit, proxy_exit, mut split_checks) =
        tokio::join!(direct_geo_fut, proxy_geo_fut, join_all(split_futs));

    // Cache GeoIP lookups for any unique exit IP discovered by split checks
    let mut geo_cache: HashMap<String, IpGeoSummary> = HashMap::new();
    if let Some(ref g) = direct_exit {
        geo_cache.insert(g.ip.clone(), g.clone());
    }
    if let Some(ref g) = proxy_exit {
        geo_cache.insert(g.ip.clone(), g.clone());
    }

    let missing_ips: Vec<String> = split_checks
        .iter()
        .filter_map(|e| e.exit_ip.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|ip| !geo_cache.contains_key(ip))
        .take(6)
        .collect();

    if !missing_ips.is_empty() {
        let lookup_client = proxy_client.as_ref().unwrap_or(&direct_client);
        let lookups = join_all(
            missing_ips
                .iter()
                .map(|ip| fetch_ip_geo(lookup_client, Some(ip))),
        )
        .await;
        for (ip, geo_opt) in missing_ips.into_iter().zip(lookups) {
            if let Some(g) = geo_opt {
                geo_cache.insert(ip, g);
            }
        }
    }

    let mut unique_set: BTreeSet<String> = BTreeSet::new();
    if let Some(ref g) = direct_exit {
        unique_set.insert(g.ip.clone());
    }
    if let Some(ref g) = proxy_exit {
        unique_set.insert(g.ip.clone());
    }

    let mut primary_cf_colo: Option<String> = None;
    for entry in &mut split_checks {
        if (entry.id == "cf-proxy" || (primary_cf_colo.is_none() && entry.id == "cf-direct"))
            && let Some(ref c) = entry.colo {
                let loc = lookup_cf_colo(c)
                    .map(|l| format!("{c} ({l})"))
                    .unwrap_or_else(|| c.clone());
                primary_cf_colo = Some(loc);
            }
        if let Some(ref ip) = entry.exit_ip {
            unique_set.insert(ip.clone());
            if let Some(g) = geo_cache.get(ip) {
                if entry.country.is_none() {
                    entry.country = g.country.clone();
                }
                if entry.country_code.is_none() {
                    entry.country_code = g.country_code.clone();
                }
                if entry.org.is_none() {
                    entry.org = g.org.clone();
                }
            }
        }
    }

    Ok(ExitSummaryReport {
        proxy_running: proxy_port.is_some(),
        mixed_port: proxy_port,
        direct_exit,
        proxy_exit,
        cloudflare_colo: primary_cf_colo,
        split_checks,
        unique_exit_ips: unique_set.into_iter().collect(),
        generated_at: Utc::now().to_rfc3339(),
    })
}

async fn run_split_target(
    target: &SplitTarget,
    client: &reqwest::Client,
    path: String,
) -> SplitExitEntry {
    let start = Instant::now();
    let res = client.get(target.url).send().await;
    let latency_ms = start.elapsed().as_millis() as u64;

    match res {
        Ok(resp) => {
            let status = resp.status();
            match resp.text().await {
                Ok(body) => {
                    let (exit_ip, country_code, colo, country_hint) =
                        parse_target_body(target.kind, &body);
                    let ok = status.is_success() && exit_ip.is_some();
                    SplitExitEntry {
                        id: target.id.to_string(),
                        label: target.label.to_string(),
                        category: target.category.to_string(),
                        target: target.url.to_string(),
                        path,
                        exit_ip,
                        country: country_hint,
                        country_code,
                        org: None,
                        colo,
                        latency_ms: Some(latency_ms),
                        ok,
                        error: if ok {
                            None
                        } else {
                            Some(format!("HTTP {}", status.as_u16()))
                        },
                    }
                }
                Err(e) => SplitExitEntry {
                    id: target.id.to_string(),
                    label: target.label.to_string(),
                    category: target.category.to_string(),
                    target: target.url.to_string(),
                    path,
                    exit_ip: None,
                    country: None,
                    country_code: None,
                    org: None,
                    colo: None,
                    latency_ms: Some(latency_ms),
                    ok: false,
                    error: Some(e.to_string()),
                },
            }
        }
        Err(e) => SplitExitEntry {
            id: target.id.to_string(),
            label: target.label.to_string(),
            category: target.category.to_string(),
            target: target.url.to_string(),
            path,
            exit_ip: None,
            country: None,
            country_code: None,
            org: None,
            colo: None,
            latency_ms: Some(latency_ms),
            ok: false,
            error: Some(short_reqwest_err(&e)),
        },
    }
}

fn parse_target_body(
    kind: TargetParseKind,
    body: &str,
) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    match kind {
        TargetParseKind::CfTrace => {
            let map = parse_cf_trace_body(body);
            (
                map.get("ip").cloned(),
                map.get("loc").cloned(),
                map.get("colo").cloned(),
                None,
            )
        }
        TargetParseKind::PlainIp => {
            let trimmed = body.trim();
            if trimmed.parse::<std::net::IpAddr>().is_ok() {
                (Some(trimmed.to_string()), None, None, None)
            } else {
                (None, None, None, None)
            }
        }
        TargetParseKind::IpifyJson => {
            let ip = serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("ip").and_then(|x| x.as_str()).map(|s| s.to_string()));
            (ip, None, None, None)
        }
        TargetParseKind::IpipJson => {
            let val = serde_json::from_str::<serde_json::Value>(body).ok();
            let ip = val
                .as_ref()
                .and_then(|v| v.pointer("/data/ip").and_then(|x| x.as_str()))
                .map(|s| s.to_string());
            let loc = val
                .as_ref()
                .and_then(|v| v.pointer("/data/location").and_then(|x| x.as_array()))
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .filter(|s| !s.is_empty());
            (ip, None, None, loc)
        }
    }
}

/// Live comparison probe for Rule Lab: tests direct vs proxy HTTP/TLS reachability & latency
/// for a given domain/host so users can verify static simulation against live network behavior.
pub async fn verify_rule_lab_live(
    target: &str,
    port: Option<u16>,
    proxy_port: Option<u16>,
) -> RouteResult<RuleLabLiveProbe> {
    let clean_host = target
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(target.trim())
        .to_string();
    let effective_port = port.unwrap_or(443);
    let scheme = if effective_port == 80 { "http" } else { "https" };
    let url = if (scheme == "https" && effective_port == 443)
        || (scheme == "http" && effective_port == 80)
    {
        format!("{scheme}://{clean_host}/")
    } else {
        format!("{scheme}://{clean_host}:{effective_port}/")
    };

    let direct_client = build_http_client(None, 7)?;
    let proxy_client = match proxy_port {
        Some(p) => Some(build_http_client(Some(p), 8)?),
        None => None,
    };

    let direct_fut = probe_single_http(&direct_client, &url);
    let proxy_fut = async {
        match &proxy_client {
            Some(c) => Some(probe_single_http(c, &url).await),
            None => None,
        }
    };
    let proxy_geo_fut = async {
        match &proxy_client {
            Some(c) => fetch_ip_geo(c, None).await,
            None => None,
        }
    };

    let ((d_ok, d_code, d_ms, d_err), p_res, p_geo) =
        tokio::join!(direct_fut, proxy_fut, proxy_geo_fut);

    let (proxy_reachable, proxy_status_code, proxy_latency_ms, proxy_error) = match p_res {
        Some((ok, code, ms, err)) => (Some(ok), code, ms, err),
        None => (None, None, None, None),
    };

    Ok(RuleLabLiveProbe {
        target: clean_host,
        port: effective_port,
        direct_reachable: d_ok,
        direct_status_code: d_code,
        direct_latency_ms: d_ms,
        direct_error: d_err,
        proxy_running: proxy_port.is_some(),
        proxy_reachable,
        proxy_status_code,
        proxy_latency_ms,
        proxy_error,
        proxy_exit_ip: p_geo.as_ref().map(|g| g.ip.clone()),
        proxy_exit_country: p_geo.and_then(|g| g.country),
        generated_at: Utc::now().to_rfc3339(),
    })
}

async fn probe_single_http(
    client: &reqwest::Client,
    url: &str,
) -> (bool, Option<u16>, Option<u64>, Option<String>) {
    let start = Instant::now();
    match client.head(url).send().await {
        Ok(resp) => (
            true,
            Some(resp.status().as_u16()),
            Some(start.elapsed().as_millis() as u64),
            None,
        ),
        Err(_) => {
            // Some endpoints disallow HEAD or reset; retry with lightweight GET
            let start2 = Instant::now();
            match client.get(url).send().await {
                Ok(resp) => (
                    true,
                    Some(resp.status().as_u16()),
                    Some(start2.elapsed().as_millis() as u64),
                    None,
                ),
                Err(e) => (
                    false,
                    None,
                    Some(start2.elapsed().as_millis() as u64),
                    Some(short_reqwest_err(&e)),
                ),
            }
        }
    }
}

pub(crate) fn short_reqwest_err(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "请求超时".to_string()
    } else if e.is_connect() {
        "连接失败 / 被重置".to_string()
    } else {
        e.to_string()
    }
}
