use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

use chrono::Utc;
use core_model::{
    AddressFamily, ExitSummaryReport, IpGeoSummary, ObservationTarget, ObservationTargetKind,
    RouteResult, RuleLabLiveProbe, SourceOutcome, SplitExitEntry,
};
use futures_util::future::join_all;

use crate::{
    IPIFY_V4_URL, IPIFY_V6_URL, build_strict_https_client, colo::lookup_cf_colo,
    evidence::{EvidenceMergeInput, SourceObservation, TraceSignal, merge_exit_evidence},
    fetch_ip_geo, fetch_ip_geo_detailed, parse_cf_trace_body, probe_dual_stack_exit,
};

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
        id: "ipsb-intl",
        label: "国际通用 (ip.sb)",
        category: "国际通用",
        url: "https://api-ipv4.ip.sb/ip",
        kind: TargetParseKind::PlainIp,
        use_proxy_if_available: true,
    },
];

/// Probes proxy exit IP (when sing-box is running), optional direct comparison (only when
/// explicitly allowed), and split-tunneling exits across representative endpoints.
/// Defaults fail-closed (`allow_direct_comparison = false`) when protection status is unknown.
pub async fn probe_exit_summary(proxy_port: Option<u16>) -> RouteResult<ExitSummaryReport> {
    probe_exit_summary_with_options(proxy_port, false, true).await
}

pub async fn probe_exit_summary_with_options(
    proxy_port: Option<u16>,
    allow_direct_comparison: bool,
    external_intel_enabled: bool,
) -> RouteResult<ExitSummaryReport> {
    let run_direct = proxy_port.is_none() || (allow_direct_comparison && external_intel_enabled);
    let direct_client = if run_direct {
        Some(build_strict_https_client(None, 8)?)
    } else {
        None
    };
    let direct_geo_client = if run_direct && external_intel_enabled {
        Some(build_strict_https_client(None, 4)?)
    } else {
        None
    };
    let proxy_client = match proxy_port {
        Some(port) => Some(build_strict_https_client(Some(port), 10)?),
        None => None,
    };
    let proxy_geo_client = match proxy_port {
        Some(port) if external_intel_enabled => Some(build_strict_https_client(Some(port), 4)?),
        _ => None,
    };

    // Run primary direct geo (only when allowed), primary proxy geo, dual-stack ipify (only on
    // the active path, never adding an extra direct connection), and split targets concurrently.
    let direct_geo_fut = async {
        match &direct_geo_client {
            Some(c) => fetch_ip_geo_detailed(c, None).await,
            None => (
                None,
                SourceOutcome::Disabled,
                Some(
                    if !external_intel_enabled {
                        "external_intel_disabled"
                    } else {
                        "direct_comparison_disabled"
                    }
                    .into(),
                ),
            ),
        }
    };
    let proxy_geo_fut = async {
        match &proxy_geo_client {
            Some(c) => fetch_ip_geo_detailed(c, None).await,
            None => (
                None,
                if proxy_port.is_none() {
                    SourceOutcome::Unsupported
                } else {
                    SourceOutcome::Disabled
                },
                Some(
                    if proxy_port.is_none() {
                        "proxy_not_running"
                    } else {
                        "external_intel_disabled"
                    }
                    .into(),
                ),
            ),
        }
    };
    let dual_stack_fut = async {
        if !external_intel_enabled {
            return None;
        }
        if let Some(c) = proxy_client.as_ref() {
            Some(probe_dual_stack_exit(c, "proxy").await)
        } else if let Some(c) = direct_client.as_ref() {
            Some(probe_dual_stack_exit(c, "direct").await)
        } else {
            None
        }
    };

    let split_futs = SPLIT_TARGETS
        .iter()
        .filter(|t| t.use_proxy_if_available || run_direct)
        .filter(|t| {
            external_intel_enabled
                || (t.use_proxy_if_available && matches!(t.kind, TargetParseKind::CfTrace))
        })
        .filter_map(|t| {
            let (client, path) = if t.use_proxy_if_available {
                if let Some(c) = proxy_client.as_ref() {
                    (c.clone(), "proxy".to_string())
                } else {
                    (direct_client.as_ref()?.clone(), "direct".to_string())
                }
            } else {
                (direct_client.as_ref()?.clone(), "direct".to_string())
            };
            Some(async move { run_split_target(t, &client, path).await })
        });

    let (
        (direct_exit, direct_geo_outcome, direct_geo_reason),
        (proxy_exit, proxy_geo_outcome, proxy_geo_reason),
        mut dual_stack_exit,
        mut split_checks,
    ) = tokio::join!(direct_geo_fut, proxy_geo_fut, dual_stack_fut, join_all(split_futs));

    // Reuse the single dual-stack ipify probe in split_checks without duplicating HTTP calls.
    if let Some(ref ds) = dual_stack_exit {
        for (id, label, url, obs) in [
            ("ipify-intl", "国际通用 (ipify IPv4)", IPIFY_V4_URL, ds.ipv4.as_ref()),
            ("ipify-v6", "国际通用 (ipify IPv6)", IPIFY_V6_URL, ds.ipv6.as_ref()),
        ] {
            if let Some(f) = obs {
                let ok = f.outcome == SourceOutcome::Value && f.ip.is_some();
                split_checks.push(SplitExitEntry {
                    id: id.to_string(),
                    label: label.to_string(),
                    category: "国际通用".to_string(),
                    target: url.to_string(),
                    path: f.path.clone(),
                    exit_ip: f.ip.clone(),
                    country: None,
                    country_code: None,
                    org: None,
                    colo: None,
                    latency_ms: f.latency_ms,
                    ok,
                    error: if ok { None } else { f.reason_code.clone() },
                });
            }
        }
    }

    // Cache GeoIP lookups for any unique exit IP discovered by split checks
    let mut geo_cache: HashMap<String, IpGeoSummary> = HashMap::new();
    if let Some(ref g) = direct_exit {
        geo_cache.insert(g.ip.clone(), g.clone());
    }
    if let Some(ref g) = proxy_exit {
        geo_cache.insert(g.ip.clone(), g.clone());
    }

    let missing_ips: Vec<String> = if external_intel_enabled {
        split_checks
            .iter()
            .filter_map(|e| e.exit_ip.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|ip| !geo_cache.contains_key(ip))
            .take(6)
            .collect()
    } else {
        Vec::new()
    };

    if !missing_ips.is_empty()
        && let Some(lookup_client) = proxy_geo_client.as_ref().or(direct_geo_client.as_ref())
    {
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
            && let Some(ref c) = entry.colo
        {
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

    if let Some(ref mut ds) = dual_stack_exit {
        for slot in [&mut ds.ipv4, &mut ds.ipv6] {
            if let Some(f) = slot
                && let Some(ref ip) = f.ip
                && let Some(g) = geo_cache.get(ip)
            {
                f.geo = Some(g.clone());
            }
        }
    }

    let generated_at = Utc::now().to_rfc3339();
    let cf_proxy_entry = split_checks.iter().find(|e| e.id == "cf-proxy" && e.ok);
    let cf_direct_entry = split_checks.iter().find(|e| e.id == "cf-direct" && e.ok);

    let proxy_evidence = proxy_port.map(|_| {
        let proxy_ip = proxy_exit.as_ref().map(|g| g.ip.clone());
        let trace_matches = cf_proxy_entry
            .filter(|e| e.exit_ip.as_deref() == proxy_ip.as_deref() || proxy_ip.is_none());
        merge_exit_evidence(&EvidenceMergeInput {
            target: ObservationTarget {
                kind: ObservationTargetKind::DefaultProbe,
                service_id: None,
                host: None,
                ip: proxy_ip.clone().or_else(|| trace_matches.and_then(|e| e.exit_ip.clone())),
                address_family: proxy_ip
                    .as_deref()
                    .or_else(|| trace_matches.and_then(|e| e.exit_ip.as_deref()))
                    .map(AddressFamily::from_ip_str)
                    .unwrap_or_default(),
                probe_method: "exit_summary_proxy".into(),
                route_generation: None,
                auth_generation: None,
                proves_live_exit: proxy_ip.is_some() || trace_matches.is_some(),
            },
            observed_at: generated_at.clone(),
            geo: Some(match proxy_exit.clone() {
                Some(g) => SourceObservation::value(g.source.clone(), g),
                None => SourceObservation::status("ipwho.is", proxy_geo_outcome, proxy_geo_reason),
            }),
            trace: trace_matches.map(|e| {
                SourceObservation::value(
                    "cf_trace",
                    TraceSignal {
                        country_code: e.country_code.clone(),
                        colo: e.colo.clone(),
                    },
                )
            }),
            ptr: None,
            dnsbl: None,
            proxycheck: None,
            ipapi_is: None,
            abuseipdb: None,
            rdap: None,
            rpki: None,
            extra_hosting_keyword_matched: false,
            service_endpoints: None,
        })
    });

    let direct_ip = direct_exit.as_ref().map(|g| g.ip.clone());
    let direct_trace_matches = cf_direct_entry
        .filter(|e| e.exit_ip.as_deref() == direct_ip.as_deref() || direct_ip.is_none());
    let direct_resolved_ip = direct_ip
        .clone()
        .or_else(|| direct_trace_matches.and_then(|e| e.exit_ip.clone()));
    let direct_evidence = Some(merge_exit_evidence(&EvidenceMergeInput {
        target: ObservationTarget {
            kind: ObservationTargetKind::DirectComparison,
            service_id: None,
            host: None,
            ip: direct_resolved_ip.clone(),
            address_family: direct_resolved_ip
                .as_deref()
                .map(AddressFamily::from_ip_str)
                .unwrap_or_default(),
            probe_method: "exit_summary_direct".into(),
            route_generation: None,
            auth_generation: None,
            proves_live_exit: direct_resolved_ip.is_some(),
        },
        observed_at: generated_at.clone(),
        geo: Some(match direct_exit.clone() {
            Some(g) => SourceObservation::value(g.source.clone(), g),
            None => SourceObservation::status("ipwho.is", direct_geo_outcome, direct_geo_reason),
        }),
        trace: direct_trace_matches.map(|e| {
            SourceObservation::value(
                "cf_trace",
                TraceSignal {
                    country_code: e.country_code.clone(),
                    colo: e.colo.clone(),
                },
            )
        }),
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

    Ok(ExitSummaryReport {
        proxy_running: proxy_port.is_some(),
        mixed_port: proxy_port,
        direct_exit,
        proxy_exit,
        cloudflare_colo: primary_cf_colo,
        split_checks,
        unique_exit_ips: unique_set.into_iter().collect(),
        dual_stack_exit,
        proxy_evidence,
        direct_evidence,
        generated_at,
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
            match crate::probe_text(resp).await {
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

fn validated_public_ip(raw: &str) -> Option<String> {
    let ip = raw.trim().parse::<std::net::IpAddr>().ok()?.to_canonical();
    crate::is_public_routable_ip(ip).then(|| ip.to_string())
}

fn parse_target_body(
    kind: TargetParseKind,
    body: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    match kind {
        TargetParseKind::CfTrace => {
            let map = parse_cf_trace_body(body);
            (
                map.get("ip").and_then(|s| validated_public_ip(s)),
                map.get("loc").cloned(),
                map.get("colo").cloned(),
                None,
            )
        }
        TargetParseKind::PlainIp => (validated_public_ip(body), None, None, None),
        TargetParseKind::IpipJson => {
            let val = serde_json::from_str::<serde_json::Value>(body).ok();
            let ip = val
                .as_ref()
                .and_then(|v| v.pointer("/data/ip").and_then(|x| x.as_str()))
                .and_then(validated_public_ip);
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

/// Require an unambiguous host, never a URL, credentials, or a private address.
pub fn comparison_host(target: &str) -> RouteResult<String> {
    let invalid = || {
        core_model::RouteError::new(
            core_model::FailureStage::NetProbe,
            "Use a public hostname or IP address without a URL or credentials",
        )
    };
    let raw = target.trim();
    if raw.len() > 255
        || raw.contains('%')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid());
    }
    let host = match raw.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => url::Host::Ipv6(ip),
        Err(_) => url::Host::parse(raw).map_err(|_| invalid())?,
    };
    let ip = match host {
        url::Host::Domain(domain) => {
            let d = domain.strip_suffix('.').unwrap_or(&domain);
            if !d.contains('.')
                || d.len() > 253
                || d.split('.').any(|v| {
                    v.is_empty()
                        || v.len() > 63
                        || v.starts_with('-')
                        || v.ends_with('-')
                        || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                || [
                    "local",
                    "localhost",
                    "ts.net",
                    "lan",
                    "internal",
                    "home.arpa",
                    "corp",
                    "localdomain",
                    "invalid",
                    "test",
                    "onion",
                ]
                .iter()
                .any(|s| d == *s || d.strip_suffix(s).is_some_and(|base| base.ends_with('.')))
            {
                return Err(invalid());
            }
            return Ok(d.to_owned());
        }
        url::Host::Ipv4(ip) => std::net::IpAddr::V4(ip),
        url::Host::Ipv6(ip)
            if ip.segments()[0] & 0xe000 == 0x2000 && ip.segments()[..2] != [0x2001, 0xdb8] =>
        {
            std::net::IpAddr::V6(ip)
        }
        _ => return Err(invalid()),
    };
    if crate::is_bogon_ip(ip)
        || matches!(ip,std::net::IpAddr::V4(addr) if matches!(addr.octets()[0],0|240..=255))
    {
        return Err(invalid());
    }
    Ok(host.to_string())
}

#[test]
fn comparison_rejects_private_names_and_authority_confusion() {
    for name in [
        "a.b@localhost",
        "example.org#x",
        "example.org/path",
        "127.1",
        "0x7f000001",
        "[::ffff:127.0.0.1]",
        "::1",
        "a.ts.net.",
        "a%2elocal",
        "100.64.0.1",
        "iNTERnal",
        "a.lan",
        "user:pass@a.b",
        "::",
        "http://test.org",
    ] {
        assert!(comparison_host(name).is_err(), "{name}");
    }
    assert_eq!(comparison_host("EXAMPLE.ORG.").unwrap(), "example.org");
    assert_eq!(
        comparison_host("2606:4700:4700::1111").unwrap(),
        "[2606:4700:4700::1111]"
    );
}

#[test]
fn parse_target_body_rejects_bogon_fakeip_and_garbage() {
    assert_eq!(
        parse_target_body(TargetParseKind::CfTrace, "ip=198.18.0.1\nloc=US\ncolo=SFO\n").0,
        None
    );
    assert_eq!(
        parse_target_body(TargetParseKind::CfTrace, "ip=::ffff:1.1.1.1\nloc=US\n").0.as_deref(),
        Some("1.1.1.1")
    );
    assert_eq!(parse_target_body(TargetParseKind::PlainIp, "127.0.0.1\n").0, None);
    assert_eq!(
        parse_target_body(TargetParseKind::PlainIp, "1.1.1.1\n").0.as_deref(),
        Some("1.1.1.1")
    );
    assert_eq!(
        parse_target_body(
            TargetParseKind::IpipJson,
            r#"{"data":{"ip":"10.0.0.1","location":["Private"]}}"#,
        )
        .0,
        None
    );
    assert_eq!(
        parse_target_body(
            TargetParseKind::IpipJson,
            r#"{"data":{"ip":"8.8.8.8","location":["US"]}}"#,
        )
        .0
        .as_deref(),
        Some("8.8.8.8")
    );
}

/// Live comparison probe for Rule Lab: tests direct vs proxy HTTP/TLS reachability & latency
/// for a given domain/host so users can verify static simulation against live network behavior.
pub async fn verify_rule_lab_live(
    target: &str,
    port: Option<u16>,
    proxy_port: Option<u16>,
) -> RouteResult<RuleLabLiveProbe> {
    let clean_host = comparison_host(target)?;
    if port == Some(0) {
        return Err(core_model::RouteError::new(
            core_model::FailureStage::NetProbe,
            "Invalid port",
        ));
    }
    let effective_port = port.unwrap_or(443);
    let scheme = if effective_port == 80 {
        "http"
    } else {
        "https"
    };
    let url = if (scheme == "https" && effective_port == 443)
        || (scheme == "http" && effective_port == 80)
    {
        format!("{scheme}://{clean_host}/")
    } else {
        format!("{scheme}://{clean_host}:{effective_port}/")
    };

    let direct_client = crate::build_http_client_with_redirect(None, 7, reqwest::redirect::Policy::none())?;
    let proxy_client = match proxy_port {
        Some(p) => Some(crate::build_http_client_with_redirect(
            Some(p),
            8,
            reqwest::redirect::Policy::none(),
        )?),
        None => None,
    };

    let direct_fut = probe_single_http(&direct_client, &url);
    let proxy_fut = async {
        match &proxy_client {
            Some(c) => Some(probe_single_http(c, &url).await),
            None => None,
        }
    };
    let ((d_ok, d_code, d_ms, d_err), p_res) = tokio::join!(direct_fut, proxy_fut);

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
        proxy_exit_ip: None,
        proxy_exit_country: None,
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
