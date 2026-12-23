use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::time::Instant;

use chrono::Utc;
use core_model::{
    AddressFamily, AiServiceDetailReport, BgpTopologyReport, BgpUpstreamPeer, DnsblEntry,
    FailureStage, GeoSourcePoint, IpGeoSummary, IpIntelReport, ObservationTarget,
    ObservationTargetKind, RdapLookupReport, RouteError, RouteResult, RpkiValidationState,
    SourceOutcome,
};
use futures_util::future::join_all;
use serde_json::Value;

use crate::{
    INTEL_MAX_BODY_BYTES, build_rdap_https_client, build_strict_https_client, detect_hosting_ptr,
    evidence::{
        DnsblSignal, EvidenceMergeInput, RdapSignal, SourceObservation, TraceSignal,
        merge_exit_evidence,
    },
    fetch_ip_geo_detailed, fetch_verified_https_json_detailed, is_public_routable_ip,
};

struct DnsblSource {
    name: &'static str,
    zone: &'static str,
    category: &'static str,
}

pub const TOR_EXIT_DNSBL_ZONE: &str = "torexit.dan.me.uk";

const DNSBL_SOURCES: &[DnsblSource] = &[
    DnsblSource { name: "Spamhaus ZEN", zone: "zen.spamhaus.org", category: "垃圾邮件" },
    DnsblSource { name: "SpamCop BL", zone: "bl.spamcop.net", category: "垃圾邮件" },
    DnsblSource { name: "Barracuda BRBL", zone: "b.barracudacentral.org", category: "声誉" },
    DnsblSource { name: "DroneBL", zone: "dnsbl.dronebl.org", category: "僵尸网络" },
    DnsblSource { name: "Surriel PSBL", zone: "psbl.surriel.com", category: "垃圾邮件" },
    DnsblSource { name: "Blocklist.de", zone: "bl.blocklist.de", category: "恶意代码" },
    DnsblSource { name: "WPBL", zone: "db.wpbl.info", category: "垃圾邮件" },
    DnsblSource { name: "GBUdb Truncate", zone: "truncate.gbudb.net", category: "声誉" },
    DnsblSource { name: "Tornevall", zone: "opm.tornevall.org", category: "代理/Tor" },
    DnsblSource { name: "JunkEmailFilter", zone: "hostkarma.junkemailfilter.com", category: "声誉" },
    DnsblSource { name: "S5h All", zone: "all.s5h.net", category: "垃圾邮件" },
    DnsblSource { name: "Manitu ixHash", zone: "ix.manitu.net", category: "僵尸网络" },
    DnsblSource { name: "Dan.me.uk Tor", zone: TOR_EXIT_DNSBL_ZONE, category: "Tor 出口" },
];

/// Runs deep open-protocol IP intelligence for an IP or hostname (defaults to current exit IP):
/// GeoIP/ASN, PTR reverse DNS via DoH, Bogon check, 12-source concurrent DNSBL via DoH, and RDAP.
pub async fn probe_ip_intel(
    query: Option<&str>,
    proxy_port: Option<u16>,
) -> RouteResult<IpIntelReport> {
    let client = build_strict_https_client(proxy_port, 10)?;
    let geo_client = build_strict_https_client(proxy_port, 4)?;
    let rdap_client = build_rdap_https_client(proxy_port, 10)?;

    let is_manual_query = query.map(str::trim).is_some_and(|s| !s.is_empty());
    let (raw_query, resolved_ip, preloaded_geo) = match query.map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) => {
            if let Ok(ip) = IpAddr::from_str(q) {
                (q.to_string(), ip.to_canonical(), None)
            } else {
                // Resolve domain to IPv4/IPv6 via DoH so FakeIP doesn't poison the target IP
                let host = q
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .split('/')
                    .next()
                    .unwrap_or(q)
                    .split(':')
                    .next()
                    .unwrap_or(q);
                let resolved = doh_resolve_host(&client, host)
                    .await
                    .ok_or_else(|| {
                        RouteError::new(
                            FailureStage::NetProbe,
                            format!("无法解析域名 {host} 对应的公网 IP"),
                        )
                    })?
                    .to_canonical();
                (host.to_string(), resolved, None)
            }
        }
        None => {
            let (geo_opt, _, _) = fetch_ip_geo_detailed(&geo_client, None).await;
            let geo = geo_opt.ok_or_else(|| {
                RouteError::new(FailureStage::NetProbe, "无法获取当前出口 IP")
            })?;
            let ip = IpAddr::from_str(&geo.ip)
                .map(|addr| addr.to_canonical())
                .map_err(|e| {
                    RouteError::new(FailureStage::NetProbe, "出口 IP 格式无效")
                        .with_detail(e.to_string())
                })?;
            (geo.ip.clone(), ip, Some(geo))
        }
    };

    let ip_str = resolved_ip.to_string();
    let bogon = !is_public_routable_ip(resolved_ip);

    let geo_fut = async {
        if let Some(g) = preloaded_geo {
            (Some(g), SourceOutcome::Value, None)
        } else if bogon {
            (None, SourceOutcome::Unsupported, Some("non_public_ip".into()))
        } else {
            fetch_ip_geo_detailed(&geo_client, Some(&ip_str)).await
        }
    };
    let ptr_fut = async {
        if bogon {
            (None, SourceOutcome::Unsupported, Some("non_public_ip".into()))
        } else {
            doh_lookup_ptr_detailed(&client, resolved_ip).await
        }
    };
    let rdap_fut = async {
        if bogon {
            None
        } else {
            probe_rdap_with_client(&rdap_client, &ip_str).await.ok()
        }
    };
    let dnsbl_fut = async {
        match resolved_ip {
            IpAddr::V4(v4) if !bogon => check_all_dnsbl(&client, v4).await,
            _ => Vec::new(),
        }
    };

    let ((mut geo, geo_outcome, geo_reason), (ptr, ptr_outcome, ptr_reason), rdap, dnsbl) =
        tokio::join!(geo_fut, ptr_fut, rdap_fut, dnsbl_fut);
    if ptr.as_deref().is_some_and(detect_hosting_ptr)
        && let Some(ref mut g) = geo
    {
        g.is_hosting = Some(true);
    }

    let dnsbl_listed_count = dnsbl.iter().filter(|d| d.listed).count();
    let dnsbl_total_count = answered(&dnsbl);
    let tor_entry = dnsbl.iter().find(|d| d.zone == TOR_EXIT_DNSBL_ZONE);
    let generated_at = Utc::now().to_rfc3339();

    let exit_evidence = Some(merge_exit_evidence(&EvidenceMergeInput {
        target: ObservationTarget {
            kind: if is_manual_query {
                ObservationTargetKind::ManualQuery
            } else {
                ObservationTargetKind::DefaultProbe
            },
            service_id: None,
            host: None,
            ip: Some(ip_str.clone()),
            address_family: AddressFamily::from_ip_str(&ip_str),
            probe_method: if is_manual_query {
                "manual_ip_intel".into()
            } else {
                "default_ip_intel".into()
            },
            route_generation: None,
            auth_generation: None,
            proves_live_exit: !is_manual_query && !bogon,
        },
        observed_at: generated_at.clone(),
        geo: Some(match geo.clone() {
            Some(g) => SourceObservation::value(g.source.clone(), g),
            None => SourceObservation::status("ipwho.is", geo_outcome, geo_reason),
        }),
        trace: None,
        ptr: Some(match ptr.as_ref() {
            Some(p) => SourceObservation::value("doh_ptr", p.clone()),
            None => SourceObservation::status("doh_ptr", ptr_outcome, ptr_reason),
        }),
        dnsbl: Some(if bogon {
            SourceObservation::status("dnsbl", SourceOutcome::Unsupported, Some("non_public_ip".into()))
        } else if matches!(resolved_ip, IpAddr::V6(_)) {
            SourceObservation::status("dnsbl", SourceOutcome::Unsupported, Some("ipv6_unsupported".into()))
        } else {
            SourceObservation {
                source: "dnsbl".into(),
                outcome: if dnsbl_total_count == 0 {
                    SourceOutcome::Failed
                } else if dnsbl_listed_count > 0 {
                    SourceOutcome::Value
                } else {
                    SourceOutcome::ExplicitNegative
                },
                value: Some(DnsblSignal {
                    queried: dnsbl.len(),
                    answered: dnsbl_total_count,
                    hits: dnsbl_listed_count,
                    tor_zone_answered: tor_entry.is_some_and(|e| e.error.is_none()),
                    tor_zone_hit: tor_entry.is_some_and(|e| e.listed),
                }),
                reason_code: (dnsbl_total_count == 0).then(|| "all_dnsbl_failed".into()),
                data_window_days: None,
                ttl_secs: Some(crate::evidence::DEFAULT_TTL_SECS),
            }
        }),
        proxycheck: None,
        ipapi_is: None,
        abuseipdb: None,
        rdap: Some(if bogon {
            SourceObservation::status("rdap", SourceOutcome::Unsupported, Some("non_public_ip".into()))
        } else if let Some(ref r) = rdap {
            SourceObservation::value(
                "rdap",
                RdapSignal {
                    country_code: r.country.clone(),
                    rir: r.registrar_or_rir.clone(),
                    cidr: r.cidr.clone(),
                },
            )
        } else {
            SourceObservation::status("rdap", SourceOutcome::Failed, Some("rdap_failed".into()))
        }),
        rpki: None,
        extra_hosting_keyword_matched: false,
        service_endpoints: None,
    }));

    // A PTR, an unlisted DNSBL result or missing data cannot certify trust.
    let trust_score = None;
    let trust_label = if bogon {
        "内网 / 保留地址"
    } else if dnsbl_listed_count > 0 || geo.as_ref().and_then(|g| g.is_proxy) == Some(true) {
        "发现风险信号"
    } else if dnsbl_total_count > 0 {
        "已响应的黑名单未命中"
    } else {
        "证据不足"
    }
    .to_string();

    Ok(IpIntelReport {
        query: raw_query,
        resolved_ip: ip_str,
        geo,
        ptr,
        is_bogon: bogon,
        trust_score,
        trust_label,
        dnsbl_listed_count,
        dnsbl_total_count,
        dnsbl,
        rdap_handle: rdap.as_ref().and_then(|r| r.handle.clone()),
        rdap_cidr: rdap.as_ref().and_then(|r| r.cidr.clone()),
        rdap_rir: rdap.as_ref().and_then(|r| r.registrar_or_rir.clone()),
        rdap_abuse_email: rdap.as_ref().and_then(|r| r.abuse_email.clone()),
        exit_evidence,
        generated_at,
    })
}

/// Queries standard IANA RDAP (`rdap.org`) for a domain, IPv4/IPv6 address, or ASN (e.g. `AS15169`).
pub async fn probe_rdap(query: &str, proxy_port: Option<u16>) -> RouteResult<RdapLookupReport> {
    let client = build_rdap_https_client(proxy_port, 12)?;
    probe_rdap_with_client(&client, query).await
}

async fn probe_rdap_with_client(
    client: &reqwest::Client,
    query: &str,
) -> RouteResult<RdapLookupReport> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(RouteError::new(
            FailureStage::NetProbe,
            "请输入域名、IP 地址或 ASN (如 AS15169)",
        ));
    }

    let (kind, url) = classify_rdap_query(trimmed);
    probe_rdap_url_with_client(client, trimmed, kind, &url).await
}

async fn probe_rdap_url_with_client(
    client: &reqwest::Client,
    trimmed: &str,
    kind: &str,
    url: &str,
) -> RouteResult<RdapLookupReport> {
    let resp = client
        .get(url)
        .header("Accept", "application/rdap+json, application/json")
        .send()
        .await
        .map_err(|e| {
            RouteError::new(FailureStage::NetProbe, format!("RDAP 请求失败 ({trimmed})"))
                .with_detail(e.without_url().to_string())
        })?;

    if resp.url().scheme() != "https" {
        return Err(RouteError::new(
            FailureStage::NetProbe,
            "RDAP 响应必须保持在 HTTPS 传输",
        ));
    }

    if !resp.status().is_success() {
        return Err(RouteError::new(
            FailureStage::NetProbe,
            format!("RDAP 返回 HTTP {}（该 TLD 或资源可能暂不支持 RDAP）", resp.status()),
        ));
    }

    let val: Value = crate::probe_json(resp).await.map_err(|e| {
        RouteError::new(FailureStage::NetProbe, "解析 RDAP JSON 失败").with_detail(e.to_string())
    })?;

    let handle = val
        .get("handle")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let name = val
        .get("name")
        .or_else(|| val.get("ldhName"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let country = val
        .get("country")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let cidr = val
        .get("cidr0_cidrs")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|c| {
            let prefix = c
                .get("v4prefix")
                .or_else(|| c.get("v6prefix"))
                .and_then(|v| v.as_str())?;
            let len = c.get("length").and_then(|v| v.as_u64())?;
            Some(format!("{prefix}/{len}"))
        })
        .or_else(|| {
            let s = val.get("startAddress").and_then(|v| v.as_str())?;
            let e = val.get("endAddress").and_then(|v| v.as_str())?;
            Some(format!("{s} - {e}"))
        });

    let statuses: Vec<String> = val
        .get("status")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let nameservers: Vec<String> = val
        .get("nameservers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|ns| ns.get("ldhName").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let mut created_at = None;
    let mut updated_at = None;
    let mut expires_at = None;
    if let Some(events) = val.get("events").and_then(|v| v.as_array()) {
        for ev in events {
            let action = ev.get("eventAction").and_then(|v| v.as_str()).unwrap_or("");
            let date = ev
                .get("eventDate")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            match action {
                "registration" => created_at = date,
                "last changed" | "last update of RDAP database"
                    if (updated_at.is_none() || action == "last changed") => {
                        updated_at = date;
                    }
                "expiration" => expires_at = date,
                _ => {}
            }
        }
    }

    let (registrar_or_rir, abuse_email) = extract_rdap_entities(&val);
    let raw_json = serde_json::to_string_pretty(&val).unwrap_or_default();

    Ok(RdapLookupReport {
        query: trimmed.to_string(),
        kind: kind.to_string(),
        handle,
        name,
        registrar_or_rir,
        country,
        cidr,
        statuses,
        nameservers,
        created_at,
        updated_at,
        expires_at,
        abuse_email,
        raw_json,
        generated_at: Utc::now().to_rfc3339(),
    })
}

pub fn classify_rdap_query(query: &str) -> (&'static str, String) {
    let q = query.trim();
    if IpAddr::from_str(q).is_ok() {
        return ("ip", format!("https://rdap.org/ip/{q}"));
    }
    let upper = q.to_ascii_uppercase();
    if let Some(num) = upper.strip_prefix("AS")
        && !num.is_empty()
        && num.chars().all(|c| c.is_ascii_digit())
    {
        return ("asn", format!("https://rdap.org/autnum/{num}"));
    }
    if q.chars().all(|c| c.is_ascii_digit()) {
        return ("asn", format!("https://rdap.org/autnum/{q}"));
    }
    let domain = q
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(q)
        .trim();
    let safe_domain: String = domain
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    ("domain", format!("https://rdap.org/domain/{safe_domain}"))
}

fn extract_rdap_entities(val: &Value) -> (Option<String>, Option<String>) {
    let mut registrar: Option<String> = None;
    let mut abuse_email: Option<String> = None;

    fn walk(entities: &[Value], registrar: &mut Option<String>, abuse_email: &mut Option<String>) {
        for ent in entities {
            let roles: Vec<&str> = ent
                .get("roles")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();

            let fn_name = extract_vcard_field(ent, "fn");
            let email = extract_vcard_field(ent, "email");

            if registrar.is_none()
                && (roles.contains(&"registrar")
                    || roles.contains(&"registrant")
                    || roles.contains(&"administrative"))
                && fn_name.is_some()
            {
                *registrar = fn_name;
            }
            if abuse_email.is_none() && roles.contains(&"abuse") && email.is_some() {
                *abuse_email = email;
            }
            if let Some(sub) = ent.get("entities").and_then(|v| v.as_array()) {
                walk(sub, registrar, abuse_email);
            }
        }
    }

    if let Some(ents) = val.get("entities").and_then(|v| v.as_array()) {
        walk(ents, &mut registrar, &mut abuse_email);
    }
    if registrar.is_none() {
        registrar = val
            .get("port43")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
    }
    (registrar, abuse_email)
}

fn extract_vcard_field(entity: &Value, field_name: &str) -> Option<String> {
    let arr = entity
        .get("vcardArray")
        .and_then(|v| v.as_array())
        .and_then(|a| a.get(1))
        .and_then(|v| v.as_array())?;
    for item in arr {
        let Some(parts) = item.as_array() else {
            continue;
        };
        if parts.first().and_then(|v| v.as_str()) == Some(field_name)
            && let Some(s) = parts.get(3).and_then(|v| v.as_str()) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
    }
    None
}

pub(crate) const DNSBL_COUNT: usize = DNSBL_SOURCES.len();

pub(crate) fn answered(entries: &[DnsblEntry]) -> usize {
    entries.iter().filter(|e| e.error.is_none()).count()
}

// Across all simultaneous exits and windows. Include time spent waiting for
// a permit in the former two-resolver budget (10 seconds per resolver).
static DNSBL_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

async fn bounded_dnsbl<T>(
    deadline: tokio::time::Instant,
    query: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout_at(deadline, async {
        let _permit = DNSBL_SLOTS.acquire().await.expect("static DNSBL semaphore");
        query.await
    })
    .await
    .map_err(|_| "DNSBL timeout".to_string())?
}

pub(crate) async fn check_all_dnsbl(client: &reqwest::Client, ipv4: Ipv4Addr) -> Vec<DnsblEntry> {
    let rev = reverse_ipv4(ipv4);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    join_all(DNSBL_SOURCES.iter().map(|src| {
        let qname = format!("{rev}.{}", src.zone);
        async move {
            let start = Instant::now();
            match bounded_dnsbl(deadline, doh_query_json(client, &qname, "A")).await {
                Ok(answers) => {
                    // Valid DNSBL hits return 127.0.0.x (excluding Spamhaus error codes 127.255.255.x)
                    let denied = answers.iter().any(|a| a.starts_with("127.255.255."));
                    let hit = answers.into_iter().find(|a| {
                        !a.starts_with("127.255.255.")
                            && a.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
                    });
                    let error =
                        (denied && hit.is_none()).then(|| "DNSBL refused query".to_string());
                    DnsblEntry {
                        name: src.name.to_string(),
                        zone: src.zone.to_string(),
                        category: src.category.to_string(),
                        listed: hit.is_some(),
                        return_code: hit,
                        latency_ms: start.elapsed().as_millis() as u64,
                        error,
                    }
                }
                Err(e) => DnsblEntry {
                    name: src.name.to_string(),
                    zone: src.zone.to_string(),
                    category: src.category.to_string(),
                    listed: false,
                    return_code: None,
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: Some(e),
                },
            }
        }
    }))
    .await
}

async fn doh_resolve_host(client: &reqwest::Client, host: &str) -> Option<IpAddr> {
    let (v4_res, v6_res) = tokio::join!(
        doh_query_json(client, host, "A"),
        doh_query_json(client, host, "AAAA")
    );
    if let Ok(ans) = v4_res {
        for s in ans {
            if let Ok(ip) = IpAddr::from_str(&s) {
                return Some(ip);
            }
        }
    }
    if let Ok(ans) = v6_res {
        for s in ans {
            if let Ok(ip) = IpAddr::from_str(&s) {
                return Some(ip);
            }
        }
    }
    None
}

pub(crate) async fn doh_lookup_ptr_detailed(
    client: &reqwest::Client,
    ip: IpAddr,
) -> (Option<String>, SourceOutcome, Option<String>) {
    let qname = match ip {
        IpAddr::V4(v4) => format!("{}.in-addr.arpa", reverse_ipv4(v4)),
        IpAddr::V6(v6) => {
            let nibbles: Vec<String> = v6
                .octets()
                .iter()
                .rev()
                .flat_map(|b| [format!("{:x}", b & 0x0f), format!("{:x}", b >> 4)])
                .collect();
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    };
    match doh_query_json_detailed(client, &qname, "PTR").await {
        Ok(answers) => match answers
            .into_iter()
            .next()
            .map(|s| s.trim_end_matches('.').to_string())
            .filter(|s| !s.is_empty())
        {
            Some(ptr) => (Some(ptr), SourceOutcome::Value, None),
            None => (
                None,
                SourceOutcome::ExplicitNegative,
                Some("no_ptr_record".into()),
            ),
        },
        Err((outcome, reason)) => (None, outcome, Some(reason)),
    }
}

/// Performs a FakeIP-immune DNS-over-HTTPS JSON query (Cloudflare DoH with Google DoH fallback).
async fn doh_query_json(
    client: &reqwest::Client,
    name: &str,
    rrtype: &str,
) -> Result<Vec<String>, String> {
    doh_query_json_detailed(client, name, rrtype)
        .await
        .map_err(|(_, reason)| reason)
}

async fn doh_query_json_detailed(
    client: &reqwest::Client,
    name: &str,
    rrtype: &str,
) -> Result<Vec<String>, (SourceOutcome, String)> {
    let endpoints = [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/resolve",
    ];

    let mut last_outcome = SourceOutcome::Failed;
    let mut last_err = "DoH 查询失败".to_string();
    for endpoint in endpoints {
        match client
            .get(endpoint)
            .query(&[("name", name), ("type", rrtype)])
            .header("Accept", "application/dns-json")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(val) = crate::probe_json(resp).await {
                    let status = val.get("Status").and_then(|v| v.as_u64()).unwrap_or(2);
                    // NXDOMAIN (3) simply means "not listed" / no record.
                    // SERVFAIL (2), REFUSED (5), etc. must fall back to the next DoH resolver.
                    if status == 3 {
                        return Ok(Vec::new());
                    }
                    if status != 0 {
                        last_outcome = SourceOutcome::Failed;
                        last_err = format!("DoH DNS status {status}");
                        continue;
                    }
                    let answers = val
                        .get("Answer")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|a| {
                                    a.get("data").and_then(|v| v.as_str()).map(|s| s.to_string())
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    return Ok(answers);
                } else {
                    last_outcome = SourceOutcome::InvalidResponse;
                    last_err = "DoH invalid JSON".to_string();
                }
            }
            Ok(resp) => {
                last_outcome = if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    SourceOutcome::RateLimited
                } else {
                    SourceOutcome::Failed
                };
                last_err = format!("HTTP {}", resp.status().as_u16());
            }
            Err(e) => {
                last_outcome = if e.is_timeout() {
                    SourceOutcome::Timeout
                } else {
                    SourceOutcome::Failed
                };
                last_err = e.without_url().to_string();
            }
        }
    }
    Err((last_outcome, last_err))
}

pub fn reverse_ipv4(v4: Ipv4Addr) -> String {
    let [a, b, c, d] = v4.octets();
    format!("{d}.{c}.{b}.{a}")
}

/// Well-known Tier-1 global transit backbones (used to highlight Tier-1 peers in BGP topology).
pub fn is_tier1_asn(asn: u32) -> bool {
    matches!(
        asn,
        174   // Cogent
        | 209 // CenturyLink / Lumen
        | 701 // Verizon
        | 1299 // Arelion / Twelve99
        | 2914 // NTT
        | 3257 // GTT
        | 3320 // Deutsche Telekom
        | 3356 // Lumen / Level 3
        | 3491 // PCCW Global
        | 5511 // Orange
        | 6453 // Tata Communications
        | 6461 // Zayo
        | 6762 // Telecom Italia Sparkle
        | 6830 // Liberty Global
        | 6939 // Hurricane Electric
        | 7018 // AT&T
        | 12956 // Telxius
    )
}

pub fn parse_asn_number(raw: Option<&str>) -> Option<u32> {
    let s = raw?.trim();
    let token = s.split_whitespace().next()?;
    token
        .strip_prefix("AS")
        .or_else(|| token.strip_prefix("as"))
        .unwrap_or(token)
        .parse::<u32>()
        .ok()
}

/// Cross-checks RIR RDAP registration country against observed GeoIP physical country.
/// Matching codes indicate a native IP; mismatch indicates a broadcast/announced IP block.
pub fn classify_native_ip(rdap_country: Option<&str>, geo_country: Option<&str>) -> Option<bool> {
    let rc = rdap_country.map(str::trim).filter(|s| s.len() == 2)?;
    let gc = geo_country.map(str::trim).filter(|s| s.len() == 2)?;
    Some(rc.eq_ignore_ascii_case(gc))
}

async fn fetch_ripestat_as_holder(client: &reqwest::Client, asn: u32) -> Option<String> {
    let url = format!("https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = crate::probe_json(resp).await.ok()?;
    val.pointer("/data/holder")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Maps RIPEstat `rpki-validation` JSON (`/data/status`) into explicit states so
/// `valid`, `invalid`, `not_found`, and malformed responses are never collapsed together.
/// Note: RIPEstat returns `"unknown"` (RFC 6811 NotFound) when no covering ROA exists.
pub(crate) fn parse_ripestat_rpki_status(val: &Value) -> (String, RpkiValidationState, Option<String>) {
    let raw = val
        .pointer("/data/status")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match raw.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("valid") => ("valid".to_string(), RpkiValidationState::Valid, None),
        Some("invalid") => ("invalid".to_string(), RpkiValidationState::Invalid, Some("invalid".into())),
        Some("invalid_asn") => (
            "invalid".to_string(),
            RpkiValidationState::Invalid,
            Some("invalid_asn".into()),
        ),
        Some("invalid_length") => (
            "invalid".to_string(),
            RpkiValidationState::Invalid,
            Some("invalid_length".into()),
        ),
        Some("unknown" | "not-found" | "not_found") => (
            "not_found".to_string(),
            RpkiValidationState::NotFound,
            Some("no_covering_roa".into()),
        ),
        _ => (
            "request_failed".to_string(),
            RpkiValidationState::RequestFailed,
            Some("invalid_rpki_payload".into()),
        ),
    }
}

fn ripe_asn(value: &Value) -> Option<u32> {
    let parsed = if let Some(n) = value.as_u64() {
        u32::try_from(n).ok()?
    } else {
        let raw = value.as_str()?.trim();
        raw.strip_prefix("AS")
            .or_else(|| raw.strip_prefix("as"))
            .unwrap_or(raw)
            .parse()
            .ok()?
    };
    (parsed > 0).then_some(parsed)
}

fn ripe_announcement(value: &Value, ip: &str) -> Result<(ipnet::IpNet, u32), RpkiValidationState> {
    use RpkiValidationState::{MissingPrefix, RequestFailed};
    let data = value.get("data").and_then(Value::as_object).ok_or(RequestFailed)?;
    if value.get("status").is_some_and(|v| v != "ok") {
        return Err(RequestFailed);
    }
    let prefix = data
        .get("prefix")
        .and_then(|v| match v {
            Value::Null => None,
            Value::String(s) if s.trim().is_empty() => None,
            other => Some(other),
        })
        .ok_or(MissingPrefix)?;
    let net = prefix.as_str().ok_or(RequestFailed)?.parse::<ipnet::IpNet>().map_err(|_| RequestFailed)?;
    let address = ip.parse::<IpAddr>().map_err(|_| RequestFailed)?;
    if net != net.trunc() || !net.contains(&address) {
        return Err(RequestFailed);
    }
    // A provider's organization ASN is not evidence of a BGP origin.
    let asn = data.get("asns").and_then(|v| v.get(0)).and_then(ripe_asn).ok_or(RequestFailed)?;
    Ok((net, asn))
}

pub(crate) async fn fetch_ripestat_rpki_from(
    client: &reqwest::Client,
    base_url: &str,
    expected_host: &str,
    source_asn: u32,
    prefix: Option<&str>,
) -> (String, RpkiValidationState, Option<String>) {
    let Some(pfx) = prefix.map(str::trim).filter(|s| !s.is_empty()) else {
        return (
            "missing_prefix".to_string(),
            RpkiValidationState::MissingPrefix,
            Some("bgp_prefix_missing".to_string()),
        );
    };
    let Ok(network) = pfx.parse::<ipnet::IpNet>() else {
        return ("request_failed".into(), RpkiValidationState::RequestFailed, Some("invalid_prefix".into()));
    };
    let url = format!(
        "{}/data/rpki-validation/data.json?resource=AS{source_asn}&prefix={pfx}",
        base_url.trim_end_matches('/')
    );
    match fetch_verified_https_json_detailed(
        client,
        &url,
        expected_host,
        &[],
        INTEL_MAX_BODY_BYTES,
    )
    .await
    {
        Ok(val) if val.get("status").is_none_or(|v| v == "ok")
            && val.pointer("/data/resource").and_then(ripe_asn) == Some(source_asn)
            && val.pointer("/data/prefix").and_then(Value::as_str)
                .and_then(|p| p.parse::<ipnet::IpNet>().ok()) == Some(network) =>
        {
            parse_ripestat_rpki_status(&val)
        }
        Ok(_) => ("request_failed".into(), RpkiValidationState::RequestFailed, Some("invalid_rpki_binding".into())),
        Err((_, reason)) => (
            "request_failed".to_string(),
            RpkiValidationState::RequestFailed,
            Some(reason.to_string()),
        ),
    }
}

async fn fetch_ripestat_bgp_topology(
    client: &reqwest::Client,
    ip: &str,
    fallback_asn: Option<u32>,
    fallback_name: Option<&str>,
) -> Result<BgpTopologyReport, RpkiValidationState> {
    let net_url = format!("https://stat.ripe.net/data/network-info/data.json?resource={ip}");
    let value = fetch_verified_https_json_detailed(
        client, &net_url, "stat.ripe.net", &[], INTEL_MAX_BODY_BYTES,
    ).await.map_err(|_| RpkiValidationState::RequestFailed)?;
    let (network, source_asn) = ripe_announcement(&value, ip)?;
    let prefix = Some(network.to_string());
    let fallback_name = fallback_name.filter(|_| fallback_asn == Some(source_asn));

    let rpki_fut = fetch_ripestat_rpki_from(
        client,
        "https://stat.ripe.net",
        "stat.ripe.net",
        source_asn,
        prefix.as_deref(),
    );

    let neigh_fut = async {
        let url =
            format!("https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS{source_asn}");
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => crate::probe_json(resp).await.ok(),
            _ => None,
        }
    };

    let holder_fut = fetch_ripestat_as_holder(client, source_asn);

    let ((rpki_status, rpki_state, rpki_reason), neigh_val, holder_name) =
        tokio::join!(rpki_fut, neigh_fut, holder_fut);
    let source_name = holder_name
        .or_else(|| fallback_name.map(String::from))
        .unwrap_or_else(|| format!("AS{source_asn}"));

    let mut raw_upstreams: Vec<(u32, u32)> = Vec::new();
    let mut peers_count: usize = 0;
    let mut observed_paths: u32 = 0;

    if let Some(arr) = neigh_val
        .as_ref()
        .and_then(|v| v.pointer("/data/neighbours"))
        .and_then(|v| v.as_array())
    {
        peers_count = arr.len();
        for item in arr {
            let n_type = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let asn = item.get("asn").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let power = item.get("power").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            if n_type == "left" && asn > 0 {
                observed_paths = observed_paths.saturating_add(power);
                raw_upstreams.push((asn, power));
            }
        }
    }

    // Sort upstream transit providers by RIS observation power descending, keep top 6
    raw_upstreams.sort_by_key(|b| std::cmp::Reverse(b.1));
    raw_upstreams.truncate(6);
    let top_power_sum: u32 = raw_upstreams.iter().map(|(_, p)| *p).sum();

    let upstream_names = join_all(
        raw_upstreams
            .iter()
            .map(|(asn, _)| fetch_ripestat_as_holder(client, *asn)),
    )
    .await;

    let upstreams: Vec<BgpUpstreamPeer> = raw_upstreams
        .into_iter()
        .zip(upstream_names)
        .map(|((asn, power), name_opt)| {
            let share_pct = if top_power_sum > 0 {
                ((power as f64 / top_power_sum as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            BgpUpstreamPeer {
                asn,
                name: name_opt.unwrap_or_else(|| format!("AS{asn}")),
                power,
                share_pct,
                is_tier1: is_tier1_asn(asn),
            }
        })
        .collect();

    Ok(BgpTopologyReport {
        source_asn,
        source_name,
        prefix,
        rpki_status,
        rpki_state: Some(rpki_state),
        rpki_reason,
        observed_paths,
        upstreams,
        peers_count,
        queried_at: Utc::now().to_rfc3339(),
    })
}

/// Deep per-AI-service empirical diagnostics: RDAP native/broadcast check, 13-source DNSBL,
/// DoH PTR, RIPEstat RPKI + BGP upstream topology, multi-source geo comparison, and DNS/UDP leaks.
#[allow(clippy::too_many_arguments)]
pub async fn probe_ai_service_detail(
    service_id: &str,
    exit_ip: Option<&str>,
    cached_geo: Option<&IpGeoSummary>,
    cf_country_code: Option<&str>,
    cf_colo: Option<&str>,
    proxy_port: Option<u16>,
    include_leaks: bool,
) -> RouteResult<AiServiceDetailReport> {
    probe_ai_service_detail_with_options(
        service_id,
        exit_ip,
        cached_geo,
        cf_country_code,
        cf_colo,
        proxy_port,
        include_leaks,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn probe_ai_service_detail_with_options(
    service_id: &str,
    exit_ip: Option<&str>,
    cached_geo: Option<&IpGeoSummary>,
    cf_country_code: Option<&str>,
    cf_colo: Option<&str>,
    proxy_port: Option<u16>,
    include_leaks: bool,
    external_intel_enabled: bool,
) -> RouteResult<AiServiceDetailReport> {
    probe_ai_service_detail_with_mode(
        service_id,
        exit_ip,
        cached_geo,
        cf_country_code,
        cf_colo,
        proxy_port,
        include_leaks,
        external_intel_enabled,
        external_intel_enabled,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn probe_ai_service_detail_with_mode(
    service_id: &str,
    exit_ip: Option<&str>,
    cached_geo: Option<&IpGeoSummary>,
    cf_country_code: Option<&str>,
    cf_colo: Option<&str>,
    proxy_port: Option<u16>,
    include_leaks: bool,
    deep_intel_enabled: bool,
    external_intel_enabled: bool,
) -> RouteResult<AiServiceDetailReport> {
    let client = build_strict_https_client(proxy_port, 10)?;
    let geo_client = build_strict_https_client(proxy_port, 4)?;
    let rdap_client = build_rdap_https_client(proxy_port, 10)?;

    let run_deep_intel = deep_intel_enabled && external_intel_enabled;
    let disabled_reason = if external_intel_enabled {
        "deferred_to_deep_mode"
    } else {
        "external_intel_disabled"
    };

    let parsed_ip = exit_ip
        .and_then(|s| IpAddr::from_str(s.trim()).ok())
        .map(|addr| addr.to_canonical());
    let effective_ip = parsed_ip
        .map(|ip| ip.to_string())
        .or_else(|| exit_ip.map(|s| s.trim().to_string()));
    let bogon = !parsed_ip.is_some_and(is_public_routable_ip);

    // A missing per-host sample must not trigger a lookup of the generic exit.
    let (resolved_geo, geo_outcome, geo_reason) = match effective_ip.as_deref() {
        Some(ip) => match cached_geo.filter(|g| {
            g.ip == ip
                || parsed_ip.is_some_and(|p| {
                    IpAddr::from_str(g.ip.trim())
                        .ok()
                        .map(|addr| addr.to_canonical())
                        == Some(p)
                })
        }) {
            Some(g) => (Some(g.clone()), SourceOutcome::Value, None),
            None if run_deep_intel && !bogon => fetch_ip_geo_detailed(&geo_client, Some(ip)).await,
            None if !run_deep_intel => (
                None,
                SourceOutcome::Disabled,
                Some(disabled_reason.into()),
            ),
            None => (None, SourceOutcome::Unsupported, Some("non_public_ip".into())),
        },
        None => (
            None,
            SourceOutcome::Unsupported,
            Some("no_measured_service_exit".into()),
        ),
    };

    let ip_for_net = effective_ip.clone();
    let fallback_asn = parse_asn_number(resolved_geo.as_ref().and_then(|g| g.asn.as_deref()));
    let fallback_org = resolved_geo.as_ref().and_then(|g| g.org.clone());

    let ptr_fut = async {
        match parsed_ip {
            Some(addr) if !bogon && run_deep_intel => {
                doh_lookup_ptr_detailed(&client, addr).await
            }
            Some(_) if !run_deep_intel => (
                None,
                SourceOutcome::Disabled,
                Some(disabled_reason.into()),
            ),
            Some(_) => (None, SourceOutcome::Unsupported, Some("non_public_ip".into())),
            None => (None, SourceOutcome::Unsupported, None),
        }
    };
    let dnsbl_fut = async {
        match parsed_ip {
            Some(IpAddr::V4(v4)) if !bogon && run_deep_intel => {
                check_all_dnsbl(&client, v4).await
            }
            _ => Vec::new(),
        }
    };
    let rdap_fut = async {
        match ip_for_net.as_deref() {
            Some(ip_s) if !bogon && run_deep_intel => {
                probe_rdap_with_client(&rdap_client, ip_s).await.ok()
            }
            _ => None,
        }
    };
    let bgp_fut = async {
        match ip_for_net.as_deref() {
            Some(ip_s) if !bogon && run_deep_intel => {
                fetch_ripestat_bgp_topology(&client, ip_s, fallback_asn, fallback_org.as_deref())
                    .await
            }
            _ => Err(RpkiValidationState::Unknown),
        }
    };
    let leaks_fut = async {
        if include_leaks && run_deep_intel {
            crate::leaks::probe_leaks(proxy_port).await.ok()
        } else {
            None
        }
    };

    let ((ptr, ptr_outcome, ptr_reason), dnsbl, rdap, bgp_topology, leaks) =
        tokio::join!(ptr_fut, dnsbl_fut, rdap_fut, bgp_fut, leaks_fut);

    let rdap_country = rdap.as_ref().and_then(|r| r.country.clone());
    let geo_cc = resolved_geo
        .as_ref()
        .and_then(|g| g.country_code.as_deref())
        .or(cf_country_code);
    let ip_native = classify_native_ip(rdap_country.as_deref(), geo_cc);

    let mut geo_sources: Vec<GeoSourcePoint> = Vec::new();
    if let Some(ref g) = resolved_geo {
        geo_sources.push(GeoSourcePoint {
            source: g.source.clone(),
            country_code: g.country_code.clone(),
            country: g.country.clone(),
            region: g.region.clone(),
            city: g.city.clone(),
            note: g.timezone.clone(),
        });
    }
    if exit_ip.is_some() && (cf_country_code.is_some() || cf_colo.is_some()) {
        geo_sources.push(GeoSourcePoint {
            source: "Cloudflare Trace".to_string(),
            country_code: cf_country_code.map(String::from),
            country: cf_country_code.map(String::from),
            region: None,
            city: cf_colo.map(|c| format!("边缘节点 {c}")),
            note: Some("实测 HTTP/TLS 落地归属".to_string()),
        });
    }
    if let Some(ref r) = rdap {
        geo_sources.push(GeoSourcePoint {
            source: format!(
                "RIR RDAP ({})",
                r.registrar_or_rir.as_deref().unwrap_or("Registry")
            ),
            country_code: r.country.clone(),
            country: r.country.clone(),
            region: None,
            city: r.cidr.clone(),
            note: r.name.clone(),
        });
    }

    let dnsbl_listed_count = dnsbl.iter().filter(|d| d.listed).count();
    let dnsbl_total_count = answered(&dnsbl);
    let (bgp_topology, lookup_failure) = match bgp_topology {
        Ok(report) => (Some(report), None),
        Err(RpkiValidationState::Unknown) => (None, None),
        Err(state) => (None, Some(state)),
    };
    let rpki_status = bgp_topology.as_ref().map(|b| b.rpki_status.clone())
        .or_else(|| lookup_failure.map(|s| s.as_str().to_string()));
    let generated_at = Utc::now().to_rfc3339();
    let tor_entry = dnsbl.iter().find(|d| d.zone == TOR_EXIT_DNSBL_ZONE);
    let expected_host = core_model::probe::service_trace_host(service_id).map(str::to_owned);
    let rpki_obs = if !run_deep_intel {
        Some(SourceObservation::status(
            "ripestat_rpki",
            SourceOutcome::Disabled,
            Some(disabled_reason.into()),
        ))
    } else if effective_ip.is_none() || bogon {
        None
    } else if let Some(ref bgp) = bgp_topology {
        let state = bgp.rpki_state.unwrap_or(RpkiValidationState::Unknown);
        let outcome = match state {
            RpkiValidationState::Valid | RpkiValidationState::Invalid => SourceOutcome::Value,
            RpkiValidationState::NotFound => SourceOutcome::ExplicitNegative,
            RpkiValidationState::MissingPrefix => SourceOutcome::Unsupported,
            RpkiValidationState::RequestFailed | RpkiValidationState::Unknown => {
                SourceOutcome::Failed
            }
        };
        Some(SourceObservation {
            source: "ripestat_rpki".into(),
            outcome,
            value: Some(state),
            reason_code: bgp.rpki_reason.clone(),
            data_window_days: None,
            ttl_secs: Some(crate::evidence::DEFAULT_TTL_SECS),
        })
    } else {
        lookup_failure.map(|state| {
            let missing = state == RpkiValidationState::MissingPrefix;
            let mut obs = SourceObservation::status(
                "ripestat_rpki",
                if missing { SourceOutcome::Unsupported } else { SourceOutcome::Failed },
                Some(if missing { "bgp_prefix_missing" } else { "bgp_lookup_failed" }.into()),
            );
            obs.value = Some(state);
            obs
        })
    };

    let exit_evidence = Some(merge_exit_evidence(&EvidenceMergeInput {
        target: ObservationTarget {
            kind: ObservationTargetKind::ServiceHost,
            service_id: Some(service_id.to_string()),
            host: expected_host,
            ip: effective_ip.clone(),
            address_family: effective_ip
                .as_deref()
                .map(AddressFamily::from_ip_str)
                .unwrap_or_default(),
            probe_method: if effective_ip.is_none() {
                "service_detail_no_exit".into()
            } else if run_deep_intel {
                "service_detail_deep".into()
            } else {
                "service_detail_shallow".into()
            },
            route_generation: None,
            auth_generation: None,
            proves_live_exit: effective_ip.is_some() && !bogon,
        },
        observed_at: generated_at.clone(),
        geo: Some(match resolved_geo.clone() {
            Some(g) => SourceObservation::value(g.source.clone(), g),
            None => SourceObservation::status("ipwho.is", geo_outcome, geo_reason),
        }),
        trace: if effective_ip.is_some() {
            Some(SourceObservation::value(
                "cf_trace",
                TraceSignal {
                    country_code: cf_country_code.map(String::from),
                    colo: cf_colo.map(String::from),
                },
            ))
        } else {
            Some(SourceObservation::status(
                "service_trace",
                SourceOutcome::Unsupported,
                Some("no_measured_service_exit".into()),
            ))
        },
        ptr: if effective_ip.is_none() {
            None
        } else {
            Some(match ptr.as_ref() {
                Some(p) => SourceObservation::value("doh_ptr", p.clone()),
                None => SourceObservation::status("doh_ptr", ptr_outcome, ptr_reason),
            })
        },
        dnsbl: if effective_ip.is_none() {
            None
        } else if !run_deep_intel {
            Some(SourceObservation::status(
                "dnsbl",
                SourceOutcome::Disabled,
                Some(disabled_reason.into()),
            ))
        } else if bogon {
            Some(SourceObservation::status(
                "dnsbl",
                SourceOutcome::Unsupported,
                Some("non_public_ip".into()),
            ))
        } else if matches!(parsed_ip, Some(IpAddr::V6(_))) {
            Some(SourceObservation::status(
                "dnsbl",
                SourceOutcome::Unsupported,
                Some("ipv6_unsupported".into()),
            ))
        } else {
            Some(SourceObservation {
                source: "dnsbl".into(),
                outcome: if dnsbl_total_count == 0 {
                    SourceOutcome::Failed
                } else if dnsbl_listed_count > 0 {
                    SourceOutcome::Value
                } else {
                    SourceOutcome::ExplicitNegative
                },
                value: Some(DnsblSignal {
                    queried: dnsbl.len(),
                    answered: dnsbl_total_count,
                    hits: dnsbl_listed_count,
                    tor_zone_answered: tor_entry.is_some_and(|e| e.error.is_none()),
                    tor_zone_hit: tor_entry.is_some_and(|e| e.listed),
                }),
                reason_code: (dnsbl_total_count == 0).then(|| "all_dnsbl_failed".into()),
                data_window_days: None,
                ttl_secs: Some(crate::evidence::DEFAULT_TTL_SECS),
            })
        },
        proxycheck: None,
        ipapi_is: None,
        abuseipdb: None,
        rdap: if effective_ip.is_none() {
            None
        } else if !run_deep_intel {
            Some(SourceObservation::status(
                "rdap",
                SourceOutcome::Disabled,
                Some(disabled_reason.into()),
            ))
        } else if bogon {
            Some(SourceObservation::status(
                "rdap",
                SourceOutcome::Unsupported,
                Some("non_public_ip".into()),
            ))
        } else if let Some(ref r) = rdap {
            Some(SourceObservation::value(
                "rdap",
                RdapSignal {
                    country_code: r.country.clone(),
                    rir: r.registrar_or_rir.clone(),
                    cidr: r.cidr.clone(),
                },
            ))
        } else {
            Some(SourceObservation::status(
                "rdap",
                SourceOutcome::Failed,
                Some("rdap_failed".into()),
            ))
        },
        rpki: rpki_obs,
        extra_hosting_keyword_matched: false,
        service_endpoints: None,
    }));

    Ok(AiServiceDetailReport {
        service_id: service_id.to_string(),
        exit_ip: effective_ip,
        is_bogon: bogon,
        ip_native,
        rdap_country,
        rdap_handle: rdap.as_ref().and_then(|r| r.handle.clone()),
        rdap_name: rdap.as_ref().and_then(|r| r.name.clone()),
        rdap_cidr: rdap.as_ref().and_then(|r| r.cidr.clone()),
        rdap_rir: rdap.as_ref().and_then(|r| r.registrar_or_rir.clone()),
        rdap_created_at: rdap.as_ref().and_then(|r| r.created_at.clone()),
        rdap_abuse_email: rdap.as_ref().and_then(|r| r.abuse_email.clone()),
        ptr,
        rpki_status,
        bgp_topology,
        geo_sources,
        dnsbl,
        dnsbl_listed_count,
        dnsbl_total_count,
        leaks,
        exit_evidence,
        generated_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The fan-out test checks all eight process-wide permits. A simultaneous IP query
    // would legitimately hold some of them at its final assertion.
    static DNSBL_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn unavailable_sources_never_yield_a_trust_score() {
        let _guard = DNSBL_TEST_LOCK.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let reject = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                drop(socket);
            }
        });
        let report = probe_ip_intel(Some("1.1.1.1"), Some(port)).await.unwrap();
        reject.abort();
        assert!(report.geo.is_none() && report.ptr.is_none());
        assert_eq!(report.dnsbl_total_count, 0);
        assert_eq!(report.trust_score, None);
        assert_eq!(report.trust_label, "证据不足");
        let ev = report.exit_evidence.as_ref().unwrap();
        assert_eq!(ev.coverage.answered_sources, 0);
        assert!(
            ev.sources
                .iter()
                .any(|s| s.source == "doh_ptr" && s.outcome.is_failure()),
            "failed DoH PTR lookup must be recorded as a failure, not ExplicitNegative"
        );
    }

    #[tokio::test]
    async fn missing_exit_never_adopts_default_geo_or_colo() {
        let geo: IpGeoSummary = serde_json::from_value(serde_json::json!({
            "ip":"203.0.113.1", "country_code":"JP", "source":"generic"
        }))
        .unwrap();
        let detail = probe_ai_service_detail(
            "gemini",
            None,
            Some(&geo),
            Some("JP"),
            Some("NRT"),
            None,
            false,
        )
        .await
        .unwrap();
        assert!(detail.exit_ip.is_none());
        assert!(detail.geo_sources.is_empty());
        assert!(detail.dnsbl.is_empty());
    }

    #[tokio::test]
    async fn dnsbl_fanout_is_bounded_and_timeouts_release_slots() {
        use std::cell::Cell;
        let _guard = DNSBL_TEST_LOCK.lock().await;
        let active = Cell::new(0);
        let peak = Cell::new(0);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        let results = join_all((0..4 * DNSBL_COUNT).map(|_| {
            bounded_dnsbl(deadline, async {
                active.set(active.get() + 1);
                peak.set(peak.get().max(active.get()));
                tokio::task::yield_now().await;
                active.set(active.get() - 1);
                Ok(())
            })
        }))
        .await;
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(peak.get(), 8);
        assert!(
            bounded_dnsbl::<()>(tokio::time::Instant::now(), std::future::pending())
                .await
                .is_err()
        );
        assert_eq!(DNSBL_SLOTS.available_permits(), 8);
    }

    #[test]
    fn failures_are_neither_hits_nor_clean_answers() {
        let entries =
            [(true, None), (false, None), (false, Some("timeout"))].map(|(listed, error)| {
                DnsblEntry {
                    name: "test".into(),
                    zone: "example.invalid".into(),
                    category: "test".into(),
                    listed,
                    return_code: None,
                    latency_ms: 10,
                    error: error.map(String::from),
                }
            });
        let hits = entries.iter().filter(|d| d.listed).count();
        assert_eq!(answered(&entries) - hits, 1);
    }

    #[test]
    fn reverses_ipv4_and_classifies_rdap() {
        assert_eq!(
            reverse_ipv4(Ipv4Addr::new(1, 2, 3, 4)),
            "4.3.2.1"
        );
        assert_eq!(classify_rdap_query("1.1.1.1").0, "ip");
        assert_eq!(classify_rdap_query("AS15169").0, "asn");
        assert_eq!(classify_rdap_query("claude.ai").0, "domain");
    }

    #[test]
    fn detects_native_vs_broadcast_ip_and_tier1_asns() {
        assert_eq!(classify_native_ip(Some("US"), Some("SG")), Some(false));
        assert_eq!(classify_native_ip(Some("US"), Some("us")), Some(true));
        assert_eq!(classify_native_ip(None, Some("SG")), None);

        assert_eq!(parse_asn_number(Some("AS20473 Vultr")), Some(20473));
        assert_eq!(parse_asn_number(Some("1299")), Some(1299));
        assert!(is_tier1_asn(1299));
        assert!(is_tier1_asn(3356));
        assert!(!is_tier1_asn(20473));
    }

    #[tokio::test]
    async fn rdap_follows_https_bootstrap_redirect_and_blocks_http_downgrade() {
        let fx = crate::test_tls::LoopbackTlsFixture::start();
        let redirect = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects");
            }
            if attempt.url().scheme() != "https" {
                return attempt.error("https only");
            }
            attempt.follow()
        });
        let client = reqwest::Client::builder()
            .add_root_certificate(fx.cert.clone())
            .https_only(true)
            .redirect(redirect)
            .no_proxy()
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();
        let ok = probe_rdap_url_with_client(
            &client,
            "1.1.1.1",
            "ip",
            &format!("{}/rdap-bootstrap/1.1.1.1", fx.trusted_base),
        )
        .await
        .expect("RDAP 302 bootstrap to HTTPS authority should succeed");
        assert_eq!(ok.handle.as_deref(), Some("APNIC-1-1-1-0"));
        assert_eq!(ok.country.as_deref(), Some("AU"));
        assert_eq!(ok.cidr.as_deref(), Some("1.1.1.0/24"));

        let err = probe_rdap_url_with_client(
            &client,
            "1.1.1.1",
            "ip",
            &format!("{}/rdap-downgrade/1.1.1.1", fx.trusted_base),
        )
        .await;
        assert!(err.is_err(), "RDAP HTTP downgrade redirect must be rejected");
        assert!(
            fx.traps_log().is_empty(),
            "HTTP downgrade trap must receive 0 requests, got: {}",
            fx.traps_log()
        );
    }

    #[tokio::test]
    async fn e03_external_intel_disabled_skips_third_party_lookups_for_public_exit() {
        let detail = probe_ai_service_detail_with_options(
            "claude",
            Some("1.1.1.1"),
            None,
            Some("US"),
            Some("SFO"),
            None,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(detail.exit_ip.as_deref(), Some("1.1.1.1"));
        assert!(detail.ptr.is_none());
        assert!(detail.dnsbl.is_empty());
        assert!(detail.rdap_rir.is_none());
        assert!(detail.bgp_topology.is_none());
        assert!(detail.leaks.is_none());
        assert_eq!(detail.geo_sources.len(), 1);
        assert_eq!(detail.geo_sources[0].source, "Cloudflare Trace");
        let ev = detail.exit_evidence.as_ref().unwrap();
        assert_eq!(ev.target.kind, ObservationTargetKind::ServiceHost);
        assert_eq!(ev.target.probe_method, "service_detail_shallow");
        assert!(ev.target.proves_live_exit);
        assert!(ev.coverage.disabled_sources >= 4);
    }

    #[test]
    fn announcement_must_cover_target_and_have_a_real_origin() {
        use serde_json::json;
        let validate = |v| ripe_announcement(&v, "192.0.2.17");
        assert_eq!(validate(json!({"data":{"prefix":null}})), Err(RpkiValidationState::MissingPrefix));
        assert_eq!(validate(json!({"data":{"prefix":""}})), Err(RpkiValidationState::MissingPrefix));
        assert_eq!(validate(json!({"data":{"prefix":"  "}})), Err(RpkiValidationState::MissingPrefix));
        for value in [
            json!({"status":"error", "data":{}}),
            json!({"data":{"prefix":"198.51.100.0/24","asns":[64512]}}),
            json!({"data":{"prefix":"192.0.2.0/24","asns":[4294967297u64]}}),
            json!({"data":{"prefix":"192.0.2.0/24","asns":[]}}),
        ] {
            assert_eq!(validate(value), Err(RpkiValidationState::RequestFailed));
        }
        assert_eq!(validate(json!({"data":{"prefix":"192.0.2.0/24","asns":["AS64512"]}})).unwrap().1, 64512);
    }

    #[tokio::test]
    async fn ipv4_mapped_v6_canonicalizes_to_ipv4_and_deferred_reason_is_distinct() {
        let cached = IpGeoSummary {
            ip: "1.1.1.1".into(),
            country: Some("US".into()),
            country_code: Some("US".into()),
            region: None,
            city: None,
            asn: Some("AS13335".into()),
            org: Some("Cloudflare".into()),
            timezone: None,
            is_hosting: None,
            is_proxy: None,
            source: "ipwho.is".into(),
        };
        let detail = probe_ai_service_detail_with_mode(
            "claude",
            Some("::ffff:1.1.1.1"),
            Some(&cached),
            Some("US"),
            Some("SFO"),
            None,
            false,
            false,
            true,
        )
        .await
        .unwrap();
        assert_eq!(detail.exit_ip.as_deref(), Some("1.1.1.1"));
        assert!(!detail.is_bogon);
        let ev = detail.exit_evidence.as_ref().unwrap();
        assert_eq!(ev.target.address_family, AddressFamily::Ipv4);
        let dnsbl_rec = ev.sources.iter().find(|s| s.source == "dnsbl").unwrap();
        assert_eq!(dnsbl_rec.outcome, SourceOutcome::Disabled);
        assert_eq!(dnsbl_rec.reason_code.as_deref(), Some("deferred_to_deep_mode"));
        // Cached geo matched canonically without hitting external network
        assert!(detail.geo_sources.iter().any(|g| g.source == "ipwho.is"));
    }

    #[test]
    fn tor_exit_dnsbl_zone_matches_dan_me_uk_not_tornevall() {
        let entries: Vec<DnsblEntry> = DNSBL_SOURCES
            .iter()
            .map(|src| DnsblEntry {
                name: src.name.into(),
                zone: src.zone.into(),
                category: src.category.into(),
                listed: src.zone == TOR_EXIT_DNSBL_ZONE,
                return_code: (src.zone == TOR_EXIT_DNSBL_ZONE).then(|| "127.0.0.100".into()),
                latency_ms: 10,
                error: None,
            })
            .collect();
        let tor_entry = entries
            .iter()
            .find(|d| d.zone == TOR_EXIT_DNSBL_ZONE)
            .expect("TOR_EXIT_DNSBL_ZONE must exist in DNSBL_SOURCES");
        assert_eq!(tor_entry.name, "Dan.me.uk Tor");
        assert!(tor_entry.listed);
        // opm.tornevall.org precedes torexit.dan.me.uk and must not hijack Tor detection
        let tornevall = entries.iter().find(|d| d.zone == "opm.tornevall.org").unwrap();
        assert!(!tornevall.listed);
    }

    #[tokio::test]
    async fn ripestat_rpki_distinguishes_valid_invalid_not_found_missing_prefix_and_failure() {
        let fx = crate::test_tls::LoopbackTlsFixture::start();
        let client = fx.strict_client();

        let (s, st, _) = fetch_ripestat_rpki_from(
            &client,
            &format!("{}/rpki-valid", fx.trusted_base),
            "127.0.0.1",
            13335,
            Some("1.1.1.0/24"),
        )
        .await;
        assert_eq!((s.as_str(), st), ("valid", RpkiValidationState::Valid));

        let (s, st, reason) = fetch_ripestat_rpki_from(
            &client,
            &format!("{}/rpki-invalid", fx.trusted_base),
            "127.0.0.1",
            13335,
            Some("1.1.1.0/24"),
        )
        .await;
        assert_eq!((s.as_str(), st), ("invalid", RpkiValidationState::Invalid));
        assert_eq!(reason.as_deref(), Some("invalid_asn"));

        for (asn, prefix) in [(64512, "1.1.1.0/24"), (13335, "1.1.1.0/25")] {
            let (_, state, _) = fetch_ripestat_rpki_from(
                &client, &format!("{}/rpki-valid", fx.trusted_base), "127.0.0.1", asn, Some(prefix),
            ).await;
            assert_eq!(state, RpkiValidationState::RequestFailed);
        }
        for path in ["rpki-notfound", "rpki-notfound-dash"] {
            let (s, st, _) = fetch_ripestat_rpki_from(
                &client,
                &format!("{}/{path}", fx.trusted_base),
                "127.0.0.1",
                13335,
                Some("1.1.1.0/24"),
            )
            .await;
            assert_eq!((s.as_str(), st), ("not_found", RpkiValidationState::NotFound));
        }

        let (s, st, _) = fetch_ripestat_rpki_from(
            &client,
            &format!("{}/rpki-valid", fx.trusted_base),
            "127.0.0.1",
            13335,
            None,
        )
        .await;
        assert_eq!(
            (s.as_str(), st),
            ("missing_prefix", RpkiValidationState::MissingPrefix)
        );

        let (s, st, _) = fetch_ripestat_rpki_from(
            &client,
            &format!("{}/rpki-error", fx.trusted_base),
            "127.0.0.1",
            13335,
            Some("1.1.1.0/24"),
        )
        .await;
        assert_eq!(
            (s.as_str(), st),
            ("request_failed", RpkiValidationState::RequestFailed)
        );
    }
}
