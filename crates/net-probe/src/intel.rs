use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::time::Instant;

use chrono::Utc;
use core_model::{
    AiServiceDetailReport, BgpTopologyReport, BgpUpstreamPeer, DnsblEntry, FailureStage,
    GeoSourcePoint, IpGeoSummary, IpIntelReport, RdapLookupReport, RouteError, RouteResult,
};
use futures_util::future::join_all;
use serde_json::Value;

use crate::{
    build_rdap_https_client, build_strict_https_client, detect_hosting_ptr, fetch_ip_geo,
    is_public_routable_ip,
};

struct DnsblSource {
    name: &'static str,
    zone: &'static str,
    category: &'static str,
}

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
    DnsblSource { name: "Dan.me.uk Tor", zone: "torexit.dan.me.uk", category: "Tor 出口" },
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

    let (raw_query, resolved_ip, preloaded_geo) = match query.map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) => {
            if let Ok(ip) = IpAddr::from_str(q) {
                (q.to_string(), ip, None)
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
                    })?;
                (host.to_string(), resolved, None)
            }
        }
        None => {
            let geo = fetch_ip_geo(&geo_client, None).await.ok_or_else(|| {
                RouteError::new(FailureStage::NetProbe, "无法获取当前出口 IP")
            })?;
            let ip = IpAddr::from_str(&geo.ip).map_err(|e| {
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
            Some(g)
        } else if bogon {
            None
        } else {
            fetch_ip_geo(&geo_client, Some(&ip_str)).await
        }
    };
    let ptr_fut = async {
        if bogon {
            None
        } else {
            doh_lookup_ptr(&client, resolved_ip).await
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

    let (mut geo, ptr, rdap, dnsbl) = tokio::join!(geo_fut, ptr_fut, rdap_fut, dnsbl_fut);
    if ptr.as_deref().is_some_and(detect_hosting_ptr)
        && let Some(ref mut g) = geo
    {
        g.is_hosting = Some(true);
    }

    let dnsbl_listed_count = dnsbl.iter().filter(|d| d.listed).count();
    let dnsbl_total_count = answered(&dnsbl);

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
        generated_at: Utc::now().to_rfc3339(),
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

pub(crate) async fn doh_lookup_ptr(client: &reqwest::Client, ip: IpAddr) -> Option<String> {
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
    let answers = doh_query_json(client, &qname, "PTR").await.ok()?;
    answers
        .into_iter()
        .next()
        .map(|s| s.trim_end_matches('.').to_string())
}

/// Performs a FakeIP-immune DNS-over-HTTPS JSON query (Cloudflare DoH with Google DoH fallback).
async fn doh_query_json(
    client: &reqwest::Client,
    name: &str,
    rrtype: &str,
) -> Result<Vec<String>, String> {
    let endpoints = [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/resolve",
    ];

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
                }
            }
            Ok(resp) => {
                last_err = format!("HTTP {}", resp.status().as_u16());
            }
            Err(e) => {
                last_err = e.without_url().to_string();
            }
        }
    }
    Err(last_err)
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

async fn fetch_ripestat_bgp_topology(
    client: &reqwest::Client,
    ip: &str,
    fallback_asn: Option<u32>,
    fallback_name: Option<&str>,
) -> Option<BgpTopologyReport> {
    let net_url = format!("https://stat.ripe.net/data/network-info/data.json?resource={ip}");
    let net_val: Option<Value> = match client.get(&net_url).send().await {
        Ok(resp) if resp.status().is_success() => crate::probe_json(resp).await.ok(),
        _ => None,
    };

    let prefix = net_val
        .as_ref()
        .and_then(|v| v.pointer("/data/prefix"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let source_asn = net_val
        .as_ref()
        .and_then(|v| v.pointer("/data/asns/0"))
        .and_then(|v| {
            v.as_u64()
                .map(|n| n as u32)
                .or_else(|| v.as_str().and_then(|s| s.parse::<u32>().ok()))
        })
        .or(fallback_asn)?;

    let rpki_fut = async {
        let Some(ref pfx) = prefix else {
            return "unknown".to_string();
        };
        let url = format!(
            "https://stat.ripe.net/data/rpki-validation/data.json?resource=AS{source_asn}&prefix={pfx}"
        );
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => crate::probe_json(resp)
                .await
                .ok()
                .and_then(|v| v.pointer("/data/status").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_else(|| "unknown".to_string()),
            _ => "unknown".to_string(),
        }
    };

    let neigh_fut = async {
        let url =
            format!("https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS{source_asn}");
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => crate::probe_json(resp).await.ok(),
            _ => None,
        }
    };

    let holder_fut = fetch_ripestat_as_holder(client, source_asn);

    let (rpki_status, neigh_val, holder_name) = tokio::join!(rpki_fut, neigh_fut, holder_fut);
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

    Some(BgpTopologyReport {
        source_asn,
        source_name,
        prefix,
        rpki_status,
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
    let client = build_strict_https_client(proxy_port, 10)?;
    let geo_client = build_strict_https_client(proxy_port, 4)?;
    let rdap_client = build_rdap_https_client(proxy_port, 10)?;

    // A missing per-host sample must not trigger a lookup of the generic exit.
    let resolved_geo = match exit_ip {
        Some(ip) => match cached_geo.filter(|g| g.ip == ip) {
            Some(g) => Some(g.clone()),
            None if external_intel_enabled => fetch_ip_geo(&geo_client, Some(ip)).await,
            None => None,
        },
        None => None,
    };
    let effective_ip = exit_ip.map(String::from);
    let parsed_ip = effective_ip.as_deref().and_then(|s| IpAddr::from_str(s).ok());
    let bogon = !parsed_ip.is_some_and(is_public_routable_ip);

    let ip_for_net = effective_ip.clone();
    let fallback_asn = parse_asn_number(resolved_geo.as_ref().and_then(|g| g.asn.as_deref()));
    let fallback_org = resolved_geo.as_ref().and_then(|g| g.org.clone());

    let ptr_fut = async {
        match parsed_ip {
            Some(addr) if !bogon && external_intel_enabled => doh_lookup_ptr(&client, addr).await,
            _ => None,
        }
    };
    let dnsbl_fut = async {
        match parsed_ip {
            Some(IpAddr::V4(v4)) if !bogon && external_intel_enabled => {
                check_all_dnsbl(&client, v4).await
            }
            _ => Vec::new(),
        }
    };
    let rdap_fut = async {
        match ip_for_net.as_deref() {
            Some(ip_s) if !bogon && external_intel_enabled => {
                probe_rdap_with_client(&rdap_client, ip_s).await.ok()
            }
            _ => None,
        }
    };
    let bgp_fut = async {
        match ip_for_net.as_deref() {
            Some(ip_s) if !bogon && external_intel_enabled => {
                fetch_ripestat_bgp_topology(&client, ip_s, fallback_asn, fallback_org.as_deref())
                    .await
            }
            _ => None,
        }
    };
    let leaks_fut = async {
        if include_leaks && external_intel_enabled {
            crate::leaks::probe_leaks(proxy_port).await.ok()
        } else {
            None
        }
    };

    let (ptr, dnsbl, rdap, bgp_topology, leaks) =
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
    let rpki_status = bgp_topology.as_ref().map(|b| b.rpki_status.clone());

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
        generated_at: Utc::now().to_rfc3339(),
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
    }
}
