pub mod ai;
pub mod browser;
pub mod cloudflare;
pub mod colo;
pub mod connectivity;
pub mod exit;
pub mod intel;
pub mod leaks;
pub mod privacy;
pub mod scoring;

use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use core_model::{FailureStage, IpGeoSummary, RouteError, RouteResult};
use serde_json::Value;

#[cfg(windows)]
pub const PROBE_USER_AGENT: &str = concat!("NodalRoute-Probe/", env!("CARGO_PKG_VERSION"), " (Windows)");
#[cfg(not(windows))]
pub const PROBE_USER_AGENT: &str = concat!("NodalRoute-Probe/", env!("CARGO_PKG_VERSION"), " (macOS)");

#[derive(Debug)]
enum ProbeBodyError {
    TooLarge,
    Read(reqwest::Error),
}

impl ProbeBodyError {
    fn message(self) -> &'static str {
        match self {
            Self::TooLarge => "Probe response exceeds size limit",
            Self::Read(_) => "Unable to read probe response",
        }
    }
}

// These endpoints return small metadata documents, never throughput payloads.
// Count actual decoded bytes even for chunked responses without Content-Length.
async fn probe_body(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, ProbeBodyError> {
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        return Err(ProbeBodyError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(ProbeBodyError::Read)?
    {
        if chunk.len() > limit - body.len() {
            return Err(ProbeBodyError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn probe_text(resp: reqwest::Response) -> Result<String, &'static str> {
    let bytes = probe_body(resp, 512 * 1024).await.map_err(ProbeBodyError::message)?;
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

async fn probe_json(resp: reqwest::Response) -> Result<Value, &'static str> {
    serde_json::from_slice(&probe_body(resp, 4 * 1024 * 1024).await.map_err(ProbeBodyError::message)?)
        .map_err(|_| "Invalid probe JSON")
}

/// Builds a reqwest HTTP client either bypassing system proxies (`None`) or explicitly routing
/// through NodalRoute's active `sing-box` mixed inbound (`Some(port)`).
pub fn build_http_client(
    proxy_port: Option<u16>,
    timeout_secs: u64,
) -> RouteResult<reqwest::Client> {
    http_client(
        proxy_port,
        timeout_secs,
        reqwest::redirect::Policy::default(),
        false,
        None,
    )
}

/// Builds a probe HTTP client with an explicit redirect policy (e.g. per-hop SSRF validation).
pub fn build_http_client_with_redirect(
    proxy_port: Option<u16>,
    timeout_secs: u64,
    redirect: reqwest::redirect::Policy,
) -> RouteResult<reqwest::Client> {
    http_client(proxy_port, timeout_secs, redirect, false, None)
}

/// Like [`build_http_client_with_redirect`], but a direct connection may only reach
/// public addresses. URL checks see host names only; a public-looking name can still
/// resolve to loopback, link-local metadata or LAN addresses (DNS rebinding). Every
/// resolution, including each redirect hop, drops bogon answers before connecting.
/// Through the local proxy the proxy resolves the target, so no local lookup happens.
pub fn build_public_http_client(
    proxy_port: Option<u16>,
    timeout_secs: u64,
    redirect: reqwest::redirect::Policy,
) -> RouteResult<reqwest::Client> {
    http_client(proxy_port, timeout_secs, redirect, true, None)
}

pub fn build_public_http_client_with_ua(
    proxy_port: Option<u16>,
    timeout_secs: u64,
    redirect: reqwest::redirect::Policy,
    user_agent: &str,
) -> RouteResult<reqwest::Client> {
    http_client(proxy_port, timeout_secs, redirect, true, Some(user_agent))
}

struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|addr| !is_bogon_ip(addr.ip()))
                .collect();
            if addrs.is_empty() {
                return Err("host resolves only to local or reserved addresses".into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn http_client(
    proxy_port: Option<u16>,
    timeout_secs: u64,
    redirect: reqwest::redirect::Policy,
    public_only: bool,
    user_agent: Option<&str>,
) -> RouteResult<reqwest::Client> {
    // Share connections within a probe only. The same loopback port can
    // belong to a different route, node or kernel on the next invocation.
    let mut builder = reqwest::Client::builder()
        .redirect(redirect)
        .timeout(Duration::from_secs(timeout_secs))
        .connect_timeout(Duration::from_secs(timeout_secs.min(8)))
        .user_agent(user_agent.unwrap_or(PROBE_USER_AGENT));

    if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(|e| {
            RouteError::new(FailureStage::NetProbe, "Invalid local proxy address")
                .with_detail(e.to_string())
        })?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
        if public_only {
            builder = builder.dns_resolver(std::sync::Arc::new(PublicOnlyResolver));
        }
    }

    builder.build().map_err(|e| {
        RouteError::new(FailureStage::NetProbe, "Failed building probe HTTP client")
            .with_detail(e.to_string())
    })
}

// Start the backup immediately on early failure. After the delay, both
// branches keep polling the original futures, even when the primary fails.
async fn hedged<T>(
    primary: impl Future<Output = Option<T>>,
    backup: impl Future<Output = Option<T>>,
    delay: Duration,
) -> Option<T> {
    tokio::pin!(primary, backup);
    tokio::select! {
        biased;
        value = &mut primary => return match value {
            Some(_) => value,
            None => backup.await,
        },
        _ = tokio::time::sleep(delay) => {}
    }
    tokio::select! {
        value = &mut primary => match value { Some(_) => value, None => backup.await },
        value = &mut backup => match value { Some(_) => value, None => primary.await },
    }
}

fn checked_ip(value: &str, requested: Option<&str>) -> Option<String> {
    let ip = value.parse::<IpAddr>().ok()?;
    if let Some(expected) = requested
        && expected.parse::<IpAddr>().ok()? != ip
    {
        return None;
    }
    Some(ip.to_string())
}

/// Fetches GeoIP + ASN summary for a target IP (or visitor IP when `ip` is `None`).
/// Prioritizes `ip-api.com` (real database-backed `hosting` and `proxy` flags) with a
/// 1.5s hedged fallback to `ipwho.is`, then `ipinfo.io`, eliminating 10–30s stalls when
/// shared VPN exits are rate-limited.
pub async fn fetch_ip_geo(client: &reqwest::Client, ip: Option<&str>) -> Option<IpGeoSummary> {
    let primary = hedged(
        fetch_from_ipapi(client, ip),
        fetch_from_ipwhois(client, ip),
        Duration::from_millis(1500),
    )
    .await;

    let mut summary = match primary {
        Some(res) => res,
        None => fetch_from_ipinfo(client, ip).await?,
    };

    // Cross-check against known hosting/VPS ASNs and provider names so datacenter IPs
    // (such as Vultr / AS20473 "The Constant Company, LLC") are never misclassified as residential.
    if detect_hosting_by_asn_or_org(summary.asn.as_deref(), summary.org.as_deref()) {
        summary.is_hosting = Some(true);
    }

    Some(summary)
}

async fn fetch_from_ipwhois(client: &reqwest::Client, ip: Option<&str>) -> Option<IpGeoSummary> {
    let url = match ip {
        Some(addr) => format!("https://ipwho.is/{addr}"),
        None => "https://ipwho.is/".to_string(),
    };
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = crate::probe_json(resp).await.ok()?;
    if val.get("success").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let ip_str = checked_ip(val.get("ip")?.as_str()?, ip)?;
    let conn = val.get("connection");
    let asn_num = conn.and_then(|c| c.get("asn")).and_then(|v| v.as_u64());
    let org = conn
        .and_then(|c| c.get("org").or_else(|| c.get("isp")))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let isp = conn
        .and_then(|c| c.get("isp"))
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let is_hosting = detect_hosting_heuristic(org.as_deref().unwrap_or(isp));

    Some(IpGeoSummary {
        ip: ip_str,
        country: val
            .get("country")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        country_code: val
            .get("country_code")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        region: val
            .get("region")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        city: val
            .get("city")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        asn: asn_num.map(|n| format!("AS{n}")),
        org,
        timezone: val
            .get("timezone")
            .and_then(|t| t.get("id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        // ipwho.is free tier lacks an authoritative hosting flag: only set Some(true) when matched,
        // leaving None otherwise so we never falsely claim an unverified IP is residential.
        is_hosting: if is_hosting { Some(true) } else { None },
        is_proxy: None,
        source: "ipwho.is".to_string(),
    })
}

async fn fetch_from_ipapi(client: &reqwest::Client, ip: Option<&str>) -> Option<IpGeoSummary> {
    let target = ip.unwrap_or("");
    let url = format!(
        "http://ip-api.com/json/{target}?fields=status,country,countryCode,regionName,city,timezone,isp,org,as,proxy,hosting,query"
    );
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = crate::probe_json(resp).await.ok()?;
    if val.get("status").and_then(|v| v.as_str()) != Some("success") {
        return None;
    }
    let ip_str = checked_ip(val.get("query")?.as_str()?, ip)?;
    let as_field = val.get("as").and_then(|v| v.as_str()).unwrap_or_default();
    let asn = as_field
        .split_whitespace()
        .next()
        .filter(|s| s.starts_with("AS"))
        .map(|s| s.to_string());
    let org = val
        .get("org")
        .or_else(|| val.get("isp"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    Some(IpGeoSummary {
        ip: ip_str,
        country: val
            .get("country")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        country_code: val
            .get("countryCode")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        region: val
            .get("regionName")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        city: val
            .get("city")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        asn,
        org,
        timezone: val
            .get("timezone")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        is_hosting: val.get("hosting").and_then(|v| v.as_bool()),
        is_proxy: val.get("proxy").and_then(|v| v.as_bool()),
        source: "ip-api.com".to_string(),
    })
}

async fn fetch_from_ipinfo(client: &reqwest::Client, ip: Option<&str>) -> Option<IpGeoSummary> {
    let url = match ip {
        Some(addr) => format!("https://ipinfo.io/{addr}/json"),
        None => "https://ipinfo.io/json".to_string(),
    };
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = crate::probe_json(resp).await.ok()?;
    let ip_str = checked_ip(val.get("ip")?.as_str()?, ip)?;
    let org_raw = val.get("org").and_then(|v| v.as_str()).unwrap_or_default();
    let (asn, org) = if let Some((a, rest)) = org_raw.split_once(' ') {
        if a.starts_with("AS") {
            (Some(a.to_string()), Some(rest.to_string()))
        } else {
            (None, Some(org_raw.to_string()))
        }
    } else if !org_raw.is_empty() {
        (None, Some(org_raw.to_string()))
    } else {
        (None, None)
    };
    let cc = val
        .get("country")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let is_hosting = detect_hosting_heuristic(org.as_deref().unwrap_or_default());

    Some(IpGeoSummary {
        ip: ip_str,
        country: cc.clone(),
        country_code: cc,
        region: val
            .get("region")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        city: val
            .get("city")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        asn,
        org,
        timezone: val
            .get("timezone")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        is_hosting: if is_hosting { Some(true) } else { None },
        is_proxy: None,
        source: "ipinfo.io".to_string(),
    })
}

/// Checks both known datacenter/VPS ASNs and organization keywords.
pub fn detect_hosting_by_asn_or_org(asn: Option<&str>, org: Option<&str>) -> bool {
    const HOSTING_ASNS: &[&str] = &[
        "AS20473",  // The Constant Company / Vultr
        "AS14061",  // DigitalOcean
        "AS16509",  // Amazon AWS
        "AS14618",  // Amazon AWS
        "AS15169",  // Google Cloud
        "AS396982", // Google Cloud
        "AS8075",   // Microsoft Azure
        "AS24940",  // Hetzner
        "AS16276",  // OVH
        "AS63949",  // Akamai / Linode
        "AS9009",   // M247
        "AS13335",  // Cloudflare
        "AS45102",  // Alibaba Cloud
        "AS37963",  // Alibaba Cloud
        "AS132203", // Tencent Cloud
        "AS31898",  // Oracle Cloud
        "AS60068",  // Datacamp / CDN77
        "AS212238", // Datacamp
        "AS51167",  // Contabo
        "AS25820",  // IT7 / BandwagonHost
        "AS36352",  // ColoCrossing / RackNerd
        "AS40676",  // Psychz
        "AS8100",   // QuadraNet
        "AS53667",  // FranTech / BuyVM
        "AS21859",  // Zenlayer
        "AS906",    // DMIT
        "AS46562",  // Total Server Solutions
        "AS12876",  // Scaleway
        "AS202425", // IP Volume
        "AS199524", // G-Core Labs
        "AS47583",  // Hostinger
        "AS8560",   // IONOS
    ];
    if let Some(a) = asn {
        let up = a.trim().to_ascii_uppercase();
        if HOSTING_ASNS.iter().any(|&h| h == up) {
            return true;
        }
    }
    org.is_some_and(detect_hosting_heuristic)
}

/// Checks whether a PTR reverse-DNS hostname strongly indicates a datacenter/VPS host.
pub fn detect_hosting_ptr(ptr: &str) -> bool {
    let lower = ptr.trim().to_ascii_lowercase();
    const PTR_PATTERNS: &[&str] = &[
        "vultrusercontent.com",
        "amazonaws.com",
        "googleusercontent.com",
        "linodeusercontent.com",
        "digitalocean.com",
        "hetzner.",
        "your-server.de",
        "ovh.net",
        "ovh.ca",
        "contaboserver.net",
        "scaleway.com",
        "oraclecloud.com",
        "azure.com",
        "cloudapp.net",
        "colocrossing.com",
        "racknerd",
        "vps.",
        ".vps.",
        "datacenter",
        "hosting",
    ];
    PTR_PATTERNS.iter().any(|p| lower.contains(p))
}

fn contains_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let tlen = token.len();
    let mut pos = 0;
    while let Some(idx) = haystack[pos..].find(token) {
        let start = pos + idx;
        let end = start + tlen;
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Heuristic detection for cloud/datacenter/VPS providers when the GeoIP feed omits a hosting flag.
pub fn detect_hosting_heuristic(org: &str) -> bool {
    let lower = org.to_ascii_lowercase();
    const PHRASES: &[&str] = &[
        "constant company",
        "amazon",
        "google cloud",
        "microsoft",
        "azure",
        "digitalocean",
        "vultr",
        "choopa",
        "linode",
        "akamai",
        "hetzner",
        "cloudflare",
        "alibaba",
        "aliyun",
        "tencent cloud",
        "huawei cloud",
        "oracle",
        "racknerd",
        "bandwagon",
        "contabo",
        "datacamp",
        "cdn77",
        "m247",
        "leaseweb",
        "cogent",
        "zenlayer",
        "dmit",
        "misaka",
        "xtom",
        "scaleway",
        "kamatera",
        "frantech",
        "buyvm",
        "psychz",
        "quadranet",
        "colocrossing",
        "gcore",
        "hostinger",
        "ionos",
        "upcloud",
        "hosting",
        "datacenter",
        "data center",
    ];
    if PHRASES.iter().any(|k| lower.contains(k)) {
        return true;
    }
    // Short / ambiguous tokens require ASCII word boundaries to avoid false positives
    // such as "iCloud", "SoundCloud", "Observer Telecom", or "Lawson".
    const WORD_TOKENS: &[&str] = &["aws", "ovh", "it7", "cloud", "server", "servers", "vps"];
    WORD_TOKENS.iter().any(|t| contains_token(&lower, t))
}

/// Checks whether an IP address is private, loopback, link-local, documentation, or bogon.
pub fn is_bogon_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                // CGNAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
                // Benchmarking / FakeIP 198.18.0.0/15
                || (v4.octets()[0] == 198 && (v4.octets()[1] == 18 || v4.octets()[1] == 19))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                // RFC 3849 documentation prefix 2001:db8::/32
                || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8)
                // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) addresses
                || v6
                    .to_ipv4_mapped()
                    .or_else(|| v6.to_ipv4())
                    .is_some_and(|v4| is_bogon_ip(IpAddr::V4(v4)))
        }
    }
}

/// Reads the local macOS/Unix IANA timezone name (e.g. `Asia/Shanghai`) from `/etc/localtime`.
pub fn detect_local_timezone() -> Option<String> {
    if let Ok(tz) = std::env::var("TZ") {
        let trimmed = tz.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.trim_start_matches(':').to_string());
        }
    }
    let link = std::fs::read_link("/etc/localtime").ok()?;
    let s = link.to_string_lossy();
    if let Some((_, rest)) = s.split_once("zoneinfo/") {
        return Some(rest.to_string());
    }
    None
}

/// Reads the local OS locale string (e.g. `zh_CN.UTF-8` or `en_US`).
/// Cached in process memory to avoid repeatedly spawning `defaults` on Tokio workers.
pub fn detect_local_locale() -> Option<String> {
    static CACHED_LOCALE: OnceLock<Option<String>> = OnceLock::new();
    CACHED_LOCALE
        .get_or_init(|| {
            for key in ["LC_ALL", "LANG", "LC_CTYPE"] {
                if let Ok(val) = std::env::var(key) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() && trimmed != "C" && trimmed != "POSIX" {
                        return Some(trimmed.to_string());
                    }
                }
            }
            #[cfg(target_os = "macos")]
            {
                if let Ok(out) = std::process::Command::new("/usr/bin/defaults")
                    .args(["read", "-g", "AppleLocale"])
                    .output()
                    && out.status.success()
                {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
            None
        })
        .clone()
}

/// Parses a Cloudflare `/cdn-cgi/trace` plaintext key=value body.
pub fn parse_cf_trace_body(body: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[tokio::test]
    async fn delayed_failure_reuses_started_backup() {
        let started = tokio::sync::Notify::new();
        let primary = async {
            started.notified().await;
            None
        };
        let backup = async {
            started.notify_one();
            tokio::task::yield_now().await;
            Some(7)
        };
        assert_eq!(hedged(primary, backup, Duration::ZERO).await, Some(7));
        let never = async { panic!("unexpected backup") };
        assert_eq!(
            hedged(async { Some(1) }, never, Duration::ZERO).await,
            Some(1)
        );
        assert_eq!(
            hedged(async { None }, async { Some(2) }, Duration::from_secs(60)).await,
            Some(2)
        );
    }

    #[tokio::test]
    async fn public_only_resolver_rejects_names_that_resolve_to_loopback() {
        use reqwest::dns::Resolve;
        let name: reqwest::dns::Name = "localhost".parse().unwrap();
        assert!(PublicOnlyResolver.resolve(name).await.is_err());
        // An IP literal never reaches the resolver; the URL validator covers it.
        let client =
            build_public_http_client(None, 2, reqwest::redirect::Policy::none()).unwrap();
        assert!(client.get("http://localhost:9/").send().await.is_err());
    }

    #[test]
    fn geo_must_describe_the_requested_ip() {
        assert_eq!(
            checked_ip("2001:db8::1", Some("2001:db8:0::1")).as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(checked_ip("192.0.2.2", Some("192.0.2.1")), None);
        assert_eq!(checked_ip("invalid", None), None);
    }

    #[test]
    fn parses_cf_trace_correctly() {
        let sample = "fl=511f11\nh=www.cloudflare.com\nip=149.28.155.247\nts=1734231234.12\nvisit_scheme=https\ncolo=SIN\nhttp=http/2\nloc=SG\ntls=TLSv1.3\nsni=plaintext\nwarp=off\ngateway=off\nkex=X25519MLKEM768\n";
        let map = parse_cf_trace_body(sample);
        assert_eq!(map.get("ip").map(String::as_str), Some("149.28.155.247"));
        assert_eq!(map.get("colo").map(String::as_str), Some("SIN"));
        assert_eq!(map.get("loc").map(String::as_str), Some("SG"));
        assert_eq!(colo::lookup_cf_colo("SIN"), Some("新加坡"));
    }

    #[test]
    fn detects_bogon_and_fakeip() {
        assert!(is_bogon_ip(IpAddr::from_str("198.18.0.1").unwrap()));
        assert!(is_bogon_ip(IpAddr::from_str("100.64.1.2").unwrap()));
        assert!(is_bogon_ip(IpAddr::from_str("127.0.0.1").unwrap()));
        assert!(is_bogon_ip(IpAddr::from_str("::ffff:127.0.0.1").unwrap()));
        assert!(is_bogon_ip(
            IpAddr::from_str("::ffff:169.254.169.254").unwrap()
        ));
        assert!(is_bogon_ip(IpAddr::from_str("::ffff:10.0.0.1").unwrap()));
        assert!(is_bogon_ip(IpAddr::from_str("2001:db8::1").unwrap()));
        assert!(!is_bogon_ip(IpAddr::from_str("::ffff:1.1.1.1").unwrap()));
        assert!(!is_bogon_ip(IpAddr::from_str("1.1.1.1").unwrap()));
        assert!(!is_bogon_ip(IpAddr::from_str("8.8.8.8").unwrap()));
    }

    #[test]
    fn detects_hosting_orgs() {
        assert!(detect_hosting_heuristic("The Constant Company, LLC (Vultr)"));
        assert!(detect_hosting_heuristic("Amazon Data Services Singapore"));
        assert!(!detect_hosting_heuristic("China Telecom Guangdong"));
    }
}
