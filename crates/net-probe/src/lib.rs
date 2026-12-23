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

/// Maximum response size accepted for GeoIP metadata documents (64 KiB).
pub const GEO_MAX_BODY_BYTES: usize = 64 * 1024;
/// Maximum response size accepted for third-party threat-intel JSON documents (256 KiB).
pub const INTEL_MAX_BODY_BYTES: usize = 256 * 1024;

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
        false,
    )
}

/// Builds a strict HTTPS-only client with redirects disabled for GeoIP and external threat-intel
/// lookups so HTTP downgrades, cross-domain redirects, and API key forwarding are blocked at the
/// transport layer.
pub fn build_strict_https_client(
    proxy_port: Option<u16>,
    timeout_secs: u64,
) -> RouteResult<reqwest::Client> {
    http_client(
        proxy_port,
        timeout_secs,
        reqwest::redirect::Policy::none(),
        true,
        None,
        true,
    )
}

/// Validates every redirect hop for unauthenticated HTTPS bootstrap services (e.g. `rdap.org`):
/// requires `https://`, forbids credentials, and rejects local/private/bogon hosts.
pub(crate) fn validate_https_public_redirect_url(parsed: &url::Url) -> Result<(), &'static str> {
    if parsed.scheme() != "https" {
        return Err("redirect must stay on https");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("redirect URL must not contain credentials");
    }
    let Some(host) = parsed.host_str() else {
        return Err("redirect URL missing host");
    };
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized == "localhost"
        || [
            ".localhost",
            ".local",
            ".internal",
            ".lan",
            ".home.arpa",
            ".localdomain",
        ]
        .iter()
        .any(|suffix| normalized.ends_with(suffix))
        || normalized
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| !is_public_routable_ip(ip))
    {
        return Err("redirect target points to a local or non-public host");
    }
    Ok(())
}

/// Builds an HTTPS-only client for RFC 7480 RDAP bootstrap lookups (`rdap.org` always responds
/// with HTTP 302 to the authoritative RIR/registry). Follows up to 5 validated HTTPS-only hops
/// to public hosts; never use with API keys or credentialed requests.
pub fn build_rdap_https_client(
    proxy_port: Option<u16>,
    timeout_secs: u64,
) -> RouteResult<reqwest::Client> {
    let redirect = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("RDAP redirect limit exceeded");
        }
        match validate_https_public_redirect_url(attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(msg) => attempt.error(msg),
        }
    });
    http_client(proxy_port, timeout_secs, redirect, true, None, true)
}

/// Builds a probe HTTP client with an explicit redirect policy (e.g. per-hop SSRF validation).
pub fn build_http_client_with_redirect(
    proxy_port: Option<u16>,
    timeout_secs: u64,
    redirect: reqwest::redirect::Policy,
) -> RouteResult<reqwest::Client> {
    http_client(proxy_port, timeout_secs, redirect, false, None, false)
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
    http_client(proxy_port, timeout_secs, redirect, true, None, false)
}

pub fn build_public_http_client_with_ua(
    proxy_port: Option<u16>,
    timeout_secs: u64,
    redirect: reqwest::redirect::Policy,
    user_agent: &str,
) -> RouteResult<reqwest::Client> {
    http_client(
        proxy_port,
        timeout_secs,
        redirect,
        true,
        Some(user_agent),
        false,
    )
}

struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|addr| is_public_routable_ip(addr.ip()))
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
    https_only: bool,
) -> RouteResult<reqwest::Client> {
    // Share connections within a probe only. The same loopback port can
    // belong to a different route, node or kernel on the next invocation.
    let mut builder = reqwest::Client::builder()
        .redirect(redirect)
        .https_only(https_only)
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

/// Checks that an IP address is a globally routable public IP (rejects private, loopback,
/// link-local, CGNAT, FakeIP, documentation, reserved, and non-global IPv6 addresses).
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if is_bogon_ip(canonical) {
        return false;
    }
    match canonical {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            !matches!(a, 0 | 240..=255) && ([a, b, c] != [192, 0, 0] || matches!(d, 9 | 10))
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            a & 0xe000 == 0x2000 && [a, b, c] != [0x2001, 2, 0] && !(a == 0x3fff && b < 0x1000)
        }
    }
}

/// Validates a response IP echoed by a third-party GeoIP/intel provider:
/// - must be a valid public routable IP,
/// - if `requested` is `Some`, must match the requested IP and address family after canonicalization.
pub(crate) fn checked_public_geo_ip(value: &str, requested: Option<&str>) -> Option<String> {
    let ip = value.trim().parse::<IpAddr>().ok()?.to_canonical();
    if !is_public_routable_ip(ip) {
        return None;
    }
    if let Some(expected_raw) = requested {
        let expected = expected_raw.trim().parse::<IpAddr>().ok()?.to_canonical();
        if expected != ip {
            return None;
        }
    }
    Some(ip.to_string())
}

fn valid_country_code(raw: Option<&str>) -> Option<String> {
    let code = raw?.trim();
    if code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(code.to_ascii_uppercase())
    } else {
        None
    }
}

// Shared egress addresses share a quota. Do not retain any target IP or key.
static GEO_RESUME: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// Clears the GeoIP 429 rate-limit backoff (e.g., when switching nodes, networks, or routes
/// so one shared exit's quota limit never stalls unrelated nodes).
pub fn reset_geo_rate_limit() {
    if let Ok(mut resume) = GEO_RESUME.lock() {
        *resume = None;
    }
}

/// Validates and sends a strict HTTPS JSON request to a fixed expected host with size limits
/// and post-response URL/status/header verification (rejecting downgrades, redirects, partial
/// responses, WAF challenges, and oversized bodies).
pub(crate) async fn fetch_verified_https_json(
    client: &reqwest::Client,
    url_str: &str,
    expected_host: &str,
    headers: &[(&str, &str)],
    max_bytes: usize,
) -> Option<Value> {
    let parsed = url::Url::parse(url_str).ok()?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    if !host.eq_ignore_ascii_case(expected_host) {
        return None;
    }
    let quota = expected_host == "ipwho.is";
    if quota
        && GEO_RESUME
            .lock()
            .ok()?
            .is_some_and(|t| t > std::time::Instant::now())
    {
        return None;
    }
    let mut req = client.get(parsed.as_str());
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.send().await.ok()?;
    if quota && resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let delay = geo_retry_delay(resp.headers().get(reqwest::header::RETRY_AFTER));
        let until = std::time::Instant::now() + delay;
        let mut resume = GEO_RESUME.lock().ok()?;
        *resume = Some(resume.map_or(until, |old| old.max(until)));
        return None;
    }
    if resp.status() != reqwest::StatusCode::OK {
        return None;
    }
    if resp.headers().contains_key("cf-mitigated")
        || resp.headers().contains_key(reqwest::header::CONTENT_RANGE)
    {
        return None;
    }
    if resp.url().scheme() != "https"
        || !resp
            .url()
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(expected_host))
    {
        return None;
    }
    let bytes = probe_body(resp, max_bytes).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn geo_retry_delay(value: Option<&reqwest::header::HeaderValue>) -> Duration {
    let secs = value
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    // Default to 60s when Retry-After is absent; cap at 1h so a bad header cannot brick GeoIP.
    Duration::from_secs(secs.unwrap_or(60).clamp(1, 3600))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GeoProviderKind {
    IpWhoIs,
    #[cfg(test)]
    IpInfo,
}

#[derive(Debug, Clone)]
pub(crate) struct GeoEndpoint {
    pub kind: GeoProviderKind,
    pub base_url: String,
    pub expected_host: String,
    pub source: String,
}

impl GeoEndpoint {
    fn request_url(&self, ip: Option<&str>) -> String {
        let base = self.base_url.trim_end_matches('/');
        match (self.kind, ip) {
            (GeoProviderKind::IpWhoIs, Some(addr)) => format!("{base}/{addr}"),
            (GeoProviderKind::IpWhoIs, None) => format!("{base}/"),
            #[cfg(test)]
            (GeoProviderKind::IpInfo, Some(addr)) => format!("{base}/{addr}/json"),
            #[cfg(test)]
            (GeoProviderKind::IpInfo, None) => format!("{base}/json"),
        }
    }
}

fn default_geo_endpoint() -> GeoEndpoint {
    GeoEndpoint {
        kind: GeoProviderKind::IpWhoIs,
        base_url: "https://ipwho.is".into(),
        expected_host: "ipwho.is".into(),
        source: "ipwho.is".into(),
    }
}

/// Only IPWhois is enabled. No automatic disclosure to another provider on failure.
pub(crate) async fn fetch_ip_geo(
    client: &reqwest::Client,
    ip: Option<&str>,
) -> Option<IpGeoSummary> {
    fetch_ip_geo_with_endpoints(
        client,
        ip,
        &default_geo_endpoint(),
        None,
        Duration::from_secs(3),
    )
    .await
}

pub(crate) async fn fetch_ip_geo_with_endpoints(
    client: &reqwest::Client,
    ip: Option<&str>,
    primary: &GeoEndpoint,
    backup: Option<&GeoEndpoint>,
    total_budget: Duration,
) -> Option<IpGeoSummary> {
    let normalized_target = match ip {
        Some(raw) => {
            let parsed = raw.trim().parse::<IpAddr>().ok()?.to_canonical();
            if !is_public_routable_ip(parsed) {
                return None;
            }
            Some(parsed.to_string())
        }
        None => None,
    };
    let target_ref = normalized_target.as_deref();

    let mut summary = tokio::time::timeout(
        total_budget,
        hedged(
            fetch_geo_endpoint(client, target_ref, primary),
            async { fetch_geo_endpoint(client, target_ref, backup?).await },
            Duration::from_millis(1200),
        ),
    )
    .await
    .ok()??;

    // Cross-check against known hosting/VPS ASNs and provider names so datacenter IPs
    // (such as Vultr / AS20473 "The Constant Company, LLC") are never misclassified.
    if detect_hosting_by_asn_or_org(summary.asn.as_deref(), summary.org.as_deref()) {
        summary.is_hosting = Some(true);
    }

    Some(summary)
}

async fn fetch_geo_endpoint(
    client: &reqwest::Client,
    ip: Option<&str>,
    endpoint: &GeoEndpoint,
) -> Option<IpGeoSummary> {
    let url = endpoint.request_url(ip);
    let val = fetch_verified_https_json(
        client,
        &url,
        &endpoint.expected_host,
        &[],
        GEO_MAX_BODY_BYTES,
    )
    .await?;
    match endpoint.kind {
        GeoProviderKind::IpWhoIs => parse_ipwhois_summary(&val, ip, &endpoint.source),
        #[cfg(test)]
        GeoProviderKind::IpInfo => parse_ipinfo_summary(&val, ip, &endpoint.source),
    }
}

fn parse_ipwhois_summary(val: &Value, ip: Option<&str>, source: &str) -> Option<IpGeoSummary> {
    if val.get("success").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let ip_str = checked_public_geo_ip(val.get("ip")?.as_str()?, ip)?;
    let conn = val.get("connection");
    let asn_num = conn.and_then(|c| c.get("asn")).and_then(|v| v.as_u64());
    let org = conn
        .and_then(|c| c.get("org").or_else(|| c.get("isp")))
        .and_then(|v| v.as_str())
        .map(str::trim)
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
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        country_code: valid_country_code(val.get("country_code").and_then(|v| v.as_str())),
        region: val
            .get("region")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        city: val
            .get("city")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        asn: asn_num.map(|n| format!("AS{n}")),
        org,
        timezone: val
            .get("timezone")
            .and_then(|t| t.get("id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        // ipwho.is free tier lacks an authoritative hosting flag: only set Some(true) when matched,
        // leaving None otherwise so we never falsely claim an unverified IP is non-hosting or residential.
        is_hosting: if is_hosting { Some(true) } else { None },
        is_proxy: None,
        source: source.to_string(),
    })
}

#[cfg(test)]
fn parse_ipinfo_summary(val: &Value, ip: Option<&str>, source: &str) -> Option<IpGeoSummary> {
    let ip_str = checked_public_geo_ip(val.get("ip")?.as_str()?, ip)?;
    let org_raw = val
        .get("org")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim();
    let (asn, org) = if let Some((a, rest)) = org_raw.split_once(' ') {
        if a.starts_with("AS") && a[2..].bytes().all(|b| b.is_ascii_digit()) && a.len() > 2 {
            let rest = rest.trim();
            (
                Some(a.to_string()),
                (!rest.is_empty()).then(|| rest.to_string()),
            )
        } else {
            (None, Some(org_raw.to_string()))
        }
    } else if !org_raw.is_empty() {
        (None, Some(org_raw.to_string()))
    } else {
        (None, None)
    };
    let cc = valid_country_code(val.get("country").and_then(|v| v.as_str()));
    let is_hosting = detect_hosting_heuristic(org.as_deref().unwrap_or_default());

    Some(IpGeoSummary {
        ip: ip_str,
        country: cc.clone(),
        country_code: cc,
        region: val
            .get("region")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        city: val
            .get("city")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        asn,
        org,
        timezone: val
            .get("timezone")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        is_hosting: if is_hosting { Some(true) } else { None },
        is_proxy: None,
        source: source.to_string(),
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
mod test_tls;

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
            checked_public_geo_ip("2606:4700::1", Some("2606:4700:0::1")).as_deref(),
            Some("2606:4700::1")
        );
        assert_eq!(checked_public_geo_ip("1.1.1.1", Some("8.8.8.8")), None);
        assert_eq!(checked_public_geo_ip("192.0.2.2", Some("192.0.2.1")), None);
        assert_eq!(checked_public_geo_ip("127.0.0.1", None), None);
        assert_eq!(checked_public_geo_ip("10.0.0.1", Some("10.0.0.1")), None);
        assert_eq!(checked_public_geo_ip("invalid", None), None);
    }

    #[test]
    fn e02_default_geo_endpoints_are_https_only_without_ip_api() {
        let ep = default_geo_endpoint();
        assert_eq!(ep.base_url, "https://ipwho.is");
        assert_eq!(ep.expected_host, "ipwho.is");
        assert_eq!(geo_retry_delay(None).as_secs(), 60);
        assert_eq!(
            geo_retry_delay(Some(&"120".parse().unwrap())).as_secs(),
            120
        );
        assert_eq!(
            geo_retry_delay(Some(&"999999".parse().unwrap())).as_secs(),
            3600
        );
        // Backoff can be cleared on route/node change.
        {
            let mut slot = GEO_RESUME.lock().unwrap();
            *slot = Some(std::time::Instant::now() + Duration::from_secs(60));
        }
        reset_geo_rate_limit();
        assert!(GEO_RESUME.lock().unwrap().is_none());
    }

    #[test]
    fn rdap_redirect_validator_allows_public_https_and_blocks_downgrade_or_private() {
        for ok in [
            "https://rdap.apnic.net/ip/1.1.1.1",
            "https://rdap.arin.net/registry/ip/8.8.8.8",
            "https://rdap.verisign.com/com/v1/domain/example.com",
        ] {
            let url = url::Url::parse(ok).unwrap();
            assert!(
                validate_https_public_redirect_url(&url).is_ok(),
                "expected valid RDAP hop: {ok}"
            );
        }
        for bad in [
            "http://rdap.apnic.net/ip/1.1.1.1",
            "https://user:pass@rdap.apnic.net/ip/1.1.1.1",
            "https://localhost/ip/1.1.1.1",
            "https://a.localhost/ip/1.1.1.1",
            "https://printer.local/ip/1.1.1.1",
            "https://meta.internal/ip/1.1.1.1",
            "https://127.0.0.1/ip/1.1.1.1",
            "https://10.0.0.1/ip/1.1.1.1",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/ip/1.1.1.1",
            "https://[::ffff:127.0.0.1]/ip/1.1.1.1",
        ] {
            let url = url::Url::parse(bad).unwrap();
            assert!(
                validate_https_public_redirect_url(&url).is_err(),
                "expected rejection for RDAP hop: {bad}"
            );
        }
    }

    #[tokio::test]
    async fn e02_geo_rejects_bogon_and_http_targets_with_zero_requests() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });
        let client = build_strict_https_client(None, 2).unwrap();
        let https_ep = GeoEndpoint {
            kind: GeoProviderKind::IpWhoIs,
            base_url: format!("https://127.0.0.1:{port}"),
            expected_host: "127.0.0.1".into(),
            source: "test".into(),
        };
        let http_ep = GeoEndpoint {
            kind: GeoProviderKind::IpInfo,
            base_url: format!("http://127.0.0.1:{port}"),
            expected_host: "127.0.0.1".into(),
            source: "http-test".into(),
        };

        for non_public in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "0.0.0.1",
            "::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(
                fetch_ip_geo_with_endpoints(
                    &client,
                    Some(non_public),
                    &https_ep,
                    Some(&https_ep),
                    Duration::from_secs(2),
                )
                .await
                .is_none(),
                "non-public target {non_public} must be rejected"
            );
        }
        assert!(
            fetch_ip_geo_with_endpoints(
                &client,
                Some("1.1.1.1"),
                &http_ep,
                Some(&http_ep),
                Duration::from_secs(2),
            )
            .await
            .is_none(),
            "plaintext http:// endpoint must be rejected before sending"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test]
    async fn e02_geo_https_verification_and_backup_fallback() {
        let fx = test_tls::LoopbackTlsFixture::start();
        let client = fx.strict_client();
        let ep = |kind, base: String, source: &str| GeoEndpoint {
            kind,
            base_url: base,
            expected_host: "127.0.0.1".into(),
            source: source.into(),
        };
        let backup = ep(
            GeoProviderKind::IpInfo,
            format!("{}/ok-ipinfo", fx.trusted_base),
            "ipinfo-backup",
        );

        // 1) Primary succeeds over verified HTTPS and does NOT falsely set is_hosting=Some(false).
        let ok_primary = ep(
            GeoProviderKind::IpWhoIs,
            format!("{}/ok-ipwhois", fx.trusted_base),
            "ipwhois-primary",
        );
        let res = fetch_ip_geo_with_endpoints(
            &client,
            Some("1.1.1.1"),
            &ok_primary,
            Some(&backup),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(res.source, "ipwhois-primary");
        assert_eq!(res.ip, "1.1.1.1");
        assert_eq!(res.is_hosting, None);

        // 2) Untrusted cert, HTTP downgrade, redirect, wrong/bogon IP, oversized (CL & chunked),
        //    and cf-mitigated primary responses must all be rejected and fall back to valid HTTPS backup.
        let bad_primaries = [
            ep(
                GeoProviderKind::IpWhoIs,
                format!("{}/ok-ipwhois", fx.untrusted_base),
                "untrusted",
            ),
            ep(
                GeoProviderKind::IpWhoIs,
                format!("{}/downgrade", fx.trusted_base),
                "downgrade",
            ),
            ep(
                GeoProviderKind::IpWhoIs,
                format!("{}/redirect", fx.trusted_base),
                "redirect",
            ),
            ep(
                GeoProviderKind::IpWhoIs,
                format!("{}/wrong-ip", fx.trusted_base),
                "wrong-ip",
            ),
            ep(
                GeoProviderKind::IpWhoIs,
                format!("{}/bogon-ip", fx.trusted_base),
                "bogon-ip",
            ),
            ep(
                GeoProviderKind::IpWhoIs,
                format!("{}/oversized-cl", fx.trusted_base),
                "oversized-cl",
            ),
            ep(
                GeoProviderKind::IpWhoIs,
                format!("{}/oversized-chunked", fx.trusted_base),
                "oversized-chunked",
            ),
            ep(
                GeoProviderKind::IpWhoIs,
                format!("{}/cf-mitigated", fx.trusted_base),
                "cf-mitigated",
            ),
        ];
        for primary in &bad_primaries {
            let fallback = fetch_ip_geo_with_endpoints(
                &client,
                Some("1.1.1.1"),
                primary,
                Some(&backup),
                Duration::from_secs(3),
            )
            .await
            .unwrap_or_else(|| panic!("expected valid HTTPS backup for {}", primary.source));
            assert_eq!(
                fallback.source, "ipinfo-backup",
                "primary {} must not win",
                primary.source
            );
            assert_eq!(fallback.ip, "1.1.1.1");
            assert_eq!(fallback.country_code.as_deref(), Some("US"));
        }

        // 3) When both providers fail, degrade cleanly to None without touching HTTP.
        let failed = fetch_ip_geo_with_endpoints(
            &client,
            Some("1.1.1.1"),
            &bad_primaries[0],
            Some(&bad_primaries[1]),
            Duration::from_secs(3),
        )
        .await;
        assert!(failed.is_none());

        // 4) Confirm neither the HTTP downgrade trap nor the redirect trap was ever contacted.
        let traps = fx.traps_log();
        assert!(
            traps.is_empty(),
            "redirect/downgrade trap must receive 0 requests, got: {traps}"
        );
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

#[cfg(test)]
mod geo_transport_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn rejected_requests_never_reach_proxy_and_failed_tls_never_downgrades() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client =
            build_strict_https_client(Some(listener.local_addr().unwrap().port()), 2).unwrap();
        for ip in [
            "127.0.0.1",
            "::ffff:10.0.0.1",
            "192.0.2.1",
            "0.1.2.3",
            "198.18.0.1",
            "bad",
        ] {
            assert!(fetch_ip_geo(&client, Some(ip)).await.is_none());
        }
        for url in ["http://ipwho.is/", "https://ipwho.is@other.invalid/"] {
            assert!(
                fetch_verified_https_json(&client, url, "ipwho.is", &[("Key", "fixture")], 16)
                    .await
                    .is_none()
            );
        }
        let observe = async {
            {
                let host = "ipwho.is";
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    bytes.push(socket.read_u8().await.unwrap());
                    assert!(bytes.len() < 4096);
                }
                let request = String::from_utf8(bytes).unwrap();
                assert!(request.starts_with(&format!("CONNECT {host}:443 HTTP/")));
                assert!(!request.contains("fixture"));
                // Drop the tunnel before the handshake.
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (geo, ()) = tokio::join!(fetch_ip_geo(&client, None), observe);
            assert!(geo.is_none());
        })
        .await
        .unwrap();
    }

    #[test]
    fn both_sources_require_matching_public_echo() {
        for parse in [parse_ipwhois_summary, parse_ipinfo_summary] {
            for invalid in [
                serde_json::json!({}),
                serde_json::json!({"ip":"::1"}),
                serde_json::json!({"ip":"10.0.0.2"}),
            ] {
                assert!(parse(&invalid, None, "fixture").is_none());
            }
            let response = serde_json::json!({"ip":"2606:4700::1","success":true});
            assert!(parse(&response, Some("2606:4700::2"), "fixture").is_none());
            assert!(parse(&response, Some("2606:4700:0::1"), "fixture").is_some());
        }
    }
}
