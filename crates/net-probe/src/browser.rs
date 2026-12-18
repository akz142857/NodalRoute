//! User-initiated browser observation. The page never receives an IPC credential,
//! history or native report. A one-use capability travels only in the fragment.
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::Html,
    routing::{get, post},
};
use core_model::{FailureStage, RouteError, RouteResult};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::{net::TcpListener, sync::oneshot};
use uuid::Uuid;

const TTL: Duration = Duration::from_secs(90);
const PAGE: &str = include_str!("browser.html");

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Host,
    Srflx,
    Relay,
    Prflx,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    kind: Kind,
    address: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Environment {
    ua: String,
    platform: String,
    renderer: String,
    language: String,
    timezone: String,
    offset: i16,
    voice_languages: Vec<String>,
    chinese_font: Option<bool>,
    chrome_major: Option<u16>,
}
impl Environment {
    fn valid(&self) -> bool {
        let clean = |v: &str, n: usize| {
            v.len() <= n
                && !v.chars().any(|c| {
                    c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
                })
        };
        clean(&self.ua, 512)
            && clean(&self.renderer, 512)
            && clean(&self.platform, 64)
            && clean(&self.language, 64)
            && clean(&self.timezone, 100)
            && self.offset.unsigned_abs() <= 840
            && self.voice_languages.len() <= 12
            && self.voice_languages.iter().all(|v| clean(v, 32))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    environment: Option<Environment>,
    web: Vec<IpAddr>,
    candidates: Vec<Candidate>,
    resolvers: Vec<IpAddr>,
    complete: bool,
    dns_a: bool,
    dns_aaaa: bool,
}

#[derive(Serialize, Debug)]
pub struct BrowserReport {
    environment: Option<Environment>,
    dns_source: Option<String>,
    resolver_origins: Vec<String>,
    dns_failed: bool,
    web: Vec<IpAddr>,
    candidates: Vec<(Kind, IpAddr)>,
    hidden: usize,
    resolvers: Vec<IpAddr>,
    dns_a: bool,
    dns_aaaa: bool,
    ice_complete: bool,
    exposed: bool,
    differs: bool,
    has_reference: bool,
    generated_at: String,
}

fn public(ip: &IpAddr) -> bool {
    !crate::is_bogon_ip(*ip)
        && match ip {
            IpAddr::V4(v) => (1..224).contains(&v.octets()[0]),
            IpAddr::V6(v) => v.segments()[0] & 0xe000 == 0x2000,
        }
}

impl Sample {
    fn report(self, local: &[IpAddr], dns_enabled: bool) -> BrowserReport {
        let mut candidates = vec![];
        let mut hidden = 0;
        for c in self.candidates {
            let ip = c.address.parse::<IpAddr>().ok().map(|a| a.to_canonical());
            if let Some(ip) = ip.filter(public) {
                if !candidates.contains(&(c.kind, ip)) {
                    candidates.push((c.kind, ip));
                }
            } else {
                hidden += 1;
            }
        }
        let web: Vec<_> = self.web.into_iter().filter(public).collect();
        let mut observed = candidates
            .iter()
            .filter(|(k, _)| *k != Kind::Relay)
            .map(|(_, ip)| ip);
        let exposed = observed.clone().chain(&web).any(|ip| local.contains(ip));
        let differs = !web.is_empty() && observed.any(|ip| !web.contains(ip));
        let resolvers: Vec<_> = self
            .resolvers
            .into_iter()
            .filter(|ip| dns_enabled && public(ip))
            .collect();
        let has_reference = !web.is_empty()
            && web
                .iter()
                .all(|ip| local.iter().any(|addr| addr.is_ipv4() == ip.is_ipv4()));
        BrowserReport {
            environment: self.environment,
            resolver_origins: vec![],
            dns_source: dns_enabled.then(|| zone().to_owned()),
            dns_failed: false,
            web,
            candidates,
            hidden,
            dns_a: !resolvers.is_empty() && self.dns_a,
            dns_aaaa: !resolvers.is_empty() && self.dns_aaaa,
            resolvers,
            ice_complete: self.complete,
            exposed,
            differs,
            has_reference,
            generated_at: chrono::Utc::now().to_rfc3339(),
        }
    }
}

#[derive(Clone)]
struct Session {
    host: String,
    token: String,
    start: SystemTime,
    started: Arc<AtomicBool>,
    send: Arc<Mutex<Option<oneshot::Sender<Sample>>>>,
    zone: String,
    dns: Option<(reqwest::Client, Uuid)>,
}

impl Session {
    fn valid(&self, h: &HeaderMap) -> bool {
        h.get("host").and_then(|v| v.to_str().ok()) == Some(&self.host)
            && self.start.elapsed().is_ok_and(|elapsed| elapsed < TTL)
    }
}

async fn page(
    State(s): State<Session>,
    h: HeaderMap,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    if !s.valid(&h) {
        return Err(StatusCode::FORBIDDEN);
    }
    let nonce = Uuid::new_v4().simple().to_string();
    let targets = if s.zone.is_empty() {
        "https://api64.ipify.org https://*.mullvad.net".into()
    } else {
        format!("https://*.{}", s.zone)
    };
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self' {targets}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );
    Ok((
        [
            ("content-security-policy", csp),
            ("cache-control", "no-store".into()),
            ("referrer-policy", "no-referrer".into()),
            ("x-content-type-options", "nosniff".into()),
        ],
        Html(
            PAGE.replace("{{nonce}}", &nonce)
                .replace("{{zone}}", &s.zone),
        ),
    ))
}

fn authorized(s: &Session, h: &HeaderMap) -> bool {
    s.valid(h)
        && h.get("origin").and_then(|v| v.to_str().ok()) == Some(&format!("http://{}", s.host))
        && h.get("x-session").and_then(|v| v.to_str().ok()) == Some(&s.token)
}

// A random public challenge is separate from the loopback capability. The browser
// triggers resolution. Only the managed proxy can fetch the provider metadata.
fn valid_domain(d: &str) -> bool {
    d.strip_prefix("dnsleak.")
        .and_then(|v| v.strip_suffix(".mullvad.net"))
        .is_some_and(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}
async fn provider_json(c: &reqwest::Client, path: &str) -> Option<serde_json::Value> {
    let r = c
        .get(format!("https://am.i.mullvad.net/{path}"))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    serde_json::from_slice(&crate::probe_body(r, 65536).await.ok()?).ok()
}
fn resolver_list(v: &serde_json::Value) -> Option<Vec<IpAddr>> {
    let rows = v.as_array()?;
    let mut ips = vec![];
    for row in rows.iter().take(32) {
        let ip = row
            .get("ip")?
            .as_str()?
            .parse::<IpAddr>()
            .ok()?
            .to_canonical();
        if public(&ip) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Some(ips)
}
fn origins(observation: &serde_json::Value, resolvers: &[IpAddr]) -> Vec<String> {
    let mut result = vec![];
    for row in observation.as_array().into_iter().flatten().take(32) {
        if !row["ip"]
            .as_str()
            .and_then(|v| v.parse::<IpAddr>().ok())
            .is_some_and(|ip| resolvers.contains(&ip.to_canonical()))
        {
            continue;
        }
        let label = ["organization", "country"]
            .into_iter()
            .filter_map(|k| row[k].as_str())
            .filter(|s| {
                !s.trim().is_empty()
                    && s.len() <= 90
                    && s.chars()
                        .all(|c| c.is_alphanumeric() || " .,&-()'".contains(c))
            })
            .collect::<Vec<_>>()
            .join(" · ");
        if !label.is_empty() && !result.contains(&label) {
            result.push(label);
        }
    }
    result
}

async fn begin(State(s): State<Session>, h: HeaderMap) -> (StatusCode, Json<Option<String>>) {
    if !authorized(&s, &h)
        || s.send
            .lock()
            .unwrap()
            .as_ref()
            .is_none_or(|tx| tx.is_closed())
    {
        return (StatusCode::FORBIDDEN, Json(None));
    }
    if s.started.swap(true, Ordering::SeqCst) {
        return (StatusCode::GONE, Json(None));
    }
    let mut challenge = None;
    if let Some((client, id)) = s.dns
        && let Some(config) = provider_json(&client, "config").await
        && let Some(domain) = config["dns_leak_domain"]
            .as_str()
            .filter(|d| valid_domain(d))
    {
        challenge = Some(format!("https://{id}.{domain}/"));
    }
    (StatusCode::OK, Json(challenge))
}

async fn submit(State(s): State<Session>, h: HeaderMap, Json(sample): Json<Sample>) -> StatusCode {
    if !authorized(&s, &h) || !s.started.load(Ordering::SeqCst) {
        return StatusCode::FORBIDDEN;
    }
    if sample.environment.as_ref().is_some_and(|e| !e.valid())
        || sample.web.len() > 2
        || sample.candidates.len() > 64
        || sample.resolvers.len() > 32
        || sample.candidates.iter().any(|v| v.address.len() > 128)
    {
        return StatusCode::BAD_REQUEST;
    }
    match s.send.lock().unwrap().take() {
        Some(tx) if !tx.is_closed() => {
            let _ = tx.send(sample);
            StatusCode::NO_CONTENT
        }
        _ => StatusCode::GONE,
    }
}

fn error() -> RouteError {
    RouteError::new(
        FailureStage::NetProbe,
        "浏览器检测已取消、超时或不可用，请重新检测。",
    )
}

// The operator must control both wildcard HTTPS and the delegated DNS zone.
// Never accept an arbitrary URL supplied by the WebView or subscription.
pub fn zone() -> &'static str {
    option_env!("NODALROUTE_PRIVACY_ZONE")
        .filter(|s| {
            s.len() < 200
                && s.contains('.')
                && s.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                })
        })
        .unwrap_or("")
}

pub async fn check(
    proxy: Option<u16>,
    ready: impl FnOnce(String) -> bool,
) -> RouteResult<BrowserReport> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| error())?;
    let host = listener.local_addr().map_err(|_| error())?.to_string();
    let token = Uuid::new_v4().simple().to_string();
    let link = format!("http://{host}/#{token}");
    let (send, rx) = oneshot::channel();
    let start = SystemTime::now();
    let dns = proxy.filter(|_| zone().is_empty()).and_then(|port| {
        crate::build_http_client_with_redirect(Some(port), 4, reqwest::redirect::Policy::none())
            .ok()
            .map(|c| (c, Uuid::new_v4()))
    });
    let state = Session {
        dns: dns.clone(),
        host,
        token,
        start,
        started: Default::default(),
        send: Arc::new(Mutex::new(Some(send))),
        zone: zone().into(),
    };
    let app = Router::new()
        .route("/", get(page))
        .route("/start", post(begin))
        .route("/result", post(submit))
        .layer(DefaultBodyLimit::max(16384))
        .with_state(state);
    if !ready(link) {
        return Err(error());
    }
    let sample = tokio::select! {
        biased;
        _ = tokio::time::sleep(TTL) => return Err(error()),
        result = rx => result.map_err(|_| error())?,
        _ = axum::serve(listener, app).into_future() => return Err(error()),
    };
    let local = crate::privacy::local_public().await;
    if !start.elapsed().is_ok_and(|v| v < TTL) {
        return Err(error());
    }
    let mut report = sample.report(&local, !zone().is_empty());
    if let Some((client, id)) = dns {
        report.dns_source = Some("Mullvad".into());
        let observation = tokio::time::timeout(
            TTL.saturating_sub(start.elapsed().unwrap_or(TTL)),
            provider_json(&client, &format!("dnsleak/{id}")),
        )
        .await
        .ok()
        .flatten();
        if let Some(observation) = observation
            && let Some(ips) = resolver_list(&observation)
        {
            report.resolver_origins = origins(&observation, &ips);
            report.resolvers = ips;
        } else {
            report.dns_failed = true;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_challenges_and_resolvers_are_bounded() {
        assert!(valid_domain("dnsleak.dk-cph-conncheck-001.mullvad.net"));
        for name in [
            "dnsleak.x.mullvad.net.evil.org",
            "dnsleak.x/y.mullvad.net",
            "dnsleak..mullvad.net",
            "dnsleak.x@y.mullvad.net",
        ] {
            assert!(!valid_domain(name));
        }
        assert!(
            resolver_list(&serde_json::json!([{"ip":"127.0.0.1"}]))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            resolver_list(&serde_json::json!([{"ip":"1.1.1.1"},{"ip":"1.1.1.1"}]))
                .unwrap()
                .len(),
            1
        );
        assert!(resolver_list(&serde_json::json!({"ip":"1.1.1.1"})).is_none());
    }
    fn sample() -> Sample {
        serde_json::from_value(serde_json::json!({
            "web":["8.8.8.8"], "candidates":[{"kind":"srflx","address":"1.1.1.1"},
            {"kind":"host","address":"abc.local"},{"kind":"host","address":"192.168.1.2"},
            {"kind":"relay","address":"9.9.9.9"}], "resolvers":["8.8.4.4"],
            "complete":true,"dns_a":true,"dns_aaaa":true
        }))
        .unwrap()
    }
    #[test]
    fn environment_data_is_bounded_and_cannot_change_exposure() {
        let mut s = sample();
        let mut env = Environment {
            ua: "Chrome/159.0.0.0".into(),
            platform: "MacIntel".into(),
            renderer: "Apple M4".into(),
            language: "en-US".into(),
            timezone: "Asia/Singapore".into(),
            offset: -480,
            voice_languages: vec![],
            chinese_font: Some(true),
            chrome_major: Some(159),
        };
        assert!(env.valid());
        env.voice_languages = vec!["zh-CN".into(); 13];
        assert!(!env.valid());
        env.voice_languages.clear();
        env.ua.push('\n');
        assert!(!env.valid());
        env.ua.pop();
        s.environment = Some(env);
        assert!(s.report(&["1.1.1.1".parse().unwrap()], false).exposed);
    }

    #[test]
    fn no_false_clear_or_resolver_as_client() {
        let s = sample().report(&["8.8.4.4".parse().unwrap()], true);
        assert!(!s.exposed && s.differs && s.dns_a && s.dns_aaaa);
        assert!(
            !sample()
                .report(&["2606:4700:4700::1111".parse().unwrap()], false)
                .has_reference
        );
        assert_eq!(
            origins(
                &serde_json::json!([
            {"ip":"8.8.4.4","organization":"Example","country":"Singapore"},
            {"ip":"127.0.0.1","country":"Ignored"}]),
                &s.resolvers
            ),
            ["Example · Singapore"]
        );
        assert_eq!(s.hidden, 2);
        let s = sample().report(&["1.1.1.1".parse().unwrap()], false);
        assert!(s.exposed && !s.dns_a && s.resolvers.is_empty());
        let mut partial = sample();
        partial.candidates.retain(|c| c.kind == Kind::Relay);
        partial.complete = false;
        let s = partial.report(&["9.9.9.9".parse().unwrap()], true);
        assert!(!s.exposed && !s.differs && !s.ice_complete);
    }
    #[tokio::test]
    async fn origin_token_expiry_and_single_consumption() {
        let (send, rx) = oneshot::channel();
        let mut s = Session {
            host: "127.0.0.1:1234".into(),
            token: "secret".into(),
            start: SystemTime::now(),
            started: Default::default(),
            send: Arc::new(Mutex::new(Some(send))),
            zone: String::new(),
            dns: None,
        };
        let mut h = HeaderMap::new();
        h.insert("host", s.host.parse().unwrap());
        h.insert("origin", "http://127.0.0.1:1234".parse().unwrap());
        let post = |s, h| submit(State(s), h, Json(sample()));
        assert_eq!(post(s.clone(), h.clone()).await, StatusCode::FORBIDDEN);
        h.insert("x-session", "secret".parse().unwrap());
        for (key, value) in [
            ("host", "example.org"),
            ("origin", "https://example.org"),
            ("x-session", "other"),
        ] {
            let mut bad = h.clone();
            bad.insert(key, value.parse().unwrap());
            assert_eq!(post(s.clone(), bad).await, StatusCode::FORBIDDEN);
        }
        assert_eq!(post(s.clone(), h.clone()).await, StatusCode::FORBIDDEN);
        assert_eq!(begin(State(s.clone()), h.clone()).await.0, StatusCode::OK);
        assert_eq!(begin(State(s.clone()), h.clone()).await.0, StatusCode::GONE);
        s.start -= TTL;
        assert_eq!(post(s.clone(), h.clone()).await, StatusCode::FORBIDDEN);
        s.start = SystemTime::now();
        assert_eq!(post(s.clone(), h.clone()).await, StatusCode::NO_CONTENT);
        assert_eq!(post(s, h).await, StatusCode::GONE);
        assert!(rx.await.is_ok());
    }
}

#[cfg(test)]
#[tokio::test]
#[ignore = "Requires Playwright Python in PRIVACY_PYTHON and a loopback listener"]
async fn chromium_loopback() {
    let report = chromium("--local").await;
    assert_eq!(report.web, vec!["8.8.8.8".parse::<IpAddr>().unwrap()]);
    assert!(
        report.differs
            && report
                .candidates
                .contains(&(Kind::Srflx, "1.1.1.1".parse().unwrap()))
    );
}

#[cfg(test)]
#[tokio::test]
#[ignore = "Requires explicit NODALROUTE_LIVE_BROWSER=1. Public ipify and Cloudflare STUN."]
async fn live_browser_sample() {
    assert_eq!(std::env::var("NODALROUTE_LIVE_BROWSER").as_deref(), Ok("1"));
    let report = chromium("--live").await;
    println!(
        "Browser exit samples={}, ICE complete={}, srflx={}, differs={}, local match={}, independent reference={}, resolver count={}",
        report.web.len(),
        report.ice_complete,
        report
            .candidates
            .iter()
            .filter(|(kind, _)| *kind == Kind::Srflx)
            .count(),
        report.differs,
        report.exposed,
        report.has_reference,
        report.resolvers.len()
    );
    assert!(!report.web.is_empty());
    if std::env::var_os("NODALROUTE_TEST_PROXY").is_some() {
        assert!(!report.resolvers.is_empty() && !report.dns_failed);
    }
    let env = report.environment.as_ref().unwrap();
    println!(
        "Platform {} Chrome {:?} Apple Metal {} timezone {} voice locales {} DNS {:?} failed {}",
        env.platform,
        env.chrome_major,
        env.renderer.contains("Metal"),
        env.timezone,
        env.voice_languages.len(),
        report.dns_source,
        report.dns_failed
    );
    assert!(!env.ua.is_empty() && !env.timezone.is_empty());
}

#[cfg(all(test, target_os = "macos"))]
#[tokio::test]
#[ignore = "Opens a one-time page in the current Chrome profile. Requires an explicit click."]
async fn current_chrome_profile() {
    let port = std::env::var("NODALROUTE_TEST_PROXY")
        .unwrap()
        .parse()
        .unwrap();
    let report = check(Some(port), |url| {
        println!("Open tab: {}", url.split_once('#').unwrap().0);
        std::process::Command::new("/usr/bin/open")
            .args(["-a", "Google Chrome", &url])
            .status()
            .is_ok_and(|s| s.success())
    })
    .await
    .unwrap();
    println!("DNS origins {:?}", report.resolver_origins);
    let env = report.environment.unwrap();
    println!(
        "Chrome {:?}, platform {}, Metal {}, time zone {}, voice languages {}, Chinese font {:?}, HTTP {}, ICE {} complete {}, differs {}, exposed {}, reference {}, resolvers {} failed {}",
        env.chrome_major,
        env.platform,
        env.renderer.contains("Metal"),
        env.timezone,
        env.voice_languages.len(),
        env.chinese_font,
        report.web.len(),
        report.candidates.len(),
        report.ice_complete,
        report.differs,
        report.exposed,
        report.has_reference,
        report.resolvers.len(),
        report.dns_failed
    );
    assert!(!report.web.is_empty() && !report.resolvers.is_empty() && !report.dns_failed);
}

#[cfg(test)]
async fn chromium(mode: &str) -> BrowserReport {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    let (tx, rx) = oneshot::channel();
    let port = std::env::var("NODALROUTE_TEST_PROXY")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|_| mode == "--live");
    let probe = tokio::spawn(check(port, move |url| tx.send(url).is_ok()));
    let link = rx.await.unwrap();
    let mut child = tokio::process::Command::new(std::env::var("PRIVACY_PYTHON").unwrap())
        .args(["-B", "../../scripts/browser-privacy.py", mode])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(link.as_bytes())
        .await
        .unwrap();
    assert!(child.wait().await.unwrap().success());
    probe.await.unwrap().unwrap()
}
