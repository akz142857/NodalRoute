//! One user-selected HTTPS request. No cookies, redirects, alternate hosts,
//! direct fallback for AI, or changes to the active routing policy.
use super::{CLOUDFLARE, ClientCache, LinkPaths, Request, trace_country};
use crate::{Orchestrator, evaluation::route_error};
use chrono::Utc;
use core_model::{
    FailureStage, RouteError, RouteResult, TunState,
    probe::{ObservedPath, PathTarget, TargetPath},
};
use hyper_util::client::legacy::connect::HttpInfo;
use std::time::Duration;
use tokio::time::{Instant, timeout};

fn endpoint(target: PathTarget) -> (&'static str, &'static str) {
    match target {
        PathTarget::Gpt => ("chatgpt.com", "/cdn-cgi/trace"),
        PathTarget::Claude => ("claude.ai", "/cdn-cgi/trace"),
        PathTarget::Gemini => ("gemini.google.com", "/"),
        PathTarget::Direct => (CLOUDFLARE.host, "/cdn-cgi/trace"),
    }
}

fn unavailable() -> RouteError {
    RouteError::new(
        FailureStage::NetProbe,
        "未收到目标站点的 HTTPS 响应，请重试。",
    )
}

// The signed-out Gemini page carries Google's region in its toolbar config.
// This isn't a stable API. Read only the known JSON fields, never execute
// scripts, infer a country from the UI language, or borrow another site's IP.
fn gemini_country(html: &[u8]) -> Option<String> {
    let page = std::str::from_utf8(html).ok()?;
    let (before, rest) = page.split_once("this.gbar_={CONFIG:")?;
    let (_, prefix) = before.rsplit_once("<script")?;
    if !prefix
        .split_once('>')?
        .1
        .trim_matches(|c: char| c.is_ascii_whitespace() || c == ';')
        .is_empty()
    {
        return None;
    }
    let (script, _) = rest.split_once("</script>")?;
    let config = serde_json::Deserializer::from_str(script)
        .into_iter::<serde_json::Value>()
        .next()?
        .ok()?;
    let fields = config[0][0].as_array()?;
    if fields.get(1)?.as_str()? != "www.gstatic.com" || fields.get(16..19)? != [2, 1, 200] {
        return None;
    }
    let region = fields.get(19)?.as_str()?;
    if config[0][15][5]
        .as_str()
        .is_some_and(|other| other != region)
    {
        return None;
    }
    // ISO 3166-1 alpha-3 to alpha-2 pairs from ICU's ISO country list.
    include_str!("iso3166.txt")
        .split_ascii_whitespace()
        .filter_map(|entry| entry.split_once(':'))
        .find_map(|(three, two)| (three == region).then(|| two.to_owned()))
}

async fn read_country(response: &mut reqwest::Response, target: PathTarget) -> Option<String> {
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let gemini = target == PathTarget::Gemini;
    if gemini {
        let mime = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)?
            .to_str()
            .ok()?;
        if !mime
            .split(';')
            .next()?
            .trim()
            .eq_ignore_ascii_case("text/html")
        {
            return None;
        }
    }
    let limit = if gemini { 2 * 1024 * 1024 } else { 8192 };
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > limit {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    if gemini {
        gemini_country(&bytes)
    } else {
        trace_country(&bytes)
    }
}

impl Orchestrator {
    pub async fn probe_target_path(&self, target: PathTarget) -> RouteResult<TargetPath> {
        let (host, path) = endpoint(target);
        let (route, port) = self.public_probe_context(host).await?;
        let port = port.ok_or_else(route_error)?;
        let direct = target == PathTarget::Direct;
        let (epoch, controller, paths, interface) = {
            let data = self.data.read().await;
            if data.eval_route != route
                || data.proxy_port() != Some(port)
                || data.snapshot.tun_issue.is_some()
            {
                return Err(route_error());
            }
            data.check_ai_probe(direct.then_some(host), Some(port))?;
            let (plan, interface) = match &data.snapshot.tun {
                TunState::Active { interface_name, .. } => {
                    (data.exit.tun.as_ref(), Some(interface_name.clone()))
                }
                _ => (data.exit.user.as_ref(), None),
            };
            (
                data.link_epoch,
                data.proxy_client()?,
                plan.ok_or_else(route_error)?.link_paths.clone(),
                interface,
            )
        };
        let run = async {
            // Direct skips application proxies only. The OS may still route
            // this socket into a tunnel, so check the same tuple in TUN mode.
            // Gemini serves an uncompressed HTML page (up to 2 MiB); allow extra
            // body-read budget while keeping a 4 s connect timeout.
            let budget = if target == PathTarget::Gemini {
                Duration::from_secs(10)
            } else {
                Duration::from_secs(6)
            };
            let client = if direct {
                ClientCache::base_builder_with_timeout(budget).build().ok()
            } else {
                ClientCache::build_routed_with_timeout(port, interface.as_deref(), budget)
            }
            .ok_or_else(unavailable)?;
            let start = Instant::now();
            let mut response = client
                .get(format!("https://{host}{path}"))
                .send()
                .await
                .map_err(|_| unavailable())?;
            let latency_ms = start.elapsed().as_millis() as u64;
            let http_status = response.status().as_u16();
            let info = response
                .extensions()
                .get::<HttpInfo>()
                .ok_or_else(unavailable)?;
            let socket = Request {
                host,
                latency: latency_ms,
                country_code: None,
                local: info.local_addr(),
                remote: info.remote_addr(),
            };
            // Query /connections before draining the body so Connection: close
            // responses cannot tear down the socket before sing-box reports it.
            let rows = if direct && interface.is_none() {
                None
            } else {
                let ports = [socket.local.port()];
                timeout(
                    Duration::from_secs(2),
                    controller.probe_connections_for(&ports),
                )
                .await
                .ok()
                .and_then(Result::ok)
            };
            let country_code = read_country(&mut response, target).await;
            let chain = rows
                .as_deref()
                .and_then(|rows| socket.route(rows, interface.is_some()));
            Ok(TargetPath {
                checked_at: Utc::now(),
                http_status,
                latency_ms,
                port,
                tun_interface: interface,
                path: observed_path(&paths, host, chain, country_code),
            })
        };
        let result = tokio::select! {
            biased;
            _ = self.link_changed(epoch) => return Err(route_error()),
            _ = self.route_changed(route) => return Err(route_error()),
            result = run => result,
        };
        let data = self.data.read().await;
        if data.eval_route != route || data.link_epoch != epoch || data.proxy_port() != Some(port) {
            return Err(route_error());
        }
        result
    }
}

fn observed_path(
    paths: &LinkPaths,
    host: &str,
    chain: Option<&[String]>,
    country_code: Option<String>,
) -> ObservedPath {
    ObservedPath {
        host: host.to_owned(),
        steps: chain
            .unwrap_or_default()
            .iter()
            .rev()
            .map(|tag| paths.step(tag))
            .collect(),
        country_code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn gemini_region_requires_the_expected_config_and_consistent_codes() {
        let page = |first: &str, second: &str| {
            let mut bar = vec![json!(null); 16];
            let mut header = vec![json!(null); 16];
            header[1] = json!("www.gstatic.com");
            header[4] = json!("en");
            header.extend([json!(2), json!(1), json!(200), json!(first)]);
            bar[0] = json!(header);
            bar[15] = json!([1, null, null, 123, 456, second, "en"]);
            format!(
                r#"<html lang="en-US"><script nonce="test">;this.gbar_={{CONFIG:{}}};</script>"#,
                json!([bar])
            )
        };
        for (region, expected) in [("JPN", "JP"), ("SGP", "SG"), ("USA", "US"), ("GBR", "GB")] {
            assert_eq!(
                gemini_country(page(region, region).as_bytes()).as_deref(),
                Some(expected)
            );
        }
        assert_eq!(
            gemini_country(
                page("JPN", "JPN")
                    .replace(";this.gbar_", "; ; this.gbar_")
                    .as_bytes()
            )
            .as_deref(),
            Some("JP")
        );
        assert!(gemini_country(page("JPN", "SGP").as_bytes()).is_none());
        assert!(gemini_country(page("ZZZ", "ZZZ").as_bytes()).is_none());
        assert!(gemini_country(page("JPN", "JPN").replace("200,", "201,").as_bytes()).is_none());
        assert!(gemini_country(b"<html>2,1,200,\"JPN\"</html>").is_none());
        assert!(gemini_country(b"<script>this.gbar_={CONFIG:[</script>").is_none());
        assert!(gemini_country(b"ip=192.0.2.1\nloc=US").is_none());
    }

    #[test]
    fn fixed_targets_and_independent_path_evidence() {
        assert_eq!(endpoint(PathTarget::Gemini), ("gemini.google.com", "/"));
        assert_eq!(endpoint(PathTarget::Claude).0, "claude.ai");
        assert_eq!(endpoint(PathTarget::Gpt).0, "chatgpt.com");
        assert_eq!(endpoint(PathTarget::Direct).0, CLOUDFLARE.host);
        assert!(serde_json::from_str::<PathTarget>(r#""https://example.com""#).is_err());
        let paths = LinkPaths::from_config(&json!({"outbounds":[{"type":"socks","tag":"jp"}]}));
        let chain = ["jp".into(), "AI".into()];
        let gemini = observed_path(&paths, endpoint(PathTarget::Gemini).0, Some(&chain), None);
        assert_eq!(gemini.steps[0].tag, "AI");
        assert_eq!(gemini.steps[1].tag, "jp");
        assert!(gemini.country_code.is_none());
        let gpt = observed_path(&paths, endpoint(PathTarget::Gpt).0, None, Some("US".into()));
        assert!(gpt.steps.is_empty());
        assert_eq!(gpt.country_code.as_deref(), Some("US"));
    }
}
