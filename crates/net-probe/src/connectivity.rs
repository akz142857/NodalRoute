use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use core_model::{
    ConnectivityGroupSummary, ConnectivityMatrixReport, LatencyTier, RouteResult, SiteProbeResult,
};
use futures_util::future::join_all;
use tokio::sync::Semaphore;

use crate::{build_http_client, exit::short_reqwest_err};

struct MatrixSite {
    id: &'static str,
    name: &'static str,
    group: &'static str,
    url: &'static str,
}

const MATRIX_SITES: &[MatrixSite] = &[
    // 中国直连
    MatrixSite { id: "baidu", name: "百度", group: "中国直连", url: "https://www.baidu.com/" },
    MatrixSite { id: "taobao", name: "淘宝", group: "中国直连", url: "https://www.taobao.com/" },
    MatrixSite { id: "bilibili", name: "Bilibili", group: "中国直连", url: "https://www.bilibili.com/" },
    MatrixSite { id: "weixin", name: "微信", group: "中国直连", url: "https://res.wx.qq.com/" },
    MatrixSite { id: "bytedance", name: "字节跳动", group: "中国直连", url: "https://www.douyin.com/" },
    MatrixSite { id: "deepseek", name: "DeepSeek", group: "中国直连", url: "https://www.deepseek.com/" },
    // AI 服务
    MatrixSite { id: "claude", name: "Claude Web", group: "AI 服务", url: "https://claude.ai/" },
    MatrixSite { id: "anthropic-api", name: "Anthropic API", group: "AI 服务", url: "https://api.anthropic.com/" },
    MatrixSite { id: "chatgpt", name: "ChatGPT", group: "AI 服务", url: "https://chatgpt.com/" },
    MatrixSite { id: "openai-api", name: "OpenAI API", group: "AI 服务", url: "https://api.openai.com/" },
    MatrixSite { id: "gemini", name: "Gemini API", group: "AI 服务", url: "https://generativelanguage.googleapis.com/" },
    MatrixSite { id: "xai", name: "Grok / xAI", group: "AI 服务", url: "https://x.ai/" },
    // 开发与云
    MatrixSite { id: "github", name: "GitHub", group: "开发与云", url: "https://github.com/" },
    MatrixSite { id: "cloudflare", name: "Cloudflare", group: "开发与云", url: "https://www.cloudflare.com/cdn-cgi/trace" },
    MatrixSite { id: "npmjs", name: "npm Registry", group: "开发与云", url: "https://registry.npmjs.org/" },
    MatrixSite { id: "docker", name: "Docker Hub", group: "开发与云", url: "https://hub.docker.com/" },
    MatrixSite { id: "google", name: "Google", group: "开发与云", url: "https://www.google.com/generate_204" },
    MatrixSite { id: "apple", name: "Apple", group: "开发与云", url: "https://www.apple.com/library/test/success.html" },
    // 国际与流媒体
    MatrixSite { id: "youtube", name: "YouTube", group: "国际与流媒体", url: "https://www.youtube.com/generate_204" },
    MatrixSite { id: "x", name: "X (Twitter)", group: "国际与流媒体", url: "https://x.com/" },
    MatrixSite { id: "discord", name: "Discord", group: "国际与流媒体", url: "https://discord.com/" },
    MatrixSite { id: "reddit", name: "Reddit", group: "国际与流媒体", url: "https://www.reddit.com/" },
    MatrixSite { id: "netflix", name: "Netflix", group: "国际与流媒体", url: "https://www.netflix.com/" },
    MatrixSite { id: "spotify", name: "Spotify", group: "国际与流媒体", url: "https://open.spotify.com/" },
];

const GROUP_ORDER: &[&str] = &["中国直连", "AI 服务", "开发与云", "国际与流媒体"];

/// Runs a bounded-concurrency 24-site connectivity and latency matrix probe.
pub async fn probe_connectivity_matrix(
    proxy_port: Option<u16>,
) -> RouteResult<ConnectivityMatrixReport> {
    let client = build_http_client(proxy_port, 6)?;
    let sem = Arc::new(Semaphore::new(8));

    let futs = MATRIX_SITES.iter().map(|site| {
        let client = client.clone();
        let sem = sem.clone();
        async move {
            let _permit = sem.acquire_owned().await.ok();
            probe_site(&client, site).await
        }
    });

    let results = join_all(futs).await;
    let total_tested = results.len();
    let total_reachable = results.iter().filter(|r| r.reachable).count();

    let mut groups = Vec::new();
    for group_name in GROUP_ORDER {
        let items: Vec<SiteProbeResult> = results
            .iter()
            .filter(|r| r.group == *group_name)
            .cloned()
            .collect();
        let total = items.len();
        let reachable_ms: Vec<u64> = items
            .iter()
            .filter(|i| i.reachable)
            .filter_map(|i| i.latency_ms)
            .collect();
        let reachable = reachable_ms.len();
        let avg_latency_ms = if reachable > 0 {
            Some(reachable_ms.iter().sum::<u64>() / reachable as u64)
        } else {
            None
        };
        groups.push(ConnectivityGroupSummary {
            group: (*group_name).to_string(),
            total,
            reachable,
            avg_latency_ms,
            items,
        });
    }

    Ok(ConnectivityMatrixReport {
        via_proxy: proxy_port.is_some(),
        groups,
        total_reachable,
        total_tested,
        generated_at: Utc::now().to_rfc3339(),
    })
}

async fn probe_site(client: &reqwest::Client, site: &MatrixSite) -> SiteProbeResult {
    // 2 lightweight probes; take the lower/warm latency after connection reuse if both succeed
    let first = single_probe(client, site.url).await;
    let (ok, code, ms, err) = match first {
        (true, code1, ms1, _) => {
            let second = single_probe(client, site.url).await;
            if second.0 {
                (true, second.1.or(code1), second.2.min(ms1), None)
            } else {
                (true, code1, ms1, None)
            }
        }
        other => other,
    };

    let tier = if !ok {
        LatencyTier::Timeout
    } else {
        classify_latency(ms)
    };

    SiteProbeResult {
        id: site.id.to_string(),
        name: site.name.to_string(),
        group: site.group.to_string(),
        url: site.url.to_string(),
        reachable: ok,
        status_code: code,
        latency_ms: if ok { Some(ms) } else { None },
        tier,
        error: err,
    }
}

async fn single_probe(
    client: &reqwest::Client,
    url: &str,
) -> (bool, Option<u16>, u64, Option<String>) {
    let start = Instant::now();
    match client.head(url).send().await {
        Ok(resp) => (
            true,
            Some(resp.status().as_u16()),
            start.elapsed().as_millis() as u64,
            None,
        ),
        Err(e) => {
            // Fallback to GET for servers rejecting HEAD
            if !e.is_timeout() && !e.is_connect() {
                let start2 = Instant::now();
                if let Ok(resp) = client.get(url).send().await {
                    return (
                        true,
                        Some(resp.status().as_u16()),
                        start2.elapsed().as_millis() as u64,
                        None,
                    );
                }
            }
            (
                false,
                None,
                start.elapsed().as_millis() as u64,
                Some(short_reqwest_err(&e)),
            )
        }
    }
}

pub fn classify_latency(ms: u64) -> LatencyTier {
    if ms <= 180 {
        LatencyTier::Excellent
    } else if ms <= 450 {
        LatencyTier::Good
    } else {
        LatencyTier::Slow
    }
}
