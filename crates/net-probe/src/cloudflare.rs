use std::collections::BTreeSet;
use std::time::Instant;

use chrono::Utc;
use core_model::{
    CloudflareDiagnosticsReport, CloudflareTierTrace, FailureStage, RouteError, RouteResult,
    SpeedTestResult,
};
use futures_util::future::join_all;

use crate::{build_http_client, colo::lookup_cf_colo, exit::short_reqwest_err, parse_cf_trace_body};

struct CfTierTarget {
    label: &'static str,
    tier: &'static str,
    host: &'static str,
}

const CF_TIERS: &[CfTierTarget] = &[
    CfTierTarget {
        label: "Cloudflare 主站",
        tier: "Enterprise",
        host: "www.cloudflare.com",
    },
    CfTierTarget {
        label: "1.1.1.1 (WARP / DNS)",
        tier: "DNS / WARP",
        host: "1.1.1.1",
    },
    CfTierTarget {
        label: "Cloudflare Speed",
        tier: "Edge Speed",
        host: "speed.cloudflare.com",
    },
    CfTierTarget {
        label: "CDNJS 静态分发",
        tier: "CDN",
        host: "cdnjs.cloudflare.com",
    },
    CfTierTarget {
        label: "OpenAI (CF Enterprise)",
        tier: "Enterprise",
        host: "openai.com",
    },
    CfTierTarget {
        label: "Discord (CF Enterprise)",
        tier: "Enterprise",
        host: "discord.com",
    },
];

/// Probes `/cdn-cgi/trace` across 6 representative Cloudflare tiers to inspect edge Colo,
/// TLS/HTTP/SNI/KEX/WARP parameters, and cross-tier routing consistency.
pub async fn probe_cloudflare_diagnostics(
    proxy_port: Option<u16>,
) -> RouteResult<CloudflareDiagnosticsReport> {
    let client = build_http_client(proxy_port, 8)?;
    let tiers = join_all(CF_TIERS.iter().map(|t| probe_cf_tier(&client, t))).await;

    let primary = tiers.iter().find(|t| t.ok);
    let primary_ip = primary.and_then(|t| t.ip.clone());
    let primary_colo = primary.and_then(|t| t.colo.clone());
    let primary_colo_location = primary.and_then(|t| t.colo_location.clone());
    let primary_loc = primary.and_then(|t| t.loc.clone());

    let protocol_summary = primary.map(|t| {
        let mut parts = Vec::new();
        if let Some(ref h) = t.http_version {
            parts.push(h.clone());
        }
        if let Some(ref tls) = t.tls_version {
            parts.push(tls.clone());
        }
        if let Some(ref kex) = t.kex {
            parts.push(kex.clone());
        }
        if let Some(ref sni) = t.sni {
            parts.push(format!("SNI:{sni}"));
        }
        parts.join(" · ")
    });
    let warp_status = primary.and_then(|t| t.warp.clone());

    let colos: BTreeSet<String> = tiers
        .iter()
        .filter(|t| t.ok)
        .filter_map(|t| t.colo.clone())
        .collect();
    let ips: BTreeSet<String> = tiers
        .iter()
        .filter(|t| t.ok)
        .filter_map(|t| t.ip.clone())
        .collect();

    let (routing_consistent, consistency_note) = if colos.is_empty() {
        (false, "未能成功连接 Cloudflare 边缘节点".to_string())
    } else if colos.len() == 1 && ips.len() == 1 {
        let c = colos.iter().next().cloned().unwrap_or_default();
        (
            true,
            format!("全部档位一致命中 {c} 节点且出口 IP 统一，Anycast 路由稳定"),
        )
    } else if ips.len() > 1 {
        (
            false,
            format!(
                "检测到 {} 个不同出口 IP ({})，可能存在分流规则差异或负载均衡漂移",
                ips.len(),
                ips.into_iter().collect::<Vec<_>>().join(", ")
            ),
        )
    } else {
        (
            false,
            format!(
                "不同档位命中 {} 个机房 ({})，Enterprise 与免费站路由路径不同",
                colos.len(),
                colos.into_iter().collect::<Vec<_>>().join(" / ")
            ),
        )
    };

    Ok(CloudflareDiagnosticsReport {
        via_proxy: proxy_port.is_some(),
        primary_ip,
        primary_colo,
        primary_colo_location,
        primary_loc,
        protocol_summary,
        warp_status,
        routing_consistent,
        consistency_note,
        tiers,
        generated_at: Utc::now().to_rfc3339(),
    })
}

async fn probe_cf_tier(client: &reqwest::Client, target: &CfTierTarget) -> CloudflareTierTrace {
    let url = format!("https://{}/cdn-cgi/trace", target.host);
    let start = Instant::now();
    match client.get(&url).send().await {
        Ok(resp) => {
            let ok_status = resp.status().is_success();
            let body = crate::probe_text(resp).await.unwrap_or_default();
            let ms = start.elapsed().as_millis() as u64;
            let map = parse_cf_trace_body(&body);
            let colo = map.get("colo").cloned();
            let colo_location = colo
                .as_deref()
                .and_then(lookup_cf_colo)
                .map(|s| s.to_string());
            let ok = ok_status && map.contains_key("ip");
            CloudflareTierTrace {
                label: target.label.to_string(),
                tier: target.tier.to_string(),
                host: target.host.to_string(),
                ok,
                ip: map.get("ip").cloned(),
                loc: map.get("loc").cloned(),
                colo,
                colo_location,
                http_version: map.get("http").cloned(),
                tls_version: map.get("tls").cloned(),
                sni: map.get("sni").cloned(),
                kex: map.get("kex").cloned(),
                warp: map.get("warp").cloned(),
                gateway: map.get("gateway").cloned(),
                latency_ms: Some(ms),
                error: if ok {
                    None
                } else {
                    Some("未返回有效 trace 内容".to_string())
                },
            }
        }
        Err(e) => CloudflareTierTrace {
            label: target.label.to_string(),
            tier: target.tier.to_string(),
            host: target.host.to_string(),
            ok: false,
            ip: None,
            loc: None,
            colo: None,
            colo_location: None,
            http_version: None,
            tls_version: None,
            sni: None,
            kex: None,
            warp: None,
            gateway: None,
            latency_ms: Some(start.elapsed().as_millis() as u64),
            error: Some(short_reqwest_err(&e)),
        },
    }
}

async fn count_download(mut response: reqwest::Response, expected: u64) -> RouteResult<u64> {
    let mut bytes = 0;
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        RouteError::new(FailureStage::NetProbe, "读取下载测速数据失败").with_detail(e.to_string())
    })? {
        bytes += chunk.len() as u64;
        if bytes > expected {
            break;
        }
    }
    if bytes != expected {
        return Err(RouteError::new(
            FailureStage::NetProbe,
            "下载测速返回的数据量不符",
        ));
    }
    Ok(bytes)
}

fn upload_body(len: usize) -> reqwest::Body {
    const CHUNK: usize = 64 * 1024;
    let block = bytes::Bytes::from_static(&[0x61; CHUNK]);
    let chunks = (0..len).step_by(CHUNK).map(move |offset| {
        Ok::<_, std::convert::Infallible>(block.slice(..CHUNK.min(len - offset)))
    });
    reqwest::Body::wrap_stream(futures_util::stream::iter(chunks))
}

/// Runs a real bandwidth throughput + RTT + jitter speedtest against `speed.cloudflare.com`.
pub async fn run_cloudflare_speedtest(
    proxy_port: Option<u16>,
    download_mb: u32,
    upload_mb: u32,
) -> RouteResult<SpeedTestResult> {
    let dl_mb = download_mb.clamp(1, 50);
    let ul_mb = upload_mb.clamp(1, 20);
    let client = build_http_client(proxy_port, 45)?;

    // 1. Trace speed.cloudflare.com for colo + exit IP
    let trace_info = probe_cf_tier(
        &client,
        &CfTierTarget {
            label: "Speed",
            tier: "Edge",
            host: "speed.cloudflare.com",
        },
    )
    .await;

    // 2. Measure 3-sample edge RTT & jitter
    let mut rtts = Vec::with_capacity(3);
    for _ in 0..3 {
        let t0 = Instant::now();
        if client
            .get("https://speed.cloudflare.com/__down?bytes=0")
            .send()
            .await
            .is_ok()
        {
            rtts.push(t0.elapsed().as_millis() as u64);
        }
    }
    let rtt_ms = if rtts.is_empty() {
        trace_info.latency_ms.unwrap_or(0)
    } else {
        *rtts.iter().min().unwrap_or(&0)
    };
    let jitter_ms = if rtts.len() >= 2 {
        let mut diffs = 0u64;
        for w in rtts.windows(2) {
            diffs += w[0].abs_diff(w[1]);
        }
        diffs / (rtts.len() as u64 - 1)
    } else {
        0
    };

    // 3. Download throughput test
    let dl_bytes_req = (dl_mb as u64) * 1024 * 1024;
    let dl_start = Instant::now();
    let dl_resp = client
        .get(format!(
            "https://speed.cloudflare.com/__down?bytes={dl_bytes_req}"
        ))
        .send()
        .await
        .map_err(|e| {
            RouteError::new(FailureStage::NetProbe, "Cloudflare 下载测速失败")
                .with_detail(e.to_string())
        })?;
    if !dl_resp.status().is_success() {
        return Err(RouteError::new(
            FailureStage::NetProbe,
            format!("Cloudflare 下载测速返回 HTTP {}", dl_resp.status()),
        ));
    }
    let dl_bytes = count_download(dl_resp, dl_bytes_req).await?;
    let dl_secs = dl_start.elapsed().as_secs_f64().max(0.001);
    let download_mbps = ((dl_bytes as f64) * 8.0 / dl_secs / 1_000_000.0 * 100.0).round() / 100.0;

    // 4. Upload throughput test
    let ul_bytes_req = (ul_mb as usize) * 1024 * 1024;
    let payload = upload_body(ul_bytes_req);
    let ul_start = Instant::now();
    let ul_resp = client
        .post("https://speed.cloudflare.com/__up")
        .header(reqwest::header::CONTENT_LENGTH, ul_bytes_req)
        .body(payload)
        .send()
        .await
        .map_err(|e| {
            RouteError::new(FailureStage::NetProbe, "Cloudflare 上传测速失败")
                .with_detail(e.to_string())
        })?;
    let ul_secs = ul_start.elapsed().as_secs_f64().max(0.001);
    let uploaded_bytes = if ul_resp.status().is_success() {
        ul_bytes_req as u64
    } else {
        0
    };
    let upload_mbps = if uploaded_bytes > 0 {
        ((uploaded_bytes as f64) * 8.0 / ul_secs / 1_000_000.0 * 100.0).round() / 100.0
    } else {
        0.0
    };

    Ok(SpeedTestResult {
        via_proxy: proxy_port.is_some(),
        download_mbps,
        upload_mbps,
        rtt_ms,
        jitter_ms,
        downloaded_bytes: dl_bytes,
        uploaded_bytes,
        colo: trace_info.colo,
        colo_location: trace_info.colo_location,
        exit_ip: trace_info.ip,
        generated_at: Utc::now().to_rfc3339(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(len: usize) -> reqwest::Response {
        // A real streaming body with unknown length, including a partial final block.
        http::Response::new(upload_body(len)).into()
    }

    #[tokio::test]
    async fn streams_exact_size_and_bounds_unknown_length_responses() {
        let n = 131073;
        assert_eq!(
            count_download(response(n), n as u64).await.unwrap(),
            n as u64
        );
        assert!(count_download(response(n), n as u64 - 1).await.is_err());
        assert!(count_download(response(n), n as u64 + 1).await.is_err());
        assert!(crate::probe_body(response(n), n - 1).await.is_err());
        assert_eq!(
            crate::probe_body(response(n), n).await.unwrap(),
            vec![0x61; n]
        );
    }
}
