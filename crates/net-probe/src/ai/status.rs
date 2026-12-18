use chrono::Utc;
use core_model::{
    ExternalServiceStatus, RouteResult, ServiceIncidentItem, ServiceStatusBoardReport,
};
use futures_util::future::join_all;
use serde_json::Value;
use std::time::Instant;

pub(super) struct StatusSource {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    summary_url: &'static str,
    page_url: &'static str,
}

pub(super) const CLAUDE: StatusSource = StatusSource {
    id: "claude",
    name: "Anthropic / Claude",
    category: "AI",
    summary_url: "https://status.claude.com/api/v2/summary.json",
    page_url: "https://status.claude.com",
};
pub(super) const OPENAI: StatusSource = StatusSource {
    id: "openai",
    name: "OpenAI / ChatGPT",
    category: "AI",
    summary_url: "https://status.openai.com/api/v2/summary.json",
    page_url: "https://status.openai.com",
};
const STATUS_SOURCES: &[StatusSource] = &[
    CLAUDE,
    OPENAI,
    StatusSource {
        id: "github",
        name: "GitHub",
        category: "开发",
        summary_url: "https://www.githubstatus.com/api/v2/summary.json",
        page_url: "https://www.githubstatus.com",
    },
    StatusSource {
        id: "cloudflare",
        name: "Cloudflare",
        category: "云与网络",
        summary_url: "https://www.cloudflarestatus.com/api/v2/summary.json",
        page_url: "https://www.cloudflarestatus.com",
    },
    StatusSource {
        id: "vercel",
        name: "Vercel",
        category: "云与网络",
        summary_url: "https://www.vercel-status.com/api/v2/summary.json",
        page_url: "https://www.vercel-status.com",
    },
    StatusSource {
        id: "discord",
        name: "Discord",
        category: "社区",
        summary_url: "https://discordstatus.com/api/v2/summary.json",
        page_url: "https://discordstatus.com",
    },
    StatusSource {
        id: "npmjs",
        name: "npm Registry",
        category: "开发",
        summary_url: "https://status.npmjs.org/api/v2/summary.json",
        page_url: "https://status.npmjs.org",
    },
    StatusSource {
        id: "linear",
        name: "Linear",
        category: "开发",
        summary_url: "https://linearstatus.com/api/v2/summary.json",
        page_url: "https://linearstatus.com",
    },
];

const WORKSPACE: &str = "https://www.google.com/appsstatus/dashboard/incidents.json";
const CLOUD: &str = "https://status.cloud.google.com/incidents.json";
const GOOGLE: &[(&str, StatusSource)] = &[
    (
        "npdyhgECDJ6tB66MxXyo",
        StatusSource {
            id: "gemini",
            name: "Gemini · Workspace",
            category: "AI",
            summary_url: WORKSPACE,
            page_url: "https://www.google.com/appsstatus/dashboard/products/npdyhgECDJ6tB66MxXyo/history",
        },
    ),
    (
        "Z0FZJAMvEB4j3NbCJs6B",
        StatusSource {
            id: "vertex-gemini",
            name: "Gemini API · Vertex AI",
            category: "AI",
            summary_url: CLOUD,
            page_url: "https://status.cloud.google.com/products/Z0FZJAMvEB4j3NbCJs6B/history",
        },
    ),
    (
        "hZpxrZf6wIdajCN6y30V",
        StatusSource {
            id: "antigravity",
            name: "Antigravity · Enterprise",
            category: "AI",
            summary_url: CLOUD,
            page_url: "https://status.cloud.google.com/products/hZpxrZf6wIdajCN6y30V/history",
        },
    ),
];

/// Only native, fixed destinations may be opened from the WebView.
pub fn service_status_url(id: &str) -> Option<&'static str> {
    if id == "ai-studio" {
        return Some("https://aistudio.google.com/status");
    }
    STATUS_SOURCES
        .iter()
        .chain(GOOGLE.iter().map(|(_, src)| src))
        .find(|s| s.id == id)
        .map(|s| s.page_url)
}

pub async fn probe_service_statuses(
    proxy_port: Option<u16>,
) -> RouteResult<ServiceStatusBoardReport> {
    probe_status_board(proxy_port, false).await
}

pub async fn probe_status_board(
    proxy_port: Option<u16>,
    models_only: bool,
) -> RouteResult<ServiceStatusBoardReport> {
    let client =
        crate::build_http_client_with_redirect(proxy_port, 8, reqwest::redirect::Policy::none())?;
    let summaries = join_all(
        STATUS_SOURCES
            .iter()
            .filter(|src| !models_only || src.category == "AI")
            .map(|src| fetch_single_status(&client, src)),
    );
    // One request per Google feed, even when several products share it.
    let (mut services, workspace, cloud) = tokio::join!(
        summaries,
        fetch_google(&client, WORKSPACE),
        fetch_google(&client, CLOUD)
    );
    services.extend(workspace);
    services.extend(cloud);
    services.sort_by_key(|s| match s.indicator.as_str() {
        "critical" => 0,
        "major" => 1,
        "minor" => 2,
        "maintenance" => 3,
        _ if !s.active_incidents.is_empty() || !s.affected_components.is_empty() => 4,
        "unknown" => 5,
        _ => 6,
    });
    let degraded_count = services
        .iter()
        .filter(|s| matches!(s.indicator.as_str(), "minor" | "major" | "critical"))
        .count();
    Ok(ServiceStatusBoardReport {
        via_proxy: proxy_port.is_some(),
        services,
        degraded_count,
        generated_at: Utc::now().to_rfc3339(),
    })
}

pub(super) async fn fetch_single_status(
    client: &reqwest::Client,
    src: &StatusSource,
) -> ExternalServiceStatus {
    let start = Instant::now();
    let result = fetch_json(client, src.summary_url).await;
    let mut service = parse_status(src, result);
    service.latency_ms = Some(start.elapsed().as_millis() as u64);
    service
}

async fn fetch_json(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    match client.get(url).send().await {
        Ok(resp) if super::complete_probe_response(&resp) && resp.url().as_str() == url => {
            crate::probe_json(resp)
                .await
                .map_err(|_| "状态响应解析失败".to_owned())
        }
        Ok(resp) => Err(format!("HTTP {}", resp.status().as_u16())),
        Err(e) => Err(crate::exit::short_reqwest_err(&e)),
    }
}

#[derive(serde::Deserialize)]
struct Product {
    id: String,
}

#[derive(serde::Deserialize)]
struct GoogleIncident {
    begin: chrono::DateTime<Utc>,
    end: Option<chrono::DateTime<Utc>>,
    modified: chrono::DateTime<Utc>,
    affected_products: Vec<Product>,
    status_impact: String,
    external_desc: String,
}

async fn fetch_google(client: &reqwest::Client, url: &str) -> Vec<ExternalServiceStatus> {
    let start = Instant::now();
    let incidents = fetch_json(client, url).await.and_then(|val| {
        serde_json::from_value::<Vec<GoogleIncident>>(val)
            .map_err(|_| "状态响应解析失败".to_owned())
    });
    let ms = start.elapsed().as_millis() as u64;
    GOOGLE
        .iter()
        .filter(|(_, src)| src.summary_url == url)
        .map(|(id, src)| {
            let mut result = match &incidents {
                Ok(items) => google_status(src, id, items),
                Err(error) => unknown(src, error),
            };
            result.latency_ms = Some(ms);
            result
        })
        .collect()
}

fn google_status(
    src: &StatusSource,
    product: &str,
    incidents: &[GoogleIncident],
) -> ExternalServiceStatus {
    let mut result = unknown(src, "状态响应解析失败");
    let mut level = 0;
    let now = Utc::now();
    for event in incidents.iter().filter(|event| {
        event.end.is_none()
            && event.begin <= now
            && event.affected_products.iter().any(|p| p.id == product)
    }) {
        let (rank, impact) = match event.status_impact.as_str() {
            "SERVICE_OUTAGE" => (3, "critical"),
            "SERVICE_DISRUPTION" => (2, "major"),
            "SERVICE_INFORMATION" => (1, "none"),
            _ => return unknown(src, "状态响应解析失败"),
        };
        level = level.max(rank);
        if result.active_incidents.len() < 3 {
            result.active_incidents.push(ServiceIncidentItem {
                name: event.external_desc.chars().take(200).collect(),
                status: "ongoing".into(),
                impact: impact.into(),
                updated_at: event.modified.to_rfc3339(),
            });
        }
    }
    let (indicator, description) = match level {
        3 => ("critical", "服务中断"),
        2 => ("major", "服务受影响"),
        1 => ("none", "有服务公告"),
        _ => ("none", "暂无进行中的官方事件"),
    };
    result.indicator = indicator.into();
    result.description = description.into();
    result
}

fn unknown(src: &StatusSource, reason: &str) -> ExternalServiceStatus {
    ExternalServiceStatus {
        id: src.id.into(),
        name: src.name.into(),
        category: src.category.into(),
        indicator: "unknown".into(),
        description: reason.into(),
        status_url: src.page_url.into(),
        latency_ms: None,
        active_incidents: Vec::new(),
        affected_components: Vec::new(),
    }
}

fn parse_status(src: &StatusSource, result: Result<Value, String>) -> ExternalServiceStatus {
    let val = match result {
        Ok(val) => val,
        Err(error) => return unknown(src, &error),
    };
    let mut service = unknown(src, "状态响应解析失败");
    let Some(indicator @ ("none" | "minor" | "major" | "critical" | "maintenance")) =
        val["status"]["indicator"].as_str()
    else {
        return service;
    };
    service.indicator = indicator.into();
    service.description = val["status"]["description"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect();
    // An incident can still be monitored when the provider reports no current impact.
    service.active_incidents = val["incidents"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|event| {
            let status = event["status"].as_str()?;
            if matches!(status, "resolved" | "postmortem" | "completed")
                || event["resolved_at"].is_string()
            {
                return None;
            }
            Some(ServiceIncidentItem {
                name: event["name"].as_str()?.chars().take(200).collect(),
                status: status.chars().take(40).collect(),
                impact: event["impact"]
                    .as_str()
                    .unwrap_or("unknown")
                    .chars()
                    .take(20)
                    .collect(),
                updated_at: event["updated_at"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .take(50)
                    .collect(),
            })
        })
        .take(3)
        .collect();
    service.affected_components = val["components"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| {
            matches!(
                c["status"].as_str(),
                Some(
                    "degraded_performance"
                        | "partial_outage"
                        | "major_outage"
                        | "under_maintenance"
                )
            )
        })
        .filter_map(|c| c["name"].as_str())
        .take(6)
        .map(|name| name.chars().take(80).collect())
        .collect();
    service
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn status_pages_use_fixed_destinations() {
        let mut ids = std::collections::HashSet::new();
        for src in STATUS_SOURCES {
            assert!(ids.insert(src.id));
            assert!(src.page_url.starts_with("https://"));
            assert_eq!(
                src.summary_url,
                format!("{}/api/v2/summary.json", src.page_url)
            );
        }
        assert_eq!(
            service_status_url("openai"),
            Some("https://status.openai.com")
        );
        assert_eq!(service_status_url("https://example.org"), None);
    }

    #[test]
    fn google_incidents_are_scoped_to_product_and_time() {
        let (id, src) = &GOOGLE[2];
        let event = json!({
            "begin":"2026-01-01T00:00:00Z","modified":"2026-01-01T00:00:01Z",
            "affected_products":[{"id":"other"},{"id":id}],
            "status_impact":"SERVICE_DISRUPTION","external_desc":"Errors"
        });
        let mut events: Vec<GoogleIncident> = serde_json::from_value(json!([event])).unwrap();
        assert_eq!(google_status(src, id, &events).indicator, "major");
        assert_eq!(
            google_status(&GOOGLE[1].1, GOOGLE[1].0, &events).indicator,
            "none"
        );
        events[0].end = Some(Utc::now());
        assert!(google_status(src, id, &events).active_incidents.is_empty());
        events[0].end = None;
        events[0].begin = Utc::now() + chrono::Duration::days(1);
        assert_eq!(google_status(src, id, &events).indicator, "none");
        assert!(serde_json::from_value::<Vec<GoogleIncident>>(json!([{}])).is_err());
        for (key, source) in GOOGLE {
            assert!(service_status_url(source.id).unwrap().contains(key));
        }
    }

    #[test]
    fn failed_or_unrecognized_responses_never_report_healthy() {
        for result in [
            Err("HTTP 503".into()),
            Ok(json!({})),
            Ok(json!({"status":{"indicator":"other", "description":"OK"}})),
        ] {
            assert_eq!(parse_status(&OPENAI, result).indicator, "unknown");
        }
    }

    #[test]
    fn retains_monitoring_without_claiming_an_outage() {
        let report = parse_status(
            &OPENAI,
            Ok(json!({
                "status":{"indicator":"none","description":"All Systems Operational"},
                "incidents":[{"name":"done","status":"resolved"},{"name":"follow-up","status":"monitoring","impact":"none","resolved_at":null}],
                "components":[{"name":"Login","status":"operational"},{"name":"Responses","status":"degraded_performance"}]
            })),
        );
        assert_eq!(report.indicator, "none");
        assert_eq!(report.active_incidents.len(), 1);
        assert_eq!(report.active_incidents[0].name, "follow-up");
        assert_eq!(report.affected_components, ["Responses"]);
    }
}
