use std::collections::HashMap;

use core_model::{
    ConnectionRecord, ConnectionsSnapshot, FailureStage, ProxiesSnapshot, ProxyGroupInfo,
    ProxyNodeInfo, RouteError, RouteResult, RoutingMode,
};
use reqwest::Client;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct ClashApiClient {
    base_url: String,
    secret: String,
    http: Client,
}

impl ClashApiClient {
    pub fn new(addr: &str, secret: impl Into<String>) -> RouteResult<Self> {
        let http = Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed building Clash API HTTP client")
                    .with_detail(e.to_string())
            })?;
        Ok(Self {
            base_url: format!("http://{addr}"),
            secret: secret.into(),
            http,
        })
    }

    pub fn ws_url(&self, path: &str) -> String {
        let host = self.base_url.trim_start_matches("http://");
        format!("ws://{host}{path}?token={}", self.secret)
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn secret(&self) -> &str {
        &self.secret
    }

    pub async fn probe_version(&self) -> RouteResult<String> {
        let resp = self
            .http
            .get(format!("{}/version", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Clash API version probe failed")
                    .with_detail(e.to_string())
            })?;

        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Clash API returned HTTP {}", resp.status()),
            ));
        }

        let body: Value = resp.json().await.map_err(|e| {
            RouteError::new(FailureStage::ApiProbe, "Invalid Clash API version JSON")
                .with_detail(e.to_string())
        })?;

        Ok(body
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("sing-box")
            .to_string())
    }

    pub async fn get_proxies(&self) -> RouteResult<ProxiesSnapshot> {
        let resp = self
            .http
            .get(format!("{}/proxies", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed fetching /proxies")
                    .with_detail(e.to_string())
            })?;

        let val: Value = resp.json().await.map_err(|e| {
            RouteError::new(FailureStage::ApiProbe, "Invalid /proxies response")
                .with_detail(e.to_string())
        })?;

        let mut groups = Vec::new();
        let mut nodes = HashMap::new();

        if let Some(map) = val.get("proxies").and_then(|v| v.as_object()) {
            for (name, info) in map {
                let p_type = info
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();

                let delay_ms = info
                    .get("history")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.last())
                    .and_then(|entry| entry.get("delay"))
                    .and_then(|v| v.as_u64());

                if let Some(all_arr) = info.get("all").and_then(|v| v.as_array()) {
                    let all = all_arr
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect();
                    let now = info
                        .get("now")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    groups.push(ProxyGroupInfo {
                        name: name.clone(),
                        group_type: p_type,
                        now,
                        all,
                    });
                } else {
                    nodes.insert(
                        name.clone(),
                        ProxyNodeInfo {
                            name: name.clone(),
                            node_type: p_type,
                            udp: info.get("udp").and_then(|v| v.as_bool()),
                            delay_ms,
                            alive: info.get("alive").and_then(|v| v.as_bool()),
                        },
                    );
                }
            }
        }

        groups.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(ProxiesSnapshot { groups, nodes })
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> RouteResult<()> {
        let resp = self
            .http
            .put(format!("{}/proxies/{group}", self.base_url))
            .bearer_auth(&self.secret)
            .json(&serde_json::json!({ "name": node }))
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed switching proxy group node")
                    .with_detail(e.to_string())
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Proxy switch rejected with HTTP {status}"),
            )
            .with_detail(text));
        }
        Ok(())
    }

    pub async fn test_proxy_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u64,
    ) -> RouteResult<u64> {
        let resp = self
            .http
            .get(format!("{}/proxies/{name}/delay", self.base_url))
            .bearer_auth(&self.secret)
            .query(&[
                ("url", test_url),
                ("timeout", &timeout_ms.to_string()),
            ])
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, format!("Delay test failed for {name}"))
                    .with_detail(e.to_string())
            })?;

        if !resp.status().is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Delay test failed for {name}"),
            )
            .with_detail(text));
        }

        let val: Value = resp.json().await.map_err(|e| {
            RouteError::new(FailureStage::ApiProbe, "Invalid delay JSON")
                .with_detail(e.to_string())
        })?;

        val.get("delay").and_then(|v| v.as_u64()).ok_or_else(|| {
            RouteError::new(FailureStage::ApiProbe, "Delay field missing from response")
        })
    }

    pub async fn get_connections(&self) -> RouteResult<ConnectionsSnapshot> {
        let resp = self
            .http
            .get(format!("{}/connections", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed fetching /connections")
                    .with_detail(e.to_string())
            })?;

        let val: Value = resp.json().await.map_err(|e| {
            RouteError::new(FailureStage::ApiProbe, "Invalid /connections JSON")
                .with_detail(e.to_string())
        })?;

        let download_total = val
            .get("downloadTotal")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let upload_total = val
            .get("uploadTotal")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let connections = val
            .get("connections")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| {
                        let id = c.get("id")?.as_str()?.to_string();
                        let meta = c.get("metadata")?;
                        let host = meta
                            .get("host")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .or_else(|| meta.get("destinationIP").and_then(|v| v.as_str()))
                            .unwrap_or("-")
                            .to_string();
                        let destination_ip = meta
                            .get("destinationIP")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let destination_port = meta
                            .get("destinationPort")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let network = meta
                            .get("network")
                            .and_then(|v| v.as_str())
                            .unwrap_or("tcp")
                            .to_string();
                        let process = meta
                            .get("processPath")
                            .or_else(|| meta.get("process"))
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string());

                        let chains = c
                            .get("chains")
                            .and_then(|v| v.as_array())
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default();

                        Some(ConnectionRecord {
                            id,
                            host,
                            destination_ip,
                            destination_port,
                            network,
                            process,
                            rule: c
                                .get("rule")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            rule_payload: c
                                .get("rulePayload")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            chains,
                            upload: c.get("upload").and_then(|v| v.as_u64()).unwrap_or(0),
                            download: c.get("download").and_then(|v| v.as_u64()).unwrap_or(0),
                            start: c
                                .get("start")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(ConnectionsSnapshot {
            download_total,
            upload_total,
            connections,
        })
    }

    pub async fn close_connection(&self, id: &str) -> RouteResult<()> {
        self.http
            .delete(format!("{}/connections/{id}", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed closing connection")
                    .with_detail(e.to_string())
            })?;
        Ok(())
    }

    pub async fn close_all_connections(&self) -> RouteResult<()> {
        self.http
            .delete(format!("{}/connections", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed closing all connections")
                    .with_detail(e.to_string())
            })?;
        Ok(())
    }

    pub async fn set_mode(&self, mode: RoutingMode) -> RouteResult<()> {
        let mode_str = match mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        };
        let resp = self
            .http
            .patch(format!("{}/configs", self.base_url))
            .bearer_auth(&self.secret)
            .json(&serde_json::json!({ "mode": mode_str }))
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed updating routing mode")
                    .with_detail(e.to_string())
            })?;
        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Mode update rejected with HTTP {}", resp.status()),
            ));
        }
        Ok(())
    }
}
