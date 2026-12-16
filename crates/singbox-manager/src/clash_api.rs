use std::collections::HashMap;

use core_model::{
    ConnectionRecord, ConnectionsSnapshot, FailureStage, ProxiesSnapshot, ProxyGroupInfo,
    ProxyNodeInfo, RouteError, RouteResult, RoutingMode,
};
use reqwest::Client;
use serde_json::Value;

// Bound the loopback controller too. Count chunks rather than trusting the
// content-length header. Refuse partial evidence instead of silently clipping.
async fn read_response(mut resp: reqwest::Response, limit: usize) -> RouteResult<Vec<u8>> {
    let oversize = || {
        RouteError::new(
            FailureStage::ApiProbe,
            "Controller response exceeds size limit",
        )
    };
    let size = resp.content_length().unwrap_or(0);
    if size > limit as u64 {
        return Err(oversize());
    }
    let mut bytes = Vec::with_capacity((size as usize).min(1024 * 1024));
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        RouteError::new(FailureStage::ApiProbe, "Failed reading controller response")
            .with_detail(e.without_url().to_string())
    })? {
        if chunk.len() > limit - bytes.len() {
            return Err(oversize());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn error_detail(resp: reqwest::Response) -> String {
    match read_response(resp, 8192).await {
        Ok(raw) => core_model::redaction::redact_diagnostic_text(&String::from_utf8_lossy(&raw)),
        Err(e) => e.message,
    }
}

async fn read_json<T: serde::de::DeserializeOwned + Send + 'static>(
    resp: reqwest::Response,
    limit: usize,
    context: &'static str,
) -> RouteResult<T> {
    let bytes = read_response(resp, limit).await?;
    let large = bytes.len() >= 1024 * 1024;
    let parse = move || {
        serde_json::from_slice(&bytes).map_err(|e| {
            RouteError::new(FailureStage::ApiProbe, context).with_detail(e.to_string())
        })
    };
    if large {
        tokio::task::spawn_blocking(parse)
            .await
            .map_err(|e| RouteError::new(FailureStage::ApiProbe, e.to_string()))?
    } else {
        parse()
    }
}

fn connection_port(meta: &Value) -> String {
    port_number(&meta["destinationPort"])
        .map(|p| p.to_string())
        .unwrap_or_default()
}

fn port_number(v: &Value) -> Option<u16> {
    v.as_str()
        .and_then(|s| s.parse::<u16>().ok())
        .or_else(|| v.as_u64().and_then(|n| u16::try_from(n).ok()))
        .filter(|p| *p > 0)
}

// Visit one record at a time. The overview never builds the metadata tree or chains.
// Both projections count the same records (string id + metadata, including null).
#[derive(serde::Deserialize)]
struct Summary {
    #[serde(default, deserialize_with = "count_connections")]
    connections: usize,
}

// Only the fields needed to identify a monitor socket. Do not copy process
// names, traffic counters or routing rules into the monitor.
#[derive(serde::Deserialize)]
pub struct ProbeConnection {
    pub metadata: Option<ProbeMetadata>,
    pub chains: Option<Vec<String>>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProbeMetadata {
    pub network: String,
    #[serde(rename = "type")]
    pub inbound: String,
    pub host: Option<String>,
    #[serde(rename = "destinationIP")]
    pub destination_ip: Option<String>,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    #[serde(deserialize_with = "read_port")]
    pub source_port: u16,
    #[serde(deserialize_with = "read_port")]
    pub destination_port: u16,
}

fn read_port<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    let value = <Value as serde::Deserialize>::deserialize(d)?;
    Ok(port_number(&value).unwrap_or(0))
}

#[derive(Default, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Details {
    download_total: u64,
    upload_total: u64,
    #[serde(deserialize_with = "read_connections")]
    connections: Vec<ConnectionRecord>,
}

fn count_connections<'de, D: serde::Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
    struct Count;
    impl<'de> serde::de::Visitor<'de> for Count {
        type Value = usize;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("connection list or null")
        }
        fn visit_unit<E>(self) -> Result<usize, E> {
            Ok(0)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
            let mut n = 0;
            while let Some(row) = seq.next_element::<Row>()? {
                n += usize::from(row.id.is_string() && row.has_metadata);
            }
            Ok(n)
        }
    }
    #[derive(serde::Deserialize)]
    struct Row {
        #[serde(default)]
        id: Value,
        #[serde(default, rename = "metadata", deserialize_with = "present")]
        has_metadata: bool,
    }
    fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        <serde::de::IgnoredAny as serde::Deserialize>::deserialize(d).map(|_| true)
    }
    d.deserialize_any(Count)
}

fn read_connections<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<ConnectionRecord>, D::Error> {
    struct Read;
    impl<'de> serde::de::Visitor<'de> for Read {
        type Value = Vec<ConnectionRecord>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("connection list or null")
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut rows = Vec::new();
            while let Some(c) = seq.next_element::<Value>()? {
                if let Some(record) = connection_record(&c) {
                    rows.push(record);
                }
            }
            Ok(rows)
        }
    }
    d.deserialize_any(Read)
}

fn connection_record(c: &Value) -> Option<ConnectionRecord> {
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
    let destination_port = connection_port(meta);
    let network = meta["network"].as_str().unwrap_or("").to_ascii_lowercase();
    let process = ["processPath", "process"]
        .iter()
        .filter_map(|k| meta[*k].as_str())
        .find(|s| !s.is_empty())
        .map(str::to_owned);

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
}

#[derive(Debug, Clone)]
pub struct ClashApiClient {
    base_url: String,
    secret: String,
    http: Client,
}

impl ClashApiClient {
    pub fn new(addr: &str, secret: impl Into<String>) -> RouteResult<Self> {
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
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

        let body: Value = read_json(resp, 64 * 1024, "Invalid Clash API version JSON").await?;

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

        if !resp.status().is_success() {
            let status = resp.status();
            let text = error_detail(resp).await;
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("/proxies returned HTTP {status}"),
            )
            .with_detail(text));
        }

        let val: Value = read_json(resp, 64 * 1024 * 1024, "Invalid /proxies response").await?;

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
        let encoded_group = encode_path_segment(group);
        let resp = self
            .http
            .put(format!("{}/proxies/{encoded_group}", self.base_url))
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
            let text = error_detail(resp).await;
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
        let encoded_name = encode_path_segment(name);
        let resp = self
            .http
            .get(format!("{}/proxies/{encoded_name}/delay", self.base_url))
            .timeout(std::time::Duration::from_millis(timeout_ms.saturating_add(2000)))
            .bearer_auth(&self.secret)
            .query(&[
                ("url", test_url),
                ("timeout", &timeout_ms.to_string()),
            ])
            .send()
            .await
            .map_err(|e| {
                RouteError::new(
                    FailureStage::ApiProbe,
                    format!("Delay test failed for {name}"),
                )
                .with_detail(e.without_url().to_string())
            })?;

        if !resp.status().is_success() {
            let text = error_detail(resp).await;
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Delay test failed for {name}"),
            )
            .with_detail(text));
        }

        let val: Value = read_json(resp, 64 * 1024, "Invalid delay JSON").await?;

        val.get("delay").and_then(|v| v.as_u64()).ok_or_else(|| {
            RouteError::new(FailureStage::ApiProbe, "Delay field missing from response")
        })
    }

    pub async fn get_connection_count(&self) -> RouteResult<usize> {
        let Summary { connections } = self.fetch_connections().await?;
        Ok(connections)
    }

    pub async fn probe_connections(&self) -> RouteResult<Vec<ProbeConnection>> {
        #[derive(serde::Deserialize)]
        struct Rows {
            connections: Option<Vec<ProbeConnection>>,
        }
        let rows: Rows = self.fetch_connections().await?;
        Ok(rows.connections.unwrap_or_default())
    }

    pub async fn get_connections(&self) -> RouteResult<ConnectionsSnapshot> {
        let details: Details = self.fetch_connections().await?;
        Ok(ConnectionsSnapshot {
            download_total: details.download_total,
            upload_total: details.upload_total,
            connections: details.connections,
        })
    }

    async fn fetch_connections<T: serde::de::DeserializeOwned + Send + 'static>(
        &self,
    ) -> RouteResult<T> {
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

        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("/connections returned HTTP {}", resp.status()),
            ));
        }
        read_json(resp, 64 * 1024 * 1024, "Invalid /connections JSON").await
    }

    pub async fn close_connection(&self, id: &str) -> RouteResult<()> {
        let encoded_id = encode_path_segment(id);
        let resp = self
            .http
            .delete(format!("{}/connections/{encoded_id}", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed closing connection")
                    .with_detail(e.to_string())
            })?;
        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Closing connection rejected with HTTP {}", resp.status()),
            ));
        }
        Ok(())
    }

    pub async fn close_all_connections(&self) -> RouteResult<()> {
        let resp = self
            .http
            .delete(format!("{}/connections", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed closing all connections")
                    .with_detail(e.to_string())
            })?;
        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Closing all connections rejected with HTTP {}", resp.status()),
            ));
        }
        Ok(())
    }

    pub async fn set_mode(&self, mode: RoutingMode) -> RouteResult<()> {
        let mode_str = match mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        };
        self.set_named_mode(mode_str).await
    }

    pub async fn current_mode(&self) -> RouteResult<String> {
        let response = self
            .http
            .get(format!("{}/configs", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|_| RouteError::new(FailureStage::ApiProbe, "Cannot verify routing mode"))?;
        let config: Value = read_json(response, 65536, "Invalid routing mode response").await?;
        config["mode"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| RouteError::new(FailureStage::ApiProbe, "Missing routing mode"))
    }

    pub async fn set_named_mode(&self, mode_str: &str) -> RouteResult<()> {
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
        if !self.current_mode().await?.eq_ignore_ascii_case(mode_str) {
            return Err(RouteError::new(FailureStage::ApiProbe, "内核未确认分流模式，请检查配置。"));
        }
        Ok(())
    }
}

/// RFC 3986 unreserved-only percent encoder for single URL path segments.
/// Ensures proxy group / node names containing CJK, Emoji, spaces, `/`, `?`, `#`, `%`
/// are safely routed to sing-box's Clash API.
pub fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len() * 2);
    for b in segment.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            other => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{other:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overview_and_detail_agree() {
        for (body, expected) in [
            (r#"{"connections":null}"#, 0),
            (r#"{}"#, 0),
            (
                r#"{"connections":[{"id":"a","metadata":{}},{"metadata":{}},{"id":"b"},{"id":7,"metadata":{}},{"id":"c","metadata":null}]}"#,
                2,
            ),
        ] {
            assert_eq!(
                serde_json::from_str::<Summary>(body).unwrap().connections,
                expected
            );
            assert_eq!(
                serde_json::from_str::<Details>(body)
                    .unwrap()
                    .connections
                    .len(),
                expected
            );
        }
    }

    #[test]
    fn overview_projection_benchmark() {
        let row = serde_json::json!({
            "id":"8356424e-abcdefgh","metadata":{"host":"example.com","destinationIP":"192.0.2.1",
            "destinationPort":443,"network":"TCP","processPath":"/Applications/Example","sourceIP":"127.0.0.1"},
            "chains":["Node1","AI-Exit"],"upload":1000111,"download":223455,"rule":"domain_suffix=[example.com] => route(AI-Exit)","rulePayload":"example.com","start":"2026-01-01T00:00:00Z"
        });
        let raw=serde_json::to_vec(&serde_json::json!({"connections":vec![row;1000],"downloadTotal":100,"uploadTotal":200})).unwrap();
        let full = || {
            let value: Value = serde_json::from_slice(&raw).unwrap();
            let result = ConnectionsSnapshot {
                download_total: value["downloadTotal"].as_u64().unwrap(),
                upload_total: value["uploadTotal"].as_u64().unwrap(),
                connections: value["connections"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(connection_record)
                    .collect(),
            };
            serde_json::to_vec(&result).unwrap()
        };
        let summary = || {
            serde_json::to_vec(&serde_json::from_slice::<Summary>(&raw).unwrap().connections)
                .unwrap()
        };
        let parsed: Details = serde_json::from_slice(&raw).unwrap();
        let details = ConnectionsSnapshot {
            download_total: parsed.download_total,
            upload_total: parsed.upload_total,
            connections: parsed.connections,
        };
        assert_eq!(serde_json::to_vec(&details).unwrap(), full());
        assert_eq!(summary(), b"1000");
        let run = |f: &dyn Fn() -> Vec<u8>| {
            let mut times = (0..11)
                .map(|_| {
                    let start = std::time::Instant::now();
                    std::hint::black_box(f());
                    start.elapsed()
                })
                .collect::<Vec<_>>();
            times.sort();
            times[5]
        };
        eprintln!(
            "1000 connections, median parse + encode: {:?} -> {:?}, IPC bytes: {} -> {}",
            run(&full),
            run(&summary),
            full().len(),
            summary().len()
        );
    }

    #[test]
    fn encodes_cjk_emoji_and_reserved_chars_in_path_segments() {
        let encoded = encode_path_segment("🚀 香港 01 | IEPL / #1?a=b");
        assert!(!encoded.contains(' '));
        assert!(!encoded.contains('/'));
        assert!(!encoded.contains('?'));
        assert!(!encoded.contains('#'));
        assert!(encoded.contains("%20"));
        assert!(encoded.contains("%2F"));
        assert!(encoded.contains("%23"));
        assert!(encoded.contains("%3F"));
        assert_eq!(encode_path_segment("SG-Node_1.0~a"), "SG-Node_1.0~a");
    }
}

#[test]
fn port_evidence_accepts_both_api_encodings_but_never_guesses() {
    for port in [serde_json::json!(443), serde_json::json!("443")] {
        assert_eq!(
            connection_port(&serde_json::json!({"destinationPort":port})),
            "443"
        );
    }
    for port in [
        serde_json::json!(0),
        serde_json::json!("65536"),
        Value::Null,
    ] {
        assert_eq!(
            connection_port(&serde_json::json!({"destinationPort":port})),
            ""
        );
    }
}
