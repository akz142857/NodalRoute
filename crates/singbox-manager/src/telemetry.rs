use core_model::LogEntry;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_tungstenite::connect_async;

use crate::clash_api::ClashApiClient;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TelemetryEvent {
    Traffic { up: u64, down: u64 },
    Memory { inuse: u64 },
    Log { entry: LogEntry },
}

/// Spawns persistent WebSocket listeners against `sing-box`'s Clash API `/traffic`, `/memory`,
/// and `/logs` streams, eliminating repeated HTTP polling overhead. Tasks exit automatically
/// when the broadcast receiver drops or sing-box shuts down.
pub fn spawn_ws_telemetry(
    client: &ClashApiClient,
    tx: broadcast::Sender<TelemetryEvent>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let traffic_url = client.ws_url("/traffic");
    let memory_url = client.ws_url("/memory");
    let logs_url = format!("{}&level=info", client.ws_url("/logs"));

    let tx_t = tx.clone();
    let h_traffic = tokio::spawn(async move {
        let Ok((mut ws, _)) = connect_async(&traffic_url).await else {
            return;
        };
        while let Some(Ok(msg)) = ws.next().await {
            if let Ok(text) = msg.into_text()
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                    let up = v.get("up").and_then(|x| x.as_u64()).unwrap_or(0);
                    let down = v.get("down").and_then(|x| x.as_u64()).unwrap_or(0);
                    if tx_t.send(TelemetryEvent::Traffic { up, down }).is_err() {
                        break;
                    }
                }
        }
    });

    let tx_m = tx.clone();
    let h_memory = tokio::spawn(async move {
        let Ok((mut ws, _)) = connect_async(&memory_url).await else {
            return;
        };
        while let Some(Ok(msg)) = ws.next().await {
            if let Ok(text) = msg.into_text()
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
                && let Some(inuse) = v.get("inuse").and_then(|x| x.as_u64())
                && tx_m.send(TelemetryEvent::Memory { inuse }).is_err()
            {
                break;
            }
        }
    });

    let h_logs = tokio::spawn(async move {
        let Ok((mut ws, _)) = connect_async(&logs_url).await else {
            return;
        };
        while let Some(Ok(msg)) = ws.next().await {
            if let Ok(text) = msg.into_text()
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                    let level = v
                        .get("type")
                        .and_then(|x| x.as_str())
                        .unwrap_or("info")
                        .to_string();
                    let message = v
                        .get("payload")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !message.is_empty() {
                        let entry = LogEntry {
                            timestamp: chrono::Utc::now().to_rfc3339(),
                            level,
                            message,
                        };
                        if tx.send(TelemetryEvent::Log { entry }).is_err() {
                            break;
                        }
                    }
                }
        }
    });

    vec![h_traffic, h_memory, h_logs]
}
