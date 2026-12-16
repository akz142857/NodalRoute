use crate::clash_api::ClashApiClient;
use core_model::LogEntry;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio::time::{Duration, Instant, sleep_until};
use tokio_tungstenite::{connect_async_with_config, tungstenite::protocol::WebSocketConfig};

fn config() -> Option<WebSocketConfig> {
    Some(
        WebSocketConfig::default()
            .read_buffer_size(16 * 1024)
            .max_frame_size(Some(1024 * 1024))
            .max_message_size(Some(1024 * 1024)),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TelemetryEvent {
    Traffic {
        up: u64,
        down: u64,
    },
    Memory {
        inuse: u64,
    },
    Logs {
        api_addr: String,
        entries: Vec<LogEntry>,
    },
}

impl TelemetryEvent {
    pub fn is_log_batch(&self) -> bool {
        matches!(self, Self::Logs { .. })
    }
}

#[derive(Deserialize)]
struct WireLog {
    #[serde(rename = "type", default)]
    level: String,
    payload: String,
}

#[derive(Default)]
struct LogBatch {
    entries: Vec<LogEntry>,
    bytes: usize,
}

impl LogBatch {
    fn push(&mut self, log: WireLog) {
        if log.payload.is_empty() {
            return;
        }
        let message = crate::process_guard::log_message(&log.payload);
        let level = match log.level.as_str() {
            "warning" => "warn",
            "trace" | "debug" | "warn" | "error" | "fatal" | "panic" => log.level.as_str(),
            _ => "info",
        };
        self.bytes += message.len();
        self.entries.push(LogEntry {
            timestamp: chrono::Utc::now().to_rfc3339(),
            level: level.into(),
            message,
        });
    }

    fn full(&self) -> bool {
        self.entries.len() >= 400 || self.bytes >= 128 * 1024
    }

    fn flush(&mut self, tx: &broadcast::Sender<TelemetryEvent>, api_addr: &str) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        self.bytes = 0;
        tx.send(TelemetryEvent::Logs {
            api_addr: api_addr.to_owned(),
            entries: std::mem::take(&mut self.entries),
        })
        .is_ok()
    }
}

#[derive(Deserialize)]
struct Traffic {
    up: u64,
    down: u64,
}

#[derive(Deserialize)]
struct Memory {
    inuse: u64,
}

#[derive(Clone, Copy)]
enum Stream {
    Traffic,
    Memory,
    Logs,
    ObserveOnly,
}

fn parse_metric(stream: Stream, bytes: &[u8]) -> Option<TelemetryEvent> {
    match stream {
        Stream::Traffic => {
            let Traffic { up, down } = serde_json::from_slice(bytes).ok()?;
            Some(TelemetryEvent::Traffic { up, down })
        }
        Stream::Memory => {
            let Memory { inuse } = serde_json::from_slice(bytes).ok()?;
            Some(TelemetryEvent::Memory { inuse })
        }
        Stream::Logs | Stream::ObserveOnly => None,
    }
}

/// Each stream has its own socket and retry delay. Do not block traffic or
/// memory behind logs. The orchestrator aborts these tasks on kernel detach.
pub type LogObserver = Box<dyn FnMut(&str) + Send>;

pub fn spawn_ws_telemetry(
    client: &ClashApiClient,
    tx: broadcast::Sender<TelemetryEvent>,
) -> Vec<tokio::task::JoinHandle<()>> {
    spawn_observed_telemetry(client, tx, None)
}

/// A privileged session has a separate lifetime. Its logs stay private.
pub fn observe_only(
    client: &ClashApiClient,
    tx: broadcast::Sender<TelemetryEvent>,
    observer: LogObserver,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(listen(
        Stream::ObserveOnly,
        format!("{}&level=debug", client.ws_url("/logs")),
        tx,
        String::new(),
        Some(observer),
    ))
}

pub fn spawn_observed_telemetry(
    client: &ClashApiClient,
    tx: broadcast::Sender<TelemetryEvent>,
    observer: Option<LogObserver>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let level = if observer.is_some() { "debug" } else { "info" };
    let mut tasks = spawn_metrics(client, tx.clone());
    tasks.push(tokio::spawn(listen(
        Stream::Logs,
        format!("{}&level={level}", client.ws_url("/logs")),
        tx,
        client.base_url().trim_start_matches("http://").to_owned(),
        observer,
    )));
    tasks
}

/// Aggregate counters only. Never subscribe the TUN UI to privileged logs.
pub fn spawn_metrics(
    client: &ClashApiClient,
    tx: broadcast::Sender<TelemetryEvent>,
) -> Vec<tokio::task::JoinHandle<()>> {
    [(Stream::Traffic, "/traffic"), (Stream::Memory, "/memory")]
        .into_iter()
        .map(|(stream, path)| {
            tokio::spawn(listen(
                stream,
                client.ws_url(path),
                tx.clone(),
                String::new(),
                None,
            ))
        })
        .collect()
}

async fn listen(
    stream: Stream,
    url: String,
    tx: broadcast::Sender<TelemetryEvent>,
    api_addr: String,
    mut observer: Option<LogObserver>,
) {
    let mut retry = 1;
    loop {
        let mut batch = LogBatch::default();
        let mut deadline = Instant::now();
        let opened = tokio::time::timeout(
            Duration::from_secs(5),
            connect_async_with_config(&url, config(), false),
        )
        .await;
        if let Ok(Ok((mut ws, _))) = opened {
            loop {
                tokio::select! {
                    biased;
                    _ = tx.closed() => return,
                    _ = sleep_until(deadline), if !batch.entries.is_empty() => {
                        if !batch.flush(&tx, &api_addr) { return; }
                    }
                    msg = ws.next() => {
                        let Some(Ok(msg)) = msg else { break; };
                        if msg.is_close() { break; }
                        if !msg.is_text() && !msg.is_binary() { continue; }
                        let bytes = msg.into_data();
                        if matches!(stream, Stream::Logs | Stream::ObserveOnly) {
                            let Ok(log) = serde_json::from_slice::<WireLog>(&bytes) else { continue; };
                            if let Some(tap) = &mut observer {
                                if log.payload.ends_with(" => reject") || log.payload.contains("inbound connection to ") {
                                    tap(&log.payload);
                                }
                                // Preserve the existing UI log level. Debug lines are
                                // inspected transiently, never added to the IPC queue.
                                if matches!(stream, Stream::ObserveOnly) || matches!(log.level.as_str(), "debug" | "trace") {
                                    retry = 1;
                                    continue;
                                }
                            }
                            if batch.entries.is_empty() {
                                deadline = Instant::now() + Duration::from_millis(120);
                            }
                            batch.push(log);
                            if batch.full() && !batch.flush(&tx, &api_addr) { return; }
                        } else if let Some(evt) = parse_metric(stream, &bytes) {
                            if tx.send(evt).is_err() { return; }
                        } else {
                            continue;
                        }
                        retry = 1;
                    }
                }
            }
        }
        if !batch.flush(&tx, &api_addr) {
            return;
        }
        tokio::select! {
            _ = tx.closed() => return,
            _ = tokio::time::sleep(Duration::from_secs(retry)) => {}
        }
        retry = (retry * 2).min(30);
    }
}

#[tokio::test]
async fn log_stream_recovers_and_delivers_sparse_events_before_close() {
    use futures_util::SinkExt;
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    let (tx, mut rx) = broadcast::channel(4);
    let task = tokio::spawn(listen(
        Stream::Logs,
        format!("ws://{addr}/logs"),
        tx,
        addr.clone(),
        None,
    ));
    let exchange = async {
        for n in 0..2 {
            let (peer, _) = socket.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(peer).await.unwrap();
            let raw = serde_json::json!({"type":"info","payload":format!("test-{n}")}).to_string();
            ws.send(raw.into()).await.unwrap();
            let TelemetryEvent::Logs { api_addr, entries } = rx.recv().await.unwrap() else {
                panic!()
            };
            assert_eq!(api_addr, addr);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].message, format!("test-{n}"));
            ws.close(None).await.unwrap();
        }
        drop(rx);
        task.await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(6), exchange)
        .await
        .unwrap();
}

#[test]
fn malformed_metrics_do_not_publish_fictitious_zeroes() {
    assert!(parse_metric(Stream::Traffic, br#"{"up":1}"#).is_none());
    assert!(parse_metric(Stream::Memory, br#"{"inuse":-1}"#).is_none());
    assert!(matches!(
        parse_metric(Stream::Traffic, br#"{"up":0,"down":0}"#),
        Some(TelemetryEvent::Traffic { up: 0, down: 0 })
    ));
}

#[test]
fn burst_preserves_order_with_bounded_batches() {
    let (tx, mut rx) = broadcast::channel(16);
    let mut batch = LogBatch::default();
    for n in 0..1000 {
        batch.push(WireLog {
            level: "warning".into(),
            payload: format!("line {n} token=secret99"),
        });
        if batch.full() {
            assert!(batch.flush(&tx, "127.0.0.1:1"));
        }
    }
    batch.flush(&tx, "127.0.0.1:1");
    let mut seen = 0;
    for size in [400, 400, 200] {
        let TelemetryEvent::Logs { entries, .. } = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(entries.len(), size);
        for entry in entries {
            assert_eq!(entry.level, "warn");
            assert!(entry.message.starts_with(&format!("line {seen} ")));
            assert!(!entry.message.contains("secret99"));
            seen += 1;
        }
    }
    assert!(rx.try_recv().is_err());
    for _ in 0..16 {
        batch.push(WireLog {
            level: "debug".into(),
            payload: "x".repeat(9000),
        });
    }
    assert!(batch.full());
}
