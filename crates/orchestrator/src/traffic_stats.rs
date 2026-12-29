use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, NaiveDate, Timelike, Utc};
use core_model::{
    AppTrafficBucket, ConnectionsSnapshot, FailureStage, KernelState, RouteError, RouteResult,
    TrafficAppDetailSnapshot, TrafficAppKind, TrafficAppLiveConnection, TrafficAppTarget,
    TrafficBreakdownItem, TrafficChartPoint, TrafficHourlyPoint, TrafficLivePoint, TrafficRange,
    TrafficStatsSnapshot, TrafficTotals, TunState,
};
use serde::{Deserialize, Serialize};
use singbox_manager::{ClashApiClient, TelemetryEvent, TrafficConnectionsSample};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval, timeout};

use crate::{Orchestrator, vault};

const SCHEMA_VERSION: u32 = 2;
const POLL_INTERVAL: Duration = Duration::from_secs(3);
const LIVE_STALE_AFTER: Duration = Duration::from_secs(7);
const REFRESH_COOLDOWN: Duration = Duration::from_secs(1);
const FLUSH_INTERVAL: Duration = Duration::from_secs(30);
const POLL_TIMEOUT: Duration = Duration::from_millis(1200);
const FAST_CAPTURE_TIMEOUT: Duration = Duration::from_millis(250);
const EXIT_FLUSH_TIMEOUT: Duration = Duration::from_millis(400);

fn stale_traffic() -> RouteError {
    RouteError::new(FailureStage::ApiProbe, "流量会话已变化，请重试。").with_code("traffic_stale")
}

fn unavailable_traffic() -> RouteError {
    RouteError::new(FailureStage::ApiProbe, "无法读取实时连接，请重试。")
        .with_code("traffic_unavailable")
}

const MAX_DAILY_RETENTION: usize = 30;
const MAX_DAILY_APPS: usize = 100;
const MAX_DAILY_APP_HOSTS: usize = 32;
const MAX_DAILY_APP_OUTBOUNDS: usize = 16;
const MAX_DAILY_APP_RULES: usize = 24;
const MAX_DAILY_APP_PROCESSES: usize = 16;
const MAX_DETAIL_BREAKDOWN_ITEMS: usize = 50;
const MAX_DETAIL_LIVE_CONNS: usize = 200;
const MAX_LIVE_HISTORY_SAMPLES: usize = 30;
const MAX_SEEN_CONNS: usize = 20_000;
const MAX_APP_NAME_CHARS: usize = 96;
const MAX_HOST_CHARS: usize = 128;
const MAX_RULE_CHARS: usize = 160;
const MAX_CORRUPT_BACKUPS: usize = 3;
#[cfg(target_os = "macos")]
const MAX_MRU_PIDS: usize = 32;
#[cfg(target_os = "macos")]
const MAX_PID_PATH_CACHE: usize = 512;

static EPHEMERAL_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

trait ProcessSlot {
    fn conn_id(&self) -> &str;
    fn source_ip(&self) -> &str;
    fn source_port_u16(&self) -> u16;
    fn is_tcp_proto(&self) -> Option<bool>;
    fn process(&self) -> Option<&str>;
    fn process_mut(&mut self) -> &mut Option<String>;
}

impl ProcessSlot for TrafficConnSample {
    fn conn_id(&self) -> &str {
        &self.id
    }
    fn source_ip(&self) -> &str {
        &self.source_ip
    }
    fn source_port_u16(&self) -> u16 {
        self.source_port
    }
    fn is_tcp_proto(&self) -> Option<bool> {
        self.is_tcp
    }
    fn process(&self) -> Option<&str> {
        self.process.as_deref()
    }
    fn process_mut(&mut self) -> &mut Option<String> {
        &mut self.process
    }
}

impl ProcessSlot for core_model::ConnectionRecord {
    fn conn_id(&self) -> &str {
        &self.id
    }
    fn source_ip(&self) -> &str {
        &self.source_ip
    }
    fn source_port_u16(&self) -> u16 {
        self.source_port.parse::<u16>().unwrap_or(0)
    }
    fn is_tcp_proto(&self) -> Option<bool> {
        if self.network.eq_ignore_ascii_case("tcp") {
            Some(true)
        } else if self.network.eq_ignore_ascii_case("udp") {
            Some(false)
        } else {
            None
        }
    }
    fn process(&self) -> Option<&str> {
        self.process.as_deref()
    }
    fn process_mut(&mut self) -> &mut Option<String> {
        &mut self.process
    }
}

use singbox_manager::TrafficConnSample;
#[derive(Debug, Clone, PartialEq, Eq)]
enum SessionId {
    /// Stable across app restarts for the same OS process lifetime (PID + process start time).
    Verified(String),
    /// In-memory only; never persisted or matched against a prior `last_session` (Invariant T4).
    Ephemeral(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EphemeralKey {
    Tun {
        controller_id: String,
        pid: Option<u32>,
        interface_name: String,
    },
    Kernel {
        controller_id: String,
        started_at_ms: i64,
    },
}

/// Z3-proven monotonic session accounting state (Invariants T1 & T3):
/// - `raw_*` gates stale/out-of-order snapshots (`snap < raw` dropped with 0 delta).
/// - `acc_*` tracks total bytes committed to `lifetime`/`daily` (`acc >= raw && acc >= app`).
/// - `app_*` tracks cumulative per-app bytes attributed in the current day/reset epoch.
#[derive(Debug, Clone)]
struct ActiveSession {
    id: SessionId,
    raw_up: u64,
    raw_down: u64,
    acc_up: u64,
    acc_down: u64,
    app_up: u64,
    app_down: u64,
}

impl ActiveSession {
    fn sync_app_headroom(&mut self) {
        self.app_up = self.acc_up;
        self.app_down = self.acc_down;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SessionHighWater {
    key: String,
    upload_total: u64,
    download_total: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct StoredDimTotals {
    #[serde(default, skip_serializing_if = "is_zero")]
    upload: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    download: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    proxy_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    direct_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    tcp_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    udp_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    connections: u64,
}

impl StoredDimTotals {
    fn total_bytes(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }

    fn is_empty(&self) -> bool {
        self.upload == 0 && self.download == 0
    }

    fn add_delta(&mut self, upload: u64, download: u64, meta: &AppDeltaMeta<'_>) {
        self.upload = self.upload.saturating_add(upload);
        self.download = self.download.saturating_add(download);
        let bytes = upload.saturating_add(download);
        if meta.direct {
            self.direct_bytes = self.direct_bytes.saturating_add(bytes);
        } else {
            self.proxy_bytes = self.proxy_bytes.saturating_add(bytes);
        }
        match meta.is_tcp {
            Some(true) => self.tcp_bytes = self.tcp_bytes.saturating_add(bytes),
            Some(false) => self.udp_bytes = self.udp_bytes.saturating_add(bytes),
            None => {}
        }
        if meta.count_conn {
            self.connections = self.connections.saturating_add(1);
        }
    }

    fn merge_from(&mut self, other: &StoredDimTotals) {
        self.upload = self.upload.saturating_add(other.upload);
        self.download = self.download.saturating_add(other.download);
        self.proxy_bytes = self.proxy_bytes.saturating_add(other.proxy_bytes);
        self.direct_bytes = self.direct_bytes.saturating_add(other.direct_bytes);
        self.tcp_bytes = self.tcp_bytes.saturating_add(other.tcp_bytes);
        self.udp_bytes = self.udp_bytes.saturating_add(other.udp_bytes);
        self.connections = self.connections.saturating_add(other.connections);
    }

    fn to_item(&self, key: String) -> TrafficBreakdownItem {
        TrafficBreakdownItem {
            key,
            upload: self.upload,
            download: self.download,
            proxy_bytes: self.proxy_bytes,
            direct_bytes: self.direct_bytes,
            tcp_bytes: self.tcp_bytes,
            udp_bytes: self.udp_bytes,
            connections: self.connections,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct StoredDimMap {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    top: BTreeMap<String, StoredDimTotals>,
    #[serde(default, skip_serializing_if = "StoredDimTotals::is_empty")]
    other: StoredDimTotals,
}

impl StoredDimMap {
    fn is_empty(&self) -> bool {
        self.top.is_empty() && self.other.is_empty()
    }

    fn add_delta(
        &mut self,
        key: &str,
        upload: u64,
        download: u64,
        meta: &AppDeltaMeta<'_>,
        max: usize,
    ) {
        if let Some(slot) = self.top.get_mut(key) {
            slot.add_delta(upload, download, meta);
            return;
        }
        self.top
            .entry(key.to_owned())
            .or_default()
            .add_delta(upload, download, meta);
        if self.top.len() > max {
            self.cap(max);
        }
    }

    fn merge_from(&mut self, src: &StoredDimMap) {
        for (k, v) in &src.top {
            if !v.is_empty() {
                if let Some(slot) = self.top.get_mut(k.as_str()) {
                    slot.merge_from(v);
                } else {
                    self.top.insert(k.clone(), v.clone());
                }
            }
        }
        if !src.other.is_empty() {
            self.other.merge_from(&src.other);
        }
    }

    fn cap(&mut self, max: usize) -> bool {
        if self.top.len() <= max {
            return false;
        }
        // Fast path: 99.9% of steady-state caps evict a single smallest entry with zero Vec/sort allocs.
        if self.top.len() == max + 1 {
            if let Some(victim) = self
                .top
                .iter()
                .min_by(|a, b| a.1.total_bytes().cmp(&b.1.total_bytes()).then_with(|| b.0.cmp(a.0)))
                .map(|(k, _)| k.clone())
                && let Some(removed) = self.top.remove(&victim)
            {
                self.other.merge_from(&removed);
            }
            return true;
        }
        let mut ranked: Vec<(String, u64)> = self
            .top
            .iter()
            .map(|(k, v)| (k.clone(), v.total_bytes()))
            .collect();
        let cmp = |a: &(String, u64), b: &(String, u64)| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0));
        if max > 0 {
            ranked.select_nth_unstable_by(max - 1, cmp);
        }
        for (key, _) in ranked.into_iter().skip(max) {
            if let Some(removed) = self.top.remove(&key) {
                self.other.merge_from(&removed);
            }
        }
        true
    }

    fn to_items(&self, max: usize) -> (Vec<TrafficBreakdownItem>, Option<TrafficBreakdownItem>) {
        let mut entries: Vec<(&String, &StoredDimTotals)> =
            self.top.iter().filter(|(_, v)| !v.is_empty()).collect();
        entries.sort_by(|a, b| b.1.total_bytes().cmp(&a.1.total_bytes()).then_with(|| a.0.cmp(b.0)));
        let mut items = Vec::with_capacity(entries.len().min(max));
        let mut overflow = self.other.clone();
        for (idx, (k, v)) in entries.into_iter().enumerate() {
            if idx < max {
                items.push(v.to_item(k.clone()));
            } else {
                overflow.merge_from(v);
            }
        }
        let other = (!overflow.is_empty()).then(|| overflow.to_item(String::new()));
        (items, other)
    }
}

struct AppDeltaMeta<'a> {
    bundle_path: Option<&'a str>,
    local_hour: u8,
    is_tcp: Option<bool>,
    direct: bool,
    count_conn: bool,
    host: Option<&'a str>,
    outbound: Option<&'a str>,
    rule: Option<&'a str>,
    process_label: Option<&'a str>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct StoredAppTotals {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_path: Option<String>,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    proxy_bytes: u64,
    #[serde(default)]
    direct_bytes: u64,
    #[serde(default)]
    connections: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    tcp_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    udp_bytes: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    hourly: BTreeMap<u8, TrafficTotals>,
    #[serde(default, skip_serializing_if = "StoredDimMap::is_empty")]
    hosts: StoredDimMap,
    #[serde(default, skip_serializing_if = "StoredDimMap::is_empty")]
    outbounds: StoredDimMap,
    #[serde(default, skip_serializing_if = "StoredDimMap::is_empty")]
    rules: StoredDimMap,
    #[serde(default, skip_serializing_if = "StoredDimMap::is_empty")]
    processes: StoredDimMap,
}

impl StoredAppTotals {
    fn total_bytes(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }

    fn is_empty(&self) -> bool {
        self.upload == 0 && self.download == 0
    }

    fn add_delta(
        &mut self,
        upload: u64,
        download: u64,
        meta: &AppDeltaMeta<'_>,
        detailed: bool,
    ) {
        if self.bundle_path.is_none()
            && let Some(bp) = meta.bundle_path
        {
            self.bundle_path = Some(bp.to_owned());
        }
        self.upload = self.upload.saturating_add(upload);
        self.download = self.download.saturating_add(download);
        let bytes = upload.saturating_add(download);
        if meta.direct {
            self.direct_bytes = self.direct_bytes.saturating_add(bytes);
        } else {
            self.proxy_bytes = self.proxy_bytes.saturating_add(bytes);
        }
        if meta.count_conn {
            self.connections = self.connections.saturating_add(1);
        }
        match meta.is_tcp {
            Some(true) => self.tcp_bytes = self.tcp_bytes.saturating_add(bytes),
            Some(false) => self.udp_bytes = self.udp_bytes.saturating_add(bytes),
            None => {}
        }
        if !detailed {
            return;
        }
        if meta.local_hour < 24 {
            let slot = self.hourly.entry(meta.local_hour).or_default();
            slot.upload = slot.upload.saturating_add(upload);
            slot.download = slot.download.saturating_add(download);
        }
        if let Some(k) = meta.host {
            self.hosts.add_delta(k, upload, download, meta, MAX_DAILY_APP_HOSTS);
        }
        if let Some(k) = meta.outbound {
            self.outbounds
                .add_delta(k, upload, download, meta, MAX_DAILY_APP_OUTBOUNDS);
        }
        if let Some(k) = meta.rule {
            self.rules.add_delta(k, upload, download, meta, MAX_DAILY_APP_RULES);
        }
        if let Some(k) = meta.process_label {
            self.processes
                .add_delta(k, upload, download, meta, MAX_DAILY_APP_PROCESSES);
        }
    }

    fn merge_summary_from(&mut self, other: &StoredAppTotals) {
        if self.bundle_path.is_none()
            && let Some(bp) = &other.bundle_path
        {
            self.bundle_path = Some(bp.clone());
        }
        self.upload = self.upload.saturating_add(other.upload);
        self.download = self.download.saturating_add(other.download);
        self.proxy_bytes = self.proxy_bytes.saturating_add(other.proxy_bytes);
        self.direct_bytes = self.direct_bytes.saturating_add(other.direct_bytes);
        self.connections = self.connections.saturating_add(other.connections);
        self.tcp_bytes = self.tcp_bytes.saturating_add(other.tcp_bytes);
        self.udp_bytes = self.udp_bytes.saturating_add(other.udp_bytes);
    }

    fn merge_from(&mut self, other: &StoredAppTotals) {
        self.merge_summary_from(other);
        for (&hour, totals) in &other.hourly {
            if hour < 24 {
                let slot = self.hourly.entry(hour).or_default();
                slot.upload = slot.upload.saturating_add(totals.upload);
                slot.download = slot.download.saturating_add(totals.download);
            }
        }
        self.hosts.merge_from(&other.hosts);
        self.outbounds.merge_from(&other.outbounds);
        self.rules.merge_from(&other.rules);
        self.processes.merge_from(&other.processes);
    }

    fn clear_hourly(&mut self) -> bool {
        if self.hourly.is_empty() {
            return false;
        }
        self.hourly.clear();
        true
    }

    fn cap_breakdowns(&mut self) -> bool {
        let mut changed = false;
        let orig_hours = self.hourly.len();
        self.hourly.retain(|&h, _| h < 24);
        changed |= self.hourly.len() != orig_hours;
        changed |= self.hosts.cap(MAX_DAILY_APP_HOSTS);
        changed |= self.outbounds.cap(MAX_DAILY_APP_OUTBOUNDS);
        changed |= self.rules.cap(MAX_DAILY_APP_RULES);
        changed |= self.processes.cap(MAX_DAILY_APP_PROCESSES);
        changed
    }

    fn to_bucket(&self, kind: TrafficAppKind) -> AppTrafficBucket {
        AppTrafficBucket {
            kind,
            upload: self.upload,
            download: self.download,
            proxy_bytes: self.proxy_bytes,
            direct_bytes: self.direct_bytes,
            connections: self.connections,
        }
    }
}

/// Disjoint storage for real application names vs. synthetic buckets (Invariant T6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct StoredAppGroup {
    #[serde(default)]
    named: BTreeMap<String, StoredAppTotals>,
    #[serde(default, skip_serializing_if = "StoredAppTotals::is_empty")]
    unknown: StoredAppTotals,
    #[serde(default, skip_serializing_if = "StoredAppTotals::is_empty")]
    other: StoredAppTotals,
}

impl StoredAppGroup {
    fn add_delta(
        &mut self,
        app: Option<&str>,
        upload: u64,
        download: u64,
        meta: &AppDeltaMeta<'_>,
        detailed: bool,
    ) {
        match app {
            Some(name) => {
                if let Some(slot) = self.named.get_mut(name) {
                    slot.add_delta(upload, download, meta, detailed);
                } else {
                    self.named
                        .entry(name.to_owned())
                        .or_default()
                        .add_delta(upload, download, meta, detailed);
                }
            }
            None => {
                self.unknown.add_delta(upload, download, meta, detailed);
                self.unknown.bundle_path = None;
            }
        }
    }

    fn cap_named(&mut self, max_named: usize, detailed: bool) {
        if self.named.len() <= max_named {
            return;
        }
        if self.named.len() == max_named + 1 {
            if let Some(victim) = self
                .named
                .iter()
                .min_by(|a, b| a.1.total_bytes().cmp(&b.1.total_bytes()).then_with(|| b.0.cmp(a.0)))
                .map(|(k, _)| k.clone())
                && let Some(removed) = self.named.remove(&victim)
            {
                if detailed {
                    self.other.merge_from(&removed);
                } else {
                    self.other.merge_summary_from(&removed);
                }
            }
        } else {
            let mut ranked: Vec<(String, u64)> = self
                .named
                .iter()
                .map(|(k, v)| (k.clone(), v.total_bytes()))
                .collect();
            let cmp = |a: &(String, u64), b: &(String, u64)| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0));
            if max_named > 0 {
                ranked.select_nth_unstable_by(max_named - 1, cmp);
            }
            for (key, _) in ranked.into_iter().skip(max_named) {
                if let Some(removed) = self.named.remove(&key) {
                    if detailed {
                        self.other.merge_from(&removed);
                    } else {
                        self.other.merge_summary_from(&removed);
                    }
                }
            }
        }
        // Synthetic `other` bucket must never inherit an evicted app's bundle_path (Invariant T14).
        self.other.bundle_path = None;
        if detailed {
            self.other.cap_breakdowns();
        }
    }

    fn cap_all_breakdowns(&mut self) -> bool {
        let mut changed = false;
        for stats in self.named.values_mut() {
            changed |= stats.cap_breakdowns();
        }
        if self.unknown.bundle_path.take().is_some() {
            changed = true;
        }
        if self.other.bundle_path.take().is_some() {
            changed = true;
        }
        changed |= self.unknown.cap_breakdowns();
        changed |= self.other.cap_breakdowns();
        changed
    }

    fn clear_hourly(&mut self) -> bool {
        let mut changed = false;
        for stats in self.named.values_mut() {
            changed |= stats.clear_hourly();
        }
        changed |= self.unknown.clear_hourly();
        changed |= self.other.clear_hourly();
        changed
    }
}

mod serde_arc_daily {
    use super::StoredDailyBucket;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<String, Arc<StoredDailyBucket>>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = ser.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            m.serialize_entry(k, v.as_ref())?;
        }
        m.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<BTreeMap<String, Arc<StoredDailyBucket>>, D::Error> {
        let raw = BTreeMap::<String, StoredDailyBucket>::deserialize(de)?;
        Ok(raw.into_iter().map(|(k, v)| (k, Arc::new(v))).collect())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredDailyBucket {
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    apps: StoredAppGroup,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    unattributed_hourly: BTreeMap<u8, TrafficTotals>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedTrafficLedger {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    lifetime: TrafficTotals,
    #[serde(default)]
    first_recorded_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default, with = "serde_arc_daily")]
    daily: BTreeMap<String, Arc<StoredDailyBucket>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    monthly: BTreeMap<String, TrafficTotals>,
    #[serde(default)]
    last_session: Option<SessionHighWater>,
}

/// Parsed, immutable per-connection metadata cached on `SeenConnection` so
/// steady-state 3s ticks perform zero string normalization or path parsing.
#[derive(Debug, Clone, Default)]
struct ConnMeta {
    app_name: Option<String>,
    bundle_path: Option<String>,
    host: Option<String>,
    outbound: Option<String>,
    rule: Option<String>,
    proc_label: Option<String>,
}

impl ConnMeta {
    fn from_conn(conn: &TrafficConnSample, resolved_process: Option<&str>) -> Self {
        let (app_name, bundle_path) = parse_app_identity(resolved_process);
        Self {
            app_name,
            bundle_path,
            host: normalize_host(&conn.host),
            outbound: conn.outbound.as_deref().and_then(normalize_outbound),
            rule: normalize_rule(&conn.rule, &conn.rule_payload),
            proc_label: extract_process_label(resolved_process),
        }
    }

    fn refresh_process(&mut self, resolved_process: Option<&str>) {
        let (app_name, bundle_path) = parse_app_identity(resolved_process);
        self.app_name = app_name;
        self.bundle_path = bundle_path;
        self.proc_label = extract_process_label(resolved_process);
    }
}

#[derive(Debug, Clone)]
struct SeenConnection {
    upload: u64,
    download: u64,
    up_bps: u64,
    down_bps: u64,
    direct: bool,
    counted: bool,
    resolved_process: Option<String>,
    meta: ConnMeta,
    probed: bool,
    epoch: u64,
}

#[derive(Default)]
struct OverflowBaseline {
    upload: u64,
    download: u64,
    epoch: u64,
}

struct SnapshotCache {
    version: u64,
    today: NaiveDate,
    by_range: HashMap<TrafficRange, Arc<TrafficStatsSnapshot>>,
}

struct AppDetailCache {
    version: u64,
    today: NaiveDate,
    target: TrafficAppTarget,
    range: TrafficRange,
    base: Arc<TrafficAppDetailSnapshot>,
}

/// Immutable past-days aggregate (`date < today`) invalidated only by compaction or reset.
/// Folding `today` on top turns every 3s active-traffic tick into an O(1-day) operation.
struct PastDetailAggregate {
    past_version: u64,
    today: NaiveDate,
    target: TrafficAppTarget,
    range: TrafficRange,
    last_30d: TrafficTotals,
    active_days_30d: usize,
    daily_past: HashMap<String, TrafficChartPoint>,
    period_total_bytes: u64,
    range_app: StoredAppTotals,
    range_unattr_up: u64,
    range_unattr_down: u64,
    bundle_path: Option<String>,
    range_named_totals: HashMap<String, u64>,
    range_system_total: u64,
    range_other_total: u64,
}

#[cfg(target_os = "macos")]
type PidPathMap = HashMap<u32, (u64, u64, String)>;
#[cfg(target_os = "macos")]
type ResolvedPidEntry = (u32, Option<(u64, u64)>, String);

struct IngestClock {
    today: NaiveDate,
    local_hour: u8,
    now: DateTime<Utc>,
    mono_now: Option<Instant>,
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct ProcLookupCache {
    last_scan: Option<Instant>,
    mru_pids: VecDeque<u32>,
    /// `(start_sec, start_usec, path)` validated against process start time to prevent PID-reuse aliasing.
    paths: PidPathMap,
    path_order: VecDeque<u32>,
}

#[cfg(target_os = "macos")]
impl ProcLookupCache {
    fn record_mru(&mut self, pid: u32) {
        if let Some(pos) = self.mru_pids.iter().position(|&p| p == pid) {
            self.mru_pids.remove(pos);
        }
        self.mru_pids.push_front(pid);
        while self.mru_pids.len() > MAX_MRU_PIDS {
            self.mru_pids.pop_back();
        }
    }

    fn insert_path(&mut self, pid: u32, sec: u64, usec: u64, path: String) {
        if !self.paths.contains_key(&pid) {
            while self.paths.len() >= MAX_PID_PATH_CACHE {
                let Some(oldest) = self.path_order.pop_front() else {
                    break;
                };
                self.paths.remove(&oldest);
            }
            self.path_order.push_back(pid);
        }
        self.paths.insert(pid, (sec, usec, path));
    }
}

/// A short-lived TCP ownership observation for joining a core timeout to
/// the source socket that was open during that connection. Never persisted.
pub(crate) type OwnerSample = (std::net::SocketAddr, i64, String);

#[derive(Debug, Clone)]
struct LiveSpeedSample {
    ts_ms: i64,
    /// Compact per-app `(app_name, up_bps, down_bps)` for apps with non-zero throughput.
    by_app: Vec<(Option<String>, u64, u64)>,
}

struct TrackerInner {
    recent_owners: VecDeque<OwnerSample>,
    ledger: PersistedTrafficLedger,
    session: TrafficTotals,
    seen_conns: HashMap<String, SeenConnection>,
    // Store only counters for untracked IDs at reset or cold resume, never metadata.
    overflow_baselines: HashMap<String, OverflowBaseline>,
    /// O(1) incremental `(proxy_count, direct_count)` per app derived from `seen_conns`.
    live_counts: HashMap<Option<String>, (usize, usize)>,
    live_history: VecDeque<LiveSpeedSample>,
    last_ingest_at: Option<Instant>,
    seen_gen: u64,
    active_session: Option<ActiveSession>,
    ephemeral_session: Option<(EphemeralKey, u64)>,
    last_compacted_day: Option<NaiveDate>,
    version: u64,
    past_version: u64,
    cache: Option<SnapshotCache>,
    detail_cache: Option<AppDetailCache>,
    past_detail_cache: Option<PastDetailAggregate>,
    dirty: bool,
    last_flush: Instant,
    last_sample: Option<Instant>,
    #[cfg(target_os = "macos")]
    proc_cache: ProcLookupCache,
}

impl TrackerInner {
    fn sync_overflow(&mut self, sample: &TrafficConnectionsSample) {
        self.overflow_baselines.clear();
        for conn in sample.connections.iter().skip(MAX_SEEN_CONNS) {
            if let Some(seen) = self.seen_conns.get_mut(&conn.id) {
                seen.upload = seen.upload.max(conn.upload);
                seen.download = seen.download.max(conn.download);
            } else {
                self.overflow_baselines.insert(
                    conn.id.clone(),
                    OverflowBaseline {
                        upload: conn.upload,
                        download: conn.download,
                        epoch: self.seen_gen,
                    },
                );
            }
        }
    }

    fn roll_day(&mut self, today: NaiveDate) {
        if self.last_compacted_day == Some(today) {
            return;
        }
        self.dirty |= compact_ledger(&mut self.ledger, today);
        self.last_compacted_day = Some(today);
        if let Some(active) = &mut self.active_session {
            active.sync_app_headroom();
        }
        for seen in self.seen_conns.values_mut() {
            seen.counted = false;
        }
        self.bump_past_version();
    }

    fn bump_version(&mut self) {
        self.version = self.version.wrapping_add(1);
        self.cache = None;
        self.detail_cache = None;
    }

    fn bump_past_version(&mut self) {
        self.past_version = self.past_version.wrapping_add(1);
        self.past_detail_cache = None;
        self.bump_version();
    }

    fn rebuild_live_counts(&mut self) {
        self.live_counts.clear();
        for seen in self.seen_conns.values() {
            let entry = self
                .live_counts
                .entry(seen.meta.app_name.clone())
                .or_insert((0, 0));
            if seen.direct {
                entry.1 += 1;
            } else {
                entry.0 += 1;
            }
        }
    }
}

/// Serialized traffic ledger coordinator:
/// - `op_mu` strictly serializes `sample`, `flush`, and `reset` transitions (Invariants T1–T3).
/// - `write_seq` + `disk_write_mu` prevent timed-out background flushes from overwriting newer
///   commits (Invariant T13).
/// - `inner` holds in-memory state + cached snapshots so reads never block on network or disk I/O.
pub(crate) struct TrafficTracker {
    path: PathBuf,
    op_mu: AsyncMutex<()>,
    write_seq: AtomicU64,
    disk_write_mu: Arc<StdMutex<u64>>,
    inner: StdMutex<TrackerInner>,
}

impl TrafficTracker {
    /// Only the owner of the vault may move an unreadable file aside.
    pub(crate) fn open(path: PathBuf, owner: bool) -> Arc<Self> {
        let mut ledger = if owner {
            load_or_quarantine(&path)
        } else {
            vault::load_json_or_default(&path).unwrap_or_default()
        };
        let today = Local::now().date_naive();
        let compacted = compact_ledger(&mut ledger, today);
        Arc::new(Self {
            path,
            op_mu: AsyncMutex::new(()),
            write_seq: AtomicU64::new(0),
            disk_write_mu: Arc::new(StdMutex::new(0)),
            inner: StdMutex::new(TrackerInner {
                ledger,
                session: TrafficTotals::default(),
                recent_owners: VecDeque::new(),
                seen_conns: HashMap::new(),
                overflow_baselines: HashMap::new(),
                live_counts: HashMap::new(),
                live_history: VecDeque::new(),
                last_ingest_at: None,
                seen_gen: 0,
                active_session: None,
                ephemeral_session: None,
                last_compacted_day: Some(today),
                version: 1,
                past_version: 1,
                cache: None,
                detail_cache: None,
                past_detail_cache: None,
                dirty: compacted,
                last_flush: Instant::now(),
                last_sample: None,
                #[cfg(target_os = "macos")]
                proc_cache: ProcLookupCache::default(),
            }),
        })
    }

    pub(crate) fn snapshot(&self, range: TrafficRange) -> TrafficStatsSnapshot {
        let today = Local::now().date_naive();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cache) = &inner.cache
            && cache.version == inner.version
            && cache.today == today
            && let Some(hit) = cache.by_range.get(&range)
        {
            return hit.as_ref().clone();
        }
        let built = Arc::new(build_snapshot(&inner.ledger, &inner.session, today, range));
        let version = inner.version;
        let cache = match &mut inner.cache {
            Some(c) if c.version == version && c.today == today => c,
            slot => slot.insert(SnapshotCache {
                version,
                today,
                by_range: HashMap::new(),
            }),
        };
        cache.by_range.insert(range, built.clone());
        built.as_ref().clone()
    }

    fn app_detail(
        &self,
        target: TrafficAppTarget,
        range: TrafficRange,
        session: Option<&SessionId>,
        connections: Option<&[core_model::ConnectionRecord]>,
    ) -> TrafficAppDetailSnapshot {
        let today = Local::now().date_naive();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let base = if let Some(cached) = &inner.detail_cache
            && cached.version == inner.version
            && cached.today == today
            && cached.target == target
            && cached.range == range
        {
            cached.base.clone()
        } else {
            let need_past = !matches!(
                &inner.past_detail_cache,
                Some(p) if p.past_version == inner.past_version
                    && p.today == today
                    && p.target == target
                    && p.range == range
            );
            if need_past {
                inner.past_detail_cache = Some(build_past_detail_aggregate(
                    &inner.ledger,
                    inner.past_version,
                    today,
                    &target,
                    range,
                ));
            }
            let past = inner.past_detail_cache.as_ref().expect("populated above");
            let built = Arc::new(finalize_app_detail(
                &inner.ledger,
                past,
                inner.version,
            ));
            inner.detail_cache = Some(AppDetailCache {
                version: inner.version,
                today,
                target,
                range,
                base: built.clone(),
            });
            built
        };
        let mut out = base.as_ref().clone();
        if inner
            .active_session
            .as_ref()
            .is_some_and(|s| Some(&s.id) == session)
        {
            attach_live_summary(
                &mut out,
                &inner.live_counts,
                &inner.live_history,
                inner.last_ingest_at,
            );
            if let Some(conns) = connections {
                let rates_stale = inner
                    .last_ingest_at
                    .is_none_or(|t| t.elapsed() > LIVE_STALE_AFTER);
                attach_live_connections_inner(&mut out, conns, &inner.seen_conns, rates_stale);
            }
        } else if let Some(conns) = connections {
            // A newly selected controller may not have a tracker sample yet.
            attach_live_connections_inner(&mut out, conns, &HashMap::new(), true);
        }
        out
    }

    fn ingest(
        &self,
        session_id: &SessionId,
        snap: &TrafficConnectionsSample,
        probed: bool,
    ) -> RouteResult<bool> {
        let local_now = Local::now();
        let today = local_now.date_naive();
        let local_hour = local_now.hour() as u8;
        let now = local_now.with_timezone(&Utc);
        let mono_now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let changed = ingest_at(
            &mut inner,
            session_id,
            snap,
            probed,
            IngestClock {
                today,
                local_hour,
                now,
                mono_now: Some(mono_now),
            },
        )?;
        inner.last_sample = Some(mono_now);
        Ok(changed)
    }

    pub(crate) fn recent_owners(&self) -> Vec<OwnerSample> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.recent_owners.iter().cloned().collect()
    }

    fn has_live_activity(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        !inner.seen_conns.is_empty()
            || inner
                .live_history
                .back()
                .is_some_and(|s| !s.by_app.is_empty())
    }

    fn mark_idle(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.roll_day(Local::now().date_naive());
        inner.seen_conns.clear();
        inner.overflow_baselines.clear();
        inner.live_counts.clear();
        inner.live_history.clear();
        inner.last_ingest_at = None;
        inner.recent_owners.clear();
        inner.active_session = None;
        inner.ephemeral_session = None;
        inner.dirty
    }

    fn ephemeral_session_id(&self, key: EphemeralKey) -> SessionId {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((existing, id)) = &inner.ephemeral_session
            && existing == &key
        {
            return SessionId::Ephemeral(*id);
        }
        let id = EPHEMERAL_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        inner.ephemeral_session = Some((key, id));
        SessionId::Ephemeral(id)
    }

    pub(crate) fn needs_initial_sample(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_sample
            .is_none()
    }

    fn sampled_since(&self, since: Instant, cooldown: Duration) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_sample
            .is_some_and(|t| t >= since || t.elapsed() < cooldown)
    }

    fn should_flush(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_compacted_day != Some(Local::now().date_naive())
            || (inner.dirty && inner.last_flush.elapsed() >= FLUSH_INTERVAL)
    }

    fn fill_cached<T: ProcessSlot>(&self, items: &mut [T], session: Option<&SessionId>) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let matching = session.is_none() || inner.active_session.as_ref().map(|s| &s.id) == session;
        let mut needs_probe = false;
        for conn in items.iter_mut().take(MAX_SEEN_CONNS) {
            if conn.process_mut().is_some() {
                continue;
            }
            if matching && let Some(seen) = inner.seen_conns.get(conn.conn_id()) {
                if let Some(proc_name) = &seen.resolved_process {
                    *conn.process_mut() = Some(proc_name.clone());
                    continue;
                }
                if seen.probed {
                    continue;
                }
            }
            if conn.source_port_u16() > 0 && conn.is_tcp_proto().is_some() {
                needs_probe = true;
            }
        }
        needs_probe
    }

    #[cfg(target_os = "macos")]
    fn acquire_proc_scan_slot(&self) -> Option<(Vec<u32>, PidPathMap)> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner
            .proc_cache
            .last_scan
            .is_some_and(|t| t.elapsed() < POLL_INTERVAL)
        {
            return None;
        }
        inner.proc_cache.last_scan = Some(Instant::now());
        Some((
            inner.proc_cache.mru_pids.iter().copied().collect(),
            inner.proc_cache.paths.clone(),
        ))
    }

    #[cfg(target_os = "macos")]
    fn commit_resolved_pids(&self, resolved: &[ResolvedPidEntry]) {
        if resolved.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for (pid, start, path) in resolved {
            inner.proc_cache.record_mru(*pid);
            if let Some((sec, usec)) = start {
                inner.proc_cache.insert_path(*pid, *sec, *usec, path.clone());
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn write_back_processes<T: ProcessSlot>(&self, items: &mut [T], session: Option<&SessionId>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if session.is_some() && inner.active_session.as_ref().map(|s| &s.id) != session {
            return;
        }
        let mut counts_changed = false;
        for conn in items.iter_mut().take(MAX_SEEN_CONNS) {
            if let Some(seen) = inner.seen_conns.get_mut(conn.conn_id()) {
                if seen.resolved_process.is_none()
                    && let Some(p) = conn.process_mut().as_ref()
                {
                    let prev_app = seen.meta.app_name.clone();
                    seen.resolved_process = Some(p.clone());
                    seen.meta.refresh_process(Some(p.as_str()));
                    if seen.meta.app_name != prev_app {
                        // Reset counted so newly attributed app receives connection count (T11).
                        seen.counted = false;
                        counts_changed = true;
                    }
                }
                seen.probed = true;
            }
        }
        if counts_changed {
            inner.rebuild_live_counts();
        }
    }

    pub(crate) fn bundle_paths_for(&self, apps: &[String]) -> HashMap<String, String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = HashMap::new();
        for app in apps {
            for bucket in inner.ledger.daily.values().rev() {
                if let Some(path) = bucket
                    .apps
                    .named
                    .get(app)
                    .and_then(|v| v.bundle_path.as_ref())
                {
                    out.insert(app.clone(), path.clone());
                    break;
                }
            }
        }
        out
    }

    async fn flush_locked(&self, force: bool) -> RouteResult<()> {
        let snapshot = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.roll_day(Local::now().date_naive());
            if !force && !inner.dirty {
                return Ok(());
            }
            // O(30) Arc refcount clone instead of deep-cloning daily BTreeMaps under StdMutex.
            inner.ledger.clone()
        };
        let seq = self.write_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let path = self.path.clone();
        let disk_mu = self.disk_write_mu.clone();
        // Serialize and flush off the Tokio worker without holding `self.inner`.
        tokio::task::spawn_blocking(move || {
            let payload = serialize_compact(&snapshot)?;
            let mut committed = disk_mu.lock().unwrap_or_else(|e| e.into_inner());
            if seq <= *committed {
                return Ok(());
            }
            vault::write_bytes_atomic(&path, &payload)?;
            *committed = seq;
            Ok(())
        })
        .await
        .map_err(|e| {
            RouteError::new(
                FailureStage::StorageIo,
                format!("Traffic stats writer task failed: {e}"),
            )
        })??;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.dirty = false;
        inner.last_flush = Instant::now();
        Ok(())
    }

    /// Commits zeroed ledger to disk BEFORE mutating in-memory state (Invariants T2 & T13).
    async fn reset_locked(
        &self,
        range: TrafficRange,
        baseline: Option<&TrafficConnectionsSample>,
    ) -> RouteResult<TrafficStatsSnapshot> {
        let candidate = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            PersistedTrafficLedger {
                version: SCHEMA_VERSION,
                last_session: inner.ledger.last_session.clone(),
                ..Default::default()
            }
        };
        let to_write = candidate.clone();
        let seq = self.write_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let path = self.path.clone();
        let disk_mu = self.disk_write_mu.clone();
        tokio::task::spawn_blocking(move || {
            let payload = serialize_compact(&to_write)?;
            let mut committed = disk_mu.lock().unwrap_or_else(|e| e.into_inner());
            if seq <= *committed {
                return Ok(());
            }
            vault::write_bytes_atomic(&path, &payload)?;
            *committed = seq;
            Ok(())
        })
        .await
        .map_err(|e| {
            RouteError::new(
                FailureStage::StorageIo,
                format!("Traffic stats writer task failed: {e}"),
            )
        })??;

        let today = Local::now().date_naive();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.ledger = candidate;
        inner.session = TrafficTotals::default();
        // Reset per-app headroom to accounted high-water so post-reset apps never absorb pre-reset bytes (T3).
        if let Some(active) = &mut inner.active_session {
            active.sync_app_headroom();
        }
        // Reset per-connection counted flag so active connections register in the fresh epoch (T11).
        for seen in inner.seen_conns.values_mut() {
            seen.counted = false;
        }
        if let Some(sample) = baseline {
            inner.sync_overflow(sample);
        } else {
            inner.overflow_baselines.clear();
        }
        inner.dirty = false;
        inner.last_flush = Instant::now();
        inner.bump_past_version();
        Ok(build_snapshot(&inner.ledger, &inner.session, today, range))
    }
}

fn serialize_compact(ledger: &PersistedTrafficLedger) -> RouteResult<Vec<u8>> {
    serde_json::to_vec(ledger).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed serializing traffic stats")
            .with_detail(e.to_string())
    })
}

/// Loads `traffic-stats.json`, quarantining corrupt files (bounded to `MAX_CORRUPT_BACKUPS`).
fn load_or_quarantine(path: &Path) -> PersistedTrafficLedger {
    match vault::load_json_or_default::<PersistedTrafficLedger>(path) {
        Ok(mut ledger) => {
            if ledger.version == 0 {
                ledger.version = SCHEMA_VERSION;
            }
            ledger
        }
        Err(err) => {
            tracing::warn!(
                "Traffic stats at {} failed to load ({}); preserving corrupt file",
                path.display(),
                err
            );
            quarantine_corrupt_file(path);
            PersistedTrafficLedger {
                version: SCHEMA_VERSION,
                ..Default::default()
            }
        }
    }
}

fn quarantine_corrupt_file(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if vault::unsafe_link(&meta) || !meta.is_file() {
        return;
    }
    let stamp = Utc::now().timestamp_millis();
    let backup = path.with_file_name(format!("traffic-stats.corrupt.{stamp}.json"));
    if std::fs::symlink_metadata(&backup).is_ok() {
        return;
    }
    if let Err(e) = std::fs::rename(path, &backup) {
        tracing::warn!("Could not quarantine corrupt traffic stats file: {e}");
        return;
    }
    if let Some(dir) = path.parent()
        && let Ok(entries) = std::fs::read_dir(dir)
    {
        let mut backups: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                (s.starts_with("traffic-stats.corrupt.") && s.ends_with(".json"))
                    .then(|| e.path())
            })
            .collect();
        backups.sort();
        while backups.len() > MAX_CORRUPT_BACKUPS {
            let old = backups.remove(0);
            if std::fs::symlink_metadata(&old)
                .is_ok_and(|m| !vault::unsafe_link(&m) && m.is_file())
            {
                let _ = std::fs::remove_file(old);
            }
        }
    }
}

fn ingest_at(
    inner: &mut TrackerInner,
    session_id: &SessionId,
    snap: &TrafficConnectionsSample,
    probed_fallback: bool,
    clock: IngestClock,
) -> RouteResult<bool> {
    let IngestClock {
        today,
        local_hour,
        now,
        mono_now,
    } = clock;
    inner.roll_day(today);
    let (mut active, resumed_cold) = match &inner.active_session {
        // Attached to this exact session in memory: reject out-of-order snapshots (T1).
        Some(cur) if cur.id == *session_id => {
            if snap.upload_total < cur.raw_up || snap.download_total < cur.raw_down {
                return Err(stale_traffic());
            }
            (cur.clone(), false)
        }
        // Cold attach: only a `Verified` session may resume a persisted `last_session` (T4).
        _ => match (session_id, &inner.ledger.last_session) {
            (SessionId::Verified(key), Some(hw)) if hw.key == *key => {
                if snap.upload_total < hw.upload_total || snap.download_total < hw.download_total {
                    return Err(stale_traffic());
                }
                let resumed = hw.upload_total > 0 || hw.download_total > 0;
                inner.seen_conns.clear();
                inner.live_counts.clear();
                (
                    ActiveSession {
                        id: session_id.clone(),
                        raw_up: hw.upload_total,
                        raw_down: hw.download_total,
                        acc_up: hw.upload_total,
                        acc_down: hw.download_total,
                        app_up: hw.upload_total,
                        app_down: hw.download_total,
                    },
                    resumed,
                )
            }
            _ => {
                inner.seen_conns.clear();
                inner.live_counts.clear();
                (
                    ActiveSession {
                        id: session_id.clone(),
                        raw_up: 0,
                        raw_down: 0,
                        acc_up: 0,
                        acc_down: 0,
                        app_up: 0,
                        app_down: 0,
                    },
                    false,
                )
            }
        },
    };

    let same_session = inner
        .active_session
        .as_ref()
        .is_some_and(|s| s.id == *session_id);
    if !same_session {
        inner.overflow_baselines.clear();
        inner.recent_owners.clear();
        inner.live_history.clear();
        inner.last_ingest_at = None;
    }
    let now_ms = now.timestamp_millis();
    // Compute elapsed dt from monotonic `Instant` in production to prevent NTP wall-clock jumps (T10).
    let dt_ms: Option<u64> = if same_session {
        if let (Some(prev), Some(curr)) = (inner.last_ingest_at, mono_now) {
            let diff = curr.saturating_duration_since(prev).as_millis() as u64;
            (200..=30_000).contains(&diff).then_some(diff)
        } else if mono_now.is_none()
            && let Some(prev_sample) = inner.live_history.back()
            && now_ms > prev_sample.ts_ms
        {
            let diff = (now_ms - prev_sample.ts_ms) as u64;
            (200..=30_000).contains(&diff).then_some(diff)
        } else {
            None
        }
    } else {
        None
    };
    while inner
        .recent_owners
        .front()
        .is_some_and(|(_, t, _)| *t < now.timestamp() - 300)
    {
        inner.recent_owners.pop_front();
    }
    inner.seen_gen = inner.seen_gen.wrapping_add(1);
    let epoch = inner.seen_gen;
    if resumed_cold {
        inner.sync_overflow(snap);
    }
    let today_key = fmt_day(today, 0);
    let mut app_up_delta_sum: u64 = 0;
    let mut app_down_delta_sum: u64 = 0;
    let mut app_deltas: HashMap<Option<String>, (u64, u64)> = HashMap::new();
    let calc_rate = |du: u64, dd: u64| match dt_ms {
        Some(ms) => (du.saturating_mul(1000) / ms, dd.saturating_mul(1000) / ms),
        None => (0, 0),
    };

    // Hoist today's COW bucket once per tick instead of repeated BTreeMap lookups per connection.
    let mut today_bucket_touched = false;
    // Split borrow: borrow `seen_conns`, `recent_owners`, and `ledger` independently.
    let TrackerInner {
        seen_conns,
        recent_owners,
        ledger,
        ..
    } = inner;

    for conn in snap.connections.iter().take(MAX_SEEN_CONNS) {
        let incoming_proc = conn.process.as_deref().filter(|s| !s.is_empty());
        let previous = seen_conns.get_mut(&conn.id);
        if let Some(process) = incoming_proc
            && conn.is_tcp == Some(true)
            && conn.source_port != 0
            && previous
                .as_ref()
                .is_none_or(|c| c.resolved_process.as_deref() != Some(process))
            && let Ok(ip) = conn.source_ip.parse()
            && let Some(name) = process.rsplit(['/', '\\']).next().filter(|s| !s.is_empty())
        {
            let label = sanitize_label(name);
            if !label.is_empty() {
                if recent_owners.len() >= 2048 {
                    recent_owners.pop_front();
                }
                recent_owners.push_back((
                    std::net::SocketAddr::new(ip, conn.source_port),
                    now.timestamp(),
                    label,
                ));
            }
        }
        let (d_up, d_down, count_conn, seen_ref) = if let Some(seen) = previous {
            seen.epoch = epoch;
            seen.direct = conn.direct;
            if let Some(p) = incoming_proc
                && seen.resolved_process.as_deref() != Some(p)
            {
                let prev_app = seen.meta.app_name.clone();
                seen.resolved_process = Some(p.to_owned());
                seen.meta.refresh_process(Some(p));
                if seen.meta.app_name != prev_app {
                    seen.counted = false;
                }
            }
            seen.probed |= probed_fallback || seen.resolved_process.is_some();
            if resumed_cold {
                seen.upload = seen.upload.max(conn.upload);
                seen.download = seen.download.max(conn.download);
                seen.up_bps = 0;
                seen.down_bps = 0;
                seen.counted = true;
                continue;
            }
            let du = conn.upload.saturating_sub(seen.upload);
            let dd = conn.download.saturating_sub(seen.download);
            seen.upload = seen.upload.max(conn.upload);
            seen.download = seen.download.max(conn.download);
            if du == 0 && dd == 0 {
                seen.up_bps = 0;
                seen.down_bps = 0;
                continue;
            }
            let (up_bps, down_bps) = calc_rate(du, dd);
            seen.up_bps = up_bps;
            seen.down_bps = down_bps;
            let cc = !seen.counted;
            seen.counted = true;
            (du, dd, cc, &*seen)
        } else {
            let resolved_process = incoming_proc.map(ToOwned::to_owned);
            let meta = ConnMeta::from_conn(conn, resolved_process.as_deref());
            let probed = resolved_process.is_some() || probed_fallback;
            let base = inner
                .overflow_baselines
                .remove(&conn.id)
                .unwrap_or_default();
            let du = conn.upload.saturating_sub(base.upload);
            let dd = conn.download.saturating_sub(base.download);
            let has_bytes = !resumed_cold && (du > 0 || dd > 0);
            let (up_bps, down_bps) = if has_bytes { calc_rate(du, dd) } else { (0, 0) };
            let seen_ref = seen_conns.entry(conn.id.clone()).or_insert(SeenConnection {
                upload: conn.upload.max(base.upload),
                download: conn.download.max(base.download),
                up_bps,
                down_bps,
                direct: conn.direct,
                counted: resumed_cold || has_bytes,
                resolved_process,
                meta,
                probed,
                epoch,
            });
            if !has_bytes {
                continue;
            }
            (du, dd, true, &*seen_ref)
        };

        app_up_delta_sum = app_up_delta_sum.saturating_add(d_up);
        app_down_delta_sum = app_down_delta_sum.saturating_add(d_down);
        let meta = AppDeltaMeta {
            bundle_path: seen_ref.meta.bundle_path.as_deref(),
            local_hour,
            is_tcp: conn.is_tcp,
            direct: conn.direct,
            count_conn,
            host: seen_ref.meta.host.as_deref(),
            outbound: seen_ref.meta.outbound.as_deref(),
            rule: seen_ref.meta.rule.as_deref(),
            process_label: seen_ref.meta.proc_label.as_deref(),
        };
        let day_arc = if let Some(existing) = ledger.daily.get_mut(&today_key) {
            existing
        } else {
            ledger
                .daily
                .entry(today_key.clone())
                .or_insert_with(|| Arc::new(StoredDailyBucket::default()))
        };
        Arc::make_mut(day_arc).apps.add_delta(
            seen_ref.meta.app_name.as_deref(),
            d_up,
            d_down,
            &meta,
            true,
        );
        today_bucket_touched = true;
        if let Some(entry) = app_deltas.get_mut(&seen_ref.meta.app_name) {
            entry.0 = entry.0.saturating_add(d_up);
            entry.1 = entry.1.saturating_add(d_down);
        } else {
            app_deltas.insert(seen_ref.meta.app_name.clone(), (d_up, d_down));
        }
    }
    // A live connection beyond the scanned prefix keeps its baseline (T9). Its
    // stored counters stay put, so the next in-window delta covers the gap once.
    for conn in snap.connections.iter().skip(MAX_SEEN_CONNS) {
        if let Some(seen) = inner.seen_conns.get_mut(&conn.id) {
            seen.epoch = epoch;
            seen.up_bps = 0;
            seen.down_bps = 0;
        } else if let Some(base) = inner.overflow_baselines.get_mut(&conn.id) {
            base.epoch = epoch;
        }
    }
    inner.seen_conns.retain(|_, v| v.epoch == epoch);
    inner.overflow_baselines.retain(|_, v| v.epoch == epoch);
    inner.rebuild_live_counts();

    // Z3-proven conservation transition (T1 & T3): acc' = max(acc, snap, app + app_delta).
    active.raw_up = snap.upload_total;
    active.raw_down = snap.download_total;
    active.app_up = active.app_up.saturating_add(app_up_delta_sum);
    active.app_down = active.app_down.saturating_add(app_down_delta_sum);
    let next_acc_up = active.acc_up.max(snap.upload_total).max(active.app_up);
    let next_acc_down = active.acc_down.max(snap.download_total).max(active.app_down);
    let total_up_delta = next_acc_up - active.acc_up;
    let total_down_delta = next_acc_down - active.acc_down;
    active.acc_up = next_acc_up;
    active.acc_down = next_acc_down;

    // Attribute unattributed short-connection delta to System live waveform & today_hourly.
    let unattr_up_delta = total_up_delta.saturating_sub(app_up_delta_sum);
    let unattr_down_delta = total_down_delta.saturating_sub(app_down_delta_sum);
    if unattr_up_delta > 0 || unattr_down_delta > 0 {
        let entry = app_deltas.entry(None).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(unattr_up_delta);
        entry.1 = entry.1.saturating_add(unattr_down_delta);
    }

    // Record compact per-app throughput sample (empty Vec when idle -> zero heap allocation).
    // Always append a sample after post-idle gaps (>30s) or on fresh sessions so stale spikes decay (T10).
    let mut by_app = Vec::new();
    if let Some(ms) = dt_ms {
        by_app.reserve(app_deltas.len());
        for (app, (du, dd)) in app_deltas {
            let up_bps = du.saturating_mul(1000) / ms;
            let down_bps = dd.saturating_mul(1000) / ms;
            if up_bps > 0 || down_bps > 0 {
                by_app.push((app, up_bps, down_bps));
            }
        }
    }
    if inner.live_history.len() >= MAX_LIVE_HISTORY_SAMPLES {
        inner.live_history.pop_front();
    }
    inner.live_history.push_back(LiveSpeedSample {
        ts_ms: now_ms,
        by_app,
    });
    inner.last_ingest_at = mono_now;

    if let SessionId::Verified(key) = session_id {
        inner.ledger.last_session = Some(SessionHighWater {
            key: key.clone(),
            upload_total: active.acc_up,
            download_total: active.acc_down,
        });
    }
    inner.active_session = Some(active);

    let total_changed = total_up_delta > 0 || total_down_delta > 0;
    let any_app_delta = app_up_delta_sum > 0 || app_down_delta_sum > 0;
    if total_changed {
        inner.ledger.lifetime.upload = inner.ledger.lifetime.upload.saturating_add(total_up_delta);
        inner.ledger.lifetime.download = inner
            .ledger
            .lifetime
            .download
            .saturating_add(total_down_delta);
        inner.session.upload = inner.session.upload.saturating_add(total_up_delta);
        inner.session.download = inner.session.download.saturating_add(total_down_delta);
        let day_arc = inner
            .ledger
            .daily
            .entry(today_key.clone())
            .or_insert_with(|| Arc::new(StoredDailyBucket::default()));
        let day = Arc::make_mut(day_arc);
        day.upload = day.upload.saturating_add(total_up_delta);
        day.download = day.download.saturating_add(total_down_delta);
        if (unattr_up_delta > 0 || unattr_down_delta > 0) && local_hour < 24 {
            let slot = day.unattributed_hourly.entry(local_hour).or_default();
            slot.upload = slot.upload.saturating_add(unattr_up_delta);
            slot.download = slot.download.saturating_add(unattr_down_delta);
        }
        today_bucket_touched = true;
    }

    if total_changed || any_app_delta {
        let now_str = now.to_rfc3339();
        if inner.ledger.first_recorded_at.is_none() {
            inner.ledger.first_recorded_at = Some(now_str.clone());
        }
        inner.ledger.updated_at = Some(now_str);
        if today_bucket_touched
            && let Some(day_arc) = inner.ledger.daily.get_mut(&today_key)
            && day_arc.apps.named.len() > MAX_DAILY_APPS
        {
            Arc::make_mut(day_arc).apps.cap_named(MAX_DAILY_APPS, true);
        }
        inner.dirty = true;
        inner.bump_version();
        Ok(true)
    } else {
        Ok(false)
    }
}

/// A clock reset at startup, before network time arrives, is not a real date.
const EARLIEST_CLOCK: i32 = 2025;

/// Drops invalid/non-canonical/future clock-skew keys and purges all data older than
/// `MAX_DAILY_RETENTION` (30 days) from daily, monthly, and total ledgers (Invariant T5).
fn compact_ledger(ledger: &mut PersistedTrafficLedger, today: NaiveDate) -> bool {
    let mut changed = false;
    if chrono::Datelike::year(&today) < EARLIEST_CLOCK {
        return false;
    }

    // Travelling west can turn the local date back by one day. That day's
    // record stays hidden until the date comes round again.
    let latest = today + chrono::Duration::days(1);
    let orig_daily = ledger.daily.len();
    ledger.daily.retain(|date, _| {
        date.len() == 10
            && NaiveDate::parse_from_str(date, "%Y-%m-%d")
                .is_ok_and(|d| d <= latest && d.format("%Y-%m-%d").to_string() == *date)
    });
    changed |= ledger.daily.len() != orig_daily;

    let cutoff = fmt_day(today, (MAX_DAILY_RETENTION as i64) - 1);
    let before_expiry = ledger.daily.len();
    ledger.daily.retain(|k, _| k.as_str() >= cutoff.as_str());
    changed |= ledger.daily.len() != before_expiry;
    let ahead = usize::from(ledger.daily.contains_key(&fmt_day(latest, 0)));
    while ledger.daily.len() > MAX_DAILY_RETENTION + ahead {
        ledger.daily.pop_first();
        changed = true;
    }

    // Strict 30-day cap: never persist rolled-up monthly totals beyond the daily window.
    if !ledger.monthly.is_empty() {
        ledger.monthly.clear();
        changed = true;
    }

    let today_str = fmt_day(today, 0);
    for (date, bucket_arc) in &mut ledger.daily {
        let bucket = Arc::make_mut(bucket_arc);
        let before = bucket.apps.named.len();
        bucket.apps.cap_named(MAX_DAILY_APPS, true);
        changed |= bucket.apps.named.len() != before;
        changed |= bucket.apps.cap_all_breakdowns();
        // Hourly activity is only ever rendered for today; prune dead past-day hourly maps.
        if date < &today_str {
            changed |= bucket.apps.clear_hourly();
            if !bucket.unattributed_hourly.is_empty() {
                bucket.unattributed_hourly.clear();
                changed = true;
            }
        } else {
            let orig_u = bucket.unattributed_hourly.len();
            bucket.unattributed_hourly.retain(|&h, _| h < 24);
            changed |= bucket.unattributed_hourly.len() != orig_u;
        }
        // Guarantee per-day conservation floor (`bucket >= sum(apps)`) even on legacy JSON files.
        let (attr_up, attr_down) = day_attributed_totals(bucket);
        if bucket.upload < attr_up {
            bucket.upload = attr_up;
            changed = true;
        }
        if bucket.download < attr_down {
            bucket.download = attr_down;
            changed = true;
        }
    }

    let mut totals_30d = TrafficTotals::default();
    for (_, bucket) in ledger.daily.range(..=today_str) {
        totals_30d.upload = totals_30d.upload.saturating_add(bucket.upload);
        totals_30d.download = totals_30d.download.saturating_add(bucket.download);
    }

    if ledger.lifetime != totals_30d {
        ledger.lifetime = totals_30d;
        changed = true;
    }

    match ledger.daily.keys().next() {
        None => {
            if ledger.first_recorded_at.is_some() {
                ledger.first_recorded_at = None;
                changed = true;
            }
        }
        Some(oldest_day) => {
            let needs_clamp = match ledger.first_recorded_at.as_deref() {
                None => true,
                Some(raw) => {
                    let recorded_day = if raw.len() == 10 {
                        NaiveDate::parse_from_str(raw, "%Y-%m-%d").ok()
                    } else {
                        DateTime::parse_from_rfc3339(raw)
                            .ok()
                            .map(|dt| dt.with_timezone(&Local).date_naive())
                    };
                    match recorded_day {
                        None => true,
                        Some(d) => {
                            let s = d.format("%Y-%m-%d").to_string();
                            s.as_str() < oldest_day.as_str() || d > today
                        }
                    }
                }
            };
            if needs_clamp {
                ledger.first_recorded_at = Some(oldest_day.clone());
                changed = true;
            }
        }
    }

    changed
}

fn fmt_day(today: NaiveDate, offset_days: i64) -> String {
    (today - chrono::Duration::days(offset_days))
        .format("%Y-%m-%d")
        .to_string()
}

fn range_cutoff_day(today: NaiveDate, range: TrafficRange) -> String {
    match range {
        TrafficRange::Today => fmt_day(today, 0),
        TrafficRange::Last3d => fmt_day(today, 2),
        TrafficRange::Last7d => fmt_day(today, 6),
        TrafficRange::Last14d => fmt_day(today, 13),
        TrafficRange::Last30d | TrafficRange::All => {
            fmt_day(today, (MAX_DAILY_RETENTION as i64) - 1)
        }
    }
}

fn day_attributed_totals(bucket: &StoredDailyBucket) -> (u64, u64) {
    let mut attr_up = bucket
        .apps
        .unknown
        .upload
        .saturating_add(bucket.apps.other.upload);
    let mut attr_down = bucket
        .apps
        .unknown
        .download
        .saturating_add(bucket.apps.other.download);
    for app in bucket.apps.named.values() {
        attr_up = attr_up.saturating_add(app.upload);
        attr_down = attr_down.saturating_add(app.download);
    }
    (attr_up, attr_down)
}

fn build_snapshot(
    ledger: &PersistedTrafficLedger,
    session: &TrafficTotals,
    today: NaiveDate,
    range: TrafficRange,
) -> TrafficStatsSnapshot {
    let today_str = fmt_day(today, 0);
    let d3_cutoff = fmt_day(today, 2);
    let d7_cutoff = fmt_day(today, 6);
    let d14_cutoff = fmt_day(today, 13);
    let d30_cutoff = fmt_day(today, (MAX_DAILY_RETENTION as i64) - 1);

    let mut today_totals = TrafficTotals::default();
    let mut last_3d = TrafficTotals::default();
    let mut last_7d = TrafficTotals::default();
    let mut last_14d = TrafficTotals::default();
    let mut last_30d = TrafficTotals::default();

    for (date, bucket) in ledger.daily.range(d30_cutoff.clone()..=today_str.clone()) {
        last_30d.upload = last_30d.upload.saturating_add(bucket.upload);
        last_30d.download = last_30d.download.saturating_add(bucket.download);
        if date == &today_str {
            today_totals.upload = bucket.upload;
            today_totals.download = bucket.download;
        }
        if date.as_str() >= d3_cutoff.as_str() {
            last_3d.upload = last_3d.upload.saturating_add(bucket.upload);
            last_3d.download = last_3d.download.saturating_add(bucket.download);
        }
        if date.as_str() >= d7_cutoff.as_str() {
            last_7d.upload = last_7d.upload.saturating_add(bucket.upload);
            last_7d.download = last_7d.download.saturating_add(bucket.download);
        }
        if date.as_str() >= d14_cutoff.as_str() {
            last_14d.upload = last_14d.upload.saturating_add(bucket.upload);
            last_14d.download = last_14d.download.saturating_add(bucket.download);
        }
    }

    let daily_30d = (0..MAX_DAILY_RETENTION as i64)
        .rev()
        .map(|offset| {
            let key = fmt_day(today, offset);
            let (upload, download) = ledger
                .daily
                .get(&key)
                .map_or((0, 0), |b| (b.upload, b.download));
            TrafficChartPoint {
                key,
                upload,
                download,
            }
        })
        .collect();

    let empty_group = StoredAppGroup::default();
    let apps = match range {
        TrafficRange::Today => {
            let group = ledger
                .daily
                .get(&today_str)
                .map_or(&empty_group, |d| &d.apps);
            materialize_apps(group, &today_totals)
        }
        TrafficRange::Last3d
        | TrafficRange::Last7d
        | TrafficRange::Last14d
        | TrafficRange::Last30d
        | TrafficRange::All => {
            let (cutoff, totals) = match range {
                TrafficRange::Last3d => (&d3_cutoff, &last_3d),
                TrafficRange::Last7d => (&d7_cutoff, &last_7d),
                TrafficRange::Last14d => (&d14_cutoff, &last_14d),
                TrafficRange::Last30d | TrafficRange::All => (&d30_cutoff, &last_30d),
                TrafficRange::Today => unreachable!(),
            };
            let mut merged = StoredAppGroup::default();
            for (_, bucket) in ledger.daily.range(cutoff.clone()..=today_str.clone()) {
                for (name, stats) in &bucket.apps.named {
                    merged
                        .named
                        .entry(name.clone())
                        .or_default()
                        .merge_summary_from(stats);
                }
                merged.unknown.merge_summary_from(&bucket.apps.unknown);
                merged.other.merge_summary_from(&bucket.apps.other);
            }
            materialize_apps(&merged, totals)
        }
    };

    TrafficStatsSnapshot {
        range,
        lifetime: last_30d.clone(),
        session: session.clone(),
        today_date: today_str,
        today: today_totals,
        last_3d,
        last_7d,
        last_14d,
        last_30d,
        first_recorded_at: ledger.first_recorded_at.clone(),
        updated_at: ledger.updated_at.clone(),
        daily_30d,
        monthly: Vec::new(),
        apps,
    }
}

fn materialize_apps(group: &StoredAppGroup, period: &TrafficTotals) -> Vec<AppTrafficBucket> {
    let mut rows: Vec<AppTrafficBucket> = group
        .named
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(name, v)| v.to_bucket(TrafficAppKind::App(name.clone())))
        .collect();
    if !group.unknown.is_empty() {
        rows.push(group.unknown.to_bucket(TrafficAppKind::Unknown));
    }
    if !group.other.is_empty() {
        rows.push(group.other.to_bucket(TrafficAppKind::Other));
    }
    rows.sort_by(|a, b| {
        b.upload
            .saturating_add(b.download)
            .cmp(&a.upload.saturating_add(a.download))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    let attr_up: u64 = rows.iter().map(|r| r.upload).fold(0, u64::saturating_add);
    let attr_down: u64 = rows.iter().map(|r| r.download).fold(0, u64::saturating_add);
    let miss_up = period.upload.saturating_sub(attr_up);
    let miss_down = period.download.saturating_sub(attr_down);
    if miss_up > 0 || miss_down > 0 {
        rows.push(AppTrafficBucket {
            kind: TrafficAppKind::Unattributed,
            upload: miss_up,
            download: miss_down,
            proxy_bytes: 0,
            direct_bytes: 0,
            connections: 0,
        });
    }
    rows
}

/// Merges an optional past `StoredDimMap` and optional today `StoredDimMap` using borrowed
/// `&str` keys so `String` allocation only happens for the `<= max` winning rows.
fn merge_dim_to_items(
    past: &StoredDimMap,
    today: Option<&StoredDimMap>,
    max: usize,
) -> (Vec<TrafficBreakdownItem>, Option<TrafficBreakdownItem>) {
    match today {
        None => past.to_items(max),
        Some(t) if past.is_empty() => t.to_items(max),
        Some(t) if t.is_empty() => past.to_items(max),
        Some(t) => {
            let mut merged: HashMap<&str, StoredDimTotals> =
                HashMap::with_capacity(past.top.len() + t.top.len());
            for (k, v) in &past.top {
                if !v.is_empty() {
                    merged.insert(k.as_str(), v.clone());
                }
            }
            for (k, v) in &t.top {
                if !v.is_empty() {
                    merged
                        .entry(k.as_str())
                        .and_modify(|slot| slot.merge_from(v))
                        .or_insert_with(|| v.clone());
                }
            }
            let mut overflow = past.other.clone();
            overflow.merge_from(&t.other);

            let mut entries: Vec<(&str, StoredDimTotals)> = merged.into_iter().collect();
            let cmp = |a: &(&str, StoredDimTotals), b: &(&str, StoredDimTotals)| {
                b.1.total_bytes()
                    .cmp(&a.1.total_bytes())
                    .then_with(|| a.0.cmp(b.0))
            };
            if entries.len() > max && max > 0 {
                entries.select_nth_unstable_by(max - 1, cmp);
            }
            let top_len = entries.len().min(max);
            entries[..top_len].sort_by(cmp);
            let mut items = Vec::with_capacity(top_len);
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx < max {
                    items.push(v.to_item(k.to_owned()));
                } else {
                    overflow.merge_from(&v);
                }
            }
            let other = (!overflow.is_empty()).then(|| overflow.to_item(String::new()));
            (items, other)
        }
    }
}

/// Single-pass aggregation over immutable past days (`d30_cutoff <= date < today`).
fn build_past_detail_aggregate(
    ledger: &PersistedTrafficLedger,
    past_version: u64,
    today: NaiveDate,
    target: &TrafficAppTarget,
    range: TrafficRange,
) -> PastDetailAggregate {
    let today_str = fmt_day(today, 0);
    let d30_cutoff = fmt_day(today, (MAX_DAILY_RETENTION as i64) - 1);
    let range_cutoff = range_cutoff_day(today, range);

    let mut last_30d = TrafficTotals::default();
    let mut active_days_30d: usize = 0;
    let mut daily_past: HashMap<String, TrafficChartPoint> = HashMap::new();
    let mut period_total_bytes: u64 = 0;
    let mut range_app = StoredAppTotals::default();
    let mut range_unattr_up: u64 = 0;
    let mut range_unattr_down: u64 = 0;
    let mut bundle_path: Option<String> = None;
    let mut range_named_totals: HashMap<String, u64> = HashMap::new();
    let mut range_system_total: u64 = 0;
    let mut range_other_total: u64 = 0;

    for (date, bucket) in ledger.daily.range(d30_cutoff..today_str) {
        let in_range = date.as_str() >= range_cutoff.as_str();
        // Single pass per day: compute attributed sums while accumulating `range_named_totals`.
        let (unattr_up, unattr_down) = if in_range {
            period_total_bytes = period_total_bytes
                .saturating_add(bucket.upload)
                .saturating_add(bucket.download);
            let mut attr_up = bucket
                .apps
                .unknown
                .upload
                .saturating_add(bucket.apps.other.upload);
            let mut attr_down = bucket
                .apps
                .unknown
                .download
                .saturating_add(bucket.apps.other.download);
            for (name, stats) in &bucket.apps.named {
                attr_up = attr_up.saturating_add(stats.upload);
                attr_down = attr_down.saturating_add(stats.download);
                let bytes = stats.total_bytes();
                if bytes > 0 {
                    if let Some(entry) = range_named_totals.get_mut(name.as_str()) {
                        *entry = entry.saturating_add(bytes);
                    } else {
                        range_named_totals.insert(name.clone(), bytes);
                    }
                }
            }
            let u_up = bucket.upload.saturating_sub(attr_up);
            let u_down = bucket.download.saturating_sub(attr_down);
            range_system_total = range_system_total
                .saturating_add(bucket.apps.unknown.total_bytes())
                .saturating_add(u_up)
                .saturating_add(u_down);
            range_other_total = range_other_total.saturating_add(bucket.apps.other.total_bytes());
            (u_up, u_down)
        } else if matches!(target, TrafficAppTarget::System) {
            let (attr_up, attr_down) = day_attributed_totals(bucket);
            (
                bucket.upload.saturating_sub(attr_up),
                bucket.download.saturating_sub(attr_down),
            )
        } else {
            (0, 0)
        };

        let (day_stats, day_u_up, day_u_down) = match target {
            TrafficAppTarget::App(name) => (bucket.apps.named.get(name), 0u64, 0u64),
            TrafficAppTarget::System => (Some(&bucket.apps.unknown), unattr_up, unattr_down),
            TrafficAppTarget::Other => (Some(&bucket.apps.other), 0u64, 0u64),
        };

        if matches!(target, TrafficAppTarget::App(_))
            && let Some(stats) = day_stats
            && stats.bundle_path.is_some()
        {
            bundle_path = stats.bundle_path.clone();
        }

        let day_up = day_stats.map_or(0, |s| s.upload).saturating_add(day_u_up);
        let day_down = day_stats.map_or(0, |s| s.download).saturating_add(day_u_down);
        if day_up > 0 || day_down > 0 {
            active_days_30d += 1;
            last_30d.upload = last_30d.upload.saturating_add(day_up);
            last_30d.download = last_30d.download.saturating_add(day_down);
            daily_past.insert(
                date.clone(),
                TrafficChartPoint {
                    key: date.clone(),
                    upload: day_up,
                    download: day_down,
                },
            );
        }

        if in_range {
            if let Some(stats) = day_stats {
                range_app.merge_from(stats);
            }
            range_unattr_up = range_unattr_up.saturating_add(day_u_up);
            range_unattr_down = range_unattr_down.saturating_add(day_u_down);
        }
    }

    PastDetailAggregate {
        past_version,
        today,
        target: target.clone(),
        range,
        last_30d,
        active_days_30d,
        daily_past,
        period_total_bytes,
        range_app,
        range_unattr_up,
        range_unattr_down,
        bundle_path,
        range_named_totals,
        range_system_total,
        range_other_total,
    }
}

/// Folds only `today`'s bucket on top of the cached `PastDetailAggregate`.
fn finalize_app_detail(
    ledger: &PersistedTrafficLedger,
    past: &PastDetailAggregate,
    ledger_revision: u64,
) -> TrafficAppDetailSnapshot {
    let today_str = fmt_day(past.today, 0);
    let today_bucket = ledger.daily.get(&today_str);

    let mut period_total_bytes = past.period_total_bytes;
    let mut last_30d = past.last_30d.clone();
    let mut active_days_30d = past.active_days_30d;
    let mut today_totals = TrafficTotals::default();
    let mut hourly_slots = [const { TrafficTotals { upload: 0, download: 0 } }; 24];
    let mut bundle_path = past.bundle_path.clone();

    let mut today_u_up = 0u64;
    let mut today_u_down = 0u64;
    let mut today_system_total = 0u64;
    let mut today_other_total = 0u64;
    let mut today_stats: Option<&StoredAppTotals> = None;

    if let Some(bucket) = today_bucket {
        period_total_bytes = period_total_bytes
            .saturating_add(bucket.upload)
            .saturating_add(bucket.download);
        let (attr_up, attr_down) = day_attributed_totals(bucket);
        let u_up = bucket.upload.saturating_sub(attr_up);
        let u_down = bucket.download.saturating_sub(attr_down);
        today_system_total = bucket
            .apps
            .unknown
            .total_bytes()
            .saturating_add(u_up)
            .saturating_add(u_down);
        today_other_total = bucket.apps.other.total_bytes();

        let (stats, du_up, du_down) = match &past.target {
            TrafficAppTarget::App(name) => (bucket.apps.named.get(name), 0u64, 0u64),
            TrafficAppTarget::System => (Some(&bucket.apps.unknown), u_up, u_down),
            TrafficAppTarget::Other => (Some(&bucket.apps.other), 0u64, 0u64),
        };
        today_stats = stats;
        today_u_up = du_up;
        today_u_down = du_down;

        if matches!(past.target, TrafficAppTarget::App(_))
            && let Some(s) = stats
            && s.bundle_path.is_some()
        {
            bundle_path = s.bundle_path.clone();
        }

        let day_up = stats.map_or(0, |s| s.upload).saturating_add(du_up);
        let day_down = stats.map_or(0, |s| s.download).saturating_add(du_down);
        if day_up > 0 || day_down > 0 {
            active_days_30d += 1;
            last_30d.upload = last_30d.upload.saturating_add(day_up);
            last_30d.download = last_30d.download.saturating_add(day_down);
            today_totals = TrafficTotals {
                upload: day_up,
                download: day_down,
            };
        }
        if let Some(s) = stats {
            for (&hour, t) in &s.hourly {
                if let Some(slot) = hourly_slots.get_mut(hour as usize) {
                    slot.upload = slot.upload.saturating_add(t.upload);
                    slot.download = slot.download.saturating_add(t.download);
                }
            }
        }
        if matches!(past.target, TrafficAppTarget::System) {
            for (&hour, t) in &bucket.unattributed_hourly {
                if let Some(slot) = hourly_slots.get_mut(hour as usize) {
                    slot.upload = slot.upload.saturating_add(t.upload);
                    slot.download = slot.download.saturating_add(t.download);
                }
            }
        }
    }

    let daily_30d: Vec<TrafficChartPoint> = (0..MAX_DAILY_RETENTION as i64)
        .rev()
        .map(|offset| {
            let key = fmt_day(past.today, offset);
            if offset == 0 {
                TrafficChartPoint {
                    key,
                    upload: today_totals.upload,
                    download: today_totals.download,
                }
            } else if let Some(pt) = past.daily_past.get(&key) {
                pt.clone()
            } else {
                TrafficChartPoint {
                    key,
                    upload: 0,
                    download: 0,
                }
            }
        })
        .collect();

    // O(A) zero-String-allocation rank computation over `past.range_named_totals + today_bucket`.
    let range_system_total = past.range_system_total.saturating_add(today_system_total);
    let range_other_total = past.range_other_total.saturating_add(today_other_total);
    let today_named = today_bucket.map(|b| &b.apps.named);
    let named_total_for = |name: &str| -> u64 {
        let p = past.range_named_totals.get(name).copied().unwrap_or(0);
        let t = today_named
            .and_then(|m| m.get(name))
            .map_or(0, StoredAppTotals::total_bytes);
        p.saturating_add(t)
    };
    let target_key: (u64, bool, &str) = match &past.target {
        TrafficAppTarget::App(name) => (named_total_for(name.as_str()), false, name.as_str()),
        TrafficAppTarget::System => (range_system_total, true, "system"),
        TrafficAppTarget::Other => (range_other_total, true, "other"),
    };
    let mut ahead: usize = 0;
    let mut consider = |total: u64, is_special: bool, key: &str| {
        if target_key.0 > 0
            && (total > target_key.0
                || (total == target_key.0 && (is_special, key) < (target_key.1, target_key.2)))
        {
            ahead += 1;
        }
    };
    for (name, &p_total) in &past.range_named_totals {
        let t_total = today_named
            .and_then(|m| m.get(name.as_str()))
            .map_or(0, StoredAppTotals::total_bytes);
        consider(p_total.saturating_add(t_total), false, name.as_str());
    }
    if let Some(m) = today_named {
        for (name, stats) in m {
            if !past.range_named_totals.contains_key(name.as_str()) {
                let bytes = stats.total_bytes();
                if bytes > 0 {
                    consider(bytes, false, name.as_str());
                }
            }
        }
    }
    consider(range_system_total, true, "system");
    consider(range_other_total, true, "other");
    let rank = (target_key.0 > 0).then_some(ahead + 1);

    let (hosts, hosts_other) = merge_dim_to_items(
        &past.range_app.hosts,
        today_stats.map(|s| &s.hosts),
        MAX_DETAIL_BREAKDOWN_ITEMS,
    );
    let (outbounds, outbounds_other) = merge_dim_to_items(
        &past.range_app.outbounds,
        today_stats.map(|s| &s.outbounds),
        MAX_DETAIL_BREAKDOWN_ITEMS,
    );
    let (rules, rules_other) = merge_dim_to_items(
        &past.range_app.rules,
        today_stats.map(|s| &s.rules),
        MAX_DETAIL_BREAKDOWN_ITEMS,
    );
    let (processes, processes_other) = merge_dim_to_items(
        &past.range_app.processes,
        today_stats.map(|s| &s.processes),
        MAX_DETAIL_BREAKDOWN_ITEMS,
    );

    let upload = past
        .range_app
        .upload
        .saturating_add(today_stats.map_or(0, |s| s.upload))
        .saturating_add(past.range_unattr_up)
        .saturating_add(today_u_up);
    let download = past
        .range_app
        .download
        .saturating_add(today_stats.map_or(0, |s| s.download))
        .saturating_add(past.range_unattr_down)
        .saturating_add(today_u_down);
    let unattributed_bytes = past
        .range_unattr_up
        .saturating_add(past.range_unattr_down)
        .saturating_add(today_u_up)
        .saturating_add(today_u_down);
    let today_hourly = hourly_slots
        .into_iter()
        .enumerate()
        .map(|(h, t)| TrafficHourlyPoint {
            hour: h as u8,
            upload: t.upload,
            download: t.download,
        })
        .collect();

    TrafficAppDetailSnapshot {
        controller_id: None,
        target: past.target.clone(),
        range: past.range,
        ledger_revision,
        today_date: today_str,
        bundle_path,
        upload,
        download,
        proxy_bytes: past
            .range_app
            .proxy_bytes
            .saturating_add(today_stats.map_or(0, |s| s.proxy_bytes)),
        direct_bytes: past
            .range_app
            .direct_bytes
            .saturating_add(today_stats.map_or(0, |s| s.direct_bytes)),
        unattributed_bytes,
        tcp_bytes: past
            .range_app
            .tcp_bytes
            .saturating_add(today_stats.map_or(0, |s| s.tcp_bytes)),
        udp_bytes: past
            .range_app
            .udp_bytes
            .saturating_add(today_stats.map_or(0, |s| s.udp_bytes)),
        connections: past
            .range_app
            .connections
            .saturating_add(today_stats.map_or(0, |s| s.connections)),
        live_up_bps: 0,
        live_down_bps: 0,
        live_count: 0,
        live_proxy_count: 0,
        live_direct_count: 0,
        live_series: Vec::new(),
        period_total_bytes,
        rank,
        today: today_totals,
        last_30d,
        active_days_30d,
        daily_30d,
        today_hourly,
        hosts,
        hosts_other,
        outbounds,
        outbounds_other,
        rules,
        rules_other,
        processes,
        processes_other,
        active_connections: Vec::new(),
    }
}

fn attach_live_summary(
    snap: &mut TrafficAppDetailSnapshot,
    live_counts: &HashMap<Option<String>, (usize, usize)>,
    live_history: &VecDeque<LiveSpeedSample>,
    last_ingest_at: Option<Instant>,
) {
    let live_key: Option<Option<String>> = match &snap.target {
        TrafficAppTarget::App(name) => Some(Some(name.clone())),
        TrafficAppTarget::System => Some(None),
        TrafficAppTarget::Other => None,
    };

    let (live_proxy_count, live_direct_count) = live_key
        .as_ref()
        .and_then(|k| live_counts.get(k).copied())
        .unwrap_or((0, 0));
    let live_count = live_proxy_count + live_direct_count;

    let live_series: Vec<TrafficLivePoint> = match &live_key {
        None => Vec::new(),
        Some(key) => live_history
            .iter()
            .map(|sample| {
                let (up_bps, down_bps) = sample
                    .by_app
                    .iter()
                    .find(|(app, _, _)| app == key)
                    .map_or((0, 0), |&(_, u, d)| (u, d));
                TrafficLivePoint {
                    ts_ms: sample.ts_ms,
                    up_bps,
                    down_bps,
                }
            })
            .collect(),
    };
    let rates_stale = last_ingest_at.is_some_and(|t| t.elapsed() > LIVE_STALE_AFTER);
    let (live_up_bps, live_down_bps) = if live_count == 0 || rates_stale {
        (0, 0)
    } else {
        live_series
            .last()
            .map_or((0, 0), |pt| (pt.up_bps, pt.down_bps))
    };

    snap.live_up_bps = live_up_bps;
    snap.live_down_bps = live_down_bps;
    snap.live_count = live_count;
    snap.live_proxy_count = live_proxy_count;
    snap.live_direct_count = live_direct_count;
    snap.live_series = live_series;
}

fn attach_live_connections_inner(
    snap: &mut TrafficAppDetailSnapshot,
    conns: &[core_model::ConnectionRecord],
    seen_conns: &HashMap<String, SeenConnection>,
    rates_stale: bool,
) {
    if matches!(snap.target, TrafficAppTarget::Other) {
        snap.live_count = 0;
        snap.live_proxy_count = 0;
        snap.live_direct_count = 0;
        snap.live_up_bps = 0;
        snap.live_down_bps = 0;
        snap.active_connections.clear();
        return;
    }

    let mut live_count = 0usize;
    let mut live_proxy_count = 0usize;
    let mut live_direct_count = 0usize;
    // Collect lightweight references first so we never allocate Strings/Vecs for discarded rows.
    type LiveCandidate<'a> = (&'a core_model::ConnectionRecord, bool, u64, u64, Option<&'a str>);
    let mut candidates: Vec<LiveCandidate<'_>> = Vec::new();

    for c in conns.iter().take(MAX_SEEN_CONNS) {
        let seen = seen_conns.get(&c.id);
        let raw_proc = c
            .process
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| seen.and_then(|s| s.resolved_process.as_deref()));
        let parsed_owned;
        let app_name: Option<&str> = if let Some(s) = seen
            && s.resolved_process.as_deref() == raw_proc
        {
            s.meta.app_name.as_deref()
        } else {
            parsed_owned = parse_app_identity(raw_proc).0;
            parsed_owned.as_deref()
        };
        let matches = match &snap.target {
            TrafficAppTarget::App(name) => app_name == Some(name.as_str()),
            TrafficAppTarget::System => app_name.is_none(),
            TrafficAppTarget::Other => false,
        };
        if !matches {
            continue;
        }
        let direct = c
            .chains
            .first()
            .is_none_or(|leaf| singbox_manager::clash_api::is_direct_leaf(leaf));
        live_count += 1;
        if direct {
            live_direct_count += 1;
        } else {
            live_proxy_count += 1;
        }
        let (up_bps, down_bps) = if rates_stale {
            (0, 0)
        } else {
            seen.map_or((0, 0), |s| (s.up_bps, s.down_bps))
        };
        candidates.push((c, direct, up_bps, down_bps, raw_proc));
    }

    let cmp_cand = |a: &LiveCandidate<'_>, b: &LiveCandidate<'_>| {
        b.2.saturating_add(b.3)
            .cmp(&a.2.saturating_add(a.3))
            .then_with(|| {
                b.0.upload
                    .saturating_add(b.0.download)
                    .cmp(&a.0.upload.saturating_add(a.0.download))
            })
            .then_with(|| a.0.id.cmp(&b.0.id))
    };
    if candidates.len() > MAX_DETAIL_LIVE_CONNS {
        candidates.select_nth_unstable_by(MAX_DETAIL_LIVE_CONNS - 1, cmp_cand);
        candidates.truncate(MAX_DETAIL_LIVE_CONNS);
    }
    candidates.sort_by(cmp_cand);

    let active_connections = candidates
        .into_iter()
        .map(|(c, direct, up_bps, down_bps, raw_proc)| {
            let host_clean = c.host.trim();
            let host = if !host_clean.is_empty() && host_clean != "-" {
                host_clean.to_owned()
            } else {
                let ip_clean = c.destination_ip.trim();
                if !ip_clean.is_empty() && ip_clean != "-" {
                    ip_clean.to_owned()
                } else {
                    String::new()
                }
            };
            TrafficAppLiveConnection {
                id: c.id.clone(),
                host,
                destination_ip: c.destination_ip.clone(),
                destination_port: c.destination_port.clone(),
                network: c.network.to_ascii_lowercase(),
                process: raw_proc.map(ToOwned::to_owned),
                rule: c.rule.clone(),
                rule_payload: c.rule_payload.clone(),
                chains: c.chains.clone(),
                direct,
                upload: c.upload,
                download: c.download,
                up_bps,
                down_bps,
                start: c.start.clone(),
            }
        })
        .collect();

    snap.live_count = live_count;
    snap.live_proxy_count = live_proxy_count;
    snap.live_direct_count = live_direct_count;
    if live_count == 0 || rates_stale {
        snap.live_up_bps = 0;
        snap.live_down_bps = 0;
    }
    snap.active_connections = active_connections;
}

#[cfg(test)]
fn build_app_detail(
    ledger: &PersistedTrafficLedger,
    live_counts: &HashMap<Option<String>, (usize, usize)>,
    live_history: &VecDeque<LiveSpeedSample>,
    today: NaiveDate,
    target: TrafficAppTarget,
    range: TrafficRange,
) -> TrafficAppDetailSnapshot {
    let past = build_past_detail_aggregate(ledger, 1, today, &target, range);
    let mut snap = finalize_app_detail(ledger, &past, 1);
    attach_live_summary(&mut snap, live_counts, live_history, None);
    snap
}

fn sanitize_bounded(input: &str, max_chars: usize) -> String {
    let trimmed = input.trim();
    let mut out = String::with_capacity(trimmed.len().min(max_chars));
    for ch in trimmed.chars().filter(|c| !c.is_control()).take(max_chars) {
        out.push(ch);
    }
    let end = out.trim_end().len();
    out.truncate(end);
    let start = out.len() - out.trim_start().len();
    if start > 0 {
        out.drain(..start);
    }
    out
}

fn normalize_host(host: &str) -> Option<String> {
    let candidate = host.trim().trim_end_matches('.').trim();
    if candidate.is_empty() || candidate == "-" {
        return None;
    }
    let unwrapped = candidate
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(candidate);
    let mut out = String::with_capacity(unwrapped.len().min(MAX_HOST_CHARS));
    for ch in unwrapped
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_HOST_CHARS)
    {
        out.push(ch.to_ascii_lowercase());
    }
    let end = out.trim_end().len();
    out.truncate(end);
    let start = out.len() - out.trim_start().len();
    if start > 0 {
        out.drain(..start);
    }
    (!out.is_empty() && out != "-").then_some(out)
}

fn normalize_outbound(leaf: &str) -> Option<String> {
    let clean = sanitize_label(leaf);
    (!clean.is_empty()).then_some(clean)
}

fn normalize_rule(rule: &str, rule_payload: &str) -> Option<String> {
    let r = rule.trim();
    let p = rule_payload.trim();
    if r.is_empty() && p.is_empty() {
        return None;
    }
    let mut out = String::with_capacity((r.len() + p.len() + 1).min(MAX_RULE_CHARS));
    let mut count = 0usize;
    let push_clean = |out: &mut String, count: &mut usize, src: &str| {
        for ch in src.chars().filter(|c| !c.is_control()) {
            if *count >= MAX_RULE_CHARS {
                break;
            }
            out.push(ch);
            *count += 1;
        }
    };
    push_clean(&mut out, &mut count, r);
    if !r.is_empty() && !p.is_empty() && count < MAX_RULE_CHARS {
        out.push(' ');
        count += 1;
    }
    push_clean(&mut out, &mut count, p);
    let end = out.trim_end().len();
    out.truncate(end);
    (!out.is_empty()).then_some(out)
}

fn extract_process_label(raw: Option<&str>) -> Option<String> {
    let text = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let base = text
        .rsplit(['/', '\\'])
        .find(|s| !s.trim().is_empty())
        .unwrap_or(text)
        .trim();
    let base = if base.len() > 4 && base[base.len() - 4..].eq_ignore_ascii_case(".exe") {
        &base[..base.len() - 4]
    } else {
        base
    };
    let clean = sanitize_label(base);
    (!clean.is_empty()).then_some(clean)
}

/// Parses a raw `processPath` into `(Option<app_name>, Option<macos_bundle_path>)`.
/// Requires `<Name>.app/Contents/...` to classify a macOS bundle (Invariant T6).
pub(crate) fn parse_app_identity(raw: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };

    if text.starts_with('/') {
        let mut iter = text.split('/').peekable();
        let mut offset = 0usize;
        while let Some(seg) = iter.next() {
            let seg_end = offset + seg.len();
            if seg.len() > 4
                && seg[seg.len() - 4..].eq_ignore_ascii_case(".app")
                && iter
                    .peek()
                    .is_some_and(|next| next.eq_ignore_ascii_case("Contents"))
            {
                let name = sanitize_label(&seg[..seg.len() - 4]);
                let bundle = &text[..seg_end];
                if !name.is_empty() && !bundle.contains('\0') {
                    return (Some(name), Some(bundle.to_owned()));
                }
            }
            offset = seg_end + 1;
        }
    }

    (extract_process_label(Some(text)), None)
}

fn sanitize_label(input: &str) -> String {
    sanitize_bounded(input, MAX_APP_NAME_CHARS)
}

fn sample_from_connections(snap: &ConnectionsSnapshot) -> TrafficConnectionsSample {
    let connections = snap
        .connections
        .iter()
        .map(|c| {
            let is_tcp = if c.network.eq_ignore_ascii_case("tcp") {
                Some(true)
            } else if c.network.eq_ignore_ascii_case("udp") {
                Some(false)
            } else {
                None
            };
            let host_clean = c.host.trim();
            let host = if !host_clean.is_empty() && host_clean != "-" {
                host_clean.to_owned()
            } else {
                c.destination_ip.trim().to_owned()
            };
            let leaf = c.chains.first().map(String::as_str);
            let direct = leaf.is_none_or(singbox_manager::clash_api::is_direct_leaf);
            let outbound = leaf.filter(|s| !s.is_empty()).map(ToOwned::to_owned);
            singbox_manager::TrafficConnSample {
                id: c.id.clone(),
                source_ip: c.source_ip.clone(),
                source_port: c.source_port.parse::<u16>().unwrap_or(0),
                host,
                is_tcp,
                process: c.process.clone(),
                direct,
                outbound,
                rule: c.rule.clone(),
                rule_payload: c.rule_payload.clone(),
                upload: c.upload,
                download: c.download,
            }
        })
        .collect();
    TrafficConnectionsSample {
        download_total: snap.download_total,
        upload_total: snap.upload_total,
        connections,
    }
}

impl Orchestrator {
    pub fn spawn_traffic_monitor(&self) -> JoinHandle<()> {
        let app = self.clone();
        let mut tel_rx = self.subscribe_telemetry();
        tokio::spawn(async move {
            let mut ticker = interval(POLL_INTERVAL);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut traffic_seen = true;
            let mut last_target: Option<SessionId> = None;

            loop {
                tokio::select! {
                    evt = tel_rx.recv() => {
                        match evt {
                            Ok(TelemetryEvent::Traffic { up, down, .. }) if up > 0 || down > 0 => {
                                traffic_seen = true;
                            }
                            Ok(_) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                traffic_seen = true;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = ticker.tick() => {
                        let Some((session_id, client)) = app.active_traffic_target().await else {
                            last_target = None;
                            traffic_seen = false;
                            let _guard = app.traffic.op_mu.lock().await;
                            if app.traffic.mark_idle() {
                                let _ = app.traffic.flush_locked(false).await;
                            }
                            continue;
                        };
                        let changed = last_target.as_ref() != Some(&session_id);
                        // Also run one trailing decay poll when live state is still non-zero/open (T10).
                        if changed
                            || traffic_seen
                            || app.traffic.needs_initial_sample()
                            || app.traffic.has_live_activity()
                        {
                            traffic_seen = false;
                            last_target = Some(session_id.clone());
                            let _guard = app.traffic.op_mu.lock().await;
                            app.sample_locked(&session_id, &client, true, POLL_TIMEOUT).await;
                            if app.traffic.should_flush() {
                                let _ = app.traffic.flush_locked(false).await;
                            }
                        } else if app.traffic.should_flush() {
                            let _guard = app.traffic.op_mu.lock().await;
                            let _ = app.traffic.flush_locked(false).await;
                        }
                    }
                }
            }
        })
    }

    async fn active_traffic_target(&self) -> Option<(SessionId, ClashApiClient)> {
        let data = self.data.read().await;
        self.traffic_target_for(&data)
    }

    fn traffic_target_for(
        &self,
        data: &crate::OrchestratorData,
    ) -> Option<(SessionId, ClashApiClient)> {
        let client = data.proxy_client().ok()?;
        let id = match (&data.snapshot.tun, &data.snapshot.kernel) {
            (
                TunState::Active {
                    pid,
                    interface_name,
                    ..
                },
                _,
            ) => verified_tun_session(*pid, interface_name).unwrap_or_else(|| {
                self.traffic.ephemeral_session_id(EphemeralKey::Tun {
                    controller_id: client.controller_id().to_owned(),
                    pid: *pid,
                    interface_name: interface_name.clone(),
                })
            }),
            (
                _,
                KernelState::Running {
                    pid, started_at, ..
                },
            ) if *pid > 0 => {
                SessionId::Verified(format!("kernel:{pid}:{}", started_at.timestamp_millis()))
            }
            (_, KernelState::Running { started_at, .. }) => {
                self.traffic.ephemeral_session_id(EphemeralKey::Kernel {
                    controller_id: client.controller_id().to_owned(),
                    started_at_ms: started_at.timestamp_millis(),
                })
            }
            _ => return None,
        };
        Some((id, client))
    }

    // Keep this read guard through the commit so a controller cannot detach between
    // the post-fetch identity check and the mutation or response.
    async fn verify_traffic_target(
        &self,
        expected: Option<(&SessionId, &ClashApiClient)>,
    ) -> RouteResult<tokio::sync::RwLockReadGuard<'_, crate::OrchestratorData>> {
        let data = self.data.read().await;
        let current = self.traffic_target_for(&data);
        if current.as_ref().map(|(s, c)| (s, c.controller_id()))
            != expected.map(|(s, c)| (s, c.controller_id()))
        {
            return Err(stale_traffic());
        }
        Ok(data)
    }

    #[cfg(target_os = "macos")]
    async fn active_core_pid(&self) -> Option<u32> {
        let data = self.data.read().await;
        match (&data.snapshot.tun, &data.snapshot.kernel) {
            (TunState::Active { pid, .. }, _) => *pid,
            (_, KernelState::Running { pid, .. }) => Some(*pid),
            _ => None,
        }
    }

    /// Enriches missing `process` fields on `get_connections` (used by Activity -> Connections).
    pub(crate) async fn enrich_connections_processes(
        &self,
        snap: &mut ConnectionsSnapshot,
        write_back: bool,
    ) -> bool {
        self.enrich_slice(&mut snap.connections, write_back, None)
            .await
    }

    async fn enrich_slice<T: ProcessSlot>(
        &self,
        items: &mut [T],
        write_back: bool,
        session: Option<&SessionId>,
    ) -> bool {
        if !self.traffic.fill_cached(items, session) {
            return false;
        }
        #[cfg(target_os = "macos")]
        {
            let Some((mru_pids, cached_paths)) = self.traffic.acquire_proc_scan_slot() else {
                return false;
            };
            let indexed_targets: Vec<(usize, bool, std::net::IpAddr, u16)> = items
                .iter()
                .take(MAX_SEEN_CONNS)
                .enumerate()
                .filter(|(_, c)| c.process().is_none())
                .filter_map(|(idx, c)| {
                    let port = c.source_port_u16();
                    (port > 0).then_some(())?;
                    Some((
                        idx,
                        c.is_tcp_proto()?,
                        macos_proc::parse_ip(c.source_ip())?,
                        port,
                    ))
                })
                .collect();
            if indexed_targets.is_empty() {
                return false;
            }
            let ignore_pid = self.active_core_pid().await;
            let raw_targets: Vec<(bool, std::net::IpAddr, u16)> = indexed_targets
                .iter()
                .map(|&(_, tcp, ip, port)| (tcp, ip, port))
                .collect();
            // Run socket lookup AND PID start-time/path syscalls together inside `spawn_blocking`
            // so `self.traffic.inner` is never held across kernel syscalls.
            let scan_out = tokio::task::spawn_blocking(move || {
                let owners = macos_proc::lookup_socket_owners(&raw_targets, ignore_pid, &mru_pids);
                let mut pid_paths: HashMap<u32, String> = HashMap::new();
                let mut cache_updates: Vec<ResolvedPidEntry> = Vec::new();
                for &(tcp, ip, port) in &raw_targets {
                    if let Some(pid) = owners.resolve(tcp, ip, port)
                        && !pid_paths.contains_key(&pid)
                    {
                        let start = macos_proc::process_start_time(pid);
                        let path = if let Some((sec, usec)) = start
                            && let Some((c_sec, c_usec, cached)) = cached_paths.get(&pid)
                            && *c_sec == sec
                            && *c_usec == usec
                        {
                            cached.clone()
                        } else {
                            macos_proc::pid_path(pid)
                        };
                        cache_updates.push((pid, start, path.clone()));
                        pid_paths.insert(pid, path);
                    }
                }
                (owners, pid_paths, cache_updates)
            })
            .await
            .ok();
            if let Some((owners, pid_paths, cache_updates)) = scan_out {
                self.traffic.commit_resolved_pids(&cache_updates);
                for (idx, is_tcp, ip, port) in indexed_targets {
                    if let Some(pid) = owners.resolve(is_tcp, ip, port)
                        && let Some(path) = pid_paths.get(&pid)
                        && !path.is_empty()
                    {
                        *items[idx].process_mut() = Some(path.clone());
                    }
                }
                if write_back {
                    self.traffic.write_back_processes(items, session);
                }
            }
            true
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = write_back;
            false
        }
    }

    async fn sample_locked(
        &self,
        session_id: &SessionId,
        client: &singbox_manager::ClashApiClient,
        enrich: bool,
        req_timeout: Duration,
    ) {
        if let Ok(Ok(mut snap)) = timeout(req_timeout, client.get_traffic_connections()).await {
            let probed = if enrich {
                self.enrich_slice(&mut snap.connections, false, Some(session_id))
                    .await
            } else {
                self.traffic
                    .fill_cached(&mut snap.connections, Some(session_id));
                false
            };
            if let Ok(_owner) = self.verify_traffic_target(Some((session_id, client))).await {
                let _ = self.traffic.ingest(session_id, &snap, probed);
            }
        }
    }

    /// Fast teardown hook for profile switch / stop paths: skips OS socket scanning,
    /// caps HTTP wait at 250ms, and flushes asynchronously outside `op_lock`.
    pub(crate) async fn capture_final_traffic_fast(&self) {
        let Some((session_id, client)) = self.active_traffic_target().await else {
            return;
        };
        if let Ok(_guard) = timeout(FAST_CAPTURE_TIMEOUT, self.traffic.op_mu.lock()).await {
            self.sample_locked(&session_id, &client, false, FAST_CAPTURE_TIMEOUT)
                .await;
        }
        let app = self.clone();
        tokio::spawn(async move {
            let _guard = app.traffic.op_mu.lock().await;
            let _ = app.traffic.flush_locked(false).await;
        });
    }

    /// Bounded synchronous flush on application exit (runs outside `op_lock`).
    pub(crate) async fn flush_traffic_on_exit(&self) {
        let _ = timeout(EXIT_FLUSH_TIMEOUT, async {
            let _guard = self.traffic.op_mu.lock().await;
            if let Some((session_id, client)) = self.active_traffic_target().await {
                self.sample_locked(&session_id, &client, false, FAST_CAPTURE_TIMEOUT)
                    .await;
            }
            let _ = self.traffic.flush_locked(false).await;
        })
        .await;
    }

    pub async fn get_traffic_stats(&self, range: TrafficRange) -> TrafficStatsSnapshot {
        if self.traffic.needs_initial_sample()
            && let Some((session_id, client)) = self.active_traffic_target().await
        {
            let _guard = self.traffic.op_mu.lock().await;
            if self.traffic.needs_initial_sample() {
                self.sample_locked(&session_id, &client, true, POLL_TIMEOUT)
                    .await;
            }
        }
        self.traffic.snapshot(range)
    }

    pub async fn get_traffic_app_detail(
        &self,
        target: TrafficAppTarget,
        range: TrafficRange,
        refresh: bool,
        include_connections: bool,
        controller_id: Option<&str>,
    ) -> RouteResult<TrafficAppDetailSnapshot> {
        let started_at = Instant::now();
        let need_live_fetch = include_connections && !matches!(target, TrafficAppTarget::Other);
        let need_refresh = refresh || self.traffic.needs_initial_sample();
        let active_target = self.active_traffic_target().await;
        let expected = active_target.as_ref().map(|(s, c)| (s, c));
        if expected.map(|(_, client)| client.controller_id()) != controller_id {
            return Err(stale_traffic());
        }

        let mut live_snap: Option<ConnectionsSnapshot> = None;

        if need_live_fetch && let Some((session_id, client)) = expected {
            // Single HTTP fetch for live view (+ optional coalesced refresh) instead of 2x /connections.
            let mut snap = timeout(POLL_TIMEOUT, client.get_connections())
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or_else(unavailable_traffic)?;
            let probed = self
                .enrich_slice(&mut snap.connections, false, Some(session_id))
                .await;
            let _guard = self.traffic.op_mu.lock().await;
            let _owner = self.verify_traffic_target(expected).await?;
            if need_refresh
                && (self.traffic.needs_initial_sample()
                    || !self.traffic.sampled_since(started_at, REFRESH_COOLDOWN))
            {
                let projected = sample_from_connections(&snap);
                self.traffic.ingest(session_id, &projected, probed)?;
            }
            #[cfg(target_os = "macos")]
            if probed {
                self.traffic
                    .write_back_processes(&mut snap.connections, Some(session_id));
            }
            live_snap = Some(snap);
        } else if need_refresh && let Some((session_id, client)) = expected {
            let _guard = self.traffic.op_mu.lock().await;
            if self.traffic.needs_initial_sample()
                || !self.traffic.sampled_since(started_at, REFRESH_COOLDOWN)
            {
                self.sample_locked(session_id, client, true, POLL_TIMEOUT)
                    .await;
            }
        }

        let _owner = self.verify_traffic_target(expected).await?;
        let mut detail = self.traffic.app_detail(
            target,
            range,
            expected.map(|(session, _)| session),
            live_snap.as_ref().map(|s| s.connections.as_slice()),
        );
        detail.controller_id = controller_id.map(str::to_owned);
        Ok(detail)
    }

    pub fn traffic_bundle_paths(&self, apps: &[String]) -> HashMap<String, String> {
        self.traffic.bundle_paths_for(apps)
    }

    pub async fn reset_traffic_stats(
        &self,
        range: TrafficRange,
    ) -> RouteResult<TrafficStatsSnapshot> {
        let _guard = self.traffic.op_mu.lock().await;
        if let Some((session_id, client)) = self.active_traffic_target().await {
            // Unlike best-effort teardown, a reset requires an accepted fresh baseline.
            let mut snap = timeout(POLL_TIMEOUT, client.get_traffic_connections())
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or_else(unavailable_traffic)?;
            let _owner = self
                .verify_traffic_target(Some((&session_id, &client)))
                .await?;
            self.traffic
                .fill_cached(&mut snap.connections, Some(&session_id));
            self.traffic.ingest(&session_id, &snap, false)?;
            return self.traffic.reset_locked(range, Some(&snap)).await;
        }
        let data = self.verify_traffic_target(None).await?;
        if data.active_kernel.is_some()
            || matches!(data.snapshot.kernel, KernelState::Running { .. })
            || matches!(
                data.snapshot.tun,
                TunState::Active { .. } | TunState::Installing
            )
        {
            return Err(unavailable_traffic());
        }
        self.traffic.reset_locked(range, None).await
    }
}

fn verified_tun_session(pid: Option<u32>, interface_name: &str) -> Option<SessionId> {
    let pid = pid.filter(|p| *p > 0)?;
    #[cfg(target_os = "macos")]
    {
        let (sec, usec) = macos_proc::process_start_time(pid)?;
        Some(SessionId::Verified(format!(
            "tun:{pid}:{sec}:{usec}:{interface_name}"
        )))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pid, interface_name);
        None
    }
}

/// Zero-fork in-process macOS socket-to-PID resolver with MRU PID fast path and early exit.
#[cfg(target_os = "macos")]
mod macos_proc {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    const PROC_PIDLISTFDS: i32 = 1;
    const PROC_PIDFDSOCKETINFO: i32 = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const INI_IPV4: u8 = 1;
    const INI_IPV6: u8 = 2;
    const TSI_S_LISTEN: i32 = 1;

    const CTL_KERN: i32 = 1;
    const KERN_PROC: i32 = 14;
    const KERN_PROC_PID: i32 = 1;
    const SIZEOF_KINFO_PROC: usize = 648;
    const OFF_KP_START_SEC: usize = 0;
    const OFF_KP_START_USEC: usize = 8;

    const SIZEOF_SOCKET_FDINFO: usize = 792;
    const OFF_SOI_KIND: usize = 256;
    const OFF_IN_FPORT: usize = 264;
    const OFF_IN_LPORT: usize = 268;
    const OFF_IN_VFLAG: usize = 288;
    const OFF_IN_LADDR_V6: usize = 312;
    const OFF_IN_LADDR_V4: usize = 324;
    const OFF_TCP_STATE: usize = 344;
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    const MAX_PIDS: usize = 4096;
    const MAX_FDS_PER_PID: usize = 2048;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ProcFdInfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    unsafe extern "C" {
        fn proc_listallpids(buffer: *mut c_void, buffersize: i32) -> i32;
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
        fn proc_pidfdinfo(
            pid: i32,
            fd: i32,
            flavor: i32,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
        fn sysctl(
            name: *const i32,
            namelen: u32,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *const c_void,
            newlen: usize,
        ) -> i32;
    }

    pub(super) struct SocketOwners {
        exact: HashMap<(bool, IpAddr, u16), u32>,
        /// Unambiguous UDP wildcard binds (`0.0.0.0:port` / `[::]:port`); `None` = shared by multiple PIDs.
        udp_wildcard: HashMap<(bool, u16), Option<u32>>,
    }

    impl SocketOwners {
        pub(super) fn resolve(&self, is_tcp: bool, ip: IpAddr, source_port: u16) -> Option<u32> {
            if let Some(pid) = self.exact.get(&(is_tcp, ip, source_port)) {
                return Some(*pid);
            }
            if !is_tcp {
                return self
                    .udp_wildcard
                    .get(&(ip.is_ipv6(), source_port))
                    .copied()
                    .flatten();
            }
            None
        }
    }

    /// Scans `mru_pids` first and exits immediately when all exact targets match (~30-100x faster
    /// in steady state). Falls back to scanning remaining PIDs only for unresolved targets.
    pub(super) fn lookup_socket_owners(
        targets: &[(bool, IpAddr, u16)],
        ignore_pid: Option<u32>,
        mru_pids: &[u32],
    ) -> SocketOwners {
        let mut exact = HashMap::new();
        let mut udp_wildcard: HashMap<(bool, u16), Option<u32>> = HashMap::new();
        if targets.is_empty() {
            return SocketOwners {
                exact,
                udp_wildcard,
            };
        }

        let target_set: HashSet<(bool, IpAddr, u16)> = targets.iter().copied().collect();
        let mut remaining_exact = target_set.len();
        let need_tcp = targets.iter().any(|(tcp, _, _)| *tcp);
        let need_udp = targets.iter().any(|(tcp, _, _)| !*tcp);
        let target_udp_ports: HashSet<u16> = targets
            .iter()
            .filter(|(tcp, _, _)| !*tcp)
            .map(|(_, _, p)| *p)
            .collect();

        let mut fds = vec![ProcFdInfo::default(); MAX_FDS_PER_PID];
        let mut si = [0u8; SIZEOF_SOCKET_FDINFO];
        let fds_bytes = (fds.len() * std::mem::size_of::<ProcFdInfo>()) as i32;

        let mut scan_pid = |pid: u32,
                            exact: &mut HashMap<(bool, IpAddr, u16), u32>,
                            udp_wildcard: &mut HashMap<(bool, u16), Option<u32>>,
                            remaining_exact: &mut usize| {
            let Ok(pid_i32) = i32::try_from(pid) else {
                return;
            };
            if pid_i32 <= 0 || ignore_pid == Some(pid) {
                return;
            }
            // SAFETY: `fds` is a valid writable `ProcFdInfo` array of `fds_bytes` bytes.
            let nbytes = unsafe {
                proc_pidinfo(
                    pid_i32,
                    PROC_PIDLISTFDS,
                    0,
                    fds.as_mut_ptr().cast::<c_void>(),
                    fds_bytes,
                )
            };
            if nbytes <= 0 {
                return;
            }
            let nfds = ((nbytes as usize) / std::mem::size_of::<ProcFdInfo>()).min(fds.len());
            for fd in &fds[..nfds] {
                if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                    continue;
                }
                // SAFETY: `si` is a valid writable buffer of `SIZEOF_SOCKET_FDINFO` bytes.
                let r = unsafe {
                    proc_pidfdinfo(
                        pid_i32,
                        fd.proc_fd,
                        PROC_PIDFDSOCKETINFO,
                        si.as_mut_ptr().cast::<c_void>(),
                        SIZEOF_SOCKET_FDINFO as i32,
                    )
                };
                if r as usize != SIZEOF_SOCKET_FDINFO {
                    continue;
                }
                let is_tcp = match read_i32(&si, OFF_SOI_KIND) {
                    SOCKINFO_TCP if need_tcp => true,
                    SOCKINFO_IN if need_udp => false,
                    _ => continue,
                };
                let fport = u16::from_be(read_i32(&si, OFF_IN_FPORT) as u16);
                let lport = u16::from_be(read_i32(&si, OFF_IN_LPORT) as u16);
                if lport == 0 {
                    continue;
                }
                if is_tcp && (fport == 0 || read_i32(&si, OFF_TCP_STATE) == TSI_S_LISTEN) {
                    continue;
                }
                let vflag = si[OFF_IN_VFLAG];
                let ip = if vflag & INI_IPV4 != 0 {
                    let b: [u8; 4] = si[OFF_IN_LADDR_V4..OFF_IN_LADDR_V4 + 4]
                        .try_into()
                        .unwrap();
                    IpAddr::V4(Ipv4Addr::from(b))
                } else if vflag & INI_IPV6 != 0 {
                    let b: [u8; 16] = si[OFF_IN_LADDR_V6..OFF_IN_LADDR_V6 + 16]
                        .try_into()
                        .unwrap();
                    unmap_v6(Ipv6Addr::from(b))
                } else {
                    continue;
                };
                if !is_tcp && ip.is_unspecified() {
                    if !target_udp_ports.contains(&lport) {
                        continue;
                    }
                    let mut record_wildcard = |v6: bool| {
                        udp_wildcard
                            .entry((v6, lport))
                            .and_modify(|slot| {
                                if *slot != Some(pid) {
                                    *slot = None;
                                }
                            })
                            .or_insert(Some(pid));
                    };
                    if vflag & INI_IPV4 != 0 {
                        record_wildcard(false);
                    }
                    if vflag & INI_IPV6 != 0 {
                        record_wildcard(true);
                    }
                } else {
                    let key = (is_tcp, ip, lport);
                    if target_set.contains(&key) && exact.insert(key, pid).is_none() {
                        *remaining_exact = remaining_exact.saturating_sub(1);
                    }
                }
            }
        };

        // Phase 1: MRU networking PIDs (fast path).
        // Once `remaining_exact == 0`, every target (TCP and UDP) already has an exact match.
        let mut checked = HashSet::with_capacity(mru_pids.len());
        for &pid in mru_pids {
            if checked.insert(pid) {
                scan_pid(pid, &mut exact, &mut udp_wildcard, &mut remaining_exact);
                if remaining_exact == 0 {
                    return SocketOwners {
                        exact,
                        udp_wildcard,
                    };
                }
            }
        }

        // Phase 2: Cold scan of remaining PIDs only when targets are still unresolved.
        let mut pids = vec![0i32; MAX_PIDS];
        // SAFETY: `pids` is a valid writable buffer of `MAX_PIDS` `pid_t` values.
        let pid_count = unsafe {
            proc_listallpids(
                pids.as_mut_ptr().cast::<c_void>(),
                (pids.len() * std::mem::size_of::<i32>()) as i32,
            )
        };
        if pid_count > 0 {
            for &pid_i32 in pids.iter().take((pid_count as usize).min(pids.len())) {
                if pid_i32 <= 0 {
                    continue;
                }
                let pid = pid_i32 as u32;
                if checked.contains(&pid) {
                    continue;
                }
                scan_pid(pid, &mut exact, &mut udp_wildcard, &mut remaining_exact);
                if remaining_exact == 0 {
                    break;
                }
            }
        }
        SocketOwners {
            exact,
            udp_wildcard,
        }
    }

    /// Reads `kinfo_proc.kp_proc.p_starttime` via `sysctl(KERN_PROC_PID)` so root-owned
    /// LaunchDaemon TUN processes are verified without privileges (unlike `PROC_PIDTBSDINFO`).
    pub(super) fn process_start_time(pid: u32) -> Option<(u64, u64)> {
        let pid_i32 = i32::try_from(pid).ok()?;
        let mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid_i32];
        let mut buf = [0u8; SIZEOF_KINFO_PROC];
        let mut len = buf.len();
        // SAFETY: `mib` has 4 elements and `buf` is a writable `SIZEOF_KINFO_PROC`-byte buffer.
        let r = unsafe {
            sysctl(
                mib.as_ptr(),
                mib.len() as u32,
                buf.as_mut_ptr().cast::<c_void>(),
                &mut len,
                std::ptr::null(),
                0,
            )
        };
        if r != 0 || len < SIZEOF_KINFO_PROC {
            return None;
        }
        let sec = i64::from_ne_bytes(
            buf[OFF_KP_START_SEC..OFF_KP_START_SEC + 8]
                .try_into()
                .ok()?,
        );
        let usec = i32::from_ne_bytes(
            buf[OFF_KP_START_USEC..OFF_KP_START_USEC + 4]
                .try_into()
                .ok()?,
        );
        if sec <= 0 || usec < 0 {
            return None;
        }
        Some((sec as u64, usec as u64))
    }

    pub(super) fn pid_path(pid: u32) -> String {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return String::new();
        };
        let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
        // SAFETY: `buf` is a valid writable allocation of `PROC_PIDPATHINFO_MAXSIZE` bytes.
        let len = unsafe {
            proc_pidpath(
                pid_i32,
                buf.as_mut_ptr().cast::<c_void>(),
                PROC_PIDPATHINFO_MAXSIZE as u32,
            )
        };
        if len > 0 {
            let n = (len as usize).min(buf.len());
            String::from_utf8_lossy(&buf[..n])
                .trim_end_matches('\0')
                .trim()
                .to_owned()
        } else {
            String::new()
        }
    }

    fn read_i32(buf: &[u8], off: usize) -> i32 {
        i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
    }

    pub(super) fn parse_ip(raw: &str) -> Option<IpAddr> {
        let s = raw.trim().split('%').next()?;
        match s.parse::<IpAddr>().ok()? {
            IpAddr::V6(v6) => Some(unmap_v6(v6)),
            v4 => Some(v4),
        }
    }

    fn unmap_v6(v6: Ipv6Addr) -> IpAddr {
        v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_conn(
        id: &str,
        process: Option<&str>,
        direct: bool,
        upload: u64,
        download: u64,
    ) -> TrafficConnSample {
        TrafficConnSample {
            id: id.into(),
            source_ip: "127.0.0.1".into(),
            source_port: 54321,
            host: String::new(),
            is_tcp: Some(true),
            process: process.map(ToOwned::to_owned),
            direct,
            outbound: Some(if direct { "direct" } else { "Proxy-US" }.into()),
            rule: String::new(),
            rule_payload: String::new(),
            upload,
            download,
        }
    }

    fn fresh_inner() -> TrackerInner {
        TrackerInner {
            ledger: PersistedTrafficLedger {
                version: SCHEMA_VERSION,
                ..Default::default()
            },
            session: TrafficTotals::default(),
            recent_owners: VecDeque::new(),
            seen_conns: HashMap::new(),
            overflow_baselines: HashMap::new(),
            live_counts: HashMap::new(),
            live_history: VecDeque::new(),
            last_ingest_at: None,
            seen_gen: 0,
            active_session: None,
            ephemeral_session: None,
            last_compacted_day: None,
            version: 1,
            past_version: 1,
            cache: None,
            detail_cache: None,
            past_detail_cache: None,
            dirty: false,
            last_flush: Instant::now(),
            last_sample: None,
            #[cfg(target_os = "macos")]
            proc_cache: ProcLookupCache::default(),
        }
    }

    fn ingest_test(
        inner: &mut TrackerInner,
        session_id: &SessionId,
        snap: &TrafficConnectionsSample,
        probed_fallback: bool,
        today: NaiveDate,
        local_hour: u8,
        now: DateTime<Utc>,
    ) -> bool {
        ingest_at(
            inner,
            session_id,
            snap,
            probed_fallback,
            IngestClock {
                today,
                local_hour,
                now,
                mono_now: None,
            },
        )
        .unwrap_or(false)
    }

    #[test]
    fn doctor_owners_expire_and_never_cross_sessions() {
        let mut inner = fresh_inner();
        let now = Utc::now();
        let day = now.date_naive();
        let first = SessionId::Verified("kernel:1:1".into());
        let next = SessionId::Verified("kernel:1:2".into());
        let mut snap = TrafficConnectionsSample {
            upload_total: 0,
            download_total: 0,
            connections: vec![make_conn("a", Some("/usr/bin/client"), false, 0, 0)],
        };
        for _ in 0..2 {
            ingest_test(&mut inner, &first, &snap, true, day, 12, now);
        }
        assert_eq!(inner.recent_owners.len(), 1);
        assert_eq!(inner.recent_owners[0].2, "client");
        snap.connections.clear();
        ingest_test(&mut inner, &next, &snap, true, day, 12, now);
        assert!(inner.recent_owners.is_empty());
        snap.connections.push(make_conn("b", Some("other"), false, 0, 0));
        ingest_test(&mut inner, &next, &snap, true, day, 12, now);
        assert_eq!(inner.recent_owners.len(), 1);
        let later = now + chrono::Duration::seconds(301);
        ingest_test(&mut inner, &next, &snap, true, day, 12, later);
        assert!(inner.recent_owners.is_empty());
    }

    #[test]
    fn t6_bundle_requires_contents_dir_and_never_collides_with_sentinels() {
        let chrome_helper = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/130/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)";
        assert_eq!(
            parse_app_identity(Some(chrome_helper)),
            (
                Some("Google Chrome".into()),
                Some("/Applications/Google Chrome.app".into())
            )
        );
        assert_eq!(
            parse_app_identity(Some("/Users/alice/my.app/target/release/server")),
            (Some("server".into()), None)
        );
        assert_eq!(
            parse_app_identity(Some(r"C:\Program Files\Discord\Discord.exe")),
            (Some("Discord".into()), None)
        );
        assert_eq!(parse_app_identity(None), (None, None));

        let mut inner = fresh_inner();
        let d = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let snap = TrafficConnectionsSample {
            upload_total: 300,
            download_total: 0,
            connections: vec![
                make_conn("c1", Some("/usr/local/bin/__unknown__"), false, 100, 0),
                make_conn("c2", None, false, 200, 0),
            ],
        };
        ingest_test(
            &mut inner,
            &SessionId::Verified("kernel:1:1".into()),
            &snap,
            false,
            d,
            12,
            Utc::now(),
        );
        let view = build_snapshot(&inner.ledger, &inner.session, d, TrafficRange::Today);
        assert!(
            view.apps
                .iter()
                .any(|a| a.kind == TrafficAppKind::App("__unknown__".into()) && a.upload == 100)
        );
        assert!(
            view.apps
                .iter()
                .any(|a| a.kind == TrafficAppKind::Unknown && a.upload == 200)
        );
    }

    #[test]
    fn t1_t3_conservation_under_lagging_totals_and_midnight_rollover() {
        let mut inner = fresh_inner();
        let d1 = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let d2 = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
        let sid = SessionId::Verified("kernel:7:100".into());

        // Tick 1: upload_total lags at 0 while c1 already reports 100 bytes.
        let s1 = TrafficConnectionsSample {
            upload_total: 0,
            download_total: 0,
            connections: vec![make_conn("c1", Some("/Applications/Safari.app/Contents/MacOS/Safari"), false, 100, 0)],
        };
        assert!(ingest_test(&mut inner, &sid, &s1, false, d1, 10, Utc::now()));
        let v1 = build_snapshot(&inner.ledger, &inner.session, d1, TrafficRange::Today);
        assert_eq!(v1.today.upload, 100);
        assert_eq!(v1.lifetime.upload, 100);

        // Tick 2: upload_total catches up to 100 -> 0 extra delta (no double-count!).
        let s2 = TrafficConnectionsSample {
            upload_total: 100,
            download_total: 0,
            connections: vec![make_conn("c1", Some("/Applications/Safari.app/Contents/MacOS/Safari"), false, 100, 0)],
        };
        assert!(!ingest_test(&mut inner, &sid, &s2, false, d1, 10, Utc::now()));
        assert_eq!(inner.ledger.lifetime.upload, 100);

        // Tick 3: unattributed 50 bytes arrive on day 1 (`upload_total` jumps to 150, c1 stays 100).
        let s3 = TrafficConnectionsSample {
            upload_total: 150,
            download_total: 0,
            connections: vec![make_conn("c1", Some("/Applications/Safari.app/Contents/MacOS/Safari"), false, 100, 0)],
        };
        assert!(ingest_test(&mut inner, &sid, &s3, false, d1, 11, Utc::now()));
        assert_eq!(inner.ledger.lifetime.upload, 150);

        // Tick 4: midnight rolls over to day 2; c1 sends 20 bytes while upload_total still lags at 150.
        // Day 2 total must still cover Day 2 app bytes (20 <= 20), and catch-up to 170 adds 0.
        let s4 = TrafficConnectionsSample {
            upload_total: 150,
            download_total: 0,
            connections: vec![make_conn("c1", Some("/Applications/Safari.app/Contents/MacOS/Safari"), false, 120, 0)],
        };
        assert!(ingest_test(&mut inner, &sid, &s4, false, d2, 0, Utc::now()));
        let v2 = build_snapshot(&inner.ledger, &inner.session, d2, TrafficRange::Today);
        assert_eq!(v2.today.upload, 20);
        let s5 = TrafficConnectionsSample {
            upload_total: 170,
            download_total: 0,
            connections: vec![make_conn("c1", Some("/Applications/Safari.app/Contents/MacOS/Safari"), false, 120, 0)],
        };
        assert!(!ingest_test(&mut inner, &sid, &s5, false, d2, 0, Utc::now()));
        assert_eq!(inner.ledger.lifetime.upload, 170);
    }

    #[test]
    #[ignore = "synthetic performance samples for scripts/benchmark-traffic.py"]
    fn benchmark_traffic() {
        let sid = SessionId::Verified("kernel:7:100".into());
        let start = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        let mut sample = TrafficConnectionsSample {
            upload_total: 20_000,
            download_total: 40_000,
            connections: (0..20_000)
                .map(|i| make_conn(&format!("f{i}"), Some("/usr/bin/curl"), i % 2 == 0, 1, 2))
                .collect(),
        };
        let mut inner = fresh_inner();
        let mut ingest_us = Vec::new();
        let mut detail_us = Vec::new();
        let mut bytes = 0;
        // Seed 30 days, warm up, then measure steady-state deltas on the final day.
        for step in 1..=55 {
            let day = start + chrono::Duration::days(step.min(30) - 1);
            let now =
                day.and_hms_opt(12, 0, 0).unwrap().and_utc() + chrono::Duration::seconds(step * 3);
            let timer = Instant::now();
            assert!(ingest_test(&mut inner, &sid, &sample, true, day, 12, now));
            let elapsed = timer.elapsed();
            if step > 30 {
                let timer = Instant::now();
                let detail = build_app_detail(
                    &inner.ledger,
                    &inner.live_counts,
                    &inner.live_history,
                    day,
                    TrafficAppTarget::App("curl".into()),
                    TrafficRange::Last30d,
                );
                let payload = serde_json::to_vec(&detail).unwrap();
                let detail_elapsed = timer.elapsed();
                assert_eq!(detail.upload, sample.upload_total);
                assert_eq!(detail.download, sample.download_total);
                assert_eq!(detail.live_count, 20_000);
                if step > 35 {
                    ingest_us.push(elapsed.as_micros());
                    detail_us.push(detail_elapsed.as_micros());
                    bytes = payload.len();
                }
            }
            for conn in &mut sample.connections {
                conn.upload += 1;
                conn.download += 2;
            }
            sample.upload_total += 20_000;
            sample.download_total += 40_000;
        }
        let results = serde_json::json!({
            "ingest_us": ingest_us, "detail_json_us": detail_us, "payload_bytes": bytes
        });
        println!("TRAFFIC_BENCH {results}");
    }

    #[test]
    fn t9_connection_outside_scan_window_is_not_counted_twice() {
        // Counterexample to conservation: with more than MAX_SEEN_CONNS live
        // connections, one that leaves the scanned prefix for a single sample
        // was evicted and its cumulative bytes were attributed again on return.
        let mut inner = fresh_inner();
        let day = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
        let sid = SessionId::Verified("kernel:7:100".into());
        let fillers: Vec<_> = (0..MAX_SEEN_CONNS)
            .map(|i| make_conn(&format!("f{i}"), None, false, 0, 0))
            .collect();
        let tracked = make_conn("a", Some("/usr/bin/curl"), false, 100, 0);
        let sample = |front: bool| {
            let mut connections = fillers.clone();
            if front {
                connections.insert(0, tracked.clone());
            } else {
                connections.push(tracked.clone());
            }
            TrafficConnectionsSample { upload_total: 100, download_total: 0, connections }
        };
        assert!(ingest_test(&mut inner, &sid, &sample(true), true, day, 12, Utc::now()));
        ingest_test(&mut inner, &sid, &sample(false), true, day, 12, Utc::now());
        ingest_test(&mut inner, &sid, &sample(true), true, day, 12, Utc::now());
        assert_eq!(inner.ledger.lifetime.upload, 100);
        let view = build_snapshot(&inner.ledger, &inner.session, day, TrafficRange::Today);
        let attributed: u64 = view.apps.iter().map(|a| a.upload).sum();
        assert_eq!(attributed, 100);
    }

    #[test]
    fn t1_t4_same_session_drops_stale_snapshots_and_ephemeral_never_collides() {
        let mut inner = fresh_inner();
        let d = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let sid = SessionId::Verified("tun:42:1000:0:utun4".into());

        let s1 = TrafficConnectionsSample {
            upload_total: 10_000,
            download_total: 20_000,
            connections: vec![make_conn(
                "c1",
                Some("/Applications/Safari.app/Contents/MacOS/Safari"),
                false,
                10_000,
                20_000,
            )],
        };
        assert!(ingest_test(&mut inner, &sid, &s1, false, d, 12, Utc::now()));

        let stale = TrafficConnectionsSample {
            upload_total: 9_000,
            download_total: 19_000,
            connections: vec![],
        };
        assert!(!ingest_test(&mut inner, &sid, &stale, false, d, 12, Utc::now()));
        assert_eq!(
            inner.ledger.lifetime,
            TrafficTotals {
                upload: 10_000,
                download: 20_000
            }
        );

        inner.active_session = None;
        let eph = SessionId::Ephemeral(99);
        let s2 = TrafficConnectionsSample {
            upload_total: 500,
            download_total: 600,
            connections: vec![],
        };
        assert!(ingest_test(&mut inner, &eph, &s2, false, d, 12, Utc::now()));
        assert_eq!(
            inner.ledger.lifetime,
            TrafficTotals {
                upload: 10_500,
                download: 20_600
            }
        );
    }

    #[test]
    fn t5_a_date_that_moves_back_keeps_the_recorded_day() {
        let day = |d| NaiveDate::from_ymd_opt(2026, 12, d).unwrap();
        let bucket = |upload| Arc::new(StoredDailyBucket { upload, ..Default::default() });
        let mut ledger = PersistedTrafficLedger::default();
        ledger.daily.insert("2026-12-23".into(), bucket(5));
        ledger.daily.insert("2026-12-24".into(), bucket(7));
        compact_ledger(&mut ledger, day(23));
        assert_eq!(ledger.lifetime.upload, 5);
        // Resetting the clock to its factory date must not expire everything.
        assert!(!compact_ledger(&mut ledger, NaiveDate::from_ymd_opt(2001, 1, 1).unwrap()));
        compact_ledger(&mut ledger, day(24));
        assert_eq!(ledger.daily["2026-12-24"].upload, 7);
        assert_eq!(ledger.lifetime.upload, 12);
    }

    #[test]
    fn t5_future_clock_skew_and_non_canonical_keys_dropped_without_evicting_valid_days() {
        let mut ledger = PersistedTrafficLedger {
            version: SCHEMA_VERSION,
            ..Default::default()
        };
        let today = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        for offset in 0..MAX_DAILY_RETENTION {
            let key = fmt_day(today, offset as i64);
            ledger.daily.insert(
                key,
                Arc::new(StoredDailyBucket {
                    upload: 10,
                    download: 20,
                    apps: StoredAppGroup::default(),
                    unattributed_hourly: BTreeMap::new(),
                }),
            );
        }
        for bad in ["2099-01-01", "20-1-1", "2026-1-5"] {
            ledger.daily.insert(
                bad.into(),
                Arc::new(StoredDailyBucket {
                    upload: 999,
                    download: 999,
                    apps: StoredAppGroup::default(),
                    unattributed_hourly: BTreeMap::new(),
                }),
            );
        }
        ledger.monthly.insert(
            "2099-01".into(),
            TrafficTotals {
                upload: 999,
                download: 999,
            },
        );

        assert!(compact_ledger(&mut ledger, today));
        assert!(!ledger.daily.contains_key("2099-01-01"));
        assert!(!ledger.daily.contains_key("20-1-1"));
        assert!(!ledger.daily.contains_key("2026-1-5"));
        assert!(ledger.monthly.is_empty());
        assert_eq!(ledger.daily.len(), MAX_DAILY_RETENTION);
        assert!(ledger.daily.contains_key("2026-12-18"));
        assert_eq!(
            ledger.lifetime,
            TrafficTotals {
                upload: (MAX_DAILY_RETENTION as u64) * 10,
                download: (MAX_DAILY_RETENTION as u64) * 20,
            }
        );
    }

    #[test]
    fn retention_strictly_purges_records_older_than_30_days() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let expired_day = (today - chrono::Duration::days(MAX_DAILY_RETENTION as i64))
            .format("%Y-%m-%d")
            .to_string();
        let oldest_kept = (today - chrono::Duration::days((MAX_DAILY_RETENTION as i64) - 1))
            .format("%Y-%m-%d")
            .to_string();

        let mut ledger = PersistedTrafficLedger {
            version: SCHEMA_VERSION,
            first_recorded_at: Some(format!("{expired_day}T08:00:00Z")),
            lifetime: TrafficTotals {
                upload: 500,
                download: 700,
            },
            ..Default::default()
        };
        ledger.monthly.insert(
            "2025-01".into(),
            TrafficTotals {
                upload: 9999,
                download: 9999,
            },
        );
        let mut old_apps = StoredAppGroup::default();
        let old_meta = AppDeltaMeta {
            bundle_path: None,
            local_hour: 9,
            is_tcp: Some(true),
            direct: false,
            count_conn: true,
            host: Some("old.example.com"),
            outbound: Some("Proxy-US"),
            rule: Some("Match"),
            process_label: Some("OldApp"),
        };
        old_apps.add_delta(Some("OldApp"), 400, 500, &old_meta, true);
        ledger.daily.insert(
            expired_day.clone(),
            Arc::new(StoredDailyBucket {
                upload: 400,
                download: 500,
                apps: old_apps,
                unattributed_hourly: BTreeMap::new(),
            }),
        );
        let mut kept_apps = StoredAppGroup::default();
        let kept_meta = AppDeltaMeta {
            bundle_path: Some("/Applications/Safari.app"),
            local_hour: 10,
            is_tcp: Some(true),
            direct: false,
            count_conn: true,
            host: Some("apple.com"),
            outbound: Some("Proxy-US"),
            rule: Some("Match"),
            process_label: Some("Safari"),
        };
        kept_apps.add_delta(Some("Safari"), 100, 200, &kept_meta, true);
        ledger.daily.insert(
            oldest_kept.clone(),
            Arc::new(StoredDailyBucket {
                upload: 100,
                download: 200,
                apps: kept_apps,
                unattributed_hourly: BTreeMap::new(),
            }),
        );

        assert!(compact_ledger(&mut ledger, today));
        assert!(!ledger.daily.contains_key(&expired_day));
        assert!(ledger.daily.contains_key(&oldest_kept));
        assert!(ledger.monthly.is_empty());
        assert_eq!(
            ledger.lifetime,
            TrafficTotals {
                upload: 100,
                download: 200
            }
        );
        assert_eq!(
            ledger.daily[&oldest_kept]
                .apps
                .named
                .get("Safari")
                .and_then(|s| s.bundle_path.as_deref()),
            Some("/Applications/Safari.app")
        );
        assert_eq!(ledger.first_recorded_at.as_deref(), Some(oldest_kept.as_str()));

        let snap = build_snapshot(&ledger, &TrafficTotals::default(), today, TrafficRange::All);
        assert_eq!(
            snap.lifetime,
            TrafficTotals {
                upload: 100,
                download: 200
            }
        );
        assert!(snap.monthly.is_empty());
        assert_eq!(snap.apps.len(), 1);
        assert_eq!(snap.apps[0].kind, TrafficAppKind::App("Safari".into()));

        // Verify 3-day and 14-day boundaries: day -2/-13 included, day -3/-14 excluded.
        // Note `oldest_kept` (day -29) already contributes (100, 200) to `last_30d`.
        let d2 = fmt_day(today, 2);
        let d3 = fmt_day(today, 3);
        let d13 = fmt_day(today, 13);
        let d14 = fmt_day(today, 14);
        for (day, up, down) in [(d2, 10, 20), (d3, 15, 25), (d13, 30, 40), (d14, 70, 80)] {
            ledger.daily.insert(
                day,
                Arc::new(StoredDailyBucket {
                    upload: up,
                    download: down,
                    apps: StoredAppGroup::default(),
                    unattributed_hourly: BTreeMap::new(),
                }),
            );
        }
        let snap3 = build_snapshot(&ledger, &TrafficTotals::default(), today, TrafficRange::Last3d);
        assert_eq!(snap3.last_3d, TrafficTotals { upload: 10, download: 20 });
        assert_eq!(snap3.last_7d, TrafficTotals { upload: 25, download: 45 });
        let snap14 = build_snapshot(&ledger, &TrafficTotals::default(), today, TrafficRange::Last14d);
        assert_eq!(snap14.last_14d, TrafficTotals { upload: 55, download: 85 });
        assert_eq!(snap14.last_30d, TrafficTotals { upload: 225, download: 365 });
    }

    #[tokio::test]
    async fn t2_reset_commits_disk_first_preserves_memory_on_io_failure_and_syncs_headroom() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("traffic-stats.json");
        let tracker = TrafficTracker::open(path.clone(), true);
        let sid = SessionId::Verified("kernel:9:100".into());
        let snap = TrafficConnectionsSample {
            upload_total: 1000,
            download_total: 1500,
            connections: vec![make_conn(
                "c1",
                Some("/Applications/Safari.app/Contents/MacOS/Safari"),
                false,
                500,
                1500,
            )],
        };
        tracker.ingest(&sid, &snap, false).unwrap();
        {
            let _g = tracker.op_mu.lock().await;
            tracker.flush_locked(true).await.unwrap();
        }

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        {
            let _g = tracker.op_mu.lock().await;
            assert!(
                tracker
                    .reset_locked(TrafficRange::Today, Some(&snap))
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            tracker.snapshot(TrafficRange::All).lifetime,
            TrafficTotals {
                upload: 1000,
                download: 1500
            }
        );

        std::fs::remove_dir(&path).unwrap();
        {
            let _g = tracker.op_mu.lock().await;
            let cleared = tracker
                .reset_locked(TrafficRange::Today, Some(&snap))
                .await
                .unwrap();
            assert_eq!(cleared.lifetime, TrafficTotals::default());
        }
        assert!(!tracker.ingest(&sid, &snap, false).unwrap());
        // Even if c1 reports +50 bytes while upload_total stays at 1000, post-reset total must be 50 (T3).
        let after = TrafficConnectionsSample {
            upload_total: 1000,
            download_total: 1500,
            connections: vec![make_conn(
                "c1",
                Some("/Applications/Safari.app/Contents/MacOS/Safari"),
                false,
                550,
                1500,
            )],
        };
        assert!(tracker.ingest(&sid, &after, false).unwrap());
        assert_eq!(tracker.snapshot(TrafficRange::Today).today.upload, 50);
    }

    #[tokio::test]
    async fn review_reset_captures_connections_beyond_the_scan_window() {
        let sid = SessionId::Verified("kernel:fixture".into());
        let sample = |uploaded: u64, front: bool| {
            let mut connections = (0..MAX_SEEN_CONNS)
                .map(|i| make_conn(&format!("f{i}"), None, false, 0, 0))
                .collect::<Vec<_>>();
            let conn = make_conn("target", Some("/usr/bin/demo"), false, uploaded, 0);
            connections.insert(if front { 0 } else { MAX_SEEN_CONNS }, conn);
            TrafficConnectionsSample {
                upload_total: uploaded,
                download_total: 0,
                connections,
            }
        };
        for (previously_tracked, restart) in [(true, false), (false, false), (true, true)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("traffic-stats.json");
            let tracker = TrafficTracker::open(path.clone(), true);
            tracker
                .ingest(&sid, &sample(100, previously_tracked), false)
                .unwrap();
            let baseline = sample(150, false);
            tracker.ingest(&sid, &baseline, false).unwrap();
            tracker
                .reset_locked(TrafficRange::Today, Some(&baseline))
                .await
                .unwrap();
            let tracker = if restart {
                drop(tracker);
                let reopened = TrafficTracker::open(path.clone(), true);
                // The first sample of a verified, resumed session is still over the limit.
                assert!(!reopened.ingest(&sid, &baseline, false).unwrap());
                reopened
            } else {
                tracker
            };
            for (uploaded, expected) in [(150, 0), (160, 10)] {
                tracker
                    .ingest(&sid, &sample(uploaded, true), false)
                    .unwrap();
                tracker.flush_locked(false).await.unwrap();
                let reopened = TrafficTracker::open(path.clone(), true);
                for view in [&tracker, &reopened] {
                    assert_demo_traffic(view, expected);
                }
            }
        }
    }

    fn assert_demo_traffic(tracker: &TrafficTracker, expected: u64) {
        let stats = tracker.snapshot(TrafficRange::Today);
        assert_eq!(stats.today.upload, expected);
        assert_eq!(stats.lifetime.upload, expected);
        assert_eq!(stats.apps.iter().map(|a| a.upload).sum::<u64>(), expected);
        assert_eq!(
            stats
                .apps
                .iter()
                .find(|a| a.kind == TrafficAppKind::App("demo".into()))
                .map_or(0, |a| a.upload),
            expected
        );
    }

    #[tokio::test]
    async fn review_rollover_persists_retention_without_new_bytes() {
        let today = Local::now().date_naive();
        let expired = fmt_day(today, 30);
        let sid = SessionId::Verified("kernel:fixture".into());
        let sample = TrafficConnectionsSample {
            upload_total: 123,
            download_total: 0,
            connections: vec![make_conn("target", Some("/usr/bin/demo"), false, 123, 0)],
        };
        for trigger in ["sample", "idle", "exit"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("traffic-stats.json");
            let tracker = TrafficTracker::open(path.clone(), true);
            {
                let mut inner = tracker.inner.lock().unwrap();
                ingest_test(
                    &mut inner,
                    &sid,
                    &sample,
                    false,
                    today - chrono::Duration::days(30),
                    12,
                    Utc::now(),
                );
                inner.roll_day(today - chrono::Duration::days(1));
                vault::save_json_atomic(&path, &inner.ledger).unwrap();
                inner.dirty = false;
            }
            assert!(std::fs::read_to_string(&path).unwrap().contains("demo"));
            assert!(tracker.should_flush());
            match trigger {
                "sample" => assert!(!tracker.ingest(&sid, &sample, false).unwrap()),
                "idle" => {
                    assert!(tracker.mark_idle());
                    let saved = dir.path().join("saved");
                    std::fs::rename(&path, &saved).unwrap();
                    std::fs::create_dir(&path).unwrap();
                    assert!(tracker.flush_locked(false).await.is_err());
                    std::fs::remove_dir(&path).unwrap();
                    std::fs::rename(saved, &path).unwrap();
                    assert!(tracker.mark_idle(), "failed flush must remain retryable");
                }
                "exit" => {} // No tick between midnight and the exit flush.
                _ => unreachable!(),
            }
            tracker.flush_locked(false).await.unwrap();
            let on_disk: PersistedTrafficLedger = vault::load_json_or_default(&path).unwrap();
            assert!(!on_disk.daily.contains_key(&expired));
            assert!(!std::fs::read_to_string(path).unwrap().contains("demo"));
            assert_eq!(on_disk.lifetime.upload, 0);
        }
    }

    async fn attach_fixture_controller(
        app: &Orchestrator,
        listener: Option<&tokio::net::TcpListener>,
    ) {
        let mut data = app.data.write().await;
        data.snapshot.tun = TunState::Active {
            pid: None,
            interface_name: "fixture".into(),
            provider: "test".into(),
            stack: "mixed".into(),
            mixed_port: Some(7890),
            profile_id: None,
        };
        data.snapshot.tun_issue = None;
        data.exit.tun_client = listener
            .map(|l| ClashApiClient::new(&l.local_addr().unwrap().to_string(), "fixture").unwrap());
        app.publish_locked(&mut data);
    }

    async fn reply_to_traffic(
        listener: &tokio::net::TcpListener,
        replace: Option<&Orchestrator>,
        body: &str,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut socket, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0; 1024];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        if let Some(app) = replace {
            // Same port, PID and interface, different controller.
            attach_fixture_controller(app, Some(listener)).await;
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    }

    #[tokio::test]
    async fn review_reset_refuses_unavailable_active_controller() {
        let dir = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        attach_fixture_controller(&app, None).await;
        let err = app
            .reset_traffic_stats(TrafficRange::Today)
            .await
            .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("traffic_unavailable"));
    }

    #[tokio::test]
    async fn review_reset_requires_fresh_accepted_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        attach_fixture_controller(&app, Some(&listener)).await;
        let (sid, _) = app.active_traffic_target().await.unwrap();
        let sample = |up| TrafficConnectionsSample {
            upload_total: up,
            download_total: 0,
            connections: vec![make_conn("demo", Some("/usr/bin/demo"), false, up, 0)],
        };
        app.traffic.ingest(&sid, &sample(100), false).unwrap();
        app.traffic.flush_locked(false).await.unwrap();
        let reset = || app.reset_traffic_stats(TrafficRange::Today);
        // Keep the HTTP socket open but never reply. A stale counter must also fail.
        let (result, _socket) =
            tokio::join!(reset(), timeout(Duration::from_secs(3), listener.accept()));
        assert_eq!(
            result.unwrap_err().code.as_deref(),
            Some("traffic_unavailable")
        );
        let (result, ()) = tokio::join!(
            reset(),
            reply_to_traffic(&listener, None, r#"{"uploadTotal":90}"#)
        );
        assert_eq!(result.unwrap_err().code.as_deref(), Some("traffic_stale"));
        assert_demo_traffic(&app.traffic, 100);
        assert_demo_traffic(&TrafficTracker::open(app.traffic.path.clone(), false), 100);
        let body = r#"{"uploadTotal":150,"downloadTotal":0,"connections":[{"id":"demo","upload":150,"metadata":{"processPath":"/usr/bin/demo"}}]}"#;
        let (result, ()) = tokio::join!(reset(), reply_to_traffic(&listener, None, body));
        assert_eq!(result.unwrap().lifetime.upload, 0);
        for (up, expected) in [(150, 0), (160, 10)] {
            app.traffic.ingest(&sid, &sample(up), false).unwrap();
            app.traffic.flush_locked(false).await.unwrap();
            assert_demo_traffic(&app.traffic, expected);
            assert_demo_traffic(
                &TrafficTracker::open(app.traffic.path.clone(), false),
                expected,
            );
        }
        let (result, ()) = tokio::join!(reset(), reply_to_traffic(&listener, Some(&app), body));
        assert_eq!(result.unwrap_err().code.as_deref(), Some("traffic_stale"));
        assert_demo_traffic(&app.traffic, 10);
    }

    #[tokio::test]
    async fn review_detail_rejects_detached_controller_and_distinguishes_empty_from_failed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        attach_fixture_controller(&app, Some(&listener)).await;
        let (_, a) = app.active_traffic_target().await.unwrap();
        let detail = |id| {
            app.get_traffic_app_detail(
                TrafficAppTarget::System,
                TrafficRange::Today,
                true,
                true,
                Some(id),
            )
        };
        let body = r#"{"uploadTotal":42,"connections":[{"id":"old","upload":42,"metadata":{"host":"old.example"}}]}"#;
        let (result, ()) = tokio::join!(
            detail(a.controller_id()),
            reply_to_traffic(&listener, Some(&app), body)
        );
        assert_eq!(result.unwrap_err().code.as_deref(), Some("traffic_stale"));
        assert!(app.traffic.needs_initial_sample());
        assert_eq!(app.traffic.snapshot(TrafficRange::Today).today.upload, 0);
        let (_, b) = app.active_traffic_target().await.unwrap();
        let (result, ()) = tokio::join!(
            detail(b.controller_id()),
            reply_to_traffic(&listener, None, "bad json")
        );
        assert_eq!(
            result.unwrap_err().code.as_deref(),
            Some("traffic_unavailable")
        );
        let empty = r#"{"uploadTotal":0,"downloadTotal":0,"connections":[]}"#;
        let (result, ()) = tokio::join!(
            detail(b.controller_id()),
            reply_to_traffic(&listener, None, empty)
        );
        let detail = result.unwrap();
        assert_eq!(detail.controller_id.as_deref(), Some(b.controller_id()));
        assert!(detail.active_connections.is_empty());
    }

    #[test]
    fn corrupt_json_is_quarantined_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("traffic-stats.json");
        std::fs::write(&path, b"{not-valid-json").unwrap();

        let tracker = TrafficTracker::open(path.clone(), true);
        assert_eq!(
            tracker.snapshot(TrafficRange::All).lifetime,
            TrafficTotals::default()
        );
        let quarantined: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("traffic-stats.corrupt."))
            .collect();
        assert_eq!(quarantined.len(), 1);
    }

    #[test]
    fn ephemeral_session_stays_stable_within_run_and_rotates_after_idle() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = TrafficTracker::open(dir.path().join("traffic-stats.json"), true);
        let key = EphemeralKey::Tun {
            controller_id: "fixture".into(),
            pid: None,
            interface_name: "utun9".into(),
        };
        let sid1 = tracker.ephemeral_session_id(key.clone());
        let sid2 = tracker.ephemeral_session_id(key.clone());
        assert_eq!(sid1, sid2);

        let s1 = TrafficConnectionsSample {
            upload_total: 1_000,
            download_total: 2_000,
            connections: vec![],
        };
        let s2 = TrafficConnectionsSample {
            upload_total: 1_500,
            download_total: 2_500,
            connections: vec![],
        };
        assert!(tracker.ingest(&sid1, &s1, false).unwrap());
        assert!(tracker.ingest(&sid2, &s2, false).unwrap());
        assert_eq!(
            tracker.snapshot(TrafficRange::All).lifetime,
            TrafficTotals {
                upload: 1_500,
                download: 2_500,
            }
        );

        tracker.mark_idle();
        let sid3 = tracker.ephemeral_session_id(key);
        assert_ne!(sid1, sid3);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn libproc_resolves_current_and_root_process_start_time_and_path() {
        let pid = std::process::id();
        assert!(macos_proc::process_start_time(pid).is_some());
        assert!(macos_proc::process_start_time(1).is_some());
        assert!(!macos_proc::pid_path(pid).is_empty());
    }

    #[test]
    fn app_detail_aggregates_breakdowns_hourly_trend_system_and_live_connections() {
        let mut inner = fresh_inner();
        let d1 = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let d2 = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
        let sid = SessionId::Verified("kernel:11:100".into());

        let mut c1 = make_conn(
            "c1",
            Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            false,
            1_000,
            4_000,
        );
        c1.host = "API.Anthropic.com.".into();
        c1.outbound = Some("🇯🇵 Tokyo-01".into());
        c1.rule = "domain_suffix=anthropic.com => route(AI)".into();

        let mut c2 = make_conn(
            "c2",
            Some("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)"),
            true,
            500,
            1_500,
        );
        c2.host = "192.168.1.1".into();
        c2.is_tcp = Some(false);
        c2.outbound = Some("direct".into());
        c2.rule = "ip_is_private=true => route(direct)".into();

        let mut c_sys = make_conn("c3", None, false, 300, 700);
        c_sys.host = "telemetry.example.com".into();
        c_sys.outbound = Some("🇯🇵 Tokyo-01".into());

        let snap1 = TrafficConnectionsSample {
            // Extra 200 up / 300 down unattributed bytes on day 1.
            upload_total: 2_000,
            download_total: 6_500,
            connections: vec![c1.clone(), c2.clone(), c_sys.clone()],
        };
        let t1 = Utc::now();
        let t2 = t1 + chrono::Duration::seconds(2);
        assert!(ingest_test(&mut inner, &sid, &snap1, true, d1, 9, t1));

        // Day 2: Chrome gets +2_000 down on c1 at hour 15, 2s after t1 -> 1_000 B/s live download.
        // Because midnight rolled over, T11 resets `seen.counted`, so Day 2 registers 1 active connection.
        c1.download = 6_000;
        let snap2 = TrafficConnectionsSample {
            upload_total: 2_000,
            download_total: 8_500,
            connections: vec![c1.clone()],
        };
        assert!(ingest_test(&mut inner, &sid, &snap2, true, d2, 15, t2));

        let mut detail = build_app_detail(
            &inner.ledger,
            &inner.live_counts,
            &inner.live_history,
            d2,
            TrafficAppTarget::App("Google Chrome".into()),
            TrafficRange::Last7d,
        );
        assert_eq!(detail.live_up_bps, 0);
        assert_eq!(detail.live_down_bps, 1_000);
        assert_eq!(detail.live_count, 1);
        assert_eq!(detail.live_proxy_count, 1);
        assert_eq!(detail.live_direct_count, 0);
        assert_eq!(detail.live_series.len(), 2);
        assert_eq!(detail.live_series[1].down_bps, 1_000);
        assert!(detail.active_connections.is_empty());

        // On-demand live connection attachment resolves target rows + per-conn rate from seen_conns.
        let live_records = vec![
            core_model::ConnectionRecord {
                id: "c1".into(),
                host: "api.anthropic.com".into(),
                source_ip: "127.0.0.1".into(),
                source_port: "54321".into(),
                destination_ip: "160.79.104.10".into(),
                destination_port: "443".into(),
                network: "TCP".into(),
                process: Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into()),
                rule: "domain_suffix=anthropic.com => route(AI)".into(),
                rule_payload: String::new(),
                chains: vec!["🇯🇵 Tokyo-01".into(), "AI".into()],
                upload: 1_000,
                download: 6_000,
                start: "2026-12-19T07:00:00Z".into(),
            },
            core_model::ConnectionRecord {
                id: "c_other".into(),
                host: "other.example.com".into(),
                source_ip: "127.0.0.1".into(),
                source_port: "54322".into(),
                destination_ip: "93.184.216.34".into(),
                destination_port: "443".into(),
                network: "TCP".into(),
                process: None,
                rule: String::new(),
                rule_payload: String::new(),
                chains: vec!["direct".into()],
                upload: 10,
                download: 20,
                start: "2026-12-19T07:00:01Z".into(),
            },
        ];
        attach_live_connections_inner(&mut detail, &live_records, &inner.seen_conns, false);
        assert_eq!(detail.live_count, 1);
        assert_eq!(detail.active_connections.len(), 1);
        assert_eq!(detail.active_connections[0].id, "c1");
        assert_eq!(detail.active_connections[0].down_bps, 1_000);
        assert_eq!(detail.active_connections[0].chains, vec!["🇯🇵 Tokyo-01", "AI"]);
        assert_eq!(
            detail.bundle_path.as_deref(),
            Some("/Applications/Google Chrome.app")
        );
        assert_eq!(detail.upload, 1_500);
        assert_eq!(detail.download, 7_500);
        assert_eq!(detail.proxy_bytes, 7_000);
        assert_eq!(detail.direct_bytes, 2_000);
        assert_eq!(detail.tcp_bytes, 7_000);
        assert_eq!(detail.udp_bytes, 2_000);
        // Day 1: c1 + c2 (2); Day 2 after midnight rollover: c1 counted again (1) -> 3 total across Last7d.
        assert_eq!(detail.connections, 3);
        let today_detail = build_app_detail(
            &inner.ledger,
            &inner.live_counts,
            &inner.live_history,
            d2,
            TrafficAppTarget::App("Google Chrome".into()),
            TrafficRange::Today,
        );
        assert_eq!(today_detail.connections, 1);
        assert_eq!(detail.rank, Some(1));
        assert_eq!(detail.period_total_bytes, 10_500);
        assert_eq!(detail.active_days_30d, 2);
        assert_eq!(detail.today, TrafficTotals { upload: 0, download: 2_000 });
        assert_eq!(detail.last_30d, TrafficTotals { upload: 1_500, download: 7_500 });
        assert_eq!(detail.today_hourly.len(), 24);
        assert_eq!(detail.today_hourly[9], TrafficHourlyPoint { hour: 9, upload: 0, download: 0 });
        assert_eq!(detail.today_hourly[15], TrafficHourlyPoint { hour: 15, upload: 0, download: 2_000 });
        assert_eq!(detail.hosts.len(), 2);
        assert_eq!(detail.hosts[0].key, "api.anthropic.com");
        assert_eq!(detail.hosts[0].download, 6_000);
        assert_eq!(detail.hosts[0].tcp_bytes, 7_000);
        assert_eq!(detail.hosts[0].udp_bytes, 0);
        assert_eq!(detail.hosts[1].key, "192.168.1.1");
        assert_eq!(detail.hosts[1].tcp_bytes, 0);
        assert_eq!(detail.hosts[1].udp_bytes, 2_000);
        assert_eq!(detail.outbounds.len(), 2);
        assert_eq!(detail.outbounds[0].key, "🇯🇵 Tokyo-01");
        assert_eq!(detail.outbounds[0].tcp_bytes, 7_000);
        assert_eq!(detail.outbounds[1].key, "direct");
        assert_eq!(detail.outbounds[1].udp_bytes, 2_000);
        assert_eq!(detail.rules.len(), 2);
        assert_eq!(detail.processes.len(), 2);

        // Day 1's stale hourly map is pruned on compaction while today's hourly map stays intact.
        assert!(inner.ledger.daily["2026-12-18"].apps.named["Google Chrome"].hourly.is_empty());
        assert!(!inner.ledger.daily["2026-12-19"].apps.named["Google Chrome"].hourly.is_empty());

        // System target unifies unknown (300/700) + unattributed (200/300) = 500/1000.
        let sys_detail = build_app_detail(
            &inner.ledger,
            &inner.live_counts,
            &inner.live_history,
            d2,
            TrafficAppTarget::System,
            TrafficRange::Last7d,
        );
        assert_eq!(sys_detail.upload, 500);
        assert_eq!(sys_detail.download, 1_000);
        assert_eq!(sys_detail.unattributed_bytes, 500);
        assert_eq!(sys_detail.proxy_bytes, 1_000);
        assert_eq!(sys_detail.rank, Some(2));
        assert_eq!(sys_detail.hosts[0].key, "telemetry.example.com");
        assert_eq!(sys_detail.live_count, 0);
        assert!(sys_detail.active_connections.is_empty());
    }

    #[test]
    fn app_detail_caps_host_breakdowns_with_exact_overflow_conservation_and_legacy_compat() {
        let mut inner = fresh_inner();
        let d = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
        let sid = SessionId::Verified("kernel:12:100".into());

        let mut conns = Vec::new();
        let mut total_down = 0u64;
        for i in 0..(MAX_DAILY_APP_HOSTS + 10) {
            let down = ((i + 1) as u64) * 100;
            total_down += down;
            let mut c = make_conn(
                &format!("h{i}"),
                Some("/Applications/Safari.app/Contents/MacOS/Safari"),
                false,
                0,
                down,
            );
            c.host = format!("host-{i:02}.example.com");
            conns.push(c);
        }
        let snap = TrafficConnectionsSample {
            upload_total: 0,
            download_total: total_down,
            connections: conns,
        };
        assert!(ingest_test(&mut inner, &sid, &snap, true, d, 14, Utc::now()));

        let detail = build_app_detail(
            &inner.ledger,
            &inner.live_counts,
            &inner.live_history,
            d,
            TrafficAppTarget::App("Safari".into()),
            TrafficRange::Today,
        );
        assert_eq!(detail.hosts.len(), MAX_DAILY_APP_HOSTS);
        let overflow = detail.hosts_other.as_ref().expect("overflow bucket");
        assert_eq!(overflow.connections, 10);
        let sum_hosts: u64 = detail.hosts.iter().map(|h| h.download).sum::<u64>() + overflow.download;
        assert_eq!(sum_hosts, total_down);

        // Legacy v2 JSON without breakdown fields deserializes cleanly and builds detail.
        let legacy = serde_json::json!({
            "version": 2,
            "lifetime": { "upload": 100, "download": 200 },
            "daily": {
                "2026-12-19": {
                    "upload": 100,
                    "download": 200,
                    "apps": {
                        "named": {
                            "Safari": {
                                "bundle_path": "/Applications/Safari.app",
                                "upload": 100,
                                "download": 200,
                                "proxy_bytes": 250,
                                "direct_bytes": 50,
                                "connections": 4
                            }
                        }
                    }
                }
            }
        });
        let parsed: PersistedTrafficLedger = serde_json::from_value(legacy).unwrap();
        let empty_counts = HashMap::new();
        let empty_history = VecDeque::new();
        let legacy_detail = build_app_detail(
            &parsed,
            &empty_counts,
            &empty_history,
            d,
            TrafficAppTarget::App("Safari".into()),
            TrafficRange::Today,
        );
        assert_eq!(legacy_detail.upload, 100);
        assert_eq!(legacy_detail.download, 200);
        assert_eq!(legacy_detail.tcp_bytes, 0);
        assert_eq!(legacy_detail.udp_bytes, 0);
        assert!(legacy_detail.hosts.is_empty());
        assert_eq!(legacy_detail.active_days_30d, 1);
    }

    #[test]
    fn app_detail_cache_invalidates_on_mutation_and_rank_ties_match_strict_order() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = TrafficTracker::open(dir.path().join("traffic-stats.json"), true);
        let today = Local::now().date_naive();
        let sid = SessionId::Verified("kernel:99:1".into());
        let t0 = Utc::now();

        // Populate tied totals across Alpha, Beta, and System to verify
        // O(A) rank ordering: named apps ASC before special buckets ("other" < "system").
        let snap1 = TrafficConnectionsSample {
            upload_total: 0,
            download_total: 3_000,
            connections: vec![
                make_conn("a1", Some("/Applications/Beta.app/Contents/MacOS/Beta"), false, 0, 1_000),
                make_conn("a2", Some("/Applications/Alpha.app/Contents/MacOS/Alpha"), false, 0, 1_000),
                make_conn("a3", None, false, 0, 1_000),
            ],
        };
        {
            let mut inner = tracker.inner.lock().unwrap();
            assert!(ingest_test(&mut inner, &sid, &snap1, true, today, 10, t0));
        }
        let d_alpha = tracker.app_detail(
            TrafficAppTarget::App("Alpha".into()),
            TrafficRange::Today,
            Some(&sid),
            None,
        );
        let d_beta = tracker.app_detail(
            TrafficAppTarget::App("Beta".into()),
            TrafficRange::Today,
            Some(&sid),
            None,
        );
        let d_sys = tracker.app_detail(
            TrafficAppTarget::System,
            TrafficRange::Today,
            Some(&sid),
            None,
        );
        assert_eq!(d_alpha.rank, Some(1));
        assert_eq!(d_beta.rank, Some(2));
        assert_eq!(d_sys.rank, Some(3));

        // Second call hits cache with identical historical base & still reflects live counts.
        let d_sys_cached = tracker.app_detail(
            TrafficAppTarget::System,
            TrafficRange::Today,
            Some(&sid),
            None,
        );
        assert_eq!(d_sys_cached, d_sys);
        assert_eq!(d_sys_cached.live_count, 1);
        assert_eq!(d_sys_cached.live_proxy_count, 1);

        // Mutating ledger bumps version and invalidates detail_cache immediately.
        let snap2 = TrafficConnectionsSample {
            upload_total: 0,
            download_total: 6_000,
            connections: vec![
                make_conn("a1", Some("/Applications/Beta.app/Contents/MacOS/Beta"), false, 0, 4_000),
                make_conn("a2", Some("/Applications/Alpha.app/Contents/MacOS/Alpha"), false, 0, 1_000),
                make_conn("a3", None, false, 0, 1_000),
            ],
        };
        {
            let mut inner = tracker.inner.lock().unwrap();
            assert!(ingest_test(&mut inner, &sid, &snap2, true, today, 10, t0 + chrono::Duration::seconds(3)));
        }
        let d_beta_after = tracker.app_detail(
            TrafficAppTarget::App("Beta".into()),
            TrafficRange::Today,
            Some(&sid),
            None,
        );
        assert_eq!(d_beta_after.download, 4_000);
        assert_eq!(d_beta_after.rank, Some(1));
        assert_eq!(d_beta_after.live_down_bps, 1_000);
        assert!(d_beta_after.ledger_revision > d_beta.ledger_revision);
    }

    #[test]
    fn daily_app_overflow_into_other_preserves_breakdown_conservation_and_prunes_stale_hourly() {
        let mut inner = fresh_inner();
        let d1 = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let d2 = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
        let sid = SessionId::Verified("kernel:13:100".into());

        // Create MAX_DAILY_APPS + 5 apps on day 1 so the 5 smallest fold into `other`.
        let mut conns = Vec::new();
        let mut total_down = 0u64;
        for i in 0..(MAX_DAILY_APPS + 5) {
            let down = ((i + 1) as u64) * 100;
            total_down += down;
            let mut c = make_conn(
                &format!("o{i}"),
                Some(&format!("/Applications/App{i:03}.app/Contents/MacOS/App{i:03}")),
                false,
                0,
                down,
            );
            c.host = format!("app{i:03}.example.com");
            conns.push(c);
        }
        let snap1 = TrafficConnectionsSample {
            upload_total: 0,
            download_total: total_down,
            connections: conns,
        };
        assert!(ingest_test(&mut inner, &sid, &snap1, true, d1, 10, Utc::now()));

        // Expected overflow = 100 + 200 + 300 + 400 + 500 = 1500.
        let other_detail = build_app_detail(
            &inner.ledger,
            &inner.live_counts,
            &inner.live_history,
            d1,
            TrafficAppTarget::Other,
            TrafficRange::Today,
        );
        assert_eq!(other_detail.download, 1_500);
        assert_eq!(other_detail.tcp_bytes, 1_500);
        // T14: synthetic `Other` bucket must NEVER inherit an evicted app's `bundle_path`.
        assert_eq!(other_detail.bundle_path, None);
        assert_eq!(inner.ledger.daily["2026-12-18"].apps.other.bundle_path, None);
        let host_sum: u64 = other_detail.hosts.iter().map(|h| h.download).sum::<u64>()
            + other_detail.hosts_other.as_ref().map_or(0, |o| o.download);
        assert_eq!(host_sum, 1_500);
        assert_eq!(other_detail.today_hourly[10].download, 1_500);

        // Compaction on day 2 strips day 1 hourly maps (including `other`) while keeping totals.
        assert!(compact_ledger(&mut inner.ledger, d2));
        let d1_bucket = &inner.ledger.daily["2026-12-18"];
        assert!(d1_bucket.apps.other.hourly.is_empty());
        assert!(d1_bucket.apps.named.values().all(|a| a.hourly.is_empty()));
        assert_eq!(d1_bucket.apps.other.download, 1_500);
    }

    #[test]
    fn t10_t11_t14_live_decay_post_reset_counting_and_system_hourly_unattributed() {
        let mut inner = fresh_inner();
        let d = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
        let sid = SessionId::Verified("kernel:77:1".into());
        let t0 = Instant::now();
        let w0 = Utc::now();

        // Tick 1: Safari transfers 3_000 bytes + 1_000 unattributed bytes at hour 14.
        let s1 = TrafficConnectionsSample {
            upload_total: 0,
            download_total: 4_000,
            connections: vec![make_conn(
                "c1",
                Some("/Applications/Safari.app/Contents/MacOS/Safari"),
                false,
                0,
                3_000,
            )],
        };
        assert!(
            ingest_at(
                &mut inner,
                &sid,
                &s1,
                true,
                IngestClock {
                    today: d,
                    local_hour: 14,
                    now: w0,
                    mono_now: Some(t0),
                }
            )
            .unwrap()
        );

        // Tick 2 (2s later): Safari +2_000 down, +1_000 unattributed -> Safari 1_000 B/s, System 500 B/s.
        let s2 = TrafficConnectionsSample {
            upload_total: 0,
            download_total: 7_000,
            connections: vec![make_conn(
                "c1",
                Some("/Applications/Safari.app/Contents/MacOS/Safari"),
                false,
                0,
                5_000,
            )],
        };
        assert!(
            ingest_at(
                &mut inner,
                &sid,
                &s2,
                true,
                IngestClock {
                    today: d,
                    local_hour: 14,
                    now: w0 + chrono::Duration::seconds(2),
                    mono_now: Some(t0 + Duration::from_secs(2)),
                }
            )
            .unwrap()
        );

        let sys_detail = build_app_detail(
            &inner.ledger,
            &inner.live_counts,
            &inner.live_history,
            d,
            TrafficAppTarget::System,
            TrafficRange::Today,
        );
        // System today_hourly must reflect unattributed bytes too (2_000 total at hour 14).
        assert_eq!(sys_detail.today_hourly[14].download, 2_000);
        // System live_series reflects the 500 B/s unattributed burst while active.
        assert_eq!(sys_detail.live_series.last().unwrap().down_bps, 500);

        // T10: when Safari has 0 live connections, `attach_live_summary` and `attach_live_connections_inner`
        // must report 0 bps (never "0 connections · 1000 B/s").
        let mut saf = build_app_detail(
            &inner.ledger,
            &inner.live_counts,
            &inner.live_history,
            d,
            TrafficAppTarget::App("Safari".into()),
            TrafficRange::Today,
        );
        assert_eq!(saf.live_down_bps, 1_000);
        attach_live_connections_inner(&mut saf, &[], &inner.seen_conns, false);
        assert_eq!(saf.live_count, 0);
        assert_eq!(saf.live_down_bps, 0);

        // T10: stale `last_ingest_at` (> LIVE_STALE_AFTER) forces live_bps to 0 even if connections exist.
        assert_eq!(LIVE_STALE_AFTER, Duration::from_secs(7));
        let mut saf_stale = build_app_detail(
            &inner.ledger,
            &inner.live_counts,
            &inner.live_history,
            d,
            TrafficAppTarget::App("Safari".into()),
            TrafficRange::Today,
        );
        attach_live_summary(
            &mut saf_stale,
            &inner.live_counts,
            &inner.live_history,
            Some(Instant::now() - Duration::from_secs(10)),
        );
        assert_eq!(saf_stale.live_down_bps, 0);
    }
}
