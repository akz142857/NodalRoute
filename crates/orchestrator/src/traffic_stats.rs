use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, NaiveDate, Utc};
use core_model::{
    AppTrafficBucket, ConnectionsSnapshot, FailureStage, KernelState, RouteError, RouteResult,
    TrafficAppKind, TrafficChartPoint, TrafficRange, TrafficStatsSnapshot, TrafficTotals, TunState,
};
use serde::{Deserialize, Serialize};
use singbox_manager::{TelemetryEvent, TrafficConnectionsSample};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval, timeout};

use crate::{Orchestrator, vault};

const SCHEMA_VERSION: u32 = 2;
const POLL_INTERVAL: Duration = Duration::from_secs(3);
const FLUSH_INTERVAL: Duration = Duration::from_secs(30);
const POLL_TIMEOUT: Duration = Duration::from_millis(1200);
const FAST_CAPTURE_TIMEOUT: Duration = Duration::from_millis(250);
const EXIT_FLUSH_TIMEOUT: Duration = Duration::from_millis(400);

const MAX_DAILY_RETENTION: usize = 30;
const MAX_LIFETIME_APPS: usize = 200;
const MAX_DAILY_APPS: usize = 100;
const MAX_SEEN_CONNS: usize = 20_000;
const MAX_APP_NAME_CHARS: usize = 96;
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
        pid: Option<u32>,
        interface_name: String,
    },
    Kernel {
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
        direct: bool,
        count_conn: bool,
        bundle_path: Option<&str>,
    ) {
        if self.bundle_path.is_none()
            && let Some(bp) = bundle_path
        {
            self.bundle_path = Some(bp.to_owned());
        }
        self.upload = self.upload.saturating_add(upload);
        self.download = self.download.saturating_add(download);
        let bytes = upload.saturating_add(download);
        if direct {
            self.direct_bytes = self.direct_bytes.saturating_add(bytes);
        } else {
            self.proxy_bytes = self.proxy_bytes.saturating_add(bytes);
        }
        if count_conn {
            self.connections = self.connections.saturating_add(1);
        }
    }

    fn merge_from(&mut self, other: &StoredAppTotals) {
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
        bundle_path: Option<&str>,
        upload: u64,
        download: u64,
        direct: bool,
        count_conn: bool,
    ) {
        match app {
            Some(name) => self.named.entry(name.to_owned()).or_default().add_delta(
                upload,
                download,
                direct,
                count_conn,
                bundle_path,
            ),
            None => self
                .unknown
                .add_delta(upload, download, direct, count_conn, None),
        }
    }

    fn cap_named(&mut self, max_named: usize) {
        if self.named.len() <= max_named {
            return;
        }
        let mut ranked: Vec<(String, u64)> = self
            .named
            .iter()
            .map(|(k, v)| (k.clone(), v.total_bytes()))
            .collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (key, _) in ranked.into_iter().skip(max_named) {
            if let Some(removed) = self.named.remove(&key) {
                self.other.merge_from(&removed);
            }
        }
    }

    fn clear(&mut self) {
        self.named.clear();
        self.unknown = StoredAppTotals::default();
        self.other = StoredAppTotals::default();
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
    #[serde(default)]
    daily: BTreeMap<String, StoredDailyBucket>,
    #[serde(default)]
    monthly: BTreeMap<String, TrafficTotals>,
    #[serde(default)]
    lifetime_apps: StoredAppGroup,
    #[serde(default)]
    last_session: Option<SessionHighWater>,
}

impl PersistedTrafficLedger {
    fn clear_stats_keep_session(&mut self) {
        self.version = SCHEMA_VERSION;
        self.lifetime = TrafficTotals::default();
        self.first_recorded_at = None;
        self.updated_at = None;
        self.daily.clear();
        self.monthly.clear();
        self.lifetime_apps.clear();
    }
}

#[derive(Debug, Clone)]
struct SeenConnection {
    upload: u64,
    download: u64,
    counted: bool,
    resolved_process: Option<String>,
    probed: bool,
    epoch: u64,
}

struct SnapshotCache {
    version: u64,
    today: NaiveDate,
    by_range: HashMap<TrafficRange, Arc<TrafficStatsSnapshot>>,
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct ProcLookupCache {
    last_scan: Option<Instant>,
    mru_pids: VecDeque<u32>,
    /// `(start_sec, start_usec, path)` validated against process start time to prevent PID-reuse aliasing.
    paths: HashMap<u32, (u64, u64, String)>,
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

    fn resolve_path(&mut self, pid: u32) -> String {
        if let Some((sec, usec)) = macos_proc::process_start_time(pid) {
            if let Some((c_sec, c_usec, path)) = self.paths.get(&pid)
                && *c_sec == sec
                && *c_usec == usec
            {
                return path.clone();
            }
            let path = macos_proc::pid_path(pid);
            if !self.paths.contains_key(&pid) {
                while self.paths.len() >= MAX_PID_PATH_CACHE {
                    let Some(oldest) = self.path_order.pop_front() else {
                        break;
                    };
                    self.paths.remove(&oldest);
                }
                self.path_order.push_back(pid);
            }
            self.paths.insert(pid, (sec, usec, path.clone()));
            return path;
        }
        macos_proc::pid_path(pid)
    }
}

/// A short-lived TCP ownership observation for joining a core timeout to
/// the source socket that was open during that connection. Never persisted.
pub(crate) type OwnerSample = (std::net::SocketAddr, i64, String);

struct TrackerInner {
    recent_owners: VecDeque<OwnerSample>,
    ledger: PersistedTrafficLedger,
    session: TrafficTotals,
    seen_conns: HashMap<String, SeenConnection>,
    seen_gen: u64,
    active_session: Option<ActiveSession>,
    ephemeral_session: Option<(EphemeralKey, u64)>,
    last_compacted_day: Option<NaiveDate>,
    version: u64,
    cache: Option<SnapshotCache>,
    dirty: bool,
    last_flush: Instant,
    last_sample: Option<Instant>,
    #[cfg(target_os = "macos")]
    proc_cache: ProcLookupCache,
}

impl TrackerInner {
    fn bump_version(&mut self) {
        self.version = self.version.wrapping_add(1);
        self.cache = None;
    }
}

/// Serialized traffic ledger coordinator:
/// - `op_mu` strictly serializes `sample`, `flush`, and `reset` transitions (Invariants T1–T3).
/// - `inner` holds in-memory state + cached snapshots so reads never block on network or disk I/O.
pub(crate) struct TrafficTracker {
    path: PathBuf,
    op_mu: AsyncMutex<()>,
    inner: StdMutex<TrackerInner>,
}

impl TrafficTracker {
    pub(crate) fn open(path: PathBuf) -> Arc<Self> {
        let mut ledger = load_or_quarantine(&path);
        let today = Local::now().date_naive();
        let compacted = compact_ledger(&mut ledger, today);
        Arc::new(Self {
            path,
            op_mu: AsyncMutex::new(()),
            inner: StdMutex::new(TrackerInner {
                ledger,
                session: TrafficTotals::default(),
                recent_owners: VecDeque::new(),
                seen_conns: HashMap::new(),
                seen_gen: 0,
                active_session: None,
                ephemeral_session: None,
                last_compacted_day: Some(today),
                version: 1,
                cache: None,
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

    fn ingest(&self, session_id: &SessionId, snap: &TrafficConnectionsSample, probed: bool) -> bool {
        let today = Local::now().date_naive();
        let now = Utc::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_sample = Some(Instant::now());
        ingest_at(&mut inner, session_id, snap, probed, today, now)
    }

    pub(crate) fn recent_owners(&self) -> Vec<OwnerSample> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.recent_owners.iter().cloned().collect()
    }

    fn mark_idle(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.seen_conns.clear();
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

    fn should_flush(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.dirty && inner.last_flush.elapsed() >= FLUSH_INTERVAL
    }

    fn fill_cached<T: ProcessSlot>(&self, items: &mut [T]) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut needs_probe = false;
        for conn in items.iter_mut().take(MAX_SEEN_CONNS) {
            if conn.process_mut().is_some() {
                continue;
            }
            if let Some(seen) = inner.seen_conns.get(conn.conn_id()) {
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
    fn acquire_proc_scan_slot(&self) -> Option<Vec<u32>> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner
            .proc_cache
            .last_scan
            .is_some_and(|t| t.elapsed() < POLL_INTERVAL)
        {
            return None;
        }
        inner.proc_cache.last_scan = Some(Instant::now());
        Some(inner.proc_cache.mru_pids.iter().copied().collect())
    }

    #[cfg(target_os = "macos")]
    fn resolve_and_cache_pid(&self, pid: u32) -> String {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.proc_cache.record_mru(pid);
        inner.proc_cache.resolve_path(pid)
    }

    #[cfg(target_os = "macos")]
    fn write_back_processes<T: ProcessSlot>(&self, items: &mut [T]) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for conn in items.iter_mut().take(MAX_SEEN_CONNS) {
            if let Some(seen) = inner.seen_conns.get_mut(conn.conn_id()) {
                if seen.resolved_process.is_none()
                    && let Some(p) = conn.process_mut().as_ref()
                {
                    seen.resolved_process = Some(p.clone());
                }
                seen.probed = true;
            }
        }
    }

    pub(crate) fn bundle_paths_for(&self, apps: &[String]) -> HashMap<String, String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = HashMap::new();
        for app in apps {
            if let Some(path) = inner
                .ledger
                .lifetime_apps
                .named
                .get(app)
                .and_then(|v| v.bundle_path.as_ref())
            {
                out.insert(app.clone(), path.clone());
                continue;
            }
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
        let payload = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !force && !inner.dirty {
                return Ok(());
            }
            serialize_compact(&inner.ledger)?
        };
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || vault::write_bytes_atomic(&path, &payload))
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

    /// Commits zeroed ledger to disk BEFORE mutating in-memory state (Invariant T2).
    async fn reset_locked(&self, range: TrafficRange) -> RouteResult<TrafficStatsSnapshot> {
        let candidate = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut next = inner.ledger.clone();
            next.clear_stats_keep_session();
            next
        };
        let payload = serialize_compact(&candidate)?;
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || vault::write_bytes_atomic(&path, &payload))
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
        inner.dirty = false;
        inner.last_flush = Instant::now();
        inner.bump_version();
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
    today: NaiveDate,
    now: DateTime<Utc>,
) -> bool {
    let day_changed = inner.last_compacted_day != Some(today);
    let (mut active, resumed_cold) = match &inner.active_session {
        // Attached to this exact session in memory: reject out-of-order snapshots (T1).
        Some(cur) if cur.id == *session_id => {
            if snap.upload_total < cur.raw_up || snap.download_total < cur.raw_down {
                return false;
            }
            let mut next = cur.clone();
            if day_changed {
                next.sync_app_headroom();
            }
            (next, false)
        }
        // Cold attach: only a `Verified` session may resume a persisted `last_session` (T4).
        _ => match (session_id, &inner.ledger.last_session) {
            (SessionId::Verified(key), Some(hw)) if hw.key == *key => {
                if snap.upload_total < hw.upload_total || snap.download_total < hw.download_total {
                    return false;
                }
                let resumed = hw.upload_total > 0 || hw.download_total > 0;
                inner.seen_conns.clear();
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

    if day_changed {
        compact_ledger(&mut inner.ledger, today);
        inner.last_compacted_day = Some(today);
    }

    if inner
        .active_session
        .as_ref()
        .is_none_or(|s| s.id != *session_id)
    {
        inner.recent_owners.clear();
    }
    while inner
        .recent_owners
        .front()
        .is_some_and(|(_, t, _)| *t < now.timestamp() - 300)
    {
        inner.recent_owners.pop_front();
    }
    inner.seen_gen = inner.seen_gen.wrapping_add(1);
    let epoch = inner.seen_gen;
    let today_key = today.format("%Y-%m-%d").to_string();
    let mut app_up_delta_sum: u64 = 0;
    let mut app_down_delta_sum: u64 = 0;

    // In-place update avoids HashMap reallocation and String clones for live connections.
    for conn in snap.connections.iter().take(MAX_SEEN_CONNS) {
        let incoming_proc = conn.process.as_deref().filter(|s| !s.is_empty());
        let previous = inner.seen_conns.get_mut(&conn.id);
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
                if inner.recent_owners.len() >= 2048 {
                    inner.recent_owners.pop_front();
                }
                inner.recent_owners.push_back((
                    std::net::SocketAddr::new(ip, conn.source_port),
                    now.timestamp(),
                    label,
                ));
            }
        }
        if let Some(seen) = previous {
            seen.epoch = epoch;
            if let Some(p) = incoming_proc
                && seen.resolved_process.as_deref() != Some(p)
            {
                seen.resolved_process = Some(p.to_owned());
            }
            seen.probed |= probed_fallback || seen.resolved_process.is_some();

            if resumed_cold {
                seen.upload = conn.upload;
                seen.download = conn.download;
                seen.counted = true;
                continue;
            }
            let d_up = conn.upload.saturating_sub(seen.upload);
            let d_down = conn.download.saturating_sub(seen.download);
            seen.upload = conn.upload;
            seen.download = conn.download;
            if d_up > 0 || d_down > 0 {
                let count_conn = !seen.counted;
                seen.counted = true;
                app_up_delta_sum = app_up_delta_sum.saturating_add(d_up);
                app_down_delta_sum = app_down_delta_sum.saturating_add(d_down);
                let (app_name, bundle_path) = parse_app_identity(seen.resolved_process.as_deref());
                record_app_delta(
                    &mut inner.ledger,
                    &today_key,
                    app_name.as_deref(),
                    bundle_path.as_deref(),
                    d_up,
                    d_down,
                    conn.direct,
                    count_conn,
                );
            }
        } else {
            let resolved_process = incoming_proc.map(ToOwned::to_owned);
            let probed = resolved_process.is_some() || probed_fallback;
            let has_bytes = !resumed_cold && (conn.upload > 0 || conn.download > 0);
            if has_bytes {
                app_up_delta_sum = app_up_delta_sum.saturating_add(conn.upload);
                app_down_delta_sum = app_down_delta_sum.saturating_add(conn.download);
                let (app_name, bundle_path) = parse_app_identity(resolved_process.as_deref());
                record_app_delta(
                    &mut inner.ledger,
                    &today_key,
                    app_name.as_deref(),
                    bundle_path.as_deref(),
                    conn.upload,
                    conn.download,
                    conn.direct,
                    true,
                );
            }
            inner.seen_conns.insert(
                conn.id.clone(),
                SeenConnection {
                    upload: conn.upload,
                    download: conn.download,
                    counted: resumed_cold || has_bytes,
                    resolved_process,
                    probed,
                    epoch,
                },
            );
        }
    }
    // A live connection beyond the scanned prefix keeps its baseline (T9). Its
    // stored counters stay put, so the next in-window delta covers the gap once.
    for conn in snap.connections.iter().skip(MAX_SEEN_CONNS) {
        if let Some(seen) = inner.seen_conns.get_mut(&conn.id) {
            seen.epoch = epoch;
        }
    }
    inner.seen_conns.retain(|_, v| v.epoch == epoch);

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
        let day = inner.ledger.daily.entry(today_key.clone()).or_default();
        day.upload = day.upload.saturating_add(total_up_delta);
        day.download = day.download.saturating_add(total_down_delta);
    }

    if total_changed || any_app_delta {
        let now_str = now.to_rfc3339();
        if inner.ledger.first_recorded_at.is_none() {
            inner.ledger.first_recorded_at = Some(now_str.clone());
        }
        inner.ledger.updated_at = Some(now_str);
        if let Some(day) = inner.ledger.daily.get_mut(&today_key) {
            day.apps.cap_named(MAX_DAILY_APPS);
        }
        inner.ledger.lifetime_apps.cap_named(MAX_LIFETIME_APPS);
        inner.dirty = true;
        inner.bump_version();
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn record_app_delta(
    ledger: &mut PersistedTrafficLedger,
    today_key: &str,
    app: Option<&str>,
    bundle_path: Option<&str>,
    d_up: u64,
    d_down: u64,
    direct: bool,
    count_conn: bool,
) {
    let day = ledger.daily.entry(today_key.to_owned()).or_default();
    day.apps
        .add_delta(app, bundle_path, d_up, d_down, direct, count_conn);
    ledger
        .lifetime_apps
        .add_delta(app, bundle_path, d_up, d_down, direct, count_conn);
}

/// Drops invalid/non-canonical/future clock-skew keys and purges all data older than
/// `MAX_DAILY_RETENTION` (30 days) from daily, monthly, totals, and app ledgers (Invariant T5).
fn compact_ledger(ledger: &mut PersistedTrafficLedger, today: NaiveDate) -> bool {
    let mut changed = false;

    let orig_daily = ledger.daily.len();
    ledger.daily.retain(|date, _| {
        date.len() == 10
            && NaiveDate::parse_from_str(date, "%Y-%m-%d")
                .is_ok_and(|d| d <= today && d.format("%Y-%m-%d").to_string() == *date)
    });
    changed |= ledger.daily.len() != orig_daily;

    let cutoff = (today - chrono::Duration::days((MAX_DAILY_RETENTION as i64) - 1))
        .format("%Y-%m-%d")
        .to_string();
    let before_expiry = ledger.daily.len();
    ledger.daily.retain(|k, _| k.as_str() >= cutoff.as_str());
    changed |= ledger.daily.len() != before_expiry;
    while ledger.daily.len() > MAX_DAILY_RETENTION {
        ledger.daily.pop_first();
        changed = true;
    }

    // Strict 30-day cap: never persist rolled-up monthly totals beyond the daily window.
    if !ledger.monthly.is_empty() {
        ledger.monthly.clear();
        changed = true;
    }

    for bucket in ledger.daily.values_mut() {
        let before = bucket.apps.named.len();
        bucket.apps.cap_named(MAX_DAILY_APPS);
        changed |= bucket.apps.named.len() != before;
    }

    let mut totals_30d = TrafficTotals::default();
    let mut apps_30d = StoredAppGroup::default();
    for bucket in ledger.daily.values() {
        totals_30d.upload = totals_30d.upload.saturating_add(bucket.upload);
        totals_30d.download = totals_30d.download.saturating_add(bucket.download);
        for (name, stats) in &bucket.apps.named {
            apps_30d
                .named
                .entry(name.clone())
                .or_default()
                .merge_from(stats);
        }
        apps_30d.unknown.merge_from(&bucket.apps.unknown);
        apps_30d.other.merge_from(&bucket.apps.other);
    }
    apps_30d.cap_named(MAX_LIFETIME_APPS);

    if ledger.lifetime != totals_30d {
        ledger.lifetime = totals_30d;
        changed = true;
    }
    if ledger.lifetime_apps != apps_30d {
        ledger.lifetime_apps = apps_30d;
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

fn build_snapshot(
    ledger: &PersistedTrafficLedger,
    session: &TrafficTotals,
    today: NaiveDate,
    range: TrafficRange,
) -> TrafficStatsSnapshot {
    let today_str = today.format("%Y-%m-%d").to_string();
    let d3_cutoff = (today - chrono::Duration::days(2))
        .format("%Y-%m-%d")
        .to_string();
    let d7_cutoff = (today - chrono::Duration::days(6))
        .format("%Y-%m-%d")
        .to_string();
    let d14_cutoff = (today - chrono::Duration::days(13))
        .format("%Y-%m-%d")
        .to_string();
    let d30_cutoff = (today - chrono::Duration::days((MAX_DAILY_RETENTION as i64) - 1))
        .format("%Y-%m-%d")
        .to_string();

    let mut today_totals = TrafficTotals::default();
    let mut last_3d = TrafficTotals::default();
    let mut last_7d = TrafficTotals::default();
    let mut last_14d = TrafficTotals::default();
    let mut last_30d = TrafficTotals::default();

    for (date, bucket) in &ledger.daily {
        if date.as_str() < d30_cutoff.as_str() || date.as_str() > today_str.as_str() {
            continue;
        }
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
            let key = (today - chrono::Duration::days(offset))
                .format("%Y-%m-%d")
                .to_string();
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
            for (date, bucket) in &ledger.daily {
                if date.as_str() >= cutoff.as_str() && date.as_str() <= today_str.as_str() {
                    for (name, stats) in &bucket.apps.named {
                        merged
                            .named
                            .entry(name.clone())
                            .or_default()
                            .merge_from(stats);
                    }
                    merged.unknown.merge_from(&bucket.apps.unknown);
                    merged.other.merge_from(&bucket.apps.other);
                }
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

/// Parses a raw `processPath` into `(Option<app_name>, Option<macos_bundle_path>)`.
/// Requires `<Name>.app/Contents/...` to classify a macOS bundle (Invariant T6).
pub(crate) fn parse_app_identity(raw: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };

    if text.starts_with('/') {
        let segments: Vec<&str> = text.split('/').collect();
        let mut offset = 0usize;
        for i in 0..segments.len() {
            let seg = segments[i];
            let seg_end = offset + seg.len();
            if seg.len() > 4
                && seg[seg.len() - 4..].eq_ignore_ascii_case(".app")
                && segments
                    .get(i + 1)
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
    if clean.is_empty() {
        (None, None)
    } else {
        (Some(clean), None)
    }
}

fn sanitize_label(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_APP_NAME_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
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
                        if changed || traffic_seen || app.traffic.needs_initial_sample() {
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

    async fn active_traffic_target(&self) -> Option<(SessionId, singbox_manager::ClashApiClient)> {
        let data = self.data.read().await;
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
                    started_at_ms: started_at.timestamp_millis(),
                })
            }
            _ => return None,
        };
        Some((id, client))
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
        self.enrich_slice(&mut snap.connections, write_back).await
    }

    async fn enrich_slice<T: ProcessSlot>(&self, items: &mut [T], write_back: bool) -> bool {
        if !self.traffic.fill_cached(items) {
            return false;
        }
        #[cfg(target_os = "macos")]
        {
            let Some(mru_pids) = self.traffic.acquire_proc_scan_slot() else {
                return false;
            };
            let targets: Vec<(bool, std::net::IpAddr, u16)> = items
                .iter()
                .take(MAX_SEEN_CONNS)
                .filter(|c| c.process().is_none())
                .filter_map(|c| {
                    let port = c.source_port_u16();
                    (port > 0).then_some(())?;
                    Some((c.is_tcp_proto()?, macos_proc::parse_ip(c.source_ip())?, port))
                })
                .collect();
            if targets.is_empty() {
                return false;
            }
            let ignore_pid = self.active_core_pid().await;
            let owners = tokio::task::spawn_blocking(move || {
                macos_proc::lookup_socket_owners(&targets, ignore_pid, &mru_pids)
            })
            .await
            .ok();
            if let Some(owners) = owners {
                // Deduplicate PID lookups per scan: 1 mutex + 1 sysctl per unique PID
                // instead of per connection (up to 100x reduction under browser bursts).
                let mut resolved_pids: HashMap<u32, String> = HashMap::new();
                for conn in items.iter_mut().take(MAX_SEEN_CONNS) {
                    if conn.process_mut().is_some() {
                        continue;
                    }
                    let port = conn.source_port_u16();
                    if port > 0
                        && let Some(is_tcp) = conn.is_tcp_proto()
                        && let Some(ip) = macos_proc::parse_ip(conn.source_ip())
                        && let Some(pid) = owners.resolve(is_tcp, ip, port)
                    {
                        let path = resolved_pids
                            .entry(pid)
                            .or_insert_with(|| self.traffic.resolve_and_cache_pid(pid));
                        if !path.is_empty() {
                            *conn.process_mut() = Some(path.clone());
                        }
                    }
                }
                if write_back {
                    self.traffic.write_back_processes(items);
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
                self.enrich_slice(&mut snap.connections, false).await
            } else {
                self.traffic.fill_cached(&mut snap.connections);
                false
            };
            self.traffic.ingest(session_id, &snap, probed);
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

    pub fn traffic_bundle_paths(&self, apps: &[String]) -> HashMap<String, String> {
        self.traffic.bundle_paths_for(apps)
    }

    pub async fn reset_traffic_stats(
        &self,
        range: TrafficRange,
    ) -> RouteResult<TrafficStatsSnapshot> {
        let _guard = self.traffic.op_mu.lock().await;
        if let Some((session_id, client)) = self.active_traffic_target().await {
            self.sample_locked(&session_id, &client, false, FAST_CAPTURE_TIMEOUT)
                .await;
        }
        self.traffic.reset_locked(range).await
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
        let mut checked = HashSet::with_capacity(mru_pids.len());
        for &pid in mru_pids {
            if checked.insert(pid) {
                scan_pid(pid, &mut exact, &mut udp_wildcard, &mut remaining_exact);
                if remaining_exact == 0 && !need_udp {
                    return SocketOwners {
                        exact,
                        udp_wildcard,
                    };
                }
            }
        }
        if remaining_exact == 0 {
            return SocketOwners {
                exact,
                udp_wildcard,
            };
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
                if remaining_exact == 0 && !need_udp {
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
            is_tcp: Some(true),
            process: process.map(ToOwned::to_owned),
            direct,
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
            seen_gen: 0,
            active_session: None,
            ephemeral_session: None,
            last_compacted_day: None,
            version: 1,
            cache: None,
            dirty: false,
            last_flush: Instant::now(),
            last_sample: None,
            #[cfg(target_os = "macos")]
            proc_cache: ProcLookupCache::default(),
        }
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
            ingest_at(&mut inner, &first, &snap, true, day, now);
        }
        assert_eq!(inner.recent_owners.len(), 1);
        assert_eq!(inner.recent_owners[0].2, "client");
        snap.connections.clear();
        ingest_at(&mut inner, &next, &snap, true, day, now);
        assert!(inner.recent_owners.is_empty());
        snap.connections.push(make_conn("b", Some("other"), false, 0, 0));
        ingest_at(&mut inner, &next, &snap, true, day, now);
        assert_eq!(inner.recent_owners.len(), 1);
        let later = now + chrono::Duration::seconds(301);
        ingest_at(&mut inner, &next, &snap, true, day, later);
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
        ingest_at(
            &mut inner,
            &SessionId::Verified("kernel:1:1".into()),
            &snap,
            false,
            d,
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
        assert!(ingest_at(&mut inner, &sid, &s1, false, d1, Utc::now()));
        let v1 = build_snapshot(&inner.ledger, &inner.session, d1, TrafficRange::Today);
        assert_eq!(v1.today.upload, 100);
        assert_eq!(v1.lifetime.upload, 100);

        // Tick 2: upload_total catches up to 100 -> 0 extra delta (no double-count!).
        let s2 = TrafficConnectionsSample {
            upload_total: 100,
            download_total: 0,
            connections: vec![make_conn("c1", Some("/Applications/Safari.app/Contents/MacOS/Safari"), false, 100, 0)],
        };
        assert!(!ingest_at(&mut inner, &sid, &s2, false, d1, Utc::now()));
        assert_eq!(inner.ledger.lifetime.upload, 100);

        // Tick 3: unattributed 50 bytes arrive on day 1 (`upload_total` jumps to 150, c1 stays 100).
        let s3 = TrafficConnectionsSample {
            upload_total: 150,
            download_total: 0,
            connections: vec![make_conn("c1", Some("/Applications/Safari.app/Contents/MacOS/Safari"), false, 100, 0)],
        };
        assert!(ingest_at(&mut inner, &sid, &s3, false, d1, Utc::now()));
        assert_eq!(inner.ledger.lifetime.upload, 150);

        // Tick 4: midnight rolls over to day 2; c1 sends 20 bytes while upload_total still lags at 150.
        // Day 2 total must still cover Day 2 app bytes (20 <= 20), and catch-up to 170 adds 0.
        let s4 = TrafficConnectionsSample {
            upload_total: 150,
            download_total: 0,
            connections: vec![make_conn("c1", Some("/Applications/Safari.app/Contents/MacOS/Safari"), false, 120, 0)],
        };
        assert!(ingest_at(&mut inner, &sid, &s4, false, d2, Utc::now()));
        let v2 = build_snapshot(&inner.ledger, &inner.session, d2, TrafficRange::Today);
        assert_eq!(v2.today.upload, 20);
        let s5 = TrafficConnectionsSample {
            upload_total: 170,
            download_total: 0,
            connections: vec![make_conn("c1", Some("/Applications/Safari.app/Contents/MacOS/Safari"), false, 120, 0)],
        };
        assert!(!ingest_at(&mut inner, &sid, &s5, false, d2, Utc::now()));
        assert_eq!(inner.ledger.lifetime.upload, 170);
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
        assert!(ingest_at(&mut inner, &sid, &sample(true), true, day, Utc::now()));
        ingest_at(&mut inner, &sid, &sample(false), true, day, Utc::now());
        ingest_at(&mut inner, &sid, &sample(true), true, day, Utc::now());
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
        assert!(ingest_at(&mut inner, &sid, &s1, false, d, Utc::now()));

        let stale = TrafficConnectionsSample {
            upload_total: 9_000,
            download_total: 19_000,
            connections: vec![],
        };
        assert!(!ingest_at(&mut inner, &sid, &stale, false, d, Utc::now()));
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
        assert!(ingest_at(&mut inner, &eph, &s2, false, d, Utc::now()));
        assert_eq!(
            inner.ledger.lifetime,
            TrafficTotals {
                upload: 10_500,
                download: 20_600
            }
        );
    }

    #[test]
    fn t5_future_clock_skew_and_non_canonical_keys_dropped_without_evicting_valid_days() {
        let mut ledger = PersistedTrafficLedger {
            version: SCHEMA_VERSION,
            ..Default::default()
        };
        let today = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        for offset in 0..MAX_DAILY_RETENTION {
            let key = (today - chrono::Duration::days(offset as i64))
                .format("%Y-%m-%d")
                .to_string();
            ledger.daily.insert(
                key,
                StoredDailyBucket {
                    upload: 10,
                    download: 20,
                    apps: StoredAppGroup::default(),
                },
            );
        }
        for bad in ["2099-01-01", "20-1-1", "2026-1-5"] {
            ledger.daily.insert(
                bad.into(),
                StoredDailyBucket {
                    upload: 999,
                    download: 999,
                    apps: StoredAppGroup::default(),
                },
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
        old_apps.add_delta(Some("OldApp"), None, 400, 500, false, true);
        ledger.daily.insert(
            expired_day.clone(),
            StoredDailyBucket {
                upload: 400,
                download: 500,
                apps: old_apps.clone(),
            },
        );
        let mut kept_apps = StoredAppGroup::default();
        kept_apps.add_delta(
            Some("Safari"),
            Some("/Applications/Safari.app"),
            100,
            200,
            false,
            true,
        );
        ledger.daily.insert(
            oldest_kept.clone(),
            StoredDailyBucket {
                upload: 100,
                download: 200,
                apps: kept_apps,
            },
        );
        ledger.lifetime_apps = old_apps;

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
        assert!(!ledger.lifetime_apps.named.contains_key("OldApp"));
        assert_eq!(
            ledger
                .lifetime_apps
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
        let d2 = (today - chrono::Duration::days(2)).format("%Y-%m-%d").to_string();
        let d3 = (today - chrono::Duration::days(3)).format("%Y-%m-%d").to_string();
        let d13 = (today - chrono::Duration::days(13)).format("%Y-%m-%d").to_string();
        let d14 = (today - chrono::Duration::days(14)).format("%Y-%m-%d").to_string();
        for (day, up, down) in [(d2, 10, 20), (d3, 15, 25), (d13, 30, 40), (d14, 70, 80)] {
            ledger.daily.insert(
                day,
                StoredDailyBucket {
                    upload: up,
                    download: down,
                    apps: StoredAppGroup::default(),
                },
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
        let tracker = TrafficTracker::open(path.clone());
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
        tracker.ingest(&sid, &snap, false);
        {
            let _g = tracker.op_mu.lock().await;
            tracker.flush_locked(true).await.unwrap();
        }

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        {
            let _g = tracker.op_mu.lock().await;
            assert!(tracker.reset_locked(TrafficRange::Today).await.is_err());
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
            let cleared = tracker.reset_locked(TrafficRange::Today).await.unwrap();
            assert_eq!(cleared.lifetime, TrafficTotals::default());
        }
        assert!(!tracker.ingest(&sid, &snap, false));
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
        assert!(tracker.ingest(&sid, &after, false));
        assert_eq!(tracker.snapshot(TrafficRange::Today).today.upload, 50);
    }

    #[test]
    fn corrupt_json_is_quarantined_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("traffic-stats.json");
        std::fs::write(&path, b"{not-valid-json").unwrap();

        let tracker = TrafficTracker::open(path.clone());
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
        let tracker = TrafficTracker::open(dir.path().join("traffic-stats.json"));
        let key = EphemeralKey::Tun {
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
        assert!(tracker.ingest(&sid1, &s1, false));
        assert!(tracker.ingest(&sid2, &s2, false));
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
}
