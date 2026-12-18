use std::collections::{BTreeMap, HashMap};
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
use singbox_manager::TelemetryEvent;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval, timeout};

use crate::{Orchestrator, vault};

const SCHEMA_VERSION: u32 = 2;
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const FLUSH_INTERVAL: Duration = Duration::from_secs(30);
const POLL_TIMEOUT: Duration = Duration::from_millis(1200);
const FAST_CAPTURE_TIMEOUT: Duration = Duration::from_millis(250);
const EXIT_FLUSH_TIMEOUT: Duration = Duration::from_millis(400);

const MAX_DAILY_RETENTION: usize = 90;
const MAX_MONTHLY_RETENTION: usize = 240;
const MAX_LIFETIME_APPS: usize = 200;
const MAX_DAILY_APPS: usize = 100;
const MAX_SEEN_CONNS: usize = 20_000;
const MAX_APP_NAME_CHARS: usize = 96;

static EPHEMERAL_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SessionHighWater {
    key: String,
    upload_total: u64,
    download_total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
}

struct SnapshotCache {
    version: u64,
    today: NaiveDate,
    by_range: HashMap<TrafficRange, Arc<TrafficStatsSnapshot>>,
}

struct TrackerInner {
    ledger: PersistedTrafficLedger,
    session: TrafficTotals,
    seen_conns: HashMap<String, SeenConnection>,
    /// Active session tracked in RAM (handles both `Verified` and `Ephemeral` lifetimes).
    active_session: Option<(SessionId, u64, u64)>,
    /// Stable in-memory ephemeral session ID for the current unverified target until idle/change.
    ephemeral_session: Option<(EphemeralKey, u64)>,
    last_compacted_day: Option<NaiveDate>,
    version: u64,
    cache: Option<SnapshotCache>,
    dirty: bool,
    last_flush: Instant,
    last_sample: Option<Instant>,
    #[cfg(target_os = "macos")]
    last_proc_scan: Option<Instant>,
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
                seen_conns: HashMap::new(),
                active_session: None,
                ephemeral_session: None,
                last_compacted_day: Some(today),
                version: 1,
                cache: None,
                dirty: compacted,
                last_flush: Instant::now(),
                last_sample: None,
                #[cfg(target_os = "macos")]
                last_proc_scan: None,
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

    fn ingest(&self, session_id: &SessionId, snap: &ConnectionsSnapshot, probed: bool) -> bool {
        let today = Local::now().date_naive();
        let now = Utc::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_sample = Some(Instant::now());
        ingest_at(&mut inner, session_id, snap, probed, today, now)
    }

    fn mark_idle(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.seen_conns.clear();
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
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_sample.is_none()
    }

    fn should_flush(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.dirty && inner.last_flush.elapsed() >= FLUSH_INTERVAL
    }

    fn fill_cached_processes(&self, snap: &mut ConnectionsSnapshot) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut needs_probe = false;
        for conn in snap.connections.iter_mut().take(MAX_SEEN_CONNS) {
            if conn.process.is_some() {
                continue;
            }
            if let Some(seen) = inner.seen_conns.get(&conn.id) {
                if let Some(proc_name) = &seen.resolved_process {
                    conn.process = Some(proc_name.clone());
                    continue;
                }
                if seen.probed {
                    continue;
                }
            }
            if !conn.source_port.is_empty() {
                needs_probe = true;
            }
        }
        needs_probe
    }

    #[cfg(target_os = "macos")]
    fn try_acquire_proc_scan_slot(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner
            .last_proc_scan
            .is_some_and(|t| t.elapsed() < POLL_INTERVAL)
        {
            return false;
        }
        inner.last_proc_scan = Some(Instant::now());
        true
    }

    /// Writes back process resolutions discovered by `get_connections` so the
    /// background sampler reuses them without rescanning sockets.
    #[cfg(target_os = "macos")]
    fn write_back_processes(&self, snap: &ConnectionsSnapshot) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for conn in snap.connections.iter().take(MAX_SEEN_CONNS) {
            if let Some(seen) = inner.seen_conns.get_mut(&conn.id) {
                if seen.resolved_process.is_none()
                    && let Some(p) = &conn.process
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

/// Loads `traffic-stats.json`, quarantining corrupt files instead of silently overwriting history.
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
    if meta.is_symlink() || !meta.is_file() {
        return;
    }
    let stamp = Utc::now().timestamp();
    let backup = path.with_file_name(format!("traffic-stats.corrupt.{stamp}.json"));
    if let Err(e) = std::fs::rename(path, &backup) {
        tracing::warn!("Could not quarantine corrupt traffic stats file: {e}");
    }
}

fn ingest_at(
    inner: &mut TrackerInner,
    session_id: &SessionId,
    snap: &ConnectionsSnapshot,
    probed_fallback: bool,
    today: NaiveDate,
    now: DateTime<Utc>,
) -> bool {
    let (total_up_delta, total_down_delta, resumed_cold) = match &inner.active_session {
        // Already attached to this exact session in memory: counters must be monotonic (T1).
        Some((active_id, hw_up, hw_down)) if active_id == session_id => {
            if snap.upload_total < *hw_up || snap.download_total < *hw_down {
                // Out-of-order/stale snapshot for the same session: drop with 0 delta (T1).
                return false;
            }
            (
                snap.upload_total - *hw_up,
                snap.download_total - *hw_down,
                false,
            )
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
                    snap.upload_total - hw.upload_total,
                    snap.download_total - hw.download_total,
                    resumed,
                )
            }
            _ => {
                inner.seen_conns.clear();
                (snap.upload_total, snap.download_total, false)
            }
        },
    };

    inner.active_session = Some((session_id.clone(), snap.upload_total, snap.download_total));
    if let SessionId::Verified(key) = session_id {
        inner.ledger.last_session = Some(SessionHighWater {
            key: key.clone(),
            upload_total: snap.upload_total,
            download_total: snap.download_total,
        });
    }

    if inner.last_compacted_day != Some(today) {
        compact_ledger(&mut inner.ledger, today);
        inner.last_compacted_day = Some(today);
    }

    let today_key = today.format("%Y-%m-%d").to_string();
    let mut next_seen = HashMap::with_capacity(snap.connections.len().min(MAX_SEEN_CONNS));
    let mut any_app_delta = false;

    for conn in snap.connections.iter().take(MAX_SEEN_CONNS) {
        let prev = inner.seen_conns.get(&conn.id);
        let resolved_process = conn
            .process
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| prev.and_then(|p| p.resolved_process.clone()));
        let probed = resolved_process.is_some()
            || probed_fallback
            || prev.is_some_and(|p| p.probed);

        if resumed_cold {
            next_seen.insert(
                conn.id.clone(),
                SeenConnection {
                    upload: conn.upload,
                    download: conn.download,
                    counted: true,
                    resolved_process,
                    probed,
                },
            );
            continue;
        }

        let (prev_up, prev_down, already_counted) = match prev {
            Some(s) => (s.upload, s.download, s.counted),
            None => (0, 0, false),
        };
        let d_up = conn.upload.saturating_sub(prev_up);
        let d_down = conn.download.saturating_sub(prev_down);
        let has_bytes = d_up > 0 || d_down > 0;
        let count_conn = !already_counted && has_bytes;

        next_seen.insert(
            conn.id.clone(),
            SeenConnection {
                upload: conn.upload,
                download: conn.download,
                counted: already_counted || count_conn,
                resolved_process: resolved_process.clone(),
                probed,
            },
        );

        if has_bytes {
            any_app_delta = true;
            let (app_name, bundle_path) = parse_app_identity(resolved_process.as_deref());
            let direct = is_direct_chain(&conn.chains);
            let day = inner.ledger.daily.entry(today_key.clone()).or_default();
            day.apps.add_delta(
                app_name.as_deref(),
                bundle_path.as_deref(),
                d_up,
                d_down,
                direct,
                count_conn,
            );
            inner.ledger.lifetime_apps.add_delta(
                app_name.as_deref(),
                bundle_path.as_deref(),
                d_up,
                d_down,
                direct,
                count_conn,
            );
        }
    }
    inner.seen_conns = next_seen;

    let total_changed = total_up_delta > 0 || total_down_delta > 0;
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

/// Drops invalid/non-canonical/future clock-skew keys before enforcing daily and monthly bounds (Invariant T5).
fn compact_ledger(ledger: &mut PersistedTrafficLedger, today: NaiveDate) -> bool {
    let today_month = today.format("%Y-%m").to_string();
    let mut changed = false;

    let orig_daily = ledger.daily.len();
    ledger.daily.retain(|date, _| {
        date.len() == 10
            && NaiveDate::parse_from_str(date, "%Y-%m-%d")
                .is_ok_and(|d| d <= today && d.format("%Y-%m-%d").to_string() == *date)
    });
    changed |= ledger.daily.len() != orig_daily;

    let orig_monthly = ledger.monthly.len();
    ledger.monthly.retain(|month, _| {
        month.len() == 7
            && NaiveDate::parse_from_str(&format!("{month}-01"), "%Y-%m-%d")
                .is_ok_and(|d| d.format("%Y-%m").to_string() == *month)
            && month.as_str() <= today_month.as_str()
    });
    changed |= ledger.monthly.len() != orig_monthly;

    let cutoff = (today - chrono::Duration::days((MAX_DAILY_RETENTION as i64) - 1))
        .format("%Y-%m-%d")
        .to_string();
    let expired: Vec<String> = ledger
        .daily
        .keys()
        .filter(|k| k.as_str() < cutoff.as_str())
        .cloned()
        .collect();
    for key in expired {
        if let Some(bucket) = ledger.daily.remove(&key) {
            changed = true;
            let entry = ledger.monthly.entry(key[..7].to_owned()).or_default();
            entry.upload = entry.upload.saturating_add(bucket.upload);
            entry.download = entry.download.saturating_add(bucket.download);
        }
    }
    while ledger.daily.len() > MAX_DAILY_RETENTION {
        if let Some((oldest, bucket)) = ledger.daily.pop_first() {
            changed = true;
            let entry = ledger.monthly.entry(oldest[..7].to_owned()).or_default();
            entry.upload = entry.upload.saturating_add(bucket.upload);
            entry.download = entry.download.saturating_add(bucket.download);
        }
    }
    while ledger.monthly.len() > MAX_MONTHLY_RETENTION {
        ledger.monthly.pop_first();
        changed = true;
    }

    for bucket in ledger.daily.values_mut() {
        let before = bucket.apps.named.len();
        bucket.apps.cap_named(MAX_DAILY_APPS);
        changed |= bucket.apps.named.len() != before;
    }
    let before = ledger.lifetime_apps.named.len();
    ledger.lifetime_apps.cap_named(MAX_LIFETIME_APPS);
    changed |= ledger.lifetime_apps.named.len() != before;

    changed
}

fn build_snapshot(
    ledger: &PersistedTrafficLedger,
    session: &TrafficTotals,
    today: NaiveDate,
    range: TrafficRange,
) -> TrafficStatsSnapshot {
    let today_str = today.format("%Y-%m-%d").to_string();
    let d7_cutoff = (today - chrono::Duration::days(6))
        .format("%Y-%m-%d")
        .to_string();
    let d30_cutoff = (today - chrono::Duration::days(29))
        .format("%Y-%m-%d")
        .to_string();

    let mut today_totals = TrafficTotals::default();
    let mut last_7d = TrafficTotals::default();
    let mut last_30d = TrafficTotals::default();
    let mut by_month: BTreeMap<String, TrafficTotals> = ledger.monthly.clone();

    for (date, bucket) in &ledger.daily {
        if date.as_str() > today_str.as_str() {
            continue;
        }
        if date == &today_str {
            today_totals.upload = bucket.upload;
            today_totals.download = bucket.download;
        }
        if date.as_str() >= d7_cutoff.as_str() {
            last_7d.upload = last_7d.upload.saturating_add(bucket.upload);
            last_7d.download = last_7d.download.saturating_add(bucket.download);
        }
        if date.as_str() >= d30_cutoff.as_str() {
            last_30d.upload = last_30d.upload.saturating_add(bucket.upload);
            last_30d.download = last_30d.download.saturating_add(bucket.download);
        }
        if date.len() >= 7 {
            let entry = by_month.entry(date[..7].to_owned()).or_default();
            entry.upload = entry.upload.saturating_add(bucket.upload);
            entry.download = entry.download.saturating_add(bucket.download);
        }
    }

    // Continuous 30-day chart series (oldest -> today) built on the backend.
    let mut daily_30d = Vec::with_capacity(30);
    for offset in (0..30).rev() {
        let date = (today - chrono::Duration::days(offset))
            .format("%Y-%m-%d")
            .to_string();
        let (upload, download) = ledger
            .daily
            .get(&date)
            .map_or((0, 0), |b| (b.upload, b.download));
        daily_30d.push(TrafficChartPoint {
            key: date,
            upload,
            download,
        });
    }

    let monthly_all: Vec<TrafficChartPoint> = by_month
        .into_iter()
        .map(|(key, t)| TrafficChartPoint {
            key,
            upload: t.upload,
            download: t.download,
        })
        .collect();
    let monthly = if monthly_all.len() > 12 {
        monthly_all[monthly_all.len() - 12..].to_vec()
    } else {
        monthly_all
    };

    let (period_totals, apps) = match range {
        TrafficRange::All => (
            ledger.lifetime.clone(),
            materialize_apps(&ledger.lifetime_apps, &ledger.lifetime),
        ),
        TrafficRange::Today => {
            let group = ledger
                .daily
                .get(&today_str)
                .map(|d| &d.apps)
                .cloned()
                .unwrap_or_default();
            (
                today_totals.clone(),
                materialize_apps(&group, &today_totals),
            )
        }
        TrafficRange::Last7d | TrafficRange::Last30d => {
            let cutoff = if range == TrafficRange::Last7d {
                &d7_cutoff
            } else {
                &d30_cutoff
            };
            let totals = if range == TrafficRange::Last7d {
                &last_7d
            } else {
                &last_30d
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
            (totals.clone(), materialize_apps(&merged, totals))
        }
    };
    let _ = period_totals;

    TrafficStatsSnapshot {
        range,
        lifetime: ledger.lifetime.clone(),
        session: session.clone(),
        today_date: today_str,
        today: today_totals,
        last_7d,
        last_30d,
        first_recorded_at: ledger.first_recorded_at.clone(),
        updated_at: ledger.updated_at.clone(),
        daily_30d,
        monthly,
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
        let a_tot = a.upload.saturating_add(a.download);
        let b_tot = b.upload.saturating_add(b.download);
        b_tot.cmp(&a_tot).then_with(|| a.kind.cmp(&b.kind))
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

    // Only recognize a `.app` segment when immediately followed by `Contents/`.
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
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_APP_NAME_CHARS)
        .collect();
    cleaned.trim().to_owned()
}

pub(crate) fn is_direct_chain(chains: &[String]) -> bool {
    let Some(leaf) = chains.first().map(|s| s.trim()) else {
        return true;
    };
    leaf.is_empty()
        || leaf.eq_ignore_ascii_case("direct")
        || leaf.eq_ignore_ascii_case("direct-out")
        || leaf.eq_ignore_ascii_case("bypass")
        || leaf.eq_ignore_ascii_case("lan")
        || leaf.eq_ignore_ascii_case("block")
        || leaf.eq_ignore_ascii_case("reject")
        || leaf.eq_ignore_ascii_case("dns")
        || leaf.eq_ignore_ascii_case("dns-out")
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
                            Ok(TelemetryEvent::Traffic { up, down }) if up > 0 || down > 0 => {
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

    pub(crate) async fn enrich_connections_processes(
        &self,
        snap: &mut ConnectionsSnapshot,
        write_back: bool,
    ) -> bool {
        let needs_probe = self.traffic.fill_cached_processes(snap);
        if !needs_probe {
            return false;
        }
        #[cfg(target_os = "macos")]
        {
            if !self.traffic.try_acquire_proc_scan_slot() {
                return false;
            }
            let ignore_pid = {
                let data = self.data.read().await;
                match (&data.snapshot.tun, &data.snapshot.kernel) {
                    (TunState::Active { pid, .. }, _) => *pid,
                    (_, KernelState::Running { pid, .. }) => Some(*pid),
                    _ => None,
                }
            };
            let owners =
                tokio::task::spawn_blocking(move || macos_proc::lookup_socket_owners(ignore_pid))
                    .await
                    .ok();
            if let Some(owners) = owners {
                let mut pid_paths: HashMap<u32, String> = HashMap::new();
                for conn in snap.connections.iter_mut().take(MAX_SEEN_CONNS) {
                    if conn.process.is_some() {
                        continue;
                    }
                    let Ok(port) = conn.source_port.parse::<u16>() else {
                        continue;
                    };
                    if port == 0 {
                        continue;
                    }
                    if let Some(pid) = owners.resolve(&conn.network, &conn.source_ip, port) {
                        let path = pid_paths
                            .entry(pid)
                            .or_insert_with(|| macos_proc::pid_path(pid));
                        if !path.is_empty() {
                            conn.process = Some(path.clone());
                        }
                    }
                }
                if write_back {
                    self.traffic.write_back_processes(snap);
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
        if let Ok(Ok(mut snap)) = timeout(req_timeout, client.get_connections()).await {
            let probed = if enrich {
                self.enrich_connections_processes(&mut snap, false).await
            } else {
                self.traffic.fill_cached_processes(&mut snap);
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

/// Zero-fork in-process macOS socket-to-PID resolver using official `<libproc.h>` ABI (~2 ms).
#[cfg(target_os = "macos")]
mod macos_proc {
    use std::collections::HashMap;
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
        pub(super) fn resolve(&self, network: &str, source_ip: &str, source_port: u16) -> Option<u32> {
            let is_tcp = match network.to_ascii_lowercase().as_str() {
                "tcp" => true,
                "udp" => false,
                _ => return None,
            };
            let ip = parse_ip(source_ip)?;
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

    pub(super) fn lookup_socket_owners(ignore_pid: Option<u32>) -> SocketOwners {
        let mut exact = HashMap::new();
        let mut udp_wildcard: HashMap<(bool, u16), Option<u32>> = HashMap::new();
        let mut pids = vec![0i32; MAX_PIDS];
        // SAFETY: `pids` is a valid writable buffer of `MAX_PIDS` `pid_t` values.
        let pid_count = unsafe {
            proc_listallpids(
                pids.as_mut_ptr().cast::<c_void>(),
                (pids.len() * std::mem::size_of::<i32>()) as i32,
            )
        };
        if pid_count <= 0 {
            return SocketOwners {
                exact,
                udp_wildcard,
            };
        }

        let mut fds = vec![ProcFdInfo::default(); MAX_FDS_PER_PID];
        let mut si = [0u8; SIZEOF_SOCKET_FDINFO];
        let fds_bytes = (fds.len() * std::mem::size_of::<ProcFdInfo>()) as i32;

        for &pid_i32 in pids.iter().take((pid_count as usize).min(pids.len())) {
            if pid_i32 <= 0 {
                continue;
            }
            let pid = pid_i32 as u32;
            if ignore_pid == Some(pid) {
                continue;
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
                continue;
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
                let kind = read_i32(&si, OFF_SOI_KIND);
                let is_tcp = match kind {
                    SOCKINFO_TCP => true,
                    SOCKINFO_IN => false,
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
                    exact.insert((is_tcp, ip, lport), pid);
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

    fn parse_ip(raw: &str) -> Option<IpAddr> {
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
    use core_model::ConnectionRecord;

    fn make_conn(
        id: &str,
        process: Option<&str>,
        chains: &[&str],
        upload: u64,
        download: u64,
    ) -> ConnectionRecord {
        ConnectionRecord {
            id: id.into(),
            host: "example.com".into(),
            source_ip: "127.0.0.1".into(),
            source_port: "54321".into(),
            destination_ip: "93.184.216.34".into(),
            destination_port: "443".into(),
            network: "tcp".into(),
            process: process.map(ToOwned::to_owned),
            rule: "Match".into(),
            rule_payload: String::new(),
            chains: chains.iter().map(|s| (*s).to_owned()).collect(),
            upload,
            download,
            start: String::new(),
        }
    }

    fn fresh_inner() -> TrackerInner {
        TrackerInner {
            ledger: PersistedTrafficLedger {
                version: SCHEMA_VERSION,
                ..Default::default()
            },
            session: TrafficTotals::default(),
            seen_conns: HashMap::new(),
            active_session: None,
            ephemeral_session: None,
            last_compacted_day: None,
            version: 1,
            cache: None,
            dirty: false,
            last_flush: Instant::now(),
            last_sample: None,
            #[cfg(target_os = "macos")]
            last_proc_scan: None,
        }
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
        // Non-bundle directory containing `.app` must NOT be misclassified as a macOS bundle.
        assert_eq!(
            parse_app_identity(Some("/Users/alice/my.app/target/release/server")),
            (Some("server".into()), None)
        );
        assert_eq!(
            parse_app_identity(Some(r"C:\Program Files\Discord\Discord.exe")),
            (Some("Discord".into()), None)
        );
        assert_eq!(parse_app_identity(None), (None, None));

        // Real executable named `__unknown__` must stay distinct from `TrafficAppKind::Unknown`.
        let mut inner = fresh_inner();
        let d = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let snap = ConnectionsSnapshot {
            upload_total: 300,
            download_total: 0,
            connections: vec![
                make_conn("c1", Some("/usr/local/bin/__unknown__"), &["Proxy"], 100, 0),
                make_conn("c2", None, &["Proxy"], 200, 0),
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
    fn t1_t4_same_session_drops_stale_snapshots_and_ephemeral_never_collides() {
        let mut inner = fresh_inner();
        let d = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let sid = SessionId::Verified("tun:42:1000:0:utun4".into());

        let s1 = ConnectionsSnapshot {
            upload_total: 10_000,
            download_total: 20_000,
            connections: vec![make_conn(
                "c1",
                Some("/Applications/Safari.app/Contents/MacOS/Safari"),
                &["Proxy"],
                10_000,
                20_000,
            )],
        };
        assert!(ingest_at(&mut inner, &sid, &s1, false, d, Utc::now()));

        // T1: Out-of-order lower snapshot for same session must be dropped, never double-counted.
        let stale = ConnectionsSnapshot {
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

        // T4: An ephemeral session (unknown PID) never matches persisted `last_session`.
        inner.active_session = None;
        let eph = SessionId::Ephemeral(99);
        let s2 = ConnectionsSnapshot {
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
    fn t5_future_clock_skew_keys_are_dropped_without_evicting_valid_days() {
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
        ledger.daily.insert(
            "2099-01-01".into(),
            StoredDailyBucket {
                upload: 999,
                download: 999,
                apps: StoredAppGroup::default(),
            },
        );
        ledger.daily.insert(
            "20-1-1".into(),
            StoredDailyBucket {
                upload: 111,
                download: 111,
                apps: StoredAppGroup::default(),
            },
        );
        ledger.daily.insert(
            "2026-1-5".into(),
            StoredDailyBucket {
                upload: 222,
                download: 222,
                apps: StoredAppGroup::default(),
            },
        );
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
        assert!(!ledger.monthly.contains_key("2099-01"));
        assert_eq!(ledger.daily.len(), MAX_DAILY_RETENTION);
        assert!(ledger.daily.contains_key("2026-12-18"));
    }

    #[tokio::test]
    async fn t2_reset_commits_disk_first_and_preserves_memory_on_io_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("traffic-stats.json");
        let tracker = TrafficTracker::open(path.clone());
        let sid = SessionId::Verified("kernel:9:100".into());
        let snap = ConnectionsSnapshot {
            upload_total: 500,
            download_total: 1500,
            connections: vec![make_conn(
                "c1",
                Some("/Applications/Safari.app/Contents/MacOS/Safari"),
                &["Proxy"],
                500,
                1500,
            )],
        };
        tracker.ingest(&sid, &snap, false);
        {
            let _g = tracker.op_mu.lock().await;
            tracker.flush_locked(true).await.unwrap();
        }

        // Replace file with a directory so atomic persist fails.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        {
            let _g = tracker.op_mu.lock().await;
            assert!(tracker.reset_locked(TrafficRange::Today).await.is_err());
        }
        // In-memory ledger must remain completely intact after failed disk commit (T2).
        assert_eq!(
            tracker.snapshot(TrafficRange::All).lifetime,
            TrafficTotals {
                upload: 500,
                download: 1500
            }
        );

        // Restore writable path: reset succeeds and active counters stay zeroed.
        std::fs::remove_dir(&path).unwrap();
        {
            let _g = tracker.op_mu.lock().await;
            let cleared = tracker.reset_locked(TrafficRange::Today).await.unwrap();
            assert_eq!(cleared.lifetime, TrafficTotals::default());
        }
        assert!(!tracker.ingest(&sid, &snap, false));
        assert_eq!(
            tracker.snapshot(TrafficRange::All).lifetime,
            TrafficTotals::default()
        );
    }

    #[test]
    fn corrupt_json_is_quarantined_instead_of_silently_overwritten() {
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

        let s1 = ConnectionsSnapshot {
            upload_total: 1_000,
            download_total: 2_000,
            connections: vec![],
        };
        let s2 = ConnectionsSnapshot {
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
