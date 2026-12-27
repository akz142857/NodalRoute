use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

use chrono::{DateTime, Utc};
use core_model::{
    AutoGuardEvent, EvalHistoryPoint, EvalHistorySnapshot, EvalStateSnapshot, FailureStage,
    NodeEvalStats, RouteError, RouteResult, ScoringPolicy, ScoringPolicyDocument,
    ScoringProfileMode,
};
use serde::{Deserialize, Serialize};

use crate::{Orchestrator, vault};

const MAX_HISTORY_POINTS: usize = 300;
const MAX_GUARD_EVENTS: usize = 50;
const HISTORY_WINDOW_HOURS: i64 = 24;

pub(crate) struct CachedEvalHistory {
    pub(crate) next_expiry: Option<DateTime<Utc>>,
    pub(crate) snapshot: Arc<EvalHistorySnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct StoredEvalHistory {
    #[serde(default)]
    pub(crate) points: Vec<EvalHistoryPoint>,
    #[serde(default)]
    pub(crate) guard_events: Vec<AutoGuardEvent>,
    #[serde(skip)]
    pending_prune: bool,
}

pub(crate) fn load_policy_document(path: &Path) -> ScoringPolicyDocument {
    if path.exists()
        && let Ok(doc) = vault::load_json_or_default::<Option<ScoringPolicyDocument>>(path)
        && let Some(doc) = doc
        && net_probe::scoring::validate_scoring_policy(&doc.policy).is_ok()
    {
        return doc;
    }
    ScoringPolicyDocument {
        policy: ScoringPolicy::builtin_v3(),
        source: "builtin".to_string(),
        remote_url: None,
        updated_at: None,
    }
}

pub(crate) fn load_eval_history(path: &Path) -> StoredEvalHistory {
    let mut hist: StoredEvalHistory = vault::load_json_or_default(path).unwrap_or_default();
    prune_history(&mut hist, Utc::now());
    // Persist immediately if legacy plaintext exit_ip values or expired entries were scrubbed.
    if hist.pending_prune && path.exists() {
        let _ = hist.persist(path);
    }
    hist
}

/// Single-pass retention + chronological sort: parses each RFC 3339 timestamp once,
/// skips sorting when already ordered, and returns the earliest retained UTC instant.
fn prune_series<T>(
    items: &mut Vec<T>,
    max_len: usize,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
    ts_of: impl Fn(&T) -> &str,
) -> Option<DateTime<Utc>> {
    let mut keyed: Vec<(DateTime<Utc>, T)> = Vec::with_capacity(items.len());
    let mut sorted = true;
    let mut prev: Option<DateTime<Utc>> = None;
    for item in items.drain(..) {
        if let Ok(dt) = DateTime::parse_from_rfc3339(ts_of(&item)) {
            let utc = dt.with_timezone(&Utc);
            if utc >= cutoff && utc <= now {
                if let Some(p) = prev
                    && utc < p
                {
                    sorted = false;
                }
                prev = Some(utc);
                keyed.push((utc, item));
            }
        }
    }
    if !sorted {
        keyed.sort_by_key(|(utc, _)| *utc);
    }
    let start = keyed.len().saturating_sub(max_len);
    let earliest = keyed.get(start).map(|(utc, _)| *utc);
    items.extend(keyed.into_iter().skip(start).map(|(_, item)| item));
    earliest
}

pub(crate) fn prune_history(hist: &mut StoredEvalHistory, now: DateTime<Utc>) {
    let before = (hist.points.len(), hist.guard_events.len());
    let mut scrubbed_ip = false;
    for pt in &mut hist.points {
        if pt.exit_ip.take().is_some() {
            scrubbed_ip = true;
        }
    }
    let cutoff = now - chrono::Duration::hours(HISTORY_WINDOW_HOURS);
    prune_series(
        &mut hist.points,
        MAX_HISTORY_POINTS,
        cutoff,
        now,
        |p| &p.timestamp,
    );
    prune_series(
        &mut hist.guard_events,
        MAX_GUARD_EVENTS,
        cutoff,
        now,
        |e| &e.timestamp,
    );
    hist.pending_prune |= scrubbed_ip || before != (hist.points.len(), hist.guard_events.len());
}

impl StoredEvalHistory {
    fn persist(&mut self, path: &Path) -> RouteResult<()> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))?;
        vault::write_bytes_atomic(path, &bytes)?;
        self.pending_prune = false;
        Ok(())
    }
}

pub(crate) fn persist_history(data: &mut crate::OrchestratorData) -> RouteResult<()> {
    data.eval_history.persist(&data.paths.eval_history_file)
}

pub(crate) fn expire(data: &mut crate::OrchestratorData, now: DateTime<Utc>) -> RouteResult<()> {
    prune_history(&mut data.eval_history, now);
    if data.eval_history.pending_prune {
        data.last_guard_event = data.eval_history.guard_events.last().cloned();
        persist_history(data)?;
    }
    Ok(())
}

pub(crate) fn compute_node_eval_stats(points: &[EvalHistoryPoint]) -> Vec<NodeEvalStats> {
    struct Acc<'a> {
        count: usize,
        sum_ai: u64,
        sum_net: u64,
        waf_hits: usize,
        last_ai: u8,
        last_seen: &'a str,
        last_time: DateTime<Utc>,
    }

    let mut map: HashMap<(&str, &str), Acc<'_>> = HashMap::new();
    for p in points {
        // Legacy and direct points stay on the trend line. They do not identify a node.
        let (Some(node_key), Some(node_name)) =
            (p.node_key.as_deref(), p.active_ai_node.as_deref())
        else {
            continue;
        };
        // A dedicated group can handle only a subset of the four services.
        let Ok(timestamp) = DateTime::parse_from_rfc3339(&p.timestamp) else {
            continue;
        };
        let utc = timestamp.with_timezone(&Utc);
        let mut count = 0usize;
        let mut sum_score = 0usize;
        let mut challenge = false;
        for s in &p.samples {
            if s.verified {
                count += 1;
                sum_score += usize::from(s.score);
                if s.phase == "challenge" {
                    challenge = true;
                }
            }
        }
        if count == 0 {
            continue;
        }
        let avg_ai = (sum_score / count) as u8;
        let entry = map.entry((node_key, node_name)).or_insert_with(|| Acc {
            count: 0,
            sum_ai: 0,
            sum_net: 0,
            waf_hits: 0,
            last_ai: avg_ai,
            last_seen: p.timestamp.as_str(),
            last_time: utc,
        });
        entry.count += 1;
        entry.sum_ai += u64::from(avg_ai);
        entry.sum_net += u64::from(p.network_score);
        if challenge {
            entry.waf_hits += 1;
        }
        if utc >= entry.last_time {
            entry.last_time = utc;
            entry.last_ai = avg_ai;
            entry.last_seen = p.timestamp.as_str();
        }
    }

    let mut stats: Vec<NodeEvalStats> = map
        .into_iter()
        .map(|((_, node_name), acc)| NodeEvalStats {
            node_name: node_name.to_owned(),
            // The trend IP belongs to the default probe, not the verified AI group.
            exit_ip: None,
            sample_count: acc.count,
            avg_ai_score: (acc.sum_ai / acc.count.max(1) as u64) as u8,
            avg_network_score: (acc.sum_net / acc.count.max(1) as u64) as u8,
            waf_trigger_rate: acc.waf_hits as f64 / acc.count.max(1) as f64,
            last_ai_score: acc.last_ai,
            last_seen: acc.last_seen.to_owned(),
        })
        .collect();

    stats.sort_by(|a, b| {
        b.avg_ai_score
            .cmp(&a.avg_ai_score)
            .then_with(|| b.sample_count.cmp(&a.sample_count))
            .then_with(|| a.node_name.cmp(&b.node_name))
    });
    stats
}

/// Validates a remote scoring policy URL on both the initial request and every redirect hop (I45).
pub(crate) fn validate_remote_policy_url(parsed: &url::Url) -> Result<(), &'static str> {
    if parsed.scheme() != "https" {
        return Err("远程策略包必须使用 https:// 地址");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("远程策略包 URL 不允许包含身份凭据");
    }
    let Some(host) = parsed.host_str() else {
        return Err("策略包 URL 缺少有效主机名");
    };
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".internal")
        || normalized
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(net_probe::is_bogon_ip)
    {
        return Err("远程策略包地址不允许指向本机或内网保留地址");
    }
    Ok(())
}

impl Orchestrator {
    pub async fn get_scoring_policy(&self) -> ScoringPolicyDocument {
        self.data.read().await.scoring_policy.clone()
    }

    pub async fn update_scoring_policy_json(
        &self,
        raw_json: String,
    ) -> RouteResult<ScoringPolicyDocument> {
        let policy: ScoringPolicy = serde_json::from_str(&raw_json).map_err(|e| {
            RouteError::new(FailureStage::SchemaGuard, "策略 JSON 解析失败")
                .with_detail(e.to_string())
        })?;
        net_probe::scoring::validate_scoring_policy(&policy)
            .map_err(|msg| RouteError::new(FailureStage::SchemaGuard, msg))?;

        let doc = ScoringPolicyDocument {
            policy,
            source: "local_custom".to_string(),
            remote_url: None,
            updated_at: Some(Utc::now().to_rfc3339()),
        };

        {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            vault::save_json_atomic(&guard.paths.scoring_policy_file, &doc)?;
            guard.scoring_policy = doc.clone();
            self.invalidate_ai_report(&mut guard);
            self.notify_eval_auto_locked(&guard);
        }
        Ok(doc)
    }

    pub async fn update_scoring_policy_from_url(
        &self,
        url: String,
        use_local_proxy: bool,
    ) -> RouteResult<ScoringPolicyDocument> {
        let trimmed = url.trim().to_string();
        let parsed = url::Url::parse(&trimmed).map_err(|e| {
            RouteError::new(FailureStage::SchemaGuard, "策略包 URL 格式非法")
                .with_detail(e.to_string())
        })?;
        validate_remote_policy_url(&parsed)
            .map_err(|msg| RouteError::new(FailureStage::SchemaGuard, msg))?;

        let proxy_port = if use_local_proxy {
            Some(self.active_mixed_port_nonblocking().ok_or_else(|| {
                RouteError::new(
                    FailureStage::NetProbe,
                    "请先启动内核，或关闭「经代理拉取」后重试",
                )
            })?)
        } else {
            None
        };
        // Validate every redirect hop before reqwest sends a request to it (I45).
        let redirect = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("远程策略包重定向次数过多");
            }
            match validate_remote_policy_url(attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(msg) => attempt.error(msg),
            }
        });
        let client = net_probe::build_public_http_client(proxy_port, 12, redirect)?;
        let mut resp = client.get(&trimmed).send().await.map_err(|e| {
            RouteError::new(FailureStage::NetProbe, "拉取远程评分策略包失败")
                .with_detail(e.without_url().to_string())
        })?;
        validate_remote_policy_url(resp.url())
            .map_err(|msg| RouteError::new(FailureStage::SchemaGuard, msg))?;
        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                format!("远程策略包返回 HTTP {}", resp.status().as_u16()),
            ));
        }
        const MAX_POLICY_BYTES: usize = 1024 * 1024;
        if resp
            .content_length()
            .is_some_and(|len| len > MAX_POLICY_BYTES as u64)
        {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "远程策略包超过 1 MiB 安全上限",
            ));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            RouteError::new(FailureStage::NetProbe, "读取远程策略包响应失败")
                .with_detail(e.without_url().to_string())
        })? {
            if chunk.len() > MAX_POLICY_BYTES - body.len() {
                return Err(RouteError::new(
                    FailureStage::SchemaGuard,
                    "远程策略包超过 1 MiB 安全上限",
                ));
            }
            body.extend_from_slice(&chunk);
        }
        self.apply_remote_policy_bytes(trimmed, &body).await
    }

    pub(crate) async fn apply_remote_policy_bytes(
        &self,
        trimmed: String,
        body: &[u8],
    ) -> RouteResult<ScoringPolicyDocument> {
        let policy: ScoringPolicy = serde_json::from_slice(body).map_err(|e| {
            RouteError::new(FailureStage::SchemaGuard, "远程策略包 JSON 结构无效")
                .with_detail(e.to_string())
        })?;
        net_probe::scoring::validate_scoring_policy(&policy)
            .map_err(|msg| RouteError::new(FailureStage::SchemaGuard, msg))?;

        let doc = ScoringPolicyDocument {
            policy,
            source: "remote_updated".to_string(),
            remote_url: Some(trimmed.clone()),
            updated_at: Some(Utc::now().to_rfc3339()),
        };

        {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            vault::save_json_atomic(&guard.paths.scoring_policy_file, &doc)?;
            guard.scoring_policy = doc.clone();
            self.invalidate_ai_report(&mut guard);
            self.notify_eval_auto_locked(&guard);
            guard.edit_settings(|s| s.scoring_policy_url = Some(trimmed))?;
        }
        Ok(doc)
    }

    pub async fn reset_scoring_policy(&self) -> RouteResult<ScoringPolicyDocument> {
        let doc = ScoringPolicyDocument {
            policy: ScoringPolicy::builtin_v3(),
            source: "builtin".to_string(),
            remote_url: None,
            updated_at: None,
        };
        {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            if let Err(err) = std::fs::remove_file(&guard.paths.scoring_policy_file)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(RouteError::new(FailureStage::StorageIo, err.to_string()));
            }
            guard.scoring_policy = doc.clone();
            self.invalidate_ai_report(&mut guard);
            self.notify_eval_auto_locked(&guard);
        }
        Ok(doc)
    }

    pub async fn set_scoring_profile_mode(
        &self,
        mode: ScoringProfileMode,
    ) -> RouteResult<EvalStateSnapshot> {
        let _op = self.op_lock.lock().await;
        let mut settings = self.get_settings().await;
        if settings.scoring_profile_mode != mode {
            settings.scoring_profile_mode = mode;
            self.update_settings_locked(settings).await?;
        }
        Ok(self.get_eval_state().await)
    }

    pub(crate) fn invalidate_eval_history_cache(&self) {
        if let Ok(mut slot) = self.eval_history_cache.write() {
            *slot = None;
        }
    }

    pub async fn latest_eval_history(&self) -> Arc<EvalHistorySnapshot> {
        let now = Utc::now();
        if let Ok(slot) = self.eval_history_cache.read()
            && let Some(cached) = slot.as_ref()
            && cached.next_expiry.is_none_or(|exp| now < exp)
        {
            return cached.snapshot.clone();
        }
        // Hold the read lock across build + cache store so a concurrent writer
        // cannot invalidate the cache before this older snapshot is installed.
        let data = self.data.read().await;
        let now = Utc::now();
        let cutoff = now - chrono::Duration::hours(HISTORY_WINDOW_HOURS);
        let mut points = data.eval_history.points.clone();
        let mut guard_events = data.eval_history.guard_events.clone();
        let earliest_pt = prune_series(&mut points, MAX_HISTORY_POINTS, cutoff, now, |p| {
            &p.timestamp
        });
        let earliest_ev = prune_series(
            &mut guard_events,
            MAX_GUARD_EVENTS,
            cutoff,
            now,
            |e| &e.timestamp,
        );
        let earliest = match (earliest_pt, earliest_ev) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let next_expiry = earliest.map(|t| t + chrono::Duration::hours(HISTORY_WINDOW_HOURS));
        let node_stats = compute_node_eval_stats(&points);
        let snapshot = Arc::new(EvalHistorySnapshot {
            points,
            node_stats,
            guard_events,
        });
        if let Ok(mut slot) = self.eval_history_cache.write() {
            *slot = Some(CachedEvalHistory {
                next_expiry,
                snapshot: snapshot.clone(),
            });
        }
        snapshot
    }

    pub async fn get_eval_history(&self) -> EvalHistorySnapshot {
        self.latest_eval_history().await.as_ref().clone()
    }

    pub async fn clear_eval_history(&self) -> RouteResult<EvalHistorySnapshot> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        let mut cleared = StoredEvalHistory::default();
        cleared.persist(&guard.paths.eval_history_file)?;
        guard.eval_history = cleared;
        guard.eval_history_generation = guard.eval_history_generation.wrapping_add(1);
        guard.previous_ai_report = None;
        guard.last_guard_event = None;
        guard.ai_guard.trends.clear();
        guard.ai_guard.advice = None;
        guard.ai_guard.streak = None;
        guard.consecutive_guard_breaches = 0;
        self.invalidate_eval_history_cache();
        self.publish_eval_locked(&mut guard);
        Ok(EvalHistorySnapshot::default())
    }

    /// This shortcut is manual. Never guess a proxy group from its name or latency.
    pub async fn switch_ai_group_to_best_node(&self, expected: &str) -> RouteResult<String> {
        let _op = self.op_lock.lock().await;
        let stale = || {
            RouteError::new(
                FailureStage::ApiProbe,
                "暂无经验证的候选节点，请在代理节点中手动选择",
            )
        };
        let route = self.data.read().await.eval_route;
        let path = self.guard_path(route).await.ok_or_else(stale)?;
        let data = self.data.read().await;
        let advice = data.ai_guard.advice.as_ref().ok_or_else(stale)?;
        let candidate = advice.candidate.clone().ok_or_else(stale)?;
        if crate::chain::pending(&data.paths)
            || data.eval_running
            || data.eval_route != route
            || advice.reason != "suggest"
            || advice.id != expected
            || !path.confirms(&data, advice, &candidate)
        {
            return Err(stale());
        }
        drop(data);
        self.select_proxy_locked(&path.group, &candidate).await?;
        Ok(format!("已手动切换到 {candidate}，自动切换已暂停"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::RoutingMode;

    #[tokio::test]
    async fn network_burst_retains_only_a_display_copy_and_requests_one_retest() {
        use macos_net::watcher::NetworkChangeEvent::InterfaceOrWifiChanged;
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::vault::VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let report = serde_json::from_value(serde_json::json!({
            "via_proxy": true, "network_score": 84, "services": [],
            "risk_score": 0, "risk_label": "", "risk_reasons": [],
            "env_consistency": {"notes":[]}, "generated_at": "2026-12-16T06:34:11Z"
        }))
        .unwrap();
        let before = {
            let mut data = app.data.write().await;
            data.cached_ai_report = Some(report);
            app.publish_eval_locked(&mut data)
        };
        for _ in 0..10 {
            app.handle_network_change(macos_net::watcher::NetworkChangeEvent::WifiMetadataChanged)
                .await;
        }
        let quiet = app.get_eval_state().await;
        assert_eq!(quiet.route, before.route);
        assert_eq!(quiet.revision, before.revision);
        assert_eq!(quiet.report.unwrap().network_score, 84);
        let wait = || tokio::time::timeout(Duration::from_millis(20), app.eval_trigger.notified());
        assert!(wait().await.is_err());
        for key in [
            "State:/Network/Global/DNS",
            "State:/Network/Global/IPv4",
            "State:/Network/Global/IPv6",
            "State:/Network/Interface/en0/AirPort",
        ] {
            app.handle_network_change(InterfaceOrWifiChanged(vec![key.into()]))
                .await;
            let state = app.get_eval_state().await;
            assert!(state.report.is_none());
            assert_eq!(state.previous_report.unwrap().network_score, 84);
            assert!(app.get_cached_ai_readiness().await.is_none());
        }
        assert!(wait().await.is_ok());
        assert!(wait().await.is_err());
        app.set_eval_interval(0).await.unwrap();
        // Consume the settings notification before checking manual-only mode.
        assert!(wait().await.is_ok());
        app.handle_network_change(InterfaceOrWifiChanged(vec![]))
            .await;
        assert!(wait().await.is_err());
        app.clear_eval_history().await.unwrap();
        assert!(app.get_eval_state().await.previous_report.is_none());
    }

    #[tokio::test]
    async fn route_generation_ignores_unrelated_snapshots_but_tracks_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::vault::VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let mut events = app.subscribe_eval_state();
        let mut data = app.data.write().await;
        let original = data.eval_route;
        app.publish_locked(&mut data);
        assert_eq!(data.eval_route, original);
        assert!(events.try_recv().is_err());

        data.eval_running = true;
        for mode in [RoutingMode::Global, RoutingMode::Rule] {
            data.snapshot.routing_mode = mode;
            app.publish_locked(&mut data);
            let event = events.try_recv().unwrap();
            assert!(event.running && event.report.is_none());
        }
        assert_ne!(data.eval_route, original);
        let before_node = data.eval_route;
        app.invalidate_eval_route(&mut data);
        assert_ne!(data.eval_route, before_node);
    }

    #[tokio::test]
    async fn prunes_stale_history_and_computes_node_stats() {
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::hours(30)).to_rfc3339();
        let fresh_ts = (now - chrono::Duration::minutes(10)).to_rfc3339();

        let mut hist = StoredEvalHistory {
            points: vec![
                EvalHistoryPoint {
                    timestamp: old_ts,
                    exit_ip: Some("1.1.1.1".into()),
                    country_code: Some("US".into()),
                    node_key: None,
                    samples: vec![],
                    active_ai_node: Some("Old-Node".into()),
                    network_score: 90,
                    claude_score: 90,
                    gpt_score: 90,
                    gemini_score: 90,
                    antigravity_score: 90,
                    avg_latency_ms: Some(150),
                    cf_challenged: false,
                    scoring_mode: ScoringProfileMode::Balanced,
                },
                EvalHistoryPoint {
                    timestamp: fresh_ts.clone(),
                    exit_ip: Some("2.2.2.2".into()),
                    country_code: Some("SG".into()),
                    node_key: Some("SG-01".into()),
                    samples: vec![core_model::probe::ServiceSample {
                        verified: true,
                        score: 62,
                        phase: "challenge".into(),
                        ..Default::default()
                    }],
                    active_ai_node: Some("SG-01".into()),
                    network_score: 60,
                    claude_score: 50,
                    gpt_score: 62,
                    gemini_score: 66,
                    antigravity_score: 70,
                    avg_latency_ms: Some(500),
                    cf_challenged: true,
                    scoring_mode: ScoringProfileMode::Balanced,
                },
                EvalHistoryPoint {
                    timestamp: fresh_ts,
                    exit_ip: Some("3.3.3.3".into()),
                    country_code: Some("US".into()),
                    node_key: Some("US-Res".into()),
                    samples: vec![core_model::probe::ServiceSample {
                        verified: true,
                        score: 94,
                        phase: "http".into(),
                        ..Default::default()
                    }],
                    active_ai_node: Some("US-Res".into()),
                    network_score: 94,
                    claude_score: 96,
                    gpt_score: 96,
                    gemini_score: 92,
                    antigravity_score: 92,
                    avg_latency_ms: Some(260),
                    cf_challenged: false,
                    scoring_mode: ScoringProfileMode::Balanced,
                },
            ],
            ..Default::default()
        };

        let dir = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(dir.path().into()).unwrap();
        hist.persist(&paths.eval_history_file).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let read = || {
            vault::load_json_or_default::<StoredEvalHistory>(&paths.eval_history_file)
                .unwrap()
                .points
                .len()
        };
        {
            let mut data = app.data.write().await;
            expire(&mut data, Utc::now()).unwrap();
            assert_eq!(read(), 2);
            expire(&mut data, now + chrono::Duration::hours(25)).unwrap();
            assert_eq!(read(), 0);
            assert!(data.eval_history.points.is_empty());
        }
        let mut future = hist.points[0].clone();
        future.timestamp = (now + chrono::Duration::minutes(1)).to_rfc3339();
        hist.points.push(future);
        prune_history(&mut hist, now);
        assert_eq!(
            hist.points.len(),
            2,
            "only samples in the last 24h are valid"
        );

        let stats = compute_node_eval_stats(&hist.points);
        assert_eq!(stats.len(), 2);
        assert_eq!(stats[0].node_name, "US-Res");
        assert!(stats.iter().all(|s| s.exit_ip.is_none()));
        assert_eq!(stats[0].avg_ai_score, 94);
        assert_eq!(stats[0].waf_trigger_rate, 0.0);
        assert_eq!(stats[1].node_name, "SG-01");
        assert_eq!(stats[1].waf_trigger_rate, 1.0);

        let mut older = hist.points[0].clone();
        let mut newer = older.clone();
        older.timestamp = "2026-12-16T15:00:00+08:00".into();
        newer.timestamp = "2026-12-16T07:00:00.100Z".into();
        hist.points = vec![newer.clone(), older];
        prune_history(&mut hist, "2026-12-16T08:00:00Z".parse().unwrap());
        assert_eq!(hist.points.last().unwrap().timestamp, newer.timestamp);
        hist.points.reverse();
        assert_eq!(
            compute_node_eval_stats(&hist.points)[0].last_seen,
            newer.timestamp
        );
    }

    #[tokio::test]
    async fn required_policy_proxy_never_falls_back_to_direct() {
        let dir = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let err = app
            .update_scoring_policy_from_url("https://example.invalid/policy".into(), true)
            .await
            .unwrap_err();
        assert!(err.message.contains("请先启动内核"));
    }

    #[test]
    fn remote_policy_url_validator_blocks_ssrf_and_downgrade_vectors() {
        for bad in [
            "http://example.com/policy.json",
            "https://localhost/policy.json",
            "https://localhost./policy.json",
            "https://api.localhost/policy.json",
            "https://printer.local/policy.json",
            "https://meta.internal/policy.json",
            "https://127.0.0.1/policy.json",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/policy.json",
            "https://[::ffff:127.0.0.1]/policy.json",
            "https://[::ffff:169.254.169.254]/policy.json",
            "https://user:pass@example.com/policy.json",
        ] {
            let parsed = url::Url::parse(bad).unwrap();
            assert!(
                validate_remote_policy_url(&parsed).is_err(),
                "expected rejection for {bad}"
            );
        }
        let ok = url::Url::parse("https://cdn.example.com/policy.json").unwrap();
        assert!(validate_remote_policy_url(&ok).is_ok());
    }

    #[tokio::test]
    async fn e10_remote_policy_bytes_and_startup_load_enforce_v3_1_and_preserve_state() {
        let dir = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(dir.path().into()).unwrap();

        // 1) Startup fallback on invalid on-disk policies (missing version, old v3.0, v99.0, bad penalty, corrupt JSON)
        for bad_doc in [
            r#"{"policy":{"jitter_max_penalty":12},"source":"local_custom","remote_url":null,"updated_at":null}"#.to_string(),
            serde_json::json!({
                "policy": { "version": "v3.0", "jitter_max_penalty": 12 },
                "source": "local_custom",
                "remote_url": null,
                "updated_at": null
            })
            .to_string(),
            serde_json::json!({
                "policy": { "version": "v99.0", "jitter_max_penalty": 12 },
                "source": "remote_updated",
                "remote_url": "https://cdn.example.com/p.json",
                "updated_at": null
            })
            .to_string(),
            serde_json::json!({
                "policy": { "version": "v3.1", "proxy_or_tor_penalty": 101 },
                "source": "local_custom",
                "remote_url": null,
                "updated_at": null
            })
            .to_string(),
            "{not-valid-json".to_string(),
        ] {
            std::fs::write(&paths.scoring_policy_file, &bad_doc).unwrap();
            let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
            let active = app.get_scoring_policy().await;
            assert_eq!(active.source, "builtin");
            assert_eq!(active.policy.version, net_probe::scoring::SCORING_ENGINE_VERSION);
            assert_eq!(
                active.policy.jitter_max_penalty,
                ScoringPolicy::builtin_v3().jitter_max_penalty
            );
            // Startup fallback must not clobber the existing file on disk.
            assert_eq!(
                std::fs::read_to_string(&paths.scoring_policy_file).unwrap(),
                bad_doc
            );
        }

        // 2) Valid v3.1 custom weights survive startup load intact
        let mut custom = ScoringPolicy::builtin_v3();
        custom.claude_hosting_penalty = 23;
        let custom_doc = ScoringPolicyDocument {
            policy: custom.clone(),
            source: "local_custom".into(),
            remote_url: None,
            updated_at: Some("2026-12-23T10:00:00Z".into()),
        };
        vault::save_json_atomic(&paths.scoring_policy_file, &custom_doc).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let loaded = app.get_scoring_policy().await;
        assert_eq!(loaded.source, "local_custom");
        assert_eq!(loaded.policy.claude_hosting_penalty, 23);
        let saved_bytes = std::fs::read(&paths.scoring_policy_file).unwrap();

        // 3) Remote JSON equivalent path rejects invalid version/missing version/bad penalty without overwriting
        let before_route = app.data.read().await.eval_route;
        for bad_remote in [
            r#"{"claude_hosting_penalty":15}"#.to_string(),
            serde_json::json!({"version": "v3.0", "claude_hosting_penalty": 15}).to_string(),
            serde_json::json!({"version": "v99.0", "claude_hosting_penalty": 15}).to_string(),
            serde_json::json!({"version": "v3.1", "timezone_mismatch_penalty": -1}).to_string(),
        ] {
            let err = app
                .apply_remote_policy_bytes(
                    "https://cdn.example.com/bad-policy.json".into(),
                    bad_remote.as_bytes(),
                )
                .await;
            assert!(err.is_err());
            assert_eq!(app.data.read().await.eval_route, before_route);
            assert_eq!(app.get_scoring_policy().await.source, "local_custom");
            assert_eq!(app.get_scoring_policy().await.policy.claude_hosting_penalty, 23);
            assert_eq!(std::fs::read(&paths.scoring_policy_file).unwrap(), saved_bytes);
            assert!(app.get_settings().await.scoring_policy_url.is_none());
        }

        // 4) Valid remote v3.1 JSON updates active policy, file, settings URL, and advances route
        let mut remote_policy = ScoringPolicy::builtin_v3();
        remote_policy.claude_hosting_penalty = 27;
        let updated = app
            .apply_remote_policy_bytes(
                "https://cdn.example.com/v3.1.json".into(),
                serde_json::to_vec(&remote_policy).unwrap().as_slice(),
            )
            .await
            .unwrap();
        assert_eq!(updated.source, "remote_updated");
        assert_eq!(updated.policy.claude_hosting_penalty, 27);
        assert_ne!(app.data.read().await.eval_route, before_route);
        assert_eq!(
            app.get_settings().await.scoring_policy_url.as_deref(),
            Some("https://cdn.example.com/v3.1.json")
        );
    }

    #[tokio::test]
    #[ignore = "manual CPU microbenchmark, run with --release --ignored --nocapture"]
    async fn bench_eval_history() {
        use std::hint::black_box;
        let dir = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let now = Utc::now();
        {
            let mut data = app.data.write().await;
            data.eval_history.points = (0..300)
                .map(|i| {
                    let node = format!("SG-{:02}", i % 5);
                    EvalHistoryPoint {
                        timestamp: (now - chrono::Duration::minutes(300 - i)).to_rfc3339(),
                        exit_ip: Some(format!("203.0.113.{}", (i % 5) + 1)),
                        country_code: Some("SG".into()),
                        node_key: Some(format!("key-{node}")),
                        active_ai_node: Some(node),
                        network_score: 88,
                        claude_score: 86,
                        gpt_score: 89,
                        gemini_score: 85,
                        antigravity_score: 90,
                        avg_latency_ms: Some(180),
                        cf_challenged: i % 17 == 0,
                        scoring_mode: ScoringProfileMode::Balanced,
                        samples: ["claude", "openai", "gemini", "antigravity"]
                            .map(|svc| core_model::probe::ServiceSample {
                                service: svc.into(),
                                score: 87,
                                transport_score: Some(87),
                                phase: if i % 17 == 0 { "challenge" } else { "http" }.into(),
                                reachable: 3,
                                total: 3,
                                p50_ms: Some(180),
                                p95_ms: Some(210),
                                verified: true,
                            })
                            .into(),
                    }
                })
                .collect();
            app.invalidate_eval_history_cache();
        }
        let warm = app.latest_eval_history().await;
        let baseline_bytes = {
            let mut history = app.data.read().await.eval_history.clone();
            prune_history(&mut history, Utc::now());
            let node_stats = compute_node_eval_stats(&history.points);
            serde_json::to_vec(&EvalHistorySnapshot {
                points: history.points,
                node_stats,
                guard_events: history.guard_events,
            })
            .unwrap()
        };
        assert_eq!(baseline_bytes, serde_json::to_vec(warm.as_ref()).unwrap());

        const N: u128 = 2_000;
        let mut timings = [Vec::new(), Vec::new()];
        for round in 0..9 {
            for j in 0..2 {
                let path = (round + j) % 2;
                let start = std::time::Instant::now();
                for _ in 0..N {
                    if path == 0 {
                        let mut history = app.data.read().await.eval_history.clone();
                        prune_history(&mut history, Utc::now());
                        let node_stats = compute_node_eval_stats(&history.points);
                        black_box(EvalHistorySnapshot {
                            points: history.points,
                            node_stats,
                            guard_events: history.guard_events,
                        });
                    } else {
                        black_box(app.latest_eval_history().await);
                    }
                }
                timings[path].push(start.elapsed().as_nanos() as f64 / N as f64);
            }
        }
        let [before, after] = timings.map(|mut v| {
            v.sort_by(f64::total_cmp);
            v[4]
        });
        println!(
            "eval_history bytes={} before={before:.1}ns after={after:.1}ns ratio={:.2}",
            baseline_bytes.len(),
            before / after
        );
    }
}
