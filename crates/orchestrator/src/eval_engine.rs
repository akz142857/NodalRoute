use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use core_model::{
    AiServiceDetailReport, AutoGuardEvent, EvalHistoryPoint, EvalHistorySnapshot,
    EvalStateSnapshot, FailureStage, NodeEvalStats, RouteError, RouteResult, ScoringPolicy,
    ScoringPolicyDocument, ScoringProfileMode,
};
use serde::{Deserialize, Serialize};

use crate::{Orchestrator, vault};

const MAX_HISTORY_POINTS: usize = 300;
const MAX_GUARD_EVENTS: usize = 50;
const HISTORY_WINDOW_HOURS: i64 = 24;
const SERVICE_DETAIL_CACHE_TTL_SECS: u64 = 120;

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
    hist
}

pub(crate) fn prune_history(hist: &mut StoredEvalHistory, now: DateTime<Utc>) {
    let before = (hist.points.len(), hist.guard_events.len());
    let cutoff = now - chrono::Duration::hours(HISTORY_WINDOW_HOURS);
    hist.points.retain(|p| {
        DateTime::parse_from_rfc3339(&p.timestamp)
            .map(|dt| dt >= cutoff && dt <= now)
            .unwrap_or(false)
    });
    // Sort chronologically so capacity pruning always drops the oldest samples.
    hist.points.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    if hist.points.len() > MAX_HISTORY_POINTS {
        let drop_n = hist.points.len() - MAX_HISTORY_POINTS;
        hist.points.drain(0..drop_n);
    }

    hist.guard_events.retain(|e| {
        DateTime::parse_from_rfc3339(&e.timestamp)
            .map(|dt| dt >= cutoff && dt <= now)
            .unwrap_or(false)
    });
    hist.guard_events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    if hist.guard_events.len() > MAX_GUARD_EVENTS {
        let drop_n = hist.guard_events.len() - MAX_GUARD_EVENTS;
        hist.guard_events.drain(0..drop_n);
    }
    hist.pending_prune |= before != (hist.points.len(), hist.guard_events.len());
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
    struct Acc {
        exit_ip: Option<String>,
        count: usize,
        sum_ai: u64,
        sum_net: u64,
        waf_hits: usize,
        last_ai: u8,
        last_seen: String,
    }

    let mut map: HashMap<(String, String), Acc> = HashMap::new();
    for p in points {
        // Legacy and direct points stay on the trend line. They do not identify a node.
        let (Some(node_key), Some(key)) = (p.node_key.clone(), p.active_ai_node.clone()) else {
            continue;
        };
        // A dedicated group can handle only a subset of the four services.
        let verified = p.samples.iter().filter(|s| s.verified);
        let count = verified.clone().count();
        if count == 0 {
            continue;
        }
        let challenge = verified.clone().any(|s| s.phase == "challenge");
        let avg_ai = (verified.map(|s| usize::from(s.score)).sum::<usize>() / count) as u8;
        let entry = map.entry((node_key, key)).or_insert_with(|| Acc {
            exit_ip: p.exit_ip.clone(),
            count: 0,
            sum_ai: 0,
            sum_net: 0,
            waf_hits: 0,
            last_ai: avg_ai,
            last_seen: p.timestamp.clone(),
        });
        entry.count += 1;
        entry.sum_ai += u64::from(avg_ai);
        entry.sum_net += u64::from(p.network_score);
        if challenge {
            entry.waf_hits += 1;
        }
        if p.timestamp >= entry.last_seen {
            entry.exit_ip = p.exit_ip.clone().or_else(|| entry.exit_ip.clone());
            entry.last_ai = avg_ai;
            entry.last_seen = p.timestamp.clone();
        }
    }

    let mut stats: Vec<NodeEvalStats> = map
        .into_iter()
        .map(|((_, node_name), acc)| NodeEvalStats {
            node_name,
            exit_ip: acc.exit_ip,
            sample_count: acc.count,
            avg_ai_score: (acc.sum_ai / acc.count.max(1) as u64) as u8,
            avg_network_score: (acc.sum_net / acc.count.max(1) as u64) as u8,
            waf_trigger_rate: acc.waf_hits as f64 / acc.count.max(1) as f64,
            last_ai_score: acc.last_ai,
            last_seen: acc.last_seen,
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

        let eval_state = {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            vault::save_json_atomic(&guard.paths.scoring_policy_file, &doc)?;
            guard.scoring_policy = doc.clone();
            self.invalidate_eval_route(&mut guard);
            Self::build_eval_state_locked(&guard)
        };
        let _ = self.eval_state_tx.send(eval_state);
        self.eval_trigger.notify_one();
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
        if parsed.scheme() != "https" {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "远程策略包必须使用 https:// 地址",
            ));
        }
        if let Some(host) = parsed.host_str() {
            let lower = host.to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".local")
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(net_probe::is_bogon_ip)
            {
                return Err(RouteError::new(
                    FailureStage::SchemaGuard,
                    "远程策略包地址不允许指向本机或内网保留地址",
                ));
            }
        }

        let proxy_port = if use_local_proxy {
            self.active_mixed_port_nonblocking()
        } else {
            None
        };
        let client = net_probe::build_http_client(proxy_port, 12)?;
        let mut resp = client.get(&trimmed).send().await.map_err(|e| {
            RouteError::new(FailureStage::NetProbe, "拉取远程评分策略包失败")
                .with_detail(e.without_url().to_string())
        })?;
        if resp.url().scheme() != "https" {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "远程策略包重定向降级到非 HTTPS 地址，已拒绝",
            ));
        }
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
        let policy: ScoringPolicy = serde_json::from_slice(&body).map_err(|e| {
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

        let eval_state = {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            vault::save_json_atomic(&guard.paths.scoring_policy_file, &doc)?;
            guard.scoring_policy = doc.clone();
            self.invalidate_eval_route(&mut guard);
            guard.state.settings.scoring_policy_url = Some(trimmed);
            vault::save_json_atomic(&guard.paths.settings_file, &guard.state.settings)?;
            Self::build_eval_state_locked(&guard)
        };
        let _ = self.eval_state_tx.send(eval_state);
        self.eval_trigger.notify_one();
        Ok(doc)
    }

    pub async fn reset_scoring_policy(&self) -> RouteResult<ScoringPolicyDocument> {
        let doc = ScoringPolicyDocument {
            policy: ScoringPolicy::builtin_v3(),
            source: "builtin".to_string(),
            remote_url: None,
            updated_at: None,
        };
        let eval_state = {
            let _op = self.op_lock.lock().await;
            let mut guard = self.data.write().await;
            if guard.paths.scoring_policy_file.exists() {
                let _ = std::fs::remove_file(&guard.paths.scoring_policy_file);
            }
            guard.scoring_policy = doc.clone();
            self.invalidate_eval_route(&mut guard);
            Self::build_eval_state_locked(&guard)
        };
        let _ = self.eval_state_tx.send(eval_state);
        self.eval_trigger.notify_one();
        Ok(doc)
    }

    pub async fn set_scoring_profile_mode(
        &self,
        mode: ScoringProfileMode,
    ) -> RouteResult<EvalStateSnapshot> {
        let _op = self.op_lock.lock().await;
        let mut settings = self.get_settings().await;
        settings.scoring_profile_mode = mode;
        self.update_settings_locked(settings).await?;
        let state = self.get_eval_state().await;
        let _ = self.eval_state_tx.send(state.clone());
        self.eval_trigger.notify_one();
        Ok(state)
    }

    pub async fn get_eval_history(&self) -> EvalHistorySnapshot {
        // Manual mode can leave the last sample in memory for longer than a day.
        let mut history = self.data.read().await.eval_history.clone();
        prune_history(&mut history, Utc::now());
        let node_stats = compute_node_eval_stats(&history.points);
        EvalHistorySnapshot {
            points: history.points,
            node_stats,
            guard_events: history.guard_events,
        }
    }

    pub async fn clear_eval_history(&self) -> RouteResult<EvalHistorySnapshot> {
        let _op = self.op_lock.lock().await;
        let mut guard = self.data.write().await;
        let mut cleared = StoredEvalHistory::default();
        cleared.persist(&guard.paths.eval_history_file)?;
        guard.eval_history = cleared;
        guard.last_guard_event = None;
        guard.ai_guard.advice = None;
        guard.consecutive_guard_breaches = 0;
        let eval_state = Self::build_eval_state_locked(&guard);
        let _ = self.eval_state_tx.send(eval_state);
        Ok(EvalHistorySnapshot::default())
    }

    /// Deep per-service empirical detail report (RDAP native/broadcast IP, RIPEstat RPKI & BGP
    /// upstream topology, 13-source DNSBL matrix, multi-source geo, and live DNS/UDP leaks).
    /// Cached per exit-IP + proxy-port for 120s so switching between models is instantaneous.
    pub async fn probe_ai_service_detail(
        &self,
        service_id: String,
        force: bool,
    ) -> RouteResult<AiServiceDetailReport> {
        let port = self.active_mixed_port_nonblocking();
        let (route, exit_ip, cached_geo, cf_cc, cf_colo) = {
            let guard = self.data.read().await;
            let rep = guard.cached_ai_report.as_ref();
            let svc = rep.and_then(|r| r.services.iter().find(|s| s.id == service_id));
            let ip = svc
                .and_then(|s| s.exit_ip.clone())
                .or_else(|| rep.and_then(|r| r.exit_geo.as_ref().map(|g| g.ip.clone())));
            let geo = rep.and_then(|r| {
                r.exit_geo
                    .as_ref()
                    .filter(|g| ip.as_deref().is_none_or(|x| x == g.ip))
                    .cloned()
            });
            let cc = svc
                .and_then(|s| s.exit_country_code.clone())
                .or_else(|| geo.as_ref().and_then(|g| g.country_code.clone()));
            let colo = svc
                .and_then(|s| s.exit_colo.clone())
                .or_else(|| rep.and_then(|r| r.cloudflare_colo.clone()));
            (guard.eval_route, ip, geo, cc, colo)
        };

        let cache_key = format!(
            "r{route}:{}:{}",
            exit_ip.as_deref().unwrap_or("auto"),
            port.unwrap_or(0)
        );
        if !force {
            let guard = self.data.read().await;
            if let Some((ts, cached)) = guard.service_detail_cache.get(&cache_key)
                && ts.elapsed() < Duration::from_secs(SERVICE_DETAIL_CACHE_TTL_SECS)
            {
                let mut cloned = cached.clone();
                cloned.service_id = service_id;
                return Ok(cloned);
            }
        }

        let report = net_probe::intel::probe_ai_service_detail(
            &service_id,
            exit_ip.as_deref(),
            cached_geo.as_ref(),
            cf_cc.as_deref(),
            cf_colo.as_deref(),
            port,
            true,
        )
        .await?;

        {
            let mut guard = self.data.write().await;
            if guard.eval_route != route {
                return Err(RouteError::new(
                    FailureStage::NetProbe,
                    "Network route changed during evaluation",
                ));
            }
            let actual_key = format!(
                "{}:{}",
                report.exit_ip.as_deref().unwrap_or("auto"),
                port.unwrap_or(0)
            );
            guard
                .service_detail_cache
                .insert(actual_key, (Instant::now(), report.clone()));
            guard.service_detail_cache.retain(|_, (ts, _)| {
                ts.elapsed() < Duration::from_secs(SERVICE_DETAIL_CACHE_TTL_SECS)
            });
        }

        Ok(report)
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
        if data.eval_running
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
        assert_eq!(stats[0].avg_ai_score, 94);
        assert_eq!(stats[0].waf_trigger_rate, 0.0);
        assert_eq!(stats[1].node_name, "SG-01");
        assert_eq!(stats[1].waf_trigger_rate, 1.0);
    }
}
