use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use core_model::{
    AiReadinessReport, AiServiceDetailReport, AutoGuardConfig, AutoGuardEvent, EvalHistoryPoint,
    EvalHistorySnapshot, EvalStateSnapshot, FailureStage, NodeEvalStats, ProxiesSnapshot,
    RouteError, RouteResult, RoutingMode, ScoringPolicy, ScoringPolicyDocument, ScoringProfileMode,
};
use serde::{Deserialize, Serialize};

use crate::{Orchestrator, vault};

const MAX_HISTORY_POINTS: usize = 300;
const MAX_GUARD_EVENTS: usize = 50;
const HISTORY_WINDOW_HOURS: i64 = 24;
const GUARD_COOLDOWN_SECS: u64 = 180;
const SERVICE_DETAIL_CACHE_TTL_SECS: u64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct StoredEvalHistory {
    #[serde(default)]
    pub(crate) points: Vec<EvalHistoryPoint>,
    #[serde(default)]
    pub(crate) guard_events: Vec<AutoGuardEvent>,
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
    let cutoff = now - chrono::Duration::hours(HISTORY_WINDOW_HOURS);
    hist.points.retain(|p| {
        DateTime::parse_from_rfc3339(&p.timestamp)
            .map(|dt| dt >= cutoff && dt <= now)
            .unwrap_or(false)
    });
    if hist.points.len() > MAX_HISTORY_POINTS {
        let drop_n = hist.points.len() - MAX_HISTORY_POINTS;
        hist.points.drain(0..drop_n);
    }

    hist.guard_events.retain(|e| {
        DateTime::parse_from_rfc3339(&e.timestamp)
            .map(|dt| dt >= cutoff && dt <= now)
            .unwrap_or(false)
    });
    if hist.guard_events.len() > MAX_GUARD_EVENTS {
        let drop_n = hist.guard_events.len() - MAX_GUARD_EVENTS;
        hist.guard_events.drain(0..drop_n);
    }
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

    let mut map: HashMap<String, Acc> = HashMap::new();
    for p in points {
        let key = p
            .active_ai_node
            .clone()
            .or_else(|| p.exit_ip.clone())
            .unwrap_or_else(|| "直连 / 未知出口".to_string());
        let avg_ai = ((u16::from(p.claude_score)
            + u16::from(p.gpt_score)
            + u16::from(p.gemini_score)
            + u16::from(p.antigravity_score))
            / 4) as u8;
        let entry = map.entry(key).or_insert_with(|| Acc {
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
        if p.cf_challenged {
            entry.waf_hits += 1;
        }
        entry.exit_ip = p.exit_ip.clone().or_else(|| entry.exit_ip.clone());
        entry.last_ai = avg_ai;
        entry.last_seen = p.timestamp.clone();
    }

    let mut stats: Vec<NodeEvalStats> = map
        .into_iter()
        .map(|(node_name, acc)| NodeEvalStats {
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

pub(crate) fn select_preferred_ai_group(proxies: &ProxiesSnapshot) -> Option<(String, Option<String>, Vec<String>)> {
    let mut selectors: Vec<_> = proxies
        .groups
        .iter()
        .filter(|g| g.group_type.eq_ignore_ascii_case("selector") && g.all.len() >= 2)
        .collect();
    selectors.sort_by_key(|g| {
        let low = g.name.to_ascii_lowercase();
        if low.contains("ai") {
            0
        } else if low.contains("manual") || low.contains("proxy") || low.contains("节点") {
            1
        } else if low == "global" {
            3
        } else {
            2
        }
    });
    selectors
        .first()
        .map(|g| (g.name.clone(), g.now.clone(), g.all.clone()))
}

pub(crate) fn pick_healthiest_candidate(
    current_node: Option<&str>,
    candidates: &[String],
    proxies: &ProxiesSnapshot,
    node_stats: &[NodeEvalStats],
    threshold: u8,
) -> Option<String> {
    let usable: Vec<&String> = candidates
        .iter()
        .filter(|name| {
            let upper = name.to_ascii_uppercase();
            upper != "DIRECT"
                && upper != "REJECT"
                && current_node.is_none_or(|cur| cur != name.as_str())
        })
        .collect();

    if usable.is_empty() {
        return None;
    }

    // Tier 1: Prefer candidate with proven 24h empirical AI score >= threshold & low WAF rate
    let mut hist_candidates: Vec<(&String, &NodeEvalStats)> = usable
        .iter()
        .filter_map(|&name| {
            let st = node_stats.iter().find(|s| s.node_name == *name)?;
            if st.avg_ai_score >= threshold && st.waf_trigger_rate < 0.5 {
                Some((name, st))
            } else {
                None
            }
        })
        .collect();
    if !hist_candidates.is_empty() {
        hist_candidates.sort_by(|a, b| {
            b.1.avg_ai_score
                .cmp(&a.1.avg_ai_score)
                .then_with(|| {
                    a.1.waf_trigger_rate
                        .partial_cmp(&b.1.waf_trigger_rate)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });
        return Some(hist_candidates[0].0.clone());
    }

    // Tier 2: Fallback to live reachable candidate with lowest measured delay_ms
    let mut live_candidates: Vec<(&String, u64)> = usable
        .iter()
        .filter_map(|&name| {
            let info = proxies.nodes.get(name)?;
            if info.alive == Some(false) {
                return None;
            }
            let ms = info.delay_ms?;
            if ms > 0 { Some((name, ms)) } else { None }
        })
        .collect();
    if !live_candidates.is_empty() {
        live_candidates.sort_by_key(|(_, ms)| *ms);
        return Some(live_candidates[0].0.clone());
    }

    // Tier 3: Any alternative leaf node not marked dead
    usable
        .into_iter()
        .find(|name| proxies.nodes.get(name.as_str()).is_none_or(|n| n.alive != Some(false)))
        .cloned()
}

fn worst_core_ai_pillar(report: &AiReadinessReport) -> (&'static str, u8) {
    let pillars = [
        ("Claude", report.claude_score),
        ("GPT", report.gpt_score),
        ("Gemini", report.gemini_score),
        ("Antigravity", report.antigravity_score),
    ];
    pillars
        .into_iter()
        .min_by_key(|(_, score)| *score)
        .unwrap_or(("AI", report.risk_score))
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

        let proxy_port = if use_local_proxy {
            self.active_mixed_port_nonblocking()
        } else {
            None
        };
        let client = net_probe::build_http_client(proxy_port, 12)?;
        let resp = client.get(&trimmed).send().await.map_err(|e| {
            RouteError::new(FailureStage::NetProbe, "拉取远程评分策略包失败")
                .with_detail(e.to_string())
        })?;
        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                format!("远程策略包返回 HTTP {}", resp.status().as_u16()),
            ));
        }
        let body = resp.text().await.map_err(|e| {
            RouteError::new(FailureStage::NetProbe, "读取远程策略包响应失败")
                .with_detail(e.to_string())
        })?;
        let policy: ScoringPolicy = serde_json::from_str(&body).map_err(|e| {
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
        let mut settings = self.get_settings().await;
        settings.scoring_profile_mode = mode;
        self.update_settings(settings).await?;
        let state = self.get_eval_state().await;
        let _ = self.eval_state_tx.send(state.clone());
        self.eval_trigger.notify_one();
        Ok(state)
    }

    pub async fn set_ai_guard_config(
        &self,
        mut guard_cfg: AutoGuardConfig,
    ) -> RouteResult<EvalStateSnapshot> {
        guard_cfg.threshold = guard_cfg.threshold.clamp(30, 90);
        guard_cfg.consecutive_breaches = guard_cfg.consecutive_breaches.clamp(1, 5);
        let mut settings = self.get_settings().await;
        settings.ai_guard = guard_cfg.clone();
        self.update_settings(settings).await?;
        let state = {
            let mut guard = self.data.write().await;
            if !guard_cfg.enabled {
                guard.consecutive_guard_breaches = 0;
            }
            Self::build_eval_state_locked(&guard)
        };
        let _ = self.eval_state_tx.send(state.clone());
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
        guard.eval_history = StoredEvalHistory::default();
        guard.last_guard_event = None;
        guard.consecutive_guard_breaches = 0;
        vault::save_json_atomic(&guard.paths.eval_history_file, &guard.eval_history)?;
        let eval_state = Self::build_eval_state_locked(&guard);
        let _ = self.eval_state_tx.send(eval_state);
        Ok(EvalHistorySnapshot::default())
    }

    /// Appends a 24h evaluation history point and runs the Engine v3.0 Smart Guard closed loop.
    pub(crate) async fn record_history_and_run_guard(
        &self,
        report: &AiReadinessReport,
    ) -> Option<AutoGuardEvent> {
        // Resolve currently active AI node (non-fatal if kernel is stopped)
        let live_proxies = if self.snapshot_rx.borrow().kernel_ready {
            self.get_proxies().await.ok()
        } else {
            None
        };
        let active_ai_group = live_proxies
            .as_ref()
            .and_then(select_preferred_ai_group);
        let active_ai_node = active_ai_group
            .as_ref()
            .and_then(|(_, now, _)| now.clone());

        let point = EvalHistoryPoint {
            timestamp: report.generated_at.clone(),
            exit_ip: report.exit_geo.as_ref().map(|g| g.ip.clone()),
            country_code: report
                .exit_geo
                .as_ref()
                .and_then(|g| g.country_code.clone()),
            active_ai_node: active_ai_node.clone(),
            network_score: report.network_score,
            claude_score: report.claude_score,
            gpt_score: report.gpt_score,
            gemini_score: report.gemini_score,
            antigravity_score: report.antigravity_score,
            avg_latency_ms: report.avg_latency_ms,
            cf_challenged: report.services.iter().any(|s| s.cf_challenged),
            scoring_mode: report.scoring_mode,
        };

        let (guard_cfg, node_stats, breaches_now, in_cooldown, routing_mode, kernel_ready) = {
            let mut guard = self.data.write().await;
            guard.eval_history.points.push(point);
            prune_history(&mut guard.eval_history, Utc::now());
            let _ = vault::save_json_atomic(&guard.paths.eval_history_file, &guard.eval_history);

            let cfg = guard.state.settings.ai_guard.clone();
            let (_, worst_score) = worst_core_ai_pillar(report);
            if cfg.enabled && worst_score < cfg.threshold {
                guard.consecutive_guard_breaches =
                    guard.consecutive_guard_breaches.saturating_add(1);
            } else {
                guard.consecutive_guard_breaches = 0;
            }
            let cooldown = guard
                .last_guard_action_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(GUARD_COOLDOWN_SECS));
            let stats = compute_node_eval_stats(&guard.eval_history.points);
            (
                cfg,
                stats,
                guard.consecutive_guard_breaches,
                cooldown,
                guard.snapshot.routing_mode,
                guard.snapshot.kernel_ready,
            )
        };

        if !guard_cfg.enabled
            || breaches_now < guard_cfg.consecutive_breaches
            || in_cooldown
        {
            return None;
        }

        let (worst_service, worst_score) = worst_core_ai_pillar(report);
        let now_iso = Utc::now().to_rfc3339();
        let event_id = format!("guard-{}", Utc::now().timestamp_millis());

        let mut event = AutoGuardEvent {
            id: event_id,
            kind: "alert".to_string(),
            group_name: active_ai_group.as_ref().map(|(g, _, _)| g.clone()),
            from_node: active_ai_node.clone(),
            to_node: None,
            worst_service: worst_service.to_string(),
            worst_score,
            threshold: guard_cfg.threshold,
            message: format!(
                "智能守护预警：{worst_service} 连续 {breaches_now} 次跌至 {worst_score} 分（低于阈值 {}）",
                guard_cfg.threshold
            ),
            timestamp: now_iso,
        };

        // Optional closed-loop automatic failover to the healthiest alternative node
        if guard_cfg.auto_switch
            && kernel_ready
            && routing_mode != RoutingMode::Direct
            && let (Some(proxies), Some((group_name, cur_now, all_members))) =
                (live_proxies.as_ref(), active_ai_group.as_ref())
            && let Some(target_node) = pick_healthiest_candidate(
                cur_now.as_deref(),
                all_members,
                proxies,
                &node_stats,
                guard_cfg.threshold,
            )
            && self.select_proxy(group_name, &target_node).await.is_ok()
        {
            event.kind = "auto_switched".to_string();
            event.to_node = Some(target_node.clone());
            event.message = format!(
                "智能守护已自动切换：{worst_service} 连续 {breaches_now} 次低于 {} 分，已将「{group_name}」从 {} 切换至 {target_node}",
                guard_cfg.threshold,
                cur_now.as_deref().unwrap_or("当前节点")
            );
        }

        {
            let mut guard = self.data.write().await;
            guard.last_guard_action_at = Some(Instant::now());
            guard.consecutive_guard_breaches = 0;
            guard.last_guard_event = Some(event.clone());
            guard.eval_history.guard_events.push(event.clone());
            prune_history(&mut guard.eval_history, Utc::now());
            let _ = vault::save_json_atomic(&guard.paths.eval_history_file, &guard.eval_history);
        }

        Some(event)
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
        let (exit_ip, cached_geo, cf_cc, cf_colo) = {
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
            (ip, geo, cc, colo)
        };

        let cache_key = format!(
            "{}:{}",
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
            let actual_key = format!(
                "{}:{}",
                report.exit_ip.as_deref().unwrap_or("auto"),
                port.unwrap_or(0)
            );
            guard
                .service_detail_cache
                .insert(actual_key, (Instant::now(), report.clone()));
            guard
                .service_detail_cache
                .retain(|_, (ts, _)| ts.elapsed() < Duration::from_secs(SERVICE_DETAIL_CACHE_TTL_SECS));
        }

        Ok(report)
    }

    /// One-click repair helper: switches `AI-Exit` (or primary selector group) to the healthiest
    /// alternative candidate based on 24h empirical history or lowest live delay.
    pub async fn switch_ai_group_to_best_node(&self) -> RouteResult<String> {
        if !self.snapshot_rx.borrow().kernel_ready {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                "sing-box 内核未启动，请先启动代理后再切换节点",
            ));
        }
        let proxies = self.get_proxies().await?;
        let Some((group_name, cur_now, all_members)) = select_preferred_ai_group(&proxies) else {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                "未找到可切换的 AI 或主策略组（需至少包含 2 个节点）",
            ));
        };
        let (node_stats, threshold) = {
            let guard = self.data.read().await;
            (
                compute_node_eval_stats(&guard.eval_history.points),
                guard.state.settings.ai_guard.threshold,
            )
        };
        let Some(target) = pick_healthiest_candidate(
            cur_now.as_deref(),
            &all_members,
            &proxies,
            &node_stats,
            threshold,
        ) else {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("策略组「{group_name}」暂无其他可用备选节点"),
            ));
        };

        self.select_proxy(&group_name, &target).await?;
        Ok(format!(
            "已将「{group_name}」从 {} 切换至 {target}，正在自动复测",
            cur_now.as_deref().unwrap_or("当前节点")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::{ProxyGroupInfo, ProxyNodeInfo};

    #[test]
    fn prunes_stale_history_and_computes_node_stats() {
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::hours(30)).to_rfc3339();
        let fresh_ts = (now - chrono::Duration::minutes(10)).to_rfc3339();

        let mut hist = StoredEvalHistory {
            points: vec![
                EvalHistoryPoint {
                    timestamp: old_ts,
                    exit_ip: Some("1.1.1.1".into()),
                    country_code: Some("US".into()),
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
            guard_events: Vec::new(),
        };

        let mut future = hist.points[0].clone();
        future.timestamp = (now + chrono::Duration::minutes(1)).to_rfc3339();
        hist.points.push(future);
        prune_history(&mut hist, now);
        assert_eq!(hist.points.len(), 2, "only samples in the last 24h are valid");

        let stats = compute_node_eval_stats(&hist.points);
        assert_eq!(stats.len(), 2);
        assert_eq!(stats[0].node_name, "US-Res");
        assert_eq!(stats[0].avg_ai_score, 94);
        assert_eq!(stats[0].waf_trigger_rate, 0.0);
        assert_eq!(stats[1].node_name, "SG-01");
        assert_eq!(stats[1].waf_trigger_rate, 1.0);
    }

    #[test]
    fn guard_picks_highest_historical_ai_node_or_fastest_live_fallback() {
        let mut nodes = HashMap::new();
        nodes.insert(
            "SG-Vultr".into(),
            ProxyNodeInfo {
                name: "SG-Vultr".into(),
                node_type: "hysteria2".into(),
                udp: Some(true),
                delay_ms: Some(80),
                alive: Some(true),
            },
        );
        nodes.insert(
            "US-Res".into(),
            ProxyNodeInfo {
                name: "US-Res".into(),
                node_type: "vless".into(),
                udp: Some(true),
                delay_ms: Some(240),
                alive: Some(true),
            },
        );
        nodes.insert(
            "JP-Fast".into(),
            ProxyNodeInfo {
                name: "JP-Fast".into(),
                node_type: "hysteria2".into(),
                udp: Some(true),
                delay_ms: Some(120),
                alive: Some(true),
            },
        );
        let proxies = ProxiesSnapshot {
            groups: vec![ProxyGroupInfo {
                name: "AI-Exit".into(),
                group_type: "Selector".into(),
                now: Some("SG-Vultr".into()),
                all: vec!["SG-Vultr".into(), "US-Res".into(), "JP-Fast".into()],
            }],
            nodes,
        };
        let stats = vec![NodeEvalStats {
            node_name: "US-Res".into(),
            exit_ip: Some("73.15.20.1".into()),
            sample_count: 3,
            avg_ai_score: 94,
            avg_network_score: 92,
            waf_trigger_rate: 0.0,
            last_ai_score: 95,
            last_seen: Utc::now().to_rfc3339(),
        }];

        // With 24h history, US-Res (94 pts) beats JP-Fast even though JP-Fast has lower RTT
        let picked = pick_healthiest_candidate(
            Some("SG-Vultr"),
            &proxies.groups[0].all,
            &proxies,
            &stats,
            60,
        );
        assert_eq!(picked.as_deref(), Some("US-Res"));

        // Without history, fastest live alternative (JP-Fast, 120ms) is chosen
        let fallback = pick_healthiest_candidate(
            Some("SG-Vultr"),
            &proxies.groups[0].all,
            &proxies,
            &[],
            60,
        );
        assert_eq!(fallback.as_deref(), Some("JP-Fast"));
    }
}
