//! Guard suggestions require the same service, runtime, network and policy.
//! Never compare a direct probe with a proxy, or a display-smoothed score with a new sample.
mod execute;
mod path;
#[cfg(test)]
mod tests;
mod trends;

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use core_model::probe::{GuardAdvice, ServiceSample};
use core_model::{
    AiEndpointProbe, AiReadinessReport, AiServiceReadiness, AutoGuardConfig, AutoGuardEvent,
    EvalHistoryPoint, EvalStateSnapshot, FailureStage, RouteError, RouteResult,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{Orchestrator, OrchestratorData, eval_engine::prune_history, vault};

use path::GuardPath;
pub(crate) use path::observe;

pub(crate) struct GuardState {
    network: Uuid,
    pub(crate) trends: trends::Window,
    pub(crate) advice: Option<GuardAdvice>,
    pub(crate) streak: Option<(String, String)>,
}

impl Default for GuardState {
    fn default() -> Self {
        Self {
            network: Uuid::new_v4(),
            trends: Default::default(),
            advice: None,
            streak: None,
        }
    }
}

struct Sha256Writer(Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn digest(data: impl Serialize) -> String {
    let mut writer = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut writer, &data).expect("guard scope is JSON-serializable");
    hex::encode(writer.0.finalize())
}

// Kept out of exportable app settings and user-clearable history. A stale
// auto_switch flag alone must never arm a selector after an upgrade/import.
#[derive(Default, Serialize, Deserialize)]
struct Gate {
    authorized: Option<String>,
    attempts: HashMap<String, Vec<DateTime<Utc>>>,
}

impl Gate {
    fn read(data: &OrchestratorData) -> RouteResult<Self> {
        vault::load_json_or_default(&data.paths.root.join("ai-guard.json"))
    }

    fn save(&self, data: &OrchestratorData) -> RouteResult<()> {
        vault::save_json_atomic(&data.paths.root.join("ai-guard.json"), self)
    }

    fn available(&self, group: &str, now: DateTime<Utc>) -> bool {
        let Some(attempts) = self.attempts.get(group) else {
            return true;
        };
        let ages = attempts.iter().map(|ts| (now - *ts).num_seconds());
        ages.clone().all(|s| s >= 180) && ages.filter(|&s| s < 3600).count() < 2
    }
}

fn transport(e: &AiEndpointProbe) -> Option<&'static str> {
    if e.reachable || e.status_code.is_some() {
        return None;
    }
    match e.error.as_deref()? {
        "DNS" => Some("dns"),
        "TLS" => Some("tls"),
        "Timeout" | "Connect" => Some("connect"),
        _ => None,
    }
}

/// Computes a pure transport-layer score (0..=100) from endpoint reachability and latency only,
/// completely isolated from IP reputation, GeoIP, hosting, DNSBL, and WAF display penalties.
fn pure_transport_score(endpoints: &[AiEndpointProbe]) -> u8 {
    if endpoints.is_empty() {
        return 0;
    }
    let reachable = endpoints.iter().filter(|ep| ep.reachable).count();
    if reachable == 0 {
        return 0;
    }
    let base = ((reachable as f64 / endpoints.len() as f64) * 100.0).round() as i32;
    let reachable_ms: Vec<u64> = endpoints
        .iter()
        .filter(|ep| ep.reachable)
        .filter_map(|ep| ep.latency_ms)
        .collect();
    let latency_penalty = if reachable_ms.is_empty() {
        0
    } else {
        let avg = reachable_ms.iter().sum::<u64>() / reachable_ms.len() as u64;
        if avg <= 400 {
            0
        } else {
            let ratio = ((avg - 400) as f64 / (2600.0 - 400.0)).clamp(0.0, 1.0);
            (ratio * 12.0).round() as i32
        }
    };
    (base - latency_penalty).clamp(0, 100) as u8
}

fn summarize(svc: &AiServiceReadiness, path: Option<&GuardPath>) -> ServiceSample {
    let endpoints = &svc.endpoints;
    let mut times: Vec<_> = endpoints
        .iter()
        .filter(|ep| ep.reachable)
        .filter_map(|ep| ep.latency_ms)
        .collect();
    times.sort_unstable();
    let percentile = |p: usize| {
        times
            .get((times.len() * p).div_ceil(100).saturating_sub(1))
            .copied()
    };
    let reachable = endpoints.iter().filter(|ep| ep.reachable).count();
    let failed = endpoints.iter().find(|ep| transport(ep).is_some());
    let phase = if matches!(
        svc.official_indicator.as_deref(),
        Some("major" | "minor" | "critical")
    ) || endpoints
        .iter()
        .any(|e| matches!(e.status_code, Some(500..=599)))
    {
        "provider"
    } else if svc.cf_challenged || endpoints.iter().any(|e| e.cf_mitigated.is_some()) {
        "challenge"
    } else if endpoints.iter().any(|e| e.status_code == Some(429)) {
        "rate"
    } else if endpoints
        .iter()
        .any(|e| e.geo_blocked || e.status_code == Some(403))
    {
        "forbidden"
    } else if let Some(phase) = failed.and_then(transport) {
        phase
    } else if endpoints.iter().any(|e| e.status_code == Some(401)) {
        "auth"
    } else if reachable > 0 {
        "http"
    } else {
        "unknown"
    };
    let verified = path.is_some_and(|p| {
        !endpoints.is_empty()
            && endpoints.iter().all(|e| p.targets.contains_key(&e.host))
            && failed.map_or_else(
                || endpoints.iter().all(|e| p.saw(&e.host)),
                |e| p.saw(&e.host),
            )
    });
    ServiceSample {
        service: svc.id.clone(),
        score: svc.score,
        transport_score: Some(pure_transport_score(endpoints)),
        phase: phase.into(),
        reachable,
        total: endpoints.len(),
        p50_ms: percentile(50),
        p95_ms: percentile(95),
        verified,
    }
}

pub(crate) fn samples(report: &AiReadinessReport, path: Option<&GuardPath>) -> Vec<ServiceSample> {
    report
        .services
        .iter()
        .map(|svc| summarize(svc, path.filter(|_| report.via_proxy)))
        .collect()
}

fn candidate(
    path: &GuardPath,
    points: &[EvalHistoryPoint],
    current: &ServiceSample,
    threshold: u8,
    now: DateTime<Utc>,
) -> Option<(String, u8, usize)> {
    // Restored history and wall-clock adjustments can put the newest sample
    // anywhere in the file. Conflicting evidence at one instant disqualifies it.
    #[derive(PartialEq, Eq)]
    struct Observation {
        score: u8,
        healthy: bool,
    }
    type Series = std::collections::BTreeMap<DateTime<Utc>, Observation>;
    let mut groups: HashMap<&str, Series> = HashMap::new();
    for point in points {
        let Some(key) = point.node_key.as_deref() else {
            continue;
        };
        let Ok(ts) = DateTime::parse_from_rfc3339(&point.timestamp) else {
            continue;
        };
        let age = now - ts.with_timezone(&Utc);
        if age < chrono::Duration::zero() || age > chrono::Duration::minutes(30) {
            continue;
        }
        let Some(sample) = point
            .samples
            .iter()
            .find(|s| s.service == current.service && s.verified)
        else {
            continue;
        };
        // Pre-isolation samples remain readable, but cannot authorize a switch.
        let ctrl = sample.transport_score.unwrap_or_default();
        let observation = Observation {
            score: ctrl,
            healthy: sample.transport_score.is_some()
                && ctrl <= 100
                && sample.total > 0
                && sample.reachable == sample.total
                && matches!(sample.phase.as_str(), "http" | "auth"),
        };
        groups
            .entry(key)
            .or_default()
            .entry(ts.with_timezone(&Utc))
            .and_modify(|prev| {
                if *prev != observation {
                    prev.healthy = false;
                }
            })
            .or_insert(observation);
    }
    if groups.is_empty() {
        return None;
    }
    path.members
        .iter()
        .filter(|&node| node != &path.current)
        .filter_map(|node| {
            let key = path.node_key(node);
            let bucket = groups.get(key.as_str())?;
            let (time, latest) = bucket.last_key_value()?;
            if bucket.len() < 3
                || now - *time > chrono::Duration::minutes(10)
                || latest.score < threshold
                || bucket.values().any(|o| !o.healthy)
            {
                return None;
            }
            let mean =
                (bucket.values().map(|s| usize::from(s.score)).sum::<usize>() / bucket.len()) as u8;
            (mean >= threshold.max(current.transport_score?.saturating_add(10)))
                .then(|| (node.clone(), mean, bucket.len()))
        })
        .max_by_key(|(_, score, count)| (*score, *count))
}

/// Both the IPC shortcut and automatic execution re-run eligibility immediately
/// before writing. The recommendation may expire while the UI or network waits.
impl GuardPath {
    pub(crate) fn confirms(
        &self,
        data: &OrchestratorData,
        advice: &GuardAdvice,
        expected: &str,
    ) -> bool {
        if advice.group.as_ref() != Some(&self.group)
            || advice.current.as_ref() != Some(&self.current)
            || advice.candidate.as_deref() != Some(expected)
        {
            return false;
        }
        let Some(failed) = advice
            .samples
            .iter()
            .find(|s| Some(&s.service) == advice.service.as_ref())
        else {
            return false;
        };
        candidate(
            self,
            &data.eval_history.points,
            failed,
            data.state.settings.ai_guard.threshold,
            Utc::now(),
        )
        .is_some_and(|(name, _, _)| name == expected)
    }
}

fn plan(
    data: &mut OrchestratorData,
    path: Option<&GuardPath>,
    samples: Vec<ServiceSample>,
    now: DateTime<Utc>,
) -> GuardAdvice {
    let cfg = &data.state.settings.ai_guard;
    let gate = Gate::read(data).ok();
    let armed = cfg.enabled
        && !crate::chain::pending(&data.paths)
        && cfg.auto_switch
        && path.is_some_and(|p| {
            gate.as_ref().and_then(|g| g.authorized.as_ref()) == Some(&p.group_id)
        });
    let mut advice = GuardAdvice {
        id: Uuid::new_v4().to_string(),
        group: path.map(|p| p.group.clone()),
        current: path.map(|p| p.current.clone()),
        samples,
        armed,
        ..GuardAdvice::default()
    };
    let breach = advice
        .samples
        .iter()
        .filter(|s| {
            s.total > 0
                && s.transport_score.is_some_and(|score| score < cfg.threshold)
                && matches!(s.phase.as_str(), "connect" | "tls" | "dns")
        })
        .min_by_key(|s| s.transport_score);
    let control = breach.is_some_and(|failed| {
        advice
            .samples
            .iter()
            .any(|s| {
                s.service != failed.service
                    && s.reachable > 0
                    && !matches!(s.phase.as_str(), "provider" | "challenge")
            })
    });
    let streak = breach
        .filter(|b| cfg.enabled && control && b.verified)
        .and_then(|b| path.map(|p| (p.node_key(&p.current), b.service.clone())));
    data.consecutive_guard_breaches = match &streak {
        None => 0,
        Some(_) if data.ai_guard.streak == streak => {
            data.consecutive_guard_breaches.saturating_add(1)
        }
        Some(_) => 1,
    };
    data.ai_guard.streak = streak;
    advice.service = breach.map(|b| b.service.clone());
    advice.reason = match (path, breach) {
        _ if !cfg.enabled => "off",
        (None, _) => "unverified",
        (_, None) => "stable",
        (_, Some(_)) if !control && advice.samples.iter().any(|s| s.phase == "challenge") => {
            "skipped"
        }
        (_, Some(_)) if !control => "offline",
        (_, Some(b)) if !b.verified => "unverified",
        (_, Some(_)) if data.consecutive_guard_breaches < cfg.consecutive_breaches.max(2) => {
            "observe"
        }
        (Some(p), Some(b)) => {
            if let Some((node, score, count)) =
                candidate(p, &data.eval_history.points, b, cfg.threshold, now)
            {
                advice.candidate = Some(node);
                advice.candidate_samples = count;
                advice.candidate_score = Some(score);
                if !armed {
                    "suggest"
                } else if gate.is_none_or(|g| !g.available(&p.group_id, now)) {
                    "cooldown"
                } else {
                    "verify"
                }
            } else {
                "insufficient"
            }
        }
    }
    .into();
    advice
}

impl Orchestrator {
    pub async fn set_ai_guard_config(
        &self,
        mut cfg: AutoGuardConfig,
    ) -> RouteResult<EvalStateSnapshot> {
        let _op = self.op_lock.lock().await;
        let mut data = self.data.write().await;
        cfg.threshold = cfg.threshold.clamp(30, 90);
        cfg.consecutive_breaches = cfg.consecutive_breaches.clamp(2, 5);
        cfg.auto_switch &= cfg.enabled;
        let approval = cfg.approve_advice.take();
        let mut gate = Gate::read(&data)?;
        if cfg.auto_switch && (approval.is_some() || !data.state.settings.ai_guard.auto_switch) {
            let group = data
                .ai_guard
                .advice
                .as_ref()
                .filter(|a| !data.eval_running && Some(&a.id) == approval.as_ref())
                .and_then(|a| a.group.as_ref())
                .zip(data.active_kernel.as_ref())
                .ok_or_else(|| {
                    RouteError::new(FailureStage::ApiProbe, "请先在规则模式下完成专属组检测")
                })?;
            gate.authorized = Some(digest((&group.1.profile_id, group.0)));
        } else if !cfg.auto_switch {
            gate.authorized = None;
        }
        gate.save(&data)?;
        data.edit_settings(|s| s.ai_guard = cfg.clone())?;
        data.consecutive_guard_breaches = 0;
        data.ai_guard.streak = None;
        let active = data.active_kernel.as_ref().map(|k| k.profile_id.clone());
        let pending = crate::chain::pending(&data.paths);
        if let Some(advice) = &mut data.ai_guard.advice {
            advice.id = Uuid::new_v4().to_string();
            advice.armed = cfg.auto_switch && !pending
                && active
                    .zip(advice.group.clone())
                    .is_some_and(|g| Some(digest(g)) == gate.authorized);
            advice.reason = if cfg.enabled { "stable" } else { "off" }.into();
            advice.candidate = None;
        }
        Ok(self.publish_eval_locked(&mut data).as_ref().clone())
    }

    pub(crate) async fn pause_manual_group(&self, group: &str) -> RouteResult<()> {
        let mut data = self.data.write().await;
        if !data.state.settings.ai_guard.auto_switch {
            return Ok(());
        }
        let Ok(mut gate) = Gate::read(&data) else {
            // A corrupt limiter must block automation but never a manual choice.
            data.edit_settings(|s| s.ai_guard.auto_switch = false)?;
            return Ok(());
        };
        if let Some(kernel) = &data.active_kernel
            && gate
                .authorized
                .as_ref()
                .is_none_or(|authorized| *authorized == digest((&kernel.profile_id, group)))
        {
            gate.authorized = None;
            gate.save(&data)?;
            data.edit_settings(|s| s.ai_guard.auto_switch = false)?;
        }
        Ok(())
    }

    pub(crate) async fn record_history_and_run_guard(
        &self,
        report: &AiReadinessReport,
        route: u64,
        auth_generation: u64,
        history_generation: u64,
        path: Option<GuardPath>,
        samples: Vec<ServiceSample>,
    ) {
        let mut data = self.data.write().await;
        if data.eval_route != route
            || data.intel_auth_generation != auth_generation
            || data.eval_history_generation != history_generation
        {
            return;
        }
        let now = Utc::now();
        let attributed = path.as_ref().filter(|_| samples.iter().any(|s| s.verified));
        let point = EvalHistoryPoint {
            timestamp: report.generated_at.clone(),
            // E12: Never persist plaintext exit IPs into eval_history.json.
            exit_ip: None,
            country_code: report
                .exit_geo
                .as_ref()
                .and_then(|g| g.country_code.clone()),
            active_ai_node: attributed.map(|p| p.current.clone()),
            node_key: attributed.map(|p| p.node_key(&p.current)),
            network_score: report.network_score,
            claude_score: report.claude_score,
            gpt_score: report.gpt_score,
            gemini_score: report.gemini_score,
            antigravity_score: report.antigravity_score,
            avg_latency_ms: report.avg_latency_ms,
            cf_challenged: report.services.iter().any(|s| s.cf_challenged),
            scoring_mode: report.scoring_mode,
            samples: samples.clone(),
        };
        data.eval_history.points.push(point);
        prune_history(&mut data.eval_history, now);
        let mut advice = plan(&mut data, attributed, samples, now);
        let OrchestratorData {
            ai_guard,
            eval_history,
            ..
        } = &mut *data;
        advice.trends = ai_guard.trends.record(
            report,
            attributed,
            &advice.samples,
            &eval_history.points,
            now,
        );
        data.ai_guard.advice = Some(advice.clone());
        let record = advice
            .samples
            .iter()
            .find(|s| Some(&s.service) == advice.service.as_ref());
        let send = data.consecutive_guard_breaches
            == data.state.settings.ai_guard.consecutive_breaches.max(2)
            || advice.reason == "verify";
        let mut event = record.filter(|_| send).map(|s| AutoGuardEvent {
            id: Uuid::new_v4().to_string(),
            kind: "alert".into(),
            group_name: advice.group.clone(),
            from_node: advice.current.clone(),
            to_node: advice.candidate.clone(),
            worst_service: s.service.clone(),
            worst_score: s.transport_score.unwrap_or_default(),
            threshold: data.state.settings.ai_guard.threshold,
            message: format!(
                "{} 连续传输异常，当前 {} 分",
                s.service,
                s.transport_score.unwrap_or_default()
            ),
            timestamp: now.to_rfc3339(),
        });
        if let Some(e) = &event {
            save_event(&mut data, e.clone());
        }
        self.invalidate_eval_history_cache();
        if crate::eval_engine::persist_history(&mut data).is_err() {
            data.last_eval_error = Some("未能保存评估记录，已跳过自动切换".into());
            if let Some(state) = &mut data.ai_guard.advice {
                state.reason = "skipped".into();
                state.candidate = None;
            }
            return;
        }
        drop(data);
        if advice.reason != "verify" {
            return;
        }
        let (Some(path), Some(candidate), Some(e)) = (path, advice.candidate, event.as_mut())
        else {
            return;
        };
        let Some(target) = report
            .services
            .iter()
            .find(|s| s.id == e.worst_service)
            .and_then(|s| s.endpoints.iter().find(|ep| transport(ep).is_some()))
            .and_then(|ep| path.targets.get(&ep.host))
        else {
            return;
        };
        self.verify_switch(route, &path, &candidate, target, e)
            .await;
    }
}

fn save_event(data: &mut OrchestratorData, event: AutoGuardEvent) {
    data.last_guard_event = Some(event.clone());
    data.eval_history.guard_events.push(event);
    prune_history(&mut data.eval_history, Utc::now());
}
