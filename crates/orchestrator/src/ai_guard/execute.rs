use std::time::Duration;

use chrono::Utc;
use core_model::{AutoGuardEvent, RouteResult};
use uuid::Uuid;

use super::{Gate, GuardPath, save_event};
use crate::{Orchestrator, OrchestratorData};

const CONTROL: &str = "https://www.cloudflare.com/cdn-cgi/trace";

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Probe {
    Control,
    Web,
    Api,
}

impl Probe {
    pub(super) fn target(url: &str) -> Self {
        if core_model::ScoringPolicy::default_services()
            .into_iter()
            .flat_map(|service| service.endpoints)
            .any(|ep| ep.is_api_endpoint && ep.url == url)
        {
            Self::Api
        } else {
            Self::Web
        }
    }
}

// Independent, non-redirecting requests through the active mixed port only.
// Only the initial transport failure is evidence for starting a switch. An
// ambiguous API denial followed by a failed GET must not trigger a new PUT.
pub(super) async fn health(port: u16, url: &str, probe: Probe) -> Option<bool> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).ok()?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(net_probe::PROBE_USER_AGENT)
        .build()
        .ok()?;
    let resp = client.head(url).send().await.ok()?;
    if resp.headers().contains_key("cf-mitigated") {
        return Some(false);
    }
    if probe != Probe::Api {
        return Some(resp.status().is_success());
    }
    match resp.status().as_u16() {
        200..=299 | 401 | 405 => Some(true),
        // A HEAD response cannot distinguish a regional denial from an API
        // which does not support HEAD. Recheck once within the original budget.
        400 | 403 => {
            drop(resp);
            let retry = tokio::time::timeout_at(deadline, client.get(url).send()).await;
            Some(
                matches!(retry, Ok(Ok(r)) if !r.headers().contains_key("cf-mitigated")
                && matches!(r.status().as_u16(), 200..=299 | 401)),
            )
        }
        _ => Some(false),
    }
}

// Persist the attempt and disarm *before* the PUT: on a crash or an uncertain
// acknowledgement, never issue a second failover. Only verification can re-arm.
fn reserve(data: &OrchestratorData, path: &GuardPath) -> RouteResult<bool> {
    let cfg = &data.state.settings.ai_guard;
    let mut gate = Gate::read(data)?;
    let now = Utc::now();
    if crate::chain::pending(&data.paths) || !cfg.enabled
        || !cfg.auto_switch
        || gate.authorized.as_ref() != Some(&path.group_id)
        || !gate.available(&path.group_id, now)
    {
        return Ok(false);
    }
    gate.authorized = None;
    gate.attempts.retain(|_, times| {
        times.retain(|t| (now - *t).num_seconds() < 3600);
        !times.is_empty()
    });
    gate.attempts
        .entry(path.group_id.clone())
        .or_default()
        .push(now);
    gate.save(data)?;
    Ok(true)
}

fn rearm(data: &OrchestratorData, path: &GuardPath) -> RouteResult<()> {
    let mut gate = Gate::read(data)?;
    gate.authorized = Some(path.group_id.clone());
    gate.save(data)
}

impl Orchestrator {
    pub(super) async fn verify_switch(
        &self,
        route: u64,
        path: &GuardPath,
        candidate: &str,
        target: &str,
        event: &mut AutoGuardEvent,
    ) {
        let (before, control) = tokio::join!(
            health(path.port, target, Probe::target(target)),
            health(path.port, CONTROL, Probe::Control),
        );
        if before.is_none() && control == Some(true) {
            self.switch_and_verify(route, path, candidate, target, CONTROL, event)
                .await;
        }
        let mut data = self.data.write().await;
        if data.eval_route == route
            && let Some(a) = &mut data.ai_guard.advice
            && a.reason == "verify"
        {
            a.reason = "skipped".into();
        }
    }

    pub(super) async fn switch_and_verify(
        &self,
        route: u64,
        path: &GuardPath,
        candidate: &str,
        target: &str,
        control: &str,
        event: &mut AutoGuardEvent,
    ) {
        let (generation, selected) =
            {
                let _op = self.op_lock.lock().await;
                let Some(current) = self.guard_path(route).await else {
                    return;
                };
                if current.scope != path.scope
                    || current.current != path.current
                    || !current.members.iter().any(|n| n == candidate)
                {
                    return;
                }
                let data = self.data.read().await;
                if data.eval_route != route
                    || data.ai_guard.advice.as_ref().is_none_or(|a| {
                        a.reason != "verify" || !current.confirms(&data, a, candidate)
                    })
                    || !reserve(&data, path).unwrap_or(false)
                {
                    return;
                }
                drop(data);
                let put = path.client.select_proxy(&path.group, candidate).await;
                let readback = path.owns(candidate).await;
                let mut data = self.data.write().await;
                if data.eval_route != route {
                    return;
                }
                self.invalidate_eval_route(&mut data);
                (data.eval_route, put.is_ok() && readback)
            };
        // Do not hold the operation mutex across external requests. A manual
        // choice, network change or mode change supersedes the pending decision.
        let improved = if selected {
            let (target, control) = tokio::join!(
                health(path.port, target, Probe::target(target)),
                health(path.port, control, Probe::Control),
            );
            target == Some(true) && control == Some(true)
        } else {
            false
        };

        let _op = self.op_lock.lock().await;
        if self.data.read().await.eval_route != generation {
            return;
        }
        let owned = self
            .guard_path(generation)
            .await
            .is_some_and(|current| current.scope == path.scope && current.current == candidate);
        let rollback = if !improved && owned {
            path.client
                .select_proxy(&path.group, &path.current)
                .await
                .is_ok()
                && path.owns(&path.current).await
        } else {
            false
        };
        let mut data = self.data.write().await;
        if data.eval_route != generation {
            return;
        }
        if !improved && owned {
            self.invalidate_eval_route(&mut data);
        }
        event.id = Uuid::new_v4().to_string();
        event.timestamp = Utc::now().to_rfc3339();
        if improved
            && owned
            && data.state.settings.ai_guard.auto_switch
            && rearm(&data, path).is_ok()
        {
            event.kind = "auto_switched".into();
            event.message = format!("{} 已切换至 {candidate}，目标及对照复测通过", path.group);
        } else {
            if data
                .edit_settings(|s| s.ai_guard.auto_switch = false)
                .is_err()
            {
                data.last_eval_error = Some("自动切换已暂停，未能更新偏好设置".into());
            }
            event.kind = if rollback { "rolled_back" } else { "paused" }.into();
            event.message = if rollback {
                format!("复测未改善，已回退至 {} 并暂停自动切换", path.current)
            } else {
                "无法确认切换结果，已暂停自动切换，请检查当前节点".into()
            };
        }
        save_event(&mut data, event.clone());
        self.invalidate_eval_history_cache();
        if crate::eval_engine::persist_history(&mut data).is_err() {
            data.last_eval_error = Some("未能保存自动切换记录".into());
        }
        self.notify_eval_auto_locked(&data);
    }
}
