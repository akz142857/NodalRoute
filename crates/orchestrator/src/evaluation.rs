use super::*;
use core_model::AiReadinessReport;
use tokio::time::{Duration, Instant};

const SETTLE_QUIET: Duration = Duration::from_secs(2);
const SETTLE_MAX: Duration = Duration::from_secs(8);

/// Guarantees `eval_running` returns to `false` even if the probe task panics (I43).
/// It owns the single-flight permit, so a deferred reset always happens before the
/// next run can set `eval_running = true`; it can never clear a newer run's flag.
struct RunningGuard {
    app: Orchestrator,
    flight: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl RunningGuard {
    fn new(app: Orchestrator, flight: tokio::sync::OwnedMutexGuard<()>) -> Self {
        Self {
            app,
            flight: Some(flight),
        }
    }

    /// Normal completion: the caller already published `running = false`.
    fn disarm(&mut self) {
        self.flight = None;
    }
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        let Some(flight) = self.flight.take() else {
            return;
        };
        if let Ok(mut data) = self.app.data.try_write() {
            data.eval_running = false;
            self.app.publish_eval_locked(&mut data);
            return;
        }
        let app = self.app.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut data = app.data.write().await;
                data.eval_running = false;
                app.publish_eval_locked(&mut data);
                drop(data);
                drop(flight);
            });
        }
    }
}

fn mark_eval_failed(data: &mut OrchestratorData, err: &RouteError) {
    if let Some(mut previous) = data.cached_ai_report.take() {
        previous.mark_evidence_stale();
        data.previous_ai_report = Some(previous);
    }
    data.service_detail_cache.clear();
    data.ai_guard.trends.clear();
    data.ai_guard.advice = None;
    data.ai_guard.streak = None;
    data.consecutive_guard_breaches = 0;
    data.last_eval_error = Some(err.message.clone());
}

impl Orchestrator {
    pub(super) fn notify_eval_auto_locked(&self, data: &OrchestratorData) {
        if data.state.settings.auto_eval_interval_mins > 0 {
            self.eval_trigger.notify_one();
        }
    }

    pub(crate) fn build_eval_state_locked(
        data: &OrchestratorData,
        revision: u64,
    ) -> EvalStateSnapshot {
        EvalStateSnapshot {
            instance_id: data.snapshot.instance_id.clone(),
            revision,
            route: data.eval_route,
            running: data.eval_running,
            interval_mins: data.state.settings.auto_eval_interval_mins,
            engine_version: data.scoring_policy.policy.version.clone(),
            profile_mode: data.state.settings.scoring_profile_mode,
            policy_source: data.scoring_policy.source.clone(),
            guard: data.state.settings.ai_guard.clone(),
            consecutive_breaches: data.consecutive_guard_breaches,
            last_guard_event: data.last_guard_event.clone(),
            guard_advice: data.ai_guard.advice.clone(),
            report: data.cached_ai_report.clone(),
            previous_report: data.previous_ai_report.clone(),
            link_check: data.link_check.clone(),
            link_health: data.link_health.clone(),
            link_monitor_enabled: data.state.settings.link_monitor_enabled.unwrap_or(false),
            last_error: data.last_eval_error.clone(),
        }
    }

    /// All publishers hold the data write lock. Publish a complete immutable
    /// snapshot before releasing it, including when the UI is closed.
    pub(super) fn publish_eval_locked(&self, data: &mut OrchestratorData) -> Arc<EvalStateSnapshot> {
        let revision = self.latest_eval.borrow().revision + 1;
        let state = Arc::new(Self::build_eval_state_locked(data, revision));
        self.latest_eval.send_replace(state.clone());
        // Preserve the per-transition API for existing subscribers. The desktop
        // only needs the latest revision, even after a long AppKit stall.
        if self.eval_state_tx.receiver_count() > 0 {
            let _ = self.eval_state_tx.send(state.as_ref().clone());
        }
        state
    }

    pub fn latest_eval_state(&self) -> Arc<EvalStateSnapshot> {
        self.latest_eval.borrow().clone()
    }

    pub fn watch_eval_state(&self) -> watch::Receiver<Arc<EvalStateSnapshot>> {
        self.latest_eval.subscribe()
    }

    /// Cancel only read-only probes. A switch/rollback that already started
    /// must finish its own verification under the guard protocol.
    pub(super) async fn route_changed(&self, route: u64) {
        let mut rx = self.watch_eval_state();
        let _ = rx.wait_for(|s| s.route != route).await;
    }

    /// A tab can be left open while the same port is reassigned to another node.
    /// Keep AI domain checks for probes which contact protected services.
    pub(super) async fn run_diagnostic<T, F, Fut>(
        &self,
        contacts_ai: bool,
        probe: F,
    ) -> RouteResult<T>
    where
        F: FnOnce(Option<u16>) -> Fut,
        Fut: Future<Output = RouteResult<T>>,
    {
        self.run_checked_diagnostic(
            |data, port| {
                if contacts_ai {
                    data.check_ai_probe(None, port)
                } else {
                    Ok(())
                }
            },
            |port, ()| probe(port),
        )
        .await
    }

    /// Capture permissions and route/auth generations under one lock. Never reuse a permission
    /// granted before a settings or credential change with a newer generation.
    pub(super) async fn run_checked_diagnostic<T, C, Fut>(
        &self,
        check: impl FnOnce(&OrchestratorData, Option<u16>) -> RouteResult<C>,
        probe: impl FnOnce(Option<u16>, C) -> Fut,
    ) -> RouteResult<T>
    where
        Fut: Future<Output = RouteResult<T>>,
    {
        self.run_checked_diagnostic_with_gen(check, |port, ctx, _, _| probe(port, ctx))
            .await
    }

    pub(super) async fn run_checked_diagnostic_with_gen<T, C, Fut>(
        &self,
        check: impl FnOnce(&OrchestratorData, Option<u16>) -> RouteResult<C>,
        probe: impl FnOnce(Option<u16>, C, u64, u64) -> Fut,
    ) -> RouteResult<T>
    where
        Fut: Future<Output = RouteResult<T>>,
    {
        let (route, auth_generation, port, context) = {
            let data = self.data.read().await;
            let port = self.active_mixed_port_nonblocking();
            (
                data.eval_route,
                data.intel_auth_generation,
                port,
                check(&data, port)?,
            )
        };
        let result = tokio::select! {
            biased;
            _ = self.route_changed(route) => return Err(route_error()),
            result = probe(port, context, route, auth_generation) => result,
        };
        let data = self.data.read().await;
        if data.eval_route != route || data.intel_auth_generation != auth_generation {
            return Err(route_error());
        }
        result
    }

    pub fn spawn_ai_readiness_monitor(&self) -> tokio::task::JoinHandle<()> {
        let app = self.clone();
        tokio::spawn(async move {
            let mut settle = true;
            loop {
                let mut requested = Instant::now();
                // Startup and change notifications settle on the trailing edge,
                // capped at SETTLE_MAX so continuous bursts cannot starve evaluation (I43).
                if settle {
                    let deadline = requested + SETTLE_MAX;
                    loop {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        match tokio::time::timeout(
                            SETTLE_QUIET.min(remaining),
                            app.eval_trigger.notified(),
                        )
                        .await
                        {
                            Ok(()) => {
                                // Advance requested so a trigger after an earlier failure
                                // can never coalesce onto that pre-trigger error (I43).
                                requested = Instant::now();
                            }
                            Err(_) => break,
                        }
                    }
                }
                let snapshot = app.latest_eval_state();
                if snapshot.interval_mins != 0 {
                    let _ = app.run_eval(snapshot.route, requested, true).await;
                }
                settle = app.wait_for_periodic_eval().await;
            }
        })
    }

    async fn wait_for_periodic_eval(&self) -> bool {
        // Challenge outcomes are measurements. They must not change the
        // configured sampling cadence or suppress checks of other services.
        let mins = self.latest_eval_state().interval_mins;
        tokio::select! {
            _ = self.eval_trigger.notified() => true,
            _ = tokio::time::sleep(Duration::from_secs(u64::from(mins) * 60)), if mins != 0 => false,
        }
    }

    pub async fn probe_ai_readiness(&self) -> RouteResult<AiReadinessReport> {
        self.run_eval(self.latest_eval_state().route, Instant::now(), false)
            .await
    }

    async fn run_eval(
        &self,
        route: u64,
        requested: Instant,
        automatic: bool,
    ) -> RouteResult<AiReadinessReport> {
        let flight = self.eval_inflight.clone().lock_owned().await;
        let (root, policy, mode, port, probe_control, auth_generation, history_generation) = {
            let mut data = self.data.write().await;
            if data.eval_route != route
                || (automatic && data.state.settings.auto_eval_interval_mins == 0)
            {
                return Err(route_error());
            }
            if let Some((completed, outcome)) = &data.eval_completed_at
                && *completed >= requested
            {
                outcome.clone()?;
                return data.cached_ai_report.clone().ok_or_else(route_error);
            }
            let port = self.active_mixed_port_nonblocking();
            if let Err(err) = data.check_ai_probe(None, port) {
                mark_eval_failed(&mut data, &err);
                self.publish_eval_locked(&mut data);
                return Err(err);
            }
            let probe_control = net_probe::ai::AiProbeControl {
                allow_direct_comparison: data.allow_direct_comparison(port),
                external_intel_enabled: data.state.settings.external_intel_enabled,
                deep_intel_enabled: false,
            };
            data.eval_running = true;
            data.last_eval_error = None;
            self.publish_eval_locked(&mut data);
            (
                data.paths.root.clone(),
                data.scoring_policy.policy.clone(),
                data.state.settings.scoring_profile_mode,
                port,
                probe_control,
                data.intel_auth_generation,
                data.eval_history_generation,
            )
        };
        // A disappearing window, cancelled command, or task panic must not strand running=true.
        let app = self.clone();
        tokio::spawn(async move {
            let mut running_guard = RunningGuard::new(app.clone(), flight);
            let probe = async {
                let keys = if probe_control.external_intel_enabled {
                    tokio::task::spawn_blocking(move || {
                        let key = |name| {
                            sync_backup::load_secret(&root, name)
                                .ok()
                                .flatten()
                                .filter(|s| !s.trim().is_empty())
                        };
                        net_probe::ai::ThreatIntelKeys {
                            ipapi_is_key: key("intel-ipapi-is-key"),
                            abuseipdb_key: key("intel-abuseipdb-key"),
                        }
                    })
                    .await
                    .map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))?
                } else {
                    net_probe::ai::ThreatIntelKeys::default()
                };
                let mut path = app.guard_path(route).await;
                let report = ai_guard::observe(
                    &mut path,
                    net_probe::ai::probe_ai_readiness_with_control(
                        port,
                        &keys,
                        &policy,
                        mode,
                        probe_control,
                    ),
                )
                .await?;
                Ok((report, path))
            };
            let result = tokio::select! {
                biased;
                _ = app.route_changed(route) => Err(route_error()),
                result = probe => result,
            };
            let mut data = app.data.write().await;
            let result = if route != data.eval_route || auth_generation != data.intel_auth_generation {
                Err(route_error())
            } else if let Ok((mut report, path)) = result {
                report.stamp_evidence_generation(route, auth_generation);
                let samples = ai_guard::samples(&report, path.as_ref());
                if let Some(prev) = &data.cached_ai_report {
                    net_probe::scoring::ScoringEngine::with_policy_and_mode(policy, mode)
                        .stabilize_same_ip_report(prev, &mut report);
                }
                drop(data);
                app.record_history_and_run_guard(
                    &report,
                    route,
                    auth_generation,
                    history_generation,
                    path,
                    samples,
                )
                .await;
                data = app.data.write().await;
                if data.eval_route == route && data.intel_auth_generation == auth_generation {
                    data.previous_ai_report = None;
                    data.set_current_report(report.clone());
                    Ok(report)
                } else {
                    Err(route_error())
                }
            } else {
                result.map(|(report, _)| report)
            };
            if data.eval_route == route {
                if let Err(err) = &result {
                    mark_eval_failed(&mut data, err);
                }
                data.eval_completed_at = Some((
                    Instant::now(),
                    result.as_ref().map(|_| ()).map_err(Clone::clone),
                ));
            }
            data.eval_running = false;
            running_guard.disarm();
            app.publish_eval_locked(&mut data);
            result
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?
    }
}

pub(super) fn route_error() -> RouteError {
    RouteError::new(
        FailureStage::NetProbe,
        "Network route changed during evaluation",
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::hint::black_box;

    fn fixture() -> (tempfile::TempDir, Orchestrator) {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().into()).unwrap();
        (dir, Orchestrator::open_with_paths(paths).unwrap())
    }

    pub(crate) fn report() -> AiReadinessReport {
        use serde_json::json;
        let services: Vec<_> = ["openai","claude","gemini","antigravity"].map(|id| {
            let endpoints = ["api","web","status"].map(|name| json!({
                "name":name,"host":format!("{name}.{id}.test"),"reachable":true,"status_code":200,"latency_ms":240
            }));
            json!({"id":id,"name":id,"exit_ip":"203.0.113.12","exit_country_code":"SG","exit_colo":"SIN",
                "ip_type":"Hosting","score_label":"OK","region_note":"SG","status":"ok",
                "score_reasons":["one","two","three"],"endpoints":endpoints})
        }).into();
        serde_json::from_value(json!({
            "via_proxy":true, "network_score":84,"risk_score":0,"risk_label":"ok",
            "risk_reasons":[],"services":services,"env_consistency":{"notes":[]},
            "generated_at":"2026-12-16T06:34:11Z"
        }))
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn one_hour_of_web_challenges_preserves_all_scheduled_checks() {
        let (_dir, app) = fixture();
        let start = Instant::now();
        let base = chrono::Utc::now() - chrono::Duration::hours(1);
        let mut checks = vec![];
        let mut current = report();
        current.services[0].exit_trace = Some(core_model::ServiceExitTrace {
            host: "chatgpt.com".into(),
            checked_at: current.generated_at.clone(),
            country_code: None,
            address_family: None,
            error: None,
        });
        while start.elapsed() < Duration::from_secs(3600) {
            checks.push(start.elapsed().as_secs() / 60);
            current.generated_at =
                (base + chrono::Duration::from_std(start.elapsed()).unwrap()).to_rfc3339();
            current.services[0].endpoints[1].cf_mitigated = Some("challenge".into());
            current.services[0].endpoints[1].status_code = Some(403);
            let (route, auth, history) = {
                let mut data = app.data.write().await;
                data.state.settings.auto_eval_interval_mins = 5;
                data.state.settings.ai_guard.auto_switch = false;
                (
                    data.eval_route,
                    data.intel_auth_generation,
                    data.eval_history_generation,
                )
            };
            app.record_history_and_run_guard(
                &current,
                route,
                auth,
                history,
                None,
                ai_guard::samples(&current, None),
            )
            .await;
            let mut data = app.data.write().await;
            data.set_current_report(current.clone());
            let state = app.publish_eval_locked(&mut data);
            assert_eq!(state.interval_mins, 5);
            assert_eq!(data.eval_history.points.len(), checks.len());
            drop(data);
            assert!(!app.wait_for_periodic_eval().await);
        }
        assert_eq!(checks, [0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55]);
        let state = app.latest_eval_state();
        let web = &state.guard_advice.as_ref().unwrap().trends[0].endpoints[1];
        assert_eq!(web.challenges, web.responses);
        app.eval_trigger.notify_one();
        assert!(app.wait_for_periodic_eval().await);
    }

    #[tokio::test]
    async fn failed_evaluation_does_not_resurrect_current_evidence_on_retry() {
        let (_dir, app) = fixture();
        let mut data = app.data.write().await;
        data.cached_ai_report = Some(report());
        mark_eval_failed(&mut data, &route_error());
        mark_eval_failed(&mut data, &route_error());
        data.last_eval_error = None;
        let snapshot = app.publish_eval_locked(&mut data);
        assert!(snapshot.report.is_none() && snapshot.previous_report.is_some());
        assert_eq!(snapshot.route, 0);
    }

    #[tokio::test]
    async fn slow_subscriber_catches_up_and_old_snapshot_is_immutable() {
        let (_dir, app) = fixture();
        let mut rx = app.watch_eval_state();
        let mut data = app.data.write().await;
        data.cached_ai_report = Some(report());
        let old = app.publish_eval_locked(&mut data);
        for _ in 0..100 {
            app.invalidate_eval_route(&mut data);
        }
        let now = rx.borrow_and_update().clone();
        assert_eq!(now.revision, old.revision + 100);
        assert_eq!(now.route, 100);
        assert!(now.report.is_none() && now.previous_report.is_some());
        assert!(old.report.is_some() && old.previous_report.is_none());
        assert!(Arc::ptr_eq(&now, &app.latest_eval_state()));
    }

    #[tokio::test]
    async fn pause_or_route_change_while_queued_cannot_start_an_auto_probe() {
        let (_dir, app) = fixture();
        let requested = Instant::now();
        app.set_eval_interval(0).await.unwrap();
        assert!(app.run_eval(0, requested, true).await.is_err());
        let mut data = app.data.write().await;
        data.cached_ai_report = Some(report());
        data.eval_completed_at = Some((Instant::now(), Ok(())));
        app.publish_eval_locked(&mut data);
        drop(data);
        assert_eq!(
            app.run_eval(0, requested, false)
                .await
                .unwrap()
                .network_score,
            84
        );
        app.invalidate_eval_network(&mut *app.data.write().await);
        assert!(app.run_eval(0, requested, false).await.is_err());
        assert!(!app.latest_eval_state().running);
    }

    #[tokio::test]
    async fn credential_rotation_invalidates_both_reports_and_inflight_result() {
        let (_dir, app) = fixture();
        let result = app
            .run_diagnostic(true, |_| async {
                let mut data = app.data.write().await;
                data.cached_ai_report = Some(report());
                data.previous_ai_report = Some(report());
                let previous = (data.eval_route, data.intel_auth_generation);
                // Exercise the same invalidation as the setter without touching OS credentials.
                app.invalidate_intel_auth(&mut data);
                assert_ne!(data.eval_route, previous.0);
                assert_ne!(data.intel_auth_generation, previous.1);
                assert!(data.cached_ai_report.is_none() && data.previous_ai_report.is_none());
                Ok(42)
            })
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn disabling_external_intel_revokes_inflight_permissions_and_blocks_new_probes() {
        let (_dir, app) = fixture();
        let mut settings = app.get_settings().await;
        assert!(settings.external_intel_enabled);
        settings.external_intel_enabled = false;
        let result = app
            .run_checked_diagnostic(Orchestrator::check_external_intel, |_, ()| async {
                app.update_settings(settings).await.unwrap();
                Ok(42)
            })
            .await;
        assert!(result.is_err());
        let blocked = app
            .run_checked_diagnostic(
                Orchestrator::check_external_intel,
                |_, ()| -> std::future::Ready<RouteResult<()>> {
                    panic!("must not construct an external request after opt-out")
                },
            )
            .await;
        assert!(blocked.is_err());
        assert!(app.probe_leaks().await.is_err());
        assert!(app.probe_ip_intel(None).await.is_err());
        assert!(app.probe_rdap("example.invalid".into()).await.is_err());
    }

    #[tokio::test]
    async fn rejects_a_route_change_even_in_the_final_probe_poll() {
        let (_dir, app) = fixture();
        let result = app
            .run_diagnostic(false, |_| async {
                app.invalidate_eval_network(&mut *app.data.write().await);
                Ok(42)
            })
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn e10_policy_rejection_preserves_custom_weights_and_current_epoch() {
        use core_model::ScoringProfileMode::{AiRiskFirst, Balanced, LowLatencyDev};
        let (_dir, app) = fixture();
        let mut policy = core_model::ScoringPolicy::builtin_v3();
        policy.version = "v3.1".into();
        policy.jitter_max_penalty = 19;
        app.update_scoring_policy_json(serde_json::to_string(&policy).unwrap())
            .await
            .unwrap();
        let path = app.data.read().await.paths.scoring_policy_file.clone();
        let saved = std::fs::read(&path).unwrap();
        policy.version = "v99.0".into();
        for mode in [AiRiskFirst, LowLatencyDev, Balanced] {
            let before = app.data.read().await.eval_route;
            app.set_scoring_profile_mode(mode).await.unwrap();
            let current = app.data.read().await.eval_route;
            assert_ne!(before, current);
            let result = app
                .update_scoring_policy_json(serde_json::to_string(&policy).unwrap())
                .await;
            assert!(result.is_err());
            assert_eq!(app.data.read().await.eval_route, current);
            assert_eq!(app.get_scoring_policy().await.policy.jitter_max_penalty, 19);
            assert_eq!(app.get_scoring_policy().await.policy.version, "v3.1");
            assert_eq!(std::fs::read(&path).unwrap(), saved);
        }
    }

    #[tokio::test]
    async fn e10_policy_requires_explicit_version_and_bounded_penalties() {
        let (_dir, app) = fixture();
        assert!(app.update_scoring_policy_json("{}".into()).await.is_err());
        let policy = serde_json::to_value(core_model::ScoringPolicy::builtin_v3()).unwrap();
        for key in policy.as_object().unwrap().keys().filter(|k| k.ends_with("_penalty")) {
            for invalid in [-1, 101] {
                let mut input = policy.clone();
                input[key] = invalid.into();
                assert!(app.update_scoring_policy_json(input.to_string()).await.is_err(), "{key}");
            }
        }
        assert_eq!(app.get_scoring_policy().await.source, "builtin");
    }

    #[tokio::test]
    async fn stale_general_settings_preserve_dedicated_scoring_choice() {
        use core_model::ScoringProfileMode::LowLatencyDev;
        let (_dir, app) = fixture();
        let stale = app.get_settings().await;
        app.set_scoring_profile_mode(LowLatencyDev).await.unwrap();
        let saved = app.update_settings(stale).await.unwrap();
        assert_eq!(saved.scoring_profile_mode, LowLatencyDev);
        assert_eq!(app.latest_eval_state().profile_mode, LowLatencyDev);
    }

    #[tokio::test]
    async fn interval_update_reads_after_the_operation_lock() {
        let (_dir, app) = fixture();
        let op = app.op_lock.lock().await;
        let mut write = std::pin::pin!(app.set_eval_interval(10));
        tokio::select! {
            biased;
            _ = &mut write => panic!("settings changed without operation lock"),
            _ = tokio::task::yield_now() => {}
        }
        app.data
            .write()
            .await
            .edit_settings(|s| s.mixed_port = 23456)
            .unwrap();
        drop(op);
        assert_eq!(write.await.unwrap().interval_mins, 10);
        assert_eq!(app.get_settings().await.mixed_port, 23456);
    }

    #[tokio::test]
    async fn running_guard_clears_eval_running_on_drop_without_disarm() {
        let (_dir, app) = fixture();
        {
            let mut data = app.data.write().await;
            data.eval_running = true;
            app.publish_eval_locked(&mut data);
        }
        assert!(app.latest_eval_state().running);
        {
            let flight = app.eval_inflight.clone().lock_owned().await;
            let _guard = RunningGuard::new(app.clone(), flight);
        }
        assert!(!app.latest_eval_state().running);
        // A deferred reset keeps the single-flight permit until it has published.
        let reader = app.data.read().await;
        {
            let flight = app.eval_inflight.clone().lock_owned().await;
            let _guard = RunningGuard::new(app.clone(), flight);
        }
        assert!(app.eval_inflight.try_lock().is_err());
        drop(reader);
        let _next = app.eval_inflight.lock().await;
        assert!(!app.latest_eval_state().running);
    }

    #[tokio::test]
    async fn e06_network_profile_and_auth_changes_block_stale_history_cache_and_mark_previous_stale() {
        let (_dir, app) = fixture();
        let mut r = report();
        r.exit_evidence = Some(core_model::ExitEvidenceSummary {
            schema_version: core_model::EXIT_EVIDENCE_SCHEMA_VERSION,
            target: core_model::ObservationTarget {
                kind: core_model::ObservationTargetKind::DefaultProbe,
                service_id: None,
                host: None,
                ip: Some("203.0.113.12".into()),
                address_family: core_model::AddressFamily::Ipv4,
                probe_method: "test".into(),
                route_generation: Some(0),
                auth_generation: Some(0),
                proves_live_exit: true,
            },
            sources: vec![],
            coverage: Default::default(),
            verdict: core_model::MergedEvidenceVerdict {
                network_type: core_model::NetworkTypeVerdict {
                    kind: core_model::MergedNetworkType::Unknown,
                    label: "类型未知".into(),
                    conflict: false,
                    supporting_sources: vec![],
                    coverage: Default::default(),
                },
                proxy_attribute: Default::default(),
                location: Default::default(),
                reputation: Default::default(),
                service_response: None,
            },
            stale: false,
        });

        let (route0, auth0) = {
            let mut data = app.data.write().await;
            data.cached_ai_report = Some(r.clone());
            (data.eval_route, data.intel_auth_generation)
        };

        // 1) Profile switch invalidates route and marks previous report's evidence stale
        {
            let mut data = app.data.write().await;
            data.snapshot.active_profile_id = Some("profile-b".into());
            app.publish_locked(&mut data);
            assert_ne!(data.eval_route, route0);
            assert!(data.cached_ai_report.is_none());
            assert!(
                data.previous_ai_report
                    .as_ref()
                    .and_then(|p| p.exit_evidence.as_ref())
                    .is_some_and(|ev| ev.stale)
            );
        }

        // 2) Stale route cannot record history or guard advice
        app.record_history_and_run_guard(&r, route0, auth0, 0, None, vec![])
            .await;
        assert!(app.data.read().await.eval_history.points.is_empty());
        assert!(app.data.read().await.ai_guard.advice.is_none());

        // 3) Auth generation bump alone blocks stale history/guard write even on matching route
        let (route1, auth1) = {
            let data = app.data.read().await;
            (data.eval_route, data.intel_auth_generation)
        };
        {
            let mut data = app.data.write().await;
            data.intel_auth_generation = data.intel_auth_generation.wrapping_add(1);
        }
        app.record_history_and_run_guard(&r, route1, auth1, 0, None, vec![])
            .await;
        assert!(app.data.read().await.eval_history.points.is_empty());
        assert!(app.data.read().await.ai_guard.advice.is_none());
    }

    #[tokio::test]
    async fn e12_history_never_persists_plaintext_ip_scrubs_legacy_and_blocks_post_clear_writes() {
        let (_dir, app) = fixture();
        let mut r = report();
        r.exit_geo = Some(core_model::IpGeoSummary {
            ip: "198.51.100.77".into(),
            country: Some("Singapore".into()),
            country_code: Some("SG".into()),
            region: None,
            city: None,
            asn: None,
            org: None,
            timezone: None,
            is_hosting: None,
            is_proxy: None,
            source: "ipwho.is".into(),
        });
        r.generated_at = Utc::now().to_rfc3339();
        let (route, auth, hist_gen) = {
            let data = app.data.read().await;
            (
                data.eval_route,
                data.intel_auth_generation,
                data.eval_history_generation,
            )
        };

        // 1) Recording a live evaluation point never writes plaintext exit_ip to memory or disk
        app.record_history_and_run_guard(&r, route, auth, hist_gen, None, vec![])
            .await;
        let path = app.data.read().await.paths.eval_history_file.clone();
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains("198.51.100.77"));
        assert!(
            app.get_eval_history()
                .await
                .points
                .iter()
                .all(|p| p.exit_ip.is_none())
        );

        // 2) Concurrent clear_eval_history invalidates any in-flight write captured before clear
        app.clear_eval_history().await.unwrap();
        app.record_history_and_run_guard(&r, route, auth, hist_gen, None, vec![])
            .await;
        assert!(app.get_eval_history().await.points.is_empty());

        // 3) Legacy eval_history.json containing plaintext exit_ip is scrubbed immediately on open
        let legacy = serde_json::json!({
            "points": [{
                "timestamp": Utc::now().to_rfc3339(),
                "exit_ip": "203.0.113.88",
                "country_code": "US",
                "active_ai_node": null,
                "network_score": 88,
                "claude_score": 88,
                "gpt_score": 88,
                "gemini_score": 88,
                "antigravity_score": 88,
                "avg_latency_ms": 120,
                "cf_challenged": false
            }],
            "guard_events": []
        });
        std::fs::write(&path, legacy.to_string()).unwrap();
        let reopened = Orchestrator::open_with_paths(app.data.read().await.paths.clone()).unwrap();
        assert_eq!(reopened.get_eval_history().await.points.len(), 1);
        assert!(reopened.get_eval_history().await.points[0].exit_ip.is_none());
        let scrubbed_disk = std::fs::read_to_string(&path).unwrap();
        assert!(!scrubbed_disk.contains("203.0.113.88"));
    }

    #[tokio::test]
    #[ignore = "manual CPU microbenchmark, run with --release --ignored --nocapture"]
    async fn bench_eval_snapshot() {
        let (_dir, app) = fixture();
        let mut data = app.data.write().await;
        data.cached_ai_report = Some(report());
        let published = app.publish_eval_locked(&mut data);
        let baseline = Orchestrator::build_eval_state_locked(&data, published.revision);
        let bytes = serde_json::to_vec(&baseline).unwrap();
        assert_eq!(bytes, serde_json::to_vec(published.as_ref()).unwrap());
        drop(data);
        const N: u128 = 10_000;
        let mut timings = [Vec::new(), Vec::new()];
        for round in 0..11 {
            for j in 0..2 {
                let path = (round + j) % 2;
                let start = std::time::Instant::now();
                for _ in 0..N {
                    if path == 0 {
                        let data = app.data.read().await;
                        black_box(Orchestrator::build_eval_state_locked(
                            &data,
                            published.revision,
                        ));
                    } else {
                        black_box(app.latest_eval_state());
                    }
                }
                timings[path].push(start.elapsed().as_nanos() as f64 / N as f64);
            }
        }
        let [before, after] = timings.map(|mut v| {
            v.sort_by(f64::total_cmp);
            v[5]
        });
        println!(
            "snapshot bytes={} before={before:.1}ns after={after:.1}ns ratio={:.2}",
            bytes.len(),
            before / after
        );
    }
}
