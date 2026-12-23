//! Cache exactly the inputs consumed by the intelligence and leak probes.
//! The service label is presentation only when the exit and all evidence match.
use super::{Orchestrator, OrchestratorData, evaluation::route_error};
use core_model::{AiServiceDetailReport, IpGeoSummary, RouteResult};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{sync::OnceCell, time::Instant};

const TTL: Duration = Duration::from_secs(900);
const FAILURE_BACKOFF: Duration = Duration::from_secs(60);
const MAX_KEYS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct DetailKey {
    route: u64,
    auth_generation: u64,
    port: Option<u16>,
    external_intel_enabled: bool,
    deep_intel: bool,
    include_leaks: bool,
    ip: Option<String>,
    geo: Option<IpGeoSummary>,
    country: Option<String>,
    colo: Option<String>,
}

fn canonical_ip_opt(ip: Option<&str>) -> Option<String> {
    let raw = ip?.trim();
    raw.parse::<std::net::IpAddr>()
        .ok()
        .map(|addr| addr.to_canonical().to_string())
        .or_else(|| Some(raw.to_string()))
}

fn is_backoff_eligible(result: &RouteResult<AiServiceDetailReport>) -> bool {
    match result {
        Err(_) => true,
        Ok(report) => report.exit_evidence.as_ref().is_some_and(|ev| {
            let deep_sources: Vec<_> = ev
                .sources
                .iter()
                .filter(|s| {
                    matches!(
                        s.source.as_str(),
                        "doh_ptr" | "dnsbl" | "rdap" | "ripestat_rpki" | "ipwho.is" | "ipinfo.io"
                    )
                })
                .collect();
            let any_rate_limited = deep_sources
                .iter()
                .any(|s| s.outcome == core_model::SourceOutcome::RateLimited);
            let any_failed = deep_sources.iter().any(|s| s.outcome.is_failure());
            let any_answered = deep_sources.iter().any(|s| s.outcome.is_answered());
            any_rate_limited || (any_failed && !any_answered)
        }),
    }
}

impl DetailKey {
    fn new(data: &OrchestratorData, port: Option<u16>, service: &str, force: bool) -> Self {
        let report = data.cached_ai_report.as_ref();
        // Default metadata can enrich a measured address, never supply the address.
        let svc = report
            .and_then(|r| r.services.iter().find(|s| s.id == service))
            .filter(|s| s.measured_exit().is_some());
        let ip = svc.and_then(|s| s.exit_ip.clone());
        let geo = report
            .and_then(|r| r.exit_geo.as_ref())
            .filter(|g| canonical_ip_opt(Some(&g.ip)) == canonical_ip_opt(ip.as_deref()))
            .cloned();
        let country = svc.and_then(|s| s.exit_trace.as_ref()?.country_code.clone());
        let colo = svc.and_then(|s| s.exit_colo.clone());
        let external_intel_enabled = data.state.settings.external_intel_enabled;
        let deep_intel = force && external_intel_enabled;
        let include_leaks = deep_intel && data.allow_leak_probe(port);
        Self {
            route: data.eval_route,
            auth_generation: data.intel_auth_generation,
            port,
            external_intel_enabled,
            deep_intel,
            include_leaks,
            ip,
            geo,
            country,
            colo,
        }
    }
}

type Entry = Arc<OnceCell<(Instant, RouteResult<AiServiceDetailReport>)>>;
pub(super) type DetailCache = HashMap<DetailKey, Entry>;

impl OrchestratorData {
    pub(super) fn set_current_report(&mut self, report: core_model::AiReadinessReport) {
        self.cached_ai_report = Some(report);
        if self.service_detail_cache.is_empty() {
            return;
        }
        // Invalidate at the transition, not just at completion. A -> B -> A
        // can otherwise reattach an old in-flight lookup to a later sample.
        let port = self.proxy_port();
        let current: Vec<_> = self
            .cached_ai_report
            .iter()
            .flat_map(|report| &report.services)
            .flat_map(|service| {
                [
                    DetailKey::new(self, port, &service.id, false),
                    DetailKey::new(self, port, &service.id, true),
                ]
            })
            .collect();
        self.service_detail_cache
            .retain(|key, _| current.contains(key));
    }
}

fn reserve(cache: &mut DetailCache, key: &DetailKey, force: bool) -> Option<Entry> {
    cache.retain(|_, cell| match cell.get() {
        None => Arc::strong_count(cell) > 1,
        Some((at, result)) => match result {
            Ok(r) if !is_backoff_eligible(result) => at.elapsed() < TTL && r.exit_ip.is_some(),
            _ => at.elapsed() < FAILURE_BACKOFF,
        },
    });
    if let Some(entry) = cache.get(key)
        && (entry.get().is_none()
            || !force
            || entry
                .get()
                .is_some_and(|(at, res)| is_backoff_eligible(res) && at.elapsed() < FAILURE_BACKOFF))
    {
        return Some(entry.clone());
    }
    // Replacing an existing completed key on force=true must never evict a different entry (I44).
    cache.remove(key);
    if cache.len() >= MAX_KEYS {
        // All slots are busy. Never evict someone else's pending result.
        let oldest = cache
            .iter()
            .filter_map(|(k, cell)| Some((k, cell.get()?.0)))
            .min_by_key(|(_, at)| *at)
            .map(|(k, _)| k.clone())?;
        cache.remove(&oldest);
    }
    let entry = Entry::default();
    cache.insert(key.clone(), entry.clone());
    Some(entry)
}

impl Orchestrator {
    pub async fn probe_ai_service_detail(
        &self,
        service_id: String,
        force: bool,
    ) -> RouteResult<AiServiceDetailReport> {
        self.detail_with(service_id, force, |key, service| async move {
            net_probe::intel::probe_ai_service_detail_with_mode(
                &service,
                key.ip.as_deref(),
                key.geo.as_ref(),
                key.country.as_deref(),
                key.colo.as_deref(),
                key.port,
                key.include_leaks,
                key.deep_intel,
                key.external_intel_enabled,
            )
            .await
        })
        .await
    }

    async fn detail_with<F, Fut>(
        &self,
        service: String,
        force: bool,
        fetch: F,
    ) -> RouteResult<AiServiceDetailReport>
    where
        F: FnOnce(DetailKey, String) -> Fut,
        Fut: Future<Output = RouteResult<AiServiceDetailReport>>,
    {
        let (key, entry, key_force) = {
            let mut data = self.data.write().await;
            let port = data.proxy_port();
            data.check_ai_probe(None, port)?;
            let shallow_key = DetailKey::new(&data, port, &service, false);
            let deep_key = DetailKey::new(&data, port, &service, true);
            if force {
                // Evict any completed shallow entry so a failed forced check won't fall back to it.
                if shallow_key != deep_key
                    && data
                        .service_detail_cache
                        .get(&shallow_key)
                        .is_some_and(|cell| cell.get().is_some())
                {
                    data.service_detail_cache.remove(&shallow_key);
                }
                let entry = reserve(&mut data.service_detail_cache, &deep_key, true)
                    .ok_or_else(route_error)?;
                (deep_key, entry, true)
            } else if deep_key != shallow_key
                && let Some(existing_deep) = data.service_detail_cache.get(&deep_key).filter(|cell| {
                    cell.get().is_some_and(|(at, res)| {
                        !is_backoff_eligible(res)
                            && at.elapsed() < TTL
                            && res.as_ref().is_ok_and(|r| r.exit_ip.is_some())
                    })
                })
            {
                // Reuse an unexpired completed deep result on passive open without hitting the network.
                (deep_key, existing_deep.clone(), true)
            } else {
                let entry = reserve(&mut data.service_detail_cache, &shallow_key, false)
                    .ok_or_else(route_error)?;
                (shallow_key, entry, false)
            }
        };
        let (_, result) = tokio::select! {
            biased;
            _ = self.route_changed(key.route) => return Err(route_error()),
            result = entry.get_or_init(|| async {
                let result = fetch(key.clone(), service.clone()).await.and_then(|report| {
                    if canonical_ip_opt(report.exit_ip.as_deref())
                        == canonical_ip_opt(key.ip.as_deref())
                    {
                        Ok(report)
                    } else {
                        Err(route_error())
                    }
                });
                (Instant::now(), result)
            }) => result,
        };
        {
            // A new report is compatible only when all probe inputs still match.
            let data = self.data.read().await;
            let port = data.proxy_port();
            data.check_ai_probe(None, port)?;
            if DetailKey::new(&data, port, &service, key_force) != key
                || !data
                    .service_detail_cache
                    .get(&key)
                    .is_some_and(|active| Arc::ptr_eq(active, &entry))
            {
                return Err(route_error());
            }
        }
        let mut report = result.clone()?;
        report.service_id = service.clone();
        if let Some(ev) = &mut report.exit_evidence {
            ev.stamp_generation(key.route, key.auth_generation);
            ev.target.service_id = Some(service.clone());
            ev.target.host = core_model::probe::service_trace_host(&service).map(str::to_owned);
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::VaultPaths;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn fixture() -> (tempfile::TempDir, Orchestrator) {
        let dir = tempfile::tempdir().unwrap();
        let app = Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap())
            .unwrap();
        (dir, app)
    }

    fn result(service: &str) -> AiServiceDetailReport {
        serde_json::from_value(serde_json::json!({
            "service_id":service,"exit_ip":"203.0.113.12","is_bogon":true,
            "geo_sources":[],"dnsbl":[],"dnsbl_listed_count":0,
            "dnsbl_total_count":0,"generated_at":"2026-12-16T06:34:11Z"
        }))
        .unwrap()
    }

    fn sample() -> core_model::AiReadinessReport {
        serde_json::from_value(serde_json::json!({
            "via_proxy": true, "risk_score": 0, "risk_label": "", "risk_reasons": [],
            "exit_geo": {"ip":"203.0.113.55","country_code":"JP","source":"generic"},
            "cloudflare_colo": "NRT", "env_consistency":{"notes":[]},
            "services":[{"id":"claude","name":"Claude","exit_ip":"203.0.113.12",
                "exit_country_code":"US","region_note":"","status":"ok","endpoints":[],
                "exit_trace":{"host":"claude.ai","country_code":"US","checked_at":"2026-12-16T06:34:10Z","error":null}}],
            "generated_at":"2026-12-16T06:34:11Z"
        })).unwrap()
    }

    #[tokio::test]
    async fn split_exit_and_legacy_reports_do_not_inherit_default_evidence() {
        let (_dir, app) = fixture();
        let mut data = app.data.write().await;
        data.cached_ai_report = Some(sample());
        let key = DetailKey::new(&data, None, "claude", false);
        assert_eq!(key.ip.as_deref(), Some("203.0.113.12"));
        assert_eq!(key.country.as_deref(), Some("US"));
        assert!(key.geo.is_none() && key.colo.is_none());
        let mut fallback = sample();
        fallback.services[0]
            .exit_trace
            .as_mut()
            .unwrap()
            .country_code = None;
        data.cached_ai_report = Some(fallback);
        assert!(DetailKey::new(&data, None, "claude", false).country.is_none());
        let mut legacy = serde_json::to_value(sample()).unwrap();
        legacy["services"][0]
            .as_object_mut()
            .unwrap()
            .remove("exit_trace");
        data.cached_ai_report = Some(serde_json::from_value(legacy).unwrap());
        for name in ["claude", "gemini"] {
            let key = DetailKey::new(&data, None, name, false);
            assert!(
                key.ip.is_none()
                    && key.country.is_none()
                    && key.colo.is_none()
                    && key.geo.is_none()
            );
        }
    }

    #[tokio::test]
    async fn same_ip_cannot_publish_old_colo_or_unrelated_host() {
        let (_dir, app) = fixture();
        let mut report = sample();
        let trace = report.services[0].exit_trace.as_mut().unwrap();
        trace.host = "chatgpt.com".into();
        assert!(report.services[0].measured_exit().is_none());
        report = sample();
        report.services[0].exit_trace.as_mut().unwrap().checked_at = "unknown".into();
        assert!(report.services[0].measured_exit().is_none());
        app.data.write().await.cached_ai_report = Some(sample());
        let other = app.clone();
        let detail = app
            .detail_with("claude".into(), false, |_, id| async move {
                let mut report = sample();
                report.services[0].exit_colo = Some("LAX".into());
                other.data.write().await.cached_ai_report = Some(report);
                Ok(result(&id))
            })
            .await;
        assert!(detail.is_err());
    }

    #[tokio::test]
    async fn same_route_cannot_publish_detail_after_evidence_is_lost() {
        let (_dir, app) = fixture();
        app.data.write().await.cached_ai_report = Some(sample());
        let other = app.clone();
        let detail = app
            .detail_with("claude".into(), false, |_, id| async move {
                let mut report = sample();
                report.services[0].exit_trace = None;
                other.data.write().await.cached_ai_report = Some(report);
                Ok(result(&id))
            })
            .await;
        assert!(detail.is_err());
    }

    #[tokio::test]
    async fn cleared_detail_cannot_publish_after_identical_evidence_returns() {
        let (_dir, app) = fixture();
        app.data.write().await.cached_ai_report = Some(sample());
        let stale = app
            .detail_with("claude".into(), false, async |_, id: String| {
                // The evaluation failed and recovered while the older lookup
                // was still pending. Same route, address, and metadata.
                app.data.write().await.service_detail_cache.clear();
                Ok(result(&id))
            })
            .await;
        assert!(stale.is_err());
    }

    #[tokio::test]
    async fn same_route_return_to_an_old_exit_starts_a_new_lookup() {
        let (_dir, app) = fixture();
        app.data.write().await.set_current_report(sample());
        let stale = app
            .detail_with("claude".into(), false, async |_, id: String| {
                let mut data = app.data.write().await;
                let mut changed = sample();
                changed.services[0].exit_ip = Some("8.8.8.8".into());
                data.set_current_report(changed);
                data.set_current_report(sample());
                Ok(result(&id))
            })
            .await;
        assert!(stale.is_err());
        let fresh = app
            .detail_with("claude".into(), false, async |_, id: String| {
                app.data.write().await.set_current_report(sample());
                Ok(result(&id))
            })
            .await;
        assert!(fresh.is_ok());
    }

    #[tokio::test]
    async fn same_evidence_joins_inflight_and_reuses_only_success() {
        let (_dir, app) = fixture();
        let mut report = sample();
        let mut openai = report.services[0].clone();
        openai.id = "openai".into();
        openai.exit_trace.as_mut().unwrap().host = "chatgpt.com".into();
        report.services.push(openai);
        app.data.write().await.cached_ai_report = Some(report);
        let calls = &AtomicUsize::new(0);
        let load = |name: &str, force| {
            app.detail_with(name.into(), force, |_, id| async move {
                calls.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
                Ok(result(&id))
            })
        };
        let (a, b) = tokio::join!(load("claude", false), load("openai", false));
        assert_eq!(a.unwrap().service_id, "claude");
        assert_eq!(b.unwrap().service_id, "openai");
        for _ in 0..100 {
            assert_eq!(load("openai", false).await.unwrap().service_id, "openai");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        load("claude", true).await.unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert!(
            app.detail_with("claude".into(), true, |_, _| async { Err(route_error()) })
                .await
                .is_err()
        );
        load("claude", false).await.unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        assert!(load("gemini", false).await.is_err());
    }

    #[tokio::test]
    async fn late_probe_cancelled_even_if_port_is_reused() {
        let (_dir, app) = fixture();
        let started = tokio::sync::Notify::new();
        let wait = app.detail_with("claude".into(), false, |_, _| async {
            started.notify_one();
            std::future::pending().await
        });
        let change = async {
            started.notified().await;
            let mut data = app.data.write().await;
            app.invalidate_eval_route(&mut data);
            app.invalidate_eval_route(&mut data);
        };
        let (old, _) =
            tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(wait, change) })
                .await
                .unwrap();
        assert!(old.is_err());
        assert!(app.data.read().await.service_detail_cache.is_empty());
    }

    #[tokio::test]
    async fn newer_report_on_the_same_route_does_not_fail_an_inflight_detail() {
        let (_dir, app) = fixture();
        let app2 = app.clone();
        let result = app
            .detail_with("claude".into(), false, |_, id| async move {
                let report = serde_json::from_value(serde_json::json!({
                    "via_proxy": true, "network_score": 80, "services": [],
                    "risk_score": 0, "risk_label": "", "risk_reasons": [],
                    "cloudflare_colo": "HKG",
                    "env_consistency": {"notes":[]}, "generated_at": "2026-12-16T06:40:00Z"
                }))
                .unwrap();
                app2.data.write().await.cached_ai_report = Some(report);
                let mut detail = result(&id);
                detail.exit_ip = None;
                Ok(detail)
            })
            .await;
        assert_eq!(result.unwrap().service_id, "claude");
    }

    #[tokio::test]
    async fn expiry_port_and_colo_are_independent_boundaries() {
        let (_dir, app) = fixture();
        let data = app.data.read().await;
        let key = DetailKey::new(&data, Some(7890), "openai", false);
        let mut cache = DetailCache::new();
        let old = reserve(&mut cache, &key, false).unwrap();
        old.set((Instant::now() - TTL, Ok(result("openai"))))
            .unwrap();
        let new = reserve(&mut cache, &key, false).unwrap();
        assert!(!Arc::ptr_eq(&old, &new));
        for other in [
            DetailKey {
                port: None,
                ..key.clone()
            },
            DetailKey {
                colo: Some("SIN".into()),
                ..key.clone()
            },
        ] {
            assert!(!Arc::ptr_eq(
                &new,
                &reserve(&mut cache, &other, false).unwrap()
            ));
        }
    }

    #[tokio::test]
    async fn full_cache_joins_pending_work_without_starting_untracked_requests() {
        let (_dir, app) = fixture();
        let data = app.data.read().await;
        let base = DetailKey::new(&data, Some(7890), "claude", false);
        let mut cache = DetailCache::new();
        let active: Vec<_> = (0..MAX_KEYS)
            .map(|i| {
                let key = DetailKey {
                    colo: Some(i.to_string()),
                    ..base.clone()
                };
                let entry = reserve(&mut cache, &key, false).unwrap();
                (key, entry)
            })
            .collect();
        assert!(reserve(&mut cache, &base, false).is_none());
        let joined = reserve(&mut cache, &active[0].0, true).unwrap();
        assert!(Arc::ptr_eq(&active[0].1, &joined));
    }

    #[tokio::test]
    async fn force_overwrite_at_capacity_preserves_unrelated_entries() {
        let (_dir, app) = fixture();
        let data = app.data.read().await;
        let base = DetailKey::new(&data, Some(7890), "openai", false);
        let mut cache = DetailCache::new();
        let keys: Vec<_> = (0..MAX_KEYS)
            .map(|i| DetailKey {
                ip: Some(format!("203.0.113.{}", i + 1)),
                ..base.clone()
            })
            .collect();
        for key in &keys {
            let entry = reserve(&mut cache, key, false).unwrap();
            entry.set((Instant::now(), Ok(result("openai")))).unwrap();
        }
        assert_eq!(cache.len(), MAX_KEYS);
        // Force-refreshing the newest key must replace only itself, never evicting keys[0].
        let replaced = reserve(&mut cache, &keys[MAX_KEYS - 1], true).unwrap();
        assert_eq!(cache.len(), MAX_KEYS);
        assert!(cache.contains_key(&keys[0]));
        assert!(Arc::ptr_eq(&replaced, &cache[&keys[MAX_KEYS - 1]]));
    }

    #[tokio::test]
    async fn forced_deep_request_never_coalesces_onto_inflight_shallow_request() {
        let (_dir, app) = fixture();
        app.data.write().await.set_current_report(sample());
        let shallow_started = Arc::new(tokio::sync::Notify::new());
        let release_shallow = Arc::new(tokio::sync::Notify::new());
        let shallow_started_bg = Arc::clone(&shallow_started);
        let release_shallow_bg = Arc::clone(&release_shallow);

        let shallow_fut = app.detail_with("claude".into(), false, move |key, id| async move {
            assert!(!key.deep_intel);
            shallow_started_bg.notify_one();
            release_shallow_bg.notified().await;
            let mut r = result(&id);
            r.rdap_rir = None;
            Ok(r)
        });
        let deep_fut = async {
            shallow_started.notified().await;
            let deep = app
                .detail_with("claude".into(), true, |key, id| async move {
                    assert!(key.deep_intel);
                    let mut r = result(&id);
                    r.rdap_rir = Some("APNIC".into());
                    Ok(r)
                })
                .await
                .unwrap();
            release_shallow.notify_one();
            deep
        };

        let (shallow_res, deep_res) = tokio::join!(shallow_fut, deep_fut);
        assert!(shallow_res.unwrap().rdap_rir.is_none());
        assert_eq!(deep_res.rdap_rir.as_deref(), Some("APNIC"));

        // A subsequent passive open (force=false) reuses the completed deep result without refetching.
        let reused = app
            .detail_with("claude".into(), false, |_, _| async {
                panic!("must reuse completed deep cache without refetching")
            })
            .await
            .unwrap();
        assert_eq!(reused.rdap_rir.as_deref(), Some("APNIC"));
    }

    #[tokio::test]
    async fn e11_failure_backoff_prevents_retry_storms_and_clears_on_route_change() {
        let (_dir, app) = fixture();
        app.data.write().await.set_current_report(sample());
        let calls = Arc::new(AtomicUsize::new(0));

        for _ in 0..3 {
            let calls_bg = Arc::clone(&calls);
            let err = app
                .detail_with("claude".into(), true, move |_, _| async move {
                    calls_bg.fetch_add(1, Ordering::SeqCst);
                    Err(core_model::RouteError::new(
                        core_model::FailureStage::NetProbe,
                        "upstream 429 rate limited",
                    ))
                })
                .await;
            assert!(err.is_err());
        }
        // Only the first call hit the provider; subsequent rapid retries within 60s reused backoff.
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Route change clears cache & backoff immediately so a new route can probe fresh.
        {
            let mut data = app.data.write().await;
            app.invalidate_eval_route(&mut data);
            data.set_current_report(sample());
        }
        let calls_bg = Arc::clone(&calls);
        let recovered = app
            .detail_with("claude".into(), true, move |_, id| async move {
                calls_bg.fetch_add(1, Ordering::SeqCst);
                Ok(result(&id))
            })
            .await
            .unwrap();
        assert_eq!(recovered.service_id, "claude");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn degraded_ok_detail_report_triggers_backoff_and_short_ttl() {
        let (_dir, app) = fixture();
        app.data.write().await.set_current_report(sample());
        let calls = Arc::new(AtomicUsize::new(0));

        let make_rate_limited_report = |id: &str| {
            let mut r = result(id);
            r.exit_evidence = Some(core_model::ExitEvidenceSummary {
                schema_version: core_model::EXIT_EVIDENCE_SCHEMA_VERSION,
                target: core_model::ObservationTarget {
                    kind: core_model::ObservationTargetKind::ServiceHost,
                    service_id: Some(id.to_string()),
                    host: Some("claude.ai".into()),
                    ip: Some("203.0.113.12".into()),
                    address_family: core_model::AddressFamily::Ipv4,
                    probe_method: "service_detail_deep".into(),
                    route_generation: None,
                    auth_generation: None,
                    proves_live_exit: true,
                },
                sources: vec![core_model::EvidenceSourceRecord {
                    source: "rdap".into(),
                    granularity: core_model::EvidenceGranularity::Prefix,
                    origin: core_model::EvidenceOrigin::Provider,
                    outcome: core_model::SourceOutcome::RateLimited,
                    observed_at: "2026-12-24T00:00:00Z".into(),
                    data_window_days: None,
                    ttl_secs: None,
                    stale: false,
                    reason_code: Some("rate_limited".into()),
                    summary: None,
                }],
                coverage: core_model::EvidenceCoverage::default(),
                verdict: core_model::MergedEvidenceVerdict {
                    network_type: core_model::NetworkTypeVerdict {
                        kind: core_model::MergedNetworkType::Unknown,
                        label: "类型未知".into(),
                        conflict: false,
                        supporting_sources: vec![],
                        coverage: core_model::EvidenceCoverage::default(),
                    },
                    proxy_attribute: core_model::ProxyAttributeVerdict {
                        vpn_or_proxy: None,
                        tor_exit: None,
                        conflict: false,
                        supporting_sources: vec![],
                        positive_sources: vec![],
                        coverage: core_model::EvidenceCoverage::default(),
                    },
                    location: core_model::LocationVerdict {
                        observed_country_code: None,
                        registered_country_code: None,
                        registration_differs: None,
                        observed_location_conflict: false,
                        supporting_sources: vec![],
                        coverage: core_model::EvidenceCoverage::default(),
                    },
                    reputation: core_model::ReputationVerdict {
                        has_risk_signal: None,
                        dnsbl_hits: None,
                        dnsbl_answered: None,
                        dnsbl_queried: None,
                        proxycheck_risk: None,
                        ipapi_abuser: None,
                        abuseipdb_confidence: None,
                        rpki_state: None,
                        conflict: false,
                        prior_risk_unconfirmed: false,
                        prior_risk_sources: vec![],
                        supporting_sources: vec![],
                        coverage: core_model::EvidenceCoverage::default(),
                    },
                    service_response: None,
                },
                stale: false,
            });
            r
        };

        for _ in 0..3 {
            let calls_bg = Arc::clone(&calls);
            let res = app
                .detail_with("claude".into(), true, move |_, id| async move {
                    calls_bg.fetch_add(1, Ordering::SeqCst);
                    Ok(make_rate_limited_report(&id))
                })
                .await
                .unwrap();
            assert_eq!(res.service_id, "claude");
        }
        // Rapid forced retries within FAILURE_BACKOFF must not hammer the rate-limited upstream.
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Passive open must not pin the degraded deep report as a healthy 15m deep cache.
        let passive_calls = Arc::new(AtomicUsize::new(0));
        let passive_calls_bg = Arc::clone(&passive_calls);
        let passive = app
            .detail_with("claude".into(), false, move |key, id| async move {
                assert!(!key.deep_intel);
                passive_calls_bg.fetch_add(1, Ordering::SeqCst);
                Ok(result(&id))
            })
            .await
            .unwrap();
        assert_eq!(passive.service_id, "claude");
        assert_eq!(passive_calls.load(Ordering::SeqCst), 1);
    }
}
