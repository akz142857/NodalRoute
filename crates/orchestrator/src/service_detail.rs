//! Cache exactly the inputs consumed by the intelligence and leak probes.
//! The service label is presentation only when the exit and all evidence match.
use super::{Orchestrator, OrchestratorData, evaluation::route_error};
use core_model::{AiServiceDetailReport, IpGeoSummary, RouteResult};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{sync::OnceCell, time::Instant};

const TTL: Duration = Duration::from_secs(120);
const MAX_KEYS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct DetailKey {
    route: u64,
    port: Option<u16>,
    ip: Option<String>,
    geo: Option<IpGeoSummary>,
    country: Option<String>,
    colo: Option<String>,
}

impl DetailKey {
    fn new(data: &OrchestratorData, port: Option<u16>, service: &str) -> Self {
        let report = data.cached_ai_report.as_ref();
        let svc = report.and_then(|r| r.services.iter().find(|s| s.id == service));
        let default = report.and_then(|r| r.exit_geo.as_ref());
        let ip = svc
            .and_then(|s| s.exit_ip.clone())
            .or_else(|| default.map(|g| g.ip.clone()));
        let geo = default.filter(|g| Some(&g.ip) == ip.as_ref()).cloned();
        let country = svc
            .and_then(|s| s.exit_country_code.clone())
            .or_else(|| geo.as_ref()?.country_code.clone());
        let colo = svc
            .and_then(|s| s.exit_colo.clone())
            .or_else(|| report?.cloudflare_colo.clone());
        Self {
            route: data.eval_route,
            port,
            ip,
            geo,
            country,
            colo,
        }
    }
}

type Entry = Arc<OnceCell<(Instant, RouteResult<AiServiceDetailReport>)>>;
pub(super) type DetailCache = HashMap<DetailKey, Entry>;

fn reserve(cache: &mut DetailCache, key: &DetailKey, force: bool) -> Entry {
    cache.retain(|_, cell| match cell.get() {
        None => Arc::strong_count(cell) > 1,
        Some((at, result)) => {
            at.elapsed() < TTL && result.as_ref().is_ok_and(|r| r.exit_ip.is_some())
        }
    });
    if let Some(entry) = cache.get(key)
        && (!force || entry.get().is_none())
    {
        return entry.clone();
    }
    // Replacing an existing completed key on force=true must never evict a different entry (I44).
    cache.remove(key);
    if cache.len() >= MAX_KEYS {
        if let Some(oldest) = cache
            .iter()
            .filter_map(|(k, cell)| Some((k, cell.get()?.0)))
            .min_by_key(|(_, at)| *at)
            .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        } else {
            // All slots are busy. Never evict someone else's pending result.
            return Arc::default();
        }
    }
    let entry = Entry::default();
    cache.insert(key.clone(), entry.clone());
    entry
}

impl Orchestrator {
    pub async fn probe_ai_service_detail(
        &self,
        service_id: String,
        force: bool,
    ) -> RouteResult<AiServiceDetailReport> {
        self.detail_with(service_id, force, |key, service| async move {
            net_probe::intel::probe_ai_service_detail(
                &service,
                key.ip.as_deref(),
                key.geo.as_ref(),
                key.country.as_deref(),
                key.colo.as_deref(),
                key.port,
                true,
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
        let (key, entry) = {
            let mut data = self.data.write().await;
            let port = self.active_mixed_port_nonblocking();
            data.check_ai_probe(None, port)?;
            let key = DetailKey::new(&data, port, &service);
            let entry = reserve(&mut data.service_detail_cache, &key, force);
            (key, entry)
        };
        let (_, result) = tokio::select! {
            biased;
            _ = self.route_changed(key.route) => return Err(route_error()),
            result = entry.get_or_init(|| async {
                let result = fetch(key.clone(), service.clone()).await;
                (Instant::now(), result)
            }) => result,
        };
        {
            // Only a route or port change invalidates the evidence. A newer report on
            // the same route (rotated colo, another geo source) or a concurrent force
            // refresh does not: the result still describes the IP it names, and the
            // view only shows it while that IP is the expected exit.
            let data = self.data.read().await;
            let port = self.active_mixed_port_nonblocking();
            data.check_ai_probe(None, port)?;
            if data.eval_route != key.route || port != key.port {
                return Err(route_error());
            }
        }
        let mut report = result.clone()?;
        report.service_id = service;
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

    #[tokio::test]
    async fn same_evidence_joins_inflight_and_reuses_only_success() {
        let (_dir, app) = fixture();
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
            assert_eq!(load("gemini", false).await.unwrap().service_id, "gemini");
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
                Ok(result(&id))
            })
            .await;
        assert_eq!(result.unwrap().service_id, "claude");
    }

    #[tokio::test]
    async fn expiry_port_and_colo_are_independent_boundaries() {
        let (_dir, app) = fixture();
        let data = app.data.read().await;
        let key = DetailKey::new(&data, Some(7890), "openai");
        let mut cache = DetailCache::new();
        let old = reserve(&mut cache, &key, false);
        old.set((Instant::now() - TTL, Ok(result("openai"))))
            .unwrap();
        let new = reserve(&mut cache, &key, false);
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
            assert!(!Arc::ptr_eq(&new, &reserve(&mut cache, &other, false)));
        }
    }

    #[tokio::test]
    async fn force_overwrite_at_capacity_preserves_unrelated_entries() {
        let (_dir, app) = fixture();
        let data = app.data.read().await;
        let base = DetailKey::new(&data, Some(7890), "openai");
        let mut cache = DetailCache::new();
        let keys: Vec<_> = (0..MAX_KEYS)
            .map(|i| DetailKey {
                ip: Some(format!("203.0.113.{}", i + 1)),
                ..base.clone()
            })
            .collect();
        for key in &keys {
            let entry = reserve(&mut cache, key, false);
            entry.set((Instant::now(), Ok(result("openai")))).unwrap();
        }
        assert_eq!(cache.len(), MAX_KEYS);
        // Force-refreshing the newest key must replace only itself, never evicting keys[0].
        let replaced = reserve(&mut cache, &keys[MAX_KEYS - 1], true);
        assert_eq!(cache.len(), MAX_KEYS);
        assert!(cache.contains_key(&keys[0]));
        assert!(Arc::ptr_eq(&replaced, &cache[&keys[MAX_KEYS - 1]]));
    }
}
