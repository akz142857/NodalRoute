use super::{Orchestrator, OrchestratorData, TunState};
use chrono::Utc;
use core_model::probe::{LinkCheck, LinkStatus};
use std::time::Duration;
use tokio::time::{sleep, timeout};

const HOST: &str = "www.apple.com";
const URL: &str = "https://www.apple.com/library/test/success.html";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct SampleContext {
    route: u64,
    epoch: u64,
}

impl SampleContext {
    fn current(data: &OrchestratorData) -> Self {
        Self {
            route: data.eval_route,
            epoch: data.link_epoch,
        }
    }
}

fn enabled(data: &OrchestratorData) -> bool {
    // Without an independent system path (e.g. full tunnel), a comparison
    // would be misleading. Never start a direct probe on kernel shutdown.
    data.state.settings.auto_eval_interval_mins > 0
        && data.snapshot.kernel_ready
        && matches!(data.snapshot.tun, TunState::Disabled)
}

fn classify(port: bool, direct: bool, proxy: bool) -> LinkStatus {
    match (port, direct, proxy) {
        (false, _, false) => LinkStatus::PortUnavailable,
        (_, true, true) => LinkStatus::Reachable,
        (_, true, false) => LinkStatus::ProxyFailed,
        (_, false, true) => LinkStatus::DirectFailed,
        (_, false, false) => LinkStatus::BothFailed,
    }
}

/// Reuses TLS root stores and connector machinery across 30s monitor ticks while
/// disabling idle pooling (`pool_max_idle_per_host(0)`) so every check still
/// establishes a fresh TCP+TLS connection (I47).
#[derive(Default)]
struct LinkClients {
    direct: Option<reqwest::Client>,
    proxy: Option<(u16, reqwest::Client)>,
}

impl LinkClients {
    fn build(port: Option<u16>) -> Option<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4));
        if let Some(port) = port {
            builder =
                builder.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).ok()?);
        }
        builder.build().ok()
    }

    fn direct(&mut self) -> Option<reqwest::Client> {
        if self.direct.is_none() {
            self.direct = Self::build(None);
        }
        self.direct.clone()
    }

    fn proxy(&mut self, port: u16) -> Option<reqwest::Client> {
        if self.proxy.as_ref().is_none_or(|(p, _)| *p != port) {
            let client = Self::build(Some(port))?;
            self.proxy = Some((port, client));
        }
        self.proxy.as_ref().map(|(_, c)| c.clone())
    }
}

async fn probe_url(client: reqwest::Client) -> bool {
    client
        .get(URL)
        .send()
        .await
        .is_ok_and(|r| r.status() == reqwest::StatusCode::OK)
}

impl Orchestrator {
    async fn wait_link_state_change(&self, expected: (bool, SampleContext)) -> bool {
        let mut eval_rx = self.watch_eval_state();
        let mut snap_rx = self.subscribe_snapshots();
        loop {
            {
                let data = self.data.read().await;
                if (enabled(&data), SampleContext::current(&data)) != expected {
                    return true;
                }
            }
            tokio::select! {
                res = eval_rx.changed() => {
                    if res.is_err() {
                        return false;
                    }
                }
                res = snap_rx.recv() => {
                    if matches!(res, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                        return false;
                    }
                }
            }
        }
    }

    async fn link_context_changed(&self, context: SampleContext) {
        let _ = self.wait_link_state_change((true, context)).await;
    }

    async fn sample_link(&self, clients: &mut LinkClients) -> Option<(SampleContext, LinkStatus)> {
        let context = {
            let data = self.data.read().await;
            if !enabled(&data) {
                return None;
            }
            SampleContext::current(&data)
        };
        let (route, port) = self.public_probe_context(HOST).await.ok()?;
        let port = port?;
        {
            let data = self.data.read().await;
            if !enabled(&data) || context.route != route || context != SampleContext::current(&data)
            {
                return None;
            }
            data.check_ai_probe(Some(HOST), Some(port)).ok()?;
        }
        let direct_client = clients.direct()?;
        let proxy_client = clients.proxy(port)?;
        let probe = async {
            let (direct, proxy) = tokio::join!(probe_url(direct_client), probe_url(proxy_client));
            let listening = proxy
                || matches!(
                    timeout(
                        Duration::from_secs(1),
                        tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                    )
                    .await,
                    Ok(Ok(_))
                );
            classify(listening, direct, proxy)
        };
        let status = tokio::select! {
            biased;
            _ = self.link_context_changed(context) => return None,
            status = probe => status,
        };
        Some((context, status))
    }

    async fn publish_link(&self, context: SampleContext, status: LinkStatus) {
        let mut data = self.data.write().await;
        if !enabled(&data)
            || context != SampleContext::current(&data)
            || data
                .link_check
                .as_ref()
                .is_some_and(|last| last.status == status)
        {
            return;
        }
        data.link_check = Some(LinkCheck {
            status,
            since: Utc::now(),
        });
        self.publish_eval_locked(&mut data);
    }

    pub fn spawn_link_monitor(&self) -> tokio::task::JoinHandle<()> {
        let app = self.clone();
        tokio::spawn(async move {
            let mut clients = LinkClients::default();
            sleep(Duration::from_secs(5)).await;
            loop {
                let state = {
                    let data = app.data.read().await;
                    (enabled(&data), SampleContext::current(&data))
                };
                if !state.0 {
                    // Sleep with zero periodic polling while disabled, stopped, or under TUN.
                    if !app.wait_link_state_change(state).await {
                        return;
                    }
                    sleep(Duration::from_secs(2)).await;
                    continue;
                }
                if let Some((ctx, status)) = app.sample_link(&mut clients).await {
                    // Confirm a failure on the same route/epoch before showing a warning (I36).
                    if status != LinkStatus::Reachable {
                        let cancelled = tokio::select! {
                            biased;
                            _ = app.link_context_changed(ctx) => true,
                            _ = sleep(Duration::from_secs(3)) => false,
                        };
                        if !cancelled && app.sample_link(&mut clients).await == Some((ctx, status)) {
                            app.publish_link(ctx, status).await;
                        }
                    } else {
                        app.publish_link(ctx, status).await;
                    }
                }
                // Wake promptly on route, kernel, or auto-eval changes; ignore unrelated eval ticks.
                let woken = tokio::select! {
                    _ = sleep(Duration::from_secs(30)) => false,
                    alive = app.wait_link_state_change(state) => {
                        if !alive {
                            return;
                        }
                        true
                    }
                };
                if woken {
                    sleep(Duration::from_secs(2)).await;
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_port_and_path_failures() {
        assert_eq!(classify(false, true, false), LinkStatus::PortUnavailable);
        assert_eq!(classify(true, true, false), LinkStatus::ProxyFailed);
        assert_eq!(classify(true, false, true), LinkStatus::DirectFailed);
        assert_eq!(classify(true, false, false), LinkStatus::BothFailed);
        assert_eq!(classify(true, true, true), LinkStatus::Reachable);
    }

    #[tokio::test]
    async fn rejects_late_duplicate_and_paused_samples() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::vault::VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let mut rx = app.subscribe_eval_state();
        app.data.write().await.snapshot.kernel_ready = true;
        let initial = SampleContext::current(&*app.data.read().await);
        app.publish_link(initial, LinkStatus::ProxyFailed).await;
        assert_eq!(
            rx.try_recv().unwrap().link_check.unwrap().status,
            LinkStatus::ProxyFailed
        );
        app.publish_link(initial, LinkStatus::ProxyFailed).await;
        assert!(rx.try_recv().is_err());
        app.invalidate_eval_network(&mut *app.data.write().await);
        assert!(rx.try_recv().unwrap().link_check.is_none());
        app.publish_link(initial, LinkStatus::ProxyFailed).await;
        let prior = SampleContext::current(&*app.data.read().await);
        app.set_eval_interval(0).await.unwrap();
        app.publish_link(prior, LinkStatus::Reachable).await;
        app.set_eval_interval(5).await.unwrap();
        app.publish_link(prior, LinkStatus::ProxyFailed).await;
        assert!(app.get_eval_state().await.link_check.is_none());
    }

    #[tokio::test]
    async fn cancels_active_link_wait_immediately_on_route_or_pause() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::vault::VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        app.data.write().await.snapshot.kernel_ready = true;
        let ctx = SampleContext::current(&*app.data.read().await);

        let watch = app.link_context_changed(ctx);
        let invalidate = async {
            tokio::task::yield_now().await;
            app.invalidate_eval_network(&mut *app.data.write().await);
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(watch, invalidate)
        })
        .await
        .expect("route invalidation must cancel link monitor wait promptly");
    }
}
