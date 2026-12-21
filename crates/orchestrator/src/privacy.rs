use super::*;
use tokio::sync::oneshot;

pub(super) type PendingCheck = Arc<Mutex<Option<(String, oneshot::Sender<()>)>>>;

impl Orchestrator {
    pub async fn invalidate_on_wake(&self) {
        let mut data = self.data.write().await;
        self.invalidate_eval_network(&mut data);
    }

    pub async fn cancel_browser_check(&self, id: &str) {
        let mut current = self.browser_check.lock().await;
        if current.as_ref().is_some_and(|(active, _)| active == id) {
            current.take();
        }
    }

    pub async fn check_browser(
        &self,
        id: String,
        ready: impl FnOnce(String) -> bool + Send,
    ) -> RouteResult<BrowserReport> {
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        *self.browser_check.lock().await = Some((id.clone(), cancel));
        let result = self
            .run_diagnostic(false, |port| async move {
                tokio::select! {
                    biased;
                    _ = cancelled => Err(evaluation::route_error()),
                    result = net_probe::browser::check(port,ready) => result,
                }
            })
            .await;
        self.cancel_browser_check(&id).await;
        result
    }

    pub async fn privacy_routes(&self) -> net_probe::privacy::Routes {
        let snap = self.get_snapshot().await;
        #[cfg(target_os = "macos")]
        let exposure = {
            let pid = match (&snap.tun, &snap.kernel) {
                (TunState::Active { pid, .. }, _) => *pid,
                (_, KernelState::Running { pid, .. }) => Some(*pid),
                _ => None,
            };
            let (mixed, addr, context, route) = {
                let data = self.data.read().await;
                (
                    data.proxy_port(),
                    data.proxy_client()
                        .ok()
                        .and_then(|c| c.base_url().strip_prefix("http://")?.parse().ok()),
                    data.selection_context().ok(),
                    data.eval_route,
                )
            };
            let transport = async {
                let (client, paths) = context?;
                if exit_protection::Plan::live_mode(&client).await != Some(RoutingMode::Global) {
                    return None;
                }
                Some(paths.transport(client.get_proxies().await.ok()?))
            };
            let (mut visibility, chain) = tokio::join!(
                net_probe::privacy::inspect(pid, mixed, addr),
                tokio::time::timeout(std::time::Duration::from_secs(2), transport)
            );
            visibility.transport = chain.ok().flatten().unwrap_or_default();
            if self.data.read().await.eval_route != route {
                Default::default()
            } else {
                visibility
            }
        };
        #[cfg(not(target_os = "macos"))]
        let exposure = Default::default();
        let managed = match snap.tun {
            TunState::Active { interface_name, .. } if snap.tun_proxy_ready => Some(interface_name),
            _ => None,
        };
        let mut routes =
            tokio::task::spawn_blocking(move || net_probe::privacy::routes(managed.as_deref()))
                .await
                .unwrap_or(net_probe::privacy::Routes {
                    ipv4: net_probe::privacy::Path::Unknown,
                    ipv6: net_probe::privacy::Path::Unknown,
                    exposure: Default::default(),
                });
        routes.exposure = exposure;
        routes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "Reads the active test config and queries its loopback controller without modifying selectors"]
    async fn live_global_transport() {
        let path = std::env::var_os("NODALROUTE_TEST_CONFIG").unwrap();
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let ctrl = &config["experimental"]["clash_api"];
        let addr = ctrl["external_controller"].as_str().unwrap();
        assert!(
            addr.parse::<std::net::SocketAddr>()
                .unwrap()
                .ip()
                .is_loopback()
        );
        let client = ClashApiClient::new(addr, ctrl["secret"].as_str().unwrap()).unwrap();
        assert_eq!(
            exit_protection::Plan::live_mode(&client).await,
            Some(RoutingMode::Global)
        );
        let paths = link_monitor::LinkPaths::from_config(&config);
        let chain = paths.transport(client.get_proxies().await.unwrap());
        println!("Global transport policy {chain:?}");
        assert!(!chain.is_empty());
    }

    #[tokio::test]
    async fn wake_and_cancel_retire_only_the_active_browser_session() {
        let dir = tempfile::tempdir().unwrap();
        let app =
            Orchestrator::open_with_paths(vault::VaultPaths::from_root(dir.path().into()).unwrap())
                .unwrap();
        for wake in [false, true] {
            let (tx, rx) = oneshot::channel();
            let probe = app.check_browser("current".into(), move |link| tx.send(link).is_ok());
            let invalidate = async {
                let link = rx.await.unwrap();
                assert!(link.starts_with("http://127.0.0.1:"));
                app.cancel_browser_check("old").await;
                assert!(app.browser_check.lock().await.is_some());
                if wake {
                    app.invalidate_on_wake().await;
                } else {
                    app.cancel_browser_check("current").await;
                }
            };
            let (result, ()) = tokio::join!(probe, invalidate);
            assert!(result.is_err());
            assert!(app.browser_check.lock().await.is_none());
        }
    }
}
