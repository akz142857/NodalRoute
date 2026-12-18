use super::*;
use tokio::sync::oneshot;

pub(super) type PendingCheck = Arc<Mutex<Option<(String, oneshot::Sender<()>)>>>;

#[cfg(target_os = "macos")]
pub(super) fn binding_matches(
    iface: &str,
    pid: u32,
    peer: tun_provider::kill_switch::Peer,
) -> bool {
    let Ok(rules) = peer.pf(iface) else {
        return false;
    };
    let Ok(binding) = std::fs::read_to_string("/private/var/run/com.claycosmos.nodalroute.pf/live")
    else {
        return false;
    };
    binding.trim() == format!("{iface} {pid} {:x}", Sha256::digest(rules.as_bytes()))
}

#[cfg(target_os = "macos")]
type Target = (String, u32, tun_provider::kill_switch::Peer);

#[cfg(target_os = "macos")]
async fn replace_target(target: Target) -> RouteResult<()> {
    tokio::task::spawn_blocking(move || tun_provider::kill_switch::apply("retarget", Some(target)))
        .await
        .map_err(|_| RouteError::new(FailureStage::TunStart, "PF operation interrupted"))?
}

#[cfg(target_os = "macos")]
impl Orchestrator {
    pub(super) async fn protected_selection(
        &self,
        client: &ClashApiClient,
        group: &str,
        node: &str,
    ) -> RouteResult<()> {
        let invalid = || {
            RouteError::new(
                FailureStage::SelectorRejected,
                "全机断线保护需要全局模式和固定公网 IP 节点。请检查 TUN 和当前节点。",
            )
        };
        let (iface, pid, paths) = {
            let data = self.data.read().await;
            let TunState::Active {
                interface_name,
                pid: Some(pid),
                ..
            } = &data.snapshot.tun
            else {
                return Err(invalid());
            };
            (interface_name.clone(), *pid, data.selection_context()?.1)
        };
        if exit_protection::Plan::live_mode(client).await != Some(RoutingMode::Global) {
            return Err(invalid());
        }
        let mut choices = client.get_proxies().await?;
        let old = paths.global_peer(choices.clone()).ok_or_else(invalid)?;
        let selected = choices
            .groups
            .iter_mut()
            .find(|g| {
                g.name == group && g.is_selector() && g.all.iter().any(|member| member == node)
            })
            .ok_or_else(invalid)?;
        let previous = selected.now.replace(node.to_owned()).ok_or_else(invalid)?;
        let new = paths.global_peer(choices).ok_or_else(invalid)?;
        if old != new || !binding_matches(&iface, pid, old) {
            replace_target((iface.clone(), pid, new)).await?;
        }
        let ack = client.select_proxy(group, node).await;
        // Lost acknowledgements must not roll back a successfully applied choice.
        if let Ok(live) = client.get_proxies().await {
            let current = live
                .groups
                .iter()
                .find(|g| g.name == group)
                .and_then(|g| g.now.clone());
            let actual = paths.global_peer(live);
            if current.as_deref() == Some(node)
                && actual == Some(new)
                && binding_matches(&iface, pid, new)
            {
                return Ok(());
            }
            if current == Some(previous) && actual == Some(old) && old != new {
                replace_target((iface, pid, old)).await?;
            }
        }
        Err(ack.err().unwrap_or_else(invalid))
    }
}

impl Orchestrator {
    #[cfg(target_os = "macos")]
    pub async fn kill_switch(&self, action: String) -> RouteResult<()> {
        // Serialize TUN replacement, exit changes and authorization.
        let _op = self.op_lock.lock().await;
        let session = match action.as_str() {
            "release" | "verify" => None,
            "arm" => {
                let invalid = || {
                    RouteError::new(
                        FailureStage::TunStart,
                        "请先开启 TUN 和全局模式，并选择使用固定公网 IP 和端口的受支持节点。",
                    )
                };
                let (interface, pid, client, paths) = {
                    let data = self.data.read().await;
                    let snap = &data.snapshot;
                    let TunState::Active {
                        interface_name,
                        pid: Some(pid),
                        ..
                    } = &snap.tun
                    else {
                        return Err(invalid());
                    };
                    if !snap.tun_proxy_ready
                        || snap.tun_issue.is_some()
                        || snap.routing_mode != RoutingMode::Global
                    {
                        return Err(invalid());
                    }
                    let (client, paths) = data.selection_context()?;
                    (interface_name.clone(), *pid, client, paths)
                };
                if exit_protection::Plan::live_mode(&client).await != Some(RoutingMode::Global) {
                    return Err(invalid());
                }
                let peer = paths
                    .global_peer(client.get_proxies().await?)
                    .ok_or_else(invalid)?;
                Some((interface, pid, peer))
            }
            _ => {
                return Err(RouteError::new(
                    FailureStage::TunStart,
                    "Unknown Kill Switch action",
                ));
            }
        };
        let changes_policy = action != "verify";
        tokio::task::spawn_blocking(move || tun_provider::kill_switch::apply(&action, session))
            .await
            .map_err(|_| RouteError::new(FailureStage::TunStart, "PF operation interrupted"))??;
        if changes_policy {
            self.invalidate_eval_network(&mut *self.data.write().await);
        }
        Ok(())
    }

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
