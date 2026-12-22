//! On-demand latency selection for the app-created global outlet. The
//! subscription's own URLTests remain entirely under sing-box control.
use super::*;
use singbox_compiler::selection::AUTO;
use std::time::Duration;

fn faster<'a>(
    members: &'a [String],
    current: &str,
    results: &HashMap<String, Option<u64>>,
) -> Option<&'a str> {
    let delay = |tag: &str| results.get(tag).copied().flatten();
    let (best, ms) = members
        .iter()
        .filter_map(|n| Some((n, delay(n)?)))
        .min_by_key(|v| v.1)?;
    // Stay put on ties, small jitter or total failure.
    (best != current && delay(current).is_none_or(|old| ms.saturating_add(20) < old))
        .then_some(best.as_str())
}

impl OrchestratorData {
    fn automatic_global(
        &self,
        epoch: u64,
    ) -> Option<(ClashApiClient, Arc<link_monitor::LinkPaths>)> {
        #[cfg(target_os = "macos")]
        if tun_provider::kill_switch::installed() {
            use tun_provider::protection as pf;
            let TunState::Active { interface_name, pid: Some(pid), .. } = &self.snapshot.tun else {
                return None;
            };
            if pf::policy()?.mode == pf::Mode::Node || pf::blocked() || !pf::verified(interface_name, *pid) {
                return None;
            }
        }
        if self.snapshot.routing_mode != RoutingMode::Global
            || self.eval_route != epoch
            || self.exit.uncertain
            || self.exit.lease.is_some()
            || self.snapshot.tun_issue.is_some()
            || self.exit.tun_unverified
            || chain::pending(&self.paths)
        {
            return None;
        }
        let (client, paths) = self.selection_context().ok()?;
        (paths.global.as_deref() == Some("GLOBAL") && paths.layout.follow.is_some())
            .then_some((client, paths))
    }
}

impl Orchestrator {
    pub fn spawn_global_auto(&self) -> tokio::task::JoinHandle<()> {
        let app = self.clone();
        let mut events = self.watch_eval_state();
        tokio::spawn(async move {
            loop {
                let epoch = events.borrow_and_update().route;
                let next = app.refresh_global_auto(epoch).await.unwrap_or(epoch);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(180)) => {},
                    event = events.wait_for(|state| state.route != next) => {
                        if event.is_err() { return; }
                    }
                }
            }
        })
    }

    async fn refresh_global_auto(&self, epoch: u64) -> Option<u64> {
        let ((client, paths), url, timeout) = {
            let data = self.data.read().await;
            let settings = &data.state.settings;
            (
                data.automatic_global(epoch)?,
                settings.default_test_url.clone(),
                settings.test_timeout_ms,
            )
        };
        let before = auto_state(&client, &paths.layout).await?;
        // Dropping the JoinSet cancels outstanding requests on a manual switch,
        // mode change or controller replacement. Never hold op_lock over probes.
        let mut events = self.watch_eval_state();
        let members = before.members.clone();
        #[cfg(target_os = "macos")]
        let members = protection::restrict_auto(&paths, members);
        let delays = tokio::select! {
            _ = events.wait_for(|s| s.route != epoch) => return None,
            results = Self::test_batch(&client, url, timeout, members) => results.ok()?,
        };
        self.apply_global_auto(epoch, &client, &before, &delays)
            .await
    }

    async fn apply_global_auto(
        &self,
        epoch: u64,
        client: &ClashApiClient,
        before: &AutomaticState,
        delays: &HashMap<String, Option<u64>>,
    ) -> Option<u64> {
        let next = faster(&before.members, &before.current, delays)?;
        let _op = self.op_lock.lock().await;
        let (serving, paths) = self.data.read().await.automatic_global(epoch)?;
        if serving.controller_id() != client.controller_id() {
            return None;
        }
        if &auto_state(client, &paths.layout).await? != before {
            return None;
        }
        #[cfg(target_os = "macos")]
        if tun_provider::kill_switch::installed() {
            if self.data.read().await.service_routing.is_blocked_for_tun_or_protection() {
                if exit_protection::Plan::live_mode(client).await != Some(RoutingMode::Global) {
                    return None;
                }
                let policy = tun_provider::protection::policy()?;
                let live = client.get_proxies().await.ok()?;
                self.check_service_scope(&policy, &paths, &live).await.ok()?;
            }
            if !protection::automatic_allowed(&paths, next) { return None; }
        }
        // A lost acknowledgement may still have changed the route. Read back
        // once, invalidate stale evidence, and never replay an ambiguous PUT.
        let _ack = client.select_proxy(&before.tag, next).await;
        if auto_state(client, &paths.layout)
            .await
            .is_none_or(|g| g.current != next)
        {
            tracing::warn!("Could not confirm the automatic global selection");
        }
        let mut data = self.data.write().await;
        self.invalidate_eval_route(&mut data);
        self.publish_locked(&mut data);
        self.notify_eval_auto_locked(&data);
        Some(data.eval_route)
    }
}

#[derive(PartialEq)]
struct AutomaticState {
    tag: String,
    current: String,
    members: Vec<String>,
}

async fn auto_state(
    client: &ClashApiClient,
    layout: &singbox_compiler::selection::Layout,
) -> Option<AutomaticState> {
    let (mode, snapshot) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            exit_protection::Plan::live_mode(client),
            client.get_proxies()
        )
    })
    .await
    .ok()?;
    if mode? != RoutingMode::Global {
        return None;
    }
    let snapshot = snapshot.ok()?;
    let parent = snapshot
        .groups
        .iter()
        .find(|g| g.name == "GLOBAL" && g.is_selector())?;
    if parent.now.as_deref() != Some(AUTO) || parent.all.first()? != AUTO {
        return None;
    }
    let child = snapshot
        .groups
        .iter()
        .find(|g| g.name == AUTO && g.is_selector())?;
    let default = parent.all.get(1)?;
    // A controller can be reloaded in place. Do not probe or write to a
    // different graph, even if both of its selector lists agree internally.
    if layout.follow.as_ref() != Some(default)
        || child.all != layout.global_candidates
        || !child.all.contains(child.now.as_ref()?)
        || !child
            .all
            .iter()
            .filter(|n| *n != default)
            .eq(parent.all[2..].iter())
        || !child.all.iter().all(|n| snapshot.nodes.contains_key(n))
    {
        return None;
    }
    Some(AutomaticState {
        tag: child.name.clone(),
        current: child.now.clone()?,
        members: child.all.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_change_on_a_meaningful_improvement_or_failure() {
        let nodes = ["A".to_string(), "B".to_string()];
        for (a, b, want) in [
            (None, None, None),
            (Some(30), Some(15), None),
            (Some(50), Some(20), Some("B")),
            (None, Some(60), Some("B")),
            (Some(1), None, None),
        ] {
            let delays = HashMap::from([
                ("A".into(), a),
                ("B".into(), b),
                ("foreign".into(), Some(0)),
            ]);
            assert_eq!(faster(&nodes, "A", &delays), want);
        }
    }
    #[tokio::test]
    #[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
    async fn real_late_global_probes_cannot_override_manual() {
        use core_model::{KernelSource, RoutingMode};
        use serde_json::json;
        use tempfile::TempDir;
        use tokio::net::TcpListener;
        use tokio::time::{Duration, sleep, timeout};

        let tmp = TempDir::new().unwrap();
        let app = Orchestrator::open_with_paths(VaultPaths::from_root(tmp.path().into()).unwrap())
            .unwrap();
        let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
        app.register_kernel("integration".into(), binary, KernelSource::CustomBinary)
            .await
            .unwrap();
        let mut settings = app.get_settings().await;
        settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
        settings.default_test_url = "https://127.0.0.1:1/check".into();
        settings.ai_core_stability = false;
        app.update_settings(settings).await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw = json!({
            "outbounds":[
                {"type":"selector","tag":"Manual-Exit","outbounds":["A","B"]},
                {"type":"http","tag":"A","server":"127.0.0.1","server_port":1},
                {"type":"http","tag":"B","server":"127.0.0.1","server_port":b.local_addr().unwrap().port()}
            ],
            "route":{"final":"Manual-Exit"}
        });
        let profile = app
            .import_profile_text("independent".into(), raw.to_string(), None)
            .await
            .unwrap();
        app.start_or_reload_profile(&profile.id).await.unwrap();
        let task = app.spawn_global_auto();
        let ps = app.get_proxies().await.unwrap();
        let global = ps.groups.iter().find(|g| g.name == "GLOBAL").unwrap();
        let auto = global.automatic.as_deref().unwrap();
        app.select_proxy("GLOBAL", auto).await.unwrap();
        assert!(
            timeout(Duration::from_millis(180), b.accept())
                .await
                .is_err()
        );
        app.set_routing_mode(RoutingMode::Global).await.unwrap();
        let (socket, _) = timeout(Duration::from_secs(4), b.accept())
            .await
            .unwrap()
            .unwrap();
        let client = app.active_api_client().await.unwrap();
        let epoch = app.latest_eval_state().route;
        let (_, paths) = app.data.read().await.selection_context().unwrap();
        let before = auto_state(&client, &paths.layout).await.unwrap();
        let mut stale = singbox_compiler::selection::Layout::default();
        stale.follow = paths.layout.follow.clone();
        stale.global_candidates = vec!["A".into(), "foreign".into()];
        assert!(auto_state(&client, &stale).await.is_none());
        // Hold the real probe, then return deterministic measurements to the
        // commit path. The fixture never dials a public endpoint or trusts a test CA.
        let delays = HashMap::from([("A".into(), None), ("B".into(), Some(25))]);
        app.select_proxy("GLOBAL", "A").await.unwrap();
        drop(socket);
        sleep(Duration::from_millis(60)).await;
        assert!(
            app.apply_global_auto(epoch, &client, &before, &delays)
                .await
                .is_none()
        );
        let ps = app.get_proxies().await.unwrap();
        assert_eq!(
            ps.groups
                .iter()
                .find(|g| g.name == "GLOBAL")
                .unwrap()
                .now
                .as_deref(),
            Some("A")
        );
        assert!(
            timeout(Duration::from_millis(180), b.accept())
                .await
                .is_err()
        );
        task.abort();
        app.select_proxy("GLOBAL", auto).await.unwrap();
        // Even an A -> manual -> A race cannot resurrect the earlier result.
        assert!(
            app.apply_global_auto(epoch, &client, &before, &delays)
                .await
                .is_none()
        );
        let fresh = app.latest_eval_state().route;
        assert!(
            app.apply_global_auto(fresh, &client, &before, &delays)
                .await
                .is_some()
        );
        let ps = app.get_proxies().await.unwrap();
        let g = ps.groups.iter().find(|g| g.name == "GLOBAL").unwrap();
        assert_eq!(g.now.as_deref(), Some(auto));
        assert_eq!(g.effective.as_deref(), Some("B"));
        assert_eq!(
            ps.groups
                .iter()
                .find(|g| g.name == "Manual-Exit")
                .unwrap()
                .now
                .as_deref(),
            Some("A")
        );
        app.stop_kernel().await.unwrap();
    }
}
