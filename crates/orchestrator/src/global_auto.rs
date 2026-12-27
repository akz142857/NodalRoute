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
        // A selector PUT moves new connections even when existing ones stay
        // open. Avoid splitting a live Claude session between healthy exits.
        // Read the controller only for a prospective speed-only change, never
        // delay failover or manual selection behind this snapshot.
        let speed_only = matches!(delays.get(&before.current), Some(Some(_)));
        let check_session = speed_only && self.data.read().await.state.settings.ai_core_stability;
        let _op = if check_session {
            // Discard a prospective speed-only switch instead of queueing it
            // behind a manual action or wasting a controller snapshot.
            self.op_lock.try_lock().ok()?
        } else {
            self.op_lock.lock().await
        };
        let (serving, paths) = {
            let data = self.data.read().await;
            if speed_only && data.state.settings.ai_core_stability != check_session {
                return None;
            }
            data.automatic_global(epoch)?
        };
        if serving.controller_id() != client.controller_id() {
            return None;
        }
        // Read live selector state and active connections concurrently under op_lock
        // to eliminate a sequential loopback RTT and close the TOCTOU gap (I100).
        if check_session {
            let (live, connections) = tokio::join!(
                auto_state(client, &paths.layout),
                tokio::time::timeout(Duration::from_millis(500), client.get_connections())
            );
            if &live? != before {
                return None;
            }
            let snapshot = connections.ok()?.ok()?;
            if snapshot.connections.iter().any(|c| before.carries_claude(c)) {
                return None;
            }
        } else if &auto_state(client, &paths.layout).await? != before {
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

impl AutomaticState {
    fn carries_claude(&self, c: &core_model::ConnectionRecord) -> bool {
        c.destination_port == "443"
            && singbox_compiler::exit_protection::Service::Claude.matches(&c.host)
            && c.chains.contains(&self.current)
            && c.chains.contains(&self.tag)
            && c.chains.iter().any(|n| n == "GLOBAL")
    }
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
    fn only_the_current_automatic_claude_path_defers_selection() {
        let state = AutomaticState {
            tag: AUTO.into(),
            current: "A".into(),
            members: vec!["A".into(), "B".into()],
        };
        let mut row: core_model::ConnectionRecord = serde_json::from_value(serde_json::json!({
            "id":"test", "host":"WWW.ClAuDe.Ai.", "destination_ip":"","destination_port":"443",
            "network":"tcp", "rule":"", "rule_payload":"", "chains":["A", AUTO, "GLOBAL"],
            "upload":10, "download":20, "start":""
        }))
        .unwrap();
        assert!(state.carries_claude(&row));
        for host in ["notclaude.ai", "claude.ai.example.org", "chatgpt.com", ""] {
            row.host = host.into();
            assert!(!state.carries_claude(&row));
        }
        row.host = "claude.ai".into();
        row.destination_port = "80".into();
        assert!(!state.carries_claude(&row));
        row.destination_port = "443".into();
        for chain in [
            vec!["B", AUTO, "GLOBAL"],
            vec!["A", "GLOBAL"],
            vec!["A", AUTO],
        ] {
            row.chains = chain.into_iter().map(str::to_string).collect();
            assert!(!state.carries_claude(&row));
        }
    }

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
    async fn live_claude_tunnel_defers_speed_switch_but_not_failover() {
        use core_model::{KernelSource, RoutingMode};
        use serde_json::json;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::time::timeout;

        let tmp = tempfile::tempdir().unwrap();
        let app = Orchestrator::open_with_paths(VaultPaths::from_root(tmp.path().into()).unwrap())
            .unwrap();
        app.register_kernel(
            "integration".into(),
            std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
            KernelSource::CustomBinary,
        )
        .await
        .unwrap();
        let mut settings = app.get_settings().await;
        let port = singbox_manager::allocate_loopback_port().unwrap();
        settings.mixed_port = port;
        settings.ai_core_stability = true;
        settings.sniff.enabled = false;
        app.update_settings(settings).await.unwrap();
        // A fake HTTP proxy terminates CONNECT locally. No DNS or upstream dial.
        let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw = json!({
            "outbounds":[
                {"type":"selector","tag":"Manual-Exit","outbounds":["A","B"]},
                {"type":"http","tag":"A","server":"127.0.0.1","server_port":sink.local_addr().unwrap().port()},
                {"type":"http","tag":"B","server":"127.0.0.1","server_port":1}
            ],
            "route":{"final":"Manual-Exit"}
        });
        let profile = app
            .import_profile_text("session".into(), raw.to_string(), None)
            .await
            .unwrap();
        app.start_or_reload_profile(&profile.id).await.unwrap();
        app.set_routing_mode(RoutingMode::Global).await.unwrap();
        app.select_proxy("GLOBAL", AUTO).await.unwrap();
        let client = app.active_api_client().await.unwrap();
        let epoch = app.latest_eval_state().route;
        let (_, paths) = app.data.read().await.selection_context().unwrap();
        let before = auto_state(&client, &paths.layout).await.unwrap();
        let (_browser, _remote) = timeout(Duration::from_secs(4), async {
            let mut browser = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            browser
                .write_all(b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
                .await
                .unwrap();
            let (mut remote, _) = sink.accept().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(remote.read_u8().await.unwrap());
            }
            assert!(header.starts_with(b"CONNECT claude.ai:443 "));
            remote.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            browser.write_all(b"ping").await.unwrap();
            let mut ping = [0; 4];
            remote.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            (browser, remote)
        })
        .await
        .unwrap();
        let mut delays = HashMap::from([("A".into(), Some(100)), ("B".into(), Some(25))]);
        let speed = app
            .apply_global_auto(epoch, &client, &before, &delays)
            .await;
        let retained = auto_state(&client, &paths.layout).await.unwrap().current;
        delays.insert("A".into(), None);
        let fallback = app
            .apply_global_auto(epoch, &client, &before, &delays)
            .await;
        let after = auto_state(&client, &paths.layout).await.unwrap();
        // The existing tunnel still belongs to A. It cannot freeze B's selector.
        let idle = HashMap::from([("B".into(), Some(100)), ("A".into(), Some(25))]);
        let resumed = app
            .apply_global_auto(app.latest_eval_state().route, &client, &after, &idle)
            .await;
        let final_node = auto_state(&client, &paths.layout).await.unwrap().current;
        app.stop_kernel().await.unwrap();
        assert_eq!(retained, "A");
        assert!(speed.is_none());
        assert!(fallback.is_some());
        assert_eq!(after.current, "B");
        assert!(resumed.is_some());
        assert_eq!(final_node, "A");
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
