//! A launchd TUN already has a mixed inbound. Move our proxy lease to that
//! listener instead of starting a second, competing user-mode kernel.
use super::*;
use exit_protection::Plan;
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Duration, sleep, timeout};

impl OrchestratorData {
    // The service store or even the source profile can disappear while
    // launchd is still serving its config. Check before touching the ledger.
    pub(super) fn has_saved_service_tun(&self) -> bool {
        let Ok(entries) = std::fs::read_dir(&self.paths.run_dir) else {
            return false;
        };
        entries
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tun.json"))
            .filter_map(|entry| {
                let path = entry.path();
                let meta = path.symlink_metadata().ok()?;
                if !meta.is_file() || vault::unsafe_link(&meta) {
                    return None;
                }
                #[cfg(unix)]
                if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
                    return None;
                }
                vault::load_json_or_default::<Value>(&path).ok()
            })
            .any(|doc| singbox_compiler::service_routing::contains_service_plan(&doc))
    }

    pub(super) fn automatic_tun_stop_pid(&self) -> Option<u32> {
        match self.snapshot.tun {
            TunState::Active {
                pid: Some(pid),
                profile_id: Some(_),
                ..
            } if self.exit.owned_tun_pid == Some(pid) && pid > 1 => Some(pid),
            _ => None,
        }
    }

    pub(super) fn proxy_port(&self) -> Option<u16> {
        if let TunState::Active { mixed_port, .. } = self.snapshot.tun {
            return mixed_port.filter(|&p| {
                p != 0
                    && self.exit.tun_client.is_some()
                    && matches!(self.snapshot.tun_issue, None | Some(TunIssue::Interface))
            });
        }
        self.active_kernel.as_ref().map(|k| k.mixed_port)
    }

    pub(super) fn proxy_client(&self) -> RouteResult<ClashApiClient> {
        if matches!(self.snapshot.tun, TunState::Active { .. }) {
            self.proxy_port().and(self.exit.tun_client.clone())
        } else {
            self.active_kernel.as_ref().map(|k| k.api_client.clone())
        }
        .ok_or_else(|| RouteError::new(FailureStage::ApiProbe, "本机代理控制接口尚未就绪。"))
    }
}

// A listening socket alone might belong to another app.
pub(super) async fn mixed_ready(port: u16) -> Option<()> {
    let mut socket = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.ok()?;
    socket.write_all(&[5, 1, 0]).await.ok()?;
    let mut reply = [0; 2];
    socket.read_exact(&mut reply).await.ok()?;
    (reply == [5, 0]).then_some(())
}

pub(super) async fn probe(client: &ClashApiClient, port: u16) -> Option<RoutingMode> {
    timeout(Duration::from_secs(2), async {
        let mode = Plan::live_mode(client).await?;
        mixed_ready(port).await?;
        Some(mode)
    })
    .await
    .ok()
    .flatten()
}

pub(super) async fn wait_ready(
    client: &ClashApiClient,
    port: u16,
    desired: Option<RoutingMode>,
    limit: Duration,
) -> Option<RoutingMode> {
    timeout(limit, async {
        loop {
            if let Some(mode) = probe(client, port).await {
                return match desired {
                    Some(target) if target != mode => Plan::ensure_mode(client, target).await,
                    _ => Some(mode),
                };
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .ok()
    .flatten()
}

pub(super) struct RecoveredTun {
    pub(super) state: TunState,
    pub(super) controller: Option<(ClashApiClient, RoutingMode)>,
    pub(super) plan: Option<Plan>,
    pub(super) allow_lan: Option<bool>,
}

#[cfg(target_os = "macos")]
async fn reconcile_dns(saved: &Value, run_dir: &std::path::Path, client: &ClashApiClient) {
    if guard_dns::reconcile(saved, &guard_dns::path(run_dir, client.secret()))
        .await
        .is_err()
    {
        tracing::warn!("Could not confirm the recovered TUN DNS policy");
    }
}

fn saved_controller(config: &Value, port: u16) -> Option<ClashApiClient> {
    let api = config.pointer("/experimental/clash_api")?;
    let addr: SocketAddrV4 = api["external_controller"].as_str()?.parse().ok()?;
    let secret = api["secret"].as_str()?;
    if *addr.ip() != Ipv4Addr::LOCALHOST
        || addr.port() == 0
        || addr.port() == port
        || secret.len() != 64
        || !secret.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    ClashApiClient::new(&addr.to_string(), secret).ok()
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Health {
    Ready,
    Degraded(TunIssue),
    Gone,
    /// launchd kept reporting another process. It will not heal by itself.
    Replaced,
}

pub(super) const START_WAIT: Duration = Duration::from_secs(5);
const RECOVER_WAIT: Duration = Duration::from_millis(1500);

/// Consecutive confirmed identity mismatches before giving up (~18 s).
const IDENTITY_LIMIT: u32 = 3;

fn health(pid: u32, interface: &str, observed: &TunComponentStatus, proxy_ok: bool) -> Health {
    let up = observed.active_utun.iter().any(|name| name == interface);
    if observed.running_pid.is_none() && !up && !proxy_ok {
        Health::Gone
    } else if observed.running_pid != Some(pid) {
        Health::Degraded(TunIssue::Identity)
    } else if !proxy_ok {
        Health::Degraded(TunIssue::Unresponsive)
    } else if !up {
        Health::Degraded(TunIssue::Interface)
    } else {
        Health::Ready
    }
}

/// Count confirmed identity mismatches. Any other result resets the streak.
fn escalate(streak: u32, result: Health) -> (u32, Health) {
    if result != Health::Degraded(TunIssue::Identity) {
        return (0, result);
    }
    let streak = streak + 1;
    (streak, if streak >= IDENTITY_LIMIT { Health::Replaced } else { result })
}

impl Orchestrator {
    /// Only an authenticated, healthy session can explain a TCP bind failure
    /// on the exact listener we are about to replace. Never retire a different
    /// port owner as part of an in-place reload.
    pub(super) async fn check_tun_reload_port(&self, port: u16, lan: bool) -> RouteResult<()> {
        // macOS may allow a wildcard bind beside a more-specific loopback
        // listener. Local proxy clients must reach this daemon on both scopes.
        let check = check_mixed_port(port, lan).and_then(|()| {
            if !lan {
                return Ok(());
            }
            check_mixed_port(port, false).map_err(|mut error| {
                if let Some(conflict) = &mut error.port_conflict {
                    conflict.allow_lan = true;
                }
                error
            })
        });
        let Err(error) = check else {
            return Ok(());
        };
        let (client, pid, launchd) = {
            let data = self.data.read().await;
            let Some(pid) = data.automatic_tun_stop_pid() else {
                return Err(error);
            };
            if !error.port_conflict.as_ref().is_some_and(|c| c.tcp)
                || data.proxy_port() != Some(port)
                || data.tun_allow_lan != Some(lan)
                || data.snapshot.tun_issue.is_some()
            {
                return Err(error);
            }
            let launchd = matches!(&data.snapshot.tun, TunState::Active { provider, .. }
                if provider == "launchd-singbox-tun");
            (data.proxy_client()?, pid, launchd)
        };
        if (launchd && self.tun_status().await.running_pid != Some(pid))
            || probe(&client, port).await.is_none()
        {
            return Err(error);
        }
        Ok(())
    }

    // Ignore observations that raced a stop or a new handoff. Only a confirmed
    // disappearance may trigger the conflict-aware restoration of our lease.
    async fn publish_tun_health(&self, session: &TunState, health: Health) {
        let _op = self.op_lock.lock().await;
        let mut data = self.data.write().await;
        if data.snapshot.tun != *session {
            return;
        }
        if matches!(health, Health::Gone | Health::Replaced) {
            if matches!(data.snapshot.system_proxy, SystemProxyState::Active { .. }) {
                drop(data);
                let _ = self.restore_proxy_locked().await;
                data = self.data.write().await;
            }
            data.snapshot.tun = TunState::ResidualDetected {
                detail: if health == Health::Gone {
                    "TUN 服务已退出，请关闭 TUN 后重试。"
                } else {
                    "TUN 进程已变化，请关闭 TUN 后重新开启。"
                }
                .into(),
            };
        } else {
            let issue = if let Health::Degraded(issue) = health {
                Some(issue)
            } else {
                None
            };
            if data.snapshot.tun_issue == issue {
                return;
            }
            data.snapshot.tun_issue = issue;
        }
        self.publish_locked(&mut data);
    }

    pub(super) async fn recover_tun(
        &self,
        status: Option<TunComponentStatus>,
        tun_stack: String,
    ) -> Option<RecoveredTun> {
        let status = status?;
        let pid = status.running_pid?;
        let unique_session = pid > 1 && status.active_utun.len() == 1;
        let Some(interface_name) = status.active_utun.into_iter().next() else {
            return Some(RecoveredTun {
                state: TunState::ResidualDetected {
                    detail: "TUN 服务正在运行，但没有找到对应的虚拟网卡。".into(),
                },
                allow_lan: None,
                controller: None,
                plan: None,
            });
        };
        let guard = self.data.read().await;
        // Without the originating process, a mutable saved file and a
        // controller reporting matching tag names cannot attest loaded rules.
        let quarantined = guard.service_routing.recovery_required;
        if !guard.service_routing.can_probe_ordinary_tun() || (quarantined && !unique_session) {
            return Some(RecoveredTun {
                state: TunState::ResidualDetected {
                    detail: "无法核实上次 TUN 会话的服务路由，已暂停自动接管。".into(),
                },
                allow_lan: None,
                controller: None,
                plan: None,
            });
        }
        let saved = guard.state.profiles.iter().find_map(|profile| {
            let id = &profile.id;
            guard.paths.validate_profile(id).ok()?;
            let path = guard.paths.run_dir.join(format!("{id}.tun.json"));
            let meta = std::fs::symlink_metadata(&path).ok()?;
            if !meta.is_file() || vault::unsafe_link(&meta) {
                return None;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
                    return None;
                }
            }
            Some((
                id.clone(),
                vault::load_json_or_default::<Value>(&path).ok()?,
            ))
        });
        let policy = guard.exit.policy.clone();
        let run_dir = guard.paths.run_dir.clone();
        drop(guard);
        let Some((profile_id, saved)) = saved else {
            return Some(RecoveredTun {
                state: TunState::ResidualDetected {
                    detail: "检测到 TUN 服务，但无法确认它使用的配置。".into(),
                },
                allow_lan: None,
                controller: None,
                plan: None,
            });
        };
        // If the store was deleted while a daemon was serving a previous
        // plan, never adopt its controller or reconcile DNS as an ordinary TUN.
        if singbox_compiler::service_routing::contains_service_plan(&saved) {
            return Some(RecoveredTun {
                state: TunState::ResidualDetected {
                    detail: "检测到未核实的服务路由规则，已暂停自动接管 TUN。".into(),
                },
                allow_lan: None,
                controller: None,
                plan: None,
            });
        }
        let inbound = |kind: &str| {
            saved
                .get("inbounds")?
                .as_array()?
                .iter()
                .find(|i| i["type"] == kind)
        };
        let stack = inbound("tun")
            .and_then(|v| v["stack"].as_str())
            .map(str::to_owned)
            .unwrap_or(tun_stack);
        let mixed_port = inbound("mixed")
            .and_then(|v| v["listen_port"].as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p != 0);
        let allow_lan = match inbound("mixed").and_then(|v| v["listen"].as_str()) {
            Some("127.0.0.1") => Some(false),
            Some("0.0.0.0") => Some(true),
            _ => None,
        };
        let controller = if let Some(port) = mixed_port
            && inbound("tun").is_some()
            && let Some(client) = saved_controller(&saved, port)
        {
            // The daemon predates this process. It needs no cold start, and a
            // stuck one must not hold the operation lock for long.
            wait_ready(&client, port, None, RECOVER_WAIT)
                .await
                .map(|mode| (client, mode))
        } else {
            None
        };
        // Preserve the ordinary recovery order. Only quarantine defers DNS
        // reconciliation until after the existing exit policy is verified.
        #[cfg(target_os = "macos")]
        if !quarantined && let Some((client, _)) = &controller {
            reconcile_dns(&saved, &run_dir, client).await;
        }
        #[cfg(target_os = "macos")]
        let deferred_dns = quarantined.then(|| (saved.clone(), run_dir.clone()));
        let mut plan = if controller.is_some() {
            tokio::task::spawn_blocking(move || Plan::recover_tun(saved, policy, &run_dir))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        if let (Some(plan_ref), Some((client, _)), Some(port)) = (&plan, &controller, mixed_port)
            && !plan_ref.verify_live(client, port).await
        {
            plan = None;
        }
        if quarantined && plan.is_none() {
            return Some(RecoveredTun {
                state: TunState::ResidualDetected {
                    detail: "服务策略待恢复，无法核实已有 TUN 的出口保护。".into(),
                },
                allow_lan: None,
                controller: None,
                plan: None,
            });
        }
        #[cfg(target_os = "macos")]
        if let (Some((doc, dir)), Some((client, _))) = (deferred_dns, &controller) {
            reconcile_dns(&doc, &dir, client).await;
        }
        Some(RecoveredTun {
            state: TunState::Active {
                interface_name,
                stack,
                provider: status.provider,
                pid: Some(pid),
                mixed_port,
                profile_id: Some(profile_id),
            },
            controller,
            plan,
            allow_lan,
        })
    }

    pub(super) fn attach_tun_protection(
        &self,
        data: &mut OrchestratorData,
        client: &ClashApiClient,
        mut plan: Plan,
    ) {
        if let Some(task) = data.exit.tun_observer.take() {
            task.abort();
        }
        data.exit.tun_observer = plan.observer(self.exit_denials.clone()).map(|observer| {
            singbox_manager::telemetry::observe_only(client, self.telemetry_tx.clone(), observer)
        });
        data.exit.tun = Some(plan);
    }

    /// A session without a verified controller still needs exit detection.
    /// Watch only launchd and the interface. Any other observation leaves the
    /// existing Unresponsive state alone. Attaching a controller aborts this.
    pub(super) fn watch_tun_presence(
        &self,
        data: &mut OrchestratorData,
        inspect: impl Fn() -> TunComponentStatus + Clone + Send + Sync + 'static,
        readopt: bool,
    ) {
        let session = data.snapshot.tun.clone();
        let TunState::Active {
            pid: Some(pid),
            interface_name,
            ..
        } = &session
        else {
            return;
        };
        let (pid, interface) = (*pid, interface_name.clone());
        let app = self.clone();
        data.tun_tasks.push(tokio::spawn(async move {
            let gone = || async {
                let status = tokio::task::spawn_blocking(inspect.clone()).await.ok();
                status.is_some_and(|s| health(pid, &interface, &s, false) == Health::Gone)
            };
            // A controller that was only slow at launch can still be verified.
            // Back off, because each attempt briefly holds the operation lock.
            let mut wait = 5;
            let mut next = tokio::time::Instant::now() + Duration::from_secs(wait);
            loop {
                sleep(Duration::from_secs(5)).await;
                if readopt && tokio::time::Instant::now() >= next {
                    if app.readopt_tun(&session, inspect.clone()).await {
                        return;
                    }
                    wait = (wait * 2).min(60);
                    next = tokio::time::Instant::now() + Duration::from_secs(wait);
                }
                if gone().await && {
                    sleep(Duration::from_secs(1)).await;
                    gone().await
                } {
                    // The root monitor may be restarting it. PF still blocks, and
                    // the replacement can only be adopted while this task runs.
                    #[cfg(target_os = "macos")]
                    if readopt && tun_provider::kill_switch::installed() {
                        continue;
                    }
                    app.publish_tun_health(&session, Health::Gone).await;
                    return;
                }
            }
        }));
    }

    /// Repeat the launch-time adoption with the same checks. Another process or
    /// interface is accepted only while the root-owned PF session attests it.
    async fn readopt_tun(
        &self,
        session: &TunState,
        inspect: impl Fn() -> TunComponentStatus + Send + 'static,
    ) -> bool {
        let _op = self.op_lock.lock().await;
        let stack = {
            let data = self.data.read().await;
            if data.snapshot.tun != *session
                || data.exit.tun_client.is_some()
                || data.exit.tun_unverified
                || data.has_saved_service_tun()
            {
                return false;
            }
            data.state.settings.tun_stack.clone()
        };
        let status = tokio::task::spawn_blocking(inspect).await.ok();
        let Some(RecoveredTun { state, controller: Some((client, mode)), plan: Some(plan), allow_lan }) =
            self.recover_tun(status, stack).await
        else {
            return false;
        };
        let identity = |tun: &TunState| match tun {
            TunState::Active { interface_name, pid: Some(pid), profile_id, .. } => {
                Some((interface_name.clone(), *pid, profile_id.clone()))
            }
            _ => None,
        };
        let (Some(old), Some(new)) = (identity(session), identity(&state)) else {
            return false;
        };
        #[cfg(target_os = "macos")]
        let attested = tun_provider::protection::verified(&new.0, new.1);
        #[cfg(not(target_os = "macos"))]
        let attested = false;
        if old.2 != new.2 || (old != new && !attested) {
            return false;
        }
        let mut data = self.data.write().await;
        if data.snapshot.tun != *session {
            return false;
        }
        data.snapshot.tun = state;
        data.tun_allow_lan = allow_lan;
        data.snapshot.tun_dns_ready = None;
        self.attach_tun_protection(&mut data, &client, plan);
        // This replaces the calling task. No await after this point.
        self.attach_tun_controller(&mut data, client, mode);
        self.invalidate_eval_network(&mut data);
        self.publish_locked(&mut data);
        true
    }

    /// Return true if a metadata-only notification needs a full resample.
    pub(super) async fn refresh_tun_dns(&self) -> bool {
        let session = self.data.read().await.snapshot.tun.clone();
        if !matches!(&session, TunState::Active { provider, .. } if provider == "launchd-singbox-tun")
        {
            return false;
        }
        let observed = tokio::task::spawn_blocking(tun_provider::dns::default_resolver_is_tun)
            .await
            .ok()
            .flatten();
        let mut data = self.data.write().await;
        if data.snapshot.tun == session && data.snapshot.tun_dns_ready != observed {
            data.snapshot.tun_dns_ready = observed;
            self.publish_locked(&mut data);
            return true;
        }
        data.snapshot.tun != session || observed != Some(true)
    }

    // Only adopt a replacement attested by the current root-owned PF session.
    // The controller credential, previous plan, route mode and fixed peer must
    // still agree. Never revoke the proxy lease while recovery is in progress.
    #[cfg(target_os = "macos")]
    async fn adopt_protected_tun(&self, old: &TunState, client: &ClashApiClient, port: u16) -> bool {
        let _op = self.op_lock.lock().await;
        {
            let data = self.data.read().await;
            if data.snapshot.tun != *old || data.exit.tun_unverified || data.exit.tun.is_none() {
                return false;
            }
        }
        let status = self.tun_status().await;
        let (Some(pid), [iface]) = (status.running_pid, status.active_utun.as_slice()) else {
            return false;
        };
        if probe(client, port).await != Some(RoutingMode::Global) {
            return false;
        }
        let Ok(proxies) = client.get_proxies().await else { return false };
        let Ok(fresh) = ClashApiClient::new(client.base_url().trim_start_matches("http://"), client.secret()) else {
            return false;
        };
        let mut data = self.data.write().await;
        let Some(plan) = data.exit.tun.as_ref() else {
            return false;
        };
        if data.snapshot.tun != *old
            || data.exit.tun_unverified
            || !protection::binding_matches(&data, iface, pid, &plan.link_paths, proxies)
        {
            return false;
        }
        if let TunState::Active { interface_name, pid: current, .. } = &mut data.snapshot.tun {
            interface_name.clone_from(iface);
            *current = Some(pid);
        }
        data.snapshot.tun_dns_ready = None;
        if let Some(plan) = data.exit.tun.take() {
            self.attach_tun_protection(&mut data, &fresh, plan);
        }
        // attach_tun_controller replaces this monitor. No await after this point.
        self.attach_tun_controller(&mut data, fresh, RoutingMode::Global);
        self.invalidate_eval_network(&mut data);
        self.publish_locked(&mut data);
        true
    }

    pub(super) fn attach_tun_controller(
        &self,
        data: &mut OrchestratorData,
        client: ClashApiClient,
        mode: RoutingMode,
    ) {
        data.mode_initialized = true;
        data.snapshot.routing_mode = mode;
        data.snapshot.tun_issue = None;
        if let TunState::Active { pid, .. } = data.snapshot.tun {
            data.exit.owned_tun_pid = pid;
        }
        data.exit.tun_client = Some(client.clone());
        for task in data.tun_tasks.drain(..) {
            task.abort();
        }
        data.tun_tasks =
            singbox_manager::telemetry::spawn_metrics(&client, self.telemetry_tx.clone());
        if !matches!(&data.snapshot.tun, TunState::Active { provider, .. } if provider == "launchd-singbox-tun")
        {
            return;
        }
        let app = self.clone();
        data.tun_tasks.push(tokio::spawn(async move {
            // The dynamic store may still be publishing the new DNS service.
            sleep(Duration::from_millis(750)).await;
            app.refresh_tun_dns().await;
            let mut checked_dns = tokio::time::Instant::now();
            let mut identity = 0;
            loop {
                sleep(Duration::from_secs(5)).await;
                let session = app.data.read().await.snapshot.tun.clone();
                let TunState::Active {
                    pid: Some(pid),
                    ref interface_name,
                    mixed_port: Some(port),
                    ..
                } = session
                else {
                    return;
                };
                let sample = || async {
                    let (status, mode) = tokio::join!(app.tun_status(), probe(&client, port));
                    health(pid, interface_name, &status, mode.is_some())
                };
                let mut result = sample().await;
                if result != Health::Ready {
                    sleep(Duration::from_secs(1)).await;
                    let second = sample().await;
                    if second == Health::Gone && result != Health::Gone {
                        continue;
                    }
                    result = second;
                }
                #[cfg(target_os = "macos")]
                if matches!(result, Health::Gone | Health::Degraded(TunIssue::Identity))
                    && tun_provider::kill_switch::installed()
                {
                    if app.adopt_protected_tun(&session, &client, port).await {
                        return;
                    }
                    app.publish_tun_health(&session, Health::Degraded(TunIssue::Identity)).await;
                    continue;
                }
                (identity, result) = escalate(identity, result);
                app.publish_tun_health(&session, result).await;
                if matches!(result, Health::Gone | Health::Replaced) {
                    return;
                }
                if checked_dns.elapsed() >= Duration::from_secs(15) {
                    app.refresh_tun_dns().await;
                    checked_dns = tokio::time::Instant::now();
                }
            }
        }));
    }

    pub(super) async fn retire_kernel_for_tun(&self) -> RouteResult<()> {
        let port = self.data.read().await.proxy_port();
        let rebind = if let Some(port) = port {
            self.update_owned_proxy_locked(Some(port)).await
        } else {
            self.restore_proxy_locked().await.and_then(|_| {
                Err(RouteError::new(
                    FailureStage::TunStart,
                    "TUN 已启动，但无法确认代理端口或路由模式。请关闭 TUN 后重试。",
                ))
            })
        };
        let (old, paths) = {
            let mut guard = self.data.write().await;
            let old = guard.detach_kernel();
            guard.snapshot.kernel = KernelState::Stopped;
            (old, guard.paths.clone())
        };
        if let Some(mut old) = old {
            old.shutdown().await?;
            paths.purge_kernel_configs();
        }
        rebind
    }

    pub(super) async fn stop_tun_locked(
        &self,
        resume_proxy: bool,
        stop: impl FnOnce() -> RouteResult<()> + Send + 'static,
    ) -> RouteResult<RuntimeSnapshot> {
        // A quit may arrive even while launchd is still stopping. Keep that
        // cancellation visible through the port drain and proxy restoration.
        let cancel = self.cancel_launch.subscribe();
        self.capture_final_traffic_fast().await;
        // A cancelled authorization must leave the existing route and ledger intact.
        tokio::task::spawn_blocking(stop).await.map_err(|e| {
            RouteError::new(
                if resume_proxy {
                    FailureStage::TunStop
                } else {
                    FailureStage::TunUninstall
                },
                e.to_string(),
            )
        })??;
        let mut guard = self.data.write().await;
        let owned = matches!(guard.snapshot.system_proxy, SystemProxyState::Active { .. })
            && guard.active_kernel.is_none();
        let resume = match &guard.snapshot.tun {
            TunState::Active { profile_id, .. } if resume_proxy && owned => profile_id.clone(),
            _ => None,
        };
        guard.paths.purge_tun_configs();
        guard.snapshot.tun = TunState::Disabled;
        guard.snapshot.last_error = None;
        let snap = self.publish_locked(&mut guard);
        drop(guard);
        if !owned {
            return Ok(snap);
        }
        if let Some(id) = resume {
            match self.start_cancellable_locked(&id, None, cancel).await {
                Ok(snap) => return Ok(snap),
                Err(err) => {
                    if matches!(
                        self.get_snapshot().await.system_proxy,
                        SystemProxyState::Active { .. }
                    ) {
                        let restored = self.restore_proxy_locked().await;
                        let mut data = self.data.write().await;
                        self.publish_locked(&mut data);
                        restored?;
                    }
                    return Err(err);
                }
            }
        }
        let result = self.restore_proxy_locked().await;
        let mut data = self.data.write().await;
        let snap = self.publish_locked(&mut data);
        result.map(|_| snap)
    }
}

#[cfg(test)]
#[path = "tun_session_tests.rs"]
mod tests;
