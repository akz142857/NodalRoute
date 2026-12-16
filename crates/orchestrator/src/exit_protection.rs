//! Device-local preferences, independent of subscriptions, sync and AI scores.
//! Only the rule set installed in a running kernel is reported as active.
use super::*;
use chrono::DateTime;
pub use singbox_compiler::exit_protection::{Mode, PathKind, Policy, Prediction, Service};
use singbox_compiler::exit_protection::{install, mode_name, predict};

const FILE: &str = "ai-exit-policy.json";
const LEASE_SECONDS: i64 = 300;

fn error(s: &str) -> RouteError {
    RouteError::new(FailureStage::SchemaGuard, s)
}

pub(super) struct Plan {
    pub(super) policy: Policy,
    predictions: [Vec<Prediction>; 3],
    nonce: Option<String>,
    indexes: Vec<usize>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Denial {
    pub service: Service,
    pub mode: Mode,
    pub at: DateTime<Utc>,
}

impl Plan {
    pub(super) fn observer(
        &mut self,
        tx: broadcast::Sender<Denial>,
    ) -> Option<singbox_manager::telemetry::LogObserver> {
        if self.indexes.is_empty() {
            return None;
        }
        let indexes = std::mem::take(&mut self.indexes);
        let mut policy = self.policy.clone();
        // Long lived TUN sessions never contain a temporary access alias.
        if policy.mode == Mode::Confirm && self.nonce.is_none() {
            policy.mode = Mode::Block;
        }
        let mut pending = HashMap::<u64, (Service, std::time::Instant)>::new();
        let mut last = HashMap::<Service, std::time::Instant>::new();
        Some(Box::new(move |line| {
            let Some((head, body)) = line.strip_prefix('[').and_then(|s| s.split_once("] ")) else {
                return;
            };
            let Some(id) = head
                .split_once(' ')
                .and_then(|(id, _)| id.parse::<u64>().ok())
            else {
                return;
            };
            if let Some(m) = body.strip_prefix("router: match[")
                && m.ends_with(" => reject")
            {
                let Some((service, started)) = pending.remove(&id) else {
                    return;
                };
                if started.elapsed().as_secs() > 10
                    || m.split_once(']')
                        .and_then(|(s, _)| s.parse::<usize>().ok())
                        .is_none_or(|i| indexes.binary_search(&i).is_err())
                {
                    return;
                }
                if last
                    .get(&service)
                    .is_some_and(|t| t.elapsed().as_secs() < 15)
                {
                    return;
                }
                last.insert(service, std::time::Instant::now());
                let _ = tx.send(Denial {
                    service,
                    mode: policy.mode,
                    at: Utc::now(),
                });
            } else if body.starts_with("inbound/")
                && let Some((_, target)) = body.split_once(": inbound connection to ")
            {
                pending.remove(&id);
                let Some((host, _)) = target.rsplit_once(':') else {
                    return;
                };
                if let Some(&service) = policy.services.iter().find(|s| s.matches(host)) {
                    if pending.len() >= 128 {
                        pending.clear();
                    }
                    pending.insert(id, (service, std::time::Instant::now()));
                }
            }
        }))
    }

    pub(super) fn prepare(doc: &Value, policy: Policy, tun: bool) -> Self {
        let nonce = (policy.mode == Mode::Confirm && !tun)
            .then(|| uuid::Uuid::new_v4().simple().to_string());
        Self {
            policy,
            nonce,
            indexes: Vec::new(),
            predictions: predict(doc),
        }
    }

    pub(super) fn install(&mut self, doc: &mut Value) -> RouteResult<()> {
        self.indexes = install(doc, &self.policy, self.nonce.as_deref())?;
        // sing-box accepts but ignores changes to unregistered modes. After
        // reloading in Direct/Global, Rule may no longer be registered.
        // This unsatisfiable rule registers modes without changing forwarding.
        if Self::needs_mode_registration(doc)
            && let Some(rules) = doc
                .pointer_mut("/route/rules")
                .and_then(Value::as_array_mut)
        {
            rules.push(
                serde_json::json!({"type":"logical","mode":"and","action":"reject",
                "rules":[{"clash_mode":"rule"},{"clash_mode":"direct"},{"clash_mode":"global"}]}),
            );
        }
        Ok(())
    }

    pub(super) async fn live_mode(client: &ClashApiClient) -> Option<RoutingMode> {
        match client
            .current_mode()
            .await
            .ok()?
            .to_ascii_lowercase()
            .as_str()
        {
            "rule" => Some(RoutingMode::Rule),
            "global" => Some(RoutingMode::Global),
            "direct" => Some(RoutingMode::Direct),
            _ => None,
        }
    }

    pub(super) fn needs_mode_registration(doc: &Value) -> bool {
        matches!(
            doc.pointer("/experimental/clash_api/default_mode")
                .and_then(Value::as_str),
            Some("direct" | "global")
        )
    }

    fn paths(&self, mode: RoutingMode) -> &[Prediction] {
        &self.predictions[match mode {
            RoutingMode::Rule => 0,
            RoutingMode::Global => 1,
            RoutingMode::Direct => 2,
        }]
    }
}

#[derive(Default)]
pub(super) struct State {
    pub policy: Policy,
    pub user: Option<Plan>,
    pub tun: Option<Plan>,
    pub tun_client: Option<ClashApiClient>,
    pub tun_observer: Option<tokio::task::JoinHandle<()>>,
    pub tun_unverified: bool,
    pub lease: Option<Lease>,
    pub uncertain: bool,
}

impl State {
    pub fn load(paths: &VaultPaths) -> RouteResult<Self> {
        let policy: Policy = vault::load_json_or_default(&paths.root.join(FILE))?;
        if policy.services.is_empty() {
            return Err(error("出口保护需要至少一个服务。"));
        }
        Ok(Self {
            policy,
            ..Default::default()
        })
    }

    pub fn reset_lease(&mut self) {
        self.lease = None;
        self.uncertain = false;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Lease {
    pub service: Service,
    pub until: DateTime<Utc>,
}

#[derive(Clone, Serialize)]
pub struct Status {
    pub policy: Policy,
    pub applied: Option<Policy>,
    pub paths: Vec<Prediction>,
    pub route: u64,
    pub revision: u64,
    pub routing_mode: RoutingMode,
    pub tun: bool,
    pub lease: Option<Lease>,
    pub domains: std::collections::BTreeMap<Service, &'static [&'static str]>,
    pub uncertain: bool,
}

impl OrchestratorData {
    // Never let the app's own AI diagnostics fall back to direct networking
    // when the user expects enforcement, even while restarting or on failure.
    pub(super) fn check_ai_probe(
        &self,
        direct_host: Option<&str>,
        port: Option<u16>,
    ) -> RouteResult<()> {
        let state = &self.exit;
        let active = if matches!(self.snapshot.tun, TunState::Active { .. }) {
            state.tun.as_ref()
        } else {
            state.user.as_ref()
        };
        let protected = |policy: &Policy| {
            policy.mode != Mode::Notify
                && direct_host.is_none_or(|host| policy.services.iter().any(|s| s.matches(host)))
        };
        if !protected(&state.policy) && !active.is_some_and(|p| protected(&p.policy)) {
            return Ok(());
        }
        if direct_host.is_some() {
            return Err(error("出口保护已暂停该域名的直连对比测试。"));
        }
        if port.is_none() || state.uncertain || active.is_none_or(|p| p.policy != state.policy) {
            return Err(error(
                "出口保护已暂停直连检测，请先启动内核并应用保护策略。",
            ));
        }
        Ok(())
    }

    fn exit_status(&self) -> Status {
        let tun = matches!(self.snapshot.tun, TunState::Active { .. });
        let state = &self.exit;
        let plan = if tun {
            state.tun.as_ref()
        } else if self.snapshot.kernel_ready {
            state.user.as_ref()
        } else {
            None
        };
        let routing_mode = self.snapshot.routing_mode;
        Status {
            policy: state.policy.clone(),
            applied: plan.map(|p| p.policy.clone()),
            paths: plan
                .map(|p| p.paths(routing_mode).to_vec())
                .unwrap_or_default(),
            route: self.eval_route,
            revision: self.snapshot.revision,
            routing_mode,
            tun,
            domains: Service::ALL.into_iter().map(|s| (s, s.domains())).collect(),
            lease: state.lease,
            uncertain: state.uncertain || (tun && (plan.is_none() || state.tun_unverified)),
        }
    }
}

impl Orchestrator {
    pub fn subscribe_exit_denials(&self) -> broadcast::Receiver<Denial> {
        self.exit_denials.subscribe()
    }

    pub async fn exit_protection(&self) -> Status {
        self.data.read().await.exit_status()
    }

    pub async fn set_exit_protection(
        &self,
        policy: Policy,
        revision: u64,
        reload: bool,
    ) -> RouteResult<Status> {
        let _op = self.op_lock.lock().await;
        let id = {
            let mut data = self.data.write().await;
            if policy.services.is_empty() {
                return Err(error("请至少选择一项 AI 服务。"));
            }
            if data.snapshot.revision != revision {
                return Err(error("网络状态已变化，请重新确认。"));
            }
            if !matches!(
                data.snapshot.tun,
                TunState::Disabled | TunState::Error { .. }
            ) {
                return Err(error("请先关闭 TUN 再修改保护策略。"));
            }
            let id = data.active_kernel.as_ref().map(|k| k.profile_id.clone());
            let change_rules = data.exit.user.as_ref().is_some_and(|p| {
                p.policy != policy && (p.policy.mode != Mode::Notify || policy.mode != Mode::Notify)
            });
            if change_rules && !reload {
                return Err(error("修改保护规则需要确认重载内核。"));
            }
            vault::save_json_atomic(&data.paths.root.join(FILE), &policy)?;
            if data.exit.policy != policy {
                data.exit.policy = policy.clone();
                self.invalidate_eval_route(&mut data);
                self.notify_eval_auto_locked(&data);
            }
            if !change_rules {
                if let Some(plan) = &mut data.exit.user {
                    plan.policy = policy;
                }
                self.publish_locked(&mut data);
                return Ok(data.exit_status());
            }
            id
        };
        // A failed preflight leaves the live plan untouched. Expose mismatched
        // requested/applied policies so the operator can retry or revert.
        if let Some(id) = id {
            self.start_profile_locked(&id).await?;
        }
        Ok(self.exit_protection().await)
    }

    pub async fn allow_exit(&self, route: u64, service: Service) -> RouteResult<Status> {
        let _op = self.op_lock.lock().await;
        let (client, alias, mode) = {
            let data = self.data.read().await;
            let stale = || error("当前网络或策略已变化，请重新检查。");
            let plan = data.exit.user.as_ref().ok_or_else(stale)?;
            if data.eval_route != route
                || data.exit.policy != plan.policy
                || data.exit.lease.is_some()
                || data.exit.uncertain
                || !data.snapshot.kernel_ready
                || matches!(data.snapshot.tun, TunState::Active { .. })
            {
                return Err(stale());
            }
            if !plan.policy.services.contains(&service) {
                return Err(stale());
            }
            let nonce = plan.nonce.as_ref().ok_or_else(stale)?;
            let client = data
                .active_kernel
                .as_ref()
                .ok_or_else(stale)?
                .api_client
                .clone();
            (
                client,
                service.alias(nonce, mode_name(data.snapshot.routing_mode)),
                data.snapshot.routing_mode,
            )
        };
        if Plan::live_mode(&client).await != Some(mode) {
            return Err(error("当前网络或策略已变化，请重新检查。"));
        }
        // Arm recovery before PATCH: an API timeout may still mean the mode changed.
        let until = Utc::now() + chrono::Duration::seconds(LEASE_SECONDS);
        let lease = Lease { until, service };
        let start = std::time::Instant::now();
        self.data.write().await.exit.lease = Some(lease);
        let app = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                {
                    let data = app.data.read().await;
                    if data.exit.lease != Some(lease) {
                        break;
                    }
                    if Utc::now() < until
                        && start.elapsed().as_secs() < LEASE_SECONDS as u64
                        && !data.exit.uncertain
                    {
                        continue;
                    }
                }
                let _op = app.op_lock.lock().await;
                if app.data.read().await.exit.lease != Some(lease) {
                    break;
                }
                if app.revoke_exit_locked().await.is_ok() {
                    break;
                }
            }
        });
        if client.set_named_mode(&alias).await.is_err() {
            self.revoke_exit_locked().await?;
            return Err(error("内核未确认临时放行，请重新检查。"));
        }
        let mut data = self.data.write().await;
        self.invalidate_eval_route(&mut data);
        self.notify_eval_auto_locked(&data);
        self.publish_locked(&mut data);
        Ok(data.exit_status())
    }

    pub async fn revoke_exit(&self) -> RouteResult<Status> {
        let _op = self.op_lock.lock().await;
        self.revoke_exit_locked().await?;
        Ok(self.exit_protection().await)
    }

    pub(super) async fn revoke_exit_locked(&self) -> RouteResult<()> {
        let (client, mode, service) = {
            let data = self.data.read().await;
            let Some(lease) = data.exit.lease else {
                return Ok(());
            };
            let Some(kernel) = &data.active_kernel else {
                return Ok(());
            };
            (
                kernel.api_client.clone(),
                data.snapshot.routing_mode,
                lease.service,
            )
        };
        let restored = client.set_mode(mode).await.is_ok();
        // Close matching persistent transports so new HTTP/2 streams can't
        // reuse an exception. Do not disconnect unrelated sessions.
        let mut closed = false;
        if restored && let Ok(connections) = client.get_connections().await {
            closed = true;
            for conn in connections.connections {
                if service.matches(&conn.host) && client.close_connection(&conn.id).await.is_err() {
                    closed = false;
                }
            }
        }
        let mut data = self.data.write().await;
        if !restored || !closed {
            if !data.exit.uncertain {
                data.exit.uncertain = true;
                self.invalidate_eval_route(&mut data);
                self.publish_locked(&mut data);
            }
            return Err(error("无法确认临时放行已结束，正在重试。请检查内核。"));
        }
        data.exit.reset_lease();
        self.invalidate_eval_route(&mut data);
        self.notify_eval_auto_locked(&data);
        self.publish_locked(&mut data);
        Ok(())
    }
}
