//! Keep the privileged process, DNS service and proxy listener alive. Only
//! swap a local data-only rule set. An atomic rename is not a kernel ACK.
use super::*;
use singbox_compiler::exit_protection::{CHECK_SUFFIX, tun_domains};
use tokio::io::AsyncWriteExt;
use tokio::time::{Duration, sleep, timeout};

pub(super) fn path(dir: &Path, secret: &str) -> PathBuf {
    let id = hex::encode(&Sha256::digest(secret.as_bytes())[..16]);
    dir.join(format!("{id}.tun-exit.json"))
}

fn revision(policy: &Policy) -> String {
    let bytes = serde_json::to_vec(policy).expect("serializable policy");
    hex::encode(&Sha256::digest(bytes)[..16])
}

pub(super) fn domains(policy: &Policy) -> Value {
    tun_domains(policy, &revision(policy))
}

impl Plan {
    pub(crate) fn stage_live(&mut self, dir: &Path, doc: &Value, secret: &str) -> RouteResult<()> {
        // A profile that explicitly disables logs cannot acknowledge a switch.
        if doc["log"]["disabled"] == true || doc["log"]["level"] == "panic" {
            return Ok(());
        }
        let file = path(dir, secret);
        vault::save_json_atomic(&file, &domains(&self.policy))?;
        self.live_path = Some(file);
        Ok(())
    }

    pub(crate) async fn verify_live(&self, client: &ClashApiClient, port: u16) -> bool {
        self.live_path.is_none() || confirms(client, port, &self.policy).await
    }
}

// Match a fresh CONNECT to the reserved .invalid namespace with its own
// connection ID. Both rules reject. Only the first proves the new set loaded.
// Never send the privileged logs to the GUI or keep a copy of unrelated lines.
async fn confirms(client: &ClashApiClient, port: u16, policy: &Policy) -> bool {
    let host = format!(
        "{}.{}{}",
        uuid::Uuid::new_v4().simple(),
        revision(policy),
        CHECK_SUFFIX
    );
    let target = format!(": inbound connection to {host}:443");
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let mut tx = Some(tx);
    let mut id = None;
    let observer = Box::new(move |s: &str| {
        let Some((head, msg)) = s.strip_prefix('[').and_then(|s| s.split_once("] ")) else {
            return;
        };
        let Some(conn) = head
            .split_once(' ')
            .and_then(|(n, _)| n.parse::<u64>().ok())
        else {
            return;
        };
        if msg.starts_with("inbound/") && msg.ends_with(&target) {
            id = Some(conn);
        } else if id == Some(conn)
            && msg.starts_with("router: match[0]")
            && msg.contains("rule_set=nodalroute-tun-exit")
            && msg.ends_with(" => reject")
            && let Some(tx) = tx.take()
        {
            let _ = tx.send(());
        }
    });
    let (logs, _keepalive) = broadcast::channel(1);
    let task = singbox_manager::telemetry::observe_only(client, logs, observer);
    let request = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    let matched = timeout(Duration::from_secs(4), async {
        for delay in [50, 100, 200, 350, 500, 800, 1000] {
            tokio::select! {
                ok = &mut rx => return ok.is_ok(),
                _ = sleep(Duration::from_millis(delay)) => {}
            }
            if let Ok(mut sock) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                let _ = sock.write_all(request.as_bytes()).await;
                let _ = timeout(Duration::from_millis(80), sock.readable()).await;
            }
        }
        rx.await.is_ok()
    })
    .await
    .unwrap_or(false);
    task.abort();
    matched
}

impl Orchestrator {
    async fn invalidate_tun_protection(&self) {
        let mut data = self.data.write().await;
        data.exit.tun = None;
        if let Some(observer) = data.exit.tun_observer.take() {
            observer.abort();
        }
        self.invalidate_eval_route(&mut data);
        self.publish_locked(&mut data);
    }

    pub(super) async fn update_tun_policy(
        &self,
        policy: Policy,
        confirmed: bool,
    ) -> RouteResult<Status> {
        let unavailable = || error("当前 TUN 无法核实热更新，请重新开启 TUN 后重试。");
        let (client, port, old, file, settings, mode) = {
            let data = self.data.read().await;
            let state = &data.exit;
            let plan = state.tun.as_ref().ok_or_else(unavailable)?;
            if state.uncertain
                || data.snapshot.tun_issue.is_some()
                || state.tun_unverified
                || state.lease.is_some()
                || plan.policy != state.policy
            {
                return Err(unavailable());
            }
            if policy == plan.policy {
                return Ok(data.exit_status());
            }
            if !confirmed && (plan.policy.mode != Mode::Notify || policy.mode != Mode::Notify) {
                return Err(error("请确认修改 TUN 出口保护规则。"));
            }
            (
                data.proxy_client()?,
                data.proxy_port().ok_or_else(unavailable)?,
                plan.policy.clone(),
                plan.live_path.clone().ok_or_else(unavailable)?,
                data.paths.root.join(FILE),
                data.snapshot.routing_mode,
            )
        };
        if Plan::live_mode(&client).await != Some(mode)
            || vault::load_json_or_default::<Value>(&file).ok() != Some(domains(&old))
            || !confirms(&client, port, &old).await
        {
            self.invalidate_tun_protection().await;
            return Err(unavailable());
        }
        let pending = vault::stage_json(
            settings.parent().unwrap(),
            &serde_json::to_vec(&policy).unwrap(),
        )?;
        let restore = vault::stage_json(
            file.parent().unwrap(),
            &serde_json::to_vec(&domains(&old)).unwrap(),
        )?;
        vault::save_json_atomic(&file, &domains(&policy))?;
        let applied = if confirms(&client, port, &policy).await
            && Plan::live_mode(&client).await == Some(mode)
        {
            vault::commit_file(pending, &settings)
        } else {
            Err(error("内核未确认新规则，已尝试恢复原策略。"))
        };
        if let Err(err) = applied {
            if vault::commit_file(restore, &file).is_err()
                || !confirms(&client, port, &old).await
                || Plan::live_mode(&client).await != Some(mode)
            {
                self.invalidate_tun_protection().await;
                return Err(unavailable());
            }
            return Err(err);
        }
        let mut data = self.data.write().await;
        let mut plan = data.exit.tun.take().ok_or_else(unavailable)?;
        plan.policy = policy.clone();
        data.exit.policy = policy;
        self.attach_tun_protection(&mut data, &client, plan);
        self.invalidate_eval_route(&mut data);
        self.notify_eval_auto_locked(&data);
        self.publish_locked(&mut data);
        Ok(data.exit_status())
    }
}
