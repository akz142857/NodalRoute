//! Temporary selector lease for a server restart. Never persist the temporary
//! choice as a user preference, follow a new controller, or fall back to DIRECT.
use super::*;
use crate::{ClashApiClient, exit_protection::Plan, link_monitor::LinkPaths};
use tun_provider::kill_switch::Peer;

pub(super) struct Lease {
    client: ClashApiClient,
    profile: String,
    iface: String,
    pid: u32,
    port: u16,
    group: String,
    original: String,
    backup: String,
    primary_peer: Peer,
    backup_peer: Peer,
    #[cfg(target_os = "macos")]
    guardian: Option<super::guardian::Guardian>,
}

fn changed() -> RouteError {
    schema_err("维护需要稳定的 TUN、全局模式和固定公网 IP 节点。请检查当前线路后重试。")
}

fn candidates(
    paths: &LinkPaths,
    group: &core_model::ProxyGroupInfo,
    target: Peer,
    isolated: &[String],
) -> Vec<(String, Peer)> {
    group
        .all
        .iter()
        .filter_map(|tag| {
            let peer = paths.standalone_peer(tag)?;
            (peer.address.ip() != target.address.ip() && !isolated.contains(tag))
                .then(|| (tag.clone(), peer))
        })
        .collect()
}

impl Lease {
    // Check both runtime identity and live selection, including after lost PUT acknowledgements.
    async fn current(&self, app: &Orchestrator) -> RouteResult<String> {
        {
            let d = app.data.read().await;
            if !matches!(&d.snapshot.tun, TunState::Active { interface_name, pid:Some(pid), profile_id:Some(profile), .. }
                if interface_name == &self.iface && *pid == self.pid && profile == &self.profile)
                || d.snapshot.tun_issue.is_some()
                || !d.snapshot.tun_proxy_ready
                || d.selection_context()?.0.controller_id() != self.client.controller_id()
                || d.snapshot.tun_isolated_nodes.contains(&self.backup)
            {
                return Err(changed());
            }
        }
        if Plan::live_mode(&self.client).await != Some(RoutingMode::Global) {
            return Err(changed());
        }
        self.client
            .get_proxies()
            .await?
            .groups
            .into_iter()
            .find(|g| {
                g.name == self.group
                    && g.is_selector()
                    && g.all.contains(&self.original)
                    && g.all.contains(&self.backup)
            })
            .and_then(|g| g.now)
            .ok_or_else(changed)
    }

    async fn select(&self, app: &Orchestrator, from: &str, to: &str) -> RouteResult<()> {
        if self.current(app).await? != from {
            return Err(changed());
        }
        if from != to {
            if app
                .data
                .read()
                .await
                .snapshot
                .tun_isolated_nodes
                .iter()
                .any(|x| x == to)
            {
                return Err(changed());
            }
            let ack = self.client.select_proxy(&self.group, to).await;
            let mut d = app.data.write().await;
            app.invalidate_eval_route(&mut d);
            app.publish_locked(&mut d);
            drop(d);
            if self.current(app).await? != to {
                ack?;
                return Err(changed());
            }
        }
        Ok(())
    }

    pub(super) async fn mark_write(&mut self) -> RouteResult<()> {
        #[cfg(target_os = "macos")]
        self.guardian
            .as_mut()
            .ok_or_else(changed)?
            .mark_write()
            .await?;
        Ok(())
    }

    async fn end_protection(&mut self, _backup: bool) -> RouteResult<()> {
        #[cfg(target_os = "macos")]
        return self
            .guardian
            .as_mut()
            .ok_or_else(changed)?
            .finish(_backup)
            .await;
        #[cfg(not(target_os = "macos"))]
        Err(changed())
    }

    async fn finish_locked(&mut self, app: &Orchestrator, restore: bool) -> RouteResult<()> {
        let current = self.current(app).await?;
        if current != self.original && current != self.backup {
            return Err(changed());
        }
        if current == self.backup && restore && self.backup != self.original {
            self.select(app, &self.backup, &self.original).await?;
            if verify_path(self.port).await.is_err() {
                self.select(app, &self.original, &self.backup).await?;
                self.end_protection(true).await?;
                return Err(schema_err("原线路 HTTPS 复测失败，已返回备用节点。"));
            }
        }
        let live = self.current(app).await?;
        if live != self.original && live != self.backup {
            return Err(changed());
        }
        self.end_protection(live != self.original).await
    }

    pub(super) async fn finish(mut self, app: &Orchestrator, restore: bool) -> String {
        let _op = app.op_lock.lock().await;
        match self.finish_locked(app, restore).await {
            Ok(()) if restore => format!("已恢复原出口 {} 和维护前的断线保护设置。", self.original),
            Ok(()) => format!(
                "原节点状态未确认，继续使用 {}，请复查后再切回。",
                self.backup
            ),
            Err(e) => format!(
                "维护线路清理未完全确认，请检查当前节点及全机断线保护。{}",
                e.message
            ),
        }
    }
}

pub(super) async fn verify_path(port: u16) -> RouteResult<()> {
    let fail = |_| schema_err("维护线路无法通过本机代理完成 HTTPS 验证。");
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", port)).map_err(fail)?;
    let http = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(7))
        .build()
        .map_err(fail)?;
    let r = http
        .get("https://www.gstatic.com/generate_204")
        .send()
        .await
        .map_err(fail)?;
    if r.status().as_u16() != 204 {
        return Err(changed());
    }
    Ok(())
}

pub(super) struct Intent<'a> {
    pub backup_id: &'a str,
    pub digest: Option<&'a str>,
    pub window: u64,
}

impl Orchestrator {
    pub(super) async fn begin_maintenance(
        &self,
        profile: &str,
        tag: &str,
        endpoint: &SelfHostedEndpoint,
        binding: &SelfHostedNodeRecord,
        target: &SshTargetConfig,
        _intent: Intent<'_>,
    ) -> RouteResult<Option<Lease>> {
        if !cfg!(target_os = "macos") || self.self_hosted.forwarding_override.is_some() {
            return Ok(None);
        }
        let _op = self.op_lock.lock().await;
        let (client, paths, iface, pid, port, isolated, runtime) = {
            let d = self.data.read().await;
            let TunState::Active {
                interface_name,
                pid: Some(pid),
                profile_id: Some(id),
                ..
            } = &d.snapshot.tun
            else {
                return Err(changed());
            };
            if id != profile
                || !d.snapshot.tun_proxy_ready
                || d.snapshot.tun_issue.is_some()
                || d.snapshot.tun_isolated_nodes.iter().any(|x| x == tag)
                || d.exit.lease.is_some()
            {
                return Err(changed());
            }
            let (client, paths) = d.selection_context()?;
            (
                client,
                paths,
                interface_name.clone(),
                *pid,
                d.proxy_port().ok_or_else(changed)?,
                d.snapshot.tun_isolated_nodes.clone(),
                d.paths.run_dir.join(format!("{profile}.tun.json")),
            )
        };
        let doc: Value =
            serde_json::from_slice(&tokio::fs::read(runtime).await.map_err(|_| changed())?)
                .map_err(|_| changed())?;
        if !running_config_matches_endpoint(&doc, tag, endpoint)
            || Plan::live_mode(&client).await != Some(RoutingMode::Global)
        {
            return Err(changed());
        }
        let primary_peer = paths.standalone_peer(tag).ok_or_else(changed)?;
        let snapshot = client.get_proxies().await?;
        let group = snapshot
            .groups
            .iter()
            .find(|g| Some(&g.name) == paths.global.as_ref() && g.is_selector())
            .ok_or_else(changed)?;
        let original = group
            .now
            .clone()
            .filter(|s| group.all.contains(s))
            .ok_or_else(changed)?;
        let current = paths.standalone_peer(&original).ok_or_else(changed)?;
        if current.address.ip() == primary_peer.address.ip() && current != primary_peer {
            return Err(schema_err(
                "当前出口与维护目标共用服务器。请先选择其他服务器。",
            ));
        }
        #[cfg(target_os = "macos")]
        let locked = tun_provider::kill_switch::installed();
        #[cfg(target_os = "macos")]
        if locked {
            return Err(schema_err("当前保护策略不允许此操作。请先在概览解除保护。"));
        }
        #[cfg(not(target_os = "macos"))]
        let locked = false;
        let choices = candidates(&paths, group, primary_peer, &isolated);
        let mut selected = None;
        for (name, peer) in choices {
            if current != primary_peer && name != original {
                continue;
            }
            if locked
                || matches!(client.test_proxy_delay(&name,"https://www.gstatic.com/generate_204",3500).await, Ok(n) if n>0)
            {
                selected = Some((name, peer));
                break;
            }
        }
        let (backup, backup_peer) =
            selected.ok_or_else(|| schema_err("没有可用的异机固定 IP 备用节点，未修改服务器。"))?;
        let mut lease = Lease {
            client,
            profile: profile.to_owned(),
            iface,
            pid,
            port,
            group: group.name.clone(),
            original,
            backup,
            primary_peer: current,
            backup_peer: if current == primary_peer {
                backup_peer
            } else {
                primary_peer
            },
            #[cfg(target_os = "macos")]
            guardian: None,
        };
        if lease.current(self).await? != lease.original {
            return Err(changed());
        }
        #[cfg(target_os = "macos")]
        {
            use super::guardian::{Guardian, Task};
            let mut ssh = target.clone();
            ssh.direct_management = false;
            lease.guardian = Some(
                Guardian::start(Task {
                    controller: lease
                        .client
                        .base_url()
                        .strip_prefix("http://")
                        .ok_or_else(changed)?
                        .to_owned(),
                    token: lease.client.secret().to_owned(),
                    iface: lease.iface.clone(),
                    pid: lease.pid,
                    port: lease.port,
                    group: lease.group.clone(),
                    original: lease.original.clone(),
                    backup: lease.backup.clone(),
                    primary: lease.primary_peer,
                    secondary: lease.backup_peer,
                    locked,
                    ssh,
                    endpoint: endpoint.clone(),
                    backup_id: _intent.backup_id.to_owned(),
                    digest: _intent.digest.map(str::to_owned),
                    window: _intent.window,
                })
                .await?,
            );
        }
        let started = async {
            if !matches!(lease.client.test_proxy_delay(&lease.backup, "https://www.gstatic.com/generate_204", 4500).await, Ok(ms) if ms>0) {
                return Err(schema_err("防火墙启用后，备用节点不可达。"));
            }
            lease.select(self, &lease.original, &lease.backup).await?;
            verify_path(lease.port).await?;
            // The public uplink must not be used for administration during maintenance.
            let mut via_backup = target.clone();
            via_backup.direct_management = false;
            let audit = self
                .run_readonly_audit_with_target(binding, endpoint, tag, &via_backup)
                .await?;
            if audit.deployment.unit_active_state != "active"
                || lease.current(self).await? != lease.backup
            {
                return Err(changed());
            }
            Ok::<_, RouteError>(())
        }
        .await;
        if let Err(e) = started {
            if let Err(clean) = lease.finish_locked(self, true).await {
                return Err(schema_err(format!(
                    "备用线路预检失败，未写服务器。请检查断线保护。{} / {}",
                    e.message, clean.message
                )));
            }
            return Err(schema_err(format!(
                "备用线路预检失败，未写服务器。{}",
                e.message
            )));
        }
        Ok(Some(lease))
    }
}

pub(super) fn restored(report: &SelfHostedAuditReport, backup: Option<&str>, digest: &str) -> bool {
    backup.is_some()
        && report.isolation.latest_backup_id.as_deref() == backup
        && report.isolation.latest_backup_restored == Some(true)
        && report.deployment.unit_active_state == "active"
        && report.deployment.recovery_digest.as_deref() == Some(digest)
        && !digest.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn excludes_same_machine_detours_groups_domains_private_and_isolated_nodes() {
        let paths = LinkPaths::from_config(&json!({"outbounds":[
            {"type":"hysteria2","tag":"a","server":"1.1.1.1","server_port":443},
            {"type":"vless","tag":"sibling","server":"1.1.1.1","server_port":80},
            {"type":"vless","tag":"chained","server":"8.8.4.4","server_port":443,"detour":"a"},
            {"type":"vless","tag":"isolated","server":"8.8.4.4","server_port":443},
            {"type":"vless","tag":"hidden","server":"8.8.4.4","server_port":443},
            {"type":"vless","tag":"private","server":"192.168.0.1","server_port":443},
            {"type":"vless","tag":"domain","server":"example.com","server_port":443},
            {"type":"direct","tag":"direct"},
            {"type":"selector","tag":"select","outbounds":["a"]},
            {"type":"hysteria2","tag":"b","server":"8.8.8.8","server_port":443}
        ]}));
        let group = serde_json::from_value(json!({"name":"global","type":"Selector","now":"a",
            "all":["direct","select","a","sibling","private","domain","chained","isolated","b"]}))
        .unwrap();
        let target = paths.standalone_peer("a").unwrap();
        let filtered = candidates(&paths, &group, target, &["isolated".into()]);
        assert_eq!(
            filtered,
            vec![("b".to_owned(), paths.standalone_peer("b").unwrap())]
        );
        assert!(candidates(&paths, &group, target, &["isolated".into(), "b".into()]).is_empty());
    }
}
