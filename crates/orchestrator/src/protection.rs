//! A protection session only narrows the live subscription. Its scope is frozen
//! before authorization and the PF anchor remains authoritative across crashes.
use super::*;
use core_model::probe::{LinkStepKind, ObservedPath};
use link_monitor::LinkPaths;
use std::collections::{BTreeSet, HashSet};
use tun_provider::{
    kill_switch::{self, Peer},
    protection::{self as pf, Mode, Options, Policy},
};

#[path = "protection_service.rs"]
mod service;
use service::ServiceProof;

fn invalid() -> RouteError {
    RouteError::new(
        FailureStage::TunStart,
        "请先开启 TUN 和全局模式，并选择使用固定公网 IP 和端口的受支持节点。",
    )
}
fn denied() -> RouteError {
    RouteError::new(
        FailureStage::SelectorRejected,
        "当前保护策略不允许此操作。请先在概览解除保护。",
    )
}
fn identity(tag: &str, peer: Peer) -> String {
    hex::encode(Sha256::digest(format!(
        "{}:{}:{}:{tag}",
        peer.address,
        peer.udp,
        tag.len()
    )))
}

#[derive(Default)]
pub(super) struct Regions {
    controller: String,
    seen: HashMap<String, (String, chrono::DateTime<Utc>)>,
}
impl Regions {
    fn get(&self, controller: &str, id: &str) -> Option<&str> {
        let (code, at) = self.seen.get(id)?;
        (self.controller == controller && (0..600).contains(&(Utc::now() - *at).num_seconds()))
            .then_some(code)
    }
    fn record(&mut self, controller: &str, id: String, code: &str, at: chrono::DateTime<Utc>) {
        if self.controller != controller || self.seen.len() >= 512 {
            self.seen.clear();
            self.controller = controller.into();
        }
        self.seen.insert(id, (code.into(), at));
    }
}

// The monitor has joined the trace to the same socket in /connections.
// Never derive region from a label, IP prefix, AI score or another request.
pub(super) fn observe(
    data: &mut OrchestratorData,
    observed: &ObservedPath,
    at: chrono::DateTime<Utc>,
) {
    if !matches!(data.snapshot.tun, TunState::Active { .. })
        || data.snapshot.routing_mode != RoutingMode::Global
        || observed.host != "www.cloudflare.com"
    {
        return;
    }
    let Some(code) = observed.country_code.as_deref().filter(|c| {
        c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()) && !matches!(*c, "XX" | "ZZ")
    }) else {
        return;
    };
    let mut hops = observed
        .steps
        .iter()
        .filter(|s| s.kind != LinkStepKind::Group);
    let Some(step) = hops.next() else { return };
    if step.kind != LinkStepKind::Proxy || hops.next().is_some() {
        return;
    }
    let Ok((client, paths)) = data.selection_context() else {
        return;
    };
    if !paths
        .global
        .as_ref()
        .is_some_and(|tag| observed.steps.iter().any(|s| &s.tag == tag))
    {
        return;
    }
    let Some(peer) = paths.guard_peer(&step.tag) else {
        return;
    };
    let id = identity(&step.tag, peer);
    if let Some(policy) = pf::policy()
        && let Some(expected) = &policy.region
        && policy.members.contains(&id)
        && !pf::blocked()
    {
        pf::report_region(expected == code);
    }
    data.regions.record(client.controller_id(), id, code, at);
}

fn current<'a>(paths: &'a LinkPaths, snapshot: &'a ProxiesSnapshot) -> Option<(&'a str, Peer)> {
    let mut name = paths.global.as_deref()?;
    let mut seen = HashSet::new();
    while let Some(g) = snapshot.groups.iter().find(|g| g.name == name) {
        if !seen.insert(name) || seen.len() > 64 {
            return None;
        }
        name = g.now.as_deref().filter(|n| g.all.iter().any(|m| m == n))?;
    }
    Some((name, paths.guard_peer(name)?))
}

fn candidates<'a>(paths: &'a LinkPaths, snapshot: &'a ProxiesSnapshot) -> BTreeSet<&'a str> {
    let mut tags = BTreeSet::new();
    let mut visited = HashSet::new();
    let groups: HashMap<_, _> = snapshot
        .groups
        .iter()
        .map(|g| (g.name.as_str(), g))
        .collect();
    let mut stack: Vec<_> = paths.global.as_deref().into_iter().collect();
    while let Some(name) = stack.pop() {
        if !visited.insert(name) {
            continue;
        }
        if let Some(group) = groups.get(name) {
            stack.extend(group.all.iter().map(String::as_str));
        } else {
            tags.insert(name);
        }
    }
    tags
}

fn scope(
    paths: &LinkPaths,
    snapshot: &ProxiesSnapshot,
    options: &Options,
    regions: &Regions,
) -> RouteResult<(String, Policy, Vec<Peer>)> {
    let (tag, peer) = current(paths, snapshot).ok_or_else(invalid)?;
    let country = |id: &str| regions.get(&snapshot.controller_id, id);
    let region = if options.mode == Mode::Region {
        Some(
            country(&identity(tag, peer))
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::TunStart,
                        "没有当前节点的近期出口地区实测。请开启线路监测并等待检测完成。",
                    )
                })?
                .to_owned(),
        )
    } else {
        None
    };
    let mut members = vec![];
    let mut peers = vec![];
    for name in candidates(paths, snapshot) {
        if options.mode == Mode::Node && name != tag {
            continue;
        }
        let Some(peer) = paths.guard_peer(name) else {
            continue;
        };
        let id = identity(name, peer);
        if region.is_some() && country(&id) != region.as_deref() {
            continue;
        }
        members.push(id);
        peers.push(peer);
    }
    if peers.is_empty() {
        return Err(invalid());
    }
    if peers.len() > pf::MAX_PEERS {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "允许的固定节点数量超过上限（最多 128 个），请改用严格节点锁定或区域锁定。",
        ));
    }
    Ok((
        tag.to_owned(),
        Policy {
            mode: options.mode,
            region,
            members,
            lan_count: options.trusted_lan.len(),
            pause_recovery: options.pause_recovery,
            tailscale: options.tailscale,
        },
        peers,
    ))
}

fn allowed(policy: &Policy, paths: &LinkPaths, snapshot: &ProxiesSnapshot) -> bool {
    current(paths, snapshot).is_some_and(|(tag, p)| policy.members.contains(&identity(tag, p)))
}

pub(super) fn restrict_auto(paths: &LinkPaths, mut members: Vec<String>) -> Vec<String> {
    if kill_switch::installed() {
        let Some(policy) = pf::policy() else {
            return Vec::new();
        };
        members.retain(|tag| member(&policy, paths, tag));
    }
    members
}

pub(super) fn automatic_allowed(paths: &LinkPaths, tag: &str) -> bool {
    if !kill_switch::installed() {
        return true;
    }
    let Some(policy) = pf::policy() else {
        return false;
    };
    policy.mode != Mode::Node && !pf::blocked() && member(&policy, paths, tag)
}
fn member(policy: &Policy, paths: &LinkPaths, tag: &str) -> bool {
    paths
        .guard_peer(tag)
        .is_some_and(|peer| policy.members.contains(&identity(tag, peer)))
}

#[cfg(all(test, feature = "service-tun-preview"))]
pub(super) fn replacement_plan_valid(data: &OrchestratorData) -> bool {
    matches!(ServiceProof::replacement(data), Ok(Some(_)))
}

pub(super) fn binding_matches(
    data: &OrchestratorData,
    iface: &str,
    pid: u32,
    paths: &LinkPaths,
    snapshot: ProxiesSnapshot,
) -> bool {
    let Ok(proof) = ServiceProof::replacement(data) else {
        return false;
    };
    if let Some(policy) = pf::policy() {
        let in_scope = match proof {
            Some(proof) => proof.check(&policy, paths, &snapshot).is_ok(),
            None => allowed(&policy, paths, &snapshot),
        };
        return in_scope && pf::verified(iface, pid) && !pf::blocked();
    }
    if proof.is_some() || data.service_routing.recovery_required {
        return false;
    }
    // Recover a session armed by an older build only on an exact single-peer match.
    let Some(peer) = paths.global_peer(snapshot) else {
        return false;
    };
    let Ok(rules) = peer.pf(iface) else {
        return false;
    };
    std::fs::read_to_string(Path::new(pf::DIR).join("live")).is_ok_and(|line| {
        line.trim() == format!("{iface} {pid} {:x}", Sha256::digest(rules.as_bytes()))
    })
}

#[derive(Serialize)]
pub struct Preview {
    node: String,
    region: Option<String>,
    count: usize,
    stamp: String,
    service_count: usize,
}
struct Plan {
    preview: Preview,
    proof: Option<ServiceProof>,
    iface: String,
    pid: u32,
    policy: Policy,
    peers: Vec<Peer>,
    trusted_lan: Vec<String>,
    tailscale_ip: Option<std::net::Ipv4Addr>,
}

#[derive(Serialize)]
pub struct Status {
    state: &'static str,
    mode: Option<Mode>,
    node: Option<String>,
    count: usize,
    region: Option<String>,
    pause_recovery: bool,
    tailscale: bool,
    tailscale_installed: bool,
    lan_count: usize,
}

impl Orchestrator {
    async fn plan_protection(&self, options: &Options) -> RouteResult<Plan> {
        let (iface, pid, client, paths, proof) = {
            let data = self.data.read().await;
            if !cfg!(feature = "service-tun-preview") {
                service_routing::ensure_tun_or_protection_compatible(&data)?;
            }
            let proof = ServiceProof::read(&data)?;
            if data.service_routing.kill_switch_active() {
                return Err(denied());
            }
            let snap = &data.snapshot;
            let TunState::Active {
                interface_name,
                pid: Some(pid),
                profile_id: Some(profile),
                ..
            } = &snap.tun
            else {
                return Err(invalid());
            };
            if !snap.tun_proxy_ready
                || snap.tun_issue.is_some()
                || snap.routing_mode != RoutingMode::Global
                || data.exit.uncertain
                || chain::pending(&data.paths)
            {
                return Err(invalid());
            }
            if options.mode == Mode::Region
                && data.state.settings.link_monitor_enabled != Some(true)
            {
                return Err(RouteError::new(
                    FailureStage::TunStart,
                    "没有当前节点的近期出口地区实测。请开启线路监测并等待检测完成。",
                ));
            }
            let (client, paths) = data.selection_context()?;
            data.paths.validate_profile(profile)?;
            let saved = data.paths.run_dir.join(format!("{profile}.tun.json"));
            let file = guard_dns::path(&data.paths.run_dir, client.secret());
            guard_dns::check_stage(
                &vault::load_json_or_default(&saved)?,
                &file,
                paths.global.as_deref().ok_or_else(invalid)?,
            )?;
            (interface_name.clone(), *pid, client, paths, proof)
        };
        if exit_protection::Plan::live_mode(&client).await != Some(RoutingMode::Global) {
            return Err(invalid());
        }
        let tailscale_ip = if options.tailscale {
            let report = self.inspect_tailscale(true).await?;
            local_net::tailscale::check_tun_conflict(&report)?;
            let data = self.data.read().await;
            let ts = &data.state.settings.tailscale;
            let own = report
                .self_ips
                .iter()
                .find_map(|s| s.parse::<std::net::Ipv4Addr>().ok());
            if !report.running
                || !report.addresses_checked
                || report.address_conflict
                || !ts.enabled
                || !ts.bypass_cgnat
                || own.is_none()
            {
                return Err(RouteError::new(
                    FailureStage::TunStart,
                    "请先连接 Tailscale，启用共存与地址绕过并检查地址冲突。",
                ));
            }
            own
        } else {
            None
        };
        let snapshot = client.get_proxies().await?;
        let mut normalized = options.clone();
        let mut seen_lan = HashSet::new();
        normalized.trusted_lan.retain(|raw| {
            let trimmed = raw.trim();
            !trimmed.is_empty() && seen_lan.insert(trimmed.to_ascii_lowercase())
        });
        for cidr in &mut normalized.trusted_lan {
            *cidr = cidr.trim().to_owned();
        }
        let (node, policy, peers) = scope(
            &paths,
            &snapshot,
            &normalized,
            &self.data.read().await.regions,
        )?;
        if let Some(proof) = &proof {
            proof.check(&policy, &paths, &snapshot)?;
        }
        let rules = pf::rules(&iface, &peers, &normalized.trusted_lan).map_err(|_| {
            RouteError::new(
                FailureStage::TunStart,
                "请填写规范的私有网段 CIDR，最多 16 条。",
            )
        })?;
        let bytes = serde_json::to_vec(&(
            client.controller_id(),
            pid,
            &rules,
            &node,
            &policy,
            &proof,
            tailscale_ip,
        ))
        .map_err(|_| invalid())?;
        Ok(Plan {
            preview: Preview {
                node,
                region: policy.region.clone(),
                count: peers.len(),
                stamp: hex::encode(Sha256::digest(bytes)),
                service_count: proof.as_ref().map_or(0, |p| p.count),
            },
            proof,
            iface,
            pid,
            policy,
            peers,
            trusted_lan: normalized.trusted_lan,
            tailscale_ip,
        })
    }

    pub async fn protection_preview(&self, options: Options) -> RouteResult<Preview> {
        Ok(self.plan_protection(&options).await?.preview)
    }

    pub async fn protection_status(&self) -> Status {
        let active = kill_switch::installed();
        let mut status = Status {
            state: if active { "unknown" } else { "off" },
            mode: None,
            node: None,
            region: None,
            count: 0,
            pause_recovery: false,
            tailscale: false,
            // Discovery is only a UI hint. The plan and PF helper still independently
            // validate the live tailnet, signed extension and exact socket scope.
            tailscale_installed: local_net::tailscale::find_tailscale_cli().is_some(),
            lan_count: 0,
        };
        if !active {
            return status;
        }
        let Some(policy) = pf::policy() else {
            return status;
        };
        status.mode = Some(policy.mode);
        status.count = policy.members.len();
        status.region = policy.region.clone();
        status.lan_count = policy.lan_count;
        status.pause_recovery = policy.pause_recovery;
        status.tailscale = policy.tailscale;
        if pf::blocked() {
            status.state = "blocked";
            return status;
        }
        let (iface, pid, client, paths) = {
            let data = self.data.read().await;
            if !policy.pause_recovery {
                status.state = "recovering";
            }
            let TunState::Active {
                interface_name,
                pid: Some(pid),
                ..
            } = &data.snapshot.tun
            else {
                return status;
            };
            if data.snapshot.tun_issue.is_some() || !data.snapshot.tun_proxy_ready {
                return status;
            }
            status.state = "unknown";
            let Ok((client, paths)) = data.selection_context() else {
                return status;
            };
            (interface_name.clone(), *pid, client, paths)
        };
        if !pf::verified(&iface, pid) {
            return status;
        }
        if pf::blocked() {
            status.state = "blocked";
            return status;
        }
        let (mode, snapshot) = tokio::join!(
            exit_protection::Plan::live_mode(&client),
            client.get_proxies()
        );
        let Ok(snapshot) = snapshot else {
            return status;
        };
        if mode != Some(RoutingMode::Global) {
            return status;
        }
        if !allowed(&policy, &paths, &snapshot) {
            status.state = "outside";
            return status;
        }
        let Some((tag, peer)) = current(&paths, &snapshot) else {
            return status;
        };
        status.node = Some(tag.into());
        if let Some(region) = policy.region.as_deref()
            && self
                .data
                .read()
                .await
                .regions
                .get(client.controller_id(), &identity(tag, peer))
                != Some(region)
        {
            return status;
        }
        if self
            .check_service_scope(&policy, &paths, &snapshot)
            .await
            .is_err()
        {
            return status;
        }
        if pf::verified(&iface, pid) && !pf::blocked() {
            status.state = "verified";
        }
        status
    }

    pub(super) async fn check_service_scope(
        &self,
        policy: &Policy,
        paths: &LinkPaths,
        live: &ProxiesSnapshot,
    ) -> RouteResult<()> {
        if let Some(proof) = ServiceProof::existing(&*self.data.read().await)? {
            proof.check(policy, paths, live)?;
        }
        Ok(())
    }

    pub async fn change_protection(
        &self,
        action: String,
        options: Option<Options>,
        stamp: Option<String>,
    ) -> RouteResult<()> {
        if action != "arm" {
            return self.change_protection_locked(action, options, stamp).await;
        }
        // Dropping the IPC future while macOS asks for authorization must not
        // release op_lock or skip DNS reconciliation under a running helper.
        let app = self.clone();
        tokio::spawn(async move { app.change_protection_locked(action, options, stamp).await })
            .await
            .map_err(|_| invalid())?
    }

    async fn change_protection_locked(
        &self,
        action: String,
        options: Option<Options>,
        stamp: Option<String>,
    ) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let verify = action == "verify";
        let arm = action == "arm";
        let file = {
            let data = self.data.read().await;
            data.exit
                .tun_client
                .as_ref()
                .map(|c| guard_dns::path(&data.paths.run_dir, c.secret()))
                .filter(|p| p.is_file())
        };
        let mut check_after_arm = false;
        let operation = match action.as_str() {
            "arm" => {
                let options = options.ok_or_else(invalid)?;
                let plan = self.plan_protection(&options).await?;
                if kill_switch::installed() {
                    return Err(denied());
                }
                if stamp.as_deref() != Some(&plan.preview.stamp) {
                    return Err(RouteError::new(
                        FailureStage::TunStart,
                        "节点或保护范围已变化，请重新确认。",
                    ));
                }
                if let Some(path) = &file
                    && let Err(err) = guard_dns::switch(path, true).await
                {
                    if !kill_switch::installed() {
                        let _ = guard_dns::switch(path, false).await;
                    }
                    return Err(err);
                }
                check_after_arm = plan.proof.is_some();
                tokio::task::spawn_blocking(move || {
                    kill_switch::arm_policy_checked(
                        &plan.iface,
                        plan.pid,
                        &plan.peers,
                        &plan.trusted_lan,
                        &plan.policy,
                        plan.tailscale_ip,
                        plan.proof.as_ref().map(|p| p.digest.as_str()),
                    )
                })
            }
            "release" | "verify" => {
                tokio::task::spawn_blocking(move || kill_switch::apply(&action, None))
            }
            _ => return Err(invalid()),
        };
        let result = operation.await.unwrap_or_else(|_| Err(invalid()));
        if result.is_ok() && !verify {
            self.invalidate_eval_network(&mut *self.data.write().await);
        }
        if !verify
            && !kill_switch::installed()
            && (!arm || result.is_err())
            && let Some(path) = &file
        {
            let dns_reset = guard_dns::switch(path, false).await;
            if result.is_ok() {
                dns_reset?;
            }
        }
        if result.is_ok() && check_after_arm && self.protection_status().await.state != "verified" {
            // Never issue a release on uncertain readback.
            return Err(RouteError::new(FailureStage::TunStart,
                "已提交保护请求，但无法核实服务出口与防火墙状态。未自动解除保护，请在设置中核验规则。")
                .with_code("verification_failed"));
        }
        result
    }

    pub(super) async fn protected_selection(
        &self,
        client: &ClashApiClient,
        group: &str,
        node: &str,
    ) -> RouteResult<()> {
        let policy = pf::policy().ok_or_else(denied)?;
        let (paths, iface, pid) = {
            let data = self.data.read().await;
            let TunState::Active {
                interface_name,
                pid: Some(pid),
                ..
            } = &data.snapshot.tun
            else {
                return Err(denied());
            };
            (data.selection_context()?.1, interface_name.clone(), *pid)
        };
        if !pf::verified(&iface, pid)
            || pf::blocked()
            || exit_protection::Plan::live_mode(client).await != Some(RoutingMode::Global)
        {
            return Err(denied());
        }
        let mut choices = client.get_proxies().await?;
        let g = choices
            .groups
            .iter_mut()
            .find(|g| g.name == group && g.is_selector() && g.all.iter().any(|m| m == node))
            .ok_or_else(denied)?;
        g.now = Some(node.to_owned());
        if !allowed(&policy, &paths, &choices)
            || (!member(&policy, &paths, node) && !choices.groups.iter().any(|g| g.name == node))
            || (policy.mode == Mode::Node && !member(&policy, &paths, node))
        {
            return Err(denied());
        }
        self.check_service_scope(&policy, &paths, &choices).await?;
        self.revoke_exit_locked().await?;
        self.pause_manual_group(group).await?;
        let ack = client.select_proxy(group, node).await;
        let live = client.get_proxies().await?;
        self.check_service_scope(&policy, &paths, &live).await?;
        if !allowed(&policy, &paths, &live)
            || !live
                .groups
                .iter()
                .any(|g| g.name == group && g.now.as_deref() == Some(node))
            || !pf::verified(&iface, pid)
            || pf::blocked()
        {
            return Err(ack.err().unwrap_or_else(denied));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn graph() -> (LinkPaths, ProxiesSnapshot) {
        let paths = LinkPaths::from_config(&json!({
            "route":{"rules":[{"clash_mode":"global","outbound":"Global"}]},
            "outbounds":[
                {"type":"selector","tag":"Global","outbounds":["Auto","direct"]},
                {"type":"urltest","tag":"Auto","outbounds":["A","B","SG-labelled","unknown"]},
                {"type":"direct","tag":"direct"},
                {"type":"hysteria2","tag":"A","server":"1.1.1.1","server_port":443},
                {"type":"vless","tag":"B","server":"8.8.8.8","server_port":443},
                {"type":"hysteria2","tag":"SG-labelled","server":"9.9.9.9","server_port":443},
                {"type":"http","tag":"unknown","server":"host.test","server_port":1080},
                {"type":"http","tag":"unused","server":"1.0.0.1","server_port":8080}
            ]
        }));
        let snapshot =
            serde_json::from_value(json!({"controller_id":"session","nodes":{},"groups":[
                {"name":"Global","type":"Selector","now":"Auto","all":["Auto","direct"]},
                {"name":"Auto","type":"URLTest","now":"A","all":["A","B","SG-labelled","unknown"]}
            ]}))
            .unwrap();
        (paths, snapshot)
    }

    #[test]
    fn tailnet_requires_opt_in_and_preserves_locked_peer_scope() {
        let (paths, snapshot) = graph();
        let regions = Regions::default();
        let options = Options::default();
        let (_, strict, peers) = scope(&paths, &snapshot, &options, &regions).unwrap();
        assert!(!strict.tailscale);
        let opted_in = Options { tailscale: true, ..options };
        let (_, compatible, allowed_peers) = scope(&paths, &snapshot, &opted_in, &regions).unwrap();
        assert!(compatible.tailscale);
        assert_eq!(strict.members, compatible.members);
        assert_eq!(peers, allowed_peers);
        assert_eq!(compatible.lan_count, 0);
    }

    #[test]
    fn policy_constrains_automatic_selection_without_mutating_subscription() {
        let (paths, mut snapshot) = graph();
        let before = serde_json::to_string(&snapshot).unwrap();
        let mut regions = Regions::default();
        for (name, code) in [("A", "SG"), ("B", "SG"), ("SG-labelled", "US")] {
            let peer = paths.guard_peer(name).unwrap();
            regions.record("session", identity(name, peer), code, Utc::now());
        }
        for (mode, expected) in [(Mode::Node, 1), (Mode::Region, 2), (Mode::Proxy, 3)] {
            let options = Options {
                mode,
                ..Default::default()
            };
            let (_, policy, peers) = scope(&paths, &snapshot, &options, &regions).unwrap();
            assert_eq!(peers.len(), expected);
            assert_eq!(serde_json::to_string(&snapshot).unwrap(), before);
            for (index, name) in ["A", "B", "SG-labelled", "unknown"].into_iter().enumerate() {
                snapshot.groups[1].now = Some(name.into());
                assert_eq!(
                    allowed(&policy, &paths, &snapshot),
                    index < expected,
                    "{mode:?} {name}"
                );
            }
            snapshot.groups[1].now = Some("A".into());
            snapshot.groups[0].now = Some("direct".into());
            assert!(!allowed(&policy, &paths, &snapshot));
            assert!(scope(&paths, &snapshot, &options, &regions).is_err());
            snapshot.groups[0].now = Some("Auto".into());
            assert!(!member(&policy, &paths, "unused"));
        }
    }

    #[test]
    fn region_needs_recent_evidence_from_the_same_controller_and_current_node() {
        let (paths, snapshot) = graph();
        let mut regions = Regions::default();
        let options = Options {
            mode: Mode::Region,
            ..Default::default()
        };
        let id = identity("A", paths.guard_peer("A").unwrap());
        for (controller, age) in [("other", 0), ("session", 601), ("session", -90)] {
            regions.record(
                controller,
                id.clone(),
                "SG",
                Utc::now() - chrono::Duration::seconds(age),
            );
            assert!(scope(&paths, &snapshot, &options, &regions).is_err());
        }
        regions.record("session", id, "SG", Utc::now());
        assert_eq!(
            scope(&paths, &snapshot, &options, &regions)
                .unwrap()
                .2
                .len(),
            1
        );
    }

    #[test]
    fn shared_endpoints_are_not_independently_lockable() {
        let paths = LinkPaths::from_config(&json!({"outbounds":[
            {"tag":"A","type":"vless","server":"1.1.1.1","server_port":443},
            {"tag":"B","type":"trojan","server":"1.1.1.1","server_port":443}
        ]}));
        assert!(paths.guard_peer("A").is_none());
        assert!(paths.guard_peer("B").is_none());
    }
}
