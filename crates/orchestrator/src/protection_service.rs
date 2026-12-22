//! A service may consume an existing authorization. It must never create one.
use super::*;
use core_model::{ServiceBindingTarget, ServiceRouteId};
use std::collections::BTreeMap;

fn conflict(message: &str) -> RouteError {
    RouteError::new(FailureStage::TunStart, message).with_code("protection_conflict")
}

fn stale() -> RouteError {
    conflict(
        "无法核实当前 TUN 的服务策略、进程或运行配置。请在出口保护查看状态，原保护范围保持不变。",
    )
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct ServiceProof {
    pub(super) digest: String,
    revision: u64,
    pub(super) count: usize,
    tags: BTreeMap<ServiceRouteId, String>,
    controller: String,
    pid: u32,
}

impl ServiceProof {
    // A normal kernel, a recovered legacy TUN and a saved intent are not proof
    // of what launchd is serving. Only our verified cold start can arm.
    pub(super) fn read(data: &OrchestratorData) -> RouteResult<Option<Self>> {
        if data.service_routing.recovery_required {
            return Err(stale());
        }
        Self::read_plan(data, false)
    }

    pub(super) fn existing(data: &OrchestratorData) -> RouteResult<Option<Self>> {
        Self::read_plan(data, false)
    }

    // Only the watcher may retry after a PID mismatch. This proof is not
    // sufficient to adopt: the new PID and interface must also match live PF.
    pub(super) fn replacement(data: &OrchestratorData) -> RouteResult<Option<Self>> {
        Self::read_plan(data, true)
    }

    fn read_plan(data: &OrchestratorData, replacing: bool) -> RouteResult<Option<Self>> {
        let state = &data.service_routing;
        if state.store.pending.is_some() {
            return Err(stale());
        }
        // A quarantined store grants no authority. Only the ordinary TUN
        // already verified on recovery may continue under the live PF policy.
        // The caller still checks the policy, actual peer and PF identity.
        if state.recovery_required {
            let retry = replacing && data.snapshot.tun_issue == Some(TunIssue::Identity);
            if !state.can_probe_ordinary_tun()
                || data.automatic_tun_stop_pid().is_none()
                || data.exit.tun.is_none()
                || data.exit.tun_client.is_none()
                || data.exit.tun_unverified
                || data.exit.uncertain
                || data.active_kernel.is_some()
                || data.snapshot.routing_mode != RoutingMode::Global
                || (!retry && (data.snapshot.tun_issue.is_some() || !data.snapshot.tun_proxy_ready))
            {
                return Err(stale());
            }
        }
        if !state.has_active_bindings() {
            return if state.applied_plan.is_none() {
                Ok(None)
            } else {
                Err(stale())
            };
        }
        let TunState::Active {
            pid: Some(pid),
            profile_id: Some(profile),
            provider,
            ..
        } = &data.snapshot.tun
        else {
            return Err(stale());
        };
        let plan = state.applied_plan.as_ref().ok_or_else(stale)?;
        let retry_identity = replacing && data.snapshot.tun_issue == Some(TunIssue::Identity);
        if !retry_identity && (data.snapshot.tun_issue.is_some() || !data.snapshot.tun_proxy_ready)
        {
            return Err(stale());
        }
        if !cfg!(feature = "service-tun-preview")
            || provider != "launchd-singbox-tun"
            || data.exit.owned_tun_pid != Some(*pid)
            || data.exit.tun_unverified
            || data.exit.uncertain
            || data.snapshot.routing_mode != RoutingMode::Global
            || data.active_kernel.is_some()
            || data.exit.tun.is_none()
            || data.state.active_profile_id.as_ref() != Some(profile)
            || !state.has_verified_tun_plan(profile)
            || !state
                .store
                .bindings
                .iter()
                .filter_map(|(id, b)| {
                    matches!(b.target, ServiceBindingTarget::FixedNode { .. }).then_some(id)
                })
                .eq(plan.service_outbound_tags.keys())
        {
            return Err(stale());
        }
        if !service_routing::stored_policy_matches(&data.paths, &state.store) {
            return Err(stale());
        }
        data.paths.validate_profile(profile)?;
        let path = data.paths.run_dir.join(format!("{profile}.tun.json"));
        let meta = path.symlink_metadata().map_err(|_| stale())?;
        use std::os::unix::fs::MetadataExt;
        if !meta.is_file()
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
            || service_routing::runtime_digest(&path).ok().as_ref() != Some(&plan.runtime_sha256)
        {
            return Err(stale());
        }
        Ok(Some(Self {
            digest: plan.runtime_sha256.clone(),
            revision: plan.store_revision,
            count: state.store.bindings.len(),
            tags: plan.service_outbound_tags.clone(),
            controller: data
                .exit
                .tun_client
                .as_ref()
                .ok_or_else(stale)?
                .controller_id()
                .to_owned(),
            pid: *pid,
        }))
    }

    pub(super) fn check(
        &self,
        policy: &Policy,
        paths: &LinkPaths,
        live: &ProxiesSnapshot,
    ) -> RouteResult<()> {
        if self.controller != live.controller_id || !allowed(policy, paths, live) {
            return Err(stale());
        }
        if policy.mode == Mode::Region && !self.tags.is_empty() {
            return Err(conflict(
                "服务出口缺少独立、持续的地区实测，无法启用区域锁定。请在出口保护核对固定出口。",
            ));
        }
        let selected = current(paths, live).ok_or_else(stale)?.0;
        for tag in self.tags.values() {
            // A private service-only tag is never a member of the base scope,
            // even if a manipulated controller lists it in a selector.
            if singbox_compiler::service_routing::is_service_outbound_tag(tag)
                || !live.nodes.contains_key(tag)
                || live.groups.iter().any(|g| &g.name == tag)
                || !member(policy, paths, tag)
                || (policy.mode == Mode::Node && tag != selected)
            {
                return Err(conflict(
                    "服务出口不在所选保护范围内。请在出口保护核对节点，系统不会新增防火墙放行项。",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn proof(tags: &[&str]) -> ServiceProof {
        ServiceProof {
            digest: "a".repeat(64),
            revision: 1,
            count: tags.len().max(1),
            tags: [ServiceRouteId::Claude, ServiceRouteId::Openai]
                .into_iter()
                .zip(tags.iter().map(|tag| tag.to_string()))
                .collect(),
            controller: "test".into(),
            pid: 5,
        }
    }

    #[test]
    fn service_scope_matrix_never_adds_a_member_or_a_pf_rule() {
        let config = json!({
            "route":{"rules":[{"clash_mode":"global","outbound":"GLOBAL"}]},
            "outbounds":[
                {"tag":"GLOBAL","type":"selector","outbounds":["A","B","domain"]},
                {"tag":"A","type":"http","server":"1.1.1.1","server_port":443},
                {"tag":"B","type":"hysteria2","server":"8.8.8.8","server_port":8443},
                {"tag":"domain","type":"http","server":"example.invalid","server_port":443},
                {"tag":"other","type":"http","server":"8.8.4.4","server_port":443},
                {"tag":"__nr_svc_x","type":"http","server":"9.9.9.9","server_port":443}
            ]
        });
        let paths = LinkPaths::from_config(&config);
        let mut live: ProxiesSnapshot = serde_json::from_value(json!({
            "controller_id":"test","nodes":{},
            "groups":[{"name":"GLOBAL","type":"Selector","now":"A","all":["A","B","domain"]}]
        }))
        .unwrap();
        let mut regions = Regions::default();
        for tag in ["A", "B", "domain", "other", "__nr_svc_x"] {
            live.nodes.insert(
                tag.into(),
                serde_json::from_value(json!({"name":tag,"type":"Proxy"})).unwrap(),
            );
            if let Some(peer) = paths.guard_peer(tag) {
                regions.record("test", identity(tag, peer), "SG", Utc::now());
            }
        }
        for mode in [Mode::Node, Mode::Region, Mode::Proxy] {
            let opts = Options {
                mode,
                ..Default::default()
            };
            let (_, policy, peers) = scope(&paths, &live, &opts, &regions).unwrap();
            let base = pf::rules("utun7", &peers, &[]).unwrap();
            let members = policy.members.clone();
            for (tags, ok) in [
                (vec![], true),
                (vec!["A"], mode != Mode::Region),
                (vec!["B"], mode == Mode::Proxy),
                (vec!["A", "B"], mode == Mode::Proxy),
                (vec!["A", "domain"], false),
                (vec!["other"], false),
                (vec!["GLOBAL"], false),
                (vec!["__nr_svc_x"], false),
                (vec!["missing"], false),
            ] {
                assert_eq!(
                    proof(&tags).check(&policy, &paths, &live).is_ok(),
                    ok,
                    "{tags:?} {mode:?}"
                );
                assert_eq!(members, policy.members);
                assert_eq!(base, pf::rules("utun7", &peers, &[]).unwrap());
            }
            assert_eq!(peers.len(), if mode == Mode::Node { 1 } else { 2 });
            assert!(!base.contains("9.9.9.9") && !base.contains("8.8.4.4"));
            let mut changed = live.clone();
            changed.controller_id = "replacement".into();
            assert!(proof(&[]).check(&policy, &paths, &changed).is_err());
            let mut changed = live.clone();
            changed.nodes.remove("A");
            assert!(proof(&["A"]).check(&policy, &paths, &changed).is_err());
            let mut changed = live.clone();
            changed.groups[0].now = Some("B".into());
            assert_eq!(
                proof(&["A"]).check(&policy, &paths, &changed).is_ok(),
                mode == Mode::Proxy
            );
        }
    }
}
