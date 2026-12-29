//! Machine-local Service Routing P0 state, catalog, transactional apply, and safety guards.
//!
//! Security & consistency invariants:
//! - Single writer under `Orchestrator::op_lock`.
//! - Never persists credentials, raw node definitions, subscription URLs, or controller secrets.
//! - Bidirectional rejection with TUN / Kill Switch (`protection_conflict`, zero side effects).
//! - Blocks destructive subscription edits/deletions/refreshes for referenced sources.
//! - Refuses silent fallback to empty policy when `service-routes.json` is corrupted or has
//!   an unfinished pending operation (`recovery_required`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use chrono::Utc;
use core_model::{
    AppSettings, CompilationOutput, FailureStage, NODE_IDENTITY_VERSION, NodeRef, OverrideLayer,
    PendingServiceRouteOp, ProfileMeta, RouteError, RouteResult, RoutingMode, RuleLabInput,
    SERVICE_CATALOG_VERSION, SERVICE_ROUTE_SCHEMA_VERSION, ServiceBinding, ServiceBindingTarget,
    ServiceRouteAction, ServiceRouteApplyResult, ServiceRouteCandidate, ServiceRouteCandidatesPage,
    ServiceRouteHostEvidence, ServiceRouteId, ServiceRouteItemStatus, ServiceRoutePreview,
    ServiceRouteRecoveryAction, ServiceRouteStore, ServiceRouteVerification, ServiceRoutesStatus,
    SourceKind, TunState,
};
use sha2::{Digest, Sha256};
use singbox_compiler::service_routing::{
    ResolvedServiceRoute, ResolvedServiceTarget, ServiceRouteCompilation,
    SourceUpdateClassification, apply_service_routes, apply_service_routes_for_tun,
    classify_source_update, extract_catalog, host_matches_domains, make_internal_outbound_tag,
    override_disqualifies_borrowing, resolve_node_from_source, service_domains,
    service_probe_hosts, source_content_sha256, validate_and_normalize_domains,
};

use super::{Orchestrator, OrchestratorData, vault};

const PREVIEW_TTL: Duration = Duration::from_secs(120);
const MAX_PENDING_PREVIEWS: usize = 32;
const MAX_CATALOG_REFS: usize = 4_096;
const MAX_COMPLETED_OPS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppliedPlanOwner {
    UserKernel,
    Tun,
}

#[derive(Debug, Clone)]
pub(crate) struct AppliedServicePlan {
    pub owner: AppliedPlanOwner,
    pub store_revision: u64,
    pub profile_id: String,
    pub service_outbound_tags: BTreeMap<ServiceRouteId, String>,
    /// Exact SHA-256 of the staged, `sing-box check`-verified runtime config file:
    /// - `UserKernel`: `<run_dir>/<profile_id>.runtime.json`
    /// - `Tun`: `<run_dir>/<profile_id>.tun.json`
    pub runtime_sha256: String,
}

pub(super) fn runtime_digest(path: &std::path::Path) -> RouteResult<String> {
    let bytes = std::fs::read(path)
        .map_err(|_| RouteError::new(FailureStage::StorageIo, "无法读取已检查的运行配置。"))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

// Revision alone cannot detect an external edit or removal while the
// orchestrator is running. Never silently replace the approved policy.
pub(super) fn stored_policy_matches(
    paths: &vault::VaultPaths,
    expected: &ServiceRouteStore,
) -> bool {
    read_store(paths).is_ok_and(|stored| stored == *expected)
}

fn read_store(paths: &vault::VaultPaths) -> RouteResult<ServiceRouteStore> {
    let Some(bytes) = vault::read_service_routes(&paths.service_routes_file)? else {
        return Ok(ServiceRouteStore::default());
    };
    serde_json::from_slice(&bytes)
        .map_err(|_| RouteError::new(FailureStage::StorageIo, "服务策略文件损坏。"))
}

impl AppliedServicePlan {
    pub(super) async fn verify(
        &self,
        mut kernel: singbox_manager::ManagedKernelProcess,
        mode: RoutingMode,
    ) -> RouteResult<singbox_manager::ManagedKernelProcess> {
        let verified = async {
            if self.owner != AppliedPlanOwner::UserKernel
                || self.runtime_sha256 != runtime_digest(&kernel.config_path).ok()?
                || kernel.profile_id != self.profile_id
                || kernel.pid().is_none()
            {
                return None;
            }
            super::exit_protection::Plan::ensure_mode(&kernel.api_client, mode).await?;
            let proxies = kernel.api_client.get_proxies().await.ok()?;
            self.service_outbound_tags
                .values()
                .all(|tag| proxies.nodes.contains_key(tag))
                .then_some(())
        }
        .await;
        if verified.is_none() {
            kernel.shutdown().await?;
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                "未能核实服务出口、模式或运行配置，已取消本次切换。",
            )
            .with_code("verification_failed"));
        }
        Ok(kernel)
    }

    pub(super) async fn verify_tun_live(
        &self,
        client: &singbox_manager::ClashApiClient,
        tun_config_path: &std::path::Path,
    ) -> bool {
        if self.owner != AppliedPlanOwner::Tun {
            return false;
        }
        let Ok(actual_digest) = runtime_digest(tun_config_path) else {
            return false;
        };
        if actual_digest != self.runtime_sha256 {
            return false;
        }
        self.verify_tun_tags(client).await
    }

    async fn verify_tun_tags(&self, client: &singbox_manager::ClashApiClient) -> bool {
        let Ok(proxies) = client.get_proxies().await else {
            return false;
        };
        self.service_outbound_tags
            .values()
            .all(|tag| proxies.nodes.contains_key(tag))
    }
}

#[derive(Debug, Clone)]
struct CatalogRefTarget {
    profile_id: String,
    profile_name: String,
    tag: String,
    identity_digest: String,
    source_content_sha256: String,
}

#[derive(Debug, Clone)]
enum PreviewResolvedAction {
    BindNode { node: NodeRef, profile_name: String },
    BlockService { reason: Option<String> },
    Inherit,
}

#[derive(Debug, Clone)]
struct StagedPreview {
    service: ServiceRouteId,
    action: PreviewResolvedAction,
    approved_domains: Vec<String>,
    store_revision: u64,
    config_revision: u64,
    active_profile_id: Option<String>,
    routing_mode: RoutingMode,
    eval_route: u64,
    kernel_running: bool,
    created_at: Instant,
}

struct CompletedOp {
    token: String,
    revision: u64,
    stage: String,
    reloaded: bool,
}

#[derive(Default)]
pub(crate) struct State {
    pub store: ServiceRouteStore,
    pub recovery_required: bool,
    pub recovery_reason: Option<String>,
    pub applied_plan: Option<AppliedServicePlan>,
    pub direct_close_warning: Option<String>,
    catalog_refs: HashMap<String, CatalogRefTarget>,
    pending_previews: HashMap<String, StagedPreview>,
    completed_ops: HashMap<String, CompletedOp>,
    #[cfg(test)]
    pub(crate) kill_switch_override: Option<bool>,
}

impl State {
    /// Loads `service-routes.json` from the private vault.
    ///
    /// - Missing file: clean empty store (baseline unchanged).
    /// - Corrupted JSON, unknown schema version, invalid fields, or unfinished `pending` op:
    ///   NEVER silently falls back to an empty policy; enters `recovery_required` instead.
    pub fn load(paths: &vault::VaultPaths) -> Self {
        let parsed = match read_store(paths) {
            Ok(store) => store,
            Err(error) => {
                return Self {
                    recovery_required: true,
                    recovery_reason: Some(format!(
                        "服务路由已暂停。{} 请在「出口保护」核对并恢复。",
                        error.message
                    )),
                    ..Default::default()
                };
            }
        };
        if let Err(reason) = validate_store_integrity(&parsed) {
            return Self {
                store: parsed,
                recovery_required: true,
                recovery_reason: Some(reason),
                ..Default::default()
            };
        }
        if let Some(pending) = &parsed.pending {
            return Self {
                recovery_required: true,
                recovery_reason: Some(format!(
                    "上次服务路由变更（{}）未确认完成，已暂停自动启动，请先对账或恢复。",
                    pending.op_id
                )),
                store: parsed,
                ..Default::default()
            };
        }
        Self {
            store: parsed,
            ..Default::default()
        }
    }

    pub fn has_active_bindings(&self) -> bool {
        !self.store.bindings.is_empty()
    }

    pub fn has_binding_for(&self, service: ServiceRouteId) -> bool {
        self.store.bindings.contains_key(&service)
    }

    // Only for reconnecting an existing ordinary TUN. New launches and
    // authorizations always use the stricter recovery_required guard below.
    pub(super) fn can_probe_ordinary_tun(&self) -> bool {
        !self.has_active_bindings() && self.store.pending.is_none() && self.applied_plan.is_none()
    }

    pub fn is_blocked_for_tun_or_protection(&self) -> bool {
        self.has_active_bindings() || self.recovery_required || self.store.pending.is_some()
    }

    pub fn referencing_services(&self, profile_id: &str) -> Vec<ServiceRouteId> {
        self.store
            .bindings
            .iter()
            .filter_map(|(&svc, binding)| match &binding.target {
                ServiceBindingTarget::FixedNode { node } if node.profile_id == profile_id => {
                    Some(svc)
                }
                _ => None,
            })
            .collect()
    }

    pub fn bindings_for_profile(&self, profile_id: &str) -> Vec<(ServiceRouteId, NodeRef)> {
        self.store
            .bindings
            .iter()
            .filter_map(|(&svc, binding)| match &binding.target {
                ServiceBindingTarget::FixedNode { node } if node.profile_id == profile_id => {
                    Some((svc, node.clone()))
                }
                _ => None,
            })
            .collect()
    }

    pub fn kill_switch_active(&self) -> bool {
        #[cfg(test)]
        if let Some(val) = self.kill_switch_override {
            return val;
        }
        #[cfg(target_os = "macos")]
        {
            tun_provider::kill_switch::installed()
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    pub fn owns_outbound(&self, name: &str) -> bool {
        // A TUN service can deliberately point at a pre-existing global
        // member. Only private compiler-created aliases are reserved.
        singbox_compiler::service_routing::is_service_outbound_tag(name)
            && self
                .applied_plan
                .as_ref()
                .is_some_and(|plan| plan.service_outbound_tags.values().any(|tag| tag == name))
    }

    pub fn clear_runtime_plan(&mut self) {
        self.applied_plan = None;
        self.direct_close_warning = None;
    }

    pub fn clear_user_runtime_plan(&mut self) {
        if self
            .applied_plan
            .as_ref()
            .is_some_and(|p| p.owner == AppliedPlanOwner::UserKernel)
        {
            self.applied_plan = None;
            self.direct_close_warning = None;
        }
    }

    pub fn clear_tun_runtime_plan(&mut self) {
        if self
            .applied_plan
            .as_ref()
            .is_some_and(|p| p.owner == AppliedPlanOwner::Tun)
        {
            self.applied_plan = None;
            self.direct_close_warning = None;
        }
    }

    pub fn has_verified_tun_plan(&self, profile_id: &str) -> bool {
        self.applied_plan.as_ref().is_some_and(|plan| {
            plan.owner == AppliedPlanOwner::Tun
                && plan.store_revision == self.store.revision
                && plan.profile_id == profile_id
        })
    }

    fn prune_expired_previews(&mut self) {
        self.pending_previews
            .retain(|_, p| p.created_at.elapsed() < PREVIEW_TTL);
    }

    fn store_preview(&mut self, token: String, preview: StagedPreview) {
        self.prune_expired_previews();
        if self.pending_previews.len() >= MAX_PENDING_PREVIEWS {
            self.pending_previews.clear();
        }
        self.pending_previews.insert(token, preview);
    }

    fn record_completed_op(
        &mut self,
        op_id: String,
        token: String,
        result: &ServiceRouteApplyResult,
    ) {
        if self.completed_ops.len() >= MAX_COMPLETED_OPS {
            self.completed_ops.clear();
        }
        self.completed_ops.insert(
            op_id,
            CompletedOp {
                token,
                revision: result.status.store_revision,
                stage: result.stage.clone(),
                reloaded: result.reloaded,
            },
        );
    }
}

fn validate_store_integrity(store: &ServiceRouteStore) -> Result<(), String> {
    if store.schema_version != SERVICE_ROUTE_SCHEMA_VERSION {
        return Err(format!(
            "不支持的服务路由策略版本（v{}），禁止静默清空或降级。",
            store.schema_version
        ));
    }
    for (&svc, binding) in &store.bindings {
        if binding.catalog_version != SERVICE_CATALOG_VERSION
            || binding.approved_domains != service_domains(svc)
            || binding.revision > store.revision
        {
            return Err("已批准的服务范围或版本不一致，请核对后恢复。".into());
        }
        if binding.service != svc {
            return Err("服务路由策略键与条目服务名不一致。".to_string());
        }
        if validate_and_normalize_domains(&binding.approved_domains).is_err() {
            return Err(format!(
                "服务 {} 的已批准域名列表无效。",
                svc.display_name()
            ));
        }
        if let ServiceBindingTarget::FixedNode { node } = &binding.target
            && (node.profile_id.trim().is_empty()
                || node.identity_digest.len() != 64
                || node.source_content_sha256.len() != 64
                || node.identity_version != NODE_IDENTITY_VERSION)
        {
            return Err(format!(
                "服务 {} 的节点引用记录不完整或版本不匹配。",
                svc.display_name()
            ));
        }
    }
    Ok(())
}

fn format_service_list(services: &[ServiceRouteId]) -> String {
    services
        .iter()
        .map(|s| s.display_name())
        .collect::<Vec<_>>()
        .join("、")
}

/// Direction 1 guard: checks whether active TUN or Kill Switch forbids applying Service Routing.
pub(crate) fn protection_conflict_for_service_route(data: &OrchestratorData) -> Option<String> {
    if data.service_routing.kill_switch_active() {
        return Some("全机断线保护已开启。当前保护下只能预览，原保护与线路保持不变。".to_string());
    }
    if !matches!(data.snapshot.tun, TunState::Disabled)
        || data.exit.tun_unverified
        || data.snapshot.tun_issue.is_some()
    {
        return Some(
            "TUN 正在运行或状态尚未核实。当前只能预览，请在概览查看虚拟网卡状态。".to_string(),
        );
    }
    None
}

impl OrchestratorData {
    pub(crate) fn tun_service_plan_active(&self) -> bool {
        let TunState::Active {
            profile_id: Some(tun_pid),
            ..
        } = &self.snapshot.tun
        else {
            return false;
        };
        self.snapshot.tun_proxy_ready
            && self.snapshot.tun_issue.is_none()
            && !self.exit.tun_unverified
            && !self.exit.uncertain
            && self.exit.tun.is_some()
            && self.service_routing.has_verified_tun_plan(tun_pid)
    }
}

/// Independent admission guard for managed macOS TUN cold start / handoff with pre-bound
/// single-hop Service Routing. Leaves `ensure_tun_or_protection_compatible` intact for
/// `protection.rs` Kill Switch subset checks.
pub(crate) fn ensure_tun_launch_compatible(data: &OrchestratorData) -> RouteResult<()> {
    if !data.service_routing.has_active_bindings()
        && !data.service_routing.recovery_required
        && data.service_routing.store.pending.is_none()
    {
        return Ok(());
    }
    if data.service_routing.recovery_required || data.service_routing.store.pending.is_some() {
        return Err(RouteError::new(
            FailureStage::TunStart,
            data.service_routing
                .recovery_reason
                .clone()
                .unwrap_or_else(|| {
                    "服务路由存在未完成的恢复记录，请先在「出口保护」完成对账或恢复后再开启 TUN。"
                        .to_string()
                }),
        )
        .with_code("recovery_required"));
    }
    if !cfg!(all(target_os = "macos", feature = "service-tun-preview")) {
        return ensure_tun_or_protection_compatible(data);
    }
    if !stored_policy_matches(&data.paths, &data.service_routing.store) {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "已保存的服务策略发生变化，已取消启动 TUN。请重新打开应用核对策略。",
        )
        .with_code("protection_conflict"));
    }
    if data.state.active_profile_id.is_none() || data.state.active_kernel_id.is_none() {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "缺少已选订阅或受管内核，无法核对 TUN 的服务策略。",
        )
        .with_code("protection_conflict"));
    }
    if data.service_routing.kill_switch_active() {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "全机断线保护已开启，禁止在服务路由生效时自动启动或重建 TUN，原保护保持不变。",
        )
        .with_code("protection_conflict"));
    }
    if data.exit.tun_unverified
        || matches!(
            data.snapshot.tun,
            TunState::ResidualDetected { .. } | TunState::Installing | TunState::Error { .. }
        )
    {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "检测到未核实或残留的 TUN 会话，禁止在服务路由生效时自动接管或覆盖。",
        )
        .with_code("protection_conflict"));
    }
    if matches!(data.snapshot.tun, TunState::Active { .. }) && !data.tun_service_plan_active() {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "当前活跃 TUN 会话未证明包含已批准的服务路由策略，已拒绝继续操作。",
        )
        .with_code("protection_conflict"));
    }
    if let Err(reason) = validate_store_integrity(&data.service_routing.store) {
        return Err(RouteError::new(FailureStage::TunStart, reason).with_code("recovery_required"));
    }
    if super::chain::pending(&data.paths) {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "存在未确认的链式代理恢复记录，请先处理后再开启 TUN。",
        )
        .with_code("recovery_required"));
    }
    ensure_settings_compatible(data, &data.state.settings)?;
    ensure_overrides_compatible(data, &data.state.overrides)?;
    if let Some(kernel_id) = data.state.active_kernel_id.as_deref()
        && let Some(kernel) = data.state.kernels.iter().find(|k| k.id == kernel_id)
        && !super::kernels::supports_1_14(&kernel.version)
    {
        return Err(RouteError::new(
            FailureStage::TunStart,
            format!(
                "当前内核版本（{}）能力未知或低于 1.14，不支持受管 macOS TUN 服务路由共存。",
                kernel.version
            ),
        )
        .with_code("unsupported_dependency"));
    }
    Ok(())
}

/// Direction 2 guard: checks whether active Service Routing bindings (or pending recovery)
/// forbid enabling TUN or arming Kill Switch (`protection_conflict`, zero side effects).
pub(crate) fn ensure_tun_or_protection_compatible(data: &OrchestratorData) -> RouteResult<()> {
    if !data.service_routing.is_blocked_for_tun_or_protection() {
        return Ok(());
    }
    if data.service_routing.recovery_required || data.service_routing.store.pending.is_some() {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "服务路由存在未完成的恢复记录，请先在「出口保护」完成对账或恢复后再切换 TUN / 全机保护。",
        )
        .with_code("protection_conflict"));
    }
    if data.service_routing.has_active_bindings() {
        let affected: Vec<ServiceRouteId> = data
            .service_routing
            .store
            .bindings
            .keys()
            .copied()
            .collect();
        return Err(RouteError::new(
            FailureStage::TunStart,
            format!(
                "当前有 {} 项服务已配置独立出口或阻止策略（{}），当前构建未开放与 TUN / 全机断线保护共存。原配置与策略保持不变。",
                affected.len(),
                format_service_list(&affected)
            ),
        )
        .with_code("protection_conflict"));
    }
    Ok(())
}

/// Blocks deleting any profile (active OR inactive) referenced by a service binding.
pub(crate) fn ensure_profile_deletable(
    data: &OrchestratorData,
    profile_id: &str,
) -> RouteResult<()> {
    let refs = data.service_routing.referencing_services(profile_id);
    if !refs.is_empty() {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            format!(
                "该订阅正被服务路由引用（{}），请先改绑、阻止受影响服务或恢复沿用原分流后再删除。",
                format_service_list(&refs)
            ),
        )
        .with_code("identity_changed"));
    }
    if data
        .service_routing
        .store
        .pending
        .as_ref()
        .is_some_and(|p| p.target_profile_id.as_deref() == Some(profile_id))
    {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "该订阅关联未完成的服务路由恢复记录，请先处理恢复后再删除。",
        )
        .with_code("recovery_required"));
    }
    Ok(())
}

/// Validates a raw profile edit or subscription refresh against all service bindings
/// referencing `profile_id` (even when `profile_id` is NOT the active profile).
pub(crate) fn check_source_mutation(
    paths: &vault::VaultPaths,
    profile_id: &str,
    old_kind: SourceKind,
    new_raw: &str,
    new_kind: SourceKind,
    overrides: &[OverrideLayer],
    bindings: &[(ServiceRouteId, NodeRef)],
) -> RouteResult<BTreeMap<ServiceRouteId, String>> {
    if bindings.is_empty() {
        return Ok(BTreeMap::new());
    }
    paths.validate_profile(profile_id)?;
    let old_raw = std::fs::read_to_string(paths.profile_raw_path(profile_id)).map_err(|e| {
        RouteError::new(
            FailureStage::StorageIo,
            "无法读取原订阅内容以核对服务路由依赖",
        )
        .with_detail(e.to_string())
        .with_code("identity_changed")
    })?;
    let refs: Vec<(ServiceRouteId, &NodeRef)> = bindings.iter().map(|(s, n)| (*s, n)).collect();
    match classify_source_update(
        profile_id, &old_raw, new_raw, old_kind, new_kind, overrides, &refs,
    ) {
        SourceUpdateClassification::Safe { renamed_tags } => Ok(renamed_tags),
        SourceUpdateClassification::Breaking { affected, reasons } => Err(RouteError::new(
            FailureStage::SchemaGuard,
            format!(
                "更新待核对，影响 {}：{}",
                format_service_list(&affected),
                reasons.join("；")
            ),
        )
        .with_code("identity_changed")),
    }
}

pub(super) fn check_stored_policy(
    paths: &vault::VaultPaths,
    expected: &ServiceRouteStore,
) -> RouteResult<()> {
    if !stored_policy_matches(paths, expected) {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "已保存的服务策略发生变化，请重新打开应用核对策略。",
        )
        .with_code("stale_preview"));
    }
    Ok(())
}

/// Atomically updates `tag_hint` and `source_content_sha256` after a verified safe source edit/refresh.
pub(crate) fn commit_safe_source_update_locked(
    data: &mut OrchestratorData,
    profile_id: &str,
    new_raw: &str,
    renamed_tags: &BTreeMap<ServiceRouteId, String>,
) -> RouteResult<()> {
    check_stored_policy(&data.paths, &data.service_routing.store)?;
    if !data.service_routing.has_active_bindings() {
        return Ok(());
    }
    let mut touched = false;
    let new_sha = source_content_sha256(new_raw);
    let mut next_store = data.service_routing.store.clone();
    for (&svc, binding) in &mut next_store.bindings {
        if let ServiceBindingTarget::FixedNode { node } = &mut binding.target
            && node.profile_id == profile_id
        {
            if let Some(new_tag) = renamed_tags.get(&svc) {
                node.tag_hint = new_tag.clone();
            }
            node.source_content_sha256 = new_sha.clone();
            touched = true;
        }
    }
    if touched {
        let staged = vault::stage_refresh_routes(&data.paths, &next_store)?;
        check_stored_policy(&data.paths, &data.service_routing.store)?;
        vault::commit_file(staged, &data.paths.service_routes_file)?;
        data.service_routing.store = next_store;
    }
    Ok(())
}

/// Ensures enabling/modifying overrides never disqualifies a profile referenced by a service binding.
pub(crate) fn ensure_overrides_compatible(
    data: &OrchestratorData,
    next_overrides: &[OverrideLayer],
) -> RouteResult<()> {
    if !data.service_routing.has_active_bindings() {
        return Ok(());
    }
    let mut checked_profiles = HashSet::new();
    for (&svc, binding) in &data.service_routing.store.bindings {
        if let ServiceBindingTarget::FixedNode { node } = &binding.target
            && checked_profiles.insert(node.profile_id.clone())
            && let Some(reason) = override_disqualifies_borrowing(next_overrides, &node.profile_id)
        {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                format!(
                    "此覆写变更影响服务 {} 的借用节点来源：{reason}",
                    svc.display_name()
                ),
            )
            .with_code("unsupported_dependency"));
        }
    }
    Ok(())
}

/// Ensures settings mutations (such as enabling `allow_lan`) do not violate active service bindings.
pub(crate) fn ensure_settings_compatible(
    data: &OrchestratorData,
    next_settings: &AppSettings,
) -> RouteResult<()> {
    for binding in data.service_routing.store.bindings.values() {
        if let ServiceBindingTarget::FixedNode { node } = &binding.target
            && let Some(reason) = singbox_compiler::service_routing::source_settings_conflict(
                next_settings,
                &node.profile_id,
                &node.tag_hint,
            )
        {
            return Err(RouteError::new(FailureStage::SchemaGuard, reason)
                .with_code("unsupported_dependency"));
        }
    }
    if data.service_routing.has_active_bindings() && next_settings.allow_lan {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "当前存在已绑定的服务固定出口，禁止开启局域网代理共享以防外部设备共享借用线路。",
        )
        .with_code("unsupported_dependency"));
    }
    Ok(())
}

/// Resolves all approved bindings in `store` from disk raw sources without modifying base files.
pub(crate) fn resolve_store_bindings(
    paths: &vault::VaultPaths,
    profiles: &[ProfileMeta],
    overrides: &[OverrideLayer],
    store: &ServiceRouteStore,
    salt: &str,
) -> RouteResult<Vec<ResolvedServiceRoute>> {
    if store.bindings.is_empty() {
        return Ok(Vec::new());
    }
    let mut raw_cache: HashMap<String, (SourceKind, String)> = HashMap::new();
    let mut resolved = Vec::with_capacity(store.bindings.len());

    for (&service, binding) in &store.bindings {
        let domains = validate_and_normalize_domains(&binding.approved_domains)?;
        match &binding.target {
            ServiceBindingTarget::Blocked { reason } => {
                resolved.push(ResolvedServiceRoute {
                    service,
                    domains,
                    target: ResolvedServiceTarget::Blocked {
                        reason: reason.clone(),
                    },
                });
            }
            ServiceBindingTarget::FixedNode { node } => {
                let (kind, raw) = if let Some(cached) = raw_cache.get(&node.profile_id) {
                    cached
                } else {
                    let meta = profiles
                        .iter()
                        .find(|p| p.id == node.profile_id)
                        .ok_or_else(|| {
                            RouteError::new(
                                FailureStage::SchemaGuard,
                                format!(
                                    "服务 {} 引用的订阅已不存在，请重新选择或阻止该服务。",
                                    service.display_name()
                                ),
                            )
                            .with_code("identity_changed")
                        })?;
                    paths.validate_profile(&meta.id)?;
                    let content = std::fs::read_to_string(paths.profile_raw_path(&meta.id))
                        .map_err(|e| {
                            RouteError::new(
                                FailureStage::StorageIo,
                                format!("无法读取服务 {} 的来源订阅文件", service.display_name()),
                            )
                            .with_detail(e.to_string())
                            .with_code("identity_changed")
                        })?;
                    raw_cache.insert(node.profile_id.clone(), (meta.source_kind, content));
                    raw_cache.get(&node.profile_id).unwrap()
                };

                let outbound =
                    resolve_node_from_source(&node.profile_id, raw, *kind, overrides, node, true)?;
                let internal_tag = make_internal_outbound_tag(service, binding.revision, salt);
                resolved.push(ResolvedServiceRoute {
                    service,
                    domains,
                    target: ResolvedServiceTarget::FixedOutbound {
                        internal_tag,
                        outbound,
                        source_profile_id: node.profile_id.clone(),
                        original_tag: node.tag_hint.clone(),
                    },
                });
            }
        }
    }

    Ok(resolved)
}

/// Compiles `base` with `store` applied (returns `base` untouched when `store.bindings` is empty).
pub(crate) fn compile_with_service_routes(
    paths: &vault::VaultPaths,
    profiles: &[ProfileMeta],
    overrides: &[OverrideLayer],
    settings: &AppSettings,
    base: &CompilationOutput,
    store: &ServiceRouteStore,
    salt: &str,
) -> RouteResult<ServiceRouteCompilation> {
    if store.bindings.is_empty() {
        return Ok(ServiceRouteCompilation {
            output: base.clone(),
            overridden_rules: Vec::new(),
            service_outbound_tags: BTreeMap::new(),
        });
    }
    let resolved = resolve_store_bindings(paths, profiles, overrides, store, salt)?;
    apply_service_routes(base, &resolved, settings)
}

/// Compiles a managed macOS TUN candidate with `store` applied, preserving base archives
/// free of borrowed credentials and permitting only the managed `tun-in` inbound.
pub(crate) fn compile_with_service_routes_for_tun(
    paths: &vault::VaultPaths,
    profiles: &[ProfileMeta],
    overrides: &[OverrideLayer],
    settings: &AppSettings,
    base: &CompilationOutput,
    store: &ServiceRouteStore,
    salt: &str,
) -> RouteResult<(ServiceRouteCompilation, Vec<ResolvedServiceRoute>)> {
    let resolved = resolve_store_bindings(paths, profiles, overrides, store, salt)?;
    let compiled = apply_service_routes_for_tun(base, &resolved, settings)?;
    Ok((compiled, resolved))
}

// A host match alone also counts the application’s own diagnostic requests.
fn is_external_app(conn: &core_model::ConnectionRecord) -> bool {
    conn.process.as_deref().is_some_and(|name| {
        let name = name.trim().to_ascii_lowercase();
        !name.is_empty()
            && !["nodalroute", "nodal-route", "sing-box", "unknown"]
                .iter()
                .any(|s| name.contains(s))
    })
}

fn build_status_from_data(
    data: &OrchestratorData,
    filter: Option<ServiceRouteId>,
) -> ServiceRoutesStatus {
    let protection_reason = protection_conflict_for_service_route(data);
    let tun_active = !matches!(data.snapshot.tun, TunState::Disabled);
    let tun_healthy_running = matches!(data.snapshot.tun, TunState::Active { .. })
        && data.snapshot.tun_proxy_ready
        && data.snapshot.tun_issue.is_none()
        && !data.exit.tun_unverified;
    let tun_plan_active = data.tun_service_plan_active();
    let kill_switch_active = data.service_routing.kill_switch_active();
    let kernel_running = data.snapshot.kernel_ready && data.active_kernel.is_some();
    let routing_mode = data.snapshot.routing_mode;
    let active_profile_id = data.state.active_profile_id.clone();

    let profile_names: HashMap<&str, &str> = data
        .state
        .profiles
        .iter()
        .map(|p| (p.id.as_str(), p.name.as_str()))
        .collect();

    let mut paused_in_direct_count = 0usize;
    let mut services = Vec::new();

    for svc in ServiceRouteId::ALL {
        if filter.is_some() && filter != Some(svc) {
            continue;
        }
        let domains = data
            .service_routing
            .store
            .bindings
            .get(&svc)
            .map(|b| b.approved_domains.clone())
            .unwrap_or_else(|| service_domains(svc));
        let excluded_note = svc.excluded_login_note().map(str::to_string);

        let item = match data.service_routing.store.bindings.get(&svc) {
            None => ServiceRouteItemStatus {
                service: svc,
                domains,
                excluded_note,
                intent_kind: "inherit".to_string(),
                node_label: None,
                profile_id: None,
                profile_name: None,
                binding_revision: None,
                execution_state: if data.service_routing.recovery_required {
                    "recovery_required".to_string()
                } else if kernel_running || tun_healthy_running {
                    "inherited".to_string()
                } else {
                    "inactive".to_string()
                },
                issue_code: None,
                issue_message: None,
                observed_connections: 0,
                last_observed_hosts: Vec::new(),
            },
            Some(binding) => {
                let (intent_kind, node_label, profile_id, profile_name) = match &binding.target {
                    ServiceBindingTarget::FixedNode { node } => {
                        let pname = profile_names
                            .get(node.profile_id.as_str())
                            .copied()
                            .map(str::to_string);
                        (
                            "fixed_node".to_string(),
                            Some(node.tag_hint.clone()),
                            Some(node.profile_id.clone()),
                            pname,
                        )
                    }
                    ServiceBindingTarget::Blocked { .. } => {
                        ("blocked".to_string(), None, None, None)
                    }
                };

                let mut issue_code = None;
                let mut issue_message = None;
                if let ServiceBindingTarget::FixedNode { node } = &binding.target
                    && !profile_names.contains_key(node.profile_id.as_str())
                {
                    issue_code = Some("identity_changed".to_string());
                    issue_message = Some("来源订阅已移除，请重新选择或阻止该服务。".to_string());
                }
                if issue_code.is_none()
                    && routing_mode == RoutingMode::Direct
                    && let Some(warn) = &data.service_routing.direct_close_warning
                {
                    issue_code = Some("direct_old_connections".to_string());
                    issue_message = Some(warn.clone());
                }

                let execution_state = if data.service_routing.recovery_required {
                    "recovery_required"
                } else if tun_plan_active {
                    if matches!(binding.target, ServiceBindingTarget::Blocked { .. }) {
                        "rejected_configured"
                    } else if routing_mode == RoutingMode::Direct {
                        paused_in_direct_count += 1;
                        "paused_direct"
                    } else {
                        "applied"
                    }
                } else if protection_reason.is_some() {
                    "incompatible_protection"
                } else if !kernel_running {
                    "saved_pending_start"
                } else if data.exit.uncertain
                    || !data
                        .service_routing
                        .applied_plan
                        .as_ref()
                        .is_some_and(|plan| {
                            plan.owner == AppliedPlanOwner::UserKernel
                                && plan.store_revision == data.service_routing.store.revision
                                && Some(&plan.profile_id) == active_profile_id.as_ref()
                        })
                {
                    "recovery_required"
                } else if matches!(binding.target, ServiceBindingTarget::Blocked { .. }) {
                    "rejected_configured"
                } else if routing_mode == RoutingMode::Direct {
                    paused_in_direct_count += 1;
                    "paused_direct"
                } else {
                    "applied"
                };

                ServiceRouteItemStatus {
                    service: svc,
                    domains,
                    excluded_note,
                    intent_kind,
                    node_label,
                    profile_id,
                    profile_name,
                    binding_revision: Some(binding.revision),
                    execution_state: execution_state.to_string(),
                    issue_code,
                    issue_message,
                    observed_connections: 0,
                    last_observed_hosts: Vec::new(),
                }
            }
        };
        services.push(item);
    }

    ServiceRoutesStatus {
        catalog_version: SERVICE_CATALOG_VERSION,
        store_revision: data.service_routing.store.revision,
        routing_mode,
        active_profile_id,
        kernel_running,
        tun_active,
        kill_switch_active,
        protection_blocked: protection_reason.is_some(),
        protection_reason,
        recovery_required: data.service_routing.recovery_required,
        pending_recovery: data.service_routing.store.pending.is_some(),
        recovery_reason: data.service_routing.recovery_reason.clone(),
        active_binding_count: data.service_routing.store.bindings.len(),
        paused_in_direct_count,
        services,
    }
}

fn current_binding_summary(
    store: &ServiceRouteStore,
    service: ServiceRouteId,
    profiles: &[ProfileMeta],
) -> String {
    match store.bindings.get(&service) {
        None => "沿用原分流".to_string(),
        Some(b) => match &b.target {
            ServiceBindingTarget::Blocked { .. } => "已阻止该服务".to_string(),
            ServiceBindingTarget::FixedNode { node } => {
                let pname = profiles
                    .iter()
                    .find(|p| p.id == node.profile_id)
                    .map(|p| p.name.as_str())
                    .unwrap_or("未知订阅");
                format!("{} · {}", node.tag_hint, pname)
            }
        },
    }
}

impl Orchestrator {
    pub async fn service_routes_status(
        &self,
        service: Option<ServiceRouteId>,
    ) -> RouteResult<ServiceRoutesStatus> {
        let (mut status, client, plan_tags, epoch) = {
            let data = self.data.read().await;
            let status = build_status_from_data(&data, service);
            let client = if matches!(data.snapshot.tun, TunState::Active { .. }) {
                data.proxy_client().ok()
            } else {
                data.active_kernel.as_ref().map(|k| k.api_client.clone())
            };
            let plan_tags = data
                .service_routing
                .applied_plan
                .as_ref()
                .map(|p| p.service_outbound_tags.clone())
                .unwrap_or_default();
            (status, client, plan_tags, data.eval_route)
        };

        // Enrich with non-blocking live application connection counts (read-only, never mutates policy).
        if !plan_tags.is_empty()
            && let Some(client) = client
            && let Ok(Ok(conns)) =
                tokio::time::timeout(Duration::from_millis(800), client.get_connections()).await
        {
            for item in &mut status.services {
                let expected_tag = plan_tags.get(&item.service).map(String::as_str);
                let mut hosts = Vec::new();
                let mut count = 0usize;
                for conn in &conns.connections {
                    if is_external_app(conn) && host_matches_domains(&conn.host, &item.domains) {
                        let matches_tag =
                            expected_tag.is_none_or(|t| conn.chains.iter().any(|c| c == t));
                        if matches_tag {
                            count += 1;
                            if hosts.len() < 4 && !hosts.contains(&conn.host) {
                                hosts.push(conn.host.clone());
                            }
                        }
                    }
                }
                item.observed_connections = count;
                item.last_observed_hosts = hosts;
            }
        }

        let current = self.data.read().await;
        if epoch != current.eval_route
            || status.store_revision != current.service_routing.store.revision
        {
            return Ok(build_status_from_data(&current, service));
        }
        Ok(status)
    }

    pub async fn service_route_candidates(
        &self,
        _service: ServiceRouteId,
        profile_filter: Option<String>,
        query: Option<String>,
        cursor: Option<usize>,
        limit: Option<usize>,
    ) -> RouteResult<ServiceRouteCandidatesPage> {
        let (paths, profiles, overrides, active_profile_id, settings) = {
            let data = self.data.read().await;
            (
                data.paths.clone(),
                data.state.profiles.clone(),
                data.state.overrides.clone(),
                data.state.active_profile_id.clone(),
                data.state.settings.clone(),
            )
        };

        let query_norm = query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let page_start = cursor.unwrap_or(0);
        let page_limit = limit.unwrap_or(50).clamp(1, 200);

        let (catalog_revision, all_entries) = tokio::task::spawn_blocking(move || {
            let mut ordered_profiles = profiles;
            // Active subscription first, then other subscriptions by name.
            ordered_profiles.sort_by(|a, b| {
                let a_active = active_profile_id.as_deref() == Some(a.id.as_str());
                let b_active = active_profile_id.as_deref() == Some(b.id.as_str());
                b_active.cmp(&a_active).then_with(|| a.name.cmp(&b.name))
            });

            let mut rev_hasher = Sha256::new();
            rev_hasher.update(singbox_manager::generate_session_secret().as_bytes());
            let mut entries = Vec::new();

            for meta in &ordered_profiles {
                if let Some(ref filter_pid) = profile_filter
                    && filter_pid != &meta.id
                {
                    continue;
                }
                if paths.validate_profile(&meta.id).is_err() {
                    continue;
                }
                let Ok(raw) = std::fs::read_to_string(paths.profile_raw_path(&meta.id)) else {
                    continue;
                };
                let raw_sha = source_content_sha256(&raw);
                rev_hasher.update(meta.id.as_bytes());
                rev_hasher.update(raw_sha.as_bytes());

                let is_active = active_profile_id.as_deref() == Some(meta.id.as_str());
                match extract_catalog(&meta.id, &raw, meta.source_kind, &overrides) {
                    Ok(nodes) => {
                        for mut node in nodes {
                            if let Some(reason) =
                                singbox_compiler::service_routing::source_settings_conflict(
                                    &settings, &meta.id, &node.tag,
                                )
                            {
                                node.selectable = false;
                                node.identity_digest = None;
                                node.unavailable_reason = Some(reason);
                            }
                            if let Some(ref q) = query_norm {
                                let tag_hit = node.tag.to_ascii_lowercase().contains(q);
                                let prof_hit = meta.name.to_ascii_lowercase().contains(q);
                                let proto_hit = node.protocol.to_ascii_lowercase().contains(q);
                                if !tag_hit && !prof_hit && !proto_hit {
                                    continue;
                                }
                            }
                            entries.push((
                                meta.id.clone(),
                                meta.name.clone(),
                                is_active,
                                raw_sha.clone(),
                                node,
                            ));
                        }
                    }
                    Err(err) => {
                        entries.push((
                            meta.id.clone(),
                            meta.name.clone(),
                            is_active,
                            raw_sha,
                            singbox_compiler::service_routing::CatalogNode {
                                tag: meta.name.clone(),
                                protocol: "unknown".to_string(),
                                server_display: String::new(),
                                selectable: false,
                                unavailable_reason: Some(err.message),
                                requires_certificate_probe: false,
                                identity_digest: None,
                            },
                        ));
                    }
                }
            }
            let revision = hex::encode(&rev_hasher.finalize()[..16]);
            (revision, entries)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))?;

        let total = all_entries.len();
        let slice_end = page_start.saturating_add(page_limit).min(total);
        let next_cursor = (slice_end < total).then_some(slice_end);

        let mut items = Vec::with_capacity(slice_end.saturating_sub(page_start));
        let mut new_refs = Vec::new();

        for (profile_id, profile_name, is_active_profile, raw_sha, node) in
            all_entries.into_iter().skip(page_start).take(page_limit)
        {
            let ref_id = if let Some(digest) = node.identity_digest {
                let id = format!(
                    "sr-ref-{}",
                    &hex::encode(Sha256::digest(format!(
                        "{catalog_revision}:{profile_id}:{}:{digest}",
                        node.tag
                    )))[..20]
                );
                new_refs.push((
                    id.clone(),
                    CatalogRefTarget {
                        profile_id: profile_id.clone(),
                        profile_name: profile_name.clone(),
                        tag: node.tag.clone(),
                        identity_digest: digest,
                        source_content_sha256: raw_sha,
                    },
                ));
                id
            } else {
                String::new()
            };

            items.push(ServiceRouteCandidate {
                ref_id,
                profile_id,
                profile_name,
                is_active_profile,
                tag: node.tag,
                protocol: node.protocol,
                server_display: String::new(),
                selectable: node.selectable,
                unavailable_reason: node.unavailable_reason,
                requires_certificate_probe: node.requires_certificate_probe,
            });
        }

        if !new_refs.is_empty() {
            let mut data = self.data.write().await;
            if data.service_routing.catalog_refs.len() + new_refs.len() > MAX_CATALOG_REFS {
                data.service_routing.catalog_refs.clear();
            }
            for (k, v) in new_refs {
                data.service_routing.catalog_refs.insert(k, v);
            }
        }

        Ok(ServiceRouteCandidatesPage {
            catalog_version: SERVICE_CATALOG_VERSION,
            catalog_revision,
            total,
            next_cursor,
            items,
        })
    }

    pub async fn preview_service_route(
        &self,
        service: ServiceRouteId,
        action: ServiceRouteAction,
    ) -> RouteResult<ServiceRoutePreview> {
        let domains = service_domains(service);
        let excluded_note = service.excluded_login_note().map(str::to_string);

        let (
            paths,
            profiles,
            overrides,
            settings,
            store,
            active_profile_id,
            routing_mode,
            eval_route,
            config_revision,
            kernel_running,
            protection_blocker,
            recovery_required,
            recovery_reason,
            resolved_action,
        ) = {
            let data = self.data.read().await;
            let resolved_action = match &action {
                ServiceRouteAction::Inherit => PreviewResolvedAction::Inherit,
                ServiceRouteAction::BlockService { reason } => {
                    PreviewResolvedAction::BlockService {
                        reason: reason.clone(),
                    }
                }
                ServiceRouteAction::BindNode { ref_id } => {
                    let target = data
                        .service_routing
                        .catalog_refs
                        .get(ref_id)
                        .cloned()
                        .ok_or_else(|| {
                            RouteError::new(
                                FailureStage::SchemaGuard,
                                "节点引用已过期或无效，请刷新节点列表后重新选择。",
                            )
                            .with_code("stale_preview")
                        })?;
                    PreviewResolvedAction::BindNode {
                        node: NodeRef {
                            profile_id: target.profile_id,
                            tag_hint: target.tag,
                            identity_version: NODE_IDENTITY_VERSION,
                            identity_digest: target.identity_digest,
                            source_content_sha256: target.source_content_sha256,
                        },
                        profile_name: target.profile_name,
                    }
                }
            };
            (
                data.paths.clone(),
                data.state.profiles.clone(),
                data.state.overrides.clone(),
                data.state.settings.clone(),
                data.service_routing.store.clone(),
                data.state.active_profile_id.clone(),
                data.snapshot.routing_mode,
                data.eval_route,
                data.config_revision,
                data.snapshot.kernel_ready && data.active_kernel.is_some(),
                protection_conflict_for_service_route(&data),
                data.service_routing.recovery_required,
                data.service_routing.recovery_reason.clone(),
                resolved_action,
            )
        };

        let before_summary = current_binding_summary(&store, service, &profiles);
        let (action_label, after_summary, path_preview, direct_risk_warning) =
            match &resolved_action {
                PreviewResolvedAction::BindNode { node, profile_name } => (
                    "bind_node".to_string(),
                    format!("{} · {}", node.tag_hint, profile_name),
                    format!("本机 → {} → {}", node.tag_hint, service.display_name()),
                    None,
                ),
                PreviewResolvedAction::BlockService { .. } => (
                    "block_service".to_string(),
                    "已阻止该服务".to_string(),
                    format!("本机 ✕ 拒绝 → {}", service.display_name()),
                    None,
                ),
                PreviewResolvedAction::Inherit => (
                    "inherit".to_string(),
                    "沿用原分流".to_string(),
                    format!("本机 → 原分流规则 → {}", service.display_name()),
                    Some(
                        "恢复沿用原分流后，该服务将按当前订阅与模式选路（直连模式下可能直连）。"
                            .to_string(),
                    ),
                ),
            };

        let expires_at = Utc::now() + chrono::Duration::seconds(PREVIEW_TTL.as_secs() as i64);

        // Hard blockers: recovery_required or TUN/Kill Switch protection conflict -> preview-only, no token.
        if recovery_required {
            return Ok(ServiceRoutePreview {
                token: None,
                service,
                action: action_label,
                catalog_version: SERVICE_CATALOG_VERSION,
                before_summary,
                after_summary,
                path_preview,
                domains,
                excluded_note,
                overridden_rules: Vec::new(),
                reload_required: kernel_running,
                offline_save_only: !kernel_running,
                direct_risk_warning,
                blocker_code: Some("recovery_required".to_string()),
                blocker_message: recovery_reason
                    .or_else(|| Some("存在未确认的恢复记录，请先处理恢复。".to_string())),
                conflicts: Vec::new(),
                expires_at,
            });
        }

        if let Some(reason) = protection_blocker {
            return Ok(ServiceRoutePreview {
                token: None,
                service,
                action: action_label,
                catalog_version: SERVICE_CATALOG_VERSION,
                before_summary,
                after_summary,
                path_preview,
                domains,
                excluded_note,
                overridden_rules: Vec::new(),
                reload_required: false,
                offline_save_only: false,
                direct_risk_warning,
                blocker_code: Some("protection_conflict".to_string()),
                blocker_message: Some(reason),
                conflicts: Vec::new(),
                expires_at,
            });
        }

        // Build candidate next store to validate compilation and conflicts offline (zero network!).
        let mut candidate_store = store.clone();
        candidate_store.revision = store.revision.saturating_add(1);
        match &resolved_action {
            PreviewResolvedAction::Inherit => {
                candidate_store.bindings.remove(&service);
            }
            PreviewResolvedAction::BlockService { reason } => {
                candidate_store.bindings.insert(
                    service,
                    ServiceBinding {
                        service,
                        target: ServiceBindingTarget::Blocked {
                            reason: reason.clone(),
                        },
                        approved_domains: domains.clone(),
                        catalog_version: SERVICE_CATALOG_VERSION,
                        revision: candidate_store.revision,
                        updated_at: Utc::now(),
                    },
                );
            }
            PreviewResolvedAction::BindNode { node, .. } => {
                candidate_store.bindings.insert(
                    service,
                    ServiceBinding {
                        service,
                        target: ServiceBindingTarget::FixedNode { node: node.clone() },
                        approved_domains: domains.clone(),
                        catalog_version: SERVICE_CATALOG_VERSION,
                        revision: candidate_store.revision,
                        updated_at: Utc::now(),
                    },
                );
            }
        }

        // Offline validation against active profile (or validate bindings standalone if no active profile yet).
        let active_pid_for_check = active_profile_id
            .clone()
            .or_else(|| profiles.first().map(|p| p.id.clone()));

        let validation = tokio::task::spawn_blocking(move || -> RouteResult<Vec<String>> {
            if let Some(pid) = active_pid_for_check
                && let Some(meta) = profiles.iter().find(|p| p.id == pid)
            {
                paths.validate_profile(&pid)?;
                let raw = std::fs::read_to_string(paths.profile_raw_path(&pid)).map_err(|e| {
                    RouteError::new(FailureStage::StorageIo, "无法读取活动订阅配置")
                        .with_detail(e.to_string())
                })?;
                let base = singbox_compiler::compile_profile(
                    &pid,
                    &raw,
                    meta.source_kind,
                    &overrides,
                    &settings,
                    None,
                    None,
                )?;
                let compiled = compile_with_service_routes(
                    &paths,
                    &profiles,
                    &overrides,
                    &settings,
                    &base,
                    &candidate_store,
                    "preview",
                )?;
                Ok(compiled.overridden_rules)
            } else {
                // Still verify node resolution and allow_lan even without an active profile.
                if !candidate_store.bindings.is_empty() && settings.allow_lan {
                    return Err(RouteError::new(
                        FailureStage::SchemaGuard,
                        "已开启局域网代理共享（allow_lan），P0 不允许启用服务固定出口。",
                    )
                    .with_code("unsupported_dependency"));
                }
                let _ = resolve_store_bindings(
                    &paths,
                    &profiles,
                    &overrides,
                    &candidate_store,
                    "preview",
                )?;
                Ok(Vec::new())
            }
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))?;

        match validation {
            Ok(overridden_rules) => {
                let token = format!("sr-prev-{}", uuid::Uuid::new_v4().simple());
                self.data.write().await.service_routing.store_preview(
                    token.clone(),
                    StagedPreview {
                        service,
                        action: resolved_action,
                        approved_domains: domains.clone(),
                        store_revision: store.revision,
                        config_revision,
                        active_profile_id,
                        routing_mode,
                        eval_route,
                        kernel_running,
                        created_at: Instant::now(),
                    },
                );
                Ok(ServiceRoutePreview {
                    token: Some(token),
                    service,
                    action: action_label,
                    catalog_version: SERVICE_CATALOG_VERSION,
                    before_summary,
                    after_summary,
                    path_preview,
                    domains,
                    excluded_note,
                    overridden_rules,
                    reload_required: kernel_running,
                    offline_save_only: !kernel_running,
                    direct_risk_warning,
                    blocker_code: None,
                    blocker_message: None,
                    conflicts: Vec::new(),
                    expires_at,
                })
            }
            Err(err) => {
                let code = err
                    .code
                    .clone()
                    .unwrap_or_else(|| "rule_conflict".to_string());
                Ok(ServiceRoutePreview {
                    token: None,
                    service,
                    action: action_label,
                    catalog_version: SERVICE_CATALOG_VERSION,
                    before_summary,
                    after_summary,
                    path_preview,
                    domains,
                    excluded_note,
                    overridden_rules: Vec::new(),
                    reload_required: kernel_running,
                    offline_save_only: !kernel_running,
                    direct_risk_warning,
                    blocker_code: Some(code),
                    blocker_message: Some(err.message.clone()),
                    conflicts: vec![err.message],
                    expires_at,
                })
            }
        }
    }

    pub async fn apply_service_route(
        &self,
        token: String,
        op_id: String,
        confirm_reload: bool,
    ) -> RouteResult<ServiceRouteApplyResult> {
        // Closing the renderer must not drop a pending switch between journal
        // creation and commit/compensation. The owned task keeps the writer lock.
        let app = self.clone();
        tokio::spawn(async move { app.commit_service_route(token, op_id, confirm_reload).await })
            .await
            .map_err(|_| {
                RouteError::new(FailureStage::KernelSpawn, "服务路由应用中断，请核对状态。")
            })?
    }

    async fn commit_service_route(
        &self,
        token: String,
        op_id: String,
        confirm_reload: bool,
    ) -> RouteResult<ServiceRouteApplyResult> {
        let op_id = op_id.trim().to_string();
        if op_id.is_empty() || op_id.len() > 128 {
            return Err(RouteError::new(FailureStage::SchemaGuard, "操作 ID 无效。")
                .with_code("stale_preview"));
        }

        let _op = self.op_lock.lock().await;

        // Validate token, protection/TUN state, recovery state, and snapshot freshness under op_lock.
        let (next_store, active_running_pid, paths, should_revoke_lease) = {
            let mut data = self.data.write().await;
            data.service_routing.prune_expired_previews();

            if data.service_routing.recovery_required
                || data.service_routing.store.pending.is_some()
            {
                data.service_routing.pending_previews.clear();
                return Err(RouteError::new(
                    FailureStage::SchemaGuard,
                    data.service_routing
                        .recovery_reason
                        .clone()
                        .unwrap_or_else(|| "服务路由需要恢复后才能应用新变更。".to_string()),
                )
                .with_code("recovery_required"));
            }

            if let Some(reason) = protection_conflict_for_service_route(&data) {
                data.service_routing.pending_previews.clear();
                return Err(RouteError::new(FailureStage::TunStart, reason)
                    .with_code("protection_conflict"));
            }

            if let Err(err) = check_stored_policy(&data.paths, &data.service_routing.store) {
                data.service_routing.pending_previews.clear();
                return Err(err);
            }

            // A retry must identify the same approval. Never replay a cached
            // snapshot across a policy revision or a change in protection.
            if let Some(prev) = data.service_routing.completed_ops.get(&op_id) {
                if prev.token != token || prev.revision != data.service_routing.store.revision {
                    return Err(RouteError::new(
                        FailureStage::SchemaGuard,
                        "操作对应的预览或服务策略已变更，请重新预览。",
                    )
                    .with_code("stale_preview"));
                }
                return Ok(ServiceRouteApplyResult {
                    stage: prev.stage.clone(),
                    reloaded: prev.reloaded,
                    status: build_status_from_data(&data, None),
                });
            }

            let staged = data
                .service_routing
                .pending_previews
                .remove(&token)
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::SchemaGuard,
                        "预览令牌已过期或无效，请重新预览。",
                    )
                    .with_code("stale_preview")
                })?;

            let kernel_running = data.snapshot.kernel_ready && data.active_kernel.is_some();
            if staged.store_revision != data.service_routing.store.revision
                || staged.config_revision != data.config_revision
                || staged.active_profile_id != data.state.active_profile_id
                || staged.routing_mode != data.snapshot.routing_mode
                || staged.eval_route != data.eval_route
                || staged.kernel_running != kernel_running
            {
                return Err(RouteError::new(
                    FailureStage::SchemaGuard,
                    "订阅、配置或运行状态已变化，请刷新预览后重新确认。",
                )
                .with_code("stale_preview"));
            }

            if kernel_running && !confirm_reload {
                // Put the preview back so the caller can confirm reload without losing selection.
                data.service_routing
                    .pending_previews
                    .insert(token.clone(), staged);
                return Err(RouteError::new(
                    FailureStage::SchemaGuard,
                    "应用服务路由需要重载内核，请确认后会短暂断开现有连接。",
                )
                .with_code("reload_required"));
            }

            let mut next_store = data.service_routing.store.clone();
            let next_rev = next_store.revision.saturating_add(1);
            next_store.revision = next_rev;
            next_store.pending = None;

            match &staged.action {
                PreviewResolvedAction::Inherit => {
                    next_store.bindings.remove(&staged.service);
                }
                PreviewResolvedAction::BlockService { reason } => {
                    next_store.bindings.insert(
                        staged.service,
                        ServiceBinding {
                            service: staged.service,
                            target: ServiceBindingTarget::Blocked {
                                reason: reason.clone(),
                            },
                            approved_domains: staged.approved_domains.clone(),
                            catalog_version: SERVICE_CATALOG_VERSION,
                            revision: next_rev,
                            updated_at: Utc::now(),
                        },
                    );
                }
                PreviewResolvedAction::BindNode { node, .. } => {
                    next_store.bindings.insert(
                        staged.service,
                        ServiceBinding {
                            service: staged.service,
                            target: ServiceBindingTarget::FixedNode { node: node.clone() },
                            approved_domains: staged.approved_domains.clone(),
                            catalog_version: SERVICE_CATALOG_VERSION,
                            revision: next_rev,
                            updated_at: Utc::now(),
                        },
                    );
                }
            }

            // No-op check: identical effective binding target does not trigger reload.
            let target_unchanged = data
                .service_routing
                .store
                .bindings
                .get(&staged.service)
                .map(|b| &b.target)
                == next_store.bindings.get(&staged.service).map(|b| &b.target);
            if target_unchanged {
                let status = build_status_from_data(&data, None);
                let result = ServiceRouteApplyResult {
                    stage: "unchanged".to_string(),
                    reloaded: false,
                    status,
                };
                data.service_routing
                    .record_completed_op(op_id, token, &result);
                return Ok(result);
            }

            let should_revoke_lease = data.exit.lease.is_some_and(|l| {
                singbox_compiler::service_routing::from_exit_service(l.service) == staged.service
            });
            let active_running_pid = data.active_kernel.as_ref().map(|k| k.profile_id.clone());
            (
                next_store,
                active_running_pid,
                data.paths.clone(),
                should_revoke_lease,
            )
        };

        // Re-verify offline compilation before touching disk or kernel.
        {
            let (profiles, overrides, settings, active_pid) = {
                let data = self.data.read().await;
                (
                    data.state.profiles.clone(),
                    data.state.overrides.clone(),
                    data.state.settings.clone(),
                    active_running_pid
                        .clone()
                        .or_else(|| data.state.active_profile_id.clone()),
                )
            };
            let paths_clone = paths.clone();
            let store_clone = next_store.clone();
            tokio::task::spawn_blocking(move || -> RouteResult<()> {
                if let Some(pid) = active_pid
                    && let Some(meta) = profiles.iter().find(|p| p.id == pid)
                {
                    paths_clone.validate_profile(&pid)?;
                    let raw = std::fs::read_to_string(paths_clone.profile_raw_path(&pid)).map_err(
                        |e| {
                            RouteError::new(FailureStage::StorageIo, "无法读取活动订阅配置")
                                .with_detail(e.to_string())
                        },
                    )?;
                    let base = singbox_compiler::compile_profile(
                        &pid,
                        &raw,
                        meta.source_kind,
                        &overrides,
                        &settings,
                        None,
                        None,
                    )?;
                    let _ = compile_with_service_routes(
                        &paths_clone,
                        &profiles,
                        &overrides,
                        &settings,
                        &base,
                        &store_clone,
                        "apply-check",
                    )?;
                } else {
                    if !store_clone.bindings.is_empty() && settings.allow_lan {
                        return Err(RouteError::new(
                            FailureStage::SchemaGuard,
                            "已开启局域网代理共享（allow_lan），P0 不允许启用服务固定出口。",
                        )
                        .with_code("unsupported_dependency"));
                    }
                    let _ = resolve_store_bindings(
                        &paths_clone,
                        &profiles,
                        &overrides,
                        &store_clone,
                        "apply-check",
                    )?;
                }
                Ok(())
            })
            .await
            .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;
        }

        {
            let data = self.data.read().await;
            if let Some(reason) = protection_conflict_for_service_route(&data) {
                return Err(RouteError::new(FailureStage::TunStart, reason)
                    .with_code("protection_conflict"));
            }
            if !stored_policy_matches(&data.paths, &data.service_routing.store)
                || data.active_kernel.as_ref().map(|k| &k.profile_id) != active_running_pid.as_ref()
            {
                return Err(RouteError::new(
                    FailureStage::KernelSpawn,
                    "服务策略或内核状态已变化，请重新预览。",
                )
                .with_code("stale_preview"));
            }
        }
        // Revoke conflicting Exit Protection allow lease first and verify.
        if should_revoke_lease {
            self.revoke_exit_locked().await?;
        }

        // Stopped kernel path: atomically save approved intent (`saved_pending_start`).
        let Some(running_pid) = active_running_pid else {
            let mut data = self.data.write().await;
            vault::save_json_atomic(&data.paths.service_routes_file, &next_store)?;
            data.service_routing.store = next_store;
            data.service_routing.clear_runtime_plan();
            self.invalidate_eval_route(&mut data);
            self.publish_locked(&mut data);
            let status = build_status_from_data(&data, None);
            let result = ServiceRouteApplyResult {
                stage: "saved_pending_start".to_string(),
                reloaded: false,
                status,
            };
            data.service_routing
                .record_completed_op(op_id, token, &result);
            return Ok(result);
        };

        // Running kernel path:
        // 1. Atomically persist pending journal alongside OLD approved bindings.
        let (old_store, previous_controller) = {
            let mut data = self.data.write().await;
            let old = data.service_routing.store.clone();
            let mut with_pending = old.clone();
            with_pending.pending = Some(PendingServiceRouteOp {
                op_id: op_id.clone(),
                from_revision: old.revision,
                to_revision: next_store.revision,
                phase: "switching".to_string(),
                target_profile_id: Some(running_pid.clone()),
                started_at: Utc::now(),
            });
            vault::save_json_atomic(&data.paths.service_routes_file, &with_pending)?;
            data.service_routing.store = with_pending;
            (
                old,
                data.active_kernel
                    .as_ref()
                    .map(|k| k.api_client.controller_id().to_owned()),
            )
        };

        // 2. Switch kernel with candidate `next_store` (base archive stays credential-free!).
        let switch_res = self
            .switch_with_service_store_locked(&running_pid, Some(&next_store))
            .await;

        match switch_res {
            Ok(_) => {
                // 3. New kernel is live & verified -> commit approved `next_store` and clear pending.
                let mut data = self.data.write().await;
                if let Err(io_err) =
                    vault::save_json_atomic(&data.paths.service_routes_file, &next_store)
                {
                    // New instance is running but disk commit failed -> enter recovery_required!
                    // Never falsely report as unapplied (T15, Section 6.1).
                    data.service_routing.recovery_required = true;
                    data.service_routing.recovery_reason = Some(format!(
                        "新内核已运行，但写入服务路由批准记录失败，请执行对账恢复：{}",
                        io_err.message
                    ));
                    self.publish_locked(&mut data);
                    return Err(io_err.with_code("recovery_required"));
                }
                data.service_routing.store = next_store;
                data.service_routing.direct_close_warning = None;
                self.invalidate_eval_route(&mut data);
                self.publish_locked(&mut data);
                let status = build_status_from_data(&data, None);
                let result = ServiceRouteApplyResult {
                    stage: "applied".to_string(),
                    reloaded: true,
                    status,
                };
                data.service_routing
                    .record_completed_op(op_id, token, &result);
                Ok(result)
            }
            Err(err) => {
                // Switch failed: if rollback succeeded or preflight rejected cleanly before detaching,
                // restore old approved store (clearing pending). Otherwise keep recovery_required!
                let mut data = self.data.write().await;
                let original_is_live = data.active_kernel.as_ref().is_some_and(|kernel| {
                    Some(kernel.api_client.controller_id()) == previous_controller.as_deref()
                });
                if (err.rolled_back || original_is_live)
                    && vault::save_json_atomic(&data.paths.service_routes_file, &old_store).is_ok()
                {
                    data.service_routing.store = old_store;
                } else {
                    data.service_routing.recovery_required = true;
                    data.service_routing.recovery_reason = Some(format!(
                        "服务路由切换或保存未完成，运行状态待核对：{}",
                        err.message
                    ));
                }
                self.publish_locked(&mut data);
                Err(err)
            }
        }
    }

    pub async fn verify_service_route(
        &self,
        service: ServiceRouteId,
    ) -> RouteResult<ServiceRouteVerification> {
        let (
            paths,
            profiles,
            overrides,
            settings,
            store,
            active_profile_id,
            routing_mode,
            status,
            client,
            plan,
            epoch,
        ) = {
            let data = self.data.read().await;
            let status = build_status_from_data(&data, Some(service));
            (
                data.paths.clone(),
                data.state.profiles.clone(),
                data.state.overrides.clone(),
                data.state.settings.clone(),
                data.service_routing.store.clone(),
                data.state.active_profile_id.clone(),
                data.snapshot.routing_mode,
                status,
                if matches!(data.snapshot.tun, TunState::Active { .. }) {
                    data.proxy_client().ok()
                } else {
                    data.active_kernel.as_ref().map(|k| k.api_client.clone())
                },
                data.service_routing.applied_plan.clone(),
                data.eval_route,
            )
        };

        let item_state = status
            .services
            .first()
            .map(|s| s.execution_state.clone())
            .unwrap_or_else(|| "inactive".to_string());

        let probe_hosts = service_probe_hosts(service);

        // A TUN can reuse a base tag even when the ordinary proxy compiler
        // would mint a private tag. Simulate the exact verified runtime bytes.
        let tun_plan = plan.as_ref().filter(|p| p.owner == AppliedPlanOwner::Tun);
        let tun_doc = if let Some(plan) = tun_plan {
            let stale = || {
                RouteError::new(
                    FailureStage::ApiProbe,
                    "当前 TUN 的配置、模式或服务出口无法核实，请在概览查看保护状态。",
                )
                .with_code("protection_conflict")
            };
            let client = client.as_ref().ok_or_else(stale)?;
            paths.validate_profile(&plan.profile_id)?;
            let path = paths.run_dir.join(format!("{}.tun.json", plan.profile_id));
            vault::reject_symlink(&path)?;
            let bytes = std::fs::read(&path).map_err(|_| stale())?;
            if plan.store_revision != store.revision
                || !stored_policy_matches(&paths, &store)
                || active_profile_id.as_ref() != Some(&plan.profile_id)
                || hex::encode(Sha256::digest(&bytes)) != plan.runtime_sha256
                || super::exit_protection::Plan::live_mode(client).await != Some(routing_mode)
                || !plan.verify_tun_tags(client).await
            {
                return Err(stale());
            }
            Some(serde_json::from_slice(&bytes).map_err(|_| stale())?)
        } else {
            None
        };
        let predictions = tokio::task::spawn_blocking(move || {
            let mut results = Vec::new();
            let compiled = tun_doc.or_else(|| {
                let pid = active_profile_id.as_ref()?;
                let meta = profiles.iter().find(|p| &p.id == pid)?;
                paths.validate_profile(pid).ok()?;
                let raw = std::fs::read_to_string(paths.profile_raw_path(pid)).ok()?;
                let base = singbox_compiler::compile_profile(
                    pid,
                    &raw,
                    meta.source_kind,
                    &overrides,
                    &settings,
                    None,
                    None,
                )
                .ok()?;
                compile_with_service_routes(
                    &paths, &profiles, &overrides, &settings, &base, &store, "verify",
                )
                .ok()
                .map(|c| c.output.compiled_json)
            });
            let predict = compiled.as_ref().map(singbox_compiler::rule_lab::predictor);
            for &host in probe_hosts {
                if let Some(ref predict) = predict {
                    let input = RuleLabInput {
                        target: host.to_string(),
                        port: Some(443),
                        network: "tcp".to_string(),
                        process_name: None,
                    };
                    let r = predict(&input, RoutingMode::Rule);
                    let g = predict(&input, RoutingMode::Global);
                    let d = predict(&input, RoutingMode::Direct);
                    results.push((
                        host.to_string(),
                        r.final_outbound,
                        g.final_outbound,
                        d.final_outbound,
                    ));
                } else {
                    results.push((
                        host.to_string(),
                        "unknown".to_string(),
                        "unknown".to_string(),
                        "unknown".to_string(),
                    ));
                }
            }
            results
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::ApiProbe, e.to_string()))?;

        let live_conns = if let Some(client) = client {
            tokio::time::timeout(Duration::from_secs(2), client.get_connections())
                .await
                .ok()
                .and_then(Result::ok)
                .map(|c| c.connections)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let data = self.data.read().await;
        if data.eval_route != epoch
            || data.service_routing.store.revision != status.store_revision
            || data.snapshot.routing_mode != routing_mode
            || (tun_plan.is_some() && !data.tun_service_plan_active())
        {
            return Err(
                RouteError::new(FailureStage::ApiProbe, "线路已变化，请重新检测。")
                    .with_code("stale_preview"),
            );
        }
        drop(data);
        let expected_tag = plan
            .as_ref()
            .and_then(|p| p.service_outbound_tags.get(&service))
            .map(String::as_str);
        let mut hosts = Vec::new();
        for (host, pred_r, pred_g, pred_d) in predictions {
            let matching: Vec<_> = live_conns
                .iter()
                .filter(|c| {
                    is_external_app(c) && c.host.trim_end_matches('.').eq_ignore_ascii_case(&host)
                })
                .collect();
            let mut chains = Vec::new();
            for c in &matching {
                for ch in &c.chains {
                    if !chains.contains(ch) {
                        chains.push(ch.clone());
                    }
                }
            }
            let host_status = if matching.is_empty() {
                "no_app_connection".to_string()
            } else if expected_tag
                .is_some_and(|t| matching.iter().all(|c| c.chains.iter().any(|ch| ch == t)))
            {
                "observed_on_bound_exit".to_string()
            } else if expected_tag.is_some() {
                "observed_other_path".to_string()
            } else {
                "observed".to_string()
            };
            hosts.push(ServiceRouteHostEvidence {
                host,
                predicted_rule_outbound: pred_r,
                predicted_global_outbound: pred_g,
                predicted_direct_outbound: pred_d,
                observed_app_connections: matching.len(),
                observed_chains: chains,
                status: host_status,
            });
        }

        let note = if hosts.iter().all(|h| h.observed_app_connections == 0) {
            "尚未观察到应用流量，请确认客户端使用了代理。线路推演不代替真实应用连接证据。"
                .to_string()
        } else {
            "已汇总当前受管内核中与目录主机匹配的应用连接（只读观测，不会自动修改策略）。"
                .to_string()
        };

        Ok(ServiceRouteVerification {
            service,
            catalog_version: SERVICE_CATALOG_VERSION,
            store_revision: status.store_revision,
            routing_mode,
            execution_state: item_state,
            hosts,
            note,
        })
    }

    pub async fn recover_service_route(
        &self,
        action: ServiceRouteRecoveryAction,
        expected_revision: u64,
    ) -> RouteResult<ServiceRoutesStatus> {
        let _op = self.op_lock.lock().await;
        let mut data = self.data.write().await;

        if let Some(reason) = protection_conflict_for_service_route(&data) {
            return Err(
                RouteError::new(FailureStage::TunStart, reason).with_code("protection_conflict")
            );
        }
        if data.active_kernel.is_some() || !data.service_routing.recovery_required {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "只有内核已停止且存在待恢复记录时才能恢复。",
            )
            .with_code("recovery_required"));
        }
        if action != ServiceRouteRecoveryAction::ClearCorrupted
            && data.service_routing.store.pending.is_none()
        {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "没有可核实的上次批准记录，无法自动恢复。",
            )
            .with_code("recovery_required"));
        }
        if data.service_routing.store.revision != expected_revision {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "服务路由版本已变化，请刷新后再执行恢复。",
            )
            .with_code("stale_preview"));
        }

        match action {
            ServiceRouteRecoveryAction::Reconcile => {
                // Reconcile pending op: if schema is valid, clear pending marker without silently
                // applying unconfirmed changes.
                if let Err(reason) = validate_store_integrity(&data.service_routing.store) {
                    return Err(RouteError::new(
                        FailureStage::SchemaGuard,
                        format!("策略文件结构损坏无法自动对账：{reason}"),
                    )
                    .with_code("recovery_required"));
                }
                let mut clean = data.service_routing.store.clone();
                clean.pending = None;
                clean.revision = clean.revision.saturating_add(1);
                vault::save_json_atomic(&data.paths.service_routes_file, &clean)?;
                data.service_routing.store = clean;
                data.service_routing.recovery_required = false;
                data.service_routing.recovery_reason = None;
            }
            ServiceRouteRecoveryAction::BlockAffected => {
                // Fail-closed offline repair: convert any broken/unresolvable FixedNode bindings
                // into explicit Blocked bindings preserving approved domains, removing broken refs.
                let mut next = data.service_routing.store.clone();
                next.pending = None;
                next.revision = next.revision.saturating_add(1);
                let paths = data.paths.clone();
                let profiles = data.state.profiles.clone();
                let overrides = data.state.overrides.clone();
                for (&svc, binding) in &mut next.bindings {
                    if let ServiceBindingTarget::FixedNode { node } = &binding.target {
                        let ok = profiles
                            .iter()
                            .find(|p| p.id == node.profile_id)
                            .and_then(|meta| {
                                paths.validate_profile(&meta.id).ok()?;
                                let raw = std::fs::read_to_string(paths.profile_raw_path(&meta.id))
                                    .ok()?;
                                resolve_node_from_source(
                                    &meta.id,
                                    &raw,
                                    meta.source_kind,
                                    &overrides,
                                    node,
                                    true,
                                )
                                .ok()
                            })
                            .is_some();
                        if !ok {
                            binding.target = ServiceBindingTarget::Blocked {
                                reason: Some(
                                    "恢复模式：原节点不可核验，已切换为阻止状态".to_string(),
                                ),
                            };
                            binding.revision = next.revision;
                            binding.updated_at = Utc::now();
                            let _ = svc;
                        }
                    }
                }
                validate_store_integrity(&next).map_err(|reason| {
                    RouteError::new(FailureStage::SchemaGuard, reason)
                        .with_code("recovery_required")
                })?;
                vault::save_json_atomic(&data.paths.service_routes_file, &next)?;
                data.service_routing.store = next;
                data.service_routing.recovery_required = false;
                data.service_routing.recovery_reason = None;
            }
            ServiceRouteRecoveryAction::ClearCorrupted => {
                // Explicit operator-confirmed reset when the store file itself is unparseable.
                if data.service_routing.store.pending.is_some() {
                    return Err(RouteError::new(
                        FailureStage::SchemaGuard,
                        "请先核对未完成的变更，不能直接清空服务路由。",
                    )
                    .with_code("recovery_required"));
                }
                let fresh = ServiceRouteStore {
                    schema_version: SERVICE_ROUTE_SCHEMA_VERSION,
                    revision: data.service_routing.store.revision.saturating_add(1),
                    bindings: BTreeMap::new(),
                    pending: None,
                };
                vault::save_json_atomic(&data.paths.service_routes_file, &fresh)?;
                data.service_routing.store = fresh;
                data.service_routing.recovery_required = false;
                data.service_routing.recovery_reason = None;
                data.service_routing.clear_runtime_plan();
            }
        }

        self.invalidate_eval_route(&mut data);
        self.publish_locked(&mut data);
        Ok(build_status_from_data(&data, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::{OverrideKind, OverrideScope};
    use serde_json::json;

    const BORROWED_SECRET: &str = "SENTINEL-BORROWED-SECRET-9988";

    fn fixture_a() -> String {
        json!({
            "outbounds": [
                {"type": "selector", "tag": "Proxy", "outbounds": ["A1", "A2"]},
                {"type": "http", "tag": "A1", "server": "198.51.100.11", "server_port": 8080},
                {"type": "http", "tag": "A2", "server": "198.51.100.12", "server_port": 8080},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {"final": "Proxy", "rules": []}
        })
        .to_string()
    }

    fn fixture_b() -> String {
        json!({
            "outbounds": [
                {"type": "selector", "tag": "ProxyB", "outbounds": ["B1", "A1"]},
                {
                    "type": "socks",
                    "tag": "B1",
                    "server": "203.0.113.21",
                    "server_port": 1080,
                    "username": "fixture-u",
                    "password": BORROWED_SECRET
                },
                {
                    "type": "socks",
                    "tag": "A1",
                    "server": "203.0.113.22",
                    "server_port": 1080
                },
                {"type": "direct", "tag": "direct"}
            ],
            "route": {"final": "ProxyB", "rules": []}
        })
        .to_string()
    }

    async fn setup_ab() -> (
        tempfile::TempDir,
        vault::VaultPaths,
        Orchestrator,
        String,
        String,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();
        orch.data.write().await.service_routing.kill_switch_override = Some(false);
        let prof_a = orch
            .import_profile_text("Sub-A".into(), fixture_a(), None)
            .await
            .unwrap();
        let prof_b = orch
            .import_profile_text("Sub-B".into(), fixture_b(), None)
            .await
            .unwrap();
        (dir, paths, orch, prof_a.id, prof_b.id)
    }

    async fn bind_claude_to_b1(orch: &Orchestrator, prof_b_id: &str) -> ServiceRouteApplyResult {
        let cands = orch
            .service_route_candidates(
                ServiceRouteId::Claude,
                Some(prof_b_id.to_string()),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let b1 = cands.items.iter().find(|c| c.tag == "B1").unwrap();
        assert!(b1.selectable);
        let preview = orch
            .preview_service_route(
                ServiceRouteId::Claude,
                ServiceRouteAction::BindNode {
                    ref_id: b1.ref_id.clone(),
                },
            )
            .await
            .unwrap();
        assert!(preview.blocker_code.is_none());
        let token = preview.token.unwrap();
        orch.apply_service_route(token, "op-bind-claude".into(), false)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn bidirectional_tun_and_kill_switch_rejection_has_zero_side_effects() {
        let (_dir, paths, orch, _prof_a, prof_b) = setup_ab().await;

        // Grab a valid preview token before activating TUN/Kill Switch.
        let cands = orch
            .service_route_candidates(
                ServiceRouteId::Claude,
                Some(prof_b.clone()),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let ref_id = cands
            .items
            .iter()
            .find(|c| c.tag == "B1")
            .unwrap()
            .ref_id
            .clone();
        let pre_token = orch
            .preview_service_route(
                ServiceRouteId::Claude,
                ServiceRouteAction::BindNode {
                    ref_id: ref_id.clone(),
                },
            )
            .await
            .unwrap()
            .token
            .unwrap();

        // Direction 1a: TUN active -> preview blocked, apply rejected with protection_conflict, zero writes.
        orch.data.write().await.snapshot.tun = TunState::Active {
            interface_name: "utun99".into(),
            stack: "mixed".into(),
            provider: "test".into(),
            pid: Some(4242),
            mixed_port: Some(7890),
            profile_id: Some(_prof_a.clone()),
        };
        let blocked_prev = orch
            .preview_service_route(
                ServiceRouteId::Claude,
                ServiceRouteAction::BindNode {
                    ref_id: ref_id.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            blocked_prev.blocker_code.as_deref(),
            Some("protection_conflict")
        );
        assert!(blocked_prev.token.is_none());
        let apply_err = orch
            .apply_service_route(pre_token.clone(), "op-tun-block".into(), false)
            .await
            .unwrap_err();
        assert_eq!(apply_err.code.as_deref(), Some("protection_conflict"));
        assert!(!paths.service_routes_file.exists());

        // Direction 1b: Kill Switch active -> preview blocked, apply rejected with protection_conflict, zero writes.
        {
            let mut data = orch.data.write().await;
            data.snapshot.tun = TunState::Disabled;
            data.service_routing.kill_switch_override = Some(true);
        }
        let ks_prev = orch
            .preview_service_route(
                ServiceRouteId::Claude,
                ServiceRouteAction::BindNode {
                    ref_id: ref_id.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(ks_prev.blocker_code.as_deref(), Some("protection_conflict"));
        assert!(ks_prev.token.is_none());
        let ks_err = orch
            .apply_service_route(pre_token, "op-ks-block".into(), false)
            .await
            .unwrap_err();
        assert_eq!(ks_err.code.as_deref(), Some("protection_conflict"));
        assert!(!paths.service_routes_file.exists());

        // Clear Kill Switch and bind Claude to B1.
        orch.data.write().await.service_routing.kill_switch_override = Some(false);
        let applied = bind_claude_to_b1(&orch, &prof_b).await;
        assert_eq!(applied.stage, "saved_pending_start");
        assert_eq!(applied.status.active_binding_count, 1);

        // Direction 2: Service binding active -> Kill Switch guard (`ensure_tun_or_protection_compatible`)
        // MUST still reject with `protection_conflict`, and `ensure_tun_launch_compatible` MUST reject
        // Kill Switch / residual TUN BEFORE touching TUN/PF or mutating bindings!
        let prot_err = ensure_tun_or_protection_compatible(&*orch.data.read().await).unwrap_err();
        assert_eq!(prot_err.code.as_deref(), Some("protection_conflict"));
        {
            let mut data = orch.data.write().await;
            data.service_routing.kill_switch_override = Some(true);
        }
        let tun_err = orch
            .enable_tun_with(None, |_, _, _| {
                panic!("TUN launch must never run when Kill Switch is active")
            })
            .await
            .unwrap_err();
        assert_eq!(tun_err.code.as_deref(), Some("protection_conflict"));
        orch.data.write().await.service_routing.kill_switch_override = Some(false);
        // Verify binding is completely intact (no side effects).
        let status = orch.service_routes_status(None).await.unwrap();
        assert_eq!(status.active_binding_count, 1);
    }

    #[tokio::test]
    async fn source_edits_preserve_externally_restored_blocks_even_at_same_revision() {
        let (_dir, paths, orch, _prof_a, prof_b) = setup_ab().await;
        bind_claude_to_b1(&orch, &prof_b).await;
        let previous = read_store(&paths).unwrap();
        let before = orch.profile_source(&prof_b).await.unwrap();
        let other = Orchestrator::open_with_paths(paths.clone()).unwrap();
        other
            .data
            .write()
            .await
            .service_routing
            .kill_switch_override = Some(false);
        let preview = other
            .preview_service_route(
                ServiceRouteId::Gemini,
                ServiceRouteAction::BlockService { reason: None },
            )
            .await
            .unwrap();
        other
            .apply_service_route(preview.token.unwrap(), "external".into(), false)
            .await
            .unwrap();
        drop(other);
        let mut restored = read_store(&paths).unwrap();
        assert_eq!(restored.bindings.len(), 2);
        for revision in [restored.revision, previous.revision] {
            restored.revision = revision;
            for binding in restored.bindings.values_mut() {
                binding.revision = revision;
            }
            validate_store_integrity(&restored).unwrap();
            vault::save_json_atomic(&paths.service_routes_file, &restored).unwrap();
            let err = orch
                .save_profile_raw(
                    &prof_b,
                    fixture_b().replace("203.0.113.22", "203.0.113.23"),
                    &before.version,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code.as_deref(), Some("stale_preview"));
            assert_eq!(read_store(&paths).unwrap(), restored);
            assert_eq!(orch.get_profile_raw(&prof_b).await.unwrap(), before.raw);
        }
    }

    #[tokio::test]
    async fn interrupted_source_update_only_undoes_its_own_policy() {
        let (_dir, paths, orch, _prof_a, prof_b) = setup_ab().await;
        bind_claude_to_b1(&orch, &prof_b).await;
        let prior = read_store(&paths).unwrap();
        let raw = fixture_b();
        let updated = raw.replace("\"B1\"", "\"B1-new\"");
        for external in [false, true] {
            vault::begin_refresh(&paths, &prof_b, None).unwrap();
            vault::write_bytes_atomic(&paths.profile_raw_path(&prof_b), updated.as_bytes())
                .unwrap();
            let mut data = orch.data.write().await;
            commit_safe_source_update_locked(
                &mut data,
                &prof_b,
                &updated,
                &BTreeMap::from([(ServiceRouteId::Claude, "B1-new".into())]),
            )
            .unwrap();
            assert_ne!(read_store(&paths).unwrap(), prior);
            data.service_routing.store = prior.clone();
            drop(data);
            let mut expected = prior.clone();
            if external {
                expected.revision += 1;
                expected
                    .bindings
                    .get_mut(&ServiceRouteId::Claude)
                    .unwrap()
                    .target = ServiceBindingTarget::Blocked { reason: None };
                vault::save_json_atomic(&paths.service_routes_file, &expected).unwrap();
            }
            vault::recover_refresh(&paths).unwrap();
            assert_eq!(read_store(&paths).unwrap(), expected);
            assert_eq!(orch.get_profile_raw(&prof_b).await.unwrap(), raw);
        }
        // Drift before the final write must also survive compensation.
        vault::save_json_atomic(&paths.service_routes_file, &prior).unwrap();
        vault::begin_refresh(&paths, &prof_b, None).unwrap();
        let mut external = prior.clone();
        external
            .bindings
            .get_mut(&ServiceRouteId::Claude)
            .unwrap()
            .target = ServiceBindingTarget::Blocked { reason: None };
        vault::save_json_atomic(&paths.service_routes_file, &external).unwrap();
        let mut data = orch.data.write().await;
        let err = commit_safe_source_update_locked(&mut data, &prof_b, &updated, &BTreeMap::new())
            .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("stale_preview"));
        vault::recover_refresh(&paths).unwrap();
        assert_eq!(read_store(&paths).unwrap(), external);
    }

    #[tokio::test]
    async fn referenced_inactive_subscription_mutations_and_deletes_are_guarded() {
        let (_dir, paths, orch, _prof_a, prof_b) = setup_ab().await;
        bind_claude_to_b1(&orch, &prof_b).await;

        // 1. Deleting referenced inactive profile B is rejected.
        let del_err = orch.delete_profile(&prof_b).await.unwrap_err();
        assert_eq!(del_err.code.as_deref(), Some("identity_changed"));
        assert!(paths.profile_raw_path(&prof_b).exists());

        // 2. Editing B's raw source to rotate password or change server IP is rejected.
        let version = orch.profile_source(&prof_b).await.unwrap().version;
        let pw_changed = fixture_b().replace(BORROWED_SECRET, "rotated-secret");
        let pw_err = orch
            .save_profile_raw(&prof_b, pw_changed, &version)
            .await
            .unwrap_err();
        assert_eq!(pw_err.code.as_deref(), Some("identity_changed"));
        assert!(
            std::fs::read_to_string(paths.profile_raw_path(&prof_b))
                .unwrap()
                .contains(BORROWED_SECRET)
        );

        let ip_changed = fixture_b().replace("203.0.113.21", "203.0.113.99");
        let ip_err = orch
            .save_profile_raw(&prof_b, ip_changed, &version)
            .await
            .unwrap_err();
        assert_eq!(ip_err.code.as_deref(), Some("identity_changed"));

        // 3. Unique rename with identical identity + identical secret is allowed and updates tag_hint.
        let renamed = fixture_b().replace("\"B1\"", "\"B1-JP\"");
        orch.save_profile_raw(&prof_b, renamed, &version)
            .await
            .unwrap();
        let status = orch
            .service_routes_status(Some(ServiceRouteId::Claude))
            .await
            .unwrap();
        assert_eq!(status.services[0].node_label.as_deref(), Some("B1-JP"));

        // 4. Enabling a JS override on B or globally is rejected.
        let js_err = orch
            .save_override(OverrideLayer {
                id: "ov-js".into(),
                name: "bad-js".into(),
                scope: OverrideScope::Global,
                profile_id: None,
                kind: OverrideKind::JsScript,
                enabled: true,
                order: 1,
                content: "function main(c) { return c; }".into(),
                remote_url: None,
                updated_at: Utc::now(),
            })
            .await
            .unwrap_err();
        assert_eq!(js_err.code.as_deref(), Some("unsupported_dependency"));

        // 5. Enabling allow_lan while a service binding is active is rejected.
        let mut settings = orch.get_settings().await;
        settings.allow_lan = true;
        let lan_err = orch.update_settings(settings).await.unwrap_err();
        assert_eq!(lan_err.code.as_deref(), Some("unsupported_dependency"));
    }

    #[tokio::test]
    async fn borrowed_credentials_never_enter_archives_lkg_preview_or_diagnostics() {
        let (_dir, paths, orch, prof_a, prof_b) = setup_ab().await;
        bind_claude_to_b1(&orch, &prof_b).await;

        let cands = orch
            .service_route_candidates(
                ServiceRouteId::Claude,
                Some(prof_b.clone()),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(
            !serde_json::to_string(&cands)
                .unwrap()
                .contains(BORROWED_SECRET)
        );

        let store_disk = std::fs::read_to_string(&paths.service_routes_file).unwrap();
        assert!(!store_disk.contains(BORROWED_SECRET));
        assert!(!store_disk.contains("fixture-u"));

        let preview_a = orch.preview_compile(&prof_a).await.unwrap();
        assert!(!preview_a.compiled_pretty.contains(BORROWED_SECRET));

        let compiled_a = std::fs::read_to_string(paths.profile_compiled_path(&prof_a)).unwrap();
        assert!(!compiled_a.contains(BORROWED_SECRET));

        let redacted_preview = sync_backup::redact_config_json(&preview_a.compiled_json);
        assert!(!redacted_preview.to_string().contains(BORROWED_SECRET));
    }

    #[tokio::test]
    async fn corrupted_store_and_pending_op_fail_closed_and_support_recovery() {
        let (_dir, paths, orch, prof_a, prof_b) = setup_ab().await;
        bind_claude_to_b1(&orch, &prof_b).await;

        // 1. Corrupt store file on disk -> reopen MUST enter recovery_required, NOT silently clear.
        std::fs::write(&paths.service_routes_file, "{ corrupted json").unwrap();
        let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
        reopened
            .data
            .write()
            .await
            .service_routing
            .kill_switch_override = Some(false);
        let st = reopened.service_routes_status(None).await.unwrap();
        assert!(st.recovery_required);
        let start_err = reopened.start_or_reload_profile(&prof_a).await.unwrap_err();
        assert_eq!(start_err.code.as_deref(), Some("recovery_required"));

        // ClearCorrupted recovers cleanly.
        let cleared = reopened
            .recover_service_route(
                ServiceRouteRecoveryAction::ClearCorrupted,
                st.store_revision,
            )
            .await
            .unwrap();
        assert!(!cleared.recovery_required);
        assert_eq!(cleared.active_binding_count, 0);

        // 2. Unfinished pending op -> reopen enters recovery_required -> BlockAffected converts
        //    broken binding into explicit Blocked (preserving domains, no silent inherit).
        bind_claude_to_b1(&reopened, &prof_b).await;
        // Simulate B's raw file changing out-of-band + unfinished pending op.
        std::fs::write(
            paths.profile_raw_path(&prof_b),
            fixture_b().replace(BORROWED_SECRET, "external-change"),
        )
        .unwrap();
        let mut raw_store: ServiceRouteStore =
            vault::load_json_or_default(&paths.service_routes_file).unwrap();
        raw_store.pending = Some(PendingServiceRouteOp {
            op_id: "crashed-op".into(),
            from_revision: 0,
            to_revision: 1,
            phase: "switching".into(),
            target_profile_id: Some(prof_a.clone()),
            started_at: Utc::now(),
        });
        vault::save_json_atomic(&paths.service_routes_file, &raw_store).unwrap();

        let crashed = Orchestrator::open_with_paths(paths.clone()).unwrap();
        crashed
            .data
            .write()
            .await
            .service_routing
            .kill_switch_override = Some(false);
        let st2 = crashed.service_routes_status(None).await.unwrap();
        assert!(st2.recovery_required);
        let recovered = crashed
            .recover_service_route(
                ServiceRouteRecoveryAction::BlockAffected,
                st2.store_revision,
            )
            .await
            .unwrap();
        assert!(!recovered.recovery_required);
        let claude = recovered
            .services
            .iter()
            .find(|s| s.service == ServiceRouteId::Claude)
            .unwrap();
        assert_eq!(claude.intent_kind, "blocked");
        assert!(!claude.domains.is_empty());
    }

    #[tokio::test]
    async fn direct_mode_rejects_bound_service_and_rollback_refuses_drifted_source() {
        let (_dir, paths, orch, prof_a, prof_b) = setup_ab().await;
        bind_claude_to_b1(&orch, &prof_b).await;

        // Verify Rule / Global / Direct predictions: bound Claude rejects in Direct, unbound OpenAI follows direct.
        let claude_v = orch
            .verify_service_route(ServiceRouteId::Claude)
            .await
            .unwrap();
        let claude_api = claude_v
            .hosts
            .iter()
            .find(|h| h.host == "api.anthropic.com")
            .unwrap();
        assert!(
            claude_api
                .predicted_rule_outbound
                .starts_with("__nr_svc_claude_")
        );
        assert!(
            claude_api
                .predicted_global_outbound
                .starts_with("__nr_svc_claude_")
        );
        assert_eq!(claude_api.predicted_direct_outbound, "action:reject");

        let openai_v = orch
            .verify_service_route(ServiceRouteId::Openai)
            .await
            .unwrap();
        let openai_api = openai_v
            .hosts
            .iter()
            .find(|h| h.host == "api.openai.com")
            .unwrap();
        assert_eq!(openai_api.predicted_direct_outbound, "direct");

        // Switch to Direct mode offline -> status preserves binding without downgrading.
        orch.set_routing_mode(RoutingMode::Direct).await.unwrap();
        let status = orch.service_routes_status(None).await.unwrap();
        assert_eq!(status.routing_mode, RoutingMode::Direct);
        assert_eq!(status.active_binding_count, 1);

        // Save valid base LKG for A, then drift B's raw file on disk -> rollback_process MUST fail closed!
        let base_doc = orch.preview_compile(&prof_a).await.unwrap().compiled_json;
        let mut lkg_doc = base_doc.clone();
        lkg_doc["experimental"] = json!({"clash_api": {"external_controller": "127.0.0.1:9090"}});
        lkg_doc["inbounds"] = json!([{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}]);
        let lkg_bytes = serde_json::to_vec_pretty(&lkg_doc).unwrap();
        vault::write_bytes_atomic(&paths.profile_lkg_path(&prof_a), &lkg_bytes).unwrap();
        let lkg_hash = hex::encode(Sha256::digest(&lkg_bytes));
        orch.data
            .write()
            .await
            .edit_profile(&prof_a, |p| p.last_known_good_hash = Some(lkg_hash))
            .unwrap();

        // Drift B on disk (simulating revoked/modified source).
        std::fs::write(
            paths.profile_raw_path(&prof_b),
            fixture_b().replace("203.0.113.21", "203.0.113.88"),
        )
        .unwrap();

        let rb_err = orch
            .rollback_process(
                &paths,
                &prof_a,
                paths.root.join("nonexistent-sing-box"),
                singbox_manager::allocate_loopback_port().unwrap(),
                RoutingMode::Rule,
            )
            .await;
        assert!(rb_err.is_err());
        let err = rb_err.err().unwrap();
        assert_eq!(err.stage, FailureStage::Rollback);
        assert!(err.message.contains("服务路由授权校验"), "{err:?}");
        assert!(!paths.profile_runtime_path(&prof_a).exists());
    }
}
