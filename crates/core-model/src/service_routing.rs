use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::state::RoutingMode;

pub const SERVICE_CATALOG_VERSION: u32 = 1;
pub const SERVICE_ROUTE_SCHEMA_VERSION: u32 = 1;
pub const NODE_IDENTITY_VERSION: u32 = 1;

/// Built-in P0 services supported by Service Routing.
/// Matches `singbox_compiler::exit_protection::Service` serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceRouteId {
    Openai,
    Claude,
    Gemini,
    Antigravity,
}

impl ServiceRouteId {
    pub const ALL: [Self; 4] = [Self::Claude, Self::Openai, Self::Gemini, Self::Antigravity];

    pub fn slug(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::Claude => "claude",
            Self::Gemini => "gemini",
            Self::Antigravity => "antigravity",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Openai => "OpenAI",
            Self::Claude => "Claude",
            Self::Gemini => "Gemini",
            Self::Antigravity => "Antigravity",
        }
    }

    pub fn excluded_login_note(self) -> Option<&'static str> {
        match self {
            Self::Gemini | Self::Antigravity => {
                Some("不含共享登录域 oauth2.googleapis.com，登录沿用原分流")
            }
            Self::Claude | Self::Openai => None,
        }
    }
}

/// Reference to a deterministic single proxy node in a local subscription profile.
/// Secrets are never persisted here; `identity_digest` hashes only normalized
/// non-secret routing/transport/TLS parameters, while `source_content_sha256`
/// binds the approval to the verified local source revision for in-memory secret comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRef {
    pub profile_id: String,
    pub tag_hint: String,
    pub identity_version: u32,
    pub identity_digest: String,
    pub source_content_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceBindingTarget {
    FixedNode { node: NodeRef },
    Blocked { reason: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceBinding {
    pub service: ServiceRouteId,
    pub target: ServiceBindingTarget,
    pub approved_domains: Vec<String>,
    pub catalog_version: u32,
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
}

/// Single in-flight operation journal entry. Never stores credentials, raw node
/// parameters, subscription URLs, or controller secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingServiceRouteOp {
    pub op_id: String,
    pub from_revision: u64,
    pub to_revision: u64,
    pub phase: String,
    pub target_profile_id: Option<String>,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRouteStore {
    pub schema_version: u32,
    pub revision: u64,
    #[serde(default)]
    pub bindings: BTreeMap<ServiceRouteId, ServiceBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<PendingServiceRouteOp>,
}

impl Default for ServiceRouteStore {
    fn default() -> Self {
        Self {
            schema_version: SERVICE_ROUTE_SCHEMA_VERSION,
            revision: 0,
            bindings: BTreeMap::new(),
            pending: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRouteCandidate {
    pub ref_id: String,
    pub profile_id: String,
    pub profile_name: String,
    pub is_active_profile: bool,
    pub tag: String,
    pub protocol: String,
    pub server_display: String,
    pub selectable: bool,
    pub unavailable_reason: Option<String>,
    pub requires_certificate_probe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRouteCandidatesPage {
    pub catalog_version: u32,
    pub catalog_revision: String,
    pub total: usize,
    pub next_cursor: Option<usize>,
    pub items: Vec<ServiceRouteCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceRouteAction {
    BindNode { ref_id: String },
    BlockService { reason: Option<String> },
    Inherit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRoutePreview {
    pub token: Option<String>,
    pub service: ServiceRouteId,
    pub action: String,
    pub catalog_version: u32,
    pub before_summary: String,
    pub after_summary: String,
    pub path_preview: String,
    pub domains: Vec<String>,
    pub excluded_note: Option<String>,
    pub overridden_rules: Vec<String>,
    pub reload_required: bool,
    pub offline_save_only: bool,
    pub direct_risk_warning: Option<String>,
    pub blocker_code: Option<String>,
    pub blocker_message: Option<String>,
    pub conflicts: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRouteItemStatus {
    pub service: ServiceRouteId,
    pub domains: Vec<String>,
    pub excluded_note: Option<String>,
    pub intent_kind: String,
    pub node_label: Option<String>,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub binding_revision: Option<u64>,
    pub execution_state: String,
    pub issue_code: Option<String>,
    pub issue_message: Option<String>,
    pub observed_connections: usize,
    pub last_observed_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRoutesStatus {
    pub catalog_version: u32,
    pub store_revision: u64,
    pub routing_mode: RoutingMode,
    pub active_profile_id: Option<String>,
    pub kernel_running: bool,
    pub tun_active: bool,
    pub kill_switch_active: bool,
    pub protection_blocked: bool,
    pub protection_reason: Option<String>,
    pub recovery_required: bool,
    pub pending_recovery: bool,
    pub recovery_reason: Option<String>,
    pub active_binding_count: usize,
    pub paused_in_direct_count: usize,
    pub services: Vec<ServiceRouteItemStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRouteApplyResult {
    pub stage: String,
    pub reloaded: bool,
    pub status: ServiceRoutesStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRouteHostEvidence {
    pub host: String,
    pub predicted_rule_outbound: String,
    pub predicted_global_outbound: String,
    pub predicted_direct_outbound: String,
    pub observed_app_connections: usize,
    pub observed_chains: Vec<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRouteVerification {
    pub service: ServiceRouteId,
    pub catalog_version: u32,
    pub store_revision: u64,
    pub routing_mode: RoutingMode,
    pub execution_state: String,
    pub hosts: Vec<ServiceRouteHostEvidence>,
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRouteRecoveryAction {
    Reconcile,
    BlockAffected,
    ClearCorrupted,
}
