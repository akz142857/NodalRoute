use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    SingBoxJson,
    ClashYaml,
    UriList,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubscriptionUserInfo {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub expire_timestamp: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    pub source_kind: SourceKind,
    /// Masked or reference label; raw secret URLs are stored in Keychain/private vault.
    pub has_remote_url: bool,
    pub remote_url_display: Option<String>,
    pub update_interval_secs: Option<u64>,
    pub subscription_userinfo: Option<SubscriptionUserInfo>,
    pub last_updated_at: Option<DateTime<Utc>>,
    pub last_compiled_hash: Option<String>,
    pub last_known_good_hash: Option<String>,
    pub proxy_count: usize,
    pub rule_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideScope {
    Global,
    Profile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideKind {
    YamlPatch,
    JsonPatch,
    JsScript,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverrideLayer {
    pub id: String,
    pub name: String,
    pub scope: OverrideScope,
    pub profile_id: Option<String>,
    pub kind: OverrideKind,
    pub enabled: bool,
    pub order: i32,
    pub content: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origin", rename_all = "snake_case")]
pub enum ProvenanceOrigin {
    RawProfile { profile_id: String },
    TranslatedFromClash { profile_id: String },
    GlobalOverride { layer_id: String, name: String },
    ProfileOverride { layer_id: String, name: String },
    RuntimeInjected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleProvenance {
    pub index: usize,
    pub section: String,
    pub summary: String,
    pub origin: ProvenanceOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Modified,
    Removed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigDiffItem {
    pub kind: DiffKind,
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompilationOutput {
    pub compiled_json: serde_json::Value,
    pub compiled_pretty: String,
    pub sha256: String,
    pub provenance: Vec<RuleProvenance>,
    pub diff_from_previous: Vec<ConfigDiffItem>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelSource {
    Homebrew,
    SystemPath,
    CustomBinary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelVersionRecord {
    pub id: String,
    pub name: String,
    pub path: String,
    pub version: String,
    pub sha256: String,
    pub source: KernelSource,
    pub added_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub ssid_pattern: String,
    pub action: ContextAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContextAction {
    SwitchRoutingMode { mode: crate::state::RoutingMode },
    SwitchProfile { profile_id: String },
    DisableSystemProxy,
    EnableSystemProxy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub default_test_url: String,
    pub test_timeout_ms: u64,
    pub auto_start_kernel: bool,
    pub auto_restore_on_exit: bool,
    pub tun_stack: String,
    pub webdav_url: Option<String>,
    pub webdav_username: Option<String>,
    pub context_rules: Vec<ContextRule>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            mixed_port: 7890,
            allow_lan: false,
            default_test_url: "https://www.gstatic.com/generate_204".to_string(),
            test_timeout_ms: 5000,
            auto_start_kernel: false,
            auto_restore_on_exit: true,
            tun_stack: "mixed".to_string(),
            webdav_url: None,
            webdav_username: None,
            context_rules: Vec::new(),
        }
    }
}
