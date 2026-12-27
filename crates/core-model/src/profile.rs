use chrono::{DateTime, Utc};
use crate::probe::{AutoGuardConfig, ScoringProfileMode};
use crate::self_hosted::LocalTrustedCertPin;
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
    /// Older indexes used the same null for an unset interval and manual refresh.
    #[serde(default)]
    pub refresh_policy_initialized: bool,
    /// None preserves the legacy automatic path only for ordinary sources.
    pub download_via_proxy: Option<bool>,
    #[serde(default)]
    pub wrapped: bool,
    /// A saved import is never an autostart authorization.
    #[serde(default)]
    pub pending_activation: bool,
    #[serde(default)]
    pub source_checked: bool,
    /// Changes in protocol handling must invalidate previously cached verdicts.
    #[serde(default)]
    pub source_revision: u8,
    #[serde(default)]
    pub requires_certificate_probe: bool,
    pub migration_notice: Option<String>,
    #[serde(default)]
    pub skip_unsupported: bool,
    #[serde(default)]
    pub refresh_failures: u8,
    pub retry_after: Option<DateTime<Utc>>,
    pub refresh_notice: Option<String>,
    #[serde(default)]
    pub refresh_paused: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideLayer {
    pub id: String,
    pub name: String,
    pub scope: OverrideScope,
    pub profile_id: Option<String>,
    pub kind: OverrideKind,
    pub enabled: bool,
    pub order: i32,
    pub content: String,
    #[serde(default)]
    pub remote_url: Option<String>,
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
    /// Position and original outbound of the mode rule rewritten by this
    /// compilation. Never take this provenance from a profile or IPC input.
    #[serde(skip)]
    pub generated_global: Option<(usize, String)>,
    /// Exact `landing_tag -> clone_tag` mapping for isolated chains emitted by
    /// this compilation. Never inferred from outbound display names.
    #[serde(skip)]
    pub isolated_chain_tags: std::collections::BTreeMap<String, String>,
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
    Bundled,
    ManagedDownload,
    Homebrew,
    SystemPath,
    CustomBinary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelUpdateInfo {
    pub current_version: Option<String>,
    pub latest_version: String,
    pub release_tag: String,
    pub download_url: String,
    pub asset_name: String,
    #[serde(default)]
    pub asset_digest: Option<String>,
    pub has_update: bool,
    pub published_at: Option<String>,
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
#[serde(default)]
pub struct TunSettings {
    pub stack: String,
    pub interface_name: Option<String>,
    pub mtu: u32,
    pub auto_route: bool,
    pub strict_route: bool,
    pub route_exclude_address: Vec<String>,
}

/// macOS uses the next address of each prefix for return traffic on the TUN.
pub const TUN_IPV4: &str = "172.19.0.1/30";
pub const TUN_IPV6: &str = "fd00::1/126";

impl Default for TunSettings {
    fn default() -> Self {
        Self {
            stack: "mixed".to_string(),
            interface_name: None,
            mtu: 1500,
            auto_route: true,
            strict_route: false,
            route_exclude_address: default_tun_exclude_cidrs(),
        }
    }
}

pub fn default_tun_exclude_cidrs() -> Vec<String> {
    vec![
        "10.0.0.0/8".to_string(),
        "100.64.0.0/10".to_string(),
        "169.254.0.0/16".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
        "fc00::/7".to_string(),
        "fe80::/10".to_string(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SniffSettings {
    pub enabled: bool,
    pub override_destination: bool,
    pub exclude_domains: Vec<String>,
    pub exclude_cidrs: Vec<String>,
}

impl Default for SniffSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            override_destination: true,
            exclude_domains: vec!["push.apple.com".to_string()],
            exclude_cidrs: vec![
                "91.105.192.0/23".to_string(),
                "91.108.4.0/22".to_string(),
                "91.108.8.0/21".to_string(),
                "91.108.12.0/22".to_string(),
                "91.108.16.0/22".to_string(),
                "91.108.56.0/22".to_string(),
                "149.154.160.0/20".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    #[default]
    RealIp,
    FakeIp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostEntry {
    pub domain: String,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InternalDnsResolver {
    pub server: String,
    pub suffixes: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InternalDnsScene {
    pub name: String,
    pub server: String,
    pub suffixes: String,
    #[serde(default)]
    pub additional: Vec<InternalDnsResolver>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InternalDnsSettings {
    // The legacy fields always describe the first resolver in the active scene.
    pub enabled: bool,
    pub server: String,
    pub suffixes: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub additional: Vec<InternalDnsResolver>,
    #[serde(default)]
    pub saved: Vec<InternalDnsScene>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsOverrideSettings {
    pub enabled: bool,
    pub mode: DnsMode,
    pub fakeip_inet4_range: String,
    pub fakeip_inet6_range: String,
    pub fakeip_exclude_domains: Vec<String>,
    pub bootstrap_dns: String,
    pub direct_dns: String,
    pub remote_dns: String,
    pub custom_hosts: Vec<HostEntry>,
    #[serde(default)]
    pub internal: InternalDnsSettings,
}

impl Default for DnsOverrideSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: DnsMode::RealIp,
            fakeip_inet4_range: "198.18.0.0/15".to_string(),
            fakeip_inet6_range: "fc00::/18".to_string(),
            fakeip_exclude_domains: vec![
                "localhost".to_string(),
                "*.local".to_string(),
                "*.lan".to_string(),
                "+.ts.net".to_string(),
                "time.apple.com".to_string(),
                "*.ntp.org".to_string(),
            ],
            bootstrap_dns: "223.5.5.5".to_string(),
            direct_dns: "https://dns.alidns.com/dns-query".to_string(),
            remote_dns: "https://1.1.1.1/dns-query".to_string(),
            custom_hosts: Vec::new(),
            internal: InternalDnsSettings::default(),
        }
    }
}

pub fn default_system_proxy_bypass() -> Vec<String> {
    vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "::1".to_string(),
        "*.local".to_string(),
        "*.ts.net".to_string(),
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
        "100.64.0.0/10".to_string(),
        "17.0.0.0/8".to_string(),
    ]
}

/// Profile-specific replacement for a legacy global rule. An empty rule
/// masks a deleted legacy entry without changing other subscriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedChain {
    pub group: String,
    pub rule: Option<ChainProxyRule>,
    /// When true, compiles as a cloned outbound (`detour = transit_tag`) added
    /// exclusively to `group`, leaving the original `landing_tag` untouched.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainProxyRule {
    pub id: String,
    pub enabled: bool,
    /// Landing / exit node tag (e.g. `US-Residential` SOCKS5 node)
    pub landing_tag: String,
    /// High-speed transit node or selector tag (e.g. `SG-02` Hysteria2)
    pub transit_tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelApiKeysStatus {
    pub has_ipapi_is_key: bool,
    pub has_abuseipdb_key: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppRouteAction {
    Proxy,
    Direct,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRouteRule {
    pub id: String,
    pub enabled: bool,
    pub process_name: String,
    pub action: AppRouteAction,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleCoexistenceSettings {
    /// Automatically bypass Tailscale CGNAT (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and route MagicDNS.
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub bypass_cgnat: bool,
    #[serde(default = "default_true")]
    pub route_magic_dns: bool,
    #[serde(default)]
    pub magic_dns_suffix: Option<String>,
}

impl Default for TailscaleCoexistenceSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            bypass_cgnat: true,
            route_magic_dns: true,
            magic_dns_suffix: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub default_test_url: String,
    pub test_timeout_ms: u64,
    pub auto_start_kernel: bool,
    pub resume_traffic_on_launch: bool,
    pub auto_restore_on_exit: bool,
    #[serde(default = "default_true")]
    pub check_app_updates_on_startup: bool,
    #[serde(default = "default_auto_update_kernel")]
    pub auto_update_kernel: bool,
    pub tun_stack: String,
    #[serde(default)]
    pub tun: TunSettings,
    #[serde(default)]
    pub sniff: SniffSettings,
    #[serde(default)]
    pub dns_override: DnsOverrideSettings,
    #[serde(default = "default_system_proxy_bypass")]
    pub system_proxy_bypass: Vec<String>,
    #[serde(default)]
    pub enable_ipv6: bool,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_true")]
    pub store_fakeip: bool,
    /// Blocks UDP/443 QUIC traffic so browsers fall back to reliable HTTP/2 over TLS/TCP.
    #[serde(default = "default_true")]
    pub block_quic: bool,
    /// Enables TCP Fast Open on direct and proxy outbounds where supported.
    #[serde(default = "default_true")]
    pub tcp_fast_open: bool,
    /// Blocks common ad & background telemetry tracker domains via native sing-box reject rules.
    #[serde(default = "default_true")]
    pub block_ads_telemetry: bool,
    /// First-class core AI stability guard: pins Anthropic/Claude, OpenAI/GPT, Google Gemini,
    /// and Google Antigravity domains to the primary AI/Proxy group & remote DoH DNS.
    #[serde(default = "default_true")]
    pub ai_core_stability: bool,
    /// Visual chain-proxy landing rules (`landing_tag.detour = transit_tag`).
    #[serde(default)]
    pub chain_proxies: Vec<ChainProxyRule>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub profile_chains: std::collections::BTreeMap<String, std::collections::BTreeMap<String, ScopedChain>>,
    /// Local-only trusted Hysteria2 leaf SHA-256 certificate pins keyed by local profile ID.
    /// Never exported in backups and never accepted from untrusted settings updates.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub local_trusted_cert_pins: std::collections::BTreeMap<String, Vec<LocalTrustedCertPin>>,
    /// Per-process outbound routing & firewall rules (`process_name` -> Proxy / Direct / Block).
    #[serde(default)]
    pub app_route_rules: Vec<AppRouteRule>,
    /// First-class Tailscale coexistence (CGNAT bypass + MagicDNS forwarding + TUN exclusions).
    #[serde(default)]
    pub tailscale: TailscaleCoexistenceSettings,
    /// Periodic background Network/Claude/GPT evaluation interval in minutes (0 = manual only, default = 5).
    #[serde(default = "default_auto_eval_interval_mins")]
    pub auto_eval_interval_mins: u32,
    /// Enables optional third-party IP geolocation, reputation, PTR, DNSBL, and RDAP queries.
    /// Separate from the UI-only IP masking setting.
    #[serde(default = "default_true")]
    pub external_intel_enabled: bool,
    /// Absent on older installations. Resolve their previous opt-out once on load.
    #[serde(default)]
    pub link_monitor_enabled: Option<bool>,
    /// Scenario-specific scoring profile mode (Balanced / AI Risk First / Low Latency Dev).
    #[serde(default)]
    pub scoring_profile_mode: ScoringProfileMode,
    /// Optional remote URL for hot-updating `scoring-policy.json`.
    #[serde(default)]
    pub scoring_policy_url: Option<String>,
    /// Smart Guard closed-loop alert & optional auto-switch configuration.
    #[serde(default)]
    pub ai_guard: AutoGuardConfig,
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
            auto_start_kernel: true,
            resume_traffic_on_launch: true,
            auto_restore_on_exit: true,
            check_app_updates_on_startup: true,
            auto_update_kernel: true,
            tun_stack: "mixed".to_string(),
            tun: TunSettings::default(),
            sniff: SniffSettings::default(),
            dns_override: DnsOverrideSettings::default(),
            system_proxy_bypass: default_system_proxy_bypass(),
            enable_ipv6: false,
            log_level: default_log_level(),
            store_fakeip: true,
            block_quic: true,
            tcp_fast_open: true,
            block_ads_telemetry: true,
            ai_core_stability: true,
            chain_proxies: Vec::new(),
            profile_chains: Default::default(),
            local_trusted_cert_pins: Default::default(),
            app_route_rules: Vec::new(),
            tailscale: TailscaleCoexistenceSettings::default(),
            auto_eval_interval_mins: default_auto_eval_interval_mins(),
            external_intel_enabled: true,
            link_monitor_enabled: Some(true),
            scoring_profile_mode: ScoringProfileMode::default(),
            scoring_policy_url: None,
            ai_guard: AutoGuardConfig::default(),
            webdav_url: None,
            webdav_username: None,
            context_rules: Vec::new(),
        }
    }
}

fn default_auto_update_kernel() -> bool {
    true
}

fn default_true() -> bool {
    true
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_auto_eval_interval_mins() -> u32 {
    5
}

impl AppSettings {
    pub fn effective_chains(&self, profile: &str) -> Vec<ChainProxyRule> {
        let Some(local) = self.profile_chains.get(profile) else {
            return self.chain_proxies.clone();
        };
        self.chain_proxies.iter().filter(|r| !local.contains_key(r.landing_tag.trim()))
            .cloned().chain(local.values().filter_map(|c| c.rule.clone())).collect()
    }

    /// In-place chains that mutate `landing_tag.detour` directly (excludes isolated clones).
    pub fn effective_in_place_chains(&self, profile: &str) -> Vec<ChainProxyRule> {
        let Some(local) = self.profile_chains.get(profile) else {
            return self.chain_proxies.clone();
        };
        self.chain_proxies
            .iter()
            .filter(|r| !local.contains_key(r.landing_tag.trim()))
            .cloned()
            .chain(
                local
                    .values()
                    .filter(|c| !c.isolated)
                    .filter_map(|c| c.rule.clone()),
            )
            .collect()
    }
}
