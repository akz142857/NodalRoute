use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::profile::ProvenanceOrigin;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyGroupInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    pub now: Option<String>,
    pub all: Vec<String>,
    /// The real selector member that restores automatic routing.
    #[serde(default)]
    pub automatic: Option<String>,
    /// Applied child of the automatic or inherited selection, for display only.
    #[serde(default)]
    pub effective: Option<String>,
    /// Original target retained as the default of an app-created global selector.
    #[serde(default)]
    pub follow: Option<String>,
}

impl ProxyGroupInfo {
    pub fn is_selector(&self) -> bool {
        self.group_type.eq_ignore_ascii_case("selector")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNodeInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub udp: Option<bool>,
    pub delay_ms: Option<u64>,
    pub alive: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxiesSnapshot {
    /// Identifies the controller that served these choices, including a recovered TUN.
    #[serde(default)]
    pub controller_id: String,
    /// Unconditional global-mode target of the applied configuration, when known.
    #[serde(default)]
    pub global_outbound: Option<String>,
    pub groups: Vec<ProxyGroupInfo>,
    pub nodes: HashMap<String, ProxyNodeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub id: String,
    pub host: String,
    #[serde(default)]
    pub source_ip: String,
    #[serde(default)]
    pub source_port: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub process: Option<String>,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectionsSnapshot {
    pub download_total: u64,
    pub upload_total: u64,
    pub connections: Vec<ConnectionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficSnapshot {
    pub up_bytes_per_sec: u64,
    pub down_bytes_per_sec: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrafficRange {
    #[default]
    Today,
    #[serde(rename = "last_3d", alias = "last3d")]
    Last3d,
    #[serde(rename = "last_7d", alias = "last7d")]
    Last7d,
    #[serde(rename = "last_14d", alias = "last14d")]
    Last14d,
    #[serde(rename = "last_30d", alias = "last30d")]
    Last30d,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum TrafficAppKind {
    App(String),
    Unknown,
    Other,
    Unattributed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficTotals {
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTrafficBucket {
    pub kind: TrafficAppKind,
    pub upload: u64,
    pub download: u64,
    pub proxy_bytes: u64,
    pub direct_bytes: u64,
    #[serde(default)]
    pub connections: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficChartPoint {
    pub key: String,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficStatsSnapshot {
    pub range: TrafficRange,
    pub lifetime: TrafficTotals,
    pub session: TrafficTotals,
    pub today_date: String,
    pub today: TrafficTotals,
    #[serde(default)]
    pub last_3d: TrafficTotals,
    pub last_7d: TrafficTotals,
    #[serde(default)]
    pub last_14d: TrafficTotals,
    pub last_30d: TrafficTotals,
    pub first_recorded_at: Option<String>,
    pub updated_at: Option<String>,
    pub daily_30d: Vec<TrafficChartPoint>,
    pub monthly: Vec<TrafficChartPoint>,
    pub apps: Vec<AppTrafficBucket>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum TrafficAppTarget {
    App(String),
    System,
    Other,
}

impl TrafficAppTarget {
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Self::App(name) = self {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err("App target name must not be empty");
            }
            if name.len() > 256 || name.chars().any(char::is_control) {
                return Err("App target name is invalid or too long");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficBreakdownItem {
    pub key: String,
    pub upload: u64,
    pub download: u64,
    pub proxy_bytes: u64,
    pub direct_bytes: u64,
    #[serde(default)]
    pub tcp_bytes: u64,
    #[serde(default)]
    pub udp_bytes: u64,
    #[serde(default)]
    pub connections: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficHourlyPoint {
    pub hour: u8,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficLivePoint {
    pub ts_ms: i64,
    pub up_bps: u64,
    pub down_bps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficAppLiveConnection {
    pub id: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub process: Option<String>,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub direct: bool,
    pub upload: u64,
    pub download: u64,
    #[serde(default)]
    pub up_bps: u64,
    #[serde(default)]
    pub down_bps: u64,
    pub start: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficAppDetailSnapshot {
    pub target: TrafficAppTarget,
    pub range: TrafficRange,
    /// Public telemetry session that supplied the live fields, absent while stopped.
    #[serde(default)]
    pub controller_id: Option<String>,
    #[serde(default)]
    pub ledger_revision: u64,
    pub today_date: String,
    pub bundle_path: Option<String>,
    pub upload: u64,
    pub download: u64,
    pub proxy_bytes: u64,
    pub direct_bytes: u64,
    pub unattributed_bytes: u64,
    pub tcp_bytes: u64,
    pub udp_bytes: u64,
    pub connections: u64,
    #[serde(default)]
    pub live_up_bps: u64,
    #[serde(default)]
    pub live_down_bps: u64,
    #[serde(default)]
    pub live_count: usize,
    #[serde(default)]
    pub live_proxy_count: usize,
    #[serde(default)]
    pub live_direct_count: usize,
    #[serde(default)]
    pub live_series: Vec<TrafficLivePoint>,
    pub period_total_bytes: u64,
    pub rank: Option<usize>,
    pub today: TrafficTotals,
    pub last_30d: TrafficTotals,
    pub active_days_30d: usize,
    pub daily_30d: Vec<TrafficChartPoint>,
    #[serde(default)]
    pub today_hourly: Vec<TrafficHourlyPoint>,
    pub hosts: Vec<TrafficBreakdownItem>,
    pub hosts_other: Option<TrafficBreakdownItem>,
    pub outbounds: Vec<TrafficBreakdownItem>,
    pub outbounds_other: Option<TrafficBreakdownItem>,
    pub rules: Vec<TrafficBreakdownItem>,
    pub rules_other: Option<TrafficBreakdownItem>,
    pub processes: Vec<TrafficBreakdownItem>,
    pub processes_other: Option<TrafficBreakdownItem>,
    pub active_connections: Vec<TrafficAppLiveConnection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleUpdate {
    #[serde(default, skip_serializing)]
    pub id: String,
    pub source: String,
    pub updated: i64,
    pub next: i64,
    pub failure: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSetStatus {
    #[serde(default)]
    pub bundled: bool,
    #[serde(default)]
    pub runtime: Option<RuleUpdate>,
    pub tag: String,
    pub source_type: String,
    pub format: String,
    pub url: Option<String>,
    pub update_interval: Option<String>,
    pub download_detour: Option<String>,
    pub cached_size_bytes: Option<u64>,
    pub potential_loop_risk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleLabInput {
    pub target: String,
    pub port: Option<u16>,
    pub network: String,
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleLabTrace {
    pub query: RuleLabInput,
    pub matched_dns_rule: Option<String>,
    pub dns_server: Option<String>,
    pub matched_route_rule: Option<String>,
    pub rule_origin: Option<ProvenanceOrigin>,
    pub final_outbound: String,
    pub resolution_chain: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheckItem {
    pub id: String,
    pub title: String,
    pub status: CheckStatus,
    pub expected: String,
    pub actual: String,
    pub fix_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub overall: CheckStatus,
    pub checks: Vec<DoctorCheckItem>,
    pub generated_at: String,
}
