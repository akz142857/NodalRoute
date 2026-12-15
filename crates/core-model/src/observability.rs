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
    pub groups: Vec<ProxyGroupInfo>,
    pub nodes: HashMap<String, ProxyNodeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub id: String,
    pub host: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSetStatus {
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
