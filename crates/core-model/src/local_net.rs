use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::observability::CheckStatus;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub display_name: Option<String>,
    pub kind: String,
    pub status: String,
    pub is_primary: bool,
    pub mac_address: Option<String>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub mtu: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiInfo {
    pub interface: String,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub channel: Option<String>,
    pub rssi: Option<i32>,
    pub noise: Option<i32>,
    pub tx_rate_mbps: Option<f64>,
    pub security: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayInfo {
    pub ip: String,
    pub interface: String,
    pub mac_address: Option<String>,
    pub vendor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    pub destination: String,
    pub gateway: String,
    pub flags: String,
    pub interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitmCheckResult {
    pub status: CheckStatus,
    pub gateway_ip: Option<String>,
    pub current_mac: Option<String>,
    pub baseline_mac: Option<String>,
    pub duplicate_mac_ips: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalNetworkSnapshot {
    pub hostname: String,
    pub primary_interface: Option<String>,
    pub wifi: Option<WifiInfo>,
    pub gateway: Option<GatewayInfo>,
    pub dns_servers: Vec<String>,
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub routes: Vec<RouteEntry>,
    pub mitm_check: MitmCheckResult,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketEntry {
    pub pid: u32,
    pub process_name: String,
    pub user: String,
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub state: String,
    pub exposed_lan: bool,
    pub risk_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessNetSummary {
    pub pid: u32,
    pub process_name: String,
    pub user: String,
    pub listen_count: usize,
    pub outbound_count: usize,
    pub exposed_lan_ports: Vec<u16>,
    pub remote_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketsSnapshot {
    pub listening: Vec<SocketEntry>,
    pub outbound: Vec<SocketEntry>,
    pub processes: Vec<ProcessNetSummary>,
    pub exposed_lan_count: usize,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BonjourService {
    pub name: String,
    pub service_type: String,
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDevice {
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub is_self: bool,
    pub is_gateway: bool,
    pub is_new: bool,
    pub open_hint_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanRadarReport {
    pub subnet_cidr: Option<String>,
    pub interface: Option<String>,
    pub gateway_ip: Option<String>,
    pub devices: Vec<LanDevice>,
    pub bonjour_services: Vec<BonjourService>,
    pub new_device_count: usize,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallStatus {
    pub global_enabled: Option<bool>,
    pub stealth_mode: Option<bool>,
    pub block_all_incoming: Option<bool>,
    pub raw_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityCheckItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: CheckStatus,
    pub detail: String,
    pub action_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StealthAuditReport {
    pub score: u8,
    pub grade: String,
    pub firewall: FirewallStatus,
    pub exposed_lan_ports: usize,
    pub checks: Vec<SecurityCheckItem>,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscalePeer {
    pub id: String,
    pub hostname: String,
    pub dns_name: String,
    pub os: Option<String>,
    pub tailscale_ips: Vec<String>,
    pub online: bool,
    pub active: bool,
    pub direct_addr: Option<String>,
    pub relay: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub exit_node_option: bool,
    pub is_exit_node: bool,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleStatusReport {
    pub installed: bool,
    pub cli_path: Option<String>,
    pub version: Option<String>,
    pub backend_state: String,
    pub running: bool,
    pub tailnet_name: Option<String>,
    pub magic_dns_suffix: Option<String>,
    pub self_hostname: Option<String>,
    pub self_dns_name: Option<String>,
    pub self_ips: Vec<String>,
    pub active_exit_node_id: Option<String>,
    pub active_exit_node_name: Option<String>,
    pub peers: Vec<TailscalePeer>,
    pub online_peer_count: usize,
    pub exit_node_candidates: Vec<String>,
    /// Advertised primary subnets. Installation in the OS route table is unverified.
    #[serde(default)]
    pub primary_routes: Vec<String>,
    #[serde(default)]
    pub address_conflict: bool,
    /// False when live interfaces or the client's addresses could not be read.
    #[serde(default)]
    pub addresses_checked: bool,
    pub coexistence_ready: bool,
    pub conflict_warnings: Vec<String>,
    pub error: Option<String>,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscalePingResult {
    pub target: String,
    pub reachable: bool,
    pub via: String,
    #[serde(default)]
    pub sample_count: usize,
    pub latency_ms: Option<f64>,
    pub raw_output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracerouteHop {
    pub hop: u8,
    pub ip: Option<String>,
    pub rtt_ms: Vec<f64>,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracerouteReport {
    pub target: String,
    pub hops: Vec<TracerouteHop>,
    pub completed: bool,
    pub raw_error: Option<String>,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsInspectReport {
    pub host: String,
    pub port: u16,
    pub ok: bool,
    pub tls_version: Option<String>,
    pub cipher: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub san_domains: Vec<String>,
    pub verify_ok: bool,
    pub verify_message: String,
    pub latency_ms: u64,
    pub error: Option<String>,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsCompareEntry {
    pub resolver_name: String,
    pub resolver_endpoint: String,
    pub ips: Vec<String>,
    pub latency_ms: u64,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsCompareReport {
    pub domain: String,
    pub entries: Vec<DnsCompareEntry>,
    pub consistent: bool,
    pub verdict: String,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkInitPreset {
    AiDev,
    FastDev,
    PublicWifi,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkToolItem {
    pub name: String,
    pub category: String,
    pub role: String,
    pub available: bool,
    pub path: Option<String>,
    pub install_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkToolchainReport {
    pub platform: String,
    pub builtin_ready: usize,
    pub builtin_total: usize,
    pub extension_ready: usize,
    pub extension_total: usize,
    pub tools: Vec<NetworkToolItem>,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkCommandResult {
    pub command: String,
    pub ok: bool,
    pub summary: String,
    pub detail: Option<String>,
    pub generated_at: DateTime<Utc>,
}
