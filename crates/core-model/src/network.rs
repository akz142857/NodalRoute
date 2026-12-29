use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// WinINet's original flags and unparsed server list must round-trip even
/// when proxy discovery is off or the list contains protocol-specific entries.
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinInetProxy {
    pub flags: u32,
    pub server: String,
    pub bypass: String,
}

#[cfg(windows)]
impl NetworkServiceProxy {
    pub fn windows_matches(&self, other: &Self) -> bool {
        self.wininet == other.wininet && self.pac_url == other.pac_url
    }
}

/// Snapshot of a single network service's proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NetworkServiceProxy {
    #[cfg(windows)]
    #[serde(default)]
    pub wininet: Option<WinInetProxy>,
    pub service_id: String,
    pub service_name: String,
    pub interface_name: Option<String>,
    pub is_active: bool,
    pub http_enabled: bool,
    pub http_host: Option<String>,
    pub http_port: Option<u16>,
    pub https_enabled: bool,
    pub https_host: Option<String>,
    pub https_port: Option<u16>,
    pub socks_enabled: bool,
    pub socks_host: Option<String>,
    pub socks_port: Option<u16>,
    pub pac_enabled: bool,
    pub pac_url: Option<String>,
    pub bypass_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRecoveryRecord {
    pub service_id: String,
    pub service_name: String,
    /// Value present in SystemConfiguration before NodalRoute touched it.
    pub original: NetworkServiceProxy,
    /// Value NodalRoute committed to SystemConfiguration.
    pub written: NetworkServiceProxy,
}

/// Persisted with fsync before SystemConfiguration mutation so crash/SIGKILL recovery is exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryLedger {
    pub session_id: String,
    pub owner_pid: u32,
    pub created_at: DateTime<Utc>,
    pub services: Vec<ServiceRecoveryRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConflict {
    pub service_id: String,
    pub service_name: String,
    pub field: String,
    pub written_value: String,
    pub current_value: String,
    pub original_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub restored_services: Vec<String>,
    pub conflicts: Vec<ProxyConflict>,
    // Keep raw proxy settings in the local recovery file and Rust diagnostics.
    // IPC consumers need the conflicts only, never the saved PAC URLs.
    #[serde(skip)]
    pub remaining_ledger: Option<RecoveryLedger>,
}
