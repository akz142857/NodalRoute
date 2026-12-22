use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::network::ProxyConflict;

/// High-level routing mode exposed via sing-box Clash API (`PATCH /configs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    #[default]
    Rule,
    Global,
    Direct,
}

/// State machine for the managed sing-box child process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum KernelState {
    #[default]
    Stopped,
    WaitingForPort {
        port: u16,
    },
    Validating {
        profile_id: String,
    },
    Starting {
        profile_id: String,
    },
    Running {
        profile_id: String,
        kernel_version: String,
        pid: u32,
        mixed_port: u16,
        api_addr: String,
        started_at: DateTime<Utc>,
    },
    RollingBack {
        from_profile_id: String,
        reason: String,
    },
    Error {
        stage: String,
        message: String,
    },
}

/// State machine for macOS SystemConfiguration proxy ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SystemProxyState {
    #[default]
    Disabled,
    Active {
        services: Vec<String>,
        mixed_port: u16,
        verified_at: DateTime<Utc>,
    },
    Conflict {
        conflicts: Vec<ProxyConflict>,
    },
    AuthCancelled {
        message: String,
    },
    Error {
        message: String,
    },
}

/// State machine for TUN virtual network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TunState {
    #[default]
    Disabled,
    Installing,
    Active {
        interface_name: String,
        stack: String,
        provider: String,
        pid: Option<u32>,
        #[serde(default)]
        mixed_port: Option<u16>,
        #[serde(default)]
        profile_id: Option<String>,
    },
    ResidualDetected {
        detail: String,
    },
    Error {
        message: String,
    },
}

/// A live launchd job can outlast its interface or stop serving traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunIssue {
    Identity,
    Interface,
    Unresponsive,
}

/// Single authoritative snapshot pushed from Rust orchestrator to Tauri UI & CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    /// Opaque identifier for the running orchestrator instance so clients reset
    /// revision monotonicity cleanly across backend restarts.
    #[serde(default)]
    pub instance_id: String,
    /// Opaque controller UUID. Discard queued rates from detached controllers.
    #[serde(default)]
    pub telemetry_id: Option<String>,
    /// Monotonic within this orchestrator instance. IPC replies may overtake events.
    #[serde(default)]
    pub revision: u64,
    pub kernel: KernelState,
    pub system_proxy: SystemProxyState,
    pub tun: TunState,
    pub routing_mode: RoutingMode,
    #[serde(default)]
    pub service_route_count: usize,
    pub active_profile_id: Option<String>,
    pub active_kernel_id: Option<String>,
    /// True only when sing-box process is alive AND clash_api probe passed.
    pub kernel_ready: bool,
    /// A managed TUN has its own authenticated controller and mixed inbound.
    /// It never implies a running user-mode child.
    #[serde(default)]
    pub tun_proxy_ready: bool,
    #[serde(default)]
    pub tun_issue: Option<TunIssue>,
    /// macOS unscoped resolver readback. Not evidence about per-app DoH.
    #[serde(default)]
    pub tun_dns_ready: Option<bool>,
    /// True when at least one inbound path (system proxy or TUN) is actively routing OS traffic.
    pub traffic_routed: bool,
    #[serde(default)]
    pub isolated_nodes: Vec<String>,
    #[serde(default)]
    pub tun_isolated_nodes: Vec<String>,
    pub last_error: Option<crate::error::RouteError>,
    pub updated_at: DateTime<Utc>,
}

impl Default for RuntimeSnapshot {
    fn default() -> Self {
        Self {
            instance_id: String::new(),
            telemetry_id: None,
            revision: 0,
            kernel: KernelState::Stopped,
            system_proxy: SystemProxyState::Disabled,
            tun: TunState::Disabled,
            routing_mode: RoutingMode::Rule,
            service_route_count: 0,
            active_profile_id: None,
            active_kernel_id: None,
            kernel_ready: false,
            tun_proxy_ready: false,
            tun_issue: None,
            tun_dns_ready: None,
            traffic_routed: false,
            isolated_nodes: Vec::new(),
            tun_isolated_nodes: Vec::new(),
            last_error: None,
            updated_at: Utc::now(),
        }
    }
}
