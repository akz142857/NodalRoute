//! Read-only server monitor parser and monotonic counter delta engine
//! for Debian 13 systemd sing-box self-hosted nodes.

use chrono::{DateTime, Utc};
use core_model::{
    FailureStage, MonitorSamplingState, RouteError, RouteResult, SelfHostedEndpoint,
    SelfHostedMonitorSample, SelfHostedProtocol, ServerConnectionMetrics, ServerNetworkMetrics,
    ServerProcessStatus, ServerResourceMetrics, SshTargetConfig, redaction,
};
use serde::Deserialize;

use super::scripts::SINGBOX_UNIT_NAME;

/// Maximum valid interval (seconds) between two samples for computing counter rates.
/// Prevents computing misleading averages across long pauses or sleep/wake gaps.
const MAX_DELTA_WINDOW_SECS: f64 = 180.0;
/// Minimum interval (seconds) to avoid division noise on duplicate/instant reads.
const MIN_DELTA_WINDOW_SECS: f64 = 0.05;

#[derive(Debug, Clone)]
pub struct MonitorBaseline {
    pub ssh_target: SshTargetConfig,
    pub endpoint: SelfHostedEndpoint,
    pub mono_ns: u64,
    pub host_cpu_total_jiffies: Option<u64>,
    pub host_cpu_idle_jiffies: Option<u64>,
    pub main_pid: Option<u32>,
    pub process_cpu_ns: Option<u64>,
    pub net_interface: Option<String>,
    pub net_rx_bytes: Option<u64>,
    pub net_tx_bytes: Option<u64>,
    pub sampled_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct RawMonitorPayload {
    #[serde(default)]
    mono_ns: Option<u64>,
    #[serde(default)]
    host_uptime_secs: Option<u64>,
    #[serde(default)]
    unit_name: Option<String>,
    #[serde(default)]
    active_state: Option<String>,
    #[serde(default)]
    sub_state: Option<String>,
    #[serde(default)]
    main_pid: Option<u32>,
    #[serde(default)]
    process_uptime_secs: Option<u64>,
    #[serde(default)]
    restart_count: Option<u64>,
    #[serde(default)]
    inbound_port_listening: Option<bool>,
    #[serde(default)]
    inbound_protocol_family: Option<String>,
    #[serde(default)]
    host_cpu_total_jiffies: Option<u64>,
    #[serde(default)]
    host_cpu_idle_jiffies: Option<u64>,
    #[serde(default)]
    host_cpu_cores: Option<u32>,
    #[serde(default)]
    load_avg_1m: Option<f64>,
    #[serde(default)]
    load_avg_5m: Option<f64>,
    #[serde(default)]
    load_avg_15m: Option<f64>,
    #[serde(default)]
    process_cpu_ns: Option<u64>,
    #[serde(default)]
    host_mem_total_bytes: Option<u64>,
    #[serde(default)]
    host_mem_available_bytes: Option<u64>,
    #[serde(default)]
    process_rss_bytes: Option<u64>,
    #[serde(default)]
    process_memory_current_bytes: Option<u64>,
    #[serde(default)]
    net_interface: Option<String>,
    #[serde(default)]
    net_rx_bytes: Option<u64>,
    #[serde(default)]
    net_tx_bytes: Option<u64>,
    #[serde(default)]
    inbound_tcp_established: Option<u64>,
    #[serde(default)]
    inbound_udp_sockets: Option<u64>,
    #[serde(default)]
    process_tcp_connections: Option<u64>,
    #[serde(default)]
    process_udp_sockets: Option<u64>,
    #[serde(default)]
    host_tcp_established: Option<u64>,
    #[serde(default)]
    host_udp_sockets: Option<u64>,
}

fn clean_text(raw: &str, max_len: usize) -> String {
    let redacted = redaction::redact_diagnostic_text(raw);
    let trimmed = redacted.trim();
    if trimmed.chars().count() <= max_len {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_len).collect()
    }
}

fn clean_opt(opt: Option<String>, max_len: usize) -> Option<String> {
    opt.map(|s| clean_text(&s, max_len))
        .filter(|s| !s.is_empty())
}

fn finite_nonneg(v: Option<f64>) -> Option<f64> {
    v.filter(|x| x.is_finite() && *x >= 0.0)
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn sanitize_cgroup_u64(v: Option<u64>) -> Option<u64> {
    v.filter(|&n| n < u64::MAX)
}

/// Parses a read-only SSH monitor JSON payload and computes safe monotonic counter deltas
/// against an optional previous baseline for the same binding, endpoint, and SSH target.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_monitor_sample(
    stdout: &str,
    prev: Option<&MonitorBaseline>,
    binding_id: &str,
    profile_id: &str,
    node_tag: &str,
    endpoint: &SelfHostedEndpoint,
    ssh_target: &SshTargetConfig,
    sampled_at: DateTime<Utc>,
) -> RouteResult<(SelfHostedMonitorSample, Option<MonitorBaseline>)> {
    let raw: RawMonitorPayload = serde_json::from_str(stdout.trim()).map_err(|e| {
        RouteError::new(
            FailureStage::NetProbe,
            "无法解析远端服务器监控样本（返回格式不符合预期）。",
        )
        .with_detail(clean_text(&e.to_string(), 200))
    })?;

    let expected_family = match endpoint.protocol {
        SelfHostedProtocol::Hysteria2 => "udp",
        SelfHostedProtocol::Shadowsocks => "tcp",
        SelfHostedProtocol::Other => "unknown",
    };
    let inbound_protocol_family = clean_opt(raw.inbound_protocol_family, 16)
        .filter(|s| matches!(s.as_str(), "tcp" | "udp"))
        .unwrap_or_else(|| expected_family.to_string());

    let unit_name = clean_opt(raw.unit_name, 64).unwrap_or_else(|| SINGBOX_UNIT_NAME.to_string());
    let active_state = clean_opt(raw.active_state, 32).unwrap_or_else(|| "unknown".to_string());
    let sub_state = clean_opt(raw.sub_state, 32).unwrap_or_else(|| "unknown".to_string());
    let main_pid = raw.main_pid.filter(|&p| p > 0);
    let process_uptime_secs = if active_state == "active" {
        raw.process_uptime_secs
    } else {
        None
    };

    let host_cpu_cores = raw.host_cpu_cores.filter(|&c| c > 0 && c <= 1024);
    let host_mem_total_bytes = raw.host_mem_total_bytes.filter(|&b| b > 0);
    let host_mem_available_bytes = match (host_mem_total_bytes, raw.host_mem_available_bytes) {
        (Some(total), Some(avail)) if avail <= total => Some(avail),
        _ => None,
    };
    let host_mem_used_bytes = match (host_mem_total_bytes, host_mem_available_bytes) {
        (Some(total), Some(avail)) => Some(total.saturating_sub(avail)),
        _ => None,
    };
    let host_mem_used_percent = match (host_mem_total_bytes, host_mem_used_bytes) {
        (Some(total), Some(used)) if total > 0 => {
            Some(round1(((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0)))
        }
        _ => None,
    };

    let process_rss_bytes = sanitize_cgroup_u64(raw.process_rss_bytes);
    let process_memory_current_bytes = sanitize_cgroup_u64(raw.process_memory_current_bytes);
    let process_cpu_ns = sanitize_cgroup_u64(raw.process_cpu_ns);

    let net_interface = clean_opt(raw.net_interface, 64);
    let net_rx_bytes = raw.net_rx_bytes;
    let net_tx_bytes = raw.net_tx_bytes;

    // Validate whether `prev` is a compatible, monotonic, non-stale baseline.
    let valid_prev = prev.filter(|p| {
        p.ssh_target == *ssh_target && p.endpoint.matches_endpoint(endpoint)
    });

    let delta_window_secs = match (valid_prev, raw.mono_ns) {
        (Some(p), Some(curr_mono)) => {
            if let Some(dt_ns) = curr_mono.checked_sub(p.mono_ns) {
                let dt = dt_ns as f64 / 1_000_000_000.0;
                if (MIN_DELTA_WINDOW_SECS..=MAX_DELTA_WINDOW_SECS).contains(&dt) {
                    Some(dt)
                } else {
                    None
                }
            } else {
                // Monotonic clock went backwards (host rebooted).
                None
            }
        }
        _ => None,
    };

    let host_cpu_percent = match (
        valid_prev,
        delta_window_secs,
        raw.host_cpu_total_jiffies,
        raw.host_cpu_idle_jiffies,
    ) {
        (Some(p), Some(_), Some(curr_total), Some(curr_idle)) => {
            match (p.host_cpu_total_jiffies, p.host_cpu_idle_jiffies) {
                (Some(prev_total), Some(prev_idle)) => {
                    match (
                        curr_total.checked_sub(prev_total),
                        curr_idle.checked_sub(prev_idle),
                    ) {
                        (Some(dt), Some(di)) if dt > 0 && di <= dt => {
                            let busy = (dt - di) as f64;
                            Some(round1(((busy / dt as f64) * 100.0).clamp(0.0, 100.0)))
                        }
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        _ => None,
    };

    let process_cpu_percent = match (valid_prev, delta_window_secs, main_pid, process_cpu_ns) {
        (Some(p), Some(dt_secs), Some(curr_pid), Some(curr_cpu_ns))
            if p.main_pid == Some(curr_pid) =>
        {
            if let Some(prev_cpu_ns) = p.process_cpu_ns
                && let Some(d_cpu_ns) = curr_cpu_ns.checked_sub(prev_cpu_ns)
            {
                let pct = (d_cpu_ns as f64 / (dt_secs * 1_000_000_000.0)) * 100.0;
                let max_pct = host_cpu_cores.map_or(6400.0, |c| f64::from(c) * 100.0);
                if pct.is_finite() && pct >= 0.0 {
                    Some(round1(pct.min(max_pct)))
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    };

    let (rx_bytes_per_sec, tx_bytes_per_sec) = match (
        valid_prev,
        delta_window_secs,
        net_interface.as_deref(),
        net_rx_bytes,
        net_tx_bytes,
    ) {
        (Some(p), Some(dt_secs), Some(curr_if), Some(curr_rx), Some(curr_tx))
            if p.net_interface.as_deref() == Some(curr_if) =>
        {
            let rx_rate = p
                .net_rx_bytes
                .and_then(|prev_rx| curr_rx.checked_sub(prev_rx))
                .map(|d| (d as f64 / dt_secs).max(0.0))
                .filter(|v| v.is_finite());
            let tx_rate = p
                .net_tx_bytes
                .and_then(|prev_tx| curr_tx.checked_sub(prev_tx))
                .map(|d| (d as f64 / dt_secs).max(0.0))
                .filter(|v| v.is_finite());
            (rx_rate, tx_rate)
        }
        _ => (None, None),
    };

    let has_any_delta = host_cpu_percent.is_some()
        || process_cpu_percent.is_some()
        || rx_bytes_per_sec.is_some()
        || tx_bytes_per_sec.is_some();
    let sampling_state = if has_any_delta {
        MonitorSamplingState::Computed
    } else {
        MonitorSamplingState::BaselineOnly
    };

    let (inbound_tcp_established, inbound_udp_sockets, udp_metric_note) =
        if endpoint.protocol == SelfHostedProtocol::Hysteria2 {
            (
                None,
                raw.inbound_udp_sockets,
                Some(
                    "Hysteria2 基于 UDP/QUIC 多路复用，入口 UDP 套接字数表示监听/绑定套接字，不等同于并发 QUIC 会话或流数。"
                        .to_string(),
                ),
            )
        } else {
            (raw.inbound_tcp_established, None, None)
        };

    let mut notes = Vec::new();
    if sampling_state == MonitorSamplingState::BaselineOnly {
        notes.push("已采集基准计数器；下一次周期采样或手动刷新后将计算 CPU 占用与实时收发速率。".into());
    }
    if (raw.process_tcp_connections.is_none() || raw.process_udp_sockets.is_none())
        && main_pid.is_some()
    {
        notes.push("当前 SSH 用户无权查看其他进程套接字归属（ss -p），sing-box 进程级连接数显示为未知。".into());
    }

    let sample = SelfHostedMonitorSample {
        binding_id: binding_id.to_string(),
        profile_id: profile_id.to_string(),
        node_tag: node_tag.to_string(),
        endpoint: endpoint.clone(),
        sampled_at,
        sampling_state,
        delta_window_secs: delta_window_secs.map(round1),
        process: ServerProcessStatus {
            unit_name,
            active_state,
            sub_state,
            main_pid,
            process_uptime_secs,
            host_uptime_secs: raw.host_uptime_secs,
            restart_count: raw.restart_count,
            inbound_port_listening: raw.inbound_port_listening,
            inbound_protocol_family: inbound_protocol_family.clone(),
        },
        resources: ServerResourceMetrics {
            host_cpu_percent,
            host_cpu_cores,
            load_avg_1m: finite_nonneg(raw.load_avg_1m),
            load_avg_5m: finite_nonneg(raw.load_avg_5m),
            load_avg_15m: finite_nonneg(raw.load_avg_15m),
            process_cpu_percent,
            host_mem_total_bytes,
            host_mem_used_bytes,
            host_mem_available_bytes,
            host_mem_used_percent,
            process_rss_bytes,
            process_memory_current_bytes,
        },
        network: ServerNetworkMetrics {
            scope: "host_nic".into(),
            interface_name: net_interface.clone(),
            rx_bytes_per_sec,
            tx_bytes_per_sec,
            rx_bytes_total: net_rx_bytes,
            tx_bytes_total: net_tx_bytes,
            delta_window_secs: delta_window_secs.map(round1),
        },
        connections: ServerConnectionMetrics {
            inbound_port: endpoint.server_port,
            inbound_protocol_family,
            inbound_tcp_established,
            inbound_udp_sockets,
            process_tcp_connections: raw.process_tcp_connections,
            process_udp_sockets: raw.process_udp_sockets,
            host_tcp_established: raw.host_tcp_established,
            host_udp_sockets: raw.host_udp_sockets,
            udp_metric_note,
        },
        notes,
    };

    let next_baseline = raw.mono_ns.map(|mono_ns| MonitorBaseline {
        ssh_target: ssh_target.clone(),
        endpoint: endpoint.clone(),
        mono_ns,
        host_cpu_total_jiffies: raw.host_cpu_total_jiffies,
        host_cpu_idle_jiffies: raw.host_cpu_idle_jiffies,
        main_pid,
        process_cpu_ns,
        net_interface,
        net_rx_bytes,
        net_tx_bytes,
        sampled_at,
    });

    Ok((sample, next_baseline))
}
