use std::path::PathBuf;
use std::process::Command;

use chrono::Utc;
use core_model::{
    AppSettings, FailureStage, RouteError, RouteResult, RuntimeSnapshot, TailscalePeer,
    TailscalePingResult, TailscaleStatusReport, TunState,
};
use serde_json::Value;

/// Discovers the official Tailscale CLI binary across macOS and Windows.
pub fn find_tailscale_cli() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let candidates = [r"C:\Program Files\Tailscale\tailscale.exe"];
    #[cfg(not(target_os = "windows"))]
    let candidates = [
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        "/opt/homebrew/bin/tailscale",
        "/usr/local/bin/tailscale",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    #[cfg(target_os = "windows")]
    let finder = "where";
    #[cfg(not(target_os = "windows"))]
    let finder = "which";
    if let Ok(out) = Command::new(finder).arg("tailscale").output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !s.is_empty() {
            let p = PathBuf::from(s);
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

/// Inspects local Tailscale status (`tailscale status --json`) and evaluates coexistence &
/// potential route/DNS/Exit-Node conflicts with NodalRoute's `sing-box` settings.
pub fn inspect_tailscale(
    settings: &AppSettings,
    snapshot: &RuntimeSnapshot,
) -> TailscaleStatusReport {
    let Some(cli) = find_tailscale_cli() else {
        return TailscaleStatusReport {
            installed: false,
            cli_path: None,
            version: None,
            backend_state: "NotInstalled".into(),
            running: false,
            tailnet_name: None,
            magic_dns_suffix: None,
            self_hostname: None,
            self_dns_name: None,
            self_ips: Vec::new(),
            active_exit_node_id: None,
            active_exit_node_name: None,
            peers: Vec::new(),
            online_peer_count: 0,
            exit_node_candidates: Vec::new(),
            coexistence_ready: settings.tailscale.enabled && settings.tailscale.bypass_cgnat,
            conflict_warnings: Vec::new(),
            error: None,
            generated_at: Utc::now(),
        };
    };

    let cli_str = cli.to_string_lossy().to_string();
    let version = Command::new(&cli)
        .arg("version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(|l| l.trim().to_string())
        });

    let status_out = Command::new(&cli).args(["status", "--json"]).output();
    match status_out {
        Ok(out) if out.status.success() || !out.stdout.is_empty() => {
            let raw = String::from_utf8_lossy(&out.stdout);
            parse_tailscale_status_json(&raw, Some(cli_str), version, settings, snapshot)
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            TailscaleStatusReport {
                installed: true,
                cli_path: Some(cli_str),
                version,
                backend_state: "Error".into(),
                running: false,
                tailnet_name: None,
                magic_dns_suffix: None,
                self_hostname: None,
                self_dns_name: None,
                self_ips: Vec::new(),
                active_exit_node_id: None,
                active_exit_node_name: None,
                peers: Vec::new(),
                online_peer_count: 0,
                exit_node_candidates: Vec::new(),
                coexistence_ready: settings.tailscale.enabled && settings.tailscale.bypass_cgnat,
                conflict_warnings: Vec::new(),
                error: Some(if err.is_empty() {
                    "Tailscale 服务未运行（请先打开 Tailscale App）".into()
                } else {
                    err
                }),
                generated_at: Utc::now(),
            }
        }
        Err(e) => TailscaleStatusReport {
            installed: true,
            cli_path: Some(cli_str),
            version,
            backend_state: "Error".into(),
            running: false,
            tailnet_name: None,
            magic_dns_suffix: None,
            self_hostname: None,
            self_dns_name: None,
            self_ips: Vec::new(),
            active_exit_node_id: None,
            active_exit_node_name: None,
            peers: Vec::new(),
            online_peer_count: 0,
            exit_node_candidates: Vec::new(),
            coexistence_ready: settings.tailscale.enabled && settings.tailscale.bypass_cgnat,
            conflict_warnings: Vec::new(),
            error: Some(e.to_string()),
            generated_at: Utc::now(),
        },
    }
}

pub fn parse_tailscale_status_json(
    raw: &str,
    cli_path: Option<String>,
    version: Option<String>,
    settings: &AppSettings,
    snapshot: &RuntimeSnapshot,
) -> TailscaleStatusReport {
    let parsed: Result<Value, _> = serde_json::from_str(raw);
    let Ok(json) = parsed else {
        return TailscaleStatusReport {
            installed: true,
            cli_path,
            version,
            backend_state: "Stopped".into(),
            running: false,
            tailnet_name: None,
            magic_dns_suffix: None,
            self_hostname: None,
            self_dns_name: None,
            self_ips: Vec::new(),
            active_exit_node_id: None,
            active_exit_node_name: None,
            peers: Vec::new(),
            online_peer_count: 0,
            exit_node_candidates: Vec::new(),
            coexistence_ready: settings.tailscale.enabled && settings.tailscale.bypass_cgnat,
            conflict_warnings: Vec::new(),
            error: Some(raw.trim().chars().take(240).collect()),
            generated_at: Utc::now(),
        };
    };

    let backend_state = json
        .get("BackendState")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();
    let running = backend_state == "Running";

    let tailnet_name = json
        .pointer("/CurrentTailnet/Name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let magic_dns_suffix = json
        .get("MagicDNSSuffix")
        .and_then(|v| v.as_str())
        .or_else(|| {
            json.pointer("/CurrentTailnet/MagicDNSSuffix")
                .and_then(|v| v.as_str())
        })
        .map(|s| s.trim_matches('.').to_string())
        .filter(|s| !s.is_empty());

    let self_hostname = json
        .pointer("/Self/HostName")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let self_dns_name = json
        .pointer("/Self/DNSName")
        .and_then(|v| v.as_str())
        .map(|s| s.trim_end_matches('.').to_string());
    let self_ips = json
        .pointer("/Self/TailscaleIPs")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let active_exit_node_id = json
        .pointer("/ExitNodeStatus/ID")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());

    let mut peers = Vec::new();
    let mut active_exit_node_name = None;
    if let Some(peer_map) = json.get("Peer").and_then(|v| v.as_object()) {
        for (key, pv) in peer_map {
            let id = pv
                .get("ID")
                .and_then(|v| v.as_str())
                .unwrap_or(key.as_str())
                .to_string();
            let hostname = pv
                .get("HostName")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let dns_name = pv
                .get("DNSName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim_end_matches('.')
                .to_string();
            let os = pv.get("OS").and_then(|v| v.as_str()).map(|s| s.to_string());
            let tailscale_ips = pv
                .get("TailscaleIPs")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let online = pv.get("Online").and_then(|v| v.as_bool()).unwrap_or(false);
            let active = pv.get("Active").and_then(|v| v.as_bool()).unwrap_or(false);
            let direct_addr = pv
                .get("CurAddr")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let relay = pv
                .get("Relay")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let rx_bytes = pv.get("RxBytes").and_then(|v| v.as_u64()).unwrap_or(0);
            let tx_bytes = pv.get("TxBytes").and_then(|v| v.as_u64()).unwrap_or(0);
            let exit_node_option = pv
                .get("ExitNodeOption")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let is_exit_node = pv
                .get("ExitNode")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || active_exit_node_id.as_deref() == Some(id.as_str());
            if is_exit_node {
                active_exit_node_name = Some(hostname.clone());
            }
            let tags = pv
                .get("Tags")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();

            peers.push(TailscalePeer {
                id,
                hostname,
                dns_name,
                os,
                tailscale_ips,
                online,
                active,
                direct_addr,
                relay,
                rx_bytes,
                tx_bytes,
                exit_node_option,
                is_exit_node,
                tags,
            });
        }
    }

    peers.sort_by(|a, b| {
        b.is_exit_node
            .cmp(&a.is_exit_node)
            .then_with(|| b.online.cmp(&a.online))
            .then_with(|| b.exit_node_option.cmp(&a.exit_node_option))
            .then_with(|| a.hostname.cmp(&b.hostname))
    });

    let online_peer_count = peers.iter().filter(|p| p.online).count();
    let exit_node_candidates: Vec<String> = peers
        .iter()
        .filter(|p| p.exit_node_option)
        .map(|p| {
            p.tailscale_ips
                .first()
                .cloned()
                .unwrap_or_else(|| p.hostname.clone())
        })
        .collect();

    // Evaluate NodalRoute <-> Tailscale coexistence & conflict status
    let mut conflict_warnings = Vec::new();
    let cgnat_bypassed = settings.tailscale.enabled && settings.tailscale.bypass_cgnat;
    let tun_excludes_ts = settings
        .tun
        .route_exclude_address
        .iter()
        .any(|c| c == "100.64.0.0/10");
    let sys_bypass_ts = settings
        .system_proxy_bypass
        .iter()
        .any(|b| b == "100.64.0.0/10" || b == "*.ts.net");

    if !cgnat_bypassed {
        conflict_warnings.push(
            "未开启 Tailscale CGNAT (100.64.0.0/10) 直连绕过：全局代理或 TUN 模式下可能导致 Tailnet 节点失联".into(),
        );
    }
    if !tun_excludes_ts {
        conflict_warnings
            .push("TUN 排除网段缺少 100.64.0.0/10，开启虚拟网卡时可能劫持 Tailscale 流量".into());
    }
    if !sys_bypass_ts {
        conflict_warnings
            .push("系统代理忽略列表缺少 *.ts.net / 100.64.0.0/10，浏览器访问内网服务可能误走代理".into());
    }
    if running
        && active_exit_node_id.is_some()
        && matches!(snapshot.tun, TunState::Active { .. })
    {
        conflict_warnings.push(
            "检测到 Tailscale Exit Node 与 NodalRoute TUN 同时激活，易引发双重隧道或路由环路，建议二选一".into(),
        );
    }
    if running && settings.dns_override.enabled && !settings.tailscale.route_magic_dns {
        conflict_warnings.push(
            "已启用托管 DNS 但未开启 MagicDNS 分流，可能导致 *.ts.net 内网域名无法解析".into(),
        );
    }

    let coexistence_ready = cgnat_bypassed && tun_excludes_ts && sys_bypass_ts;

    TailscaleStatusReport {
        installed: true,
        cli_path,
        version,
        backend_state,
        running,
        tailnet_name,
        magic_dns_suffix,
        self_hostname,
        self_dns_name,
        self_ips,
        active_exit_node_id,
        active_exit_node_name,
        peers,
        online_peer_count,
        exit_node_candidates,
        coexistence_ready,
        conflict_warnings,
        error: None,
        generated_at: Utc::now(),
    }
}

/// Pings a Tailscale peer (`tailscale ping -c 1 --timeout 3s <target>`) to verify P2P Direct vs DERP relay.
pub fn tailscale_ping_peer(target: &str) -> RouteResult<TailscalePingResult> {
    let clean = target.trim();
    if clean.is_empty() || clean.starts_with('-') {
        return Err(RouteError::new(
            FailureStage::ApiProbe,
            "Invalid Tailscale peer target",
        ));
    }
    let cli = find_tailscale_cli().ok_or_else(|| {
        RouteError::new(FailureStage::ApiProbe, "未检测到本机安装 Tailscale CLI")
    })?;
    let out = Command::new(&cli)
        .args(["ping", "-c", "1", "--timeout", "3s", clean])
        .output()
        .map_err(|e| RouteError::new(FailureStage::ApiProbe, e.to_string()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let combined = format!("{stdout}\n{stderr}").trim().to_string();

    let via = if combined.contains("via DERP(") {
        let code = combined
            .split("via DERP(")
            .nth(1)
            .and_then(|s| s.split(')').next())
            .unwrap_or("DERP");
        format!("DERP 中继 ({code})")
    } else if combined.contains("via ") {
        let addr = combined
            .split("via ")
            .nth(1)
            .and_then(|s| s.split(" in ").next())
            .unwrap_or("Direct");
        format!("P2P 直连 ({addr})")
    } else {
        "未知".into()
    };

    let latency_ms = combined
        .split(" in ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|token| {
            if let Some(ms) = token.strip_suffix("ms") {
                ms.parse::<f64>().ok()
            } else if let Some(us) = token.strip_suffix("µs").or_else(|| token.strip_suffix("us"))
            {
                us.parse::<f64>().ok().map(|v| v / 1000.0)
            } else if let Some(sec) = token.strip_suffix('s') {
                sec.parse::<f64>().ok().map(|v| v * 1000.0)
            } else {
                None
            }
        });

    Ok(TailscalePingResult {
        target: clean.to_string(),
        reachable: out.status.success() && combined.contains("pong from"),
        via,
        latency_ms,
        raw_output: combined,
    })
}

/// Selects or clears a Tailscale Exit Node (`tailscale set --exit-node=<ip-or-empty>`).
pub fn tailscale_set_exit_node(exit_node: Option<&str>) -> RouteResult<()> {
    let cli = find_tailscale_cli().ok_or_else(|| {
        RouteError::new(FailureStage::ApiProbe, "未检测到本机安装 Tailscale CLI")
    })?;
    let arg = match exit_node.map(str::trim).filter(|s| !s.is_empty()) {
        Some(node) if !node.starts_with('-') => format!("--exit-node={node}"),
        Some(_) => {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                "Invalid exit node identifier",
            ));
        }
        None => "--exit-node=".to_string(),
    };
    let out = Command::new(&cli)
        .args(["set", &arg])
        .output()
        .map_err(|e| RouteError::new(FailureStage::ApiProbe, e.to_string()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(
            RouteError::new(FailureStage::ApiProbe, "切换 Tailscale Exit Node 失败")
                .with_detail(stderr),
        );
    }
    Ok(())
}

/// Connects or disconnects Tailscale (`tailscale up` / `tailscale down`).
pub fn tailscale_set_connected(connect: bool) -> RouteResult<()> {
    let cli = find_tailscale_cli().ok_or_else(|| {
        RouteError::new(FailureStage::ApiProbe, "未检测到本机安装 Tailscale CLI")
    })?;
    let sub = if connect { "up" } else { "down" };
    let out = Command::new(&cli)
        .arg(sub)
        .output()
        .map_err(|e| RouteError::new(FailureStage::ApiProbe, e.to_string()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(RouteError::new(
            FailureStage::ApiProbe,
            format!("执行 tailscale {sub} 失败"),
        )
        .with_detail(stderr));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tailscale_status_json_and_detects_tun_exit_node_conflict() {
        let sample = r#"{
            "BackendState": "Running",
            "MagicDNSSuffix": "tail9f2a1.ts.net",
            "CurrentTailnet": { "Name": "ziy.github", "MagicDNSSuffix": "tail9f2a1.ts.net" },
            "Self": {
                "HostName": "macbook-pro",
                "DNSName": "macbook-pro.tail9f2a1.ts.net.",
                "TailscaleIPs": ["100.64.1.10", "fd7a:115c:a1e0::10"]
            },
            "ExitNodeStatus": { "ID": "node-home" },
            "Peer": {
                "key-1": {
                    "ID": "node-home",
                    "HostName": "us-home-mac",
                    "DNSName": "us-home-mac.tail9f2a1.ts.net.",
                    "OS": "macOS",
                    "TailscaleIPs": ["100.64.1.20"],
                    "Online": true,
                    "Active": true,
                    "CurAddr": "73.12.34.56:41641",
                    "Relay": "sjc",
                    "RxBytes": 102400,
                    "TxBytes": 51200,
                    "ExitNodeOption": true,
                    "ExitNode": true
                }
            }
        }"#;
        let settings = AppSettings::default();
        let snap = RuntimeSnapshot {
            tun: TunState::Active {
                provider: "launchd_helper".into(),
                interface_name: "utun9".into(),
                stack: "mixed".into(),
                pid: Some(1234),
                mixed_port: None,
            },
            ..Default::default()
        };
        let report = parse_tailscale_status_json(sample, None, Some("1.82.0".into()), &settings, &snap);
        assert!(report.running);
        assert_eq!(report.magic_dns_suffix.as_deref(), Some("tail9f2a1.ts.net"));
        assert_eq!(report.peers.len(), 1);
        assert_eq!(report.active_exit_node_name.as_deref(), Some("us-home-mac"));
        assert!(report.coexistence_ready);
        assert!(
            report
                .conflict_warnings
                .iter()
                .any(|w| w.contains("Exit Node") && w.contains("TUN"))
        );
    }
}
