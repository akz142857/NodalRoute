use std::process::Command;

use chrono::Utc;
use core_model::{
    AppSettings, CheckStatus, FailureStage, FirewallStatus, LocalNetworkSnapshot, RouteError,
    RouteResult, SecurityCheckItem, SocketsSnapshot, StealthAuditReport, TailscaleStatusReport,
};

const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

pub fn read_macos_firewall_status() -> FirewallStatus {
    let run_flag = |flag: &'static str| -> String {
        Command::new(SOCKETFILTERFW)
            .arg(flag)
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    let (global_out, stealth_out, block_out) = std::thread::scope(|s| {
        let h1 = s.spawn(|| run_flag("--getglobalstate"));
        let h2 = s.spawn(|| run_flag("--getstealthmode"));
        let h3 = s.spawn(|| run_flag("--getblockall"));
        (
            h1.join().unwrap_or_default(),
            h2.join().unwrap_or_default(),
            h3.join().unwrap_or_default(),
        )
    });

    parse_socketfilterfw_outputs(&global_out, &stealth_out, &block_out)
}

pub fn parse_socketfilterfw_outputs(
    global_out: &str,
    stealth_out: &str,
    block_out: &str,
) -> FirewallStatus {
    // Invariant I26: Never match substring `"on"` inside unrelated words like
    // `"connections"` or `"non-essential"`; match explicit firewall state phrases only.
    let parse_flag = |s: &str| -> Option<bool> {
        let low = s.to_ascii_lowercase();
        let has_disabled = low.contains("disabled")
            || low.contains("state = 0")
            || low.contains(" is off")
            || low.contains("mode off")
            || low.trim() == "off";
        let has_enabled = low.contains("enabled")
            || low.contains("state = 1")
            || low.contains("state = 2")
            || low.contains(" is on")
            || low.contains("mode on")
            || low.trim() == "on";
        if has_disabled {
            Some(false)
        } else if has_enabled {
            Some(true)
        } else {
            None
        }
    };

    let global_enabled = parse_flag(global_out);
    let stealth_mode = parse_flag(stealth_out);
    let block_all_incoming = parse_flag(block_out);

    let raw_summary = [global_out, stealth_out]
        .iter()
        .filter(|s| !s.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" | ");

    FirewallStatus {
        global_enabled,
        stealth_mode,
        block_all_incoming,
        raw_summary,
    }
}

/// Toggles macOS Application Firewall and Stealth Mode via standard macOS administrator authorization prompt.
pub fn set_macos_stealth_firewall(enable_firewall: bool, enable_stealth: bool) -> RouteResult<FirewallStatus> {
    let fw_arg = if enable_firewall { "on" } else { "off" };
    let stealth_arg = if enable_stealth { "on" } else { "off" };
    let shell_cmd = format!(
        "{SOCKETFILTERFW} --setglobalstate {fw_arg} && {SOCKETFILTERFW} --setstealthmode {stealth_arg}"
    );
    let script = format!(
        "do shell script \"{shell_cmd}\" with administrator privileges"
    );
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| RouteError::new(FailureStage::SystemProxyWrite, e.to_string()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(RouteError::new(
            FailureStage::SystemProxyWrite,
            "设置 macOS 防火墙/隐身模式失败或用户取消授权",
        )
        .with_detail(stderr));
    }
    Ok(read_macos_firewall_status())
}

pub fn audit_local_stealth(
    settings: &AppSettings,
    local_net: &LocalNetworkSnapshot,
    sockets: &SocketsSnapshot,
    tailscale: &TailscaleStatusReport,
) -> StealthAuditReport {
    let firewall = read_macos_firewall_status();
    let mut checks = Vec::new();
    let mut score: i32 = 100;

    // 1. macOS Firewall
    match firewall.global_enabled {
        Some(true) => checks.push(SecurityCheckItem {
            id: "macos_firewall".into(),
            category: "本机隐身".into(),
            title: "macOS 应用防火墙".into(),
            status: CheckStatus::Ok,
            detail: "已开启，未授权入站连接将被拦截".into(),
            action_hint: None,
        }),
        Some(false) => {
            score -= 22;
            checks.push(SecurityCheckItem {
                id: "macos_firewall".into(),
                category: "本机隐身".into(),
                title: "macOS 应用防火墙".into(),
                status: CheckStatus::Error,
                detail: "当前处于关闭状态，公共 Wi-Fi 下暴露面较大".into(),
                action_hint: Some("点击「一键开启防火墙 + 隐身模式」".into()),
            });
        }
        None => checks.push(SecurityCheckItem {
            id: "macos_firewall".into(),
            category: "本机隐身".into(),
            title: "macOS 应用防火墙".into(),
            status: CheckStatus::Warning,
            detail: "无法读取防火墙状态".into(),
            action_hint: None,
        }),
    }

    // 2. Stealth Mode (Drop ICMP Ping / unsolicited scans)
    match firewall.stealth_mode {
        Some(true) => checks.push(SecurityCheckItem {
            id: "stealth_mode".into(),
            category: "本机隐身".into(),
            title: "macOS 隐身模式 (Stealth Mode)".into(),
            status: CheckStatus::Ok,
            detail: "已启用，本机拒绝回应 ICMP Ping 与端口扫描探测".into(),
            action_hint: None,
        }),
        Some(false) => {
            score -= 18;
            checks.push(SecurityCheckItem {
                id: "stealth_mode".into(),
                category: "本机隐身".into(),
                title: "macOS 隐身模式 (Stealth Mode)".into(),
                status: CheckStatus::Warning,
                detail: "未启用，局域网设备可通过 Ping/端口探测发现本机".into(),
                action_hint: Some("推荐开启隐身模式以隐藏本机局域网指纹".into()),
            });
        }
        None => {}
    }

    // 3. LAN-exposed 0.0.0.0 listening ports (excluding standard Apple system daemons)
    let risky_exposed: Vec<_> = sockets
        .listening
        .iter()
        .filter(|s| {
            s.exposed_lan
                && s.state == "LISTEN"
                && !s.process_name.to_ascii_lowercase().contains("controlce")
                && !s.process_name.to_ascii_lowercase().contains("rapportd")
        })
        .collect();
    if risky_exposed.is_empty() {
        checks.push(SecurityCheckItem {
            id: "lan_ports".into(),
            category: "端口暴露".into(),
            title: "局域网开放监听端口 (0.0.0.0)".into(),
            status: CheckStatus::Ok,
            detail: "未发现非系统服务绑定全网卡暴露到局域网".into(),
            action_hint: None,
        });
    } else {
        score -= (risky_exposed.len() as i32 * 8).min(24);
        let sample = risky_exposed
            .iter()
            .take(4)
            .map(|s| format!("{}:{}", s.process_name, s.local_port))
            .collect::<Vec<_>>()
            .join(", ");
        checks.push(SecurityCheckItem {
            id: "lan_ports".into(),
            category: "端口暴露".into(),
            title: "局域网开放监听端口 (0.0.0.0)".into(),
            status: CheckStatus::Warning,
            detail: format!("发现 {} 个服务监听全网卡：{}", risky_exposed.len(), sample),
            action_hint: Some("在「进程与端口」页核查，公共 Wi-Fi 下建议改为仅监听 127.0.0.1".into()),
        });
    }

    // 4. Gateway ARP MITM check
    match local_net.mitm_check.status {
        CheckStatus::Ok => checks.push(SecurityCheckItem {
            id: "gateway_mitm".into(),
            category: "局域网安全".into(),
            title: "网关 ARP 防中间人检验".into(),
            status: CheckStatus::Ok,
            detail: local_net.mitm_check.summary.clone(),
            action_hint: None,
        }),
        CheckStatus::Warning => {
            score -= 10;
            checks.push(SecurityCheckItem {
                id: "gateway_mitm".into(),
                category: "局域网安全".into(),
                title: "网关 ARP 防中间人检验".into(),
                status: CheckStatus::Warning,
                detail: local_net.mitm_check.summary.clone(),
                action_hint: Some("若在公共 Wi-Fi 请开启代理 + 加密 DNS 防止流量窃听".into()),
            });
        }
        CheckStatus::Error => {
            score -= 30;
            checks.push(SecurityCheckItem {
                id: "gateway_mitm".into(),
                category: "局域网安全".into(),
                title: "网关 ARP 防中间人检验".into(),
                status: CheckStatus::Error,
                detail: local_net.mitm_check.summary.clone(),
                action_hint: Some("疑似存在 ARP 欺骗，请立即开启代理加密通道或断开当前 Wi-Fi".into()),
            });
        }
    }

    // 5. DNS encryption & IPv6 leak posture
    if settings.dns_override.enabled && !settings.enable_ipv6 {
        checks.push(SecurityCheckItem {
            id: "dns_privacy".into(),
            category: "流量隐藏".into(),
            title: "加密 DNS 与 IPv6 防侧漏".into(),
            status: CheckStatus::Ok,
            detail: "已启用托管 DoH 防泄漏且关闭 IPv6 侧漏".into(),
            action_hint: None,
        });
    } else {
        score -= 12;
        checks.push(SecurityCheckItem {
            id: "dns_privacy".into(),
            category: "流量隐藏".into(),
            title: "加密 DNS 与 IPv6 防侧漏".into(),
            status: CheckStatus::Warning,
            detail: format!(
                "托管 DNS={} · IPv6={}",
                if settings.dns_override.enabled { "开" } else { "关" },
                if settings.enable_ipv6 { "开" } else { "关" }
            ),
            action_hint: Some("点击「公共 Wi-Fi 一键隐身加固」自动开启托管 DoH 与防侧漏".into()),
        });
    }

    // 6. LAN proxy exposure check
    if settings.allow_lan {
        score -= 8;
        checks.push(SecurityCheckItem {
            id: "allow_lan".into(),
            category: "代理安全".into(),
            title: "代理混合端口局域网共享".into(),
            status: CheckStatus::Warning,
            detail: format!("allow_lan 已开启（端口 {} 允许同网段设备接入）", settings.mixed_port),
            action_hint: Some("公共 Wi-Fi 下务必关闭「允许局域网设备接入」".into()),
        });
    } else {
        checks.push(SecurityCheckItem {
            id: "allow_lan".into(),
            category: "代理安全".into(),
            title: "代理混合端口绑定".into(),
            status: CheckStatus::Ok,
            detail: format!("仅监听 127.0.0.1:{}，不向局域网暴露", settings.mixed_port),
            action_hint: None,
        });
    }

    // 7. Tailscale coexistence check (when Tailscale is installed)
    if tailscale.installed && tailscale.running {
        if tailscale.conflict_warnings.is_empty() && tailscale.coexistence_ready {
            checks.push(SecurityCheckItem {
                id: "tailscale_coexist".into(),
                category: "Tailscale 协同".into(),
                title: "Tailscale 共存与 MagicDNS".into(),
                status: CheckStatus::Ok,
                detail: format!(
                    "兼容设置检查通过，实际服务尚未验证（{}）",
                    tailscale.backend_state
                ),
                action_hint: None,
            });
        } else {
            if !tailscale.conflict_warnings.is_empty() {
                score -= 8;
            }
            checks.push(SecurityCheckItem {
                id: "tailscale_coexist".into(),
                category: "Tailscale 协同".into(),
                title: "Tailscale 共存与冲突提醒".into(),
                status: CheckStatus::Warning,
                detail: tailscale
                    .conflict_warnings
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "信息不足，尚未确认兼容性。".into()),
                action_hint: Some("请打开「Tailscale 组网」刷新并查看详情。".into()),
            });
        }
    }

    let final_score = score.clamp(0, 100) as u8;
    let grade = match final_score {
        90..=100 => "极佳（强隐身）",
        75..=89 => "良好",
        55..=74 => "存在暴露面",
        _ => "高风险",
    }
    .to_string();

    StealthAuditReport {
        score: final_score,
        grade,
        firewall,
        exposed_lan_ports: risky_exposed.len(),
        checks,
        generated_at: Utc::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socketfilterfw_outputs() {
        let fw = parse_socketfilterfw_outputs(
            "Firewall is enabled. (State = 1)",
            "Firewall stealth mode is on",
            "Block all non-essential incoming connections is disabled",
        );
        assert_eq!(fw.global_enabled, Some(true));
        assert_eq!(fw.stealth_mode, Some(true));
        assert_eq!(fw.block_all_incoming, Some(false));

        // I26 regression: "connections" / "non-essential" / "permission" must never match "on"
        let disabled = parse_socketfilterfw_outputs(
            "Firewall is disabled. (State = 0)",
            "Permission denied reading configuration",
            "Block all non-essential incoming connections (State = 0)",
        );
        assert_eq!(disabled.global_enabled, Some(false));
        assert_eq!(disabled.stealth_mode, None);
        assert_eq!(disabled.block_all_incoming, Some(false));
    }
}
