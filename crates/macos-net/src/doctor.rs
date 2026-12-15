use std::process::Command;

use chrono::Utc;
use core_model::{CheckStatus, DoctorCheckItem, DoctorReport, RuntimeSnapshot};

/// Reads the current Wi-Fi SSID on macOS if connected.
pub fn current_wifi_ssid() -> Option<String> {
    let out = Command::new("ipconfig")
        .args(["getsummary", "en0"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SSID : ") {
            let ssid = rest.trim();
            if !ssid.is_empty() && ssid != "<redacted>" {
                return Some(ssid.to_string());
            }
        }
    }
    None
}

/// Runs Network Doctor comparing expected NodalRoute runtime snapshot against live macOS state.
pub fn run_network_doctor(
    snapshot: &RuntimeSnapshot,
    live_services: &[core_model::NetworkServiceProxy],
) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Kernel readiness vs routing state
    let kernel_item = if snapshot.kernel_ready {
        DoctorCheckItem {
            id: "kernel".into(),
            title: "sing-box 内核状态".into(),
            status: CheckStatus::Ok,
            expected: "sing-box 已就绪且 Clash API 可达".into(),
            actual: "运行中且健康探针通过".into(),
            fix_hint: None,
        }
    } else if snapshot.traffic_routed {
        DoctorCheckItem {
            id: "kernel".into(),
            title: "sing-box 内核状态".into(),
            status: CheckStatus::Error,
            expected: "流量已接入时内核必须运行".into(),
            actual: "系统代理或 TUN 仍处于开启状态，但内核未就绪".into(),
            fix_hint: Some("点击「一键恢复网络」还原系统代理或重启内核".into()),
        }
    } else {
        DoctorCheckItem {
            id: "kernel".into(),
            title: "sing-box 内核状态".into(),
            status: CheckStatus::Ok,
            expected: "内核未启动（待机）".into(),
            actual: "Stopped".into(),
            fix_hint: None,
        }
    };
    checks.push(kernel_item);

    // 2. macOS scutil --proxy alignment
    let active_proxies: Vec<String> = live_services
        .iter()
        .filter(|s| s.http_enabled || s.https_enabled || s.socks_enabled)
        .map(|s| {
            format!(
                "{} (HTTP={}:{}, SOCKS={}:{})",
                s.service_name,
                s.http_host.as_deref().unwrap_or("-"),
                s.http_port.unwrap_or(0),
                s.socks_host.as_deref().unwrap_or("-"),
                s.socks_port.unwrap_or(0)
            )
        })
        .collect();

    let proxy_check = match &snapshot.system_proxy {
        core_model::SystemProxyState::Active { mixed_port, .. } => {
            let matching = live_services.iter().any(|s| {
                s.http_enabled
                    && s.http_port == Some(*mixed_port)
                    && s.http_host.as_deref() == Some("127.0.0.1")
            });
            if matching {
                DoctorCheckItem {
                    id: "sysproxy".into(),
                    title: "macOS 系统代理真值对账".into(),
                    status: CheckStatus::Ok,
                    expected: format!("127.0.0.1:{mixed_port}"),
                    actual: active_proxies.join("; "),
                    fix_hint: None,
                }
            } else {
                DoctorCheckItem {
                    id: "sysproxy".into(),
                    title: "macOS 系统代理真值对账".into(),
                    status: CheckStatus::Error,
                    expected: format!("127.0.0.1:{mixed_port}"),
                    actual: if active_proxies.is_empty() {
                        "未检测到激活的系统代理".into()
                    } else {
                        active_proxies.join("; ")
                    },
                    fix_hint: Some("系统代理可能被外部工具改写或未生效，请重新应用或执行恢复".into()),
                }
            }
        }
        core_model::SystemProxyState::Conflict { conflicts } => DoctorCheckItem {
            id: "sysproxy".into(),
            title: "macOS 系统代理真值对账".into(),
            status: CheckStatus::Warning,
            expected: "无外部代理冲突".into(),
            actual: format!("检测到 {} 项外部修改冲突", conflicts.len()),
            fix_hint: Some("检查是否同时运行了其他 VPN/代理，确认后可选择强制恢复或放弃接管".into()),
        },
        _ => DoctorCheckItem {
            id: "sysproxy".into(),
            title: "macOS 系统代理真值对账".into(),
            status: if active_proxies.is_empty() {
                CheckStatus::Ok
            } else {
                CheckStatus::Warning
            },
            expected: "NodalRoute 未接管系统代理".into(),
            actual: if active_proxies.is_empty() {
                "无活跃代理".into()
            } else {
                format!("存在非 NodalRoute 代理: {}", active_proxies.join("; "))
            },
            fix_hint: if active_proxies.is_empty() {
                None
            } else {
                Some("若刚经历异常崩溃且无法上网，请使用 Panic Reset 清理残留代理".into())
            },
        },
    };
    checks.push(proxy_check);

    // 3. Default route & DNS presence
    let dns_summary = read_scutil_dns_summary();
    checks.push(DoctorCheckItem {
        id: "dns".into(),
        title: "macOS 系统 DNS 状态".into(),
        status: if dns_summary.is_empty() {
            CheckStatus::Warning
        } else {
            CheckStatus::Ok
        },
        expected: "至少存在可用解析器".into(),
        actual: if dns_summary.is_empty() {
            "未检测到活跃 nameserver".into()
        } else {
            dns_summary
        },
        fix_hint: None,
    });

    // 4. utun check when TUN is supposed to be disabled vs active
    let utuns = list_active_utun_with_ipv4();
    let tun_check = match &snapshot.tun {
        core_model::TunState::Active { interface_name, .. } => DoctorCheckItem {
            id: "tun".into(),
            title: "TUN 虚拟网卡与路由".into(),
            status: if utuns.iter().any(|u| u.contains(interface_name)) || !utuns.is_empty() {
                CheckStatus::Ok
            } else {
                CheckStatus::Error
            },
            expected: format!("虚拟网卡 {interface_name} 活跃"),
            actual: if utuns.is_empty() {
                "未发现带 IPv4 地址的 utun 接口".into()
            } else {
                utuns.join(", ")
            },
            fix_hint: None,
        },
        _ => DoctorCheckItem {
            id: "tun".into(),
            title: "TUN 虚拟网卡与路由".into(),
            status: CheckStatus::Ok,
            expected: "NodalRoute TUN 未启用".into(),
            actual: if utuns.is_empty() {
                "无活跃 TUN 地址".into()
            } else {
                format!("系统存在其他 utun: {}", utuns.join(", "))
            },
            fix_hint: None,
        },
    };
    checks.push(tun_check);

    let overall = if checks.iter().any(|c| c.status == CheckStatus::Error) {
        CheckStatus::Error
    } else if checks.iter().any(|c| c.status == CheckStatus::Warning) {
        CheckStatus::Warning
    } else {
        CheckStatus::Ok
    };

    DoctorReport {
        overall,
        checks,
        generated_at: Utc::now().to_rfc3339(),
    }
}

fn read_scutil_dns_summary() -> String {
    let Ok(out) = Command::new("scutil").arg("--dns").output() else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut servers = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(ip) = t.strip_prefix("nameserver[0] : ") {
            let s = ip.trim().to_string();
            if !servers.contains(&s) {
                servers.push(s);
            }
            if servers.len() >= 3 {
                break;
            }
        }
    }
    servers.join(", ")
}

fn list_active_utun_with_ipv4() -> Vec<String> {
    let Ok(out) = Command::new("ifconfig").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut found = Vec::new();
    let mut current_utun: Option<String> = None;
    for line in text.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            current_utun = if line.starts_with("utun") {
                line.split(':').next().map(|s| s.to_string())
            } else {
                None
            };
        } else if let Some(ref iface) = current_utun {
            if line.trim_start().starts_with("inet ") {
                found.push(iface.clone());
            }
        }
    }
    found
}
