#[cfg(unix)]
use std::process::Command;

use chrono::Utc;
use core_model::{CheckStatus, DoctorCheckItem, DoctorReport, RuntimeSnapshot};

#[cfg(unix)]
fn detect_wifi_bsd_device() -> String {
    if let Ok(out) = Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut is_wifi = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(port) = trimmed.strip_prefix("Hardware Port:") {
                is_wifi = port.to_ascii_lowercase().contains("wi-fi")
                    || port.to_ascii_lowercase().contains("airport");
            } else if is_wifi && let Some(dev) = trimmed.strip_prefix("Device:") {
                let dev = dev.trim();
                if !dev.is_empty() {
                    return dev.to_string();
                }
            }
        }
    }
    "en0".to_string()
}

#[cfg(windows)]
pub fn current_wifi_ssid() -> Option<String> {
    None
}

#[cfg(unix)]
/// Reads the current Wi-Fi SSID on macOS if connected.
pub fn current_wifi_ssid() -> Option<String> {
    let dev = detect_wifi_bsd_device();
    let out = Command::new("/usr/sbin/ipconfig")
        .args(["getsummary", &dev])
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

pub fn inspect(
    snapshot: &RuntimeSnapshot,
    services: Option<&[core_model::NetworkServiceProxy]>,
    ledger: Option<&core_model::RecoveryLedger>,
) -> DoctorReport {
    use CheckStatus::{Error, Ok as Pass, Warning};
    use core_model::{KernelState, SystemProxyState, TunState};
    let mut checks = Vec::new();
    let mut check =
        |id: &str, title: &str, status, expected: &str, actual: &str, hint: Option<&str>| {
            checks.push(DoctorCheckItem {
                id: id.into(),
                title: title.into(),
                status,
                expected: expected.into(),
                actual: actual.into(),
                fix_hint: hint.map(str::to_owned),
            });
        };
    let has_network = services.is_some_and(|list| list.iter().any(|s| s.is_active));
    let route = crate::sysproxy::read_primary_interface_via_sc();
    check(
        "network",
        "网络服务",
        if has_network && route.is_some() {
            Pass
        } else {
            Warning
        },
        if cfg!(windows) {
            "WinINet"
        } else {
            "已启用网络服务且存在 IPv4 默认接口"
        },
        if !has_network {
            "无法确认活动网络服务"
        } else {
            route.as_deref().unwrap_or("无法确认 IPv4 默认接口")
        },
        None,
    );

    let port = match (&snapshot.kernel, &snapshot.tun) {
        (_, TunState::Active { mixed_port, .. }) => *mixed_port,
        (KernelState::Running { mixed_port, .. }, _) if snapshot.kernel_ready => Some(*mixed_port),
        _ => None,
    };
    let expects_listener = matches!(snapshot.kernel, KernelState::Running { .. })
        || matches!(snapshot.system_proxy, SystemProxyState::Active { .. })
        || matches!(snapshot.tun, TunState::Active { .. });
    let listening = port.and_then(listener_state);
    let (status, actual, hint) = if listening == Some(true) {
        (Pass, "本机端口接受连接", None)
    } else if expects_listener && listening == Some(false) {
        (
            Error,
            "本机端口无响应",
            Some("检查内核日志，确认后重新启动内核"),
        )
    } else if expects_listener {
        (Warning, "无法确认代理监听", Some("检查内核与虚拟网卡状态"))
    } else {
        (Pass, "内核待机", None)
    };
    check(
        "kernel",
        "本机代理监听",
        status,
        "运行时混合端口可连接",
        actual,
        hint,
    );

    let (status, actual, hint) = match (services, &snapshot.system_proxy) {
        (None, _) => (
            Warning,
            "无法读取系统代理或恢复记录",
            Some("检查权限后重试，现有设置保持不变"),
        ),
        (_, SystemProxyState::Conflict { .. }) => (
            Warning,
            "系统代理已发生外部变更",
            Some("已保留当前设置，请检查代理选项"),
        ),
        (
            Some(live),
            SystemProxyState::Active {
                services,
                mixed_port,
                ..
            },
        ) => {
            if ledger.is_some_and(|l| {
                owned(l, live)
                    && l.services.len() == services.len()
                    && l.services.iter().all(|r| {
                        services.contains(&r.service_name)
                            && r.written.http_port == Some(*mixed_port)
                    })
            }) && port == Some(*mixed_port)
            {
                (Pass, "代理、自动配置和绕过列表与接管记录一致", None)
            } else {
                (
                    Error,
                    "当前设置与接管记录或监听端口不一致",
                    Some("检查代理选项，保留其他应用的设置"),
                )
            }
        }
        (Some(live), _) if ledger.is_some_and(|l| owned(l, live)) => (
            Warning,
            "仍有本应用写入的代理设置",
            Some("检查原始设置是否需要恢复"),
        ),
        (Some(live), _)
            if live.iter().any(|s| {
                s.is_active
                    && (s.http_enabled || s.https_enabled || s.socks_enabled || s.pac_enabled)
            }) =>
        {
            (
                Warning,
                "其他代理设置正在使用",
                Some("已保留当前设置，请检查代理选项"),
            )
        }
        (_, SystemProxyState::Error { .. }) | (_, SystemProxyState::AuthCancelled { .. }) => (
            Warning,
            "未能确认代理状态",
            Some("检查权限后重试，现有设置保持不变"),
        ),
        _ => (Pass, "未接管系统代理", None),
    };
    check(
        "sysproxy",
        "系统代理归属",
        status,
        "与接管记录一致或未接管",
        actual,
        hint,
    );

    #[cfg(unix)]
    {
        let dns = read_scutil_dns_summary();
        check(
            "dns",
            "系统 DNS 配置",
            if dns.is_empty() { Warning } else { Pass },
            "存在解析器，连通性需单独验证",
            if dns.is_empty() {
                "无法确认解析器配置"
            } else {
                &dns
            },
            None,
        );

        let utuns = list_active_utun_with_ipv4();
        let (status, actual) = match (&snapshot.tun, utuns) {
            (_, None) => (Warning, "无法读取网卡状态"),
            (TunState::Active { interface_name, .. }, Some(list))
                if list.contains(interface_name) =>
            {
                (Pass, "已找到对应网卡和 IPv4 地址")
            }
            (TunState::Active { .. }, _) => (Error, "未找到对应网卡或 IPv4 地址"),
            (TunState::Disabled, _) => (Pass, "本应用未启用 TUN"),
            _ => (Warning, "请检查虚拟网卡状态"),
        };
        check(
            "tun",
            "TUN 虚拟网卡",
            status,
            "网卡名称和运行状态一致",
            actual,
            None,
        );
    }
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

// A failed probe is not proof of an unused port. Only an explicit refusal
// can qualify a local listener for recovery.
fn classify_listener<T>(result: std::io::Result<T>) -> Option<bool> {
    match result {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Some(false),
        Err(_) => None,
    }
}

pub fn listener_state(port: u16) -> Option<bool> {
    classify_listener(std::net::TcpStream::connect_timeout(
        &([127, 0, 0, 1], port).into(),
        std::time::Duration::from_millis(300),
    ))
}

pub fn owned(
    ledger: &core_model::RecoveryLedger,
    live: &[core_model::NetworkServiceProxy],
) -> bool {
    let mut seen = std::collections::HashSet::new();
    !ledger.services.is_empty()
        && ledger.services.iter().all(|r| {
            if r.service_id.is_empty() || !seen.insert(&r.service_id) {
                return false;
            }
            let mut candidates = live.iter().filter(|s| s.service_id == r.service_id);
            candidates.next().is_some_and(|s| {
                s.service_name == r.service_name
                    && crate::ledger::detect_service_conflicts(r, s).is_empty()
            }) && candidates.next().is_none()
        })
}

#[cfg(unix)]
fn read_scutil_dns_summary() -> String {
    let Ok(out) = Command::new("scutil").arg("--dns").output() else {
        return String::new();
    };
    if !out.status.success() {
        return String::new();
    }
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

#[cfg(unix)]
fn list_active_utun_with_ipv4() -> Option<Vec<String>> {
    let out = Command::new("ifconfig").output().ok()?;
    if !out.status.success() {
        return None;
    }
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
        } else if let Some(ref iface) = current_utun
            && line.trim_start().starts_with("inet ")
        {
            found.push(iface.clone());
        }
    }
    Some(found)
}

#[test]
fn only_refusal_proves_a_closed_listener() {
    use std::io::ErrorKind::*;
    assert_eq!(classify_listener(Ok(())), Some(true));
    assert_eq!(
        classify_listener::<()>(Err(ConnectionRefused.into())),
        Some(false)
    );
    for e in [TimedOut, PermissionDenied, Interrupted, Other] {
        assert_eq!(classify_listener::<()>(Err(e.into())), None);
    }
}
