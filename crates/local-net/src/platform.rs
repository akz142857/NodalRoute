use std::path::Path;
use std::process::Command;

use chrono::Utc;
use core_model::{NetworkCommandResult, NetworkToolItem, NetworkToolchainReport};

/// Resolves a CLI binary directly via explicit paths + `PATH` scan without spawning `which`.
fn locate_binary(name: &str, extra_paths: &[&str]) -> Option<String> {
    fn is_executable(path: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            (meta.permissions().mode() & 0o111) != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    for p in extra_paths {
        let path = Path::new(p);
        if is_executable(path) {
            return Some((*p).to_string());
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(name);
            if is_executable(&cand) {
                return Some(cand.to_string_lossy().into_owned());
            }
            #[cfg(target_os = "windows")]
            {
                let exe = dir.join(format!("{name}.exe"));
                if is_executable(&exe) {
                    return Some(exe.to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}

type ToolSpec<'a> = (&'a str, &'a str, &'a str, &'a [&'a str], Option<&'a str>);

/// Audits OS-native built-in network tools (prioritized first across macOS & Windows)
/// alongside optional modern network extensions (Tailscale, mtr, dig, nmap, cloudflared, trippy).
pub fn inspect_network_toolchain() -> NetworkToolchainReport {
    let platform = std::env::consts::OS.to_string();

    #[cfg(target_os = "windows")]
    let specs: Vec<ToolSpec<'_>> = vec![
        ("ipconfig", "builtin", "网卡配置与 DNS 缓存刷新", &[], None),
        ("netsh", "builtin", "Wi-Fi、接口与 Windows 防火墙控制", &[], None),
        ("route", "builtin", "IPv4/IPv6 系统路由表", &[], None),
        ("arp", "builtin", "局域网 ARP 邻居与防 MITM 基线", &[], None),
        ("netstat", "builtin", "监听端口与进程网络连接", &[], None),
        ("tracert", "builtin", "路由路径追踪", &[], None),
        ("powershell", "builtin", "系统代理与高级网络查询", &[], None),
        (
            "tailscale",
            "extension",
            "优先支持：Tailnet 组网与 Exit Node",
            &[r"C:\Program Files\Tailscale\tailscale.exe"],
            Some("winget install Tailscale.Tailscale"),
        ),
        (
            "curl",
            "extension",
            "HTTP/TLS 端点实证探测",
            &[],
            Some("Windows 10/11 已内置或 winget install cURL.cURL"),
        ),
        (
            "nmap",
            "extension",
            "进阶局域网端口与服务指纹扫描",
            &[],
            Some("winget install Insecure.Nmap"),
        ),
        (
            "trippy",
            "extension",
            "现代 Rust MTR 实时链路追踪",
            &[],
            Some("winget install fujiapple852.trippy"),
        ),
        (
            "cloudflared",
            "extension",
            "Cloudflare Tunnel / DoH 扩展工具",
            &[],
            Some("winget install Cloudflare.cloudflared"),
        ),
    ];

    #[cfg(not(target_os = "windows"))]
    let specs: Vec<ToolSpec<'_>> = vec![
        (
            "networksetup",
            "builtin",
            "macOS 网卡与系统代理原值读写",
            &["/usr/sbin/networksetup"],
            None,
        ),
        (
            "scutil",
            "builtin",
            "macOS 动态网络配置与 DNS 解析栈",
            &["/usr/sbin/scutil"],
            None,
        ),
        (
            "ifconfig",
            "builtin",
            "物理与虚拟网卡 (utun/en0) 状态",
            &["/sbin/ifconfig"],
            None,
        ),
        (
            "route",
            "builtin",
            "默认网关与内核路由表",
            &["/sbin/route"],
            None,
        ),
        (
            "lsof",
            "builtin",
            "进程监听端口与活跃外连审计",
            &["/usr/sbin/lsof"],
            None,
        ),
        (
            "arp",
            "builtin",
            "局域网 ARP 邻居与网关 MITM 校验",
            &["/usr/sbin/arp"],
            None,
        ),
        (
            "dns-sd",
            "builtin",
            "Bonjour / mDNS 局域网服务发现",
            &["/usr/bin/dns-sd"],
            None,
        ),
        (
            "traceroute",
            "builtin",
            "系统路由跳点追踪",
            &["/usr/sbin/traceroute"],
            None,
        ),
        (
            "openssl",
            "builtin",
            "TLS 证书链与加密套件审计",
            &["/usr/bin/openssl"],
            None,
        ),
        (
            "socketfilterfw",
            "builtin",
            "macOS 应用防火墙与隐身模式 (Stealth)",
            &["/usr/libexec/ApplicationFirewall/socketfilterfw"],
            None,
        ),
        (
            "tailscale",
            "extension",
            "优先支持：Tailnet 组网、MagicDNS 与 Exit Node",
            &[
                "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
                "/opt/homebrew/bin/tailscale",
                "/usr/local/bin/tailscale",
            ],
            Some("brew install --cask tailscale"),
        ),
        (
            "dig",
            "extension",
            "高精度 DNS 记录与链路查询",
            &["/usr/bin/dig", "/opt/homebrew/bin/dig"],
            Some("brew install bind"),
        ),
        (
            "mtr",
            "extension",
            "连续路由丢包与抖动分析",
            &["/opt/homebrew/sbin/mtr", "/usr/local/sbin/mtr"],
            Some("brew install mtr"),
        ),
        (
            "trippy",
            "extension",
            "现代 Rust MTR 实时网络诊断",
            &["/opt/homebrew/bin/trip", "/usr/local/bin/trip"],
            Some("brew install trippy"),
        ),
        (
            "nmap",
            "extension",
            "进阶局域网端口与服务指纹识别",
            &["/opt/homebrew/bin/nmap", "/usr/local/bin/nmap"],
            Some("brew install nmap"),
        ),
        (
            "cloudflared",
            "extension",
            "Cloudflare Tunnel / 边缘代理扩展",
            &["/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared"],
            Some("brew install cloudflared"),
        ),
    ];

    let tools: Vec<NetworkToolItem> = specs
        .into_iter()
        .map(|(name, category, role, extra, hint)| {
            let path = locate_binary(name, extra);
            NetworkToolItem {
                name: name.to_string(),
                category: category.to_string(),
                role: role.to_string(),
                available: path.is_some(),
                path,
                install_hint: hint.map(str::to_string),
            }
        })
        .collect();

    let builtin_total = tools.iter().filter(|t| t.category == "builtin").count();
    let builtin_ready = tools
        .iter()
        .filter(|t| t.category == "builtin" && t.available)
        .count();
    let extension_total = tools.iter().filter(|t| t.category == "extension").count();
    let extension_ready = tools
        .iter()
        .filter(|t| t.category == "extension" && t.available)
        .count();

    NetworkToolchainReport {
        platform,
        builtin_ready,
        builtin_total,
        extension_ready,
        extension_total,
        tools,
        generated_at: Utc::now(),
    }
}

/// Flushes the OS DNS resolver cache using native built-in commands:
/// - macOS: `dscacheutil -flushcache` (+ best-effort `killall -HUP mDNSResponder`)
/// - Windows: `ipconfig /flushdns`
pub fn flush_system_dns_cache() -> NetworkCommandResult {
    #[cfg(target_os = "windows")]
    {
        match Command::new("ipconfig").arg("/flushdns").output() {
            Ok(out) if out.status.success() => NetworkCommandResult {
                command: "ipconfig /flushdns".into(),
                ok: true,
                summary: "Windows DNS 解析缓存已刷新".into(),
                detail: Some(String::from_utf8_lossy(&out.stdout).trim().to_string()),
                generated_at: Utc::now(),
            },
            Ok(out) => NetworkCommandResult {
                command: "ipconfig /flushdns".into(),
                ok: false,
                summary: "刷新 Windows DNS 缓存失败".into(),
                detail: Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
                generated_at: Utc::now(),
            },
            Err(e) => NetworkCommandResult {
                command: "ipconfig /flushdns".into(),
                ok: false,
                summary: "无法执行 ipconfig /flushdns".into(),
                detail: Some(e.to_string()),
                generated_at: Utc::now(),
            },
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let dsc = Command::new("/usr/bin/dscacheutil")
            .arg("-flushcache")
            .output();
        let dsc_ok = dsc.as_ref().is_ok_and(|o| o.status.success());

        // Best-effort SIGHUP to mDNSResponder (user-level succeeds if permitted, non-fatal otherwise)
        let mdns = Command::new("/usr/bin/killall")
            .args(["-HUP", "mDNSResponder"])
            .output();
        let mdns_ok = mdns.as_ref().is_ok_and(|o| o.status.success());

        let summary = if dsc_ok && mdns_ok {
            "已刷新 macOS 目录服务缓存与 mDNSResponder 解析缓存".to_string()
        } else if dsc_ok {
            "已执行 dscacheutil -flushcache 刷新系统 DNS 缓存".to_string()
        } else {
            "刷新系统 DNS 缓存未完全成功".to_string()
        };

        let detail = if !mdns_ok {
            Some("提示：mDNSResponder 属系统进程，已自动完成免提权 dscacheutil 刷新".to_string())
        } else {
            None
        };

        NetworkCommandResult {
            command: "dscacheutil -flushcache".into(),
            ok: dsc_ok,
            summary,
            detail,
            generated_at: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_os_native_toolchain_and_counts_accurately() {
        let report = inspect_network_toolchain();
        assert!(report.builtin_total >= 7);
        assert!(report.builtin_ready <= report.builtin_total);
        assert!(report.extension_ready <= report.extension_total);
        assert!(report.tools.iter().any(|t| t.name == "tailscale"));
    }
}
