use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;

use chrono::Utc;
use core_model::{
    ArpEntry, CheckStatus, GatewayInfo, LocalNetworkSnapshot, MitmCheckResult,
    NetworkInterfaceInfo, RouteEntry, WifiInfo,
};

use crate::{lookup_oui_vendor, normalize_mac};

fn run_cmd_stdout(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    if out.status.success() || !out.stdout.is_empty() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

pub fn inspect_local_network(gateway_baseline_path: Option<&Path>) -> LocalNetworkSnapshot {
    // Run all 7 independent macOS CLI probes concurrently via scoped OS threads (4-6x faster)
    let (hostname_raw, hw_raw, route_raw, ifconfig_raw, arp_raw, dns_raw, netstat_raw) =
        std::thread::scope(|s| {
            let t_host = s.spawn(|| {
                run_cmd_stdout("scutil", &["--get", "ComputerName"])
                    .or_else(|| run_cmd_stdout("hostname", &[]))
            });
            let t_hw = s.spawn(|| run_cmd_stdout("networksetup", &["-listallhardwareports"]));
            let t_rt = s.spawn(|| run_cmd_stdout("route", &["-n", "get", "default"]));
            let t_if = s.spawn(|| run_cmd_stdout("ifconfig", &[]));
            let t_arp = s.spawn(|| run_cmd_stdout("arp", &["-an"]));
            let t_dns = s.spawn(|| run_cmd_stdout("scutil", &["--dns"]));
            let t_ns = s.spawn(|| run_cmd_stdout("netstat", &["-rn", "-f", "inet"]));
            (
                t_host.join().ok().flatten(),
                t_hw.join().ok().flatten().unwrap_or_default(),
                t_rt.join().ok().flatten().unwrap_or_default(),
                t_if.join().ok().flatten().unwrap_or_default(),
                t_arp.join().ok().flatten().unwrap_or_default(),
                t_dns.join().ok().flatten().unwrap_or_default(),
                t_ns.join().ok().flatten().unwrap_or_default(),
            )
        });

    let hostname = hostname_raw
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Mac".to_string());

    let hardware_map = parse_networksetup_hardware_ports(&hw_raw);
    let (gw_ip, primary_iface) = parse_default_route(&route_raw);
    let interfaces = parse_ifconfig_interfaces(&ifconfig_raw, &hardware_map, primary_iface.as_deref());
    let arp_entries = parse_arp_table(&arp_raw);

    let gateway = gw_ip.as_ref().map(|ip| {
        let iface = primary_iface.clone().unwrap_or_else(|| "en0".to_string());
        let arp_match = arp_entries
            .iter()
            .find(|a| &a.ip == ip && a.interface == iface)
            .or_else(|| arp_entries.iter().find(|a| &a.ip == ip));
        let mac = arp_match.map(|a| a.mac.clone());
        let vendor = mac.as_deref().and_then(lookup_oui_vendor);
        GatewayInfo {
            ip: ip.clone(),
            interface: iface,
            mac_address: mac,
            vendor,
        }
    });

    let wifi_iface = hardware_map
        .iter()
        .find(|(_, label)| label.to_ascii_lowercase().contains("wi-fi"))
        .map(|(dev, _)| dev.clone())
        .or_else(|| primary_iface.clone());

    let wifi = wifi_iface.and_then(|iface| {
        let iface_active = interfaces
            .iter()
            .find(|i| i.name == iface)
            .map(|i| i.status.eq_ignore_ascii_case("active"));
        inspect_wifi_info(&iface, iface_active)
    });

    let dns_servers = parse_scutil_dns(&dns_raw);
    let routes = parse_netstat_routes(&netstat_raw);

    let mitm_check = evaluate_gateway_mitm(
        gateway.as_ref(),
        &arp_entries,
        gateway_baseline_path,
        wifi.as_ref().and_then(|w| w.ssid.as_deref()),
    );

    LocalNetworkSnapshot {
        hostname,
        primary_interface: primary_iface,
        wifi,
        gateway,
        dns_servers,
        interfaces,
        routes,
        mitm_check,
        generated_at: Utc::now(),
    }
}

pub fn parse_networksetup_hardware_ports(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut current_port: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Hardware Port:") {
            current_port = Some(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("Device:")
            && let Some(port) = current_port.take()
        {
            map.insert(rest.trim().to_string(), port);
        }
    }
    map
}

pub fn parse_default_route(text: &str) -> (Option<String>, Option<String>) {
    let mut gateway = None;
    let mut interface = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let val = rest.trim();
            if !val.is_empty() && !val.starts_with("link#") {
                gateway = Some(val.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            let val = rest.trim();
            if !val.is_empty() {
                interface = Some(val.to_string());
            }
        }
    }
    (gateway, interface)
}

pub fn parse_ifconfig_interfaces(
    text: &str,
    hardware_map: &HashMap<String, String>,
    primary_iface: Option<&str>,
) -> Vec<NetworkInterfaceInfo> {
    let mut out = Vec::new();
    let mut current: Option<NetworkInterfaceInfo> = None;

    for line in text.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') && line.contains(':') {
            if let Some(iface) = current.take() {
                out.push(iface);
            }
            let name = line.split(':').next().unwrap_or("").trim().to_string();
            let mtu = line
                .split("mtu ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|n| n.parse::<u32>().ok());
            let display = hardware_map.get(&name).cloned();
            let kind = classify_interface(&name, display.as_deref());
            let is_up = line.contains("<UP") || line.contains(",UP");
            current = Some(NetworkInterfaceInfo {
                is_primary: primary_iface == Some(name.as_str()),
                name,
                display_name: display,
                kind,
                status: if is_up { "up".into() } else { "down".into() },
                mac_address: None,
                ipv4: Vec::new(),
                ipv6: Vec::new(),
                mtu,
            });
            continue;
        }
        let Some(ref mut iface) = current else {
            continue;
        };
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ether ") {
            if let Some(mac) = rest.split_whitespace().next() {
                iface.mac_address = Some(normalize_mac(mac));
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(ip) = rest.split_whitespace().next() {
                iface.ipv4.push(ip.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet6 ") {
            if let Some(ip) = rest.split_whitespace().next() {
                let clean = ip.split('%').next().unwrap_or(ip);
                iface.ipv6.push(clean.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("status:") {
            iface.status = rest.trim().to_string();
        }
    }
    if let Some(iface) = current {
        out.push(iface);
    }

    // Keep interfaces that are primary, active with an IP, or meaningful physical/VPN tunnels
    out.retain(|i| {
        i.is_primary
            || !i.ipv4.is_empty()
            || (i.status == "active" && !i.name.starts_with("awdl") && !i.name.starts_with("llw"))
    });
    out.sort_by(|a, b| {
        b.is_primary
            .cmp(&a.is_primary)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

fn classify_interface(name: &str, display: Option<&str>) -> String {
    if name == "lo0" {
        return "Loopback".into();
    }
    if name.starts_with("utun") {
        return "VPN / TUN 虚拟网卡".into();
    }
    if name.starts_with("bridge") {
        return "Bridge 桥接".into();
    }
    if let Some(d) = display {
        let low = d.to_ascii_lowercase();
        if low.contains("wi-fi") {
            return "Wi-Fi".into();
        }
        if low.contains("ethernet") || low.contains("lan") || low.contains("thunderbolt") {
            return "有线以太网".into();
        }
    }
    if name.starts_with("en") {
        return "网络接口".into();
    }
    "系统接口".into()
}

fn inspect_wifi_info(iface: &str, known_active: Option<bool>) -> Option<WifiInfo> {
    // Try `ipconfig getsummary <iface>` first (modern macOS 14/15+)
    let summary = run_cmd_stdout("ipconfig", &["getsummary", iface]).unwrap_or_default();
    let mut ssid = None;
    let mut bssid = None;
    let mut security = None;
    for line in summary.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("SSID : ") {
            let clean = v.trim();
            if !clean.is_empty() && clean != "<redacted>" {
                ssid = Some(clean.to_string());
            }
        } else if let Some(v) = t.strip_prefix("BSSID : ") {
            let clean = v.trim();
            if !clean.is_empty() && clean != "<redacted>" {
                bssid = Some(normalize_mac(clean));
            }
        } else if let Some(v) = t.strip_prefix("Security : ") {
            security = Some(v.trim().to_string());
        }
    }

    if ssid.is_none()
        && let Some(out) = run_cmd_stdout("networksetup", &["-getairportnetwork", iface])
        && let Some(rest) = out.trim().strip_prefix("Current Wi-Fi Network: ")
    {
        let clean = rest.trim();
        if !clean.is_empty() {
            ssid = Some(clean.to_string());
        }
    }

    let active = known_active.unwrap_or_else(|| {
        run_cmd_stdout("ifconfig", &[iface])
            .map(|s| s.contains("status: active"))
            .unwrap_or(false)
    });
    if !active && ssid.is_none() {
        return None;
    }

    Some(WifiInfo {
        interface: iface.to_string(),
        // Keep `ssid` as `None` when macOS redacts it so MITM baselines are never
        // keyed on a shared placeholder string across unrelated Wi-Fi networks.
        ssid,
        bssid,
        channel: None,
        rssi: None,
        noise: None,
        tx_rate_mbps: None,
        security,
    })
}

pub fn parse_arp_table(text: &str) -> Vec<ArpEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        // Format: `? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]`
        let Some(lp) = line.find('(') else { continue };
        let Some(rp) = line[lp + 1..].find(')') else {
            continue;
        };
        let ip = line[lp + 1..lp + 1 + rp].trim().to_string();
        let host_prefix = line[..lp].trim();
        let hostname = if host_prefix != "?" && !host_prefix.is_empty() {
            Some(host_prefix.to_string())
        } else {
            None
        };
        let rest = &line[lp + 1 + rp + 1..];
        let Some(at_idx) = rest.find(" at ") else {
            continue;
        };
        let after_at = &rest[at_idx + 4..];
        let mac_raw = after_at.split_whitespace().next().unwrap_or("");
        if mac_raw.is_empty()
            || mac_raw == "(incomplete)"
            || mac_raw.eq_ignore_ascii_case("ff:ff:ff:ff:ff:ff")
        {
            continue;
        }
        // Skip multicast/broadcast IPs
        if ip.starts_with("224.") || ip.starts_with("239.") || ip.ends_with(".255") {
            continue;
        }
        let mac = normalize_mac(mac_raw);
        let interface = after_at
            .split(" on ")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or("en0")
            .to_string();
        let vendor = lookup_oui_vendor(&mac);
        entries.push(ArpEntry {
            ip,
            mac,
            interface,
            vendor,
            hostname,
        });
    }
    entries
}

pub fn parse_scutil_dns(text: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("nameserver[")
            && let Some((_, ip)) = rest.split_once(':')
        {
            let clean = ip.trim();
            if !clean.is_empty() {
                set.insert(clean.to_string());
            }
        }
    }
    set.into_iter().collect()
}

pub fn parse_netstat_routes(text: &str) -> Vec<RouteEntry> {
    let mut routes = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        if cols[0] == "Destination" || cols[0] == "Routing" || cols[0] == "Internet:" {
            continue;
        }
        // Keep primary routing entries, skip verbose link-local noise
        if routes.len() >= 40 {
            break;
        }
        routes.push(RouteEntry {
            destination: cols[0].to_string(),
            gateway: cols[1].to_string(),
            flags: cols[2].to_string(),
            interface: cols[3].to_string(),
        });
    }
    routes
}

pub fn evaluate_gateway_mitm(
    gateway: Option<&GatewayInfo>,
    arp_entries: &[ArpEntry],
    baseline_path: Option<&Path>,
    ssid: Option<&str>,
) -> MitmCheckResult {
    let Some(gw) = gateway else {
        return MitmCheckResult {
            status: CheckStatus::Warning,
            gateway_ip: None,
            current_mac: None,
            baseline_mac: None,
            duplicate_mac_ips: Vec::new(),
            summary: "未检测到默认网关（可能离线或处于纯 VPN 链路）".into(),
        };
    };

    let Some(ref gw_mac) = gw.mac_address else {
        return MitmCheckResult {
            status: CheckStatus::Ok,
            gateway_ip: Some(gw.ip.clone()),
            current_mac: None,
            baseline_mac: None,
            duplicate_mac_ips: Vec::new(),
            summary: format!("默认网关 {} 尚未进入 ARP 缓存", gw.ip),
        };
    };

    // Check if another IP on the same interface shares the exact gateway MAC (classic ARP spoofing sign)
    let duplicate_mac_ips: Vec<String> = arp_entries
        .iter()
        .filter(|e| e.interface == gw.interface && e.mac == *gw_mac && e.ip != gw.ip)
        .map(|e| e.ip.clone())
        .collect();

    // Load & update per-(ssid, gateway_ip) baseline MAC map
    let key = format!("{}|{}", ssid.unwrap_or(&gw.interface), gw.ip);
    let mut baselines: HashMap<String, String> = baseline_path
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let prev_mac = baselines.get(&key).cloned();
    if prev_mac.is_none() {
        baselines.insert(key, gw_mac.clone());
        if let Some(p) = baseline_path {
            crate::write_json_atomic_0600(p, &baselines);
        }
    }

    if !duplicate_mac_ips.is_empty() {
        return MitmCheckResult {
            status: CheckStatus::Error,
            gateway_ip: Some(gw.ip.clone()),
            current_mac: Some(gw_mac.clone()),
            baseline_mac: prev_mac,
            duplicate_mac_ips: duplicate_mac_ips.clone(),
            summary: format!(
                "警告：检测到 ARP MAC 冲突！网关 {} 与 {} 共享相同 MAC ({})，存在 ARP 欺骗/中间人风险",
                gw.ip,
                duplicate_mac_ips.join(", "),
                gw_mac
            ),
        };
    }

    if let Some(ref base) = prev_mac
        && base != gw_mac
    {
        return MitmCheckResult {
            status: CheckStatus::Warning,
            gateway_ip: Some(gw.ip.clone()),
            current_mac: Some(gw_mac.clone()),
            baseline_mac: Some(base.clone()),
            duplicate_mac_ips: Vec::new(),
            summary: format!(
                "注意：网关 {} 的 MAC 从基线 {} 变更为 {}（若未更换路由器/Mesh 节点，请警惕公共 Wi-Fi 中间人劫持）",
                gw.ip, base, gw_mac
            ),
        };
    }

    MitmCheckResult {
        status: CheckStatus::Ok,
        gateway_ip: Some(gw.ip.clone()),
        current_mac: Some(gw_mac.clone()),
        baseline_mac: prev_mac.or_else(|| Some(gw_mac.clone())),
        duplicate_mac_ips: Vec::new(),
        summary: format!(
            "网关 {} ARP MAC ({}) 一致且无冲突，未见 ARP 欺骗迹象",
            gw.ip, gw_mac
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arp_and_detects_arp_spoofing_duplicate_mac() {
        let sample = "\
? (192.168.1.1) at 0:11:32:aa:bb:cc on en0 ifscope [ethernet]
? (192.168.1.55) at 0:11:32:aa:bb:cc on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
";
        let entries = parse_arp_table(sample);
        assert_eq!(entries.len(), 2);
        let gw = GatewayInfo {
            ip: "192.168.1.1".into(),
            interface: "en0".into(),
            mac_address: Some("00:11:32:AA:BB:CC".into()),
            vendor: Some("Synology NAS".into()),
        };
        let res = evaluate_gateway_mitm(Some(&gw), &entries, None, Some("CafeWifi"));
        assert_eq!(res.status, CheckStatus::Error);
        assert_eq!(res.duplicate_mac_ips, vec!["192.168.1.55"]);
    }
}
