//! Read-only, destination-specific routing evidence. Never toggle the tunnel
//! or bind a probe to a physical device to obtain a "real IP".
use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Path {
    Tunnel,
    Outside,
    Unavailable,
    Unknown,
}

#[derive(Debug, Serialize)]
pub struct Routes {
    pub ipv4: Path,
    pub ipv6: Path,
    pub exposure: Exposure,
}

#[derive(Debug, Serialize, Default, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Loopback,
    External,
    LocalTest,
    #[default]
    Unknown,
}

#[derive(Debug, Serialize, Default)]
pub struct Exposure {
    pub transport: Vec<Transport>,
    pub proxy_settings: Option<Vec<String>>,
    pub mixed: Scope,
    pub controller: Scope,
    pub auth_required: Option<bool>,
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    TlsConfigured,
    UnverifiedTls,
    PlainProxy,
    Unknown,
}

// macOS netstat -anv. Match the owning PID as well as the exact port.
// An additional wildcard/IPv6 listener takes priority over a loopback bind.
#[cfg(any(target_os = "macos", test))]
fn scope(table: &str, pid: u32, port: u16) -> Scope {
    let mut result = Scope::Unknown;
    for row in table.lines() {
        let cols: Vec<_> = row.split_whitespace().collect();
        if cols.get(5) != Some(&"LISTEN")
            || !cols[0].starts_with("tcp")
            || !cols
                .iter()
                .skip(6)
                .any(|v| v.rsplit_once(':').and_then(|(_, n)| n.parse().ok()) == Some(pid))
        {
            continue;
        }
        let Some((host, p)) = cols[3].rsplit_once('.') else {
            continue;
        };
        if p.parse().ok() != Some(port) {
            continue;
        }
        if host == "*" {
            return Scope::External;
        }
        let Ok(ip) = host.split('%').next().unwrap_or("").parse::<IpAddr>() else {
            continue;
        };
        if !ip.to_canonical().is_loopback() {
            return Scope::External;
        }
        result = Scope::Loopback;
    }
    result
}

#[cfg(target_os = "macos")]
pub async fn inspect(
    pid: Option<u32>,
    mixed: Option<u16>,
    api: Option<std::net::SocketAddr>,
) -> Exposure {
    async fn read(bin: &str, args: &[&str]) -> Option<String> {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::process::Command::new(bin)
                .args(args)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .ok()?
        .ok()?;
        result
            .status
            .success()
            .then(|| String::from_utf8_lossy(&result.stdout).into_owned())
    }
    let (table, settings) = tokio::join!(
        read("/usr/sbin/netstat", &["-anv", "-p", "tcp"]),
        read("/usr/sbin/scutil", &["--proxy"])
    );
    let table = table.unwrap_or_default();
    let proxy_settings = settings.filter(|s| s.contains("<dictionary>")).map(|s| {
        [
            ("HTTPEnable", "HTTP"),
            ("HTTPSEnable", "HTTPS"),
            ("SOCKSEnable", "SOCKS"),
            ("ProxyAutoConfigEnable", "PAC"),
            ("ProxyAutoDiscoveryEnable", "WPAD"),
        ]
        .into_iter()
        .filter(|(key, _)| {
            s.lines().any(|l| {
                l.split_once(':')
                    .is_some_and(|(k, v)| k.trim() == *key && v.trim() == "1")
            })
        })
        .map(|(_, name)| name.to_string())
        .collect()
    });
    let mut out = Exposure {
        proxy_settings,
        ..Default::default()
    };
    let Some(pid) = pid else {
        return out;
    };
    if let Some(port) = mixed {
        out.mixed = scope(&table, pid, port);
    }
    if let Some(addr) = api.filter(|a| a.ip().is_loopback()) {
        out.controller = scope(&table, pid, addr.port());
        // No credentials, redirects or external addresses. Only the managed controller.
        if let Ok(client) =
            crate::build_http_client_with_redirect(None, 2, reqwest::redirect::Policy::none())
            && let Ok(res) = client.get(format!("http://{addr}/version")).send().await
        {
            out.auth_required = match res.status().as_u16() {
                401 | 403 => Some(true),
                200 => Some(false),
                _ => None,
            };
        }
    }
    // A restricted process can receive an empty kernel socket table. Limit
    // fallback TCP handshakes to a current local LAN address routed via lo0.
    if (out.controller == Scope::Unknown || out.mixed == Scope::Unknown)
        && let Some(interfaces) = read("/sbin/ifconfig", &["-a"]).await
        && let Some(lan) = active_addresses(&interfaces)
            .into_iter()
            .find(|ip| matches!(ip,IpAddr::V4(v) if v.is_private()))
        && let Some(route) = read("/sbin/route", &["-n", "get", "-inet", &lan.to_string()]).await
        && route.lines().any(|l| l.trim() == "interface: lo0")
    {
        async fn test(lan: IpAddr, port: u16) -> Scope {
            let connect = |ip| {
                tokio::time::timeout(
                    std::time::Duration::from_millis(600),
                    tokio::net::TcpStream::connect(std::net::SocketAddr::new(ip, port)),
                )
            };
            if !matches!(
                connect(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)).await,
                Ok(Ok(_))
            ) {
                return Scope::Unknown;
            }
            match connect(lan).await {
                Ok(Ok(_)) => Scope::External,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Scope::LocalTest,
                _ => Scope::Unknown,
            }
        }
        if out.mixed == Scope::Unknown
            && let Some(port) = mixed
        {
            out.mixed = test(lan, port).await;
        }
        if out.controller == Scope::Unknown
            && let Some(addr) = api.filter(|a| a.ip().is_loopback())
        {
            out.controller = test(lan, addr.port()).await;
        }
    }
    out
}

#[test]
fn listener_scope_requires_owner_and_port() {
    let rows = "tcp4 0 0 127.0.0.1.7891 *.* LISTEN 0 app:3\ntcp6 0 0 *.7891 *.* LISTEN 0 app:4\ntcp6 0 0 ::1.5555 *.* LISTEN 0 app:3";
    assert_eq!(scope(rows, 3, 7891), Scope::Loopback);
    assert_eq!(scope(rows, 4, 7891), Scope::External);
    assert_eq!(scope(rows, 3, 5555), Scope::Loopback);
    assert_eq!(scope(rows, 4, 5555), Scope::Unknown);
    assert_eq!(
        scope(&rows.replace("app:4", "app:3"), 3, 7891),
        Scope::External
    );
}

#[cfg(any(target_os = "macos", test))]
fn classify(output: &str, managed: Option<&str>, missing: bool) -> Path {
    if missing {
        return Path::Unavailable;
    }
    let Some(iface) = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:"))
        .map(str::trim)
    else {
        return Path::Unknown;
    };
    if iface.is_empty() || output.contains("REJECT") || output.contains("BLACKHOLE") {
        Path::Unknown
    } else if Some(iface) == managed {
        Path::Tunnel
    } else if iface.starts_with("utun") || iface.starts_with("lo") {
        Path::Unknown
    } else {
        Path::Outside
    }
}

#[cfg(target_os = "macos")]
pub fn routes(managed: Option<&str>) -> Routes {
    let lookup = |family, destination| {
        let Ok(out) = std::process::Command::new("/sbin/route")
            .args(["-n", "get", family, destination])
            .env("LC_ALL", "C")
            .output()
        else {
            return Path::Unknown;
        };
        classify(
            &String::from_utf8_lossy(&out.stdout),
            managed,
            String::from_utf8_lossy(&out.stderr).contains("not in table"),
        )
    };
    Routes {
        exposure: Exposure::default(),
        ipv4: lookup("-inet", "1.1.1.1"),
        ipv6: lookup("-inet6", "2606:4700:4700::1111"),
    }
}

#[cfg(not(target_os = "macos"))]
pub fn routes(_: Option<&str>) -> Routes {
    Routes {
        exposure: Exposure::default(),
        ipv4: Path::Unknown,
        ipv6: Path::Unknown,
    }
}

// A matching public address actually assigned to an active physical interface
// is positive evidence. An empty set (common behind NAT) proves nothing.
#[cfg(any(target_os = "macos", test))]
fn physical_addresses(text: &str) -> Vec<IpAddr> {
    active_addresses(text)
        .into_iter()
        .filter(|ip| !crate::is_bogon_ip(*ip))
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn active_addresses(text: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for block in text.split("\nen") {
        let block = block.strip_prefix("en").unwrap_or(block);
        let Some((name, rest)) = block.split_once(':') else {
            continue;
        };
        if name.parse::<u32>().is_err() {
            continue;
        }
        let lines: Vec<_> = rest
            .lines()
            .skip(1)
            .take_while(|l| l.starts_with(char::is_whitespace))
            .map(str::trim)
            .collect();
        if !lines.contains(&"status: active") {
            continue;
        }
        for line in lines {
            let mut fields = line.split_whitespace();
            if matches!(fields.next(), Some("inet" | "inet6"))
                && let Some(Ok(ip)) = fields.next().map(str::parse::<IpAddr>)
            {
                ips.push(ip);
            }
        }
    }
    ips
}

pub(crate) async fn local_public() -> Vec<IpAddr> {
    #[cfg(target_os = "macos")]
    if let Ok(Ok(output)) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::process::Command::new("/sbin/ifconfig")
            .arg("-a")
            .kill_on_drop(true)
            .output(),
    )
    .await
        && output.status.success()
    {
        return physical_addresses(&String::from_utf8_lossy(&output.stdout));
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes_are_not_inferred_from_a_switch_or_another_vpn() {
        assert_eq!(
            classify(" interface: utun1", Some("utun1"), false),
            Path::Tunnel
        );
        assert_eq!(
            classify(" interface: utun1", Some("utun2"), false),
            Path::Unknown
        );
        assert_eq!(
            classify(" interface: en0", Some("utun1"), false),
            Path::Outside
        );
        assert_eq!(classify("", None, true), Path::Unavailable);
        assert_eq!(classify("", None, false), Path::Unknown);
    }
    #[test]
    fn baseline_excludes_private_inactive_and_virtual_addresses() {
        let text = "lo0: x\nen0: x\n inet 192.168.1.3\n inet6 2606:4700::1 prefixlen 64\n status: active\nutun1: x\n inet 9.9.9.9\nen1: x\n inet 8.8.8.8\n status: inactive";
        assert_eq!(
            physical_addresses(text),
            vec!["2606:4700::1".parse::<IpAddr>().unwrap()]
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
#[tokio::test]
#[ignore = "Explicit opt-in: live managed listener checks, configured public network probes"]
async fn live_mac_privacy() {
    let port = std::env::var("NODALROUTE_TEST_PROXY")
        .unwrap()
        .parse()
        .unwrap();
    let pid = std::env::var("NODALROUTE_TEST_PID")
        .unwrap()
        .parse()
        .unwrap();
    let controller = std::env::var("NODALROUTE_TEST_CONTROLLER")
        .unwrap()
        .parse()
        .unwrap();
    let tunnel = std::env::var("NODALROUTE_TEST_TUN").unwrap();
    let paths = routes(Some(&tunnel));
    let visibility = inspect(Some(pid), Some(port), Some(controller)).await;
    println!("v4 {:?} v6 {:?} {:?}", paths.ipv4, paths.ipv6, visibility);
    let checked = matches!(visibility.mixed, Scope::Loopback | Scope::LocalTest)
        && matches!(visibility.controller, Scope::Loopback | Scope::LocalTest)
        && visibility.auth_required == Some(true);

    let (native, score) = tokio::join!(
        crate::leaks::probe_leaks(Some(port)),
        crate::ai::probe_ai_readiness(Some(port))
    );
    let native = native.unwrap();
    let score = score.unwrap();
    let parts = score.network_breakdown.unwrap();
    println!(
        "DNS samples {} UDP {:?} quality {} reputation {} hosting {:?} proxy {:?} exit country {:?}",
        native.dns_observations.len(),
        native.udp_verdict,
        parts.link_quality_score,
        parts.ip_purity_score,
        score.exit_geo.as_ref().and_then(|g| g.is_hosting),
        score.exit_geo.as_ref().and_then(|g| g.is_proxy),
        score
            .exit_geo
            .as_ref()
            .and_then(|g| g.country_code.as_ref())
    );
    println!("STUN {}", native.udp_summary);
    assert!(checked && score.exit_geo.is_some());
}
