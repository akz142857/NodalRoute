use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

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
        if p.is_file() {
            return Some(p);
        }
    }
    let binary = if cfg!(windows) {
        "tailscale.exe"
    } else {
        "tailscale"
    };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(binary))
        .find(|path| path.is_file())
}

// The local daemon may be stalled. Never leave a child running past the UI deadline.
async fn run_cli(cli: &Path, args: &[&str], seconds: u64) -> std::io::Result<Output> {
    let mut cmd = tokio::process::Command::new(cli);
    // Finder/launchd provide no terminal. The macOS GUI and CLI share a
    // binary, which otherwise can return a GUI startup error with exit 0.
    #[cfg(target_os = "macos")]
    cmd.env("TAILSCALE_BE_CLI", "1");
    cmd.args(args).kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(seconds), cmd.output()).await?
}

const READ_FAILED: &str = "未能读取 Tailscale 状态，请检查本机服务。";
const TIMED_OUT: &str = "查询 Tailscale 状态超时，请检查本机服务。";
const ACCESS_DENIED: &str = "无法执行 Tailscale 状态查询，请检查应用权限。";
const INVALID_STATUS: &str = "无法识别 Tailscale 状态。";
const UNSETTLED: &str = "Tailscale 状态尚未确定，请稍后重试。";

fn unavailable(
    cli_path: Option<String>,
    version: Option<String>,
    error: Option<String>,
) -> TailscaleStatusReport {
    TailscaleStatusReport {
        installed: cli_path.is_some(),
        backend_state: if error.is_some() {
            "Unknown"
        } else {
            "NotInstalled"
        }
        .to_owned(),
        cli_path,
        version,
        running: false,
        tailnet_name: None,
        magic_dns_suffix: None,
        self_hostname: None,
        self_dns_name: None,
        self_ips: vec![],
        active_exit_node_id: None,
        active_exit_node_name: None,
        peers: vec![],
        online_peer_count: 0,
        exit_node_candidates: vec![],
        primary_routes: vec![],
        address_conflict: false,
        addresses_checked: false,
        coexistence_ready: false,
        conflict_warnings: vec![],
        error,
        generated_at: Utc::now(),
    }
}

pub async fn inspect_tailscale(
    settings: &AppSettings,
    snapshot: &RuntimeSnapshot,
) -> TailscaleStatusReport {
    let Some(cli) = find_tailscale_cli() else {
        return unavailable(None, None, None);
    };
    inspect_with_cli(&cli, settings, snapshot).await
}

// An ordinary "tailscale status" prints this exact line and exits 1 when
// stopped. An unreachable daemon, an empty response or a timeout proves nothing.
fn explicitly_stopped(out: &Output) -> bool {
    matches!(out.status.code(), Some(0 | 1))
        && out.stdout.trim_ascii() == b"Tailscale is stopped."
        && out.stderr.trim_ascii().is_empty()
}

async fn inspect_with_cli(
    cli: &Path,
    settings: &AppSettings,
    snapshot: &RuntimeSnapshot,
) -> TailscaleStatusReport {
    let path = Some(cli.to_string_lossy().into_owned());
    let failed = |reason: &str| unavailable(path.clone(), None, Some(reason.into()));
    let stopped = || TailscaleStatusReport {
        backend_state: "Stopped".into(),
        ..unavailable(path.clone(), None, None)
    };
    let probe = async |timeout_secs| {
        let out = match run_cli(cli, &["status", "--json"], timeout_secs).await {
            Ok(out) if explicitly_stopped(&out) => return stopped(),
            Ok(out) => out,
            Err(err) => {
                return failed(match err.kind() {
                    std::io::ErrorKind::TimedOut => TIMED_OUT,
                    std::io::ErrorKind::PermissionDenied => ACCESS_DENIED,
                    _ => READ_FAILED,
                });
            }
        };
        if out.stdout.trim_ascii().is_empty() {
            return failed(READ_FAILED);
        }
        let Ok(raw) = std::str::from_utf8(&out.stdout) else {
            return failed(INVALID_STATUS);
        };
        let report = parse_tailscale_status_json(raw, path.clone(), None, settings, snapshot);
        if !out.status.success()
            && report.active_exit_node_id.is_none()
            && !(out.status.code() == Some(1) && report.backend_state == "Stopped")
        {
            return failed(READ_FAILED);
        }
        report
    };

    // Retry only read-only probes. Never repeat TUN startup, a privilege
    // prompt or a Tailscale configuration change. At most 6.5 s in total.
    let mut report = probe(3).await;
    for delay_ms in [150, 350] {
        if report.error.is_none() {
            return report;
        }
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        report = probe(1).await;
    }

    // Only an explicit stop can settle an inconclusive JSON query.
    if report.error.is_some()
        && let Ok(out) = run_cli(cli, &["status"], 1).await
        && explicitly_stopped(&out)
    {
        return stopped();
    }
    report
}

pub fn parse_tailscale_status_json(
    raw: &str,
    cli_path: Option<String>,
    version: Option<String>,
    settings: &AppSettings,
    snapshot: &RuntimeSnapshot,
) -> TailscaleStatusReport {
    let Ok(Value::Object(json)) = serde_json::from_str::<Value>(raw) else {
        return unavailable(cli_path, version, Some(INVALID_STATUS.into()));
    };
    let json = Value::Object(json);
    // Status already includes the daemon version. Avoid launching another
    // copy of the macOS app concurrently with a time-sensitive status query.
    let version = version.or_else(|| {
        json.get("Version")?
            .as_str()?
            .split("-t")
            .next()
            .map(str::to_owned)
    });
    let backend_state = json
        .get("BackendState")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();
    let running = backend_state == "Running";
    let stopped = backend_state == "Stopped";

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

    let mut active_exit_node_id = json
        .pointer("/ExitNodeStatus/ID")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !stopped && !s.is_empty())
        .map(str::to_owned);
    // A stopped backend can still return the last selected exit and peer
    // flags. Only a live backend can currently be routing through that exit.
    let mut invalid_exit = !json["ExitNodeStatus"].is_null() && active_exit_node_id.is_none()
        || !(json["Peer"].is_null() || json["Peer"].is_object());

    let mut primary_routes = std::collections::BTreeSet::new();
    let mut peers = Vec::new();
    let mut active_exit_node_name = None;
    if let Some(peer_map) = json.get("Peer").and_then(|v| v.as_object()) {
        for (key, pv) in peer_map {
            invalid_exit |=
                !pv.is_object() || pv.get("ExitNode").is_some_and(|flag| !flag.is_boolean());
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
            let is_exit_node = !stopped
                && (pv["ExitNode"] == true || active_exit_node_id.as_deref() == Some(id.as_str()));
            if let Some(routes) = pv.get("PrimaryRoutes").and_then(Value::as_array) {
                for route in routes.iter().filter_map(Value::as_str) {
                    primary_routes.insert(route.to_owned());
                }
            }
            if is_exit_node {
                active_exit_node_id.get_or_insert_with(|| id.clone());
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

    if !stopped && active_exit_node_id.is_none() {
        if invalid_exit || backend_state == "Unknown" || backend_state.is_empty() {
            return unavailable(cli_path, version, Some(INVALID_STATUS.into()));
        }
        if !matches!(
            backend_state.as_str(),
            "Running" | "NeedsLogin" | "NeedsMachineAuth"
        ) {
            return unavailable(cli_path, version, Some(UNSETTLED.into()));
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
    let has_bypass = |name: &str| {
        settings
            .system_proxy_bypass
            .iter()
            .any(|b| b.trim().eq_ignore_ascii_case(name))
    };
    let sys_bypass_ts = has_bypass("100.64.0.0/10")
        && has_bypass("*.ts.net")
        && (!settings.enable_ipv6 || has_bypass("fd7a:115c:a1e0::/48"));

    if running && !cgnat_bypassed {
        conflict_warnings.push(
            "未开启 Tailscale CGNAT (100.64.0.0/10) 直连绕过：全局代理或 TUN 模式下可能导致 Tailnet 节点失联".into(),
        );
    }
    if running && !sys_bypass_ts {
        conflict_warnings.push("系统代理绕过列表未覆盖 Tailscale 网段及域名。".into());
    }
    if running && active_exit_node_id.is_some() && matches!(snapshot.tun, TunState::Active { .. }) {
        conflict_warnings.push(
            "检测到 Tailscale Exit Node 与 NodalRoute TUN 同时激活，易引发双重隧道或路由环路，建议二选一".into(),
        );
    }
    if running && active_exit_node_id.is_some() && !matches!(snapshot.tun, TunState::Active { .. })
    {
        conflict_warnings
            .push("正在使用 Tailscale Exit Node。启用 TUN 前请先取消出口节点。".into());
    }
    if running
        && (!settings.tailscale.route_magic_dns
            || json
                .pointer("/CurrentTailnet/MagicDNSEnabled")
                .and_then(Value::as_bool)
                == Some(false))
    {
        conflict_warnings.push("请检查 Tailscale 与 NodalRoute 的 MagicDNS 设置。".into());
    }

    // Only a static configuration check; this cannot establish end-to-end reachability.
    let coexistence_ready = running
        && !self_ips.is_empty()
        && magic_dns_suffix.is_some()
        && json.pointer("/Self/Online").and_then(Value::as_bool) == Some(true)
        && json
            .pointer("/CurrentTailnet/MagicDNSEnabled")
            .and_then(Value::as_bool)
            == Some(true)
        && conflict_warnings.is_empty();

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
        primary_routes: primary_routes.into_iter().collect(),
        address_conflict: false,
        addresses_checked: false,
        coexistence_ready,
        conflict_warnings,
        error: None,
        generated_at: Utc::now(),
    }
}

fn foreign_prefix(
    own: &[String],
    advertised: &[String],
    interfaces: &[core_model::NetworkInterfaceInfo],
) -> bool {
    use ipnet::IpNet;
    let own: Vec<_> = own
        .iter()
        .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
        .collect();
    let protected = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"].map(|s| s.parse::<IpNet>().unwrap());
    let subnets: Vec<_> = advertised
        .iter()
        .filter_map(|s| s.parse::<IpNet>().ok())
        .filter(|n| n.prefix_len() > 0)
        .collect();
    interfaces
        .iter()
        .filter(|i| matches!(i.status.as_str(), "up" | "active"))
        .any(|i| {
            i.ipv4
                .iter()
                .chain(&i.ipv6)
                .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
                .any(|ip| {
                    !own.contains(&ip)
                        && !ip.is_loopback()
                        && (protected.iter().any(|n| n.contains(&ip))
                            || subnets.iter().any(|n| n.contains(&ip)))
                })
        })
}

/// Compare the live primary interface and SystemConfiguration entry with the
/// saved intent. Missing observations never count as proof of compatibility.
pub fn assess_network(
    report: &mut TailscaleStatusReport,
    network: Option<&core_model::LocalNetworkSnapshot>,
    services: Option<&[core_model::NetworkServiceProxy]>,
    settings: &AppSettings,
) {
    report.addresses_checked = false;
    if !report.running {
        return;
    }
    let Some(network) = network.filter(|n| {
        !report.self_ips.is_empty()
            && report
                .self_ips
                .iter()
                .all(|s| s.parse::<std::net::IpAddr>().is_ok())
            && n.interfaces.iter().any(|i| {
                Some(i.name.as_str()) == n.primary_interface.as_deref()
                    && matches!(i.status.as_str(), "up" | "active")
                    && i.ipv4
                        .iter()
                        .chain(&i.ipv6)
                        .any(|s| s.parse::<std::net::IpAddr>().is_ok())
            })
    }) else {
        report.coexistence_ready = false;
        return;
    };
    report.addresses_checked = true;
    report.address_conflict = foreign_prefix(
        &report.self_ips,
        &report.primary_routes,
        &network.interfaces,
    );
    if report.address_conflict {
        report
            .conflict_warnings
            .push("其他网卡与 Tailscale 地址范围重叠，已暂停自动添加绕过规则。".into());
    }
    let primary = network.primary_interface.as_deref();
    let service = services.and_then(|list| {
        list.iter()
            .find(|s| s.is_active && primary.is_some() && s.interface_name.as_deref() == primary)
    });
    report.coexistence_ready &= !report.address_conflict
        && !network.dns_servers.is_empty()
        && network
            .routes
            .iter()
            .any(|r| r.destination == "default" && Some(r.interface.as_str()) == primary)
        && network
            .interfaces
            .iter()
            .any(|i| Some(i.name.as_str()) == primary);
    let Some(service) = service.filter(|s| !s.service_id.is_empty()) else {
        report.coexistence_ready = false;
        return;
    };
    if service.pac_enabled {
        report
            .conflict_warnings
            .push("当前网络使用 PAC，实际代理路径由脚本决定。".into());
        report.coexistence_ready = false;
    } else if service.http_enabled || service.https_enabled || service.socks_enabled {
        let covered = |name: &str| {
            service
                .bypass_domains
                .iter()
                .any(|b| b.trim().eq_ignore_ascii_case(name))
        };
        if !covered("*.ts.net")
            || !covered("100.64.0.0/10")
            || (settings.enable_ipv6 && !covered("fd7a:115c:a1e0::/48"))
        {
            report
                .conflict_warnings
                .push("当前网络服务的代理绕过设置不完整，请检查系统设置。".into());
            report.coexistence_ready = false;
        }
    }
}

pub fn check_tun_conflict(report: &TailscaleStatusReport) -> RouteResult<()> {
    check_tun_start(report, false)
}

pub fn check_tun_start(report: &TailscaleStatusReport, allow_unverified: bool) -> RouteResult<()> {
    if report.backend_state == "Stopped" && report.error.is_none() && !report.running {
        return Ok(());
    }
    if report.active_exit_node_id.is_some() {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "正在使用 Tailscale Exit Node。启用 TUN 前请先取消出口节点。",
        ));
    }
    if !allow_unverified && let Some(reason) = &report.error {
        return Err(RouteError::new(
            FailureStage::TunStart,
            "重试后仍无法确认 Tailscale 出口状态，TUN 未启动。",
        )
        .with_detail(reason));
    }
    Ok(())
}

pub async fn tailscale_ping_peer(target: &str) -> RouteResult<TailscalePingResult> {
    let clean = target.trim();
    if clean.is_empty() || clean.starts_with('-') || clean.chars().any(char::is_whitespace) {
        return Err(RouteError::new(
            FailureStage::ApiProbe,
            "Invalid Tailscale peer target",
        ));
    }
    let cli = find_tailscale_cli()
        .ok_or_else(|| RouteError::new(FailureStage::ApiProbe, "未检测到本机安装 Tailscale CLI"))?;
    let out = run_cli(
        &cli,
        &[
            "ping",
            "-c",
            "3",
            "--timeout=2s",
            "--until-direct=false",
            clean,
        ],
        10,
    )
    .await
    .map_err(|e| RouteError::new(FailureStage::ApiProbe, e.to_string()))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let result = parse_ping(clean, &stdout);
    if !out.status.success()
        && !result.reachable
        && !stdout.contains("timed out")
        && !stdout.contains("timeout")
    {
        return Err(RouteError::new(
            FailureStage::ApiProbe,
            "无法完成 Tailscale 探测，请检查本机服务。",
        ));
    }
    Ok(result)
}

fn latency(token: &str) -> Option<f64> {
    [("ms", 1.), ("µs", 0.001), ("us", 0.001), ("s", 1000.)]
        .into_iter()
        .find_map(|(unit, factor)| {
            let ms = token.strip_suffix(unit)?.parse::<f64>().ok()? * factor;
            (ms.is_finite() && ms >= 0.0).then_some(ms)
        })
}

fn parse_ping(target: &str, raw: &str) -> TailscalePingResult {
    let mut paths = vec![];
    let mut latency_ms = None;
    let mut sample_count = 0;
    for line in raw
        .lines()
        .map(str::trim)
        .filter(|s| s.starts_with("pong from "))
    {
        sample_count += 1;
        let (path, timing) = line
            .rsplit_once(" via ")
            .and_then(|(_, via)| via.split_once(" in "))
            .unwrap_or_default();
        let kind = if path.starts_with("DERP(") && path.ends_with(')') {
            "DERP"
        } else if path.starts_with("peer-relay(") && path.ends_with(')') {
            "Peer Relay"
        } else if path
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|s| s.port() != 0)
        {
            "P2P"
        } else {
            "Unknown"
        };
        if paths.last() != Some(&kind) {
            paths.push(kind);
        }
        latency_ms = timing.split_whitespace().next().and_then(latency);
    }
    TailscalePingResult {
        target: target.to_owned(),
        reachable: sample_count > 0,
        sample_count,
        via: if paths.is_empty() {
            if raw.contains("timed out") || raw.contains("timeout") {
                "Unreachable".into()
            } else {
                "Unknown".into()
            }
        } else {
            paths.join(" → ")
        },
        latency_ms,
        raw_output: raw.trim().to_owned(),
    }
}

/// Selects or clears a Tailscale Exit Node (`tailscale set --exit-node=<ip-or-empty>`).
pub async fn tailscale_set_exit_node(exit_node: Option<&str>) -> RouteResult<()> {
    let cli = find_tailscale_cli()
        .ok_or_else(|| RouteError::new(FailureStage::ApiProbe, "未检测到本机安装 Tailscale CLI"))?;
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
    let out = run_cli(&cli, &["set", &arg], 10)
        .await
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
pub async fn tailscale_set_connected(connect: bool) -> RouteResult<()> {
    let cli = find_tailscale_cli()
        .ok_or_else(|| RouteError::new(FailureStage::ApiProbe, "未检测到本机安装 Tailscale CLI"))?;
    let sub = if connect { "up" } else { "down" };
    let out = run_cli(&cli, &[sub], 15)
        .await
        .map_err(|e| RouteError::new(FailureStage::ApiProbe, e.to_string()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(
            RouteError::new(FailureStage::ApiProbe, format!("执行 tailscale {sub} 失败"))
                .with_detail(stderr),
        );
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
                profile_id: None,
            },
            ..Default::default()
        };
        let report =
            parse_tailscale_status_json(sample, None, Some("1.82.0".into()), &settings, &snap);
        assert!(report.running);
        assert_eq!(report.magic_dns_suffix.as_deref(), Some("tail9f2a1.ts.net"));
        assert_eq!(report.peers.len(), 1);
        assert_eq!(report.active_exit_node_name.as_deref(), Some("us-home-mac"));
        assert!(!report.coexistence_ready);
        assert!(check_tun_conflict(&report).is_err());
        assert!(
            report
                .conflict_warnings
                .iter()
                .any(|w| w.contains("Exit Node") && w.contains("TUN"))
        );
    }

    #[test]
    fn peer_exit_status_blocks_tun_even_without_exit_summary() {
        let raw = r#"{"BackendState":"Running","Peer":{"a":{"ID":"x","ExitNode":true,"PrimaryRoutes":["10.8.0.0/16"]}}}"#;
        let report = parse_tailscale_status_json(
            raw,
            None,
            None,
            &AppSettings::default(),
            &RuntimeSnapshot::default(),
        );
        assert!(check_tun_conflict(&report).is_err());
        assert_eq!(report.primary_routes, ["10.8.0.0/16"]);
        assert!(!report.coexistence_ready);
    }

    fn status(raw: &str) -> TailscaleStatusReport {
        parse_tailscale_status_json(
            raw,
            Some("test-cli".into()),
            None,
            &AppSettings::default(),
            &RuntimeSnapshot::default(),
        )
    }

    #[test]
    fn stopped_ignores_remembered_exit_but_running_still_blocks_it() {
        let raw = r#"{
          "BackendState":"Stopped","Version":"1.107.209-t123-gabc",
          "ExitNodeStatus":{"ID":"old"},
          "Peer":{"key":{"ID":"old","HostName":"remembered","ExitNode":true,"ExitNodeOption":true}}
        }"#;
        let stopped = status(raw);
        assert_eq!(stopped.version.as_deref(), Some("1.107.209"));
        assert!(!stopped.running && !stopped.coexistence_ready);
        assert!(stopped.active_exit_node_id.is_none() && stopped.active_exit_node_name.is_none());
        assert!(!stopped.peers[0].is_exit_node && stopped.peers[0].exit_node_option);
        assert!(stopped.conflict_warnings.is_empty());
        check_tun_conflict(&stopped).unwrap();
        let active = status(&raw.replace("Stopped", "Running"));
        assert!(check_tun_conflict(&active).is_err());
        let candidate =
            status(r#"{"BackendState":"Running","Peer":{"a":{"ExitNodeOption":true}}}"#);
        check_tun_conflict(&candidate).unwrap();
        check_tun_conflict(&unavailable(None, None, None)).unwrap();
    }

    #[test]
    fn malformed_and_unsettled_states_never_count_as_stopped() {
        for raw in [
            "",
            "not json",
            "{}",
            r#"{"BackendState":"Starting"}"#,
            r#"{"BackendState":"NoState"}"#,
            r#"{"BackendState":"Unknown"}"#,
            r#"{"BackendState":"Running","ExitNodeStatus":{}}"#,
            r#"{"BackendState":"Running","Peer":[]}"#,
            r#"{"BackendState":"Running","Peer":{"a":{"ExitNode":"true"}}}"#,
        ] {
            let report = status(raw);
            assert!(report.error.is_some(), "{raw}");
            let err = check_tun_conflict(&report).unwrap_err();
            assert_eq!(err.stage, FailureStage::TunStart);
            assert_eq!(err.detail, report.error);
        }
    }

    // Exercise the real process runner with a private fake CLI, without changing
    // PATH or touching a running Tailscale instance.
    #[cfg(unix)]
    async fn scripted_cli(script: &str, calls: &[&str]) -> TailscaleStatusReport {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let cli = temp.path().join("tailscale");
        std::fs::write(
            &cli,
            format!("#!/bin/sh\necho \"$*\" >> \"$0.log\"\n{script}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        let report =
            inspect_with_cli(&cli, &AppSettings::default(), &RuntimeSnapshot::default()).await;
        let log = std::fs::read_to_string(cli.with_extension("log")).unwrap();
        assert_eq!(log.lines().collect::<Vec<_>>(), calls);
        report
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn conclusive_status_needs_only_one_query() {
        for raw in [
            r#"{"BackendState":"Stopped","ExitNodeStatus":{"ID":"old"}}"#,
            r#"{"BackendState":"Running","ExitNodeStatus":null}"#,
        ] {
            let report = scripted_cli(&format!("echo '{raw}'"), &["status --json"]).await;
            check_tun_conflict(&report).unwrap();
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn gui_binary_is_always_invoked_in_cli_mode() {
        let report = scripted_cli(
            r#"[ "$TAILSCALE_BE_CLI" = 1 ] || exit 1
            echo '{"BackendState":"Running"}'"#,
            &["status --json"],
        )
        .await;
        assert!(report.running);
    }

    #[test]
    fn one_time_confirmation_cannot_override_a_selected_exit() {
        let unknown = status("invalid");
        assert!(check_tun_conflict(&unknown).is_err());
        check_tun_start(&unknown, true).unwrap();
        let active = status(r#"{"BackendState":"Running","ExitNodeStatus":{"ID":"selected"}}"#);
        assert!(check_tun_start(&active, true).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn transient_failures_retry_until_stopped() {
        let report = scripted_cli(
            r#"
            case $(wc -l < "$0.log" | tr -d ' ') in
              1) exit 1 ;;
              2) echo '{}' ;;
              3) echo '{"BackendState":"Stopped"}'; exit 1 ;;
            esac"#,
            &["status --json"; 3],
        )
        .await;
        assert_eq!(report.backend_state, "Stopped");
        check_tun_conflict(&report).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retry_stops_immediately_on_positive_conflict() {
        let report = scripted_cli(
            r#"
            if [ ! -f "$0.first" ]; then touch "$0.first"; echo 'invalid'; exit 0; fi
            echo '{"BackendState":"Running","ExitNodeStatus":{"ID":"actual"}}'
            exit 1"#,
            &["status --json"; 2],
        )
        .await;
        assert_eq!(report.active_exit_node_id.as_deref(), Some("actual"));
        let err = check_tun_conflict(&report).unwrap_err();
        assert!(err.message.contains("正在使用"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hung_probe_times_out_without_authorizing_tun() {
        let report = scripted_cli(
            r#"
            case $(wc -l < "$0.log" | tr -d ' ') in
              3) exec sleep 10 ;;
              *) exit 1 ;;
            esac"#,
            &["status --json", "status --json", "status --json", "status"],
        )
        .await;
        let err = check_tun_conflict(&report).unwrap_err();
        assert_eq!(err.detail.as_deref(), Some(TIMED_OUT));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn plain_status_fallback_requires_exact_confirmation() {
        let calls = ["status --json", "status --json", "status --json", "status"];
        let report = scripted_cli(
            r#"
            if [ "$#" = 1 ]; then echo 'Tailscale is stopped.'; fi
            exit 1"#,
            &calls,
        )
        .await;
        assert_eq!(report.backend_state, "Stopped");
        check_tun_conflict(&report).unwrap();

        let failed = scripted_cli(
            r#"
            echo 'cannot tell whether Tailscale is stopped.' >&2
            exit 1"#,
            &calls,
        )
        .await;
        assert_eq!(failed.error.as_deref(), Some(READ_FAILED));
        assert!(check_tun_conflict(&failed).is_err());
    }

    #[test]
    fn status_requires_complete_configuration_and_online_evidence() {
        let raw = r#"{"BackendState":"Running","Self":{"Online":true,"TailscaleIPs":["100.64.0.2"]},"CurrentTailnet":{"MagicDNSEnabled":true,"MagicDNSSuffix":"example.ts.net"}}"#;
        let mut settings = AppSettings {
            enable_ipv6: false,
            ..Default::default()
        };
        let status = |raw: &str, settings: &AppSettings| {
            parse_tailscale_status_json(raw, None, None, settings, &RuntimeSnapshot::default())
        };
        assert!(status(raw, &settings).coexistence_ready);
        let mut missing = status(raw, &settings);
        assess_network(&mut missing, None, None, &settings);
        assert!(!missing.addresses_checked && !missing.coexistence_ready);
        assert!(!status("{}", &settings).coexistence_ready);
        assert!(!status("invalid", &settings).coexistence_ready);
        settings.system_proxy_bypass.retain(|b| b != "*.ts.net");
        assert!(!status(raw, &settings).coexistence_ready);
    }

    #[test]
    fn peer_ping_tracks_transitions_and_never_guesses_direct() {
        let result = parse_ping(
            "test",
            "pong from test via DERP(nyc) in 30ms
pong from test via peer-relay(192.0.2.2:7777:vni:1) in 5ms
pong from test via [2001:db8::1]:1234 in 600µs",
        );
        assert_eq!(result.sample_count, 3);
        assert_eq!(result.via, "DERP → Peer Relay → P2P");
        assert_eq!(result.latency_ms, Some(0.6));
        assert_eq!(
            parse_ping(
                "test",
                "pong from test via DERP(nyc) in 30ms
pong from test via DERP(nyc) in 1s"
            )
            .via,
            "DERP"
        );
        assert_eq!(
            parse_ping("test", "pong from test via new-relay in 1s").via,
            "Unknown"
        );
        assert!(!parse_ping("test", "timeout via 127.0.0.1:1 in 2s").reachable);
    }

    #[test]
    fn overlap_distinguishes_self_from_other_vpns_and_local_subnets() {
        let links = crate::interfaces::parse_ifconfig_interfaces(
            "utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n    inet 100.64.0.4 --> 100.64.0.4 netmask 0xffffffff\nen0: flags=8863<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n    inet 10.1.1.1 netmask 0xffffff00\n    status: active\n",
            &Default::default(),
            Some("en0"),
        );
        assert_eq!(links.len(), 2);
        let own = vec!["100.64.0.4".to_string()];
        assert!(!foreign_prefix(&own, &[], &links));
        assert!(foreign_prefix(&[], &[], &links));
        assert!(foreign_prefix(&own, &["10.1.0.0/16".to_string()], &links));
        assert!(!foreign_prefix(&own, &["10.2.0.0/16".to_string()], &links));
    }
}
