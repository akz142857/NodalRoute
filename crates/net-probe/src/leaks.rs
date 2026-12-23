use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::Utc;
use core_model::{
    CheckStatus, DnsResolverObservation, LeakDiagnosticsReport, RouteResult, StunObservation,
};
use rand::Rng;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use uuid::Uuid;

use crate::{build_http_client, build_strict_https_client, fetch_ip_geo};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_SERVER_PRIMARY: &str = "stun.cloudflare.com:3478";
const STUN_SERVER_FALLBACK: &str = "stun.l.google.com:19302";

/// Actively probes DNS resolvers (system default vs explicit proxy via unique wildcard subdomain `edns.ip-api.com`)
/// and UDP/STUN mapped addresses (System UDP + SOCKS5 UDP Associate via `sing-box` mixed port).
pub async fn probe_leaks(proxy_port: Option<u16>) -> RouteResult<LeakDiagnosticsReport> {
    let direct_client = build_http_client(None, 8)?;
    let direct_geo_client = build_strict_https_client(None, 4)?;
    let proxy_client = match proxy_port {
        Some(p) => Some(build_http_client(Some(p), 10)?),
        None => None,
    };
    let proxy_geo_client = match proxy_port {
        Some(p) => Some(build_strict_https_client(Some(p), 4)?),
        None => None,
    };

    let sys_dns_fut = tokio::task::spawn_blocking(read_system_dns_servers);
    let direct_geo_fut = fetch_ip_geo(&direct_geo_client, None);
    let proxy_geo_fut = async {
        match &proxy_geo_client {
            Some(c) => fetch_ip_geo(c, None).await,
            None => None,
        }
    };
    let direct_dns_fut = probe_edns_resolver(&direct_client, "direct");
    let proxy_dns_fut = async {
        match &proxy_client {
            Some(c) => probe_edns_resolver(c, "proxy").await,
            None => None,
        }
    };
    let direct_stun_fut = probe_direct_stun();
    let proxy_stun_fut = async {
        match proxy_port {
            Some(p) => Some(probe_socks5_udp_stun(p, None).await),
            None => None,
        }
    };

    let (sys_dns_res, direct_geo, proxy_geo, direct_dns, proxy_dns, direct_stun, proxy_stun, v6) = tokio::join!(
        sys_dns_fut,
        direct_geo_fut,
        proxy_geo_fut,
        direct_dns_fut,
        proxy_dns_fut,
        direct_stun_fut,
        proxy_stun_fut,
        v6_pair(proxy_port)
    );

    let system_dns_servers = sys_dns_res.unwrap_or_default();
    let proxy_exit_ip = proxy_geo.as_ref().map(|g| g.ip.clone());
    let proxy_exit_country = proxy_geo.as_ref().and_then(|g| g.country.clone());
    let direct_exit_ip = direct_geo.as_ref().map(|g| g.ip.clone());
    let direct_country = direct_geo.as_ref().and_then(|g| g.country.clone());

    let mut dns_observations = Vec::new();
    if let Some(mut obs) = proxy_dns {
        obs.matches_exit = compare_geo_match(obs.geo.as_deref(), proxy_exit_country.as_deref());
        dns_observations.push(obs);
    }
    if let Some(mut obs) = direct_dns {
        obs.matches_exit = compare_geo_match(obs.geo.as_deref(), direct_country.as_deref());
        dns_observations.push(obs);
    }

    let (dns_verdict, dns_summary) = evaluate_dns_verdict(
        proxy_port.is_some(),
        &dns_observations,
        proxy_exit_country.as_deref(),
        direct_country.as_deref(),
    );

    let mut stun_observations = Vec::new();
    if let Some(ps) = proxy_stun {
        stun_observations.push(ps);
    }
    stun_observations.push(direct_stun);
    stun_observations.extend(v6);

    let local = crate::privacy::local_public().await;
    let (udp_verdict, udp_summary) = evaluate_udp_verdict(
        proxy_port.is_some(),
        &stun_observations,
        proxy_exit_ip.as_deref(),
        &local,
    );

    let mut families = Vec::new();
    for ip in stun_observations
        .iter()
        .filter_map(|o| o.mapped_ip.as_deref()?.parse::<IpAddr>().ok())
    {
        let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" }.to_string();
        if !families.contains(&family) {
            families.push(family);
        }
    }
    Ok(LeakDiagnosticsReport {
        coverage: Some(core_model::LeakCoverage {
            system_path: "system_default".into(),
            dns_target: "http://*.edns.ip-api.com".into(),
            local_public_available: !local.is_empty(),
            address_families: families,
        }),
        proxy_running: proxy_port.is_some(),
        proxy_exit_ip,
        proxy_exit_country,
        direct_exit_ip,
        system_dns_servers,
        dns_observations,
        dns_verdict,
        dns_summary,
        stun_observations,
        udp_verdict,
        udp_summary,
        generated_at: Utc::now().to_rfc3339(),
    })
}

async fn probe_edns_resolver(
    client: &reqwest::Client,
    path: &str,
) -> Option<DnsResolverObservation> {
    let token = Uuid::new_v4().simple().to_string();
    let url = format!("http://{token}.edns.ip-api.com/json");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = crate::probe_json(resp).await.ok()?;
    let resolver: IpAddr = val.pointer("/dns/ip")?.as_str()?.parse().ok()?;
    if crate::is_bogon_ip(resolver) {
        return None;
    }
    let dns_ip = resolver.to_string();
    let dns_geo = val
        .pointer("/dns/geo")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    Some(DnsResolverObservation {
        resolver_ip: dns_ip,
        geo: dns_geo,
        path: path.to_string(),
        matches_exit: None,
    })
}

fn country_matches_geo(geo_text: &str, country: &str) -> bool {
    let dg = geo_text.to_ascii_lowercase();
    let needle = country.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return false;
    }
    // Two-letter ISO codes (e.g. "US" from ipinfo.io) must not substring-match
    // unrelated country names like "russia" or "australia".
    if needle.len() == 2 && needle.chars().all(|c| c.is_ascii_alphabetic()) {
        let alias = match needle.as_str() {
            "us" => Some("united states"),
            "cn" => Some("china"),
            "hk" => Some("hong kong"),
            "tw" => Some("taiwan"),
            "jp" => Some("japan"),
            "sg" => Some("singapore"),
            "kr" => Some("south korea"),
            "gb" | "uk" => Some("united kingdom"),
            "de" => Some("germany"),
            "fr" => Some("france"),
            "nl" => Some("netherlands"),
            "ca" => Some("canada"),
            "au" => Some("australia"),
            "ru" => Some("russia"),
            _ => None,
        };
        if let Some(full) = alias
            && dg.contains(full)
        {
            return true;
        }
        return dg
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == needle);
    }
    dg.contains(&needle)
}

fn compare_geo_match(dns_geo: Option<&str>, exit_country: Option<&str>) -> Option<bool> {
    let (Some(dg), Some(ec)) = (dns_geo, exit_country) else {
        return None;
    };
    Some(country_matches_geo(dg, ec))
}

fn evaluate_dns_verdict(
    proxy_running: bool,
    obs: &[DnsResolverObservation],
    proxy_country: Option<&str>,
    direct_country: Option<&str>,
) -> (CheckStatus, String) {
    let proxy = obs.iter().find(|o| o.path == "proxy");
    let system = obs.iter().find(|o| o.path == "direct");
    let reason = match (proxy_running, proxy, system) {
        (false, _, _) => "无代理对照，请先连接代理。",
        (_, None, _) => "未取得代理 DNS 样本，请检查节点是否允许 HTTP 并重试。",
        (_, _, None) => "缺少系统 DNS 样本，请重试。",
        (_, Some(p), Some(s)) if p.resolver_ip == s.resolver_ip => {
            "两条路径使用同一解析器，请核对 DNS 分流。"
        }
        (_, Some(p), Some(_))
            if p.matches_exit == Some(false)
                || (proxy_country != direct_country
                    && compare_geo_match(p.geo.as_deref(), direct_country) == Some(true)) =>
        {
            "解析器地区与预期路径有差异，请核对 DNS 分流。"
        }
        _ => "已取得解析器样本。明文 HTTP 结果仅供参考，请在浏览器复核。",
    };
    (CheckStatus::Warning, reason.into())
}

fn evaluate_udp_verdict(
    proxy_running: bool,
    obs: &[StunObservation],
    proxy_exit_ip: Option<&str>,
    local_public: &[IpAddr],
) -> (CheckStatus, String) {
    let mapped = |o: &StunObservation| {
        o.mapped_ip
            .as_deref()?
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| o.ok && !crate::is_bogon_ip(*ip))
    };
    // I26: a confirmed local address takes priority, even on a shared TCP/UDP exit.
    if obs
        .iter()
        .filter_map(mapped)
        .any(|ip| local_public.contains(&ip))
    {
        return (
            CheckStatus::Error,
            "STUN 暴露了本机网卡的公网地址，请暂停登录并检查路由。".into(),
        );
    }
    let proxy = obs
        .iter()
        .find(|o| o.path == "proxy_socks5_udp" && o.server != V6_TARGET);
    let system = obs
        .iter()
        .find(|o| o.path == "direct_udp" && o.server != V6_TARGET);
    let warning = |reason: &str| (CheckStatus::Warning, reason.to_owned());
    if !proxy_running {
        return warning("无代理对照，请先连接代理。");
    }
    let Some(p) = proxy.filter(|p| mapped(p).is_some()) else {
        return warning("无法确认 SOCKS5 UDP 转发，请检查节点或重试。");
    };
    let Some(s) = system.filter(|s| mapped(s).is_some() && p.server == s.server) else {
        return warning("缺少同一目标的 STUN 对照，请重试。");
    };
    let Some(http) = proxy_exit_ip.and_then(|v| v.parse::<IpAddr>().ok()) else {
        return warning("未取得代理 HTTP 出口，请重试。");
    };
    if mapped(p) != Some(http) || mapped(p) != mapped(s) {
        return warning("出口或地址族有差异，请核对 UDP 分流并在浏览器复核。");
    }
    let mut v6 = obs.iter().filter(|o| o.server == V6_TARGET);
    if let Some(system) = v6.next() {
        match v6.next() {
            Some(proxy) if mapped(system).is_some() && mapped(system) == mapped(proxy) => {}
            Some(proxy) if mapped(system).is_some() && mapped(proxy).is_some() => {
                return warning("IPv6 出口不同，请检查分流。");
            }
            _ => return warning("IPv6 对照不完整，请检查 IPv6 路由与节点支持。"),
        }
    }
    warning("本次出口一致，仍需在登录浏览器中复核。")
}

fn read_system_dns_servers() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("scutil").arg("--dns").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut servers = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver[")
                    && let Some((_, addr)) = rest.split_once(':')
                {
                    let ip = addr.trim().to_string();
                    if !ip.is_empty() && !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
            }
            return servers;
        }
    }
    Vec::new()
}

/// Builds a 20-byte RFC 5389 STUN Binding Request packet and returns `(packet, txn_id)`.
pub fn build_stun_binding_request() -> ([u8; 20], [u8; 12]) {
    let mut pkt = [0u8; 20];
    // Type: Binding Request (0x0001), Length: 0x0000
    pkt[0] = 0x00;
    pkt[1] = 0x01;
    pkt[2] = 0x00;
    pkt[3] = 0x00;
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    let mut txn_id = [0u8; 12];
    rand::rng().fill(&mut txn_id);
    pkt[8..20].copy_from_slice(&txn_id);
    (pkt, txn_id)
}

/// Parses a RFC 5389 STUN Binding Success Response (`0x0101`) extracting XOR-MAPPED-ADDRESS or MAPPED-ADDRESS.
pub fn parse_stun_binding_response(buf: &[u8], expected_txn: &[u8; 12]) -> Option<SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != 0x0101 {
        return None;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE || &buf[8..20] != expected_txn {
        return None;
    }

    if !msg_len.is_multiple_of(4) || 20 + msg_len != buf.len() {
        return None;
    }
    let end = buf.len();
    let mut offset = 20;
    let mut fallback_mapped: Option<SocketAddr> = None;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            break;
        }
        let val = &buf[offset..offset + attr_len];
        if attr_type == 0x0020 && val.len() >= 8 {
            // XOR-MAPPED-ADDRESS
            let family = val[1];
            let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == 0x01 && val.len() >= 8 {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                let ip = Ipv4Addr::new(
                    val[4] ^ cookie_bytes[0],
                    val[5] ^ cookie_bytes[1],
                    val[6] ^ cookie_bytes[2],
                    val[7] ^ cookie_bytes[3],
                );
                return Some(SocketAddr::new(IpAddr::V4(ip), xport));
            } else if family == 0x02 && val.len() >= 20 {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(expected_txn);
                let mut ip_bytes = [0u8; 16];
                for i in 0..16 {
                    ip_bytes[i] = val[4 + i] ^ mask[i];
                }
                return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), xport));
            }
        } else if attr_type == 0x0001 && val.len() >= 8 {
            // MAPPED-ADDRESS
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]);
            if family == 0x01 {
                let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                fallback_mapped = Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && val.len() == 20 {
                let bytes: [u8; 16] = val[4..20].try_into().ok()?;
                fallback_mapped = Some(SocketAddr::new(IpAddr::V6(bytes.into()), port));
            }
        }
        // STUN attributes are padded to 4-byte boundaries
        let padded = (attr_len + 3) & !3;
        offset += padded;
    }

    fallback_mapped
}

async fn system_stun(target: SocketAddr) -> Option<SocketAddr> {
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(target).await.ok()?;
    let (pkt, txn) = build_stun_binding_request();
    sock.send(&pkt).await.ok()?;
    let mut buf = [0u8; 512];
    let n = sock.recv(&mut buf).await.ok()?;
    parse_stun_binding_response(&buf[..n], &txn)
}

const V6_TARGET: &str = "stun.cloudflare.com:3478 (IPv6)";

async fn v6_pair(port: Option<u16>) -> Vec<StunObservation> {
    let target = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host(STUN_SERVER_PRIMARY),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .and_then(|mut addrs| addrs.find(|a| a.is_ipv6() && !crate::is_bogon_ip(a.ip())));
    let Some(target) = target else {
        return vec![missing_v6()];
    };
    let (ordinary, proxy) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(4), system_stun(target)),
        async {
            match port {
                Some(p) => Some(probe_socks5_udp_stun(p, Some(target)).await),
                None => None,
            }
        }
    );
    let mut sample = missing_v6();
    if let Ok(Some(addr)) = ordinary
        && addr.is_ipv6()
    {
        sample.ok = true;
        sample.mapped_ip = Some(addr.ip().to_string());
        sample.mapped_port = Some(addr.port());
        sample.error = None;
    } else {
        sample.error = Some("IPv6 STUN 无响应".into());
    }
    let mut pair = vec![sample];
    pair.extend(proxy);
    pair
}

fn missing_v6() -> StunObservation {
    StunObservation {
        path: "direct_udp".into(),
        server: V6_TARGET.into(),
        mapped_ip: None,
        mapped_port: None,
        latency_ms: None,
        ok: false,
        error: Some("未取得 IPv6 STUN 目标".into()),
    }
}

async fn probe_single_direct_stun(server: &'static str) -> Option<StunObservation> {
    let start = Instant::now();
    let res = tokio::time::timeout(Duration::from_secs(4), async {
        let target = tokio::net::lookup_host(server)
            .await
            .ok()?
            .find(|a| a.is_ipv4())?;
        system_stun(target).await
    })
    .await;
    let ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(Some(mapped)) => Some(StunObservation {
            path: "direct_udp".to_string(),
            server: server.to_string(),
            mapped_ip: Some(mapped.ip().to_string()),
            mapped_port: Some(mapped.port()),
            latency_ms: Some(ms),
            ok: true,
            error: None,
        }),
        _ => None,
    }
}

async fn probe_direct_stun() -> StunObservation {
    let f1 = probe_single_direct_stun(STUN_SERVER_PRIMARY);
    let f2 = probe_single_direct_stun(STUN_SERVER_FALLBACK);
    // Prefer a comparable target even when the fallback responds first.
    let (primary, fallback) = tokio::join!(f1, f2);
    if let Some(obs) = primary.or(fallback) {
        return obs;
    }

    StunObservation {
        path: "direct_udp".to_string(),
        server: STUN_SERVER_PRIMARY.to_string(),
        mapped_ip: None,
        mapped_port: None,
        latency_ms: None,
        ok: false,
        error: Some("系统 UDP STUN 超时".to_string()),
    }
}

/// Sends a STUN Binding Request via RFC 1928 SOCKS5 UDP Associate on `127.0.0.1:<mixed_port>`.
async fn probe_socks5_udp_stun(mixed_port: u16, target: Option<SocketAddr>) -> StunObservation {
    let server = if target.is_some() {
        V6_TARGET
    } else {
        STUN_SERVER_PRIMARY
    };
    let start = Instant::now();
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Open SOCKS5 control TCP connection to local sing-box mixed inbound
        let mut tcp = TcpStream::connect(("127.0.0.1", mixed_port))
            .await
            .map_err(|e| format!("连接本地代理失败: {e}"))?;
        // Greeting: VER=5, NMETHODS=1, NO-AUTH=0
        tcp.write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
        let mut greeting_resp = [0u8; 2];
        tcp.read_exact(&mut greeting_resp)
            .await
            .map_err(|e| e.to_string())?;
        if greeting_resp != [0x05, 0x00] {
            return Err("SOCKS5 握手被拒绝".to_string());
        }

        // 2. Request UDP ASSOCIATE (CMD=0x03, ATYP=IPv4 0.0.0.0:0)
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .map_err(|e| e.to_string())?;
        let mut hdr = [0u8; 4];
        tcp.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(format!("SOCKS5 UDP Associate 失败 (REP={})", hdr[1]));
        }
        let relay_addr: SocketAddr = match hdr[3] {
            0x01 => {
                let mut b = [0u8; 6];
                tcp.read_exact(&mut b).await.map_err(|e| e.to_string())?;
                let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                let port = u16::from_be_bytes([b[4], b[5]]);
                let ip = if ip.is_unspecified() {
                    Ipv4Addr::LOCALHOST
                } else {
                    ip
                };
                SocketAddr::new(IpAddr::V4(ip), port)
            }
            0x04 => {
                let mut b = [0u8; 18];
                tcp.read_exact(&mut b).await.map_err(|e| e.to_string())?;
                let ip_bytes: [u8; 16] = b[0..16].try_into().unwrap();
                let ip = Ipv6Addr::from(ip_bytes);
                let ip = if ip.is_unspecified() {
                    Ipv6Addr::LOCALHOST
                } else {
                    ip
                };
                let port = u16::from_be_bytes([b[16], b[17]]);
                SocketAddr::new(IpAddr::V6(ip), port)
            }
            other => return Err(format!("不支持的 SOCKS5 Relay ATYP={other}")),
        };

        if !relay_addr.ip().is_loopback() {
            return Err("SOCKS5 中继地址异常".into());
        }
        let (stun_pkt, txn) = build_stun_binding_request();
        let mut udp_frame = vec![0, 0, 0];
        // Force the same IPv6 target through both paths. The existing hostname
        // probe separately exercises resolution by the selected proxy.
        if let Some(SocketAddr::V6(addr)) = target {
            udp_frame.push(4);
            udp_frame.extend_from_slice(&addr.ip().octets());
            udp_frame.extend_from_slice(&addr.port().to_be_bytes());
        } else {
            let host = "stun.cloudflare.com";
            udp_frame.extend_from_slice(&[3, host.len() as u8]);
            udp_frame.extend_from_slice(host.as_bytes());
            udp_frame.extend_from_slice(&3478u16.to_be_bytes());
        }
        udp_frame.extend_from_slice(&stun_pkt);

        let bind_addr = if relay_addr.is_ipv6() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let udp = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| e.to_string())?;
        udp.connect(relay_addr).await.map_err(|e| e.to_string())?;
        udp.send(&udp_frame).await.map_err(|e| e.to_string())?;

        let mut buf = [0u8; 1024];
        let n = udp
            .recv(&mut buf)
            .await
            .map_err(|e| format!("UDP 中继无响应: {e}"))?;

        // Strip SOCKS5 UDP header
        let payload = strip_socks5_udp_header(&buf[..n])
            .ok_or_else(|| "SOCKS5 UDP 响应头解析失败".to_string())?;
        // Keep tcp alive until recv completes
        drop(tcp);

        parse_stun_binding_response(payload, &txn)
            .ok_or_else(|| "代理返回的 STUN 响应无效".to_string())
    })
    .await;

    let ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(Ok(mapped)) => StunObservation {
            path: "proxy_socks5_udp".to_string(),
            server: server.to_string(),
            mapped_ip: Some(mapped.ip().to_string()),
            mapped_port: Some(mapped.port()),
            latency_ms: Some(ms),
            ok: true,
            error: None,
        },
        Ok(Err(e)) => StunObservation {
            path: "proxy_socks5_udp".to_string(),
            server: server.to_string(),
            mapped_ip: None,
            mapped_port: None,
            latency_ms: Some(ms),
            ok: false,
            error: Some(e),
        },
        Err(_) => StunObservation {
            path: "proxy_socks5_udp".to_string(),
            server: server.to_string(),
            mapped_ip: None,
            mapped_port: None,
            latency_ms: Some(ms),
            ok: false,
            error: Some("代理 UDP 转发超时（节点可能未开启 UDP）".to_string()),
        },
    }
}

fn strip_socks5_udp_header(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 4 || frame[..3] != [0, 0, 0] {
        return None;
    }
    match frame[3] {
        0x01 if frame.len() >= 10 => Some(&frame[10..]),
        0x04 if frame.len() >= 22 => Some(&frame[22..]),
        0x03 if frame.len() >= 5 => {
            let dlen = frame[4] as usize;
            let hdr_len = 5 + dlen + 2;
            if frame.len() >= hdr_len {
                Some(&frame[hdr_len..])
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_xor_mapped_ipv4_roundtrip() {
        let (_req, txn) = build_stun_binding_request();
        // Build synthetic Binding Success Response for 203.0.113.45:54321
        let ip = [203u8, 0, 113, 45];
        let port: u16 = 54321;
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

        let mut resp = Vec::new();
        resp.extend_from_slice(&[0x01, 0x01, 0x00, 0x0C]); // type + len=12
        resp.extend_from_slice(&cookie);
        resp.extend_from_slice(&txn);
        // XOR-MAPPED-ADDRESS attr: type=0x0020, len=8
        resp.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
        resp.extend_from_slice(&xport.to_be_bytes());
        for i in 0..4 {
            resp.push(ip[i] ^ cookie[i]);
        }

        let parsed = parse_stun_binding_response(&resp, &txn).expect("should parse STUN");
        assert_eq!(parsed.ip().to_string(), "203.0.113.45");
        assert_eq!(parsed.port(), 54321);
    }

    #[test]
    fn xor_ipv6_uses_transaction_id_and_rejects_truncation() {
        let (_, txn) = build_stun_binding_request();
        let ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let mut packet = vec![1, 1, 0, 24];
        let mut mask = STUN_MAGIC_COOKIE.to_be_bytes().to_vec();
        mask.extend_from_slice(&txn);
        packet.extend_from_slice(&mask);
        packet.extend_from_slice(&[0, 32, 0, 20, 0, 2]);
        packet.extend_from_slice(&(3478u16 ^ 0x2112).to_be_bytes());
        packet.extend(ip.octets().into_iter().zip(mask).map(|(a, b)| a ^ b));
        assert_eq!(
            parse_stun_binding_response(&packet, &txn).unwrap(),
            SocketAddr::new(ip.into(), 3478)
        );
        assert!(parse_stun_binding_response(&packet[..43], &txn).is_none());
        let mut wrong = txn;
        wrong[0] ^= 1;
        assert!(parse_stun_binding_response(&packet, &wrong).is_none());
    }

    #[test]
    fn enforces_i26_iso_country_and_direct_first_udp_leak_verdict() {
        assert!(country_matches_geo("United States - Cloudflare", "US"));
        assert!(!country_matches_geo("Russia - Moscow", "US"));
        assert!(!country_matches_geo("Australia - Sydney", "US"));

        let mut leaked_obs = vec![StunObservation {
            path: "proxy_socks5_udp".into(),
            server: "stun.cloudflare.com:3478".into(),
            mapped_ip: Some("8.8.8.8".into()),
            mapped_port: Some(12345),
            latency_ms: Some(15),
            ok: true,
            error: None,
        }];
        let (status, _) = evaluate_udp_verdict(
            true,
            &leaked_obs,
            Some("8.8.8.8"),
            &["8.8.8.8".parse().unwrap()],
        );
        assert_eq!(status, CheckStatus::Error);
        let mut ordinary = leaked_obs[0].clone();
        ordinary.path = "direct_udp".into();
        leaked_obs.push(ordinary);
        let check =
            |samples: &[StunObservation]| evaluate_udp_verdict(true, samples, Some("8.8.8.8"), &[]);
        let (status, reason) = check(&leaked_obs);
        assert_eq!(status, CheckStatus::Warning);
        assert!(reason.contains("一致"));
        leaked_obs.push(missing_v6());
        assert!(check(&leaked_obs).1.contains("IPv6 对照不完整"));
        leaked_obs.pop();
        leaked_obs[1].mapped_ip = Some("1.1.1.1".into());
        assert!(check(&leaked_obs).1.contains("差异"));
        leaked_obs[1].server = STUN_SERVER_FALLBACK.into();
        assert!(check(&leaked_obs).1.contains("缺少"));
        leaked_obs[0].ok = false;
        assert!(check(&leaked_obs).1.contains("无法确认"));
    }

    #[test]
    fn dns_geography_is_not_a_public_ip_and_legacy_reports_have_no_coverage() {
        let sample = |path: &str, ip: &str| DnsResolverObservation {
            resolver_ip: ip.into(),
            geo: Some("China".into()),
            path: path.into(),
            matches_exit: Some(false),
        };
        for obs in [
            vec![],
            vec![sample("proxy", "1.1.1.1")],
            vec![sample("proxy", "1.1.1.1"), sample("direct", "8.8.8.8")],
        ] {
            assert_eq!(
                evaluate_dns_verdict(true, &obs, Some("US"), Some("CN")).0,
                CheckStatus::Warning
            );
        }
        let old: LeakDiagnosticsReport = serde_json::from_value(serde_json::json!({
            "proxy_running": true, "system_dns_servers": [], "dns_observations": [],
            "dns_verdict":"ok", "dns_summary":"old", "stun_observations":[],
            "udp_verdict":"ok", "udp_summary":"old", "generated_at":"old"
        }))
        .unwrap();
        assert!(old.coverage.is_none());
    }
}
