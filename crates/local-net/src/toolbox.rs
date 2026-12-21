use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use chrono::Utc;
use core_model::{
    DnsCompareEntry, DnsCompareReport, FailureStage, RouteError, RouteResult, TlsInspectReport,
    TracerouteHop, TracerouteReport,
};
use serde_json::Value;

pub fn sanitize_host(raw: &str) -> RouteResult<String> {
    let stripped = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();

    // Preserve bracketed or bare IPv6 literals without splitting on ':'
    let host = if let Some(inner) = stripped.strip_prefix('[') {
        inner.split(']').next().unwrap_or("").trim()
    } else if stripped.parse::<std::net::IpAddr>().is_ok() {
        stripped
    } else if stripped.matches(':').count() == 1 {
        stripped.split(':').next().unwrap_or("").trim()
    } else {
        stripped
    };

    if host.is_empty()
        || host.starts_with('-')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(RouteError::new(
            FailureStage::ApiProbe,
            "请输入合法的域名或 IP 地址",
        ));
    }
    Ok(host.to_string())
}

/// Runs a bounded macOS `traceroute -n -m 18 -q 2 -w 2 <target>` to inspect network hops.
pub async fn run_traceroute(target: &str) -> RouteResult<TracerouteReport> {
    let host = sanitize_host(target)?;
    let bin = if host.contains(':') {
        "/usr/sbin/traceroute6"
    } else {
        "/usr/sbin/traceroute"
    };
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::process::Command::new(bin)
            .kill_on_drop(true)
            .args(["-n", "-m", "18", "-q", "2", "-w", "2", &host])
            .output(),
    )
    .await;

    match out {
        Ok(Ok(output)) => {
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let hops = parse_traceroute_output(&stdout);
            Ok(TracerouteReport {
                target: host,
                completed: !hops.is_empty() && output.status.success(),
                hops,
                raw_error: if output.status.success() {
                    None
                } else {
                    Some(stderr.trim().to_string()).filter(|s| !s.is_empty())
                },
                generated_at: Utc::now(),
            })
        }
        Ok(Err(e)) => Ok(TracerouteReport {
            target: host,
            hops: Vec::new(),
            completed: false,
            raw_error: Some(e.to_string()),
            generated_at: Utc::now(),
        }),
        Err(_) => Ok(TracerouteReport {
            target: host,
            hops: Vec::new(),
            completed: false,
            raw_error: Some("Traceroute 超时（部分中间路由可能屏蔽 ICMP/UDP 回应）".into()),
            generated_at: Utc::now(),
        }),
    }
}

pub fn parse_traceroute_output(text: &str) -> Vec<TracerouteHop> {
    let mut hops = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let Ok(hop_num) = cols[0].parse::<u8>() else {
            continue;
        };
        let mut ip: Option<String> = None;
        let mut rtts = Vec::new();
        let mut idx = 1;
        while idx < cols.len() {
            let tok = cols[idx];
            if tok == "*" {
                idx += 1;
                continue;
            }
            if ip.is_none() && (tok.contains('.') || tok.contains(':')) && tok.parse::<f64>().is_err()
            {
                ip = Some(tok.to_string());
                idx += 1;
                continue;
            }
            if idx + 1 < cols.len()
                && cols[idx + 1] == "ms"
                && let Ok(v) = tok.parse::<f64>()
            {
                rtts.push((v * 10.0).round() / 10.0);
                idx += 2;
                continue;
            }
            idx += 1;
        }
        let timed_out = ip.is_none();
        hops.push(TracerouteHop {
            hop: hop_num,
            ip,
            rtt_ms: rtts,
            timed_out,
        });
    }
    hops
}

/// Inspects a remote server's TLS version, cipher, certificate chain subject/issuer, validity,
/// and SAN domains using macOS's built-in `/usr/bin/openssl` (detects MITM/self-signed certs).
pub async fn inspect_tls_cert(host_raw: &str, port: u16) -> RouteResult<TlsInspectReport> {
    let host = sanitize_host(host_raw)?;
    let port = if port == 0 { 443 } else { port };
    let connect_arg = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let start = Instant::now();

    // Single TLS handshake via `openssl s_client` (returns Protocol, Cipher, Verify code & PEM in 1 RTT)
    let full_cert = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::process::Command::new("/usr/bin/openssl")
            .kill_on_drop(true)
            .args(["s_client", "-connect", &connect_arg, "-servername", &host])
            .stdin(std::process::Stdio::null())
            .output(),
    )
    .await;

    let latency_ms = start.elapsed().as_millis() as u64;
    let Ok(Ok(cert_out)) = full_cert else {
        return Ok(TlsInspectReport {
            host,
            port,
            ok: false,
            tls_version: None,
            cipher: None,
            subject: None,
            issuer: None,
            not_before: None,
            not_after: None,
            san_domains: Vec::new(),
            verify_ok: false,
            verify_message: "连接或 TLS 握手超时".into(),
            latency_ms,
            error: Some("无法完成 TLS 握手".into()),
            generated_at: Utc::now(),
        });
    };

    let raw = format!(
        "{}\n{}",
        String::from_utf8_lossy(&cert_out.stdout),
        String::from_utf8_lossy(&cert_out.stderr)
    );

    let mut tls_version = None;
    let mut cipher = None;
    let mut verify_ok = false;
    let mut verify_message = "未获取校验结果".to_string();

    for line in raw.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("Protocol  :") {
            tls_version = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("Protocol version:") {
            tls_version = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("Cipher    :") {
            cipher = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("Ciphersuite:") {
            cipher = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("Verify return code:") {
            verify_ok = v.trim().starts_with("0 (ok)");
            verify_message = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("Verification:") {
            let clean = v.trim();
            verify_ok = clean.eq_ignore_ascii_case("OK");
            verify_message = clean.to_string();
        }
    }

    // Extract PEM block and parse with `openssl x509 -noout -subject -issuer -dates -ext subjectAltName`
    let mut subject = None;
    let mut issuer = None;
    let mut not_before = None;
    let mut not_after = None;
    let mut san = SubjectAltNames::default();

    const BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
    const END_CERT: &str = "-----END CERTIFICATE-----";
    if let Some(beg) = raw.find(BEGIN_CERT)
        && let Some(rel_end) = raw[beg..].find(END_CERT)
    {
        let pem = &raw[beg..beg + rel_end + END_CERT.len()];
        if let Ok(mut child) = tokio::process::Command::new("/usr/bin/openssl")
            .kill_on_drop(true)
            .args([
                "x509",
                "-noout",
                "-subject",
                "-issuer",
                "-dates",
                // macOS LibreSSL has no `-ext`; `-text` carries the SAN extension.
                "-text",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(pem.as_bytes()).await;
            }
            if let Ok(Ok(xout)) =
                tokio::time::timeout(Duration::from_secs(4), child.wait_with_output()).await
            {
                let fields = parse_x509_text(&String::from_utf8_lossy(&xout.stdout));
                subject = fields.subject;
                issuer = fields.issuer;
                not_before = fields.not_before;
                not_after = fields.not_after;
                san = fields.san;
            }
        }
    }

    // Verify peer hostname against certificate SANs (or CN fallback), because macOS
    // LibreSSL `s_client` checks CA chain without checking hostname by default.
    if verify_ok && !cert_matches_host(&host, &san, subject.as_deref()) {
        verify_ok = false;
        verify_message = format!("证书域名不匹配目标主机 {host}（可能存在 MITM 或证书错配）");
    }

    let ok = subject.is_some() || tls_version.is_some();
    // Display at most 12 names; matching above always uses the complete list.
    let san_domains: Vec<String> = san.dns.into_iter().take(12).collect();

    Ok(TlsInspectReport {
        host,
        port,
        ok,
        tls_version,
        cipher,
        subject,
        issuer,
        not_before,
        not_after,
        san_domains,
        verify_ok,
        verify_message,
        latency_ms,
        error: if ok {
            None
        } else {
            Some("未能读取对端 TLS 证书".into())
        },
        generated_at: Utc::now(),
    })
}

/// Compares DNS A-record answers across System DNS, Cloudflare DoH (`1.1.1.1`), and AliDNS DoH
/// (`223.5.5.5`) to detect local DNS hijacking or GFW DNS poisoning.
pub async fn compare_dns_resolvers(domain_raw: &str) -> RouteResult<DnsCompareReport> {
    let domain = sanitize_host(domain_raw)?;

    let (sys, cf, ali) = tokio::join!(
        resolve_system(&domain),
        resolve_doh_json(
            "Cloudflare DoH",
            "https://1.1.1.1/dns-query",
            &domain,
            true
        ),
        resolve_doh_json("AliDNS DoH", "https://223.5.5.5/resolve", &domain, false),
    );

    let entries = vec![sys.clone(), cf.clone(), ali.clone()];
    let sys_set: BTreeSet<&str> = sys.ips.iter().map(|s| s.as_str()).collect();
    let cf_set: BTreeSet<&str> = cf.ips.iter().map(|s| s.as_str()).collect();

    let (consistent, verdict) = if sys.ok && cf.ok {
        let overlap = !sys_set.is_disjoint(&cf_set);
        let has_bogon = sys
            .ips
            .iter()
            .any(|ip| ip.starts_with("198.18.") || ip.starts_with("198.19.") || ip.starts_with("127.") || ip == "0.0.0.0");
        if has_bogon {
            (
                false,
                "本机 DNS 返回 FakeIP / 环回地址（通常表示 sing-box FakeIP 或 /etc/hosts 正在接管该域名）"
                    .into(),
            )
        } else if overlap {
            (true, "本机 DNS 与 Cloudflare DoH 返回一致，未发现 DNS 污染/劫持".into())
        } else {
            (
                false,
                "本机 DNS 与 Cloudflare DoH 返回不同 IP（可能是 CDN 就近调度，也可能是本地 DNS 污染；请核对归属地）"
                    .into(),
            )
        }
    } else if !sys.ok && cf.ok {
        (false, "本机 DNS 解析失败，但加密 DoH 可正常解析（本地 DNS 可能受限或异常）".into())
    } else {
        (false, "部分解析器不可达，请检查网络连接后重试".into())
    };

    Ok(DnsCompareReport {
        domain,
        entries,
        consistent,
        verdict,
        generated_at: Utc::now(),
    })
}

async fn resolve_system(domain: &str) -> DnsCompareEntry {
    let start = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((domain, 443)),
    )
    .await;
    let latency_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(Ok(addrs)) => {
            let mut ips: BTreeSet<String> = BTreeSet::new();
            for a in addrs {
                if a.is_ipv4() {
                    ips.insert(a.ip().to_string());
                }
            }
            DnsCompareEntry {
                resolver_name: "本机系统 DNS".into(),
                resolver_endpoint: "macOS mDNSResponder".into(),
                ips: ips.into_iter().collect(),
                latency_ms,
                ok: true,
                error: None,
            }
        }
        Ok(Err(e)) => DnsCompareEntry {
            resolver_name: "本机系统 DNS".into(),
            resolver_endpoint: "macOS mDNSResponder".into(),
            ips: Vec::new(),
            latency_ms,
            ok: false,
            error: Some(e.to_string()),
        },
        Err(_) => DnsCompareEntry {
            resolver_name: "本机系统 DNS".into(),
            resolver_endpoint: "macOS mDNSResponder".into(),
            ips: Vec::new(),
            latency_ms,
            ok: false,
            error: Some("超时".into()),
        },
    }
}

async fn resolve_doh_json(
    name: &str,
    endpoint: &str,
    domain: &str,
    accept_dns_json: bool,
) -> DnsCompareEntry {
    let start = Instant::now();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build();
    let Ok(client) = client else {
        return DnsCompareEntry {
            resolver_name: name.into(),
            resolver_endpoint: endpoint.into(),
            ips: Vec::new(),
            latency_ms: 0,
            ok: false,
            error: Some("Client init error".into()),
        };
    };
    let url = format!("{endpoint}?name={domain}&type=A");
    let mut req = client.get(&url);
    if accept_dns_json {
        req = req.header("Accept", "application/dns-json");
    }
    match req.send().await {
        Ok(mut resp) if resp.status().is_success() => {
            const MAX_DOH_BYTES: usize = 512 * 1024;
            let latency_ms = start.elapsed().as_millis() as u64;
            let mut body = Vec::new();
            let mut too_large = false;
            while let Ok(Some(chunk)) = resp.chunk().await {
                if chunk.len() > MAX_DOH_BYTES - body.len() {
                    too_large = true;
                    break;
                }
                body.extend_from_slice(&chunk);
            }
            if too_large {
                return DnsCompareEntry {
                    resolver_name: name.into(),
                    resolver_endpoint: endpoint.into(),
                    ips: Vec::new(),
                    latency_ms,
                    ok: false,
                    error: Some("DoH 响应超过 512 KiB 上限".into()),
                };
            }
            let ips = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v.get("Answer").and_then(|a| a.as_array()).cloned())
                .map(|arr| {
                    arr.iter()
                        .filter(|item| item.get("type").and_then(|t| t.as_u64()) == Some(1))
                        .filter_map(|item| {
                            item.get("data").and_then(|d| d.as_str()).map(|s| s.to_string())
                        })
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            DnsCompareEntry {
                resolver_name: name.into(),
                resolver_endpoint: endpoint.into(),
                ips,
                latency_ms,
                ok: true,
                error: None,
            }
        }
        Ok(resp) => DnsCompareEntry {
            resolver_name: name.into(),
            resolver_endpoint: endpoint.into(),
            ips: Vec::new(),
            latency_ms: start.elapsed().as_millis() as u64,
            ok: false,
            error: Some(format!("HTTP {}", resp.status().as_u16())),
        },
        Err(e) => DnsCompareEntry {
            resolver_name: name.into(),
            resolver_endpoint: endpoint.into(),
            ips: Vec::new(),
            latency_ms: start.elapsed().as_millis() as u64,
            ok: false,
            error: Some(e.to_string()),
        },
    }
}

fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if p == h {
        return true;
    }
    if let Some(rest) = p.strip_prefix("*.") {
        // RFC 6125: wildcard matches exactly one leftmost label
        if let Some(prefix) = h.strip_suffix(rest)
            && let Some(label) = prefix.strip_suffix('.')
        {
            return !label.is_empty() && !label.contains('.');
        }
    }
    false
}

#[derive(Default)]
struct SubjectAltNames {
    dns: Vec<String>,
    ips: Vec<std::net::IpAddr>,
}

#[derive(Default)]
struct X509Fields {
    subject: Option<String>,
    issuer: Option<String>,
    not_before: Option<String>,
    not_after: Option<String>,
    san: SubjectAltNames,
}

/// Parses `openssl x509 -noout -subject -issuer -dates -text`. Only the line that
/// follows the SAN extension header is read as names, never other `DNS:` text.
fn parse_x509_text(text: &str) -> X509Fields {
    let mut out = X509Fields::default();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("subject=") {
            out.subject.get_or_insert_with(|| v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("issuer=") {
            out.issuer.get_or_insert_with(|| v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("notBefore=") {
            out.not_before = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("notAfter=") {
            out.not_after = Some(v.trim().to_string());
        } else if t.starts_with("X509v3 Subject Alternative Name")
            && let Some(names) = lines.next()
        {
            for part in names.split(',') {
                let part = part.trim();
                if let Some(dns) = part.strip_prefix("DNS:") {
                    out.san.dns.push(dns.trim().to_string());
                } else if let Some(ip) = part.strip_prefix("IP Address:")
                    && let Ok(ip) = ip.trim().parse()
                {
                    out.san.ips.push(ip);
                }
            }
        }
    }
    out
}

/// RFC 6125: an IP target matches only IP SANs. A DNS target matches DNS SANs,
/// and the subject CN only when the certificate has no SAN at all.
fn cert_matches_host(host: &str, san: &SubjectAltNames, subject: Option<&str>) -> bool {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        return san.ips.contains(&ip);
    }
    if !san.dns.is_empty() || !san.ips.is_empty() {
        return san.dns.iter().any(|name| dns_pattern_matches(name, host));
    }
    if let Some(subj) = subject {
        for part in subj.split([',', '/']) {
            let t = part.trim();
            if let Some(cn) = t
                .strip_prefix("CN=")
                .or_else(|| t.strip_prefix("CN = "))
                .map(str::trim)
                && dns_pattern_matches(cn, host)
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_host_preserves_ipv6_and_cert_hostname_check_catches_mitm() {
        assert_eq!(sanitize_host("2606:4700:4700::1111").unwrap(), "2606:4700:4700::1111");
        assert_eq!(sanitize_host("[2606:4700:4700::1111]:443").unwrap(), "2606:4700:4700::1111");
        assert_eq!(sanitize_host("https://example.com:8443/path").unwrap(), "example.com");
        let dns = |names: &[&str]| SubjectAltNames {
            dns: names.iter().map(|n| n.to_string()).collect(),
            ips: Vec::new(),
        };
        assert!(cert_matches_host("api.example.com", &dns(&["*.example.com"]), None));
        assert!(!cert_matches_host("a.b.example.com", &dns(&["*.example.com"]), None));
        assert!(!cert_matches_host("target.example", &dns(&["attacker.example"]), None));
    }

    #[test]
    fn libressl_text_output_yields_full_san_and_ip_matching() {
        // Shape of macOS LibreSSL 3.3 `x509 -noout -subject -issuer -dates -text`.
        let mut names: Vec<String> = (0..40).map(|i| format!("DNS:*.svc{i}.example")).collect();
        names.push("DNS:*.youtube.com".into());
        let text = format!(
            "subject= /CN=*.google.com\nissuer= /C=US/O=Google Trust Services/CN=WR2\n\
             notBefore=Nov 30 08:34:09 2026 GMT\nnotAfter=Feb 22 08:34:08 2027 GMT\n\
             Certificate:\n        X509v3 extensions:\n\
             \x20           X509v3 CRL Distribution Points:\n                URI:http://c.example/DNS:evil.example\n\
             \x20           X509v3 Subject Alternative Name: \n                {}\n",
            names.join(", ")
        );
        let fields = parse_x509_text(&text);
        assert_eq!(fields.subject.as_deref(), Some("/CN=*.google.com"));
        assert_eq!(fields.not_after.as_deref(), Some("Feb 22 08:34:08 2027 GMT"));
        assert_eq!(fields.san.dns.len(), 41);
        // The 41st SAN still matches; display truncation must not cause a MITM alarm.
        assert!(cert_matches_host("www.youtube.com", &fields.san, fields.subject.as_deref()));
        assert!(!cert_matches_host("evil.example", &fields.san, None));

        let ip = parse_x509_text(
            "X509v3 Subject Alternative Name: \n    DNS:cloudflare-dns.com, IP Address:1.1.1.1, \
             IP Address:2606:4700:4700:0:0:0:0:1001\n",
        );
        assert!(cert_matches_host("1.1.1.1", &ip.san, None));
        assert!(cert_matches_host("2606:4700:4700::1001", &ip.san, None));
        assert!(!cert_matches_host("1.0.0.2", &ip.san, Some("CN=1.0.0.2")));
    }

    #[test]
    fn parses_traceroute_hops_cleanly() {
        let sample = "\
traceroute to 1.1.1.1 (1.1.1.1), 18 hops max, 52 byte packets
 1  192.168.1.1  1.421 ms  1.210 ms
 2  * *
 3  1.1.1.1  12.880 ms  13.100 ms
";
        let hops = parse_traceroute_output(sample);
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].ip.as_deref(), Some("192.168.1.1"));
        assert!(!hops[0].timed_out);
        assert!(hops[1].timed_out);
        assert_eq!(hops[2].ip.as_deref(), Some("1.1.1.1"));
    }
}
