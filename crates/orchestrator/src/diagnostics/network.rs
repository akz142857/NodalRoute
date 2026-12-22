//! Passive checks only. No public lookups, probes, cache flushes or file edits.
use super::advisory;
use crate::{retention, traffic_stats::OwnerSample, vault};
use chrono::{DateTime, Utc};
use core_model::{DoctorReport, LogEntry};
use serde_json::Value;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

type Hosts = BTreeMap<String, BTreeSet<IpAddr>>;

fn host_name(name: &str) -> Option<String> {
    let name = name.trim_end_matches('.');
    (!name.is_empty()
        && name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
    .then(|| name.to_ascii_lowercase())
}

fn hosts(text: &str) -> Hosts {
    let mut names = Hosts::new();
    for line in text.lines() {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let Some(ip) = fields.next().and_then(|s| s.parse::<IpAddr>().ok()) else {
            continue;
        };
        for name in fields.filter_map(host_name) {
            names.entry(name).or_default().insert(ip);
        }
    }
    names
}

fn system_hosts() -> Hosts {
    #[cfg(windows)]
    let path =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
            .join("System32/drivers/etc/hosts");
    #[cfg(not(windows))]
    let path = PathBuf::from("/etc/hosts");
    let mut buf = Vec::new();
    if let Ok(f) = std::fs::File::open(path)
        && f.metadata().is_ok_and(|m| m.is_file())
        && f.take(1024 * 1024).read_to_end(&mut buf).is_ok()
    {
        return hosts(&String::from_utf8_lossy(&buf));
    }
    Hosts::new()
}

fn synthetic(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if matches!(v.octets(), [198, 18 | 19, _, _]))
}

fn lan(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
        IpAddr::V6(v) => v.is_unique_local() || v.is_loopback() || v.is_unicast_link_local(),
    }
}

#[derive(Default)]
struct Flow {
    source: Option<SocketAddr>,
    start: i64,
    target: Option<SocketAddr>,
    lookup: Option<(String, Vec<IpAddr>)>,
    process: Option<String>,
}

#[derive(Default)]
struct Observations {
    dns_stalls: BTreeSet<u32>,
    protected_dns: Option<(&'static str, bool)>,
    session_rotations: usize,
    pending: HashMap<u32, Flow>,
    conflicts: BTreeSet<String>,
    private_proxy: BTreeSet<String>,
    stale: BTreeSet<IpAddr>,
    failures: BTreeMap<(String, SocketAddr, &'static str), usize>,
}

fn addresses(s: &str) -> Option<Vec<IpAddr>> {
    let ips = s
        .split_whitespace()
        .map(|s| s.trim_matches(['[', ']', ',']).parse().ok())
        .collect::<Option<Vec<_>>>()?;
    (!ips.is_empty()).then_some(ips)
}

fn differs(hosts: &Hosts, name: &str, answers: &[IpAddr]) -> bool {
    let Some(fixed) = hosts.get(name) else {
        return false;
    };
    [true, false].into_iter().any(|v4| {
        fixed.iter().any(|ip| ip.is_ipv4() == v4)
            && answers.iter().any(|ip| ip.is_ipv4() == v4)
            && !answers
                .iter()
                .any(|ip| ip.is_ipv4() == v4 && fixed.contains(ip))
    })
}

fn dial_peer(body: &str) -> Option<SocketAddr> {
    // Go net.OpError formats unbound and bound dials as:
    //   "dial tcp 192.0.2.8:7000: ..."
    //   "dial tcp4 192.168.1.5:51234->192.0.2.8:7000: ..."
    //   "dial tcp6 [2001:db8::1]:7000: ..."
    // Only extract a parsed socket, never arbitrary text, URLs or credentials.
    let (_, rest) = body.rsplit_once("dial tcp")?;
    let rest = rest
        .strip_prefix(' ')
        .or_else(|| rest.strip_prefix("4 "))
        .or_else(|| rest.strip_prefix("6 "))?;
    let (endpoint, _) = rest.split_once(": ")?;
    let remote = endpoint
        .rsplit_once("->")
        .map_or(endpoint, |(_, dst)| dst);
    remote.parse().ok()
}

type OwnerIndex<'a> = HashMap<SocketAddr, Vec<(i64, &'a str)>>;

fn index_owners(owners: &[OwnerSample]) -> OwnerIndex<'_> {
    let mut map: OwnerIndex<'_> = HashMap::new();
    for (addr, t, proc_name) in owners {
        map.entry(*addr).or_default().push((*t, proc_name.as_str()));
    }
    map
}

impl Observations {
    fn consume(&mut self, at: i64, text: &str, fixed: &Hosts, owners: &OwnerIndex<'_>) {
        // Core recovery messages are not associated with an individual flow.
        // Only export known events, never the outbound label or DNS query.
        if let Some((prefix, event)) = text.rsplit_once(": nr-recovery event=")
            && prefix.contains("outbound/hysteria2[")
            && let Some(event) = event.strip_suffix(" pf=verified node=pinned")
        {
            let state = match event {
                "doh_timeout" => "受保护 DNS 超时，已重建 DNS 连接池",
                "same_node_session_rotated" => {
                    self.session_rotations += 1;
                    "已在原节点轮换会话，等待 DNS 响应"
                }
                "renew_failed" => "原节点会话重建失败",
                "dns_resumed" => "受保护 DNS 已恢复响应",
                _ => return,
            };
            self.protected_dns = Some((state, event == "dns_resumed"));
            return;
        }
        let Some((prefix, body)) = text.split_once("] ") else {
            return;
        };
        // Without absolute timestamps sing-box prefixes the flow ID with
        // an elapsed-time field, e.g. INFO[0001] [123 0ms].
        let (prefix, body) = if body.starts_with('[') {
            let Some(parts) = body.split_once("] ") else {
                return;
            };
            parts
        } else {
            (prefix, body)
        };
        let Some(id) = prefix
            .rsplit_once('[')
            .and_then(|(_, s)| s.split_whitespace().next())
            .and_then(|n| n.parse::<u32>().ok())
        else {
            return;
        };
        if body.starts_with("dns: exchange failed for ")
            && (body.contains("context deadline exceeded")
                || body.contains("http2: client connection force closed")
                || body.contains("use of closed network connection"))
        {
            self.dns_stalls.insert(id);
            return;
        }
        if body.starts_with("inbound/")
            && let Some((_, src)) = body.split_once(": inbound connection from ")
        {
            self.pending.insert(
                id,
                Flow {
                    source: src.parse().ok(),
                    start: at,
                    ..Default::default()
                },
            );
            return;
        }
        let flow = self.pending.entry(id).or_default();
        if body.starts_with("inbound/")
            && let Some((_, dst)) = body
                .split_once(": inbound connection to ")
                .or_else(|| body.split_once(": inbound packet connection to "))
        {
            flow.target = dst.parse().ok();
            if let Some(dst) = flow.target
                && synthetic(&dst.ip())
            {
                self.stale.insert(dst.ip());
            }
        } else if let Some(path) = body.strip_prefix("router: found process path: ") {
            flow.process = path
                .split(", user")
                .next()
                .and_then(|s| s.rsplit(['/', '\\']).next())
                .map(|s| {
                    s.chars()
                        .filter(|c| !c.is_control())
                        .take(96)
                        .collect::<String>()
                        .trim()
                        .to_owned()
                })
                .filter(|s| !s.is_empty());
        } else if let Some((raw, raw_ips)) = body
            .strip_prefix("dns: lookup succeed for ")
            .and_then(|s| s.split_once(": "))
            && let (Some(name), Some(ips)) = (host_name(raw), addresses(raw_ips))
        {
            if differs(fixed, &name, &ips) {
                self.conflicts.insert(name.clone());
            }
            self.stale
                .extend(ips.iter().filter(|ip| synthetic(ip)).copied());
            match &mut flow.lookup {
                Some((prev, prev_ips)) if prev == &name => prev_ips.extend(ips),
                slot => *slot = Some((name, ips)),
            }
        } else if body.starts_with("outbound/")
            && !body.starts_with("outbound/direct[")
            && let Some((_, dst)) = body
                .split_once(": outbound connection to ")
                .or_else(|| body.split_once(": outbound packet connection to "))
            && let Some((name, ips)) = &flow.lookup
            && ips.iter().all(lan)
            && (dst
                .parse::<SocketAddr>()
                .is_ok_and(|d| ips.contains(&d.ip()))
                || dst
                    .rsplit_once(':')
                    .is_some_and(|(h, _)| h.trim_end_matches('.').eq_ignore_ascii_case(name)))
        {
            self.private_proxy.insert(name.clone());
        } else if body.starts_with("connection: ") {
            let reason =
                if body.ends_with("i/o timeout") || body.ends_with("context deadline exceeded") {
                    "timeout"
                } else if body.ends_with("connection refused")
                    || body.ends_with("actively refused it.")
                    || body.ends_with("actively refused it")
                {
                    "refused"
                } else {
                    return;
                };
            let peer = dial_peer(body).or(flow.target);
            let Some(peer) = peer else { return };
            let owner = flow.source.and_then(|src| {
                let mut matches = owners
                    .get(&src)?
                    .iter()
                    .filter(|(t, _)| *t >= flow.start && *t <= at);
                let first = matches.next()?;
                matches.all(|(_, other)| *other == first.1).then_some(first.1)
            });
            let process = flow
                .process
                .clone()
                .or_else(|| owner.map(str::to_owned))
                .unwrap_or_default();
            *self.failures.entry((process, peer, reason)).or_default() += 1;
            self.pending.remove(&id);
        }
    }

    fn report(
        &self,
        report: &mut DoctorReport,
        fixed: &Hosts,
        fakeip: Option<bool>,
        details: bool,
    ) {
        if let Some((state, recovered)) = self.protected_dns {
            let actual = format!("{state} · 原节点会话轮换 {} 次", self.session_rotations);
            let id = "protected-dns-recovery";
            let title = "最近 5 分钟的断线保护记录";
            let expected = "原节点的受保护 DNS 持续响应";
            if recovered {
                report.checks.push(core_model::DoctorCheckItem {
                    id: id.into(),
                    title: title.into(),
                    status: core_model::CheckStatus::Ok,
                    expected: expected.into(),
                    actual,
                    fix_hint: None,
                });
            } else {
                advisory(
                    report,
                    id,
                    title,
                    expected,
                    &actual,
                    "检查原节点连通性和 DNS 响应。",
                );
            }
        } else if self.dns_stalls.len() >= 3 {
            advisory(
                report,
                "dns-exchange-stalls",
                "最近 5 分钟的 DNS 请求异常",
                "DNS 请求持续得到响应",
                &format!("{} 个请求超时或连接被关闭", self.dns_stalls.len()),
                "检查 DNS 服务和当前代理链路。仅凭这些记录无法判断是否由防火墙引起。",
            );
        }
        let label = |names: &BTreeSet<String>| {
            if details {
                names.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
            } else {
                names.len().to_string()
            }
        };
        let fake_hosts = fixed
            .iter()
            .filter(|(_, ips)| ips.iter().any(synthetic))
            .map(|(name, _)| name.clone())
            .collect::<BTreeSet<_>>();
        if !fake_hosts.is_empty() {
            advisory(
                report,
                "hosts-fakeip",
                "系统 Hosts 中的疑似 FakeIP",
                "Hosts 不固定临时映射地址",
                &label(&fake_hosts),
                "检查 Hosts 中的基准测试网段地址。确认用途后再清理旧映射并重启受影响的应用。",
            );
        }
        if !self.conflicts.is_empty() {
            advisory(
                report,
                "hosts-dns",
                "Hosts 与代理 DNS 不一致",
                "同一域名的同类地址有交集",
                &label(&self.conflicts),
                "核对系统 Hosts 和当前 DNS 分流规则。不同应用可能访问不同服务器。",
            );
        }
        if fakeip == Some(false) && !self.stale.is_empty() {
            let actual = if details {
                self.stale
                    .iter()
                    .take(5)
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                self.stale.len().to_string()
            };
            advisory(
                report,
                "stale-fakeip",
                "疑似残留 FakeIP",
                "真实地址模式下不使用旧映射",
                &actual,
                "当前内核没有 FakeIP 映射。检查 Hosts 或其他代理的 DNS 缓存，并重启受影响的应用。",
            );
        }
        if !self.private_proxy.is_empty() {
            advisory(
                report,
                "private-proxy",
                "内网地址经过代理",
                "内网服务使用预期出口",
                &label(&self.private_proxy),
                "核对进程规则、内网 DNS 和代理出口。需要从远端访问的私网可忽略此提示。",
            );
        }
        let mut repeated: Vec<_> = self
            .failures
            .iter()
            .filter(|(_, count)| **count >= 3)
            .collect();
        repeated.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
        for (i, ((app, peer, reason), count)) in repeated.into_iter().take(5).enumerate() {
            let actual = if details {
                format!(
                    "{} · {peer} × {count}",
                    if app.is_empty() { "—" } else { app }
                )
            } else {
                count.to_string()
            };
            let title = if *reason == "timeout" {
                "连接反复超时"
            } else {
                "连接反复被拒绝"
            };
            advisory(
                report,
                &format!("connection-{i}"),
                title,
                "最近五分钟内同一目标失败少于三次",
                &actual,
                "核对应用的目标端口、服务状态和分流规则。仅凭超时无法判断是节点还是服务故障。",
            );
        }
    }
}

pub(super) struct Evidence {
    pub runtime: Option<PathBuf>,
    pub tun: bool,
    pub since: DateTime<Utc>,
    pub ring: Vec<LogEntry>,
    pub owners: Vec<OwnerSample>,
}

impl Evidence {
    pub fn check(&self, dir: &Path, report: &mut DoctorReport, details: bool) {
        let fixed = system_hosts();
        let mut found = Observations::default();
        let Some(path) = &self.runtime else {
            found.report(report, &fixed, None, details);
            return;
        };
        let doc = vault::load_json_or_default::<Option<Value>>(path)
            .ok()
            .flatten();
        let fakeip = doc.as_ref().map(|d| {
            d["dns"]["servers"]
                .as_array()
                .is_some_and(|servers| servers.iter().any(|s| s["type"] == "fakeip"))
        });
        let now = Utc::now().timestamp();
        let start = (now - 300).max(self.since.timestamp());
        let disk = self.tun
            || doc.as_ref().is_some_and(|d| {
                d["log"]["output"]
                    .as_str()
                    .is_some_and(|p| !matches!(p, "" | "/dev/null"))
            });
        let owner_index = index_owners(&self.owners);
        if disk {
            if let Ok(text) = retention::recent_stream(dir, self.tun) {
                for raw in text.lines().filter(|line| line.len() <= 8192) {
                    let line: Cow<'_, str> = if raw.contains('\x1b') {
                        Cow::Owned(singbox_manager::process_guard::strip_ansi_codes(raw))
                    } else {
                        Cow::Borrowed(raw)
                    };
                    let Some(stamp) = line.get(..25) else { continue };
                    let Ok(t) = DateTime::parse_from_str(stamp, "%z %Y-%m-%d %H:%M:%S") else {
                        continue;
                    };
                    if (start..=now).contains(&t.timestamp()) {
                        found.consume(t.timestamp(), &line, &fixed, &owner_index);
                    }
                }
            }
        } else {
            for line in &self.ring {
                if let Ok(t) = DateTime::parse_from_rfc3339(&line.timestamp)
                    && (start..=now).contains(&t.timestamp())
                {
                    found.consume(t.timestamp(), &line.message, &fixed, &owner_index);
                }
            }
        }
        found.report(report, &fixed, fakeip, details);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::CheckStatus;

    fn empty() -> DoctorReport {
        DoctorReport {
            overall: CheckStatus::Ok,
            checks: vec![],
            generated_at: String::new(),
        }
    }

    #[test]
    fn hosts_conflicts_and_lan_proxy_are_observed_not_guessed() {
        let fixed = hosts(
            "# disabled\n198.19.0.7 Site.test. alias.test # skip.test\n::1 ipv6.test\n10.0.0.2 shared.test\n",
        );
        assert_eq!(fixed.len(), 4);
        assert!(differs(
            &hosts("::1 dual.test\n127.0.0.1 dual.test"),
            "dual.test",
            &addresses("::1 10.0.0.2").unwrap()
        ));
        let mut obs = Observations::default();
        let no_owners = OwnerIndex::new();
        for line in [
            "INFO[0001] [1 1ms] dns: lookup succeed for site.test: 192.168.10.96",
            "INFO [2 1ms] dns: lookup succeed for shared.test: 10.0.0.1 10.0.0.2",
            "INFO [2 1ms] outbound/direct[local]: outbound connection to shared.test:443",
            "INFO [1 1ms] outbound/http[node]: outbound connection to 192.168.10.96:443",
            "INFO [3 1ms] dns: lookup succeed for ipv6.test: 192.0.2.1",
            "INFO [4 1ms] dns: lookup succeed for mixed.test: 10.0.0.1 192.0.2.1",
            "INFO [4 1ms] outbound/http[node]: outbound connection to mixed.test:443",
            "INFO [5 1ms] inbound/tun[tun-in]: inbound connection to 198.18.0.191:443",
        ] {
            obs.consume(100, line, &fixed, &no_owners);
        }
        let mut report = empty();
        obs.report(&mut report, &fixed, Some(false), true);
        assert_eq!(report.checks.len(), 4);
        for key in ["private-proxy", "hosts-dns"] {
            assert_eq!(
                report.checks.iter().find(|c| c.id == key).unwrap().actual,
                "site.test"
            );
        }
        let mut safe = empty();
        obs.report(&mut safe, &fixed, Some(true), false);
        assert!(!safe.checks.iter().any(|c| c.id == "stale-fakeip"));
        assert!(!serde_json::to_string(&safe).unwrap().contains(".test"));
    }

    #[test]
    fn bounded_window_joins_only_unambiguous_owners_and_hides_exports() {
        let mut obs = Observations::default();
        let fixed = Hosts::new();
        let src = "172.19.0.1:32100".parse().unwrap();
        let mut owners = vec![(src, 90, "other".into()), (src, 104, "client".into())];
        for id in 0..6 {
            if id == 3 {
                owners.push((src, 103, "ambiguous".into()));
            }
            let idx = index_owners(&owners);
            obs.consume(
                100,
                &format!("INFO [{id} 0ms] inbound/tun[tun-in]: inbound connection from {src}"),
                &fixed,
                &idx,
            );
            obs.consume(
                105,
                &format!(
                    "ERROR [{id} 5s] connection: remote error: dial tcp 192.0.2.8:7000: i/o timeout"
                ),
                &fixed,
                &idx,
            );
            if id == 1 {
                let mut report = empty();
                obs.report(&mut report, &fixed, Some(false), true);
                assert!(report.checks.is_empty());
            }
        }
        let mut report = empty();
        obs.report(&mut report, &fixed, Some(false), true);
        assert_eq!(report.checks.len(), 2);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.actual == "client · 192.0.2.8:7000 × 3")
        );
        assert!(report.checks.iter().any(|c| c.actual.starts_with("— · ")));
        let mut export = empty();
        obs.report(&mut export, &fixed, Some(false), false);
        assert!(export.checks.iter().all(|c| c.actual == "3"));
    }

    #[test]
    fn upstream_dns_errors_are_deduplicated_and_redacted() {
        let mut found = Observations::default();
        let fixed = Hosts::default();
        let owners = index_owners(&[]);
        for id in [1, 1, 2, 3] {
            let line = format!("ERROR [{id} 5s] dns: exchange failed for secret.test. IN A: context deadline exceeded");
            found.consume(0, &line, &fixed, &owners);
        }
        let mut report = empty();
        found.report(&mut report, &fixed, None, false);
        assert_eq!(report.checks[0].actual, "3 个请求超时或连接被关闭");
    }

    #[test]
    fn protected_recovery_tracks_last_result_without_exporting_node() {
        let mut found = Observations::default();
        let fixed = Hosts::default();
        let owners = index_owners(&[]);
        let line = |event: &str| {
            format!(
                "WARN outbound/hysteria2[secret]: nr-recovery event={event} pf=verified node=pinned"
            )
        };
        for event in ["doh_timeout", "same_node_session_rotated", "unknown"] {
            found.consume(0, &line(event), &fixed, &owners);
        }
        let mut report = empty();
        found.report(&mut report, &fixed, None, false);
        assert_eq!(report.overall, core_model::CheckStatus::Warning);
        assert!(report.checks[0].actual.contains("等待 DNS 响应"));
        found.consume(1, &line("dns_resumed"), &fixed, &owners);
        let mut report = empty();
        found.report(&mut report, &fixed, None, false);
        assert_eq!(report.overall, core_model::CheckStatus::Ok);
        assert_eq!(
            report.checks[0].actual,
            "受保护 DNS 已恢复响应 · 原节点会话轮换 1 次"
        );
    }

    #[test]
    fn managed_tun_tail_filters_stale_lines_and_color_codes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("active.json");
        std::fs::write(&path, r#"{"dns":{"servers":[{"type":"udp"}]}}"#).unwrap();
        let now = Utc::now();
        let records = [0, 1, 2, 90].map(|secs| {
            let t = now - chrono::Duration::seconds(secs);
            format!("{} ERROR [\x1b[31m1234\x1b[0m 5s] connection: dial tcp [2001:db8::1]:7000: connection refused\n", t.format("%z %Y-%m-%d %H:%M:%S"))
        }).join("");
        std::fs::write(dir.path().join("tun.stderr.log"), records).unwrap();
        let evidence = Evidence {
            runtime: Some(path),
            tun: true,
            since: now - chrono::Duration::seconds(30),
            ring: vec![],
            owners: vec![],
        };
        let mut report = empty();
        evidence.check(dir.path(), &mut report, true);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.actual == "— · [2001:db8::1]:7000 × 3")
        );
    }

    #[test]
    fn parses_tcp4_tcp6_bound_dials_dual_stack_and_ansi_timestamps() {
        let mut obs = Observations::default();
        let fixed = Hosts::new();
        let no_owners = OwnerIndex::new();
        // Dual-stack split lookup: public AAAA followed by private A must not report private-proxy.
        for line in [
            "INFO [10 1ms] dns: lookup succeed for dual.test: 2001:db8::1",
            "INFO [10 2ms] dns: lookup succeed for dual.test: 10.0.0.5",
            "INFO [10 3ms] outbound/http[node]: outbound connection to dual.test:443",
            // Rooted outbound hostname on private-only lookup must still be detected.
            "INFO [11 1ms] dns: lookup succeed for rooted.test.: 10.0.0.9",
            "INFO [11 2ms] outbound/http[node]: outbound connection to rooted.test.:443",
            // UDP packet connection to stale FakeIP.
            "INFO [12 1ms] inbound/tun[tun-in]: inbound packet connection to 198.19.0.12:443",
        ] {
            obs.consume(100, line, &fixed, &no_owners);
        }
        // Bound dial tcp4, dial tcp6, and Windows refusal wording.
        for id in 20..23 {
            obs.consume(
                105,
                &format!("ERROR [{id} 5s] connection: open connection to app.test:443: dial tcp4 192.168.1.5:51234->192.0.2.9:443: i/o timeout"),
                &fixed,
                &no_owners,
            );
        }
        for id in 30..33 {
            obs.consume(
                105,
                &format!("ERROR [{id} 5s] connection: dial tcp6 [fe80::1]:51234->[2001:db8::9]:8443: connectex: No connection could be made because the target machine actively refused it."),
                &fixed,
                &no_owners,
            );
        }
        let mut report = empty();
        obs.report(&mut report, &fixed, Some(false), true);
        assert_eq!(
            report.checks.iter().find(|c| c.id == "private-proxy").unwrap().actual,
            "rooted.test"
        );
        assert_eq!(
            report.checks.iter().find(|c| c.id == "stale-fakeip").unwrap().actual,
            "198.19.0.12"
        );
        assert!(report.checks.iter().any(|c| c.actual == "— · 192.0.2.9:443 × 3"));
        assert!(report.checks.iter().any(|c| c.actual == "— · [2001:db8::9]:8443 × 3"));

        // Disk log with ANSI color preceding the timestamp.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("active.json");
        std::fs::write(&path, r#"{"dns":{"servers":[{"type":"udp"}]}}"#).unwrap();
        let now = Utc::now();
        let records = [0, 1, 2]
            .map(|secs| {
                let t = now - chrono::Duration::seconds(secs);
                format!(
                    "\x1b[90m{}\x1b[0m ERROR [99 5s] connection: dial tcp4 192.0.2.4:443: i/o timeout\n",
                    t.format("%z %Y-%m-%d %H:%M:%S")
                )
            })
            .join("");
        std::fs::write(dir.path().join("tun.stderr.log"), records).unwrap();
        let evidence = Evidence {
            runtime: Some(path),
            tun: true,
            since: now - chrono::Duration::seconds(30),
            ring: vec![],
            owners: vec![],
        };
        let mut disk_report = empty();
        evidence.check(dir.path(), &mut disk_report, true);
        assert!(
            disk_report
                .checks
                .iter()
                .any(|c| c.actual == "— · 192.0.2.4:443 × 3")
        );
    }
}
