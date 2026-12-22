//! A session-scoped outbound allowlist. Never flush the root ruleset, other
//! anchors, or existing states. A lost GUI or tunnel must not unlock it.
use core_model::{FailureStage, RouteError, RouteResult};
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Peer {
    pub address: SocketAddr,
    pub udp: bool,
}

impl Peer {
    fn protocol(self) -> &'static str {
        if self.udp { "udp" } else { "tcp" }
    }

    pub fn pf(self, interface: &str) -> RouteResult<String> {
        self.pf_with_backup(interface, None)
    }

    pub fn pf_with_backup(self, interface: &str, backup: Option<Peer>) -> RouteResult<String> {
        let mut rules = self.peer_rule()?;
        if let Some(second) = backup {
            if second.address.ip().to_canonical() == self.address.ip().to_canonical() {
                return Err(invalid());
            }
            rules.push_str(&second.peer_rule()?);
        }
        Self::render(interface, &rules)
    }

    pub(super) fn render(interface: &str, rules: &str) -> RouteResult<String> {
        let valid = interface.strip_prefix("utun").is_some_and(|n| {
            !n.is_empty() && n.len() <= 6 && n.bytes().all(|c| c.is_ascii_digit())
        });
        if !valid { return Err(invalid()); }
        let v4 = core_model::profile::TUN_IPV4.split('/').next().unwrap();
        let v6 = core_model::profile::TUN_IPV6.split('/').next().unwrap();
        // No floating state on the tunnel. A connection must not carry a pass
        // decision over to a physical interface when the utun disappears.
        // Allowed packets continue through any subsequent system policy.
        Ok(format!(
            "pass out on lo0 all no state tag NRKS\n\
            pass out on {interface} inet from {v4} to any no state tag NRKS\n\
            pass out on {interface} inet6 from {v6} to any no state tag NRKS\n\
            {rules}block drop out quick all ! tagged NRKS label \"nodalroute-lock\"\n",
        ))
    }

    pub(super) fn peer_rule(self) -> RouteResult<String> {
        let ip = self.address.ip();
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || self.address.port() == 0
        {
            return Err(invalid());
        }
        let family = if ip.is_ipv6() { "inet6" } else { "inet" };
        Ok(format!("pass out {family} proto {} from any to {ip} port {} user root no state tag NRKS\n",
            self.protocol(),
            self.address.port()
        ))
    }
}

pub(super) fn invalid() -> RouteError {
    RouteError::new(
        FailureStage::TunStart,
        "无法确认隧道或节点地址，请检查 TUN 和全局节点。",
    )
}

#[cfg(target_os = "macos")]
pub fn installed() -> bool {
    std::path::Path::new("/private/var/run/com.claycosmos.nodalroute.pf").exists()
}

#[cfg(target_os = "macos")]
pub fn apply(action: &str, session: Option<(String, u32, Peer)>) -> RouteResult<()> {
    apply_scoped(action, session, None, None)
}

// The caller can only add a second fixed, root-owned transport, never a general
// bypass. Compare the live source inside the PF lock before ending a lease.
#[cfg(target_os = "macos")]
pub fn apply_scoped(
    action: &str,
    session: Option<(String, u32, Peer)>,
    backup: Option<Peer>,
    expected: Option<&str>,
) -> RouteResult<()> {
    use super::{LaunchdTunProvider, TunProvider};
    let (rules, iface, pid) = match (action, session) {
        ("arm" | "retarget", Some((iface, pid, peer))) => {
            let live = LaunchdTunProvider.status();
            if live.running_pid != Some(pid) || live.active_utun != [iface.clone()] {
                return Err(invalid());
            }
            (peer.pf_with_backup(&iface, backup)?, iface, pid)
        }
        ("release" | "verify", None) => (String::new(), String::new(), 0),
        _ => return Err(invalid()),
    };
    invoke(action, &iface, pid, &rules, expected, None, None)
}

#[cfg(target_os = "macos")]
pub fn arm_policy(
    iface: &str,
    pid: u32,
    peers: &[Peer],
    scopes: &[String],
    policy: &super::protection::Policy,
    tailscale_ip: Option<std::net::Ipv4Addr>,
) -> RouteResult<()> {
    arm_policy_checked(iface, pid, peers, scopes, policy, tailscale_ip, None)
}

#[cfg(target_os = "macos")]
pub fn arm_policy_checked(
    iface: &str,
    pid: u32,
    peers: &[Peer],
    scopes: &[String],
    policy: &super::protection::Policy,
    tailscale_ip: Option<std::net::Ipv4Addr>,
    expected_config: Option<&str>,
) -> RouteResult<()> {
    use super::{LaunchdTunProvider, TunProvider};
    let live = LaunchdTunProvider.status();
    if live.running_pid != Some(pid)
        || live.active_utun != [iface]
        || peers.len() != policy.members.len()
        || policy.tailscale != tailscale_ip.is_some()
        || tailscale_ip.is_some_and(|ip| ip.octets()[0] != 100 || ip.octets()[1] & 0xc0 != 64)
    {
        return Err(invalid());
    }
    let rules = super::protection::rules(iface, peers, scopes)?;
    invoke("arm", iface, pid, &rules, None, Some((policy, expected_config)), tailscale_ip)
}

#[cfg(target_os = "macos")]
fn invoke(
    action: &str,
    iface: &str,
    pid: u32,
    rules: &str,
    expected: Option<&str>,
    session: Option<(&super::protection::Policy, Option<&str>)>,
    tailscale_ip: Option<std::net::Ipv4Addr>,
) -> RouteResult<()> {
    use super::{LaunchdTunProvider, shell_single_quote};
    let (policy, config_digest) = session.map_or((None, None), |(p, digest)| (Some(p), digest));
    if config_digest.is_some_and(|s| s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit())) {
        return Err(invalid());
    }
    let record = policy
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| invalid())?
        .unwrap_or_default();
    let pause = policy.is_some_and(|p| p.pause_recovery);
    let region_uid = if policy.is_some_and(|p| p.region.is_some()) {
        let uid = unsafe { libc::getuid() };
        if uid == 0 {
            return Err(invalid());
        }
        uid
    } else {
        0
    };
    const SCRIPT: &str = include_str!("pf-session.sh");
    let command = format!(
        "/usr/bin/lockf -k -t 5 /private/var/run/com.claycosmos.nodalroute.pf.lock /bin/sh -c {} nr {} {} {} {} {} {} '' {} {} {} {} {}",
        shell_single_quote(SCRIPT),
        action,
        shell_single_quote(iface),
        pid,
        shell_single_quote(rules.trim_end()),
        shell_single_quote(if action == "arm" { SCRIPT } else { "" }),
        shell_single_quote(expected.unwrap_or("").trim_end()),
        shell_single_quote(&record),
        u8::from(pause),
        region_uid,
        shell_single_quote(&tailscale_ip.map(|ip| ip.to_string()).unwrap_or_default()),
        shell_single_quote(config_digest.unwrap_or("")),
    );
    let result = LaunchdTunProvider::run_privileged_shell(&command, FailureStage::TunStart)?;
    if result.trim() != "ok" {
        return Err(invalid());
    }
    Ok(())
}

/// Fixed command for the short-lived macOS maintenance supervisor.
/// The only two possible final rules and the original PF state are immutable.
#[cfg(target_os = "macos")]
pub fn supervise_maintenance(
    iface: &str, pid: u32, original: Peer, second: Peer, prior: bool, id: uuid::Uuid,
) -> RouteResult<()> {
    use super::{LaunchdTunProvider, TunProvider, shell_single_quote};
    let live = LaunchdTunProvider.status();
    let uid = unsafe { libc::getuid() };
    if uid == 0 || live.running_pid != Some(pid) || live.active_utun != [iface] || installed() != prior {
        return Err(invalid());
    }
    let args = [
        include_str!("pf-maintenance.sh").to_string(),
        include_str!("pf-session.sh").to_string(),
        iface.to_string(), pid.to_string(), original.pf_with_backup(iface, Some(second))?,
        original.pf(iface)?, second.pf(iface)?, u8::from(prior).to_string(),
        uid.to_string(), id.to_string(),
    ];
    let cmd = format!("/bin/sh -c {} nr {}", shell_single_quote(&args[0]),
        args[1..].iter().map(|s| shell_single_quote(s.trim_end())).collect::<Vec<_>>().join(" "));
    let result = LaunchdTunProvider::run_privileged_shell(&cmd, FailureStage::TunStart)?;
    if result.trim() != "ok" { return Err(invalid()); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_shell_input_or_implicit_bypass() {
        let peer = Peer {
            address: "192.0.2.1:443".parse().unwrap(),
            udp: true,
        };
        for iface in ["utun", "en0", "utun9\npass all", "utun1;id", "utun99/0"] {
            assert!(peer.pf(iface).is_err());
        }
        let rules = peer.pf("utun10").unwrap();
        assert_eq!(rules.matches("no state").count(), 4);
        assert!(rules.contains("proto udp from any to 192.0.2.1 port 443 user root"));
        assert!(!rules.contains("pass out quick"));
        assert!(
            rules
                .lines()
                .last()
                .unwrap()
                .starts_with("block drop out quick")
        );
    }

    #[test]
    fn maintenance_only_allows_two_distinct_root_transports() {
        let a = Peer { address: "192.0.2.1:443".parse().unwrap(), udp: true };
        let b = Peer { address: "192.0.2.2:443".parse().unwrap(), udp: false };
        let rules = a.pf_with_backup("utun9", Some(b)).unwrap();
        assert_eq!(rules.matches("user root no state").count(), 2);
        assert!(rules.contains("proto tcp from any to 192.0.2.2 port 443 user root"));
        assert!(rules.lines().last().unwrap().contains("block drop out quick"));
        assert!(a.pf_with_backup("utun9", Some(a)).is_err());
        assert!(a.pf_with_backup("en0", Some(b)).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn service_config_pin_checked_after_prompt_before_pf_enable() {
        // Execute only the pure comparison from the embedded helper. The
        // fixture is piped through stdin, never invoking PF or launchd.
        use std::io::Write;
        use std::process::{Command, Stdio};
        let script = include_str!("pf-session.sh");
        let pin = script.find(r#"fingerprint > "$dir/pinned""#).unwrap();
        let begin = script.find(r#"if [ -n "${12:-}" ]; then"#).unwrap();
        let end = begin + script[begin..].find("\n    fi").unwrap() + 7;
        assert!(pin < begin && end < script.find(r#"enable=$("$pf" -E"#).unwrap());
        let test = format!("set -eu; fail() {{ exit 12; }}; {}",
            script[begin..end].replace(r#""$dir/pinned""#, "/dev/stdin"));
        let expected = "a".repeat(64);
        let changed = "b".repeat(64);
        for (policy, digest, pinned, code) in [
            ("policy", expected.as_str(), expected.as_str(), 0),
            ("policy", expected.as_str(), changed.as_str(), 12),
            ("policy", expected.as_str(), "", 12),
            ("", expected.as_str(), expected.as_str(), 12),
            ("policy", "", changed.as_str(), 0),
        ] {
            let mut child = Command::new("/bin/sh")
                .args(["-c", &test, "nr", "arm", "utun9", "42", "rules", "watch", "", "", policy, "0", "0", "", digest])
                .stdin(Stdio::piped()).spawn().unwrap();
            let _ = writeln!(child.stdin.take().unwrap(), "plist\ncore\n{pinned}");
            assert_eq!(child.wait().unwrap().code(),Some(code));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_parser_accepts_both_families_without_loading() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        for (addr, udp) in [("192.0.2.1:443", true), ("[2001:db8::1]:8443", false)] {
            let rules = super::super::protection::rules(
                "utun10",
                &[
                    Peer { address: addr.parse().unwrap(), udp },
                    Peer { address: "192.0.2.2:8443".parse().unwrap(), udp: false },
                ],
                &["10.4.0.0/16".into(), "fd00:1::/64".into()],
            ).unwrap();
            let mut p = Command::new("/sbin/pfctl")
                .args(["-n", "-a", "com.apple/000.nodalroute", "-f", "-"])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            p.stdin.take().unwrap().write_all(rules.as_bytes()).unwrap();
            assert!(p.wait().unwrap().success());
        }
    }
}
