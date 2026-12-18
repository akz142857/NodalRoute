//! A session-scoped outbound allowlist. Never flush the root ruleset, other
//! anchors, or existing states. A lost GUI or tunnel must not unlock it.
use core_model::{FailureStage, RouteError, RouteResult};
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub address: SocketAddr,
    pub udp: bool,
}

impl Peer {
    fn protocol(self) -> &'static str {
        if self.udp { "udp" } else { "tcp" }
    }

    pub fn pf(self, interface: &str) -> RouteResult<String> {
        let valid = interface.strip_prefix("utun").is_some_and(|n| {
            !n.is_empty() && n.len() <= 6 && n.bytes().all(|c| c.is_ascii_digit())
        });
        let ip = self.address.ip();
        if !valid
            || ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || self.address.port() == 0
        {
            return Err(invalid());
        }
        let family = if ip.is_ipv6() { "inet6" } else { "inet" };
        let v4 = core_model::profile::TUN_IPV4.split('/').next().unwrap();
        let v6 = core_model::profile::TUN_IPV6.split('/').next().unwrap();
        // No floating state on the tunnel. A connection must not carry a pass
        // decision over to a physical interface when the utun disappears.
        // Allowed packets continue through any subsequent system policy.
        Ok(format!(
            "pass out on lo0 all no state tag NRKS\n\
            pass out on {interface} inet from {v4} to any no state tag NRKS\n\
            pass out on {interface} inet6 from {v6} to any no state tag NRKS\n\
            pass out {family} proto {} from any to {ip} port {} user root no state tag NRKS\n\
            block drop out quick all ! tagged NRKS label \"nodalroute-lock\"\n",
            self.protocol(),
            self.address.port()
        ))
    }
}

fn invalid() -> RouteError {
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
    use super::{LaunchdTunProvider, TunProvider, shell_single_quote};
    let (rules, iface, pid) = match (action, session) {
        ("arm" | "retarget", Some((iface, pid, peer))) => {
            let live = LaunchdTunProvider.status();
            if live.running_pid != Some(pid) || live.active_utun != [iface.clone()] {
                return Err(invalid());
            }
            (peer.pf(&iface)?, iface, pid)
        }
        ("release" | "verify", None) => (String::new(), String::new(), 0),
        _ => return Err(invalid()),
    };
    const SCRIPT: &str = include_str!("pf-session.sh");
    let command = format!(
        "/usr/bin/lockf -k -t 5 /private/var/run/com.claycosmos.nodalroute.pf.lock /bin/sh -c {} nr {} {} {} {} {}",
        shell_single_quote(SCRIPT),
        action,
        shell_single_quote(&iface),
        pid,
        shell_single_quote(rules.trim_end()),
        shell_single_quote(if action == "arm" { SCRIPT } else { "" })
    );
    let result = LaunchdTunProvider::run_privileged_shell(&command, FailureStage::TunStart)?;
    if result.trim() != "ok" {
        return Err(invalid());
    }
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

    #[cfg(target_os = "macos")]
    #[test]
    fn native_parser_accepts_both_families_without_loading() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        for (addr, udp) in [("192.0.2.1:443", true), ("[2001:db8::1]:8443", false)] {
            let rules = Peer {
                address: addr.parse().unwrap(),
                udp,
            }
            .pf("utun10")
            .unwrap();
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
