//! Build the fallback at launch/preflight, never in exported subscriptions.
use singbox_compiler::LanDns;
use std::path::Path;

pub(super) fn supported(version: &str) -> bool {
    let clean = version
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let mut parts = clean.split('.');
    let Some(major) = parts.next().and_then(|n| n.parse::<u32>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|n| n.parse::<u32>().ok()) else {
        return false;
    };
    major > 1 || (major == 1 && minor >= 14)
}

pub(super) fn supported_path(data: &super::OrchestratorData, bin: &Path) -> bool {
    data.state
        .kernels
        .iter()
        .any(|k| Path::new(&k.path) == bin && supported(&k.version))
}

// Called in the blocking compilation task. The macOS helper temporarily
// installs a resolver after activation, so capture the physical DNS first.
pub(super) fn resolver(tun: bool) -> LanDns {
    if !tun {
        return LanDns::System;
    }
    #[cfg(target_os = "macos")]
    if let Ok(output) = std::process::Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .output()
        && output.status.success()
        && let Some(ip) = tun_provider::dns::underlay(&String::from_utf8_lossy(&output.stdout))
    {
        return LanDns::Underlay((ip, 53).into());
    }
    LanDns::HostsOnly
}

#[cfg(test)]
mod tests {
    use super::*;
    use tun_provider::dns::underlay;
    #[test]
    fn do_not_recurse_into_the_tun_or_use_an_unrelated_zone() {
        let config = "resolver #1\n nameserver[0] : 172.19.0.2\n nameserver[1] : fd00::2\nresolver #2\n domain   : office.test\n nameserver[0] : 10.1.1.1\nresolver #3\n nameserver[0] : 127.0.0.1\n nameserver[1] : 1.1.1.1";
        assert_eq!(underlay(config), None);
        let scoped = format!(
            "{config}\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 192.168.10.1"
        );
        assert_eq!(underlay(&scoped), Some("192.168.10.1".parse().unwrap()));
        // Skip unreachable / utun scoped blocks and prefer IPv4 over IPv6 ULA.
        let mixed = "\
DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 10.99.0.1
  if_index : 20 (utun4)
  reach : 0x00020002 (Reachable)
resolver #2
  nameserver[0] : 10.88.0.1
  if_index : 15 (en1)
  reach : 0x00000000 (Not Reachable)
resolver #3
  nameserver[0] : fd12::1
  if_index : 14 (en0)
  reach : 0x00020002 (Reachable)
resolver #4
  nameserver[0] : 192.168.50.1
  if_index : 14 (en0)
  reach : 0x00020002 (Reachable)";
        assert_eq!(underlay(mixed), Some("192.168.50.1".parse().unwrap()));
        assert!(supported("1.14.9"));
        assert!(supported("v1.14.0-rc.1"));
        assert!(supported("2.0.0"));
        assert!(!supported("1.13.12"));
        assert!(!supported("custom"));
    }
}
