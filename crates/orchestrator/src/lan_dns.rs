//! Build the fallback at launch/preflight, never in exported subscriptions.
use singbox_compiler::LanDns;
use std::path::Path;

pub(super) fn supported(version: &str) -> bool {
    let mut parts = version.trim_start_matches('v').split('.');
    parts.next() == Some("1")
        && parts
            .next()
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n >= 14)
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
        assert!(supported("1.14.9"));
        assert!(!supported("1.13.12"));
        assert!(!supported("custom"));
    }
}
