//! The privileged helper receives validated PF text and opaque member IDs.
//! Never interpolate names, subscription text or user-provided PF expressions.
use super::kill_switch::{Peer, invalid};
use core_model::RouteResult;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Node,
    Region,
    Proxy,
}

#[derive(Clone, Default, Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub mode: Mode,
    pub trusted_lan: Vec<String>,
    pub pause_recovery: bool,
    #[serde(default)]
    pub tailscale: bool,
}

#[derive(Clone, Deserialize, Serialize, Debug)]
pub struct Policy {
    pub mode: Mode,
    pub region: Option<String>,
    pub members: Vec<String>,
    pub lan_count: usize,
    pub pause_recovery: bool,
    #[serde(default)]
    pub tailscale: bool,
}

pub const MAX_PEERS: usize = 128;

pub fn rules(iface: &str, peers: &[Peer], scopes: &[String]) -> RouteResult<String> {
    if peers.is_empty() || peers.len() > MAX_PEERS || scopes.len() > 16 {
        return Err(invalid());
    }
    let mut result = String::new();
    for peer in peers {
        result.push_str(&peer.peer_rule()?);
    }
    for raw in scopes {
        let net = raw.parse::<IpNet>().map_err(|_| invalid())?;
        let allowed = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
            .iter()
            .any(|s| s.parse::<IpNet>().unwrap().contains(&net));
        if !allowed || net != net.trunc() {
            return Err(invalid());
        }
        let family = if net.addr().is_ipv4() {
            "inet"
        } else {
            "inet6"
        };
        result.push_str(&format!(
            "pass out {family} from any to {net} no state tag NRKS\n"
        ));
    }
    Peer::render(iface, &result)
}

#[cfg(target_os = "macos")]
pub const DIR: &str = "/private/var/run/com.claycosmos.nodalroute.pf";

#[cfg(target_os = "macos")]
pub fn policy() -> Option<Policy> {
    use std::os::unix::fs::MetadataExt;
    let path = std::path::Path::new(DIR);
    let dir = path.symlink_metadata().ok()?;
    if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0 {
        return None;
    }
    let file = path.join("policy");
    let meta = file.symlink_metadata().ok()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > 16384 {
        return None;
    }
    serde_json::from_slice(&std::fs::read(file).ok()?).ok()
}

#[cfg(target_os = "macos")]
pub fn verified(iface: &str, pid: u32) -> bool {
    let path = std::path::Path::new(DIR);
    let pulse = path.join("verified");
    let Ok(live) = std::fs::read_to_string(path.join("live")) else {
        return false;
    };
    live.starts_with(&format!("{iface} {pid} "))
        && pulse
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age.as_secs() < 25)
        && std::fs::read_to_string(pulse).is_ok_and(|p| p == live)
}

#[cfg(target_os = "macos")]
pub fn blocked() -> bool {
    std::path::Path::new(DIR).join("blocked").is_file()
}

#[cfg(target_os = "macos")]
pub fn report_region(matches: bool) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    // A successful measurement refreshes only the timestamp. A mismatch
    // permanently marks the session for revocation, even after a later success.
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(std::path::Path::new(DIR).join("drift"))
    {
        if matches {
            let _ = f.set_modified(std::time::SystemTime::now());
        } else {
            let _ = f.write_all(b"1");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn peer(port: u16) -> Peer {
        Peer {
            address: ([203, 0, 113, 1], port).into(),
            udp: true,
        }
    }
    #[test]
    fn scope_is_typed_and_deny_is_always_last() {
        let one = peer(443);
        assert_eq!(
            rules("utun4", &[one], &[]).unwrap(),
            one.pf("utun4").unwrap()
        );
        let text = rules(
            "utun4",
            &[one, peer(8443)],
            &["192.168.1.0/24".into(), "fd00::/64".into()],
        )
        .unwrap();
        assert_eq!(text.matches("user root no state").count(), 2);
        assert!(text.contains("to 192.168.1.0/24 no state"));
        assert!(
            text.lines()
                .last()
                .unwrap()
                .starts_with("block drop out quick")
        );
        for bad in [
            "192.168.1.1/24",
            "0.0.0.0/0",
            "10.0.0.0/7",
            "100.64.0.0/10",
            "::/0",
            "10.0.0.0/8\npass all",
        ] {
            assert!(rules("utun4", &[one], &[bad.into()]).is_err());
        }
        assert!(rules("utun4", &[], &[]).is_err());
        assert!(rules("utun4", &[one; MAX_PEERS + 1], &[]).is_err());
    }
}
