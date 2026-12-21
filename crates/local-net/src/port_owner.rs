//! Resolve only the listener that conflicts with our IPv4 mixed inbound.
//! Keep executable paths and process birth times out of IPC and diagnostics.
use serde::Serialize;

#[cfg(target_os = "macos")]
pub mod owned;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Owner {
    pub pid: u32,
    pub application: Option<String>,
    pub process: String,
    pub address: String,
    #[serde(skip)]
    identity: Option<Identity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(target_os = "macos", derive(serde::Serialize, serde::Deserialize))]
struct Identity {
    path: std::path::PathBuf,
    uid: u32,
    started: (u64, u64),
}

impl Owner {
    pub fn releasable(&self, protected: &[u32]) -> bool {
        self.pid > 1
            && self.pid != std::process::id()
            && !protected.contains(&self.pid)
            && self.identity.as_ref().is_some_and(eligible)
    }
}

#[cfg(target_os = "macos")]
fn eligible(identity: &Identity) -> bool {
    let path = &identity.path;
    let uid = nix::unistd::Uid::current().as_raw();
    uid != 0
        && identity.uid == uid
        && ![
            "/System",
            "/usr/bin",
            "/usr/sbin",
            "/usr/libexec",
            "/sbin",
            "/bin",
            "/Library/Apple",
            "/Library/PrivilegedHelperTools",
        ]
        .iter()
        .any(|root| path.starts_with(root))
}

#[cfg(not(target_os = "macos"))]
fn eligible(_: &Identity) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn identity(pid: u32) -> Option<Identity> {
    identity_with_parent(pid).map(|(id, _)| id)
}

#[cfg(target_os = "macos")]
fn identity_with_parent(pid: u32) -> Option<(Identity, u32)> {
    use std::os::unix::ffi::OsStrExt;
    let pid = i32::try_from(pid).ok().filter(|p| *p > 1)?;
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: libproc receives the full size of the corresponding output buffers.
    let len = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if len != size {
        return None;
    }
    // SAFETY: the complete BSD info record was written above.
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != pid as u32 || info.pbi_uid != info.pbi_ruid {
        return None;
    }
    let mut bytes = [0u8; 4096];
    // SAFETY: bytes is writable for the size supplied.
    let len = unsafe { libc::proc_pidpath(pid, bytes.as_mut_ptr().cast(), bytes.len() as u32) };
    if len <= 0 {
        return None;
    }
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(&bytes[..len as usize]));
    path.is_absolute().then(|| {
        (
            Identity {
                path: path.to_owned(),
                uid: info.pbi_uid,
                started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
            },
            info.pbi_ppid,
        )
    })
}

#[cfg(not(target_os = "macos"))]
fn identity(_: u32) -> Option<Identity> {
    None
}

#[cfg(unix)]
pub fn listeners(port: u16, tcp: bool, lan: bool) -> Vec<Owner> {
    use std::process::Command;
    let mut cmd = Command::new(if cfg!(target_os = "macos") {
        "/usr/sbin/lsof"
    } else {
        "/usr/bin/lsof"
    });
    cmd.args(["-nP", "-a", "-Fpcn", "-i"])
        .arg(format!("4{}:{port}", if tcp { "TCP" } else { "UDP" }));
    if tcp {
        cmd.arg("-sTCP:LISTEN");
    }
    let output = cmd.output().map(|o| o.stdout).unwrap_or_default();
    let mut owners = vec![];
    let mut pid = None;
    let mut name = "";
    let fields = String::from_utf8_lossy(&output);
    for line in fields.lines() {
        if let Some(value) = line.strip_prefix('p') {
            pid = value.parse::<u32>().ok();
            name = "";
        } else if let Some(value) = line.strip_prefix('c') {
            name = value;
        } else if let (Some(pid), Some(socket)) = (pid, line.strip_prefix('n')) {
            let local = socket.split("->").next().unwrap_or("");
            let Some((addr, number)) = local.rsplit_once(':') else {
                continue;
            };
            if number.parse::<u16>() != Ok(port)
                || (!lan && !matches!(addr, "*" | "0.0.0.0" | "127.0.0.1"))
            {
                continue;
            }
            let id = identity(pid);
            let path = id.as_ref().map(|i| i.path.as_path());
            let application = path
                .and_then(|p| {
                    p.ancestors()
                        .filter(|a| a.extension().is_some_and(|s| s == "app"))
                        .last()
                })
                .and_then(|p| p.file_stem())
                .map(|s| s.to_string_lossy().into_owned());
            let process = path
                .and_then(|p| p.file_name())
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| name.to_owned());
            let owner = Owner {
                pid,
                process,
                application,
                address: local.replace("*:", "0.0.0.0:"),
                identity: id,
            };
            if !owners.contains(&owner) {
                owners.push(owner);
            }
        }
    }
    // macOS hides other users' descriptors from lsof. netstat can still
    // identify a privileged helper, but its data never authorizes a signal.
    #[cfg(target_os = "macos")]
    if owners.is_empty()
        && let Ok(out) = Command::new("/usr/sbin/netstat")
            .args(["-anv", "-p", if tcp { "tcp" } else { "udp" }])
            .output()
    {
        return readonly_macos(&String::from_utf8_lossy(&out.stdout), port, tcp, lan);
    }
    owners
}

#[cfg(target_os = "macos")]
fn readonly_macos(text: &str, port: u16, tcp: bool, lan: bool) -> Vec<Owner> {
    if !text.lines().any(|line| line.contains("process:pid")) {
        return vec![];
    }
    let mut owners = Vec::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let offset = if tcp { 10 } else { 9 };
        if fields.len() <= offset
            || fields[0] != if tcp { "tcp4" } else { "udp4" }
            || (tcp && fields[5] != "LISTEN")
        {
            continue;
        }
        let Some((addr, number)) = fields[3].rsplit_once('.') else {
            continue;
        };
        if number.parse::<u16>() != Ok(port)
            || (!lan && !matches!(addr, "*" | "0.0.0.0" | "127.0.0.1"))
        {
            continue;
        }
        let Some(end) = fields[offset..].iter().position(|s| s.contains(':')) else {
            continue;
        };
        let label = fields[offset..=offset + end].join(" ");
        let Some((process, id)) = label.rsplit_once(':') else {
            continue;
        };
        let Ok(pid) = id.parse::<u32>() else {
            continue;
        };
        if pid == 0 || process.is_empty() {
            continue;
        }
        let owner = Owner {
            pid,
            process: process.into(),
            application: None,
            address: format!("{}:{port}", if addr == "*" { "0.0.0.0" } else { addr }),
            identity: None,
        };
        if !owners.contains(&owner) {
            owners.push(owner);
        }
    }
    owners
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn privileged_listeners_are_display_only() {
    let rows = "Proto Local Address Foreign Address (state) process:pid
tcp4 0 0 127.0.0.1.7890 127.0.0.1.55555 ESTABLISHED 1 2 3 4 client:1234
tcp4 0 0 127.0.0.1.7890 *.* LISTEN 0 0 1 2 Clash Helper:52134 00182
udp4 0 0 *.7890 *.* 0 0 1 2 service:900 00182";
    let tcp = readonly_macos(rows, 7890, true, false);
    assert_eq!(tcp.len(), 1);
    assert_eq!(tcp[0].process, "Clash Helper");
    assert!(!tcp[0].releasable(&[]));
    let udp = readonly_macos(rows, 7890, false, false);
    assert_eq!(udp[0].address, "0.0.0.0:7890");
    assert_eq!(udp[0].pid, 900);
    assert!(!udp[0].releasable(&[]));
}

#[cfg(not(unix))]
pub fn listeners(_: u16, _: bool, _: bool) -> Vec<Owner> {
    vec![]
}

/// The caller must also re-query the listener and compare the entire Owner
/// under the orchestrator operation lock immediately before this call.
#[cfg(target_os = "macos")]
pub fn stop(owner: &Owner, protected: &[u32], force: bool) -> bool {
    let Some(token) = owned::AuditToken::read(owner.pid) else {
        return false;
    };
    if !owner.releasable(protected) || identity(owner.pid) != owner.identity {
        return false;
    }
    token.signal(if force { libc::SIGKILL } else { libc::SIGTERM })
}

#[cfg(not(target_os = "macos"))]
pub fn stop(_: &Owner, _: &[u32], _: bool) -> bool {
    false
}
