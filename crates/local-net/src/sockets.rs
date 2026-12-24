use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use chrono::Utc;
use core_model::{FailureStage, ProcessNetSummary, RouteError, RouteResult, SocketEntry, SocketsSnapshot};

pub fn inspect_local_sockets() -> SocketsSnapshot {
    let out = Command::new("lsof")
        .args(["+c", "0", "-nP", "-i"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    parse_with_names(&out, executable_name)
}

/// The file name of the running executable. Application rules compare exactly
/// this name, including case; lsof reports a shortened one.
#[cfg(target_os = "macos")]
fn executable_name(pid: u32) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let pid = i32::try_from(pid).ok().filter(|p| *p > 0)?;
    let mut bytes = [0u8; 4096];
    // SAFETY: bytes is writable for the size supplied.
    let len = unsafe { libc::proc_pidpath(pid, bytes.as_mut_ptr().cast(), bytes.len() as u32) };
    let path = bytes.get(..usize::try_from(len).ok()?)?;
    let name = std::path::Path::new(std::ffi::OsStr::from_bytes(path)).file_name()?;
    Some(name.to_string_lossy().into_owned())
}

#[cfg(not(target_os = "macos"))]
fn executable_name(_: u32) -> Option<String> {
    None
}

pub fn parse_lsof_output(text: &str) -> SocketsSnapshot {
    parse_with_names(text, |_| None)
}

fn parse_with_names(text: &str, resolve: impl Fn(u32) -> Option<String>) -> SocketsSnapshot {
    let mut names = BTreeMap::new();
    let mut listening = Vec::new();
    let mut outbound = Vec::new();
    let mut seen_listen = BTreeSet::new();
    let mut seen_outbound = BTreeSet::new();

    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let Ok(pid) = cols[1].parse::<u32>() else {
            continue;
        };
        let process_name = names
            .entry(pid)
            .or_insert_with(|| resolve(pid))
            .clone()
            .unwrap_or_else(|| cols[0].replace("\\x20", " "));
        let user = cols[2].to_string();
        let protocol = cols[7].to_string(); // TCP / UDP

        // Join columns from index 8 onward (NAME + optional (LISTEN)/(ESTABLISHED))
        let name_field = cols[8..].join(" ");
        let (endpoint_part, state) = if let Some(lp) = name_field.rfind('(') {
            let ep = name_field[..lp].trim();
            let st = name_field[lp + 1..].trim_end_matches(')').trim();
            (ep, st.to_string())
        } else {
            (name_field.as_str(), if protocol == "UDP" { "UDP".into() } else { "OPEN".into() })
        };

        if let Some((local_raw, remote_raw)) = endpoint_part.split_once("->") {
            let (local_addr, local_port) = split_host_port(local_raw);
            let (remote_addr, remote_port) = split_host_port(remote_raw);
            let key = (pid, protocol.clone(), local_port, remote_addr.clone(), remote_port);
            if !seen_outbound.insert(key) {
                continue;
            }
            outbound.push(SocketEntry {
                pid,
                process_name,
                user,
                protocol,
                local_addr,
                local_port,
                remote_addr: Some(remote_addr),
                remote_port: Some(remote_port),
                state,
                exposed_lan: false,
                risk_note: None,
            });
        } else if state == "LISTEN" || (protocol == "UDP" && endpoint_part.contains(':')) {
            let (local_addr, local_port) = split_host_port(endpoint_part);
            if local_port == 0 {
                continue;
            }
            let key = (pid, protocol.clone(), local_addr.clone(), local_port);
            if !seen_listen.insert(key) {
                continue;
            }
            let exposed_lan = is_lan_exposed_bind(&local_addr);
            let risk_note = if exposed_lan {
                classify_exposed_port_risk(local_port, &process_name)
            } else {
                None
            };
            listening.push(SocketEntry {
                pid,
                process_name,
                user,
                protocol,
                local_addr,
                local_port,
                remote_addr: None,
                remote_port: None,
                state,
                exposed_lan,
                risk_note,
            });
        }
    }

    // Sort listening sockets: exposed LAN first, then by port ascending
    listening.sort_by(|a, b| {
        b.exposed_lan
            .cmp(&a.exposed_lan)
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.process_name.cmp(&b.process_name))
    });
    outbound.sort_by(|a, b| a.process_name.cmp(&b.process_name).then_with(|| a.pid.cmp(&b.pid)));

    // Aggregate per-process summary
    let mut by_proc: BTreeMap<(u32, String, String), ProcessNetSummary> = BTreeMap::new();
    for s in &listening {
        let entry = by_proc
            .entry((s.pid, s.process_name.clone(), s.user.clone()))
            .or_insert_with(|| ProcessNetSummary {
                pid: s.pid,
                process_name: s.process_name.clone(),
                user: s.user.clone(),
                listen_count: 0,
                outbound_count: 0,
                exposed_lan_ports: Vec::new(),
                remote_hosts: Vec::new(),
            });
        entry.listen_count += 1;
        if s.exposed_lan && !entry.exposed_lan_ports.contains(&s.local_port) {
            entry.exposed_lan_ports.push(s.local_port);
        }
    }
    for s in &outbound {
        let entry = by_proc
            .entry((s.pid, s.process_name.clone(), s.user.clone()))
            .or_insert_with(|| ProcessNetSummary {
                pid: s.pid,
                process_name: s.process_name.clone(),
                user: s.user.clone(),
                listen_count: 0,
                outbound_count: 0,
                exposed_lan_ports: Vec::new(),
                remote_hosts: Vec::new(),
            });
        entry.outbound_count += 1;
        if let Some(ref rh) = s.remote_addr
            && !entry.remote_hosts.contains(rh)
            && entry.remote_hosts.len() < 8
        {
            entry.remote_hosts.push(rh.clone());
        }
    }

    let mut processes: Vec<ProcessNetSummary> = by_proc.into_values().collect();
    processes.sort_by(|a, b| {
        b.exposed_lan_ports
            .len()
            .cmp(&a.exposed_lan_ports.len())
            .then_with(|| b.outbound_count.cmp(&a.outbound_count))
            .then_with(|| b.listen_count.cmp(&a.listen_count))
    });

    let exposed_lan_count = listening.iter().filter(|s| s.exposed_lan && s.state == "LISTEN").count();

    SocketsSnapshot {
        listening,
        outbound,
        processes,
        exposed_lan_count,
        generated_at: Utc::now(),
    }
}

fn split_host_port(raw: &str) -> (String, u16) {
    let trimmed = raw.trim();
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        let clean_host = host.trim_start_matches('[').trim_end_matches(']').to_string();
        let port = port_str.parse::<u16>().unwrap_or(0);
        (clean_host, port)
    } else {
        (trimmed.to_string(), 0)
    }
}

pub fn is_lan_exposed_bind(addr: &str) -> bool {
    if matches!(addr, "*" | "0.0.0.0" | "::" | "[::]") {
        return true;
    }
    let clean = addr.trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        return !ip.is_loopback();
    }
    false
}

fn classify_exposed_port_risk(port: u16, proc_name: &str) -> Option<String> {
    let low = proc_name.to_ascii_lowercase();
    if low.contains("controlce") || low.contains("airplay") || low.contains("rapportd") || low.contains("mdns") {
        return Some("macOS 系统局域网服务（AirPlay/接力/发现）".into());
    }
    match port {
        22 => Some("SSH 远程登录对局域网开放（请确认仅密钥登录）".into()),
        3306 | 5432 | 6379 | 27017 | 9200 => {
            Some("高危：数据库端口绑定 0.0.0.0 暴露到局域网，建议改为 127.0.0.1".into())
        }
        3000 | 3001 | 4000 | 5173 | 8000 | 8080 | 8888 => {
            Some("开发服务器绑定全网卡暴露至局域网，公共 Wi-Fi 下建议改为 localhost".into())
        }
        7890..=7899 | 1080 => Some("本地代理端口对局域网开放（若非共享给手机请关闭允许局域网）".into()),
        _ => Some("监听全网卡 (0.0.0.0/*)，局域网内其他设备可尝试访问".into()),
    }
}

/// Safely terminates a user-owned local process (e.g. releasing an occupied dev port).
/// Formal Invariant I7: Strictly refuses PID <= 1, NodalRoute's own PID, and any protected
/// managed child PID (active `sing-box` kernel or TUN daemon).
#[cfg(windows)]
pub fn kill_local_process(_: u32, _: &str, _: &[u32]) -> RouteResult<()> {
    Err(RouteError::new(FailureStage::NetProbe, "Process termination is unavailable on Windows"))
}

#[cfg(unix)]
pub fn kill_local_process(pid: u32, expected: &str, protected_pids: &[u32]) -> RouteResult<()> {
    let self_pid = std::process::id();
    if pid <= 1 || pid == self_pid || protected_pids.contains(&pid) {
        return Err(RouteError::new(
            FailureStage::NetProbe,
            format!("拒绝终止受保护的系统或 NodalRoute 托管进程 (PID {pid})"),
        ));
    }
    let raw_pid = i32::try_from(pid)
        .map_err(|_| RouteError::new(FailureStage::NetProbe, "PID 超出系统进程 ID 范围"))?;
    // The list on screen may be old, and the system reuses process numbers.
    if executable_name(pid).is_some_and(|name| name != expected) {
        return Err(RouteError::new(
            FailureStage::NetProbe,
            "该 PID 已属于其他进程，请刷新后重试。",
        ));
    }
    let nix_pid = nix::unistd::Pid::from_raw(raw_pid);
    nix::sys::signal::kill(nix_pid, nix::sys::signal::Signal::SIGTERM).map_err(|e| {
        RouteError::new(
            FailureStage::NetProbe,
            format!("无法终止进程 PID {pid}（可能属于其他用户或系统保护进程）"),
        )
        .with_detail(e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lsof_listening_and_exposed_lan_ports() {
        let sample = "\
COMMAND     PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
node      42110  ziy   22u  IPv4 0x1234567890abcdef      0t0  TCP *:3000 (LISTEN)
postgres  42111  ziy   10u  IPv4 0x1234567890abcde0      0t0  TCP 127.0.0.1:5432 (LISTEN)
curl      42112  ziy    5u  IPv4 0x1234567890abcde1      0t0  TCP 192.168.1.10:55123->1.1.1.1:443 (ESTABLISHED)
";
        let snap = parse_lsof_output(sample);
        assert_eq!(snap.listening.len(), 2);
        assert_eq!(snap.exposed_lan_count, 1);
        assert!(snap.listening[0].exposed_lan);
        assert_eq!(snap.listening[0].local_port, 3000);
        assert!(!snap.listening[1].exposed_lan);
        assert_eq!(snap.outbound.len(), 1);
        assert_eq!(snap.outbound[0].remote_addr.as_deref(), Some("1.1.1.1"));
        assert_eq!(snap.processes.len(), 3);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn names_match_the_executable_the_kernel_compares() {
        let _listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy();
        // lsof shortens names to nine characters unless told otherwise.
        assert!(name.len() > 9);
        let snap = inspect_local_sockets();
        let own = snap.listening.iter().find(|s| s.pid == std::process::id()).unwrap();
        assert_eq!(own.process_name, name);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_reused_pid_is_not_terminated() {
        let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let refused = kill_local_process(child.id(), "node", &[]).is_err();
        let alive = child.try_wait().unwrap().is_none();
        let stopped = kill_local_process(child.id(), "sleep", &[]).is_ok();
        let _ = child.kill();
        child.wait().unwrap();
        assert!(refused && alive && stopped);
    }

    #[test]
    fn enforces_i7_refuses_protected_pids() {
        assert!(kill_local_process(0, "x", &[]).is_err());
        assert!(kill_local_process(1, "x", &[]).is_err());
        assert!(kill_local_process(std::process::id(), "x", &[]).is_err());
        assert!(kill_local_process(54321, "x", &[54321]).is_err());
        assert!(kill_local_process(i32::MAX as u32 + 1, "x", &[]).is_err());
    }
}
