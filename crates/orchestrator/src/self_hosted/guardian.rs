//! A sibling of the desktop runtime, launched before any network change.
//! Private stdin carries the controller token. Only the embedded, fixed PF
//! transaction is privileged. Neither the controller nor SSH runs as root.
use super::*;
use crate::{ClashApiClient, exit_protection::Plan};
use nix::libc;
use std::{
    io::{BufRead, Read, Write},
    path::PathBuf,
    process::Stdio,
    time::Instant,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdout, Command},
};
use tun_provider::kill_switch::{self, Peer};

const FLAG: &str = "--maintenance-guardian";
const OWNER_TIMEOUT: Duration = Duration::from_secs(510);

#[derive(serde::Serialize, Deserialize)]
pub(super) struct Task {
    pub controller: String,
    pub token: String,
    pub iface: String,
    pub pid: u32,
    pub port: u16,
    pub group: String,
    pub original: String,
    pub backup: String,
    pub primary: Peer,
    pub secondary: Peer,
    pub locked: bool,
    pub ssh: SshTargetConfig,
    pub endpoint: SelfHostedEndpoint,
    pub backup_id: String,
    pub digest: Option<String>,
    pub window: u64,
}

fn error() -> RouteError {
    schema_err("维护守护进程未确认网络状态。请检查 TUN、全局出口和断线保护。")
}

pub(super) struct Guardian {
    child: Child,
    reader: BufReader<ChildStdout>,
}

impl Guardian {
    pub(super) async fn start(task: Task) -> RouteResult<Self> {
        let mut cmd = Command::new(std::env::current_exe().map_err(|_| error())?);
        cmd.arg(FLAG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd.as_std_mut().process_group(0);
        let mut child = cmd.spawn().map_err(|_| error())?;
        let mut data = serde_json::to_vec(&task).map_err(|_| error())?;
        data.push(b'\n');
        child
            .stdin
            .as_mut()
            .ok_or_else(error)?
            .write_all(&data)
            .await
            .map_err(|_| error())?;
        let reader = BufReader::new(child.stdout.take().ok_or_else(error)?);
        let mut guard = Self { child, reader };
        guard.expect("ready").await?;
        Ok(guard)
    }

    async fn expect(&mut self, expected: &str) -> RouteResult<()> {
        let mut line = String::new();
        self.reader
            .read_line(&mut line)
            .await
            .map_err(|_| error())?;
        if line.trim() == expected {
            Ok(())
        } else if line.trim() == "cancelled" {
            Err(schema_err("已取消维护授权，未修改服务器。"))
        } else {
            Err(error())
        }
    }

    pub(super) async fn mark_write(&mut self) -> RouteResult<()> {
        self.child
            .stdin
            .as_mut()
            .ok_or_else(error)?
            .write_all(b"W")
            .await
            .map_err(|_| error())?;
        self.expect("armed").await
    }
    pub(super) async fn finish(&mut self, backup: bool) -> RouteResult<()> {
        let mut input = self.child.stdin.take().ok_or_else(error)?;
        input
            .write_all(if backup { b"B" } else { b"P" })
            .await
            .map_err(|_| error())?;
        drop(input);
        let result = self.expect("done").await;
        let _ = self.child.wait().await;
        result
    }
}

use std::os::unix::process::CommandExt;

fn same_executable_parent() -> bool {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = [0u8; 4096];
    // SAFETY: proc_pidpath writes at most the supplied size into the local buffer.
    let n =
        unsafe { libc::proc_pidpath(libc::getppid(), buf.as_mut_ptr().cast(), buf.len() as u32) };
    n > 0 && std::env::current_exe().is_ok_and(|p| p.as_os_str().as_bytes() == &buf[..n as usize])
}

pub fn helper(relaunch: fn()) -> bool {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(FLAG)) {
        return false;
    }
    if !same_executable_parent() {
        return true;
    }
    let mut buf = Vec::new();
    if std::io::stdin()
        .lock()
        .take(32768)
        .read_until(b'\n', &mut buf)
        .is_err()
        || buf.last() != Some(&b'\n')
    {
        return true;
    }
    let Ok(task) = serde_json::from_slice::<Task>(&buf) else {
        return true;
    };
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        let _ = rt.block_on(task.run(relaunch));
    }
    true
}

fn tell(message: &str) -> bool {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{message}").and_then(|_| out.flush()).is_ok()
}

impl Task {
    fn client(&self) -> RouteResult<ClashApiClient> {
        if !self
            .controller
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|a| a.ip().is_loopback() && a.port() != 0)
            || self.window > core_model::MAX_ROLLBACK_WINDOW_SECS
            || self.ssh.direct_management
            || validate_backup_id(&self.backup_id).is_err()
        {
            return Err(error());
        }
        ClashApiClient::new(&self.controller, self.token.clone())
    }

    async fn selection(&self, client: &ClashApiClient) -> RouteResult<String> {
        use sha2::{Digest, Sha256};
        let rules = self
            .primary
            .pf_with_backup(&self.iface, Some(self.secondary))?;
        let live = std::fs::read_to_string("/private/var/run/com.claycosmos.nodalroute.pf/live")
            .map_err(|_| error())?;
        if live.trim()
            != format!(
                "{} {} {:x}",
                self.iface,
                self.pid,
                Sha256::digest(rules.as_bytes())
            )
            || Plan::live_mode(client).await != Some(RoutingMode::Global)
        {
            return Err(error());
        }
        client
            .get_proxies()
            .await?
            .groups
            .into_iter()
            .find(|g| {
                g.name == self.group
                    && g.is_selector()
                    && g.all.contains(&self.original)
                    && g.all.contains(&self.backup)
            })
            .and_then(|g| g.now)
            .filter(|s| s == &self.original || s == &self.backup)
            .ok_or_else(error)
    }

    async fn recovered(&self) -> bool {
        let req = SshCommandRequest {
            target: self.ssh.clone(),
            remote_command: format!(
                "sh -s -- audit {} {}",
                self.endpoint.protocol.as_str(),
                self.endpoint.server_port
            ),
            stdin_script: AUDIT_SCRIPT.to_owned(),
            timeout: AUDIT_TIMEOUT,
        };
        let Ok(out) = OpenSshExecutor.execute(req).await else {
            return false;
        };
        let Ok(report) = parse_and_evaluate_audit(
            &out.stdout,
            "recovery",
            "recovery",
            &self.original,
            &self.endpoint,
        ) else {
            return false;
        };
        let matched = report.isolation.latest_backup_id.as_deref() == Some(&self.backup_id)
            && report.isolation.latest_backup_restored == Some(true)
            && report.deployment.unit_active_state == "active";
        matched
            && (self.window == 0
                || self
                    .digest
                    .as_ref()
                    .is_some_and(|d| maintenance::restored(&report, Some(&self.backup_id), d)))
    }

    async fn recover(&self, client: &ClashApiClient, write: Option<Instant>) -> RouteResult<bool> {
        if let Some(start) = write {
            let wait = if self.window == 0 { 4 } else { self.window + 4 };
            tokio::time::sleep(Duration::from_secs(wait).saturating_sub(start.elapsed())).await;
        }
        let current = self.selection(client).await?;
        if current == self.backup && current != self.original {
            for attempt in 0..4 {
                if attempt != 0 {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                if self.selection(client).await? != self.backup {
                    return Err(error());
                }
                if write.is_some() && !self.recovered().await {
                    continue;
                }
                if !matches!(client.test_proxy_delay(&self.original,"https://www.gstatic.com/generate_204",5000).await,Ok(n) if n>0)
                {
                    continue;
                }
                if self.selection(client).await? != self.backup {
                    return Err(error());
                }
                let _ = client.select_proxy(&self.group, &self.original).await;
                if self.selection(client).await? == self.original {
                    if maintenance::verify_path(self.port).await.is_ok() {
                        return Ok(false);
                    }
                    if self.selection(client).await? == self.original {
                        let _ = client.select_proxy(&self.group, &self.backup).await;
                    }
                }
                break;
            }
        }
        maintenance::verify_path(self.port).await?;
        Ok(self.selection(client).await? != self.original)
    }

    async fn run(self, relaunch: fn()) -> RouteResult<()> {
        let client = self.client()?;
        let id = uuid::Uuid::new_v4();
        let root = PathBuf::from(format!(
            "/private/var/run/com.claycosmos.nodalroute.pf.maintenance.{id}"
        ));
        let (iface, pid, first, second, prior) = (
            self.iface.clone(),
            self.pid,
            self.primary,
            self.secondary,
            self.locked,
        );
        let auth = tokio::task::spawn_blocking(move || {
            kill_switch::supervise_maintenance(&iface, pid, first, second, prior, id)
        });
        while !root.join("ready").is_dir() {
            if auth.is_finished() {
                if let Ok(Err(e)) = auth.await {
                    tell(if e.message.contains("cancelled") {
                        "cancelled"
                    } else {
                        "failed"
                    });
                }
                return Err(error());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(3);
        std::thread::spawn(move || {
            for byte in std::io::stdin().lock().bytes().take(2) {
                let Ok(b) = byte else { break };
                if tx.blocking_send(b).is_err() || b != b'W' {
                    break;
                }
            }
        });
        let mut wrote = None;
        let mut lost = false;
        let outcome = async {
            self.selection(&client).await?;
            tell("ready");
            let until = tokio::time::Instant::now() + OWNER_TIMEOUT;
            loop {
                let msg = tokio::time::timeout_at(until, rx.recv())
                    .await
                    .map_err(|_| error())?;
                match msg {
                    Some(b'W') if wrote.is_none() => {
                        if self.selection(&client).await? != self.backup {
                            return Err(error());
                        }
                        wrote = Some(Instant::now());
                        tell("armed");
                    }
                    Some(b'P' | b'B') => {
                        let backup = msg == Some(b'B');
                        let name = if backup { &self.backup } else { &self.original };
                        if &self.selection(&client).await? != name {
                            return Err(error());
                        }
                        maintenance::verify_path(self.port).await?;
                        if &self.selection(&client).await? != name {
                            return Err(error());
                        }
                        return Ok(backup);
                    }
                    None => {
                        lost = true;
                        return self.recover(&client, wrote).await;
                    }
                    _ => return Err(error()),
                }
            }
        }
        .await;
        let signal = match outcome {
            Ok(false) => "primary",
            Ok(true) => "backup",
            Err(_) => "hold",
        };
        std::fs::create_dir(root.join("in").join(signal)).map_err(|_| error())?;
        let done = matches!(auth.await, Ok(Ok(()))) && outcome.is_ok();
        // An already protected client has a separate crash watcher.
        if lost && unsafe { libc::getppid() } == 1 && !self.locked {
            relaunch();
        }
        tell(if done { "done" } else { "failed" });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Task {
        Task {
            controller: "127.0.0.1:9090".into(),
            token: "ephemeral-test".into(),
            iface: "utun9".into(),
            pid: 123,
            port: 7890,
            group: "GLOBAL".into(),
            original: "primary".into(),
            backup: "backup".into(),
            primary: Peer {
                address: "192.0.2.1:443".parse().unwrap(),
                udp: true,
            },
            secondary: Peer {
                address: "192.0.2.2:443".parse().unwrap(),
                udp: true,
            },
            locked: false,
            ssh: SshTargetConfig {
                user: "operator".into(),
                host: "192.0.2.1".into(),
                port: 22,
                direct_management: false,
            },
            endpoint: SelfHostedEndpoint::new(
                SelfHostedProtocol::Hysteria2,
                "192.0.2.1",
                443,
                None,
            ),
            backup_id: make_backup_id(),
            digest: Some("a".repeat(64)),
            window: 90,
        }
    }

    #[tokio::test]
    async fn ipc_roundtrip_preserves_rules_and_forbids_direct_ssh() {
        let expected = fixture();
        let mut task: Task =
            serde_json::from_slice(&serde_json::to_vec(&expected).unwrap()).unwrap();
        assert_eq!(task.primary, expected.primary);
        assert_eq!(task.secondary, expected.secondary);
        assert_eq!(task.client().unwrap().secret(), expected.token);
        task.ssh.direct_management = true;
        assert!(task.client().is_err());
    }

    #[tokio::test]
    async fn refuses_external_controller_unbounded_wait_or_bad_backup_before_auth() {
        for addr in [
            "192.0.2.3:22",
            "127.0.0.1:0",
            "localhost:9090",
            "127.0.0.1:9090/path",
        ] {
            assert!(
                Task {
                    controller: addr.into(),
                    ..fixture()
                }
                .client()
                .is_err()
            );
        }
        assert!(
            Task {
                window: core_model::MAX_ROLLBACK_WINDOW_SECS + 1,
                ..fixture()
            }
            .client()
            .is_err()
        );
        assert!(
            Task {
                backup_id: "../other".into(),
                ..fixture()
            }
            .client()
            .is_err()
        );
    }
}
