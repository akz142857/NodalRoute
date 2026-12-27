use std::collections::VecDeque;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::Utc;
use core_model::{FailureStage, LogEntry, RouteError, RouteResult};
use rand::RngCore;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

use crate::clash_api::ClashApiClient;

const MAX_LOG_RING: usize = 500;

/// Allocates an ephemeral loopback port on 127.0.0.1 for sing-box's clash_api.
pub fn allocate_loopback_port() -> RouteResult<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
        RouteError::new(
            FailureStage::KernelSpawn,
            "Failed reserving ephemeral loopback port",
        )
        .with_detail(e.to_string())
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| {
            RouteError::new(FailureStage::KernelSpawn, "Failed reading ephemeral port")
                .with_detail(e.to_string())
        })?
        .port();
    drop(listener);
    Ok(port)
}

/// Check exactly the configured mixed port. A different port would silently
/// disconnect clients that use a fixed HTTP_PROXY or SOCKS endpoint.
pub fn check_mixed_port(port: u16, allow_lan: bool) -> RouteResult<()> {
    if port == 0 {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "混合代理端口必须在 1–65535 之间",
        ));
    }
    let addr = (if allow_lan { "0.0.0.0" } else { "127.0.0.1" }, port);
    let failure = |protocol: &str, err: std::io::Error| {
        if err.kind() == std::io::ErrorKind::AddrInUse {
            let mut error = RouteError::new(
                FailureStage::MixedPortInUse,
                format!("混合代理端口 {port}（{protocol}）已被占用。请关闭占用该端口的程序后重试，或在连接选项中手动更改端口。"),
            );
            error.port_conflict = Some(Box::new(core_model::error::PortConflict {
                id: uuid::Uuid::new_v4().to_string(),
                port,
                tcp: protocol == "TCP",
                allow_lan,
                profile_id: None,
                tun: false,
            }));
            error
        } else {
            RouteError::new(
                FailureStage::KernelPreflight,
                format!("无法绑定混合代理端口 {port}（{protocol}）。"),
            )
            .with_detail(err.to_string())
        }
    };
    let _tcp = TcpListener::bind(addr).map_err(|e| failure("TCP", e))?;
    let _udp = std::net::UdpSocket::bind(addr).map_err(|e| failure("UDP", e))?;
    Ok(())
}

/// Generates a per-session 256-bit random Bearer secret for Clash API authentication.
pub fn generate_session_secret() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

async fn check_output(mut source: impl tokio::io::AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    (&mut source).take(64 * 1024).read_to_end(&mut head).await?;
    tokio::io::copy(&mut source, &mut tokio::io::sink()).await?;
    Ok(head)
}

pub fn kernel_command(path: &Path) -> Command {
    #[allow(unused_mut)]
    let mut command = Command::new(path);
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    command
}

/// Runs sing-box check before switching live instances.
pub async fn preflight_check_config(binary_path: &Path, config_path: &Path) -> RouteResult<()> {
    let (status, stdout, stderr) = tokio::time::timeout(Duration::from_secs(10), async {
        let mut child = kernel_command(binary_path)
            .kill_on_drop(true)
            .args(["check", "--disable-color", "-c"])
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        tokio::try_join!(child.wait(), check_output(stdout), check_output(stderr))
    })
    .await
    .map_err(|_| {
        RouteError::new(
            FailureStage::KernelPreflight,
            "sing-box config check timed out",
        )
    })?
    .map_err(|e| {
        RouteError::new(
            FailureStage::KernelPreflight,
            format!("Failed launching '{} check'", binary_path.display()),
        )
        .with_detail(e.to_string())
    })?;

    if !status.success() {
        let stderr = strip_ansi_codes(String::from_utf8_lossy(&stderr).trim());
        let stdout = strip_ansi_codes(String::from_utf8_lossy(&stdout).trim());
        let detail = core_model::redaction::redact_diagnostic_text(if stderr.is_empty() {
            &stdout
        } else {
            &stderr
        });
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            "sing-box configuration check failed",
        )
        .with_detail(detail));
    }

    Ok(())
}

/// RAII-managed sing-box child process. Dropping this struct sends SIGKILL if still running
/// so failed startups or panics never leak orphan processes.
pub struct ManagedKernelProcess {
    pub profile_id: String,
    pub binary_path: PathBuf,
    pub config_path: PathBuf,
    pub api_addr: String,
    pub mixed_port: u16,
    pub kernel_version: String,
    pub api_client: ClashApiClient,
    child: Option<Child>,
    logs: Arc<RwLock<VecDeque<LogEntry>>>,
}

impl ManagedKernelProcess {
    pub async fn spawn_and_probe(
        profile_id: String,
        binary_path: PathBuf,
        config_path: PathBuf,
        working_dir: PathBuf,
        api_addr: String,
        secret: String,
        mixed_port: u16,
    ) -> RouteResult<Self> {
        let mut command = kernel_command(&binary_path);
        // A SIGKILL skips Drop. Only the foreground child gets this pipe,
        // never the privileged launchd service or preflight commands.
        #[cfg(target_os = "macos")]
        command
            .stdin(Stdio::piped())
            .env("NODALROUTE_PARENT_PIPE", "1");
        let mut child = command
            .args(["run", "--disable-color", "-c"])
            .arg(&config_path)
            .arg("-D")
            .arg(&working_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                RouteError::new(
                    FailureStage::KernelSpawn,
                    format!("Failed spawning sing-box at {}", binary_path.display()),
                )
                .with_detail(e.to_string())
            })?;

        let logs = Arc::new(RwLock::new(VecDeque::with_capacity(MAX_LOG_RING)));
        if let Some(stdout) = child.stdout.take() {
            spawn_log_reader(stdout, "info", Arc::clone(&logs));
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(stderr, "error", Arc::clone(&logs));
        }

        let api_client = ClashApiClient::new(&api_addr, secret)?;
        let mut handle = Self {
            profile_id,
            binary_path,
            config_path,
            api_addr,
            mixed_port,
            kernel_version: "unknown".to_string(),
            api_client,
            child: Some(child),
            logs,
        };

        // Poll Clash API up to 15s (allowing initial remote .srs rule-set download on cold start)
        // with fast initial backoff (25ms -> 50ms -> 100ms) for sub-100ms hot starts.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut poll_ms = 25u64;
        loop {
            if let Some(status) = handle.try_wait_exit()? {
                let tail = handle.recent_logs_text(12);
                let message = if tail.lines().any(|line| {
                    line.starts_with("[fatal]") && line.contains("initial rule-set:")
                }) {
                    "无法加载启动所需的规则集，也没有可用的本地副本。请检查规则源和下载代理后重试。".to_string()
                } else {
                    format!("sing-box exited prematurely with {status}")
                };
                return Err(RouteError::new(FailureStage::KernelSpawn, message).with_detail(tail));
            }

            if let Ok(ver) = handle.api_client.probe_version().await {
                // Also ensure mixed inbound port is listening before declaring kernel ready
                if tokio::net::TcpStream::connect(("127.0.0.1", mixed_port))
                    .await
                    .is_ok()
                {
                    handle.kernel_version = ver;
                    return Ok(handle);
                }
            }

            if tokio::time::Instant::now() >= deadline {
                let tail = handle.recent_logs_text(12);
                let _ = handle.shutdown().await;
                return Err(RouteError::new(
                    FailureStage::ApiProbe,
                    "Timed out waiting for sing-box Clash API readiness",
                )
                .with_detail(tail));
            }

            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
            poll_ms = (poll_ms * 2).min(100);
        }
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(|c| c.id())
    }

    pub fn try_wait_exit(&mut self) -> RouteResult<Option<std::process::ExitStatus>> {
        let Some(ref mut child) = self.child else {
            return Ok(None);
        };
        child.try_wait().map_err(|e| {
            RouteError::new(FailureStage::KernelSpawn, "Failed polling sing-box process")
                .with_detail(e.to_string())
        })
    }

    pub fn expire_logs(&self, cutoff: chrono::DateTime<Utc>) {
        if let Ok(mut ring) = self.logs.write() {
            ring.retain(|entry| {
                chrono::DateTime::parse_from_rfc3339(&entry.timestamp)
                    .is_ok_and(|when| when >= cutoff)
            });
        }
    }

    pub fn recent_logs(&self) -> Vec<LogEntry> {
        self.logs
            .read()
            .map(|ring| ring.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn recent_logs_text(&self, count: usize) -> String {
        self.logs
            .read()
            .map(|ring| {
                ring.iter()
                    .rev()
                    .take(count)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .map(|l| format!("[{}] {}", l.level, l.message))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    }

    pub async fn shutdown(&mut self) -> RouteResult<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        // wait() normally closes stdin. Keep the lifetime pipe open through
        // graceful shutdown so the child receives just one termination signal.
        #[cfg(target_os = "macos")]
        let _parent_pipe = child.stdin.take();
        #[cfg(windows)]
        child
            .start_kill()
            .map_err(|e| RouteError::new(FailureStage::KernelPreflight, e.to_string()))?;
        #[cfg(unix)]
        if let Some(pid) = child.id() {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGTERM,
            );
        }
        match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
            Ok(_) => Ok(()),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                Ok(())
            }
        }
    }
}

impl Drop for ManagedKernelProcess {
    fn drop(&mut self) {
        if let Some(ref mut child) = self.child {
            let _ = child.start_kill();
        }
    }
}

fn spawn_log_reader<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    reader: R,
    default_level: &'static str,
    ring: Arc<RwLock<VecDeque<LogEntry>>>,
) {
    tokio::spawn(drain_logs(reader, default_level, ring));
}

const MAX_LINE: usize = 8192;

pub(crate) fn log_message(raw: &str) -> String {
    let oversized = raw.len() > MAX_LINE;
    let raw = &raw[..raw.floor_char_boundary(MAX_LINE)];
    let stripped;
    let text = if raw.contains('\x1b') {
        stripped = strip_ansi_codes(raw);
        &stripped
    } else {
        raw
    };
    let mut line = core_model::redaction::redact_diagnostic_text(text);
    if oversized || line.len() > MAX_LINE {
        line.truncate(line.floor_char_boundary(MAX_LINE - 3));
        line.push('…');
        line.shrink_to_fit();
    }
    line
}

// Never wait for a newline with an unbounded String. Drain the rest of an
// oversized record and resume at the next one, including after malformed UTF-8.
async fn drain_logs<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    default_level: &str,
    ring: Arc<RwLock<VecDeque<LogEntry>>>,
) {
    let mut buf = [0; 8192];
    let mut line = Vec::new();
    while let Ok(n) = reader.read(&mut buf).await {
        for part in buf[..n].split_inclusive(|b| *b == b'\n') {
            let done = part.last() == Some(&b'\n');
            let len = (part.len() - usize::from(done)).min(MAX_LINE + 1 - line.len());
            line.extend_from_slice(&part[..len]);
            if done {
                record(&line, default_level, &ring);
                line.clear();
            }
        }
        if n == 0 {
            break;
        }
    }
    if !line.is_empty() {
        record(&line, default_level, &ring);
    }
}

fn record(bytes: &[u8], default_level: &str, ring: &RwLock<VecDeque<LogEntry>>) {
    let raw = String::from_utf8_lossy(bytes.strip_suffix(b"\r").unwrap_or(bytes));
    let message = log_message(&raw);
    let level = if message.contains("FATAL") {
        "fatal"
    } else if message.contains("ERROR") {
        "error"
    } else if message.contains("WARN") {
        "warn"
    } else if message.contains("INFO") {
        "info"
    } else if message.contains("DEBUG") {
        "debug"
    } else if message.contains("TRACE") {
        "trace"
    } else {
        default_level
    };
    let entry = LogEntry {
        timestamp: Utc::now().to_rfc3339(),
        level: level.into(),
        message,
    };
    if let Ok(mut guard) = ring.write() {
        if guard.len() >= MAX_LOG_RING {
            guard.pop_front();
        }
        guard.push_back(entry);
    }
}

pub fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    // CSI parameter/intermediate bytes are 0x20..=0x3F; final byte is 0x40..=0x7E.
                    // Stop safely on unexpected bytes instead of swallowing the rest of the line.
                    while let Some(&next) = chars.peek() {
                        let b = next as u32;
                        if (0x40..=0x7E).contains(&b) {
                            chars.next();
                            break;
                        } else if (0x20..=0x3F).contains(&b) {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[tokio::test]
async fn drains_long_and_invalid_lines_without_losing_next_record() {
    let mut stream = &b"x".repeat(1024 * 1024)[..];
    assert_eq!(check_output(&mut stream).await.unwrap().len(), 64 * 1024);
    assert!(stream.is_empty());
    let ring = Arc::new(RwLock::new(VecDeque::new()));
    let mut bytes = "测".repeat(1_000_000).into_bytes();
    bytes.extend_from_slice(b"\n\xff\r\n\x1b[31mERROR token=keep-me-private\x1b[0m\nDEBUG after");
    drain_logs(&bytes[..], "info", ring.clone()).await;
    {
        let view = ring.read().unwrap();
        assert_eq!(view.len(), 4);
        assert!(view[0].message.ends_with('…'));
        assert!(view[0].message.len() <= MAX_LINE);
        assert_eq!(view[1].message, "�");
        assert_eq!(view[2].level, "error");
        assert!(!view[2].message.contains("keep-me-private"));
        assert_eq!(view[3].level, "debug");
    }
    drain_logs(&b"hello\n".repeat(700)[..], "info", ring.clone()).await;
    assert_eq!(ring.read().unwrap().len(), 500);
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires the bundled macOS NODAL_ROUTE_TEST_SING_BOX"]
async fn idle_kernel_exits_when_the_desktop_pipe_closes() {
    let dir = tempfile::tempdir().unwrap();
    let mixed = allocate_loopback_port().unwrap();
    let api = allocate_loopback_port().unwrap();
    let addr = format!("127.0.0.1:{api}");
    let config = dir.path().join("test.json");
    let secret = uuid::Uuid::new_v4().to_string();
    let doc = serde_json::json!({
        "log": {"disabled": true},
        "inbounds": [{"type":"mixed","listen":"127.0.0.1","listen_port":mixed}],
        "outbounds": [{"type":"direct"}],
        "experimental": {"clash_api":{"external_controller":addr,"secret":secret}}
    });
    std::fs::write(&config, doc.to_string()).unwrap();
    let mut core = ManagedKernelProcess::spawn_and_probe(
        "test".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap().into(),
        config,
        dir.path().into(),
        addr,
        secret,
        mixed,
    )
    .await
    .unwrap();
    // No log writes or new traffic to make an orphan notice a broken pipe.
    let child = core.child.as_mut().unwrap();
    assert!(child.try_wait().unwrap().is_none());
    drop(child.stdin.take().unwrap());
    tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("orphaned foreground kernel")
        .unwrap();
    check_mixed_port(mixed, false).unwrap();
}
