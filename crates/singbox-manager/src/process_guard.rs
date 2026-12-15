use std::collections::VecDeque;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::Utc;
use core_model::{FailureStage, LogEntry, RouteError, RouteResult};
use rand::RngCore;
use tokio::io::{AsyncBufReadExt, BufReader};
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

/// Adaptively chooses the mixed proxy port: prefers `preferred`, and if occupied
/// (e.g. by Clash Party or another tool), automatically steps through `preferred+1..preferred+30`
/// or falls back to a free ephemeral port so startup never fails on port conflicts.
pub fn resolve_adaptive_mixed_port(preferred: u16, allow_lan: bool) -> RouteResult<u16> {
    let bind_host = if allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    for candidate in preferred..=preferred.saturating_add(30) {
        if let Ok(listener) = TcpListener::bind((bind_host, candidate)) {
            return listener
                .local_addr()
                .map(|addr| addr.port())
                .map_err(|error| RouteError::new(FailureStage::KernelSpawn, error.to_string()));
        }
    }
    allocate_loopback_port()
}

/// Generates a per-session 256-bit random Bearer secret for Clash API authentication.
pub fn generate_session_secret() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Runs `sing-box check -c <config_path>` before switching live instances.
pub async fn preflight_check_config(binary_path: &Path, config_path: &Path) -> RouteResult<()> {
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new(binary_path)
            .kill_on_drop(true)
            .args(["check", "--disable-color", "-c"])
            .arg(config_path)
            .output(),
    )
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

    if !output.status.success() {
        let stderr = strip_ansi_codes(String::from_utf8_lossy(&output.stderr).trim());
        let stdout = strip_ansi_codes(String::from_utf8_lossy(&output.stdout).trim());
        let detail = if stderr.is_empty() { stdout } else { stderr };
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
        let mut child = Command::new(&binary_path)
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
                return Err(RouteError::new(
                    FailureStage::KernelSpawn,
                    format!("sing-box exited prematurely with {status}"),
                )
                .with_detail(tail));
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
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(raw_line)) = lines.next_line().await {
            let line = strip_ansi_codes(&raw_line);
            let level = if line.contains("FATAL") || line.contains("ERROR") {
                "error"
            } else if line.contains("WARN") {
                "warn"
            } else if line.contains("INFO") {
                "info"
            } else {
                default_level
            };
            if let Ok(mut guard) = ring.write() {
                if guard.len() >= MAX_LOG_RING {
                    guard.pop_front();
                }
                guard.push_back(LogEntry {
                    timestamp: Utc::now().to_rfc3339(),
                    level: level.to_string(),
                    message: line,
                });
            }
        }
    });
}

fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
