//! Hardened system OpenSSH transport for self-hosted sing-box management.
//! Uses existing local keys / ssh-agent via OpenSSH `BatchMode=yes` and
//! `StrictHostKeyChecking=yes` without NodalRoute ever reading user key files.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use core_model::{FailureStage, RouteError, RouteResult, SshTargetConfig, redaction};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

pub const MAX_STDOUT_BYTES: usize = 256 * 1024;
pub const MAX_STDERR_BYTES: usize = 32 * 1024;
pub const AUDIT_TIMEOUT: Duration = Duration::from_secs(18);
pub const MONITOR_TIMEOUT: Duration = Duration::from_secs(10);
pub const DIAGNOSE_TIMEOUT: Duration = Duration::from_secs(20);
pub const HARDENING_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone)]
pub struct SshCommandRequest {
    pub target: SshTargetConfig,
    /// Fixed remote argv (never interpolated with untrusted input).
    pub remote_command: String,
    /// Fixed embedded script fed over stdin.
    pub stdin_script: String,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct SshCommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

pub type SshExecFuture<'a> = Pin<Box<dyn Future<Output = RouteResult<SshCommandOutput>> + Send + 'a>>;

pub trait SshExecutor: Send + Sync {
    fn execute<'a>(&'a self, request: SshCommandRequest) -> SshExecFuture<'a>;
}

/// Validates a remote command string to ensure only a narrow, static `sh -s -- <tokens>`
/// invocation with safe ASCII tokens can ever be sent to OpenSSH.
pub fn validate_remote_command(remote_command: &str) -> RouteResult<()> {
    if remote_command.is_empty()
        || remote_command.len() > 256
        || !remote_command.starts_with("sh -s -- ")
    {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "远程命令不符合固定安全模板。",
        ));
    }
    let rest = &remote_command["sh -s -- ".len()..];
    if rest.is_empty()
        || rest.bytes().any(|b| {
            !(b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.' | b'/'))
        })
    {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "远程命令参数包含不允许的字符。",
        ));
    }
    Ok(())
}

/// Builds a strictly hardened OpenSSH argument list:
/// - `-F none` ignores `~/.ssh/config` so unexpected ProxyCommand/ProxyJump/LocalCommand/ForwardAgent cannot run.
/// - `BatchMode=yes` prevents password/passphrase/interactive prompts.
/// - `StrictHostKeyChecking=yes` refuses unknown or changed host keys (no TOFU).
/// - All forwarding, TTY, multiplexing, and local commands are disabled.
/// - `--` separates options from `<host>`.
pub fn build_openssh_args(target: &SshTargetConfig, remote_command: &str) -> RouteResult<Vec<String>> {
    let target = target.normalized()?;
    validate_remote_command(remote_command)?;
    let mut args = Vec::new();
    #[cfg(target_os = "macos")]
    if target.direct_management {
        let iface = macos_net::sysproxy::read_primary_interface_via_sc()
            .filter(|name| name.strip_prefix("en").is_some_and(|n| {
                !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
            }))
            .ok_or_else(|| RouteError::new(FailureStage::NetProbe, "没有可用的主网络接口，请检查 Wi-Fi 或以太网。"))?;
        args.extend(["-B".to_owned(), iface]);
    }
    args.extend([
        "-F".into(),
        "none".into(),
        "-T".into(),
        "-x".into(),
        "-a".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        "IdentitiesOnly=no".into(),
        "-o".into(),
        "PasswordAuthentication=no".into(),
        "-o".into(),
        "KbdInteractiveAuthentication=no".into(),
        "-o".into(),
        "ChallengeResponseAuthentication=no".into(),
        "-o".into(),
        "ForwardAgent=no".into(),
        "-o".into(),
        "ForwardX11=no".into(),
        "-o".into(),
        "ClearAllForwardings=yes".into(),
        "-o".into(),
        "PermitLocalCommand=no".into(),
        "-o".into(),
        "ProxyCommand=none".into(),
        "-o".into(),
        "ProxyJump=none".into(),
        "-o".into(),
        "ControlMaster=no".into(),
        "-o".into(),
        "ControlPath=none".into(),
        "-o".into(),
        "ControlPersist=no".into(),
        "-o".into(),
        "RequestTTY=no".into(),
        "-o".into(),
        "Tunnel=no".into(),
        "-o".into(),
        "ConnectTimeout=8".into(),
        "-o".into(),
        "ServerAliveInterval=5".into(),
        "-o".into(),
        "ServerAliveCountMax=2".into(),
        "-p".into(),
        target.port.to_string(),
        "-l".into(),
        target.user,
        "--".into(),
        target.host,
        remote_command.to_string(),
    ]);
    Ok(args)
}

pub fn resolve_openssh_binary() -> RouteResult<PathBuf> {
    #[cfg(windows)]
    let candidates = [r"C:\Windows\System32\OpenSSH\ssh.exe"];
    #[cfg(not(windows))]
    let candidates = ["/usr/bin/ssh", "/bin/ssh"];

    for path in candidates {
        let p = Path::new(path);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    Err(RouteError::new(
        FailureStage::NetProbe,
        "未找到系统 OpenSSH 客户端（/usr/bin/ssh）。",
    ))
}

/// Sanitizes error/stderr strings returned from SSH so keys, tokens, URLs, and long raw dumps
/// never leak into UI or logs.
pub fn sanitize_ssh_message(raw: &str, max_chars: usize) -> String {
    let redacted = redaction::redact_diagnostic_text(raw);
    let mut cleaned = String::new();
    let mut in_private_key = false;
    for line in redacted.lines() {
        if line.contains("BEGIN") && line.contains("PRIVATE KEY") {
            in_private_key = true;
            cleaned.push_str("[REDACTED-PRIVATE-KEY]\n");
            continue;
        }
        if in_private_key {
            if line.contains("END") && line.contains("PRIVATE KEY") {
                in_private_key = false;
            }
            continue;
        }
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            cleaned.push_str(trimmed);
            cleaned.push('\n');
        }
    }
    let out = cleaned.trim();
    if out.chars().count() <= max_chars {
        out.to_string()
    } else {
        let prefix: String = out.chars().take(max_chars).collect();
        format!("{prefix}…")
    }
}

pub fn classify_ssh_failure(exit_code: i32, stderr: &str) -> RouteError {
    let low = stderr.to_ascii_lowercase();
    let message = if low.contains("host key verification failed")
        || low.contains("offending")
        || low.contains("remote host identification has changed")
    {
        "SSH 主机指纹校验失败（StrictHostKeyChecking=yes）：请先在终端手动核验主机指纹并更新 known_hosts。"
    } else if low.contains("permission denied") {
        "SSH 认证失败（BatchMode=yes）：请确认本机 ssh-agent 或默认密钥已授权访问该主机。"
    } else if low.contains("connection timed out") || low.contains("operation timed out") {
        "SSH 连接超时，请检查主机地址、端口与网络连通性。"
    } else if low.contains("connection closed by") || low.contains("kex_exchange_identification") {
        "SSH 连接在认证前中断。请检查服务器访问限制，以及 TUN 是否将 SSH 转回此节点。"
    } else if low.contains("connection refused") {
        "SSH 连接被拒绝，请确认远端 SSH 端口配置正确。"
    } else if low.contains("could not resolve hostname") {
        "无法解析 SSH 主机名，请检查主机地址。"
    } else {
        "SSH 远端执行失败，请检查主机可达性与本机密钥状态。"
    };
    let detail = sanitize_ssh_message(stderr, 400);
    let mut err = RouteError::new(FailureStage::NetProbe, message);
    if !detail.is_empty() {
        err = err.with_detail(format!("exit={exit_code}: {detail}"));
    }
    err
}

async fn read_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::with_capacity(limit.min(8192));
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    let mut total_seen = 0usize;
    let drain_cap = limit.saturating_mul(2);
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        total_seen = total_seen.saturating_add(n);
        let remaining = limit.saturating_sub(buf.len());
        if remaining == 0 {
            truncated = true;
            if total_seen >= drain_cap {
                break;
            }
            continue;
        }
        if n <= remaining {
            buf.extend_from_slice(&chunk[..n]);
        } else {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
        }
    }
    Ok((buf, truncated))
}

#[derive(Debug, Default)]
pub struct OpenSshExecutor;

impl SshExecutor for OpenSshExecutor {
    fn execute<'a>(&'a self, request: SshCommandRequest) -> SshExecFuture<'a> {
        Box::pin(async move {
            let bin = resolve_openssh_binary()?;
            let args = build_openssh_args(&request.target, &request.remote_command)?;

            let mut cmd = Command::new(&bin);
            cmd.args(&args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            // Clear proxy/preload variables so SSH cannot be hijacked by an accidental proxy
            // or dynamic library injection. Keep only standard identity/agent environment
            // required by system OpenSSH (NodalRoute itself never reads HOME/ssh keys).
            cmd.env_clear();
            for key in [
                "HOME",
                "USER",
                "LOGNAME",
                "SSH_AUTH_SOCK",
                "SYSTEMROOT",
                "USERPROFILE",
                "LANG",
                "LC_ALL",
            ] {
                if let Ok(val) = std::env::var(key) {
                    cmd.env(key, val);
                }
            }
            #[cfg(not(windows))]
            cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
            #[cfg(windows)]
            if let Ok(val) = std::env::var("PATH") {
                cmd.env("PATH", val);
            }

            let mut child = cmd.spawn().map_err(|e| {
                RouteError::new(FailureStage::NetProbe, "无法启动系统 OpenSSH 进程。")
                    .with_detail(sanitize_ssh_message(&e.to_string(), 240))
            })?;

            let mut stdin = child.stdin.take();
            let stdout = child.stdout.take().ok_or_else(|| {
                RouteError::new(FailureStage::NetProbe, "无法读取 OpenSSH 标准输出。")
            })?;
            let stderr = child.stderr.take().ok_or_else(|| {
                RouteError::new(FailureStage::NetProbe, "无法读取 OpenSSH 错误输出。")
            })?;

            let script = request.stdin_script;
            let io_fut = async move {
                let write_fut = async {
                    if let Some(mut pipe) = stdin.take() {
                        let _ = pipe.write_all(script.as_bytes()).await;
                        let _ = pipe.shutdown().await;
                    }
                };
                let ((), out_res, err_res) = tokio::join!(
                    write_fut,
                    read_bounded(stdout, MAX_STDOUT_BYTES),
                    read_bounded(stderr, MAX_STDERR_BYTES)
                );
                let status = child.wait().await?;
                let (out_bytes, out_trunc) = out_res?;
                let (err_bytes, err_trunc) = err_res?;
                Ok::<SshCommandOutput, std::io::Error>(SshCommandOutput {
                    exit_code: status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
                    stderr: sanitize_ssh_message(&String::from_utf8_lossy(&err_bytes), 1024),
                    truncated: out_trunc || err_trunc,
                })
            };

            let output = tokio::time::timeout(request.timeout, io_fut)
                .await
                .map_err(|_| {
                    RouteError::new(
                        FailureStage::NetProbe,
                        format!("SSH 执行超时（>{} 秒），已终止连接。", request.timeout.as_secs()),
                    )
                })?
                .map_err(|e| {
                    RouteError::new(FailureStage::NetProbe, "SSH 会话通信中断。")
                        .with_detail(sanitize_ssh_message(&e.to_string(), 240))
                })?;

            if output.exit_code != 0 {
                return Err(classify_ssh_failure(output.exit_code, &output.stderr));
            }
            if output.truncated {
                return Err(RouteError::new(
                    FailureStage::NetProbe,
                    "远端返回数据超出安全上限，已中止解析。",
                ));
            }
            Ok(output)
        })
    }
}
