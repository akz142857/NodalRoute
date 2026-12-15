use std::path::{Path, PathBuf};
use std::process::Command;

use core_model::{FailureStage, RouteError, RouteResult, TunState};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const TUN_PLIST_PATH: &str = "/Library/LaunchDaemons/com.claycosmos.nodalroute.tun.plist";
pub const TUN_LABEL: &str = "com.claycosmos.nodalroute.tun";
const LEGACY_TUN_PLIST_PATH: &str = "/Library/LaunchDaemons/ai.nodalroute.tun.plist";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunComponentStatus {
    pub provider: String,
    pub installed: bool,
    pub plist_path: String,
    pub running_pid: Option<u32>,
    pub active_utun: Vec<String>,
    pub verified_binary_path: Option<String>,
}

pub trait TunProvider: Send + Sync {
    fn status(&self) -> TunComponentStatus;
    fn install(&self, singbox_bin: &Path, config_path: &Path, work_dir: &Path) -> RouteResult<()>;
    fn start(
        &self,
        singbox_bin: &Path,
        config_path: &Path,
        work_dir: &Path,
    ) -> RouteResult<TunState>;
    fn stop(&self) -> RouteResult<()>;
    fn uninstall(&self) -> RouteResult<()>;
}

/// Route A implementation from ADR-002: explicit user-authorized `launchd` LaunchDaemon
/// running a verified `sing-box` binary with `auto_route` + `auto_detect_interface`.
#[derive(Debug, Default)]
pub struct LaunchdTunProvider;

impl LaunchdTunProvider {
    pub fn render_plist(singbox_bin: &Path, config_path: &Path, work_dir: &Path) -> String {
        let bin_xml = xml_escape(&singbox_bin.to_string_lossy());
        let cfg_xml = xml_escape(&config_path.to_string_lossy());
        let dir_xml = xml_escape(&work_dir.to_string_lossy());
        let stdout_xml = xml_escape(&work_dir.join("tun.stdout.log").to_string_lossy());
        let stderr_xml = xml_escape(&work_dir.join("tun.stderr.log").to_string_lossy());
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{TUN_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin_xml}</string>
        <string>run</string>
        <string>-c</string>
        <string>{cfg_xml}</string>
        <string>-D</string>
        <string>{dir_xml}</string>
    </array>
    <key>RunAtLoad</key>
    <false/>
    <key>KeepAlive</key>
    <false/>
    <key>StandardOutPath</key>
    <string>{stdout_xml}</string>
    <key>StandardErrorPath</key>
    <string>{stderr_xml}</string>
</dict>
</plist>
"#
        )
    }

    fn stage_plist_in_private_dir(
        singbox_bin: &Path,
        config_path: &Path,
        work_dir: &Path,
        stage: FailureStage,
    ) -> RouteResult<PathBuf> {
        for p in [singbox_bin, config_path, work_dir] {
            let s = p.to_string_lossy();
            if s.contains('\0') || s.contains('\n') || s.contains('\r') {
                return Err(RouteError::new(
                    stage,
                    "Refusing to pass path containing control characters to privileged helper",
                ));
            }
        }
        let plist = Self::render_plist(singbox_bin, config_path, work_dir);
        let staged = work_dir.join(format!("tun-staging-{}.plist", Uuid::new_v4()));
        std::fs::write(&staged, plist).map_err(|e| {
            RouteError::new(stage, "Failed staging TUN plist inside private run directory")
                .with_detail(e.to_string())
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600));
        }
        Ok(staged)
    }

    fn run_privileged_shell(script: &str, stage: FailureStage) -> RouteResult<()> {
        let escaped = script.replace('\\', "\\\\").replace('"', "\\\"");
        let apple_script = format!("do shell script \"{escaped}\" with administrator privileges");
        let out = Command::new("osascript")
            .args(["-e", &apple_script])
            .output()
            .map_err(|e| {
                RouteError::new(stage, "Failed invoking macOS authorization prompt")
                    .with_detail(e.to_string())
            })?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RouteError::new(
                stage,
                if stderr.contains("-128") || stderr.to_lowercase().contains("cancel") {
                    "Administrator authorization cancelled by user"
                } else {
                    "Privileged TUN operation failed"
                },
            )
            .with_detail(stderr));
        }
        Ok(())
    }

    pub fn active_utuns() -> Vec<String> {
        let Ok(out) = Command::new("ifconfig").output() else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut utuns = Vec::new();
        let mut current: Option<String> = None;
        for line in text.lines() {
            if !line.starts_with(' ') && !line.starts_with('\t') {
                current = if line.starts_with("utun") {
                    line.split(':').next().map(|s| s.to_string())
                } else {
                    None
                };
            } else if let Some(ref u) = current
                && line.trim_start().starts_with("inet 172.19.")
            {
                utuns.push(u.clone());
            }
        }
        utuns
    }

    fn query_launchd_pid() -> Option<u32> {
        let out = Command::new("launchctl")
            .args(["list", TUN_LABEL])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.contains("\"PID\"") {
                let digits: String = line.chars().filter(|c| c.is_ascii_digit()).collect();
                if let Ok(pid) = digits.parse::<u32>()
                    && pid > 0
                {
                    return Some(pid);
                }
            }
        }
        None
    }
}

impl TunProvider for LaunchdTunProvider {
    fn status(&self) -> TunComponentStatus {
        let installed = Path::new(TUN_PLIST_PATH).exists();
        TunComponentStatus {
            provider: "launchd-singbox-tun".to_string(),
            installed,
            plist_path: TUN_PLIST_PATH.to_string(),
            running_pid: Self::query_launchd_pid(),
            active_utun: Self::active_utuns(),
            verified_binary_path: None,
        }
    }

    fn install(&self, singbox_bin: &Path, config_path: &Path, work_dir: &Path) -> RouteResult<()> {
        let staged =
            Self::stage_plist_in_private_dir(singbox_bin, config_path, work_dir, FailureStage::TunInstall)?;
        let staged_q = shell_single_quote(&staged.to_string_lossy());
        let dest_q = shell_single_quote(TUN_PLIST_PATH);

        let script = format!(
            "install -o root -g wheel -m 644 {staged_q} {dest_q} && launchctl bootstrap system {dest_q}"
        );
        let res = Self::run_privileged_shell(&script, FailureStage::TunInstall);
        let _ = std::fs::remove_file(&staged);
        res
    }

    fn start(
        &self,
        singbox_bin: &Path,
        config_path: &Path,
        work_dir: &Path,
    ) -> RouteResult<TunState> {
        let staged =
            Self::stage_plist_in_private_dir(singbox_bin, config_path, work_dir, FailureStage::TunStart)?;
        let staged_q = shell_single_quote(&staged.to_string_lossy());
        let dest_q = shell_single_quote(TUN_PLIST_PATH);

        let script = if !Path::new(TUN_PLIST_PATH).exists() {
            format!(
                "install -o root -g wheel -m 644 {staged_q} {dest_q} && launchctl bootstrap system {dest_q} && launchctl kickstart -k system/{TUN_LABEL}"
            )
        } else {
            format!(
                "install -o root -g wheel -m 644 {staged_q} {dest_q} && launchctl bootout system/{TUN_LABEL} 2>/dev/null || true; launchctl bootstrap system {dest_q} && launchctl kickstart -k system/{TUN_LABEL}"
            )
        };
        let res = Self::run_privileged_shell(&script, FailureStage::TunStart);
        let _ = std::fs::remove_file(&staged);
        res?;

        let pid = Self::query_launchd_pid();
        let iface = Self::active_utuns()
            .into_iter()
            .next()
            .unwrap_or_else(|| "utun".to_string());

        Ok(TunState::Active {
            interface_name: iface,
            stack: "mixed".to_string(),
            provider: "launchd-singbox-tun".to_string(),
            pid,
        })
    }

    fn stop(&self) -> RouteResult<()> {
        let script = format!("launchctl kill SIGTERM system/{TUN_LABEL} 2>/dev/null || true");
        Self::run_privileged_shell(&script, FailureStage::TunStop)
    }

    fn uninstall(&self) -> RouteResult<()> {
        let dest_q = shell_single_quote(TUN_PLIST_PATH);
        let legacy_q = shell_single_quote(LEGACY_TUN_PLIST_PATH);
        let script = format!(
            "launchctl bootout system {dest_q} 2>/dev/null || true; rm -f {dest_q}; launchctl bootout system {legacy_q} 2>/dev/null || true; rm -f {legacy_q}"
        );
        Self::run_privileged_shell(&script, FailureStage::TunUninstall)
    }
}

pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

pub fn shell_single_quote(input: &str) -> String {
    format!("'{}'", input.replace('\'', "'\"'\"'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_xml_escaped_launchd_plist() {
        let plist = LaunchdTunProvider::render_plist(
            Path::new("/Users/a&b's/sing-box"),
            Path::new("/app/runtime<1>.json"),
            Path::new("/app/run"),
        );
        assert!(plist.contains(TUN_LABEL));
        assert!(plist.contains("/Users/a&amp;b&apos;s/sing-box"));
        assert!(plist.contains("/app/runtime&lt;1&gt;.json"));
        assert!(plist.contains("/app/run/tun.stdout.log"));
        assert!(!plist.contains("/tmp/nodalroute-tun"));
    }

    #[test]
    fn shell_single_quote_neutralizes_embedded_quotes() {
        let quoted = shell_single_quote("/Users/o'connor/run/a.plist");
        assert_eq!(quoted, "'/Users/o'\"'\"'connor/run/a.plist'");
    }
}
