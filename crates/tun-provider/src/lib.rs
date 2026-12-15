use std::path::{Path, PathBuf};
use std::process::Command;

use core_model::{FailureStage, RouteError, RouteResult, TunState};
use serde::{Deserialize, Serialize};

pub const TUN_PLIST_PATH: &str = "/Library/LaunchDaemons/ai.nodalroute.tun.plist";
pub const TUN_LABEL: &str = "ai.nodalroute.tun";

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
    fn start(&self, singbox_bin: &Path, config_path: &Path, work_dir: &Path) -> RouteResult<TunState>;
    fn stop(&self) -> RouteResult<()>;
    fn uninstall(&self) -> RouteResult<()>;
}

/// Route A implementation from ADR-002: explicit user-authorized `launchd` LaunchDaemon
/// running a verified `sing-box` binary with `auto_route` + `auto_detect_interface`.
#[derive(Debug, Default)]
pub struct LaunchdTunProvider;

impl LaunchdTunProvider {
    pub fn render_plist(singbox_bin: &Path, config_path: &Path, work_dir: &Path) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{TUN_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>run</string>
        <string>-c</string>
        <string>{}</string>
        <string>-D</string>
        <string>{}</string>
    </array>
    <key>RunAtLoad</key>
    <false/>
    <key>KeepAlive</key>
    <false/>
    <key>StandardOutPath</key>
    <string>/tmp/nodalroute-tun.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/nodalroute-tun.stderr.log</string>
</dict>
</plist>
"#,
            singbox_bin.display(),
            config_path.display(),
            work_dir.display()
        )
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
        let plist = Self::render_plist(singbox_bin, config_path, work_dir);
        let tmp_plist = PathBuf::from("/tmp/nodalroute-tun-install.plist");
        std::fs::write(&tmp_plist, plist).map_err(|e| {
            RouteError::new(FailureStage::TunInstall, "Failed staging TUN plist")
                .with_detail(e.to_string())
        })?;

        let script = format!(
            "cp '{}' '{TUN_PLIST_PATH}' && chown root:wheel '{TUN_PLIST_PATH}' && chmod 644 '{TUN_PLIST_PATH}' && launchctl bootstrap system '{TUN_PLIST_PATH}'",
            tmp_plist.display()
        );
        let res = Self::run_privileged_shell(&script, FailureStage::TunInstall);
        let _ = std::fs::remove_file(&tmp_plist);
        res
    }

    fn start(&self, singbox_bin: &Path, config_path: &Path, work_dir: &Path) -> RouteResult<TunState> {
        if !Path::new(TUN_PLIST_PATH).exists() {
            self.install(singbox_bin, config_path, work_dir)?;
        } else {
            // Update plist arguments atomically so the active profile config is loaded
            let plist = Self::render_plist(singbox_bin, config_path, work_dir);
            let tmp_plist = PathBuf::from("/tmp/nodalroute-tun-install.plist");
            std::fs::write(&tmp_plist, plist).map_err(|e| {
                RouteError::new(FailureStage::TunStart, "Failed staging TUN plist")
                    .with_detail(e.to_string())
            })?;
            let script = format!(
                "cp '{}' '{TUN_PLIST_PATH}' && launchctl kickstart -k system/{TUN_LABEL}",
                tmp_plist.display()
            );
            let res = Self::run_privileged_shell(&script, FailureStage::TunStart);
            let _ = std::fs::remove_file(&tmp_plist);
            res?;
        }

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
        let script = format!("launchctl kill SIGTERM system/{TUN_LABEL} || true");
        Self::run_privileged_shell(&script, FailureStage::TunStop)
    }

    fn uninstall(&self) -> RouteResult<()> {
        let script = format!(
            "launchctl bootout system '{TUN_PLIST_PATH}' || true; rm -f '{TUN_PLIST_PATH}'"
        );
        Self::run_privileged_shell(&script, FailureStage::TunUninstall)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_launchd_plist() {
        let plist = LaunchdTunProvider::render_plist(
            Path::new("/app/sing-box"),
            Path::new("/app/runtime.json"),
            Path::new("/app/run"),
        );
        assert!(plist.contains(TUN_LABEL));
        assert!(plist.contains("/app/sing-box"));
        assert!(plist.contains("/app/runtime.json"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
    }
}
