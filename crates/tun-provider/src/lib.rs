pub mod dns;
pub mod kill_switch;
pub mod protection;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

use core_model::{FailureStage, RouteError, RouteResult, TunState};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use uuid::Uuid;

pub const TUN_PLIST_PATH: &str = "/Library/LaunchDaemons/com.claycosmos.nodalroute.tun.plist";
pub const TUN_LABEL: &str = "com.claycosmos.nodalroute.tun";
/// The daemon runs only the verified copies here. Users cannot modify them.
#[cfg(unix)]
const TUN_ROOT: &str = "/Library/PrivilegedHelperTools/com.claycosmos.nodalroute.tun";
#[cfg(unix)]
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
    /// Automatic cleanup must never boot out a replacement daemon by label alone.
    pub fn stop_owned(&self, pid: u32) -> RouteResult<()> {
        #[cfg(unix)]
        if pid > 1 && Self::query_launchd_pid() == Some(pid) {
            Self::run_privileged_shell(
                &Self::owned_stop_script(pid),
                FailureStage::TunStop,
            )?;
            Self::wait_until_stopped();
            return Ok(());
        }
        Err(RouteError::new(
            FailureStage::TunStop,
            format!("无法确认原 TUN 进程 ({pid})，已取消自动停止。请检查 TUN 状态。"),
        ))
    }

    #[cfg(unix)]
    fn owned_stop_script(pid: u32) -> String {
        // The authorization dialog may have been open for minutes. Match only
        // top-level launchctl fields, just as running_pid does before the prompt.
        let desktop = std::process::id();
        format!(
            r#"set -e
kill -0 {desktop}
job=$(/bin/launchctl print system/{TUN_LABEL})
printf '%s\n' "$job" | /usr/bin/awk '/^\tstate = running$/ {{running=1}} /^\tpid = {pid}$/ {{same=1}} END {{exit !(running && same)}}'
/bin/launchctl bootout system/{TUN_LABEL}
{}"#,
            Self::forget_config()
        )
    }
}

#[cfg(windows)]
impl LaunchdTunProvider {
    pub fn daemon_running() -> bool {
        false
    }
    pub fn active_utuns() -> Vec<String> {
        Vec::new()
    }
}

#[cfg(windows)]
impl TunProvider for LaunchdTunProvider {
    fn status(&self) -> TunComponentStatus {
        TunComponentStatus {
            provider: "unavailable".into(),
            installed: false,
            plist_path: String::new(),
            running_pid: None,
            active_utun: Vec::new(),
            verified_binary_path: None,
        }
    }
    fn start(&self, _: &Path, _: &Path, _: &Path) -> RouteResult<TunState> {
        Err(RouteError::new(
            FailureStage::TunStart,
            "TUN is unavailable on Windows",
        ))
    }
    fn stop(&self) -> RouteResult<()> {
        Ok(())
    }
    fn uninstall(&self) -> RouteResult<()> {
        Ok(())
    }
}

#[cfg(unix)]
impl LaunchdTunProvider {
    pub fn render_plist(singbox_bin: &Path, config_path: &Path, work_dir: &Path) -> String {
        Self::plist(singbox_bin, config_path, work_dir, false)
    }

    fn plist(singbox_bin: &Path, config_path: &Path, work_dir: &Path, manage_dns: bool) -> String {
        let launcher = if manage_dns {
            format!(
                "<string>/bin/sh</string><string>-c</string><string>{}</string><string>nodalroute-tun</string>",
                xml_escape(dns::LAUNCH)
            )
        } else {
            String::new()
        };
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
        {launcher}<string>{bin_xml}</string>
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
        root: &Path,
        stage: FailureStage,
    ) -> RouteResult<(PathBuf, String)> {
        for p in [singbox_bin, config_path, work_dir] {
            let s = p.to_string_lossy();
            if s.contains('\0') || s.contains('\n') || s.contains('\r') {
                return Err(RouteError::new(
                    stage,
                    "Refusing to pass path containing control characters to privileged helper",
                ));
            }
        }
        let doc: serde_json::Value = std::fs::read(config_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(|| RouteError::new(stage, "无法读取 TUN 运行配置。"))?;
        let plist = Self::plist(
            &root.join("sing-box"),
            &root.join("config.json"),
            work_dir,
            dns::managed(&doc),
        );
        let staged = work_dir.join(format!("tun-staging-{}.plist", Uuid::new_v4()));
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let io_error = |e: std::io::Error| {
            RouteError::new(
                stage,
                "Failed staging TUN plist inside private run directory",
            )
            .with_detail(e.to_string())
        };
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)
            .map_err(io_error)?;
        if let Err(err) = file
            .write_all(plist.as_bytes())
            .and_then(|_| file.sync_all())
        {
            let _ = std::fs::remove_file(&staged);
            return Err(io_error(err));
        }
        use sha2::{Digest, Sha256};
        Ok((staged, format!("{:x}", Sha256::digest(plist.as_bytes()))))
    }

    fn run_privileged_shell(script: &str, stage: FailureStage) -> RouteResult<String> {
        let escaped = script
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        let apple_script = format!("do shell script \"{escaped}\" with administrator privileges");
        let out = Command::new("/usr/bin/osascript")
            .args(["-e", &apple_script])
            .output()
            .map_err(|e| {
                RouteError::new(stage, "Failed invoking macOS authorization prompt")
                    .with_detail(e.to_string())
            })?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(Self::privileged_error(stage, stderr));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn privileged_error(stage: FailureStage, stderr: String) -> RouteError {
        let cancelled = stderr.ends_with("(-128)") || stderr.eq_ignore_ascii_case("user canceled");
        let error = if cancelled {
            RouteError::new(stage, "Administrator authorization cancelled by user")
                .with_code("authorization_cancelled")
        } else {
            RouteError::new(stage, "Privileged TUN operation failed")
        };
        error.with_detail(stderr)
    }

    /// Copy, then verify the copies. Checking the user's originals would leave
    /// a gap in which they could still be swapped before root opens them.
    /// Everything is verified before a running service is unloaded.
    fn start_script(
        staged: (&str, &str),
        binary: (&str, &str),
        config: (&str, &str),
        dest_q: &str,
        root: &Path,
    ) -> String {
        let file = |name: &str| shell_single_quote(&root.join(name).to_string_lossy());
        let (dir_q, core, core_new) = (file(""), file("sing-box"), file("sing-box.new"));
        let (cfg, cfg_new) = (file("config.json"), file("config.json.new"));
        let same_core = Self::digest_matches(&core, binary.1);
        let core_ok = Self::digest_matches(&core_new, binary.1);
        let cfg_ok = Self::digest_matches(&cfg_new, config.1);
        let plist_ok = Self::digest_matches(dest_q, staged.1);
        // kickstart -p reports the process ID in the targeted system domain.
        // An unchanged kernel is kept. The rename never alters a running image.
        format!(
            "set -e; /usr/bin/install -d -o root -g wheel -m 755 {dir_q}; \
            trap 'rm -f '{core_new}' '{cfg_new} EXIT; \
            if [ ! -f {core} ] || ! {same_core}; then \
            /usr/bin/install -o root -g wheel -m 755 {} {core_new}; {core_ok} || exit 1; fi; \
            /usr/bin/install -o root -g wheel -m 600 {} {cfg_new}; {cfg_ok} || exit 1; \
            /usr/bin/install -o root -g wheel -m 644 {} {dest_q}; {plist_ok} || {{ rm -f {dest_q}; exit 1; }}; \
            if /bin/launchctl print system/{TUN_LABEL} >/dev/null 2>&1; then \
            old_pid=$(/bin/launchctl print system/{TUN_LABEL} 2>/dev/null | /usr/bin/awk '/^\\tpid = / {{print $3; exit}}'); \
            /bin/launchctl bootout system/{TUN_LABEL}; \
            i=0; while [ -n \"$old_pid\" ] && kill -0 \"$old_pid\" 2>/dev/null && [ \"$i\" -lt 20 ]; do sleep 0.1; i=$((i+1)); done; \
            fi; \
            trap '[ $? -eq 0 ] || rm -f '{cfg}'; rm -f '{core_new}' '{cfg_new} EXIT; \
            if [ -f {core_new} ]; then mv -f {core_new} {core}; fi; mv -f {cfg_new} {cfg}; \
            /bin/launchctl bootstrap system {dest_q}; /bin/launchctl kickstart -kp system/{TUN_LABEL}",
            binary.0, config.0, staged.0,
        )
    }

    /// Node credentials must not outlive the service that needs them.
    fn forget_config() -> String {
        format!("rm -f {}", shell_single_quote(&format!("{TUN_ROOT}/config.json")))
    }

    fn kickstart_pid(output: &str) -> RouteResult<u32> {
        output
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|pid| (2..=i32::MAX as u32).contains(pid))
            .ok_or_else(|| {
                RouteError::new(
                    FailureStage::TunStart,
                    "launchd did not return a valid TUN process ID",
                )
            })
    }

    /// Read the interface list in-process. Spawning `/sbin/ifconfig` costs
    /// milliseconds and runs on every health tick and every start poll.
    pub fn active_utuns() -> Vec<String> {
        let mut found = Vec::new();
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: on success the list stays valid until the single freeifaddrs below.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return found;
        }
        let mut cursor = head;
        while !cursor.is_null() {
            // SAFETY: each node and its name are owned by the list.
            let entry = unsafe { &*cursor };
            cursor = entry.ifa_next;
            let addr = entry.ifa_addr;
            if addr.is_null() || i32::from(unsafe { (*addr).sa_family }) != libc::AF_INET {
                continue;
            }
            // SAFETY: AF_INET guarantees a sockaddr_in.
            let raw = unsafe { std::ptr::read_unaligned(addr.cast::<libc::sockaddr_in>()) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(raw.sin_addr.s_addr));
            let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
            if is_active_tun(&name, entry.ifa_flags as u32, ip) {
                found.push(name.into_owned());
            }
        }
        // SAFETY: head came from a successful getifaddrs call.
        unsafe { libc::freeifaddrs(head) };
        found
    }

    /// The previous `ifconfig` parser, kept as a test oracle for `active_utuns`.
    #[cfg(test)]
    fn utuns_from_ifconfig(text: &str) -> Vec<String> {
        let address = core_model::profile::TUN_IPV4.split('/').next().unwrap();
        let mut utuns = Vec::new();
        let mut current: Option<String> = None;
        for line in text.lines() {
            if !line.starts_with(' ') && !line.starts_with('\t') {
                current = if line.starts_with("utun")
                    && line
                        .split_once('<')
                        .and_then(|(_, flags)| flags.split_once('>'))
                        .is_some_and(|(flags, _)| flags.split(',').any(|f| f == "UP"))
                {
                    line.split(':').next().map(|s| s.to_string())
                } else {
                    None
                };
            } else if let Some(ref u) = current
                && line.split_whitespace().take(2).eq(["inet", address])
            {
                utuns.push(u.clone());
            }
        }
        utuns
    }

    pub fn daemon_running() -> bool {
        Self::query_launchd_pid().is_some()
    }

    fn query_launchd_pid() -> Option<u32> {
        // The GUI client runs in the user's domain. The daemon is in system/.
        let out = Command::new("/bin/launchctl")
            .args(["print", &format!("system/{TUN_LABEL}")])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Self::running_pid(&String::from_utf8_lossy(&out.stdout))
    }

    fn running_pid(text: &str) -> Option<u32> {
        // Ignore nested records, historical exit codes and non-running jobs.
        let mut lines = text.lines().filter_map(|line| line.strip_prefix('\t'));
        if !lines.clone().any(|line| line == "state = running") {
            return None;
        }
        let pid = lines.find_map(|line| line.strip_prefix("pid = "))?;
        Self::kickstart_pid(pid).ok()
    }
}

/// An UP utun carrying the managed TUN address: the same three conditions
/// the former `ifconfig` parser checked.
#[cfg(unix)]
fn is_active_tun(name: &str, flags: u32, ip: std::net::Ipv4Addr) -> bool {
    let address = core_model::profile::TUN_IPV4.split('/').next().unwrap();
    name.starts_with("utun") && flags & libc::IFF_UP as u32 != 0 && address.parse() == Ok(ip)
}

#[cfg(unix)]
impl LaunchdTunProvider {
    fn service_checks(files: &[(&Path, &str)]) -> String {
        let mut checks = String::new();
        for (path, expected) in files {
            let file = shell_single_quote(&path.to_string_lossy());
            checks.push_str(&format!(
                "[ -f {file} ] && [ ! -L {file} ] && {} || exit 1; ",
                Self::digest_matches(&file, expected)
            ));
        }
        checks
    }

    fn file_digest(path: &Path) -> RouteResult<String> {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        std::fs::File::open(path)
            .and_then(|mut file| std::io::copy(&mut file, &mut hash))
            .map_err(|e| {
                RouteError::new(FailureStage::TunStart, "无法读取 TUN 启动文件。")
                    .with_detail(e.to_string())
            })?;
        Ok(format!("{:x}", hash.finalize()))
    }

    /// Root runs a copy from its own directory. A kernel that loads libraries
    /// stored next to it cannot start there, so try a copy before the prompt
    /// and before anything running is replaced.
    fn check_relocatable(singbox_bin: &Path) -> RouteResult<()> {
        static CHECKED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
        let digest = Self::file_digest(singbox_bin)?;
        if CHECKED.lock().is_ok_and(|seen| seen.contains(&digest)) {
            return Ok(());
        }
        let io = |e: std::io::Error| {
            RouteError::new(FailureStage::TunStart, "无法读取 TUN 启动文件。").with_detail(e.to_string())
        };
        let dir = std::env::temp_dir().join(format!("nr-core-{}", uuid::Uuid::new_v4()));
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(io)?;
        }
        let copy = dir.join("sing-box");
        let out = std::fs::copy(singbox_bin, &copy)
            .and_then(|_| Command::new(&copy).arg("version").current_dir(&dir).output());
        let _ = std::fs::remove_dir_all(&dir);
        let out = out.map_err(io)?;
        if !out.status.success() {
            return Err(RouteError::new(
                FailureStage::TunStart,
                "所选内核离开原目录后无法运行，不能用于 TUN。请改用内置内核或独立的内核文件。",
            )
            .with_detail(String::from_utf8_lossy(&out.stderr).chars().take(300).collect::<String>()));
        }
        if let Ok(mut seen) = CHECKED.lock() {
            seen.push(digest);
        }
        Ok(())
    }

    /// The authorization dialog can stay open for minutes while the staged
    /// files sit in user-writable storage. Whatever was there before the
    /// prompt is what root may start, for ordinary and service launches alike.
    fn start_command(
        staged: (&Path, &str),
        singbox_bin: &Path,
        config_path: &Path,
        dest: &Path,
        root: &Path,
        pins: Option<(&str, &str)>,
    ) -> RouteResult<String> {
        let quote = |path: &Path| shell_single_quote(&path.to_string_lossy());
        let (binary, config) = match pins {
            Some((binary, config)) => (binary.to_owned(), config.to_owned()),
            None => (Self::file_digest(singbox_bin)?, Self::file_digest(config_path)?),
        };
        let script = Self::start_script(
            (&quote(staged.0), staged.1),
            (&quote(singbox_bin), &binary),
            (&quote(config_path), &config),
            &quote(dest),
            root,
        );
        if pins.is_none() {
            return Ok(script);
        }
        let checks = Self::service_checks(&[
            staged,
            (singbox_bin, &binary),
            (config_path, &config),
        ]);
        // Share the PF helper lock across the final check and kickstart.
        // A concurrent arm or a newly appeared daemon forbids replacement.
        let guarded = format!(
            "set -eu; [ ! -e /private/var/run/com.claycosmos.nodalroute.pf ] || exit 1; \
             if /bin/launchctl print system/{TUN_LABEL} >/dev/null 2>&1; then exit 1; fi; \
             {checks} {script}"
        );
        Ok(format!(
            "/usr/bin/lockf -k -t 5 /private/var/run/com.claycosmos.nodalroute.pf.lock /bin/sh -c {}",
            shell_single_quote(&guarded)
        ))
    }

    fn digest_matches(file_q: &str, expected: &str) -> String {
        format!(
            r#"[ "$(/usr/bin/openssl dgst -sha256 < {file_q} | /usr/bin/awk '{{print $NF}}')" = {} ]"#,
            shell_single_quote(expected)
        )
    }

    fn wait_until_stopped() {
        for _ in 0..30 {
            if Self::query_launchd_pid().is_none() && Self::active_utuns().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    pub fn start_checked(
        &self,
        singbox_bin: &Path,
        config_path: &Path,
        work_dir: &Path,
        pins: Option<(&str, &str)>,
    ) -> RouteResult<TunState> {
        Self::check_relocatable(singbox_bin)?;
        let (staged, plist_digest) = Self::stage_plist_in_private_dir(
            singbox_bin,
            config_path,
            work_dir,
            Path::new(TUN_ROOT),
            FailureStage::TunStart,
        )?;
        let script = Self::start_command(
            (&staged, &plist_digest),
            singbox_bin,
            config_path,
            Path::new(TUN_PLIST_PATH),
            Path::new(TUN_ROOT),
            pins,
        );
        let script = match script {
            Ok(script) => script,
            Err(err) => {
                let _ = std::fs::remove_file(&staged);
                return Err(err);
            }
        };
        let res = Self::run_privileged_shell(&script, FailureStage::TunStart);
        let _ = std::fs::remove_file(&staged);
        let pid = Self::kickstart_pid(&res?)?;
        // A successful kickstart only means a process was spawned. Wait up to 8s
        // for both the right device and the same live service before publishing.
        for _ in 0..80 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if let Some(interface_name) = Self::active_utuns().into_iter().next()
                && Self::query_launchd_pid() == Some(pid)
            {
                return Ok(TunState::Active {
                    interface_name,
                    stack: "mixed".to_string(),
                    provider: "launchd-singbox-tun".to_string(),
                    pid: Some(pid),
                    mixed_port: None,
                    profile_id: None,
                });
            }
        }
        // Do not trigger a second administrator prompt here; surface residual state cleanly.
        if Self::query_launchd_pid() == Some(pid) {
            return Ok(TunState::ResidualDetected {
                detail: format!(
                    "TUN 服务 (PID {pid}) 已启动但未在 8 秒内创建虚拟网卡，请检查冲突后执行清理。"
                ),
            });
        }
        Err(RouteError::new(
            FailureStage::TunStart,
            "TUN 未能创建可用的虚拟网卡，请检查网卡名称和地址冲突。",
        ))
    }

}

#[cfg(unix)]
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

    fn start(
        &self,
        singbox_bin: &Path,
        config_path: &Path,
        work_dir: &Path,
    ) -> RouteResult<TunState> {
        self.start_checked(singbox_bin, config_path, work_dir, None)
    }

    fn stop(&self) -> RouteResult<()> {
        let script = format!(
            "if /bin/launchctl print system/{TUN_LABEL} >/dev/null 2>&1; then /bin/launchctl bootout system/{TUN_LABEL}; fi && {}",
            Self::forget_config()
        );
        Self::run_privileged_shell(&script, FailureStage::TunStop)?;
        Self::wait_until_stopped();
        Ok(())
    }

    fn uninstall(&self) -> RouteResult<()> {
        let dest_q = shell_single_quote(TUN_PLIST_PATH);
        let legacy_q = shell_single_quote(LEGACY_TUN_PLIST_PATH);
        let script = format!(
            "launchctl bootout system {dest_q} 2>/dev/null || true; rm -f {dest_q}; launchctl bootout system {legacy_q} 2>/dev/null || true; rm -f {legacy_q}; \
            rm -f {root}/sing-box {root}/sing-box.new {root}/config.json {root}/config.json.new; rmdir {root} 2>/dev/null || true",
            root = shell_single_quote(TUN_ROOT)
        );
        Self::run_privileged_shell(&script, FailureStage::TunUninstall).map(|_| ())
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

#[cfg(all(unix, test))]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_the_running_system_job_and_the_managed_tun_address() {
        let running = "system/test = {\n\tstate = running\n\tpid = 68473\n\t\tpid = 456\n}";
        assert_eq!(LaunchdTunProvider::running_pid(running), Some(68473));
        assert_eq!(
            LaunchdTunProvider::running_pid(&running.replace("running", "exited")),
            None
        );
        assert_eq!(
            LaunchdTunProvider::running_pid("\tstate = running\n\t\tpid = 456"),
            None
        );
        let ifaces = "utun3: flags=8051\n\tinet 172.19.5.1\nutun4: flags=8050<POINTOPOINT>\n\tinet 172.19.0.1\nutun77: flags=8051<UP,POINTOPOINT,RUNNING>\n\tinet 172.19.0.1 --> 172.19.0.1 netmask 0xfffffffc\n";
        assert_eq!(LaunchdTunProvider::utuns_from_ifconfig(ifaces), ["utun77"]);
    }

    #[test]
    fn delayed_stop_refuses_replaced_or_inactive_daemon() {
        let script = LaunchdTunProvider::owned_stop_script(42)
            .replace(
                &format!("/bin/launchctl print system/{TUN_LABEL}"),
                "printf '%s' \"$STATE\"",
            )
            .replace("/bin/launchctl bootout", "echo stopped")
            // Never touch the real root-owned config. On a machine with the TUN
            // installed the `rm` fails for a normal user and masks the result.
            .replace(&LaunchdTunProvider::forget_config(), "true");
        for (state, expected) in [
            ("\tstate = running\n\tpid = 42", true),
            ("\tstate = running\n\tpid = 420\n\t\tpid = 42", false),
            ("\tstate = exited\n\tpid = 42", false),
            ("", false),
        ] {
            let output = Command::new("/bin/sh")
                .args(["-c", &script])
                .env("STATE", state)
                .output()
                .unwrap();
            assert_eq!(output.status.success(), expected);
            assert_eq!(output.stdout.starts_with(b"stopped "), expected);
        }
    }

    #[test]
    fn service_preflight_rejects_file_drift_and_symlinks_without_launching() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("nr-check-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("test ' input");
        let expected = format!("{:x}", Sha256::digest(b"accepted"));
        let checks = LaunchdTunProvider::service_checks(&[(&path, &expected)]);
        let check = || Command::new("/bin/sh").args(["-c", &checks]).status().unwrap().success();
        std::fs::write(&path, b"accepted").unwrap();
        assert!(check());
        std::fs::write(&path, b"changed").unwrap();
        assert!(!check());
        std::fs::remove_file(&path).unwrap();
        assert!(!check());
        let other = dir.join("other");
        std::fs::write(&other, b"accepted").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(!check());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(other).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn only_prompt_cancellation_implies_the_script_never_ran() {
        let error =
            |text: &str| LaunchdTunProvider::privileged_error(FailureStage::TunStart, text.into());
        for message in ["执行错误：用户已取消。 (-128)", "User canceled"] {
            assert_eq!(
                error(message).code.as_deref(),
                Some("authorization_cancelled")
            );
        }
        for message in ["launchctl failed (-1280)", "user canceled transfer (1)"] {
            assert!(error(message).code.is_none());
        }
    }

    #[test]
    fn failed_install_cannot_continue_to_bootstrap() {
        // Replace both system commands. No administrator or launchd interaction.
        let simulated = LaunchdTunProvider::start_script(
            ("staged", "digest"),
            ("core", "digest"),
            ("config", "digest"),
            "destination",
            Path::new("/nonexistent/nodalroute"),
        )
            .replace("/usr/bin/install", "false")
            .replace("/bin/launchctl", "echo");
        let output = Command::new("/bin/sh")
            .args(["-c", &simulated])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }

    // Run the real script against temporary files. launchctl is replaced and
    // the root ownership flags dropped, so nothing outside the directory changes.
    #[test]
    fn only_verified_root_copies_are_ever_started() {
        let dir = std::env::temp_dir().join(format!("nr-tun-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let [bin, config, dest, root] =
            ["core's", "config.json", "installed.plist", "root"].map(|n| dir.join(n));
        let write = |path: &Path, text: &str| std::fs::write(path, text).unwrap();
        let read = |path: &Path| std::fs::read_to_string(path).unwrap();
        // The second clean run replaces a changed configuration and keeps the core.
        for (swapped, text) in
            [(None, "{}"), (None, "{\"a\":1}"), (Some("plist"), "{}"), (Some("bin"), "{}"), (Some("config"), "{}")]
        {
            write(&bin, if swapped == Some("bin") { "newer" } else { "binary" });
            write(&config, text);
            let _ = std::fs::remove_file(&dest);
            let (staged, digest) = LaunchdTunProvider::stage_plist_in_private_dir(
                &bin, &config, &dir, &root, FailureStage::TunStart,
            )
            .unwrap();
            let plist = read(&staged);
            assert!(plist.contains(&*root.join("sing-box").to_string_lossy()));
            assert!(plist.contains(&*root.join("config.json").to_string_lossy()));
            assert!(!plist.contains("core&apos;s"));
            let script = LaunchdTunProvider::start_command(
                (&staged, &digest), &bin, &config, &dest, &root, None,
            )
            .unwrap()
            .replace("-o root -g wheel ", "")
            .replace("/bin/launchctl", "echo");
            match swapped {
                Some("plist") => write(&staged, "other"),
                Some("bin") => write(&bin, "other"),
                Some("config") => write(&config, "other"),
                _ => {}
            }
            let out = Command::new("/bin/sh").args(["-c", &script]).output().unwrap();
            let started = String::from_utf8_lossy(&out.stdout).contains("kickstart");
            let clean = swapped.is_none();
            assert_eq!((out.status.success(), started, dest.exists()), (clean, clean, clean), "{swapped:?}");
            // A rejected start leaves the previous verified files alone.
            assert_eq!(read(&root.join("sing-box")), "binary");
            assert_eq!(read(&root.join("config.json")), if clean { text } else { "{\"a\":1}" });
            assert!(!root.join("sing-box.new").exists() && !root.join("config.json.new").exists());
            std::fs::remove_file(staged).unwrap();
        }
        // Once the old service is gone, a failed start leaves no credentials.
        let sums = [&bin, &config].map(|p| LaunchdTunProvider::file_digest(p).unwrap());
        let quote = |p: &Path| shell_single_quote(&p.to_string_lossy());
        let script = LaunchdTunProvider::start_script(
            (&quote(&bin), &sums[0]), (&quote(&bin), &sums[0]), (&quote(&config), &sums[1]),
            &quote(&dest), &root,
        )
        .replace("-o root -g wheel ", "")
        .replace("/bin/launchctl bootstrap", "false")
        .replace("/bin/launchctl", "echo");
        assert!(!Command::new("/bin/sh").args(["-c", &script]).output().unwrap().status.success());
        assert!(!root.join("config.json").exists() && root.join("sing-box").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_kernel_that_needs_its_own_directory_is_refused_before_the_prompt() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("nr-dep-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("libdep"), "").unwrap();
        let kernel = |name: &str, body: &str| {
            let path = dir.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let bound = kernel("bound", r#"[ -f "$(dirname "$0")/libdep" ]"#);
        assert!(Command::new(&bound).status().unwrap().success());
        assert!(LaunchdTunProvider::check_relocatable(&bound).is_err());
        LaunchdTunProvider::check_relocatable(&kernel("alone", "exit 0")).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn never_reports_active_without_a_valid_launchd_pid() {
        assert_eq!(LaunchdTunProvider::kickstart_pid(" 1234\n").unwrap(), 1234);
        for output in ["", "0", "1", "-12", "4294967295", "failure 123"] {
            assert!(LaunchdTunProvider::kickstart_pid(output).is_err());
        }
    }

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

    #[test]
    fn interface_filter_matches_the_former_ifconfig_rules() {
        let tun = "172.19.0.1".parse().unwrap();
        let up = libc::IFF_UP as u32;
        assert!(is_active_tun("utun77", up | 0x10, tun));
        assert!(!is_active_tun("utun4", 0x10, tun));
        assert!(!is_active_tun("utun3", up, "172.19.5.1".parse().unwrap()));
        assert!(!is_active_tun("en0", up, tun));
    }

    // Differential check against the shipped parser on the live host.
    #[cfg(target_os = "macos")]
    #[test]
    fn getifaddrs_agrees_with_ifconfig() {
        let out = Command::new("/sbin/ifconfig").output().unwrap();
        let oracle = LaunchdTunProvider::utuns_from_ifconfig(&String::from_utf8_lossy(&out.stdout));
        assert_eq!(LaunchdTunProvider::active_utuns(), oracle);
    }
}
