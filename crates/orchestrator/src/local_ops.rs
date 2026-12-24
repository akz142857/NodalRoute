use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use core_model::{
    AppRouteAction, AppRouteRule, DnsCompareReport, FailureStage, FirewallStatus, KernelState,
    LanRadarReport, LocalNetworkSnapshot, NetworkCommandResult, NetworkInitPreset,
    NetworkToolchainReport, RouteError, RouteResult, RuntimeSnapshot, SocketsSnapshot,
    StealthAuditReport, TailscalePingResult, TailscaleStatusReport, TlsInspectReport,
    TracerouteReport, TunState,
};

use crate::{LOCAL_CACHE_TTL, LocalOverviewBundle, Orchestrator, vault};

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    dev: u64,
}

impl FileStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(unix)]
            dev: meta.dev(),
        }
    }

    fn of(path: &std::path::Path) -> std::io::Result<Self> {
        Ok(Self::from_metadata(&std::fs::metadata(path)?))
    }
}

/// Caches compiled `RuntimeProtectedDns` per runtime config file identity so periodic
/// link checks and DNS comparisons avoid re-reading and parsing multi-MB sing-box configs.
#[derive(Default)]
pub(crate) struct RuntimeDnsCache {
    entries: Mutex<HashMap<PathBuf, (FileStamp, Arc<singbox_compiler::RuntimeProtectedDns>)>>,
}

impl RuntimeDnsCache {
    fn get_if_unchanged(
        &self,
        path: &std::path::Path,
        stamp: FileStamp,
    ) -> Option<Arc<singbox_compiler::RuntimeProtectedDns>> {
        self.entries
            .lock()
            .ok()?
            .get(path)
            .filter(|(cached, _)| *cached == stamp)
            .map(|(_, dns)| dns.clone())
    }

    fn insert(
        &self,
        path: PathBuf,
        stamp: FileStamp,
        dns: Arc<singbox_compiler::RuntimeProtectedDns>,
    ) {
        if let Ok(mut map) = self.entries.lock() {
            if map.len() >= 8 && !map.contains_key(&path) {
                map.clear();
            }
            map.insert(path, (stamp, dns));
        }
    }
}

const LAUNCH_AGENT_LABEL: &str = "com.claycosmos.nodalroute";

#[cfg(unix)]
fn launch_agent_plist_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| {
        h.join("Library")
            .join("LaunchAgents")
            .join(format!("{LAUNCH_AGENT_LABEL}.plist"))
    })
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn render_launch_agent_plist(exe_path: &str) -> String {
    let escaped = xml_escape(exe_path);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCH_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#
    )
}

/// An entry left by a copy that was moved or deleted starts nothing.
#[cfg(any(unix, test))]
fn login_item_enabled(path: &std::path::Path) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let program = format!("<string>{}</string>", xml_escape(&exe.to_string_lossy()));
    std::fs::read_to_string(path).is_ok_and(|plist| plist.contains(&program))
}

#[cfg(any(unix, test))]
fn write_login_item(path: &std::path::Path, enabled: bool) -> RouteResult<bool> {
    if enabled {
        let exe = std::env::current_exe().map_err(|e| {
            RouteError::new(
                FailureStage::StorageIo,
                "Failed resolving current executable",
            )
            .with_detail(e.to_string())
        })?;
        let plist = render_launch_agent_plist(&exe.to_string_lossy());
        vault::write_bytes_atomic(path, plist.as_bytes())?;
        Ok(true)
    } else {
        if path.exists() {
            std::fs::remove_file(path).map_err(|e| {
                RouteError::new(FailureStage::StorageIo, "Failed removing LaunchAgent plist")
                    .with_detail(e.to_string())
            })?;
        }
        Ok(false)
    }
}

/// The kernel compares names including case, so `Claude` (the desktop app) and
/// `claude` (the command line tool) each need their own rule.
fn route_ai_apps_through_proxy(s: &mut core_model::AppSettings, note: &str) {
    for name in [
        "Claude",
        "claude",
        "ChatGPT",
        "codex",
        "Cursor",
        "Antigravity",
        "Antigravity Helper",
        "agy",
        "gemini",
    ] {
        if let Some(rule) = s.app_route_rules.iter_mut().find(|r| r.process_name == name) {
            rule.enabled = true;
            rule.action = AppRouteAction::Proxy;
        } else {
            s.app_route_rules.push(AppRouteRule {
                id: format!("app-{}", uuid::Uuid::new_v4()),
                enabled: true,
                process_name: name.into(),
                action: AppRouteAction::Proxy,
                note: Some(note.into()),
            });
        }
    }
}

fn enable_tailscale_compatibility(s: &mut core_model::AppSettings) {
    s.tailscale.enabled = true;
    s.tailscale.bypass_cgnat = true;
    s.tailscale.route_magic_dns = true;
    // TUN exclusions and MagicDNS priority are generated at compile time.
    // Never add inferred peer subnets to durable user lists.
    for name in ["100.64.0.0/10", "*.ts.net", "fd7a:115c:a1e0::/48"] {
        if name.contains(':') && !s.enable_ipv6 {
            continue;
        }
        if !s
            .system_proxy_bypass
            .iter()
            .any(|b| b.trim().eq_ignore_ascii_case(name))
        {
            s.system_proxy_bypass.push(name.to_owned());
        }
    }
}

impl Orchestrator {
    // Reject stale results before publishing or returning them to the caller.
    async fn current_local_cache(
        &self,
        generation: u64,
    ) -> RouteResult<tokio::sync::RwLockWriteGuard<'_, crate::OrchestratorData>> {
        let guard = self.data.write().await;
        if guard.local_cache.generation != generation {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                "网络状态已变化，请刷新后重试。",
            ));
        }
        Ok(guard)
    }

    /// True only for the launch that created this vault (no settings, no profiles).
    pub fn is_first_run(&self) -> bool {
        self.first_run
    }

    #[cfg(windows)]
    pub fn get_launch_at_login(&self) -> bool {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")
            .and_then(|key| key.get_value::<String, _>("NodalRoute"))
            .is_ok_and(|command| std::env::current_exe().is_ok_and(|exe| command == format!("\"{}\"", exe.display())))
    }

    #[cfg(windows)]
    pub fn set_launch_at_login(&self, enabled: bool) -> RouteResult<bool> {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        let update = || -> std::io::Result<()> {
            let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
                .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")?;
            if enabled {
                key.set_value("NodalRoute", &format!("\"{}\"", std::env::current_exe()?.display()))?;
            } else if self.get_launch_at_login() {
                key.delete_value("NodalRoute")?;
            }
            Ok(())
        };
        update().map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))?;
        Ok(self.get_launch_at_login())
    }

    #[cfg(unix)]
    /// Returns whether user-level macOS login auto-start (`~/Library/LaunchAgents`) is enabled.
    pub fn get_launch_at_login(&self) -> bool {
        launch_agent_plist_path().is_some_and(|p| login_item_enabled(&p))
    }

    #[cfg(unix)]
    /// Enables or disables macOS user-level login auto-start without requiring administrator privileges.
    pub fn set_launch_at_login(&self, enabled: bool) -> RouteResult<bool> {
        let path = launch_agent_plist_path().ok_or_else(|| {
            RouteError::new(
                FailureStage::StorageIo,
                "Unable to resolve macOS ~/Library/LaunchAgents directory",
            )
        })?;
        write_login_item(&path, enabled)
    }

    /// Single-pass startup bundle: inspects local_net, sockets, and tailscale ONCE concurrently
    /// (zero redundant subprocesses), derives stealth audit from those snapshots, and primes
    /// the 5-second TTL cache so switching to `LocalNetworkPage` is instant (<1ms).
    pub async fn get_local_overview_bundle(&self) -> RouteResult<LocalOverviewBundle> {
        let (settings, snap, baseline, generation) = {
            let guard = self.data.read().await;
            (
                guard.state.settings.clone(),
                guard.snapshot.clone(),
                guard.paths.root.join("gateway_baselines.json"),
                guard.local_cache.generation,
            )
        };

        let (local_res, sock_res, mut tailscale) = tokio::join!(
            tokio::task::spawn_blocking(move || {
                local_net::interfaces::inspect_local_network(Some(&baseline))
            }),
            tokio::task::spawn_blocking(local_net::sockets::inspect_local_sockets),
            local_net::tailscale::inspect_tailscale(&settings, &snap),
        );

        let local_net =
            local_res.map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;
        let sockets =
            sock_res.map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;

        if tailscale.running {
            let services = self.list_network_services().await.ok();
            local_net::tailscale::assess_network(
                &mut tailscale,
                Some(&local_net),
                services.as_deref(),
                &settings,
            );
        }
        let local_c = local_net.clone();
        let sock_c = sockets.clone();
        let ts_c = tailscale.clone();
        let stealth = tokio::task::spawn_blocking(move || {
            local_net::stealth::audit_local_stealth(&settings, &local_c, &sock_c, &ts_c)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;

        let now = std::time::Instant::now();
        {
            let mut guard = self.current_local_cache(generation).await?;
            guard.local_cache.local_net = Some((now, local_net.clone()));
            guard.local_cache.sockets = Some((now, sockets));
            guard.local_cache.tailscale = Some((now, tailscale.clone()));
            guard.local_cache.stealth = Some((now, stealth.clone()));
        }

        Ok(LocalOverviewBundle {
            local_net,
            tailscale,
            stealth,
        })
    }

    pub async fn inspect_local_network(&self, force: bool) -> RouteResult<LocalNetworkSnapshot> {
        if !force {
            let guard = self.data.read().await;
            if let Some((ts, ref cached)) = guard.local_cache.local_net
                && ts.elapsed() < LOCAL_CACHE_TTL
            {
                return Ok(cached.clone());
            }
        }
        let (baseline, generation) = {
            let guard = self.data.read().await;
            (
                guard.paths.root.join("gateway_baselines.json"),
                guard.local_cache.generation,
            )
        };
        let snap = tokio::task::spawn_blocking(move || {
            local_net::interfaces::inspect_local_network(Some(&baseline))
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;
        self.current_local_cache(generation)
            .await?
            .local_cache
            .local_net = Some((std::time::Instant::now(), snap.clone()));
        Ok(snap)
    }

    pub async fn inspect_local_sockets(&self, force: bool) -> RouteResult<SocketsSnapshot> {
        if !force {
            let guard = self.data.read().await;
            if let Some((ts, ref cached)) = guard.local_cache.sockets
                && ts.elapsed() < LOCAL_CACHE_TTL
            {
                return Ok(cached.clone());
            }
        }
        let generation = self.data.read().await.local_cache.generation;
        let snap = tokio::task::spawn_blocking(local_net::sockets::inspect_local_sockets)
            .await
            .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;
        self.current_local_cache(generation)
            .await?
            .local_cache
            .sockets = Some((std::time::Instant::now(), snap.clone()));
        Ok(snap)
    }

    pub async fn kill_local_process(&self, pid: u32, name: &str) -> RouteResult<()> {
        // Keep managed process transitions serialized through PID validation and SIGTERM.
        let _op = self.op_lock.lock().await;
        let protected: Vec<u32> = {
            let guard = self.data.read().await;
            let mut pids = Vec::new();
            if let KernelState::Running { pid: kpid, .. } = guard.snapshot.kernel
                && kpid > 0
            {
                pids.push(kpid);
            }
            if let TunState::Active {
                pid: Some(tpid), ..
            } = guard.snapshot.tun
                && tpid > 0
            {
                pids.push(tpid);
            }
            pids
        };
        local_net::sockets::kill_local_process(pid, name, &protected)?;
        self.data.write().await.local_cache.invalidate();
        Ok(())
    }

    pub async fn scan_lan_devices(&self) -> RouteResult<LanRadarReport> {
        let known_path = self
            .data
            .read()
            .await
            .paths
            .root
            .join("known_lan_devices.json");
        Ok(local_net::lan_radar::scan_lan_devices(Some(&known_path)).await)
    }

    pub async fn inspect_tailscale(&self, force: bool) -> RouteResult<TailscaleStatusReport> {
        if !force {
            let guard = self.data.read().await;
            if let Some((ts, ref cached)) = guard.local_cache.tailscale
                && ts.elapsed() < LOCAL_CACHE_TTL
            {
                return Ok(cached.clone());
            }
        }
        Ok(self.fresh_tailscale().await?.0)
    }

    async fn probe_tailscale(
        &self,
    ) -> (
        TailscaleStatusReport,
        Option<crate::tailscale_egress::Egress>,
        u64,
    ) {
        let (settings, snap, generation) = {
            let guard = self.data.read().await;
            (
                guard.state.settings.clone(),
                guard.snapshot.clone(),
                guard.local_cache.generation,
            )
        };
        let mut egress = None;
        let mut report = local_net::tailscale::inspect_tailscale(&settings, &snap).await;
        if report.running {
            let (network, services) = tokio::join!(
                tokio::task::spawn_blocking(|| local_net::interfaces::inspect_local_network(None)),
                self.list_network_services()
            );
            let network = network.ok();
            local_net::tailscale::assess_network(
                &mut report,
                network.as_ref(),
                services.ok().as_deref(),
                &settings,
            );
            #[cfg(target_os = "macos")]
            if let Some(net) = network {
                egress =
                    crate::tailscale_egress::Egress::discover(&settings, &report, &net.interfaces);
            }
        }
        (report, egress, generation)
    }

    pub(super) async fn fresh_tailscale(
        &self,
    ) -> RouteResult<(TailscaleStatusReport, Option<crate::tailscale_egress::Egress>)> {
        let (report, egress, generation) = self.probe_tailscale().await;
        self.current_local_cache(generation)
            .await?
            .local_cache
            .tailscale = Some((std::time::Instant::now(), report.clone()));
        Ok((report, egress))
    }

    pub(super) async fn probe_tailscale_egress(&self) -> Option<crate::tailscale_egress::Egress> {
        let (report, egress, generation) = self.probe_tailscale().await;
        if let Ok(mut guard) = self.current_local_cache(generation).await {
            guard.local_cache.tailscale = Some((std::time::Instant::now(), report));
        }
        egress
    }

    pub async fn tailscale_ping_peer(&self, target: String) -> RouteResult<TailscalePingResult> {
        let generation = self.data.read().await.local_cache.generation;
        let result = local_net::tailscale::tailscale_ping_peer(&target).await?;
        drop(self.current_local_cache(generation).await?);
        Ok(result)
    }

    pub async fn tailscale_set_exit_node(
        &self,
        exit_node: Option<String>,
    ) -> RouteResult<TailscaleStatusReport> {
        let _op = self.op_lock.lock().await;
        if exit_node.as_deref().is_some_and(|n| !n.trim().is_empty())
            && !matches!(self.snapshot_rx.borrow().tun, TunState::Disabled)
        {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                "请先关闭 TUN，再选择 Tailscale 出口节点。",
            ));
        }
        local_net::tailscale::tailscale_set_exit_node(exit_node.as_deref()).await?;
        {
            let mut guard = self.data.write().await;
            self.invalidate_eval_network(&mut guard);
        }
        self.eval_trigger.notify_one();
        self.inspect_tailscale(true).await
    }

    pub async fn tailscale_set_connected(
        &self,
        connect: bool,
    ) -> RouteResult<TailscaleStatusReport> {
        let _op = self.op_lock.lock().await;
        if connect && !matches!(self.snapshot_rx.borrow().tun, TunState::Disabled) {
            let report = self.inspect_tailscale(true).await?;
            if !report.running || report.active_exit_node_id.is_some() || report.error.is_some() {
                return Err(RouteError::new(
                    FailureStage::NetProbe,
                    "请先关闭 TUN，再检查 Tailscale 出口节点。",
                ));
            }
        }
        local_net::tailscale::tailscale_set_connected(connect).await?;
        {
            let mut guard = self.data.write().await;
            self.invalidate_eval_network(&mut guard);
        }
        self.inspect_tailscale(true).await
    }

    /// Configures Tailscale coexistence (100.64.0.0/10 bypass, MagicDNS routing,
    /// TUN exclusions, and live macOS system proxy bypass sync) and hot-reloads the running kernel.
    pub async fn apply_tailscale_coexistence(
        &self,
        magic_dns_suffix: Option<String>,
    ) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        if !matches!(self.snapshot_rx.borrow().tun, TunState::Disabled) {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                "请先关闭 TUN，再应用 Tailscale 兼容设置。",
            ));
        }
        let report = self.inspect_tailscale(true).await?;
        if !report.running
            || !report.addresses_checked
            || report.address_conflict
            || report.magic_dns_suffix != magic_dns_suffix
        {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                "组网状态已改变或网段重叠，未修改绕过设置。请刷新后重试。",
            ));
        }
        let suffix = magic_dns_suffix
            .as_deref()
            .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        if let Some(suffix) = &suffix
            && (!suffix.contains('.')
                || !matches!(url::Host::parse(suffix), Ok(url::Host::Domain(_))))
        {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "未识别的 MagicDNS 后缀。",
            ));
        }
        let reload_pid = self.data.write().await.edit_settings(|s| {
            enable_tailscale_compatibility(s);
            if let Some(suffix) = suffix {
                s.tailscale.magic_dns_suffix = Some(suffix);
            }
        })?;
        // Immediately sync updated bypass domains (`*.ts.net`, `100.64.0.0/10`) to live macOS proxy
        self.reconcile_active_system_proxy_bypass().await?;
        if let Some(pid) = reload_pid {
            return self.start_profile_locked(&pid).await;
        }
        Ok(self.get_snapshot().await)
    }

    pub async fn audit_local_stealth(&self, force: bool) -> RouteResult<StealthAuditReport> {
        if !force {
            let guard = self.data.read().await;
            if let Some((ts, ref cached)) = guard.local_cache.stealth
                && ts.elapsed() < LOCAL_CACHE_TTL
            {
                return Ok(cached.clone());
            }
        }
        Ok(self.get_local_overview_bundle().await?.stealth)
    }

    pub async fn set_macos_stealth_firewall(
        &self,
        enable_firewall: bool,
        enable_stealth: bool,
    ) -> RouteResult<FirewallStatus> {
        let status = tokio::task::spawn_blocking(move || {
            local_net::stealth::set_macos_stealth_firewall(enable_firewall, enable_stealth)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyWrite, e.to_string()))??;
        self.data.write().await.local_cache.invalidate();
        Ok(status)
    }

    /// Public Wi-Fi one-click hardening preset: disables LAN proxy sharing & IPv6 leak,
    /// enables Managed DoH DNS, blocks UDP/443 QUIC + ads/telemetry, enables TFO, and hot-reloads kernel.
    pub async fn apply_public_wifi_shield(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let reload_pid = self.data.write().await.edit_settings(|s| {
            s.allow_lan = false;
            s.enable_ipv6 = false;
            s.dns_override.enabled = true;
            s.block_quic = true;
            s.tcp_fast_open = true;
            s.block_ads_telemetry = true;
        })?;
        if let Some(pid) = reload_pid {
            return self.start_profile_locked(&pid).await;
        }
        Ok(self.get_snapshot().await)
    }

    /// Enables or disables zero-latency native Ad & Telemetry domain blocking and hot-reloads kernel.
    pub async fn set_ads_telemetry_shield(&self, enabled: bool) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let reload_pid = self.data.write().await.edit_settings(|s| {
            s.block_ads_telemetry = enabled;
        })?;
        if let Some(pid) = reload_pid {
            return self.start_profile_locked(&pid).await;
        }
        Ok(self.get_snapshot().await)
    }

    /// One-click preset: routes core AI desktop apps & CLIs (Claude, ChatGPT, Codex, Gemini,
    /// Antigravity, Cursor) explicitly through the active VPN proxy group and hot-reloads kernel.
    pub async fn apply_ai_apps_proxy_preset(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let reload_pid = self.data.write().await.edit_settings(|s| {
            s.ai_core_stability = true;
            route_ai_apps_through_proxy(s, "核心 AI 客户端预设");
        })?;
        if let Some(pid) = reload_pid {
            return self.start_profile_locked(&pid).await;
        }
        Ok(self.get_snapshot().await)
    }

    pub async fn upsert_app_route_rule(
        &self,
        process_name: String,
        action: AppRouteAction,
        note: Option<String>,
    ) -> RouteResult<RuntimeSnapshot> {
        let clean = process_name.trim().to_string();
        if clean.is_empty() {
            return Err(RouteError::new(
                FailureStage::CompileOverride,
                "进程名不能为空",
            ));
        }
        let _op = self.op_lock.lock().await;
        let reload_pid = self.data.write().await.edit_settings(|s| {
            let rules = &mut s.app_route_rules;
            if let Some(existing) = rules
                .iter_mut()
                .find(|r| r.process_name == clean)
            {
                existing.enabled = true;
                existing.action = action;
                existing.note = note;
            } else {
                rules.push(AppRouteRule {
                    id: format!("app-{}", uuid::Uuid::new_v4()),
                    enabled: true,
                    process_name: clean,
                    action,
                    note,
                });
            }
        })?;
        if let Some(pid) = reload_pid {
            return self.start_profile_locked(&pid).await;
        }
        Ok(self.get_snapshot().await)
    }

    pub async fn delete_app_route_rule(&self, rule_id: String) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let reload_pid = self.data.write().await.edit_settings(|s| {
            s.app_route_rules.retain(|r| r.id != rule_id);
        })?;
        if let Some(pid) = reload_pid {
            return self.start_profile_locked(&pid).await;
        }
        Ok(self.get_snapshot().await)
    }

    pub async fn run_traceroute(&self, target: String) -> RouteResult<TracerouteReport> {
        local_net::toolbox::run_traceroute(&target).await
    }

    pub async fn inspect_tls_cert(
        &self,
        host: String,
        port: Option<u16>,
    ) -> RouteResult<TlsInspectReport> {
        local_net::toolbox::inspect_tls_cert(&host, port.unwrap_or(443)).await
    }

    pub(super) async fn public_probe_hosts<const N: usize>(
        &self,
        hosts: [Option<&str>; N],
    ) -> Result<(u64, Option<u16>, [bool; N]), ()> {
        let _op = self.op_lock.try_lock().map_err(|_| ())?;
        let (epoch, port, files, mut allowed) = {
            let g = self.data.read().await;
            let mut allowed = [false; N];
            let mut any_allowed = false;
            for (slot, host) in allowed.iter_mut().zip(hosts) {
                if let Some(host) = host
                    && !singbox_compiler::is_protected_dns_name(&g.state.settings, host)
                {
                    *slot = true;
                    any_allowed = true;
                }
            }
            if !any_allowed {
                return Ok((g.eval_route, self.active_mixed_port_nonblocking(), allowed));
            }
            let mut files = Vec::new();
            if let Some(kernel) = &g.active_kernel {
                files.push(kernel.config_path.clone());
            }
            match &g.snapshot.tun {
                TunState::Active { profile_id, .. } => {
                    let id = profile_id
                        .as_deref()
                        .or(g.state.active_profile_id.as_deref())
                        .ok_or(())?;
                    g.paths.validate_profile(id).map_err(|_| ())?;
                    files.push(g.paths.run_dir.join(format!("{id}.tun.json")));
                }
                TunState::Installing | TunState::ResidualDetected { .. } => return Err(()),
                _ => {}
            }
            (
                g.eval_route,
                self.active_mixed_port_nonblocking(),
                files,
                allowed,
            )
        };
        if !files.is_empty() {
            let mut misses = Vec::new();
            for path in files {
                let stamp = FileStamp::of(&path).map_err(|_| ())?;
                if let Some(dns) = self.runtime_dns_cache.get_if_unchanged(&path, stamp) {
                    for (slot, host) in allowed.iter_mut().zip(hosts) {
                        if *slot && host.is_some_and(|h| dns.is_protected(h)) {
                            *slot = false;
                        }
                    }
                } else {
                    misses.push((path, stamp));
                }
            }
            if !misses.is_empty() && allowed.iter().any(|&ok| ok) {
                let names: [Option<String>; N] =
                    std::array::from_fn(|i| allowed[i].then(|| hosts[i].unwrap().to_owned()));
                let cache = self.runtime_dns_cache.clone();
                let blocked: [bool; N] = tokio::task::spawn_blocking(move || {
                    let mut blocked = [false; N];
                    for (path, _) in misses {
                        let mut file = std::fs::File::open(&path).map_err(|_| ())?;
                        let before = FileStamp::from_metadata(&file.metadata().map_err(|_| ())?);
                        let mut bytes = Vec::with_capacity(before.len as usize);
                        std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|_| ())?;
                        let after = FileStamp::from_metadata(&file.metadata().map_err(|_| ())?);
                        let dns = Arc::new(
                            singbox_compiler::RuntimeProtectedDns::from_bytes(&bytes)
                                .ok_or(())?,
                        );
                        for (flag, name) in blocked.iter_mut().zip(&names) {
                            if !*flag && name.as_deref().is_some_and(|h| dns.is_protected(h)) {
                                *flag = true;
                            }
                        }
                        if before == after {
                            cache.insert(path, before, dns);
                        }
                    }
                    Ok::<_, ()>(blocked)
                })
                .await
                .map_err(|_| ())??;
                for (slot, deny) in allowed.iter_mut().zip(blocked) {
                    if deny {
                        *slot = false;
                    }
                }
            }
        }
        if self.data.read().await.eval_route != epoch {
            return Err(());
        }
        Ok((epoch, port, allowed))
    }

    pub(super) async fn public_probe_context(&self, host: &str) -> RouteResult<(u64, Option<u16>)> {
        let denied = || {
            RouteError::new(
                FailureStage::NetProbe,
                "内网域名不会发送到公共 DNS 对照服务。",
            )
        };
        let changed = || {
            RouteError::new(
                FailureStage::NetProbe,
                "Network changed during comparison. Run again.",
            )
        };
        let (epoch, port, [allowed]) = self
            .public_probe_hosts([Some(host)])
            .await
            .map_err(|_| changed())?;
        if !allowed {
            return Err(denied());
        }
        Ok((epoch, port))
    }

    pub async fn compare_dns_resolvers(&self, domain: String) -> RouteResult<DnsCompareReport> {
        // Avoid sending single-label, local, malformed and private literal names to public DoH.
        let host = net_probe::exit::comparison_host(&domain)?;
        if host.parse::<std::net::IpAddr>().is_ok() || host.contains(':') {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                "请输入合法的域名或 IP 地址",
            ));
        }
        let (epoch, _) = self.public_probe_context(&host).await?;
        let result = local_net::toolbox::compare_dns_resolvers(&host).await?;
        if self.data.read().await.eval_route != epoch {
            return Err(RouteError::new(
                FailureStage::NetProbe,
                "Network changed during comparison. Run again.",
            ));
        }
        Ok(result)
    }

    pub async fn inspect_network_toolchain(&self) -> RouteResult<NetworkToolchainReport> {
        tokio::task::spawn_blocking(local_net::platform::inspect_network_toolchain)
            .await
            .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))
    }

    pub async fn flush_system_dns_cache(&self) -> RouteResult<NetworkCommandResult> {
        tokio::task::spawn_blocking(local_net::platform::flush_system_dns_cache)
            .await
            .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))
    }

    /// One-click Network Stack Initializer complementing OS-native defaults:
    /// applies a cohesive network profile (`AiDev`, `FastDev`, or `PublicWifi`), syncs Tailscale
    /// compatibility when available, and hot-reloads the kernel. OS DNS flushing is explicit.
    pub async fn apply_network_init_preset(
        &self,
        preset: NetworkInitPreset,
    ) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let tailscale = self.inspect_tailscale(true).await?;
        let compatible = tailscale.running
            && tailscale.addresses_checked
            && !tailscale.address_conflict
            && matches!(self.snapshot_rx.borrow().tun, TunState::Disabled);
        let reload_pid = self.data.write().await.edit_settings(|s| {
            // Common clean baseline across all presets
            s.dns_override.enabled = true;
            s.block_quic = true;
            s.tcp_fast_open = true;
            match preset {
                NetworkInitPreset::AiDev => {
                    s.enable_ipv6 = false;
                    s.block_ads_telemetry = true;
                    s.ai_core_stability = true;
                    route_ai_apps_through_proxy(s, "核心 AI 开发栈初始化预设");
                }
                NetworkInitPreset::FastDev => {
                    s.enable_ipv6 = false;
                    s.block_ads_telemetry = false;
                }
                NetworkInitPreset::PublicWifi => {
                    s.allow_lan = false;
                    s.enable_ipv6 = false;
                    s.block_ads_telemetry = true;
                }
            }
            if compatible {
                enable_tailscale_compatibility(s);
            }
        })?;

        if compatible {
            self.reconcile_active_system_proxy_bypass().await?;
        }

        if let Some(pid) = reload_pid {
            return self.start_profile_locked(&pid).await;
        }
        Ok(self.get_snapshot().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn both_current_and_still_applied_private_names_are_excluded_from_comparisons() {
        let root = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(root.path().into()).unwrap();
        let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();
        {
            let mut g = orch.data.write().await;
            g.state.settings.dns_override.internal.suffixes = "new.example.org".into();
            g.state.active_profile_id = Some("demo".into());
            g.snapshot.tun = TunState::Active {
                interface_name: "test".into(),
                stack: "test".into(),
                provider: "test".into(),
                pid: None,
                mixed_port: None,
                profile_id: Some("demo".into()),
            };
        }
        assert!(
            orch.public_probe_context("public.example.org")
                .await
                .is_err()
        );
        let dns = serde_json::json!({"dns":{"rules":[
            {"domain_suffix":["old.example.org"],"server":"nodalroute-internal-dns"},
            {"domain":["printer.example.org"],"server":"hosts-dns"},
            {"domain_suffix":"inactive.example.org","action":"reject"}
        ]}});
        vault::save_json_atomic(&paths.run_dir.join("demo.tun.json"), &dns).unwrap();
        for host in [
            "vpn.old.example.org",
            "new.example.org",
            "printer.example.org",
            "foo.inactive.example.org",
        ] {
            assert!(orch.public_probe_context(host).await.is_err(), "{host}");
        }
        for host in ["local", "printer.local", "127.0.0.1"] {
            assert!(orch.compare_dns_resolvers(host.into()).await.is_err());
        }
        assert!(
            orch.public_probe_context("notold.example.org")
                .await
                .is_ok()
        );
        // Modifying the runtime config on disk must immediately invalidate RuntimeDnsCache.
        let updated = serde_json::json!({"dns":{"rules":[
            {"domain_suffix":["notold.example.org"],"server":"nodalroute-internal-dns"}
        ]}});
        vault::save_json_atomic(&paths.run_dir.join("demo.tun.json"), &updated).unwrap();
        assert!(
            orch.public_probe_context("notold.example.org")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    #[ignore = "manual CPU microbenchmark, run with --release --ignored --nocapture"]
    async fn bench_public_probe_context() {
        use std::hint::black_box;
        let root = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(root.path().into()).unwrap();
        let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let rules: Vec<_> = (0..2_000)
            .map(|i| serde_json::json!({"domain_suffix": format!("svc-{i}.example.net"), "outbound": "proxy"}))
            .collect();
        let doc = serde_json::json!({
            "dns": {"rules": [
                {"domain_suffix": ["corp.internal.example", "lan.home.arpa"], "server": "nodalroute-internal-dns"},
                {"domain": ["printer.example.org"], "server": "hosts-dns"}
            ]},
            "outbounds": (0..100).map(|i| serde_json::json!({"tag": format!("node-{i}"), "type": "socks", "server": "127.0.0.1", "server_port": 1080 + i})).collect::<Vec<_>>(),
            "route": {"rules": rules}
        });
        let config_path = paths.run_dir.join("bench.tun.json");
        vault::save_json_atomic(&config_path, &doc).unwrap();
        {
            let mut g = orch.data.write().await;
            g.state.active_profile_id = Some("bench".into());
            g.snapshot.tun = TunState::Active {
                interface_name: "utun9".into(),
                stack: "mixed".into(),
                provider: "test".into(),
                pid: None,
                mixed_port: None,
                profile_id: Some("bench".into()),
            };
        }
        // Warm RuntimeDnsCache once
        assert!(orch.public_probe_context("www.apple.com").await.is_ok());

        const N: u128 = 200;
        let mut timings = [Vec::new(), Vec::new()];
        for round in 0..9 {
            for j in 0..2 {
                let path = (round + j) % 2;
                let start = std::time::Instant::now();
                for _ in 0..N {
                    if path == 0 {
                        let parsed = vault::load_json_or_default::<Option<serde_json::Value>>(
                            &config_path,
                        )
                        .unwrap()
                        .unwrap();
                        black_box(singbox_compiler::protected_in_runtime(
                            &parsed,
                            "www.apple.com",
                        ));
                    } else {
                        black_box(orch.public_probe_context("www.apple.com").await.unwrap());
                    }
                }
                timings[path].push(start.elapsed().as_nanos() as f64 / N as f64);
            }
        }
        let [before, after] = timings.map(|mut v| {
            v.sort_by(f64::total_cmp);
            v[4]
        });
        println!(
            "public_probe_context before={before:.1}ns after={after:.1}ns ratio={:.2}",
            before / after
        );
    }

    #[tokio::test]
    async fn application_rules_keep_names_that_differ_only_in_case() {
        let root = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::from_root(root.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        app.apply_ai_apps_proxy_preset().await.unwrap();
        app.apply_ai_apps_proxy_preset().await.unwrap();
        app.upsert_app_route_rule("Codex".into(), AppRouteAction::Block, None).await.unwrap();
        let rules = app.get_settings().await.app_route_rules;
        let action = |name| rules.iter().find(|r| r.process_name == name).map(|r| r.action);
        for name in ["Claude", "claude", "codex"] {
            assert_eq!(action(name), Some(AppRouteAction::Proxy), "{name}");
        }
        assert_eq!(action("Codex"), Some(AppRouteAction::Block));
        let ids: std::collections::HashSet<_> = rules.iter().map(|r| &r.id).collect();
        assert_eq!((ids.len(), rules.len()), (10, 10));
    }

    #[test]
    fn login_item_round_trip_uses_a_private_fixture() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("LaunchAgents/test.plist");
        assert!(write_login_item(&path, true).unwrap());
        let actual = std::fs::read_to_string(&path).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert_eq!(actual, render_launch_agent_plist(&exe.to_string_lossy()));
        #[cfg(target_os = "macos")]
        assert!(
            std::process::Command::new("/usr/bin/plutil")
                .arg("-lint")
                .arg(&path)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(login_item_enabled(&path));
        std::fs::write(&path, render_launch_agent_plist("/Volumes/Old/NodalRoute")).unwrap();
        assert!(!login_item_enabled(&path));
        assert!(!write_login_item(&path, false).unwrap());
        assert!(!path.exists());
    }

    #[test]
    fn renders_valid_xml_escaped_launch_agent_plist() {
        let plist = render_launch_agent_plist(
            "/Applications/NodalRoute & Dev.app/Contents/MacOS/NodalRoute",
        );
        assert!(plist.contains("com.claycosmos.nodalroute"));
        assert!(plist.contains("NodalRoute &amp; Dev.app"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
    }

    #[tokio::test]
    async fn late_observation_cannot_repopulate_cache_after_network_change() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let first = app.data.read().await.local_cache.generation;
        app.handle_network_change(
            macos_net::watcher::NetworkChangeEvent::InterfaceOrWifiChanged(vec![
                "State:/Network/Global/DNS".into(),
            ]),
        )
        .await;
        assert!(app.current_local_cache(first).await.is_err());
        let next = app.data.read().await.local_cache.generation;
        assert!(app.current_local_cache(next).await.is_ok());
        app.update_settings(app.get_settings().await).await.unwrap();
        assert!(app.current_local_cache(next).await.is_err());
    }
}
