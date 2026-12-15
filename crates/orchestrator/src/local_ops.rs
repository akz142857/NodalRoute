use std::path::PathBuf;

use core_model::{
    AppRouteAction, AppRouteRule, DnsCompareReport, FailureStage, FirewallStatus, KernelState,
    LanRadarReport, LocalNetworkSnapshot, NetworkCommandResult, NetworkInitPreset,
    NetworkToolchainReport, RouteError, RouteResult, RuntimeSnapshot, SocketsSnapshot,
    StealthAuditReport, TailscalePingResult, TailscaleStatusReport, TlsInspectReport,
    TracerouteReport, TunState,
};

use crate::{LOCAL_CACHE_TTL, LocalOverviewBundle, Orchestrator, vault};

const LAUNCH_AGENT_LABEL: &str = "com.claycosmos.nodalroute";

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

impl Orchestrator {
    /// Returns whether user-level macOS login auto-start (`~/Library/LaunchAgents`) is enabled.
    pub fn get_launch_at_login(&self) -> bool {
        launch_agent_plist_path().is_some_and(|p| p.exists())
    }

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
        let (settings, snap, baseline) = {
            let guard = self.data.read().await;
            (
                guard.state.settings.clone(),
                guard.snapshot.clone(),
                guard.paths.root.join("gateway_baselines.json"),
            )
        };
        let settings_ts = settings.clone();
        let snap_ts = snap.clone();

        let (local_res, sock_res, ts_res) = tokio::join!(
            tokio::task::spawn_blocking(move || {
                local_net::interfaces::inspect_local_network(Some(&baseline))
            }),
            tokio::task::spawn_blocking(local_net::sockets::inspect_local_sockets),
            tokio::task::spawn_blocking(move || {
                local_net::tailscale::inspect_tailscale(&settings_ts, &snap_ts)
            }),
        );

        let local_net =
            local_res.map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;
        let sockets =
            sock_res.map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;
        let tailscale =
            ts_res.map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;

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
            let mut guard = self.data.write().await;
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
        let baseline = self
            .data
            .read()
            .await
            .paths
            .root
            .join("gateway_baselines.json");
        let snap = tokio::task::spawn_blocking(move || {
            local_net::interfaces::inspect_local_network(Some(&baseline))
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;
        self.data.write().await.local_cache.local_net =
            Some((std::time::Instant::now(), snap.clone()));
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
        let snap = tokio::task::spawn_blocking(local_net::sockets::inspect_local_sockets)
            .await
            .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;
        self.data.write().await.local_cache.sockets =
            Some((std::time::Instant::now(), snap.clone()));
        Ok(snap)
    }

    pub async fn kill_local_process(&self, pid: u32) -> RouteResult<()> {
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
        local_net::sockets::kill_local_process(pid, &protected)?;
        self.data.write().await.local_cache.sockets = None;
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
        let (settings, snap) = {
            let guard = self.data.read().await;
            (guard.state.settings.clone(), guard.snapshot.clone())
        };
        let report = tokio::task::spawn_blocking(move || {
            local_net::tailscale::inspect_tailscale(&settings, &snap)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;
        self.data.write().await.local_cache.tailscale =
            Some((std::time::Instant::now(), report.clone()));
        Ok(report)
    }

    pub async fn tailscale_ping_peer(&self, target: String) -> RouteResult<TailscalePingResult> {
        tokio::task::spawn_blocking(move || local_net::tailscale::tailscale_ping_peer(&target))
            .await
            .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?
    }

    pub async fn tailscale_set_exit_node(
        &self,
        exit_node: Option<String>,
    ) -> RouteResult<TailscaleStatusReport> {
        tokio::task::spawn_blocking(move || {
            local_net::tailscale::tailscale_set_exit_node(exit_node.as_deref())
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))??;
        self.data.write().await.local_cache.tailscale = None;
        self.eval_trigger.notify_one();
        self.inspect_tailscale(true).await
    }

    pub async fn tailscale_set_connected(
        &self,
        connect: bool,
    ) -> RouteResult<TailscaleStatusReport> {
        tokio::task::spawn_blocking(move || local_net::tailscale::tailscale_set_connected(connect))
            .await
            .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))??;
        self.data.write().await.local_cache.tailscale = None;
        self.inspect_tailscale(true).await
    }

    /// Configures zero-conflict Tailscale coexistence (100.64.0.0/10 bypass, MagicDNS routing,
    /// TUN exclusions, and live macOS system proxy bypass sync) and hot-reloads the running kernel.
    pub async fn apply_tailscale_coexistence(
        &self,
        magic_dns_suffix: Option<String>,
    ) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let reload_pid = self.data.write().await.edit_settings(|s| {
            s.tailscale.enabled = true;
            s.tailscale.bypass_cgnat = true;
            s.tailscale.route_magic_dns = true;
            if let Some(suf) = magic_dns_suffix
                && !suf.trim().is_empty()
            {
                s.tailscale.magic_dns_suffix = Some(suf.trim().trim_matches('.').to_string());
            }
            if !s
                .tun
                .route_exclude_address
                .iter()
                .any(|c| c == "100.64.0.0/10")
            {
                s.tun
                    .route_exclude_address
                    .push("100.64.0.0/10".to_string());
            }
            if !s.system_proxy_bypass.iter().any(|b| b == "100.64.0.0/10") {
                s.system_proxy_bypass.push("100.64.0.0/10".to_string());
            }
            if !s.system_proxy_bypass.iter().any(|b| b == "*.ts.net") {
                s.system_proxy_bypass.push("*.ts.net".to_string());
            }
            if !s
                .dns_override
                .fakeip_exclude_domains
                .iter()
                .any(|d| d == "+.ts.net")
            {
                s.dns_override
                    .fakeip_exclude_domains
                    .push("+.ts.net".to_string());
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
        // Single-pass concurrent fetch reusing cached snapshots where valid
        let (local_net, sockets, ts) = tokio::try_join!(
            self.inspect_local_network(force),
            self.inspect_local_sockets(force),
            self.inspect_tailscale(force),
        )?;
        let settings = self.data.read().await.state.settings.clone();
        let report = tokio::task::spawn_blocking(move || {
            local_net::stealth::audit_local_stealth(&settings, &local_net, &sockets, &ts)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::NetProbe, e.to_string()))?;
        self.data.write().await.local_cache.stealth =
            Some((std::time::Instant::now(), report.clone()));
        Ok(report)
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
        self.data.write().await.local_cache.stealth = None;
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
            let rules = &mut s.app_route_rules;
            for pname in [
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
                if let Some(existing) = rules
                    .iter_mut()
                    .find(|r| r.process_name.eq_ignore_ascii_case(pname))
                {
                    existing.enabled = true;
                    existing.action = AppRouteAction::Proxy;
                } else {
                    rules.push(AppRouteRule {
                        id: format!(
                            "app-preset-{}",
                            pname.to_ascii_lowercase().replace(' ', "-")
                        ),
                        enabled: true,
                        process_name: pname.to_string(),
                        action: AppRouteAction::Proxy,
                        note: Some("核心 AI 客户端预设".into()),
                    });
                }
            }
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
                .find(|r| r.process_name.eq_ignore_ascii_case(&clean))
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

    pub async fn compare_dns_resolvers(&self, domain: String) -> RouteResult<DnsCompareReport> {
        local_net::toolbox::compare_dns_resolvers(&domain).await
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
    /// coexistence & live system proxy bypasses, flushes OS DNS cache, and hot-reloads the kernel.
    pub async fn apply_network_init_preset(
        &self,
        preset: NetworkInitPreset,
    ) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let reload_pid = self.data.write().await.edit_settings(|s| {
            // Common clean baseline across all presets
            s.dns_override.enabled = true;
            s.block_quic = true;
            s.tcp_fast_open = true;
            s.tailscale.enabled = true;
            s.tailscale.bypass_cgnat = true;
            s.tailscale.route_magic_dns = true;
            if !s
                .tun
                .route_exclude_address
                .iter()
                .any(|c| c == "100.64.0.0/10")
            {
                s.tun
                    .route_exclude_address
                    .push("100.64.0.0/10".to_string());
            }
            if !s.system_proxy_bypass.iter().any(|b| b == "100.64.0.0/10") {
                s.system_proxy_bypass.push("100.64.0.0/10".to_string());
            }
            if !s.system_proxy_bypass.iter().any(|b| b == "*.ts.net") {
                s.system_proxy_bypass.push("*.ts.net".to_string());
            }

            match preset {
                NetworkInitPreset::AiDev => {
                    s.enable_ipv6 = false;
                    s.block_ads_telemetry = true;
                    s.ai_core_stability = true;
                    for pname in [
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
                        if let Some(existing) = s
                            .app_route_rules
                            .iter_mut()
                            .find(|r| r.process_name.eq_ignore_ascii_case(pname))
                        {
                            existing.enabled = true;
                            existing.action = AppRouteAction::Proxy;
                        } else {
                            s.app_route_rules.push(AppRouteRule {
                                id: format!(
                                    "app-preset-{}",
                                    pname.to_ascii_lowercase().replace(' ', "-")
                                ),
                                enabled: true,
                                process_name: pname.to_string(),
                                action: AppRouteAction::Proxy,
                                note: Some("核心 AI 开发栈初始化预设".into()),
                            });
                        }
                    }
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
        })?;

        self.reconcile_active_system_proxy_bypass().await?;
        let _ = self.flush_system_dns_cache().await;

        if let Some(pid) = reload_pid {
            return self.start_profile_locked(&pid).await;
        }
        Ok(self.get_snapshot().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
