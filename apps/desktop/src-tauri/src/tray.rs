mod status;

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use core_model::{KernelState, ProxyGroupInfo, RoutingMode, SystemProxyState, TunState};
use orchestrator::Orchestrator;
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, Rect, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

pub const TRAY_ID: &str = "nodalroute-tray";
pub const TRAY_POPOVER_LABEL: &str = "tray-popover";

const POPOVER_WIDTH_LOGICAL: f64 = 342.0;
const POPOVER_HEIGHT_LOGICAL: f64 = 452.0;

static QUITTING: AtomicBool = AtomicBool::new(false);

pub fn mark_quitting() {
    QUITTING.store(true, Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
pub fn cancel_quitting() {
    QUITTING.store(false, Ordering::SeqCst);
}

pub fn is_quitting() -> bool {
    QUITTING.load(Ordering::SeqCst)
}

#[derive(Default)]
pub struct TrayMenuRegistry {
    english: tokio::sync::watch::Sender<bool>,
    popover_visible: AtomicBool,
    last_blur: Mutex<Option<Instant>>,
    rebuild_notify: Arc<tokio::sync::Notify>,
    // One native check item shared by the startup menu and every subsequent rebuild.
    login_item: OnceLock<CheckMenuItem<tauri::Wry>>,
    login_write: tokio::sync::Mutex<()>,
    proxy_selections: Mutex<HashMap<String, ProxyChoice>>,
    /// Menu ID ("prof_0", ...) -> profile_id
    profile_selections: Mutex<HashMap<String, String>>,
}

#[derive(Clone)]
struct ProxyChoice {
    controller_id: String,
    group: String,
    node: String,
}

impl TrayMenuRegistry {
    pub fn set_english(&self, english: bool) -> bool {
        self.english.send_replace(english) != english
    }

    pub fn is_popover_visible(&self) -> bool {
        self.popover_visible.load(Ordering::Relaxed)
    }

    pub fn set_popover_visible(&self, visible: bool) {
        self.popover_visible.store(visible, Ordering::Relaxed);
    }

    pub fn record_popover_blur(&self) {
        self.popover_visible.store(false, Ordering::Relaxed);
        if let Ok(mut guard) = self.last_blur.lock() {
            *guard = Some(Instant::now());
        }
    }

    pub fn blurred_recently(&self) -> bool {
        self.last_blur
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|t| t.elapsed() < Duration::from_millis(180))
    }

    /// Requests a coalesced, strictly serialized tray menu rebuild on the background worker.
    /// Never blocks the snapshot event emitter and prevents concurrent menu/binding races (I29).
    pub fn request_rebuild(&self) {
        self.rebuild_notify.notify_one();
    }

    pub fn spawn_menu_worker(self: &Arc<Self>, app: AppHandle, orch: Orchestrator) {
        let reg = Arc::clone(self);
        let notify = Arc::clone(&self.rebuild_notify);
        tauri::async_runtime::spawn(async move {
            loop {
                notify.notified().await;
                // Coalesce burst state transitions (e.g. startup/reload) into one native menu swap.
                tokio::time::sleep(Duration::from_millis(80)).await;
                rebuild_tray_menu(&app, &orch, &reg).await;
            }
        });
    }

    pub async fn set_login(
        &self,
        orch: &Orchestrator,
        requested: Option<bool>,
    ) -> core_model::RouteResult<bool> {
        let _write = self.login_write.lock().await;
        let orch_clone = orch.clone();
        let (result, current) = tokio::task::spawn_blocking(move || {
            let enabled = requested.unwrap_or_else(|| !orch_clone.get_launch_at_login());
            let res = orch_clone.set_launch_at_login(enabled);
            let now = orch_clone.get_launch_at_login();
            (res, now)
        })
        .await
        .map_err(|e| core_model::RouteError::new(core_model::FailureStage::StorageIo, e.to_string()))?;
        // macOS toggles check items before dispatching the menu event. Roll back on failure.
        if let Some(item) = self.login_item.get() {
            let _ = item.set_checked(current);
        }
        result
    }

    fn replace_bindings(
        &self,
        proxies: HashMap<String, ProxyChoice>,
        profiles: HashMap<String, String>,
    ) {
        if let Ok(mut guard) = self.proxy_selections.lock() {
            *guard = proxies;
        }
        if let Ok(mut guard) = self.profile_selections.lock() {
            *guard = profiles;
        }
    }

    fn lookup_proxy(&self, id: &str) -> Option<ProxyChoice> {
        self.proxy_selections
            .lock()
            .ok()
            .and_then(|g| g.get(id).cloned())
    }

    pub fn lookup_profile(&self, id: &str) -> Option<String> {
        self.profile_selections
            .lock()
            .ok()
            .and_then(|g| g.get(id).cloned())
    }
}

pub fn build_proxy_env_export(port: u16) -> String {
    #[cfg(target_os = "windows")]
    {
        format!(
            "$env:HTTPS_PROXY=\"http://127.0.0.1:{port}\"; $env:HTTP_PROXY=\"http://127.0.0.1:{port}\"; $env:ALL_PROXY=\"socks5://127.0.0.1:{port}\""
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        format!(
            "export https_proxy=http://127.0.0.1:{port} http_proxy=http://127.0.0.1:{port} all_proxy=socks5://127.0.0.1:{port}"
        )
    }
}

pub fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("/usr/bin/pbcopy")
            .env("LC_ALL", "en_US.UTF-8")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed launching pbcopy: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("Failed writing clipboard: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("pbcopy failed waiting: {e}"))?;
        if !status.success() {
            return Err(format!("pbcopy exited with {status}"));
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let system = std::env::var_os("SystemRoot").ok_or("Missing Windows folder")?;
        let mut child = Command::new(Path::new(&system).join("System32/clip.exe"))
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed launching clip: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            // clip.exe otherwise interprets UTF-8 URLs using the console code page.
            let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            stdin
                .write_all(&utf16)
                .map_err(|e| format!("Failed writing clipboard: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("clip failed waiting: {e}"))?;
        if !status.success() {
            return Err(format!("clip exited with {status}"));
        }
        Ok(())
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let mut child = Command::new("wl-copy")
            .stdin(Stdio::piped())
            .spawn()
            .or_else(|_| {
                Command::new("xclip")
                    .args(["-selection", "clipboard"])
                    .stdin(Stdio::piped())
                    .spawn()
            })
            .map_err(|e| format!("No clipboard utility found: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("Failed writing clipboard: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("clipboard helper failed: {e}"))?;
        if !status.success() {
            return Err(format!("clipboard helper exited with {status}"));
        }
        Ok(())
    }
}

pub fn open_directory_in_os(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg(path)
            .spawn()
            .map_err(|e| format!("Failed opening Finder: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(path)
            .spawn()
            .map_err(|e| format!("Failed opening Explorer: {e}"))?;
        Ok(())
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map_err(|e| format!("Failed opening file manager: {e}"))?;
        Ok(())
    }
}

pub fn show_main_window(app: &AppHandle, tab: Option<&str>) {
    let handle = app.clone();
    let target_tab = tab.map(ToOwned::to_owned);
    let reveal = move || {
        if let Some(pop) = handle.get_webview_window(TRAY_POPOVER_LABEL) {
            let _ = pop.hide();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = handle.set_activation_policy(tauri::ActivationPolicy::Regular);
            crate::sync_dock_icon(&handle);
        }
        if let Some(win) = handle.get_webview_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
        }
        #[cfg(target_os = "macos")]
        if let Some(mtm) = objc2::MainThreadMarker::new() {
            #[allow(deprecated)]
            objc2_app_kit::NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);
        }
        if let Some(target_tab) = target_tab {
            let _ = handle.emit_to("main", "nodalroute://navigate", target_tab);
        }
    };
    if app.run_on_main_thread(reveal).is_err() {
        tracing::warn!("Failed dispatching main window reveal onto main thread");
    }
}

#[cfg(target_os = "macos")]
fn round_popover_corners(win: &WebviewWindow) -> tauri::Result<()> {
    use objc2_app_kit::{NSColor, NSWindow};
    use objc2_quartz_core::kCACornerCurveContinuous;

    // Keep the outer curve concentric with TrayPopover's 16 pt cards and 12 pt inset.
    const CORNER_RADIUS: f64 = 16.0 + 12.0;
    win.with_webview(|webview| {
        // SAFETY: Tauri provides the live NSWindow on the main thread for this callback.
        let Some(window) = (unsafe { webview.ns_window().cast::<NSWindow>().as_ref() }) else {
            return;
        };
        let Some(content) = window.contentView() else {
            return;
        };
        content.setWantsLayer(true);
        if let Some(layer) = content.layer() {
            window.setOpaque(false);
            window.setBackgroundColor(Some(&NSColor::clearColor()));
            // SAFETY: This Core Animation constant is available since macOS 10.15.
            layer.setCornerCurve(unsafe { kCACornerCurveContinuous });
            layer.setCornerRadius(CORNER_RADIUS);
            layer.setMasksToBounds(true);
            window.invalidateShadow();
        }
    })
}

pub fn ensure_tray_popover_window(
    app: &AppHandle,
    reg: &Arc<TrayMenuRegistry>,
) -> tauri::Result<WebviewWindow> {
    if let Some(existing) = app.get_webview_window(TRAY_POPOVER_LABEL) {
        return Ok(existing);
    }

    let win = WebviewWindowBuilder::new(
        app,
        TRAY_POPOVER_LABEL,
        WebviewUrl::App("index.html?window=tray".into()),
    )
    .title("NodalRoute Control Center")
    .devtools(false)
    .inner_size(POPOVER_WIDTH_LOGICAL, POPOVER_HEIGHT_LOGICAL)
    .resizable(false)
    .maximizable(false)
    .minimizable(false)
    .decorations(false)
    .shadow(true)
    .always_on_top(true)
    .skip_taskbar(true)
    .visible(false)
    .build()?;

    #[cfg(target_os = "macos")]
    round_popover_corners(&win)?;

    let win_handle = win.clone();
    let reg_blur = Arc::clone(reg);
    win.on_window_event(move |evt| {
        if let tauri::WindowEvent::Focused(false) = evt {
            reg_blur.record_popover_blur();
            let _ = win_handle.hide();
        }
    });

    Ok(win)
}

fn position_popover_under_tray(win: &WebviewWindow, rect: Rect) {
    // Locate the monitor containing `click_rect` so multi-monitor mixed-DPI setups
    // never clamp the popover onto a stale monitor or wrong scale factor.
    let monitors = win.available_monitors().unwrap_or_default();
    let fallback_scale = win.scale_factor().unwrap_or(2.0);
    let matched_monitor = monitors.iter().find(|m| {
        let s = m.scale_factor();
        let pos = rect.position.to_physical::<f64>(s);
        let mp = m.position();
        let ms = m.size();
        pos.x >= mp.x as f64
            && pos.x <= (mp.x as f64 + ms.width as f64)
            && pos.y >= mp.y as f64
            && pos.y <= (mp.y as f64 + ms.height as f64)
    });

    let scale = matched_monitor
        .map(|m| m.scale_factor())
        .unwrap_or(fallback_scale);
    let tray_pos = rect.position.to_physical::<f64>(scale);
    let tray_size = rect.size.to_physical::<f64>(scale);

    let pop_w = POPOVER_WIDTH_LOGICAL * scale;
    let pop_h = POPOVER_HEIGHT_LOGICAL * scale;
    let margin = 10.0 * scale;
    let gap = 6.0 * scale;

    let mut x = tray_pos.x + (tray_size.width / 2.0) - (pop_w / 2.0);
    let mut y = tray_pos.y + tray_size.height + gap;

    let monitor = matched_monitor.cloned().or_else(|| {
        win.current_monitor()
            .ok()
            .flatten()
            .or_else(|| win.primary_monitor().ok().flatten())
    });
    if let Some(monitor) = monitor {
        let m_pos = monitor.position();
        let m_size = monitor.size();
        let min_x = m_pos.x as f64 + margin;
        let max_x = (m_pos.x as f64 + m_size.width as f64) - pop_w - margin;
        let max_y = (m_pos.y as f64 + m_size.height as f64) - pop_h - margin;

        x = x.clamp(min_x, max_x.max(min_x));
        if y > max_y {
            // Taskbar at bottom (e.g. Windows): open above the tray icon
            y = (tray_pos.y - pop_h - gap).max(m_pos.y as f64 + margin);
        }
    }

    let _ = win.set_position(PhysicalPosition::new(x.round() as i32, y.round() as i32));
}

pub fn toggle_tray_popover(app: &AppHandle, reg: &Arc<TrayMenuRegistry>, click_rect: Option<Rect>) {
    let Ok(win) = ensure_tray_popover_window(app, reg) else {
        show_main_window(app, None);
        return;
    };

    if win.is_visible().unwrap_or(false) {
        reg.set_popover_visible(false);
        let _ = win.hide();
        return;
    }

    // On macOS, clicking the tray icon while popover is open blurs/hides it right before
    // MouseButtonState::Up fires; treat a click within 180ms of blur as a dismiss.
    if reg.blurred_recently() {
        return;
    }

    if let Some(rect) = click_rect {
        position_popover_under_tray(&win, rect);
    }

    reg.set_popover_visible(true);
    let _ = win.show();
    let _ = win.set_focus();
    let _ = app.emit_to(TRAY_POPOVER_LABEL, "nodalroute://tray-opened", ());
}

fn tray_selectors(groups: Vec<ProxyGroupInfo>, global: Option<&str>) -> Vec<ProxyGroupInfo> {
    let generated = groups.iter().find(|g| g.follow.is_some());
    let duplicate = generated.and_then(|parent| {
        let members: std::collections::HashSet<_> = parent.all.iter().collect();
        groups
            .iter()
            .find(|g| {
                Some(&g.name) == parent.follow.as_ref()
                    && g.is_selector()
                    && g.automatic.is_none()
                    && g.all.iter().all(|n| members.contains(n))
            })
            .map(|g| g.name.clone())
    });
    let mut selectors: Vec<_> = groups
        .into_iter()
        .filter(|g| g.is_selector() && !g.all.is_empty())
        .filter(|g| {
            if global == Some("GLOBAL") {
                Some(&g.name) != duplicate.as_ref()
            } else {
                g.follow.is_none()
            }
        })
        .collect();
    // Keep the applied global selector reachable even with the five-group limit.
    selectors.sort_by_key(|g| {
        let low = g.name.to_lowercase();
        if global == Some(g.name.as_str()) {
            0
        } else if low.contains("ai") {
            1
        } else if low.contains("manual") || low.contains("proxy") || low.contains("节点") {
            2
        } else if low == "global" {
            3
        } else {
            4
        }
    });
    selectors.truncate(5);
    selectors
}

/// Rebuilds the right-click native macOS context menu so checkmarks, active selector groups,
/// profiles, and active mixed_port env export stay live and accurate.
pub async fn rebuild_tray_menu(
    app: &AppHandle,
    orch: &Orchestrator,
    reg: &Arc<TrayMenuRegistry>,
) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };

    let snap = orch.get_snapshot().await;
    let profiles = orch.list_profiles().await;
    let port = orch.effective_mixed_port().await;
    let proxies_snap = if snap.kernel_ready || snap.tun_proxy_ready {
        orch.get_proxies().await.ok()
    } else {
        None
    };

    let mut proxy_map = HashMap::new();
    let mut profile_map: HashMap<String, String> = HashMap::new();

    let Ok(menu) = Menu::new(app) else {
        return;
    };

    let english = *reg.english.borrow();
    let label = |zh: &'static str, en: &'static str| if english { en } else { zh };
    let show_item = MenuItem::with_id(app, "show", label("显示主窗口", "Show Main Window"), true, None::<&str>);
    if let Ok(item) = show_item {
        let _ = menu.append(&item);
    }
    if let Ok(sep) = PredefinedMenuItem::separator(app) {
        let _ = menu.append(&sep);
    }

    if let Ok(item) = MenuItem::with_id(
        app,
        "exit_guard",
        label("出口保护…", "Exit Guard…"),
        true,
        None::<&str>,
    ) {
        let _ = menu.append(&item);
    }

    let waiting = matches!(snap.kernel, KernelState::WaitingForPort { .. });
    let tun_active = matches!(
        snap.tun,
        TunState::Active { .. } | TunState::ResidualDetected { .. }
    );
    // Routing mode check items (mutually exclusive)
    for (id, label, mode) in [
        ("mode_rule", label("规则分流", "Rule"), RoutingMode::Rule),
        ("mode_global", label("全局代理", "Global"), RoutingMode::Global),
        ("mode_direct", label("全局直连", "Direct"), RoutingMode::Direct),
    ] {
        if let Ok(item) = CheckMenuItem::with_id(
            app,
            id,
            label,
            !waiting && (!tun_active || snap.tun_proxy_ready),
            snap.routing_mode == mode,
            None::<&str>,
        ) {
            let _ = menu.append(&item);
        }
    }

    if let Ok(sep) = PredefinedMenuItem::separator(app) {
        let _ = menu.append(&sep);
    }

    // System proxy & TUN check items
    let sys_active = matches!(snap.system_proxy, SystemProxyState::Active { .. });
    let proxy_changed = matches!(snap.system_proxy, SystemProxyState::Conflict { .. });
    let sys_enabled = snap.kernel_ready || snap.tun_proxy_ready || sys_active;
    #[cfg(not(windows))]
    let tun_enabled = !waiting && snap.active_profile_id.is_some() || tun_active;

    if proxy_changed {
        if let Ok(item) = MenuItem::with_id(app, "proxy_options", label("系统代理选项…", "System Proxy Options…"), true, None::<&str>) {
            let _ = menu.append(&item);
        }
    } else if let Ok(item) = CheckMenuItem::with_id(
        app,
        "toggle_sysproxy",
        label("系统代理", "System Proxy"),
        sys_enabled,
        sys_active,
        None::<&str>,
    ) {
        let _ = menu.append(&item);
    }
    #[cfg(not(windows))]
    if let Ok(item) = CheckMenuItem::with_id(
        app,
        "toggle_tun",
        label("TUN 虚拟网卡", "TUN Interface"),
        tun_enabled,
        tun_active,
        None::<&str>,
    ) {
        let _ = menu.append(&item);
    }

    // Dynamic Selector Proxy Group Submenus (when kernel running)
    if let Some(ps) = proxies_snap {
        let global = ps
            .global_outbound
            .as_deref()
            .filter(|_| snap.routing_mode == RoutingMode::Global);
        let selectors = tray_selectors(ps.groups, global);

        if !selectors.is_empty() {
            if let Ok(sep) = PredefinedMenuItem::separator(app) {
                let _ = menu.append(&sep);
            }
            let mut idx = 0usize;
            for grp in selectors {
                let name = if grp.follow.is_some() {
                    label("全局代理", "Global")
                } else {
                    &grp.name
                };
                let selected = grp.effective.as_ref().or(grp.now.as_ref());
                let mut title = match selected {
                    Some(now) if Some(now) == grp.automatic.as_ref() => {
                        format!("{name}  ({})", label("自动选择", "Automatic"))
                    }
                    Some(now) if !now.is_empty() => format!("{name}  ({now})"),
                    _ => name.to_owned(),
                };
                if global == Some(grp.name.as_str()) && grp.follow.is_none() {
                    title.push_str(label(" · 全局出口", " · Global exit"));
                }
                if let Ok(sub) = Submenu::new(app, title, true) {
                    for node in grp.all.iter().take(32) {
                        // A queued click must not resolve to a new group after reordering.
                        let id = format!("psel_{}_{}_{idx}", ps.controller_id, snap.revision);
                        idx += 1;
                        let checked = grp.now.as_deref() == Some(node.as_str());
                        let delay_suffix = ps
                            .nodes
                            .get(node)
                            .and_then(|n| n.delay_ms)
                            .map(|ms| format!("  · {ms}ms"))
                            .unwrap_or_default();
                        let label = if grp.automatic.as_ref() == Some(node) {
                            label("自动选择", "Automatic").to_owned()
                        } else if grp.follow.as_ref() == Some(node) && !ps.nodes.contains_key(node)
                        {
                            format!("{} {node}", label("跟随", "Follow"))
                        } else {
                            format!("{node}{delay_suffix}")
                        };
                        if let Ok(item) =
                            CheckMenuItem::with_id(app, &id, label, true, checked, None::<&str>)
                        {
                            let _ = sub.append(&item);
                            proxy_map.insert(
                                id,
                                ProxyChoice {
                                    controller_id: ps.controller_id.clone(),
                                    group: grp.name.clone(),
                                    node: node.clone(),
                                },
                            );
                        }
                    }
                    let _ = menu.append(&sub);
                }
            }
        }
    }

    // Subscriptions submenu
    if !profiles.is_empty() {
        if let Ok(sep) = PredefinedMenuItem::separator(app) {
            let _ = menu.append(&sep);
        }
        if let Ok(sub) = Submenu::new(app, label("订阅配置", "Profiles"), !tun_active && !waiting) {
            for (i, prof) in profiles.iter().take(20).enumerate() {
                let id = format!("prof_{i}");
                let checked = snap.active_profile_id.as_deref() == Some(prof.id.as_str());
                if let Ok(item) =
                    CheckMenuItem::with_id(app, &id, &prof.name, true, checked, None::<&str>)
                {
                    let _ = sub.append(&item);
                    profile_map.insert(id, prof.id.clone());
                }
            }
            let _ = menu.append(&sub);
        }
    }

    if let Ok(sep) = PredefinedMenuItem::separator(app) {
        let _ = menu.append(&sep);
    }

    // Essential Power Tools (Copy Env Vars is mandatory!)
    let copy = label("复制环境变量", "Copy Proxy Variables");
    let env_label = match snap.kernel {
        KernelState::Running { mixed_port, .. } => format!("{copy} (:{mixed_port})"),
        _ => format!("{copy} (:{port})"),
    };
    if let Ok(item) = MenuItem::with_id(app, "copy_env", env_label, true, None::<&str>) {
        let _ = menu.append(&item);
    }
    if let Ok(item) = MenuItem::with_id(app, "refresh_ai", label("刷新核心 AI 评估", "Refresh AI Checks"), true, None::<&str>) {
        let _ = menu.append(&item);
    }
    if let Ok(item) = MenuItem::with_id(app, "open_dir", label("打开配置目录", "Open Config Folder"), true, None::<&str>) {
        let _ = menu.append(&item);
    }

    if let Ok(sep) = PredefinedMenuItem::separator(app) {
        let _ = menu.append(&sep);
    }

    if let Ok(item) = MenuItem::with_id(
        app,
        "restart_kernel",
        label("重启内核", "Restart Core"),
        snap.kernel_ready,
        None::<&str>,
    ) {
        let _ = menu.append(&item);
    }
    if let Ok(item) = MenuItem::with_id(app, "panic", label("Panic Reset（还原网络）", "Reset Network"), true, None::<&str>) {
        let _ = menu.append(&item);
    }

    if let Ok(sep) = PredefinedMenuItem::separator(app) {
        let _ = menu.append(&sep);
    }

    if let Some(item) = reg.login_item.get() {
        let _ = item.set_text(label("登录时打开", "Open at Login"));
        let _ = menu.append(item);
    }
    if let Ok(item) = MenuItem::with_id(app, "quit", label("退出 NodalRoute", "Quit NodalRoute"), true, Some("CmdOrCtrl+Q")) {
        let _ = menu.append(&item);
    }

    reg.replace_bindings(proxy_map, profile_map);
    let _ = tray.set_menu(Some(menu));
}

pub fn setup_tray(
    app: &AppHandle,
    orch: Orchestrator,
    reg: Arc<TrayMenuRegistry>,
) -> tauri::Result<()> {
    // Pre-create hidden Control Center popover so first left-click is instant
    let _ = ensure_tray_popover_window(app, &reg);
    reg.spawn_menu_worker(app.clone(), orch.clone());

    let show_item = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
    let exit_guard = MenuItem::with_id(app, "exit_guard", "出口保护…", true, None::<&str>)?;
    let copy_env_item = MenuItem::with_id(app, "copy_env", "复制环境变量", true, None::<&str>)?;
    let login_item = CheckMenuItem::with_id(
        app,
        "launch_at_login",
        "登录时打开",
        true,
        orch.get_launch_at_login(),
        None::<&str>,
    )?;
    let _ = reg.login_item.set(login_item.clone());
    let quit_item = MenuItem::with_id(app, "quit", "退出 NodalRoute", true, Some("CmdOrCtrl+Q"))?;

    let initial_menu = Menu::with_items(
        app,
        &[
            &show_item,
            &exit_guard,
            &PredefinedMenuItem::separator(app)?,
            &copy_env_item,
            &PredefinedMenuItem::separator(app)?,
            &login_item,
            &quit_item,
        ],
    )?;

    let snapshots = orch.watch_snapshots();
    let evaluations = orch.watch_eval_state();
    let initial = status::Indicator::from_snapshot(&snapshots.borrow());
    let reg_click = reg.clone();
    let reg_events = reg.clone();

    let tray = TrayIconBuilder::with_id(TRAY_ID)
        .icon_templated(initial.image(None))
        .menu(&initial_menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(move |tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                rect,
                ..
            } = event
            {
                toggle_tray_popover(tray.app_handle(), &reg_click, Some(rect));
            }
        })
        .on_menu_event(move |app_handle, event| {
            let o = orch.clone();
            let handle = app_handle.clone();
            let reg_cb = reg_events.clone();
            let id = event.id().as_ref().to_string();

            match id.as_str() {
                "show" => show_main_window(&handle, None),
                "exit_guard" => show_main_window(&handle, Some("exit")),
                "launch_at_login" => {
                    tauri::async_runtime::spawn(async move {
                        match reg_cb.set_login(&o, None).await {
                            Ok(enabled) => {
                                let _ = handle.emit("nodalroute://launch-at-login", enabled);
                            }
                            Err(error) => {
                                tracing::warn!("Cannot change login item: {error}");
                                show_main_window(&handle, Some("login-error"));
                            }
                        }
                    });
                }
                "mode_rule" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.set_routing_mode(RoutingMode::Rule).await;
                        reg_cb.request_rebuild();
                    });
                }
                "mode_global" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.set_routing_mode(RoutingMode::Global).await;
                        reg_cb.request_rebuild();
                    });
                }
                "mode_direct" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.set_routing_mode(RoutingMode::Direct).await;
                        reg_cb.request_rebuild();
                    });
                }
                "proxy_options" => show_main_window(&handle, Some("proxy-options")),
                "toggle_sysproxy" => {
                    tauri::async_runtime::spawn(async move {
                        let snap = o.get_snapshot().await;
                        if matches!(snap.system_proxy, SystemProxyState::Conflict { .. }) {
                            show_main_window(&handle, Some("proxy-options"));
                        } else if matches!(snap.system_proxy, SystemProxyState::Active { .. }) {
                            let _ = o.disable_system_proxy().await;
                        } else {
                            let _ = o.enable_system_proxy(Vec::new()).await;
                        }
                        reg_cb.request_rebuild();
                    });
                }
                "toggle_tun" => {
                    tauri::async_runtime::spawn(async move {
                        let snap = o.get_snapshot().await;
                        if matches!(
                            snap.tun,
                            TunState::Active { .. } | TunState::ResidualDetected { .. }
                        ) {
                            let _ = o.disable_tun().await;
                        } else if let Err(error) = o.enable_tun().await {
                            show_main_window(&handle, None);
                            let _ = handle.emit_to(
                                "main",
                                "nodalroute://tun-start-error",
                                crate::ApiError::from(error),
                            );
                        }
                        reg_cb.request_rebuild();
                    });
                }
                "copy_env" => {
                    tauri::async_runtime::spawn(async move {
                        let port = o.effective_mixed_port().await;
                        let cmd = build_proxy_env_export(port);
                        let _ = tokio::task::spawn_blocking(move || copy_text_to_clipboard(&cmd)).await;
                    });
                }
                "refresh_ai" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.probe_ai_readiness().await;
                    });
                }
                "open_dir" => {
                    tauri::async_runtime::spawn(async move {
                        let dir = o.data_dir().await;
                        let _ = tokio::task::spawn_blocking(move || open_directory_in_os(&dir)).await;
                    });
                }
                "restart_kernel" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = o.restart_kernel().await;
                        reg_cb.request_rebuild();
                    });
                }
                "panic" => show_main_window(&handle, Some("panic-confirmation")),
                "quit" => {
                    handle.exit(0);
                }
                other => {
                    if let Some(ProxyChoice {
                        controller_id,
                        group,
                        node,
                    }) = reg_cb.lookup_proxy(other)
                    {
                        tauri::async_runtime::spawn(async move {
                            let confirmed = o
                                .select_proxy_for_controller(&controller_id, &group, &node)
                                .await
                                .is_ok()
                                && o.get_proxies().await.is_ok_and(|ps| {
                                    ps.controller_id == controller_id
                                        && ps.groups.iter().any(|g| {
                                            g.name == group && g.now.as_ref() == Some(&node)
                                        })
                                });
                            if confirmed {
                                let _ = handle.emit_to("main", "nodalroute://proxy-changed", (&group, &node));
                            } else {
                                show_main_window(&handle, Some("proxy-switch-error"));
                            }
                            reg_cb.request_rebuild();
                        });
                    } else if other.starts_with("psel_") {
                        show_main_window(&handle, Some("proxy-switch-error"));
                    } else if let Some(profile_id) = reg_cb.lookup_profile(other) {
                        tauri::async_runtime::spawn(async move {
                            let _ = o.start_or_reload_profile(&profile_id).await;
                            reg_cb.request_rebuild();
                        });
                    }
                }
            }
        })
        .build(app)?;

    status::watch(tray, snapshots, evaluations, reg.english.subscribe(), initial);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_only_offers_selectors_and_keeps_the_global_exit_in_the_shortlist() {
        let group = |name: &str, ty: &str| ProxyGroupInfo {
            name: name.into(),
            group_type: ty.into(),
            all: vec!["A".into()],
            now: Some("A".into()),
            automatic: None,
            effective: None,
            follow: None,
        };
        let mut groups = vec![group("GLOBAL", "Fallback"), group("Auto", "URLTest")];
        groups.extend((0..6).map(|i| group(&format!("AI-{i}"), "Selector")));
        groups.push(group("Office", "selector"));
        let menu = tray_selectors(groups, Some("Office"));
        assert_eq!(menu.len(), 5);
        assert_eq!(menu[0].name, "Office");
        assert!(menu.iter().all(ProxyGroupInfo::is_selector));
        let menu = tray_selectors(vec![group("GLOBAL", "Selector")], Some("GLOBAL"));
        assert_eq!(menu[0].name, "GLOBAL");
        let mut generated = group("GLOBAL", "Selector");
        generated.follow = Some("Manual".into());
        generated.automatic = Some("Automatic".into());
        generated.all = vec!["Automatic".into(), "Manual".into(), "A".into()];
        let mut auto = group("Auto", "Selector");
        auto.automatic = Some("Private".into());
        let groups = vec![group("Manual", "Selector"), generated, auto];
        let menu = tray_selectors(groups.clone(), Some("GLOBAL"));
        assert_eq!(
            menu.iter().map(|g| &g.name).collect::<Vec<_>>(),
            ["GLOBAL", "Auto"]
        );
        let menu = tray_selectors(groups, None);
        assert_eq!(
            menu.iter().map(|g| &g.name).collect::<Vec<_>>(),
            ["Manual", "Auto"]
        );
    }
}
