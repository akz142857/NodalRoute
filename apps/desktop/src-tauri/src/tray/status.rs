use std::sync::Arc;
use std::time::{Duration, Instant};

use core_model::{
    EvalStateSnapshot, KernelState, RoutingMode, RuntimeSnapshot, SystemProxyState, TunState,
};
use tauri::{image::Image, tray::TrayIcon};
use tokio::sync::watch::Receiver;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Indicator {
    Idle,
    Local,
    Routed,
}

// One pulse travels along the N. Only the nodes change during the pulse.
const STEP: Duration = Duration::from_millis(50);
const PULSE: [f32; 8] = [0.0, 0.35, 0.8, 1.0, 0.8, 0.5, 0.22, 0.06];
const OFFSET: usize = 5;
const FRAMES: usize = OFFSET + PULSE.len();

struct Animation {
    state: Indicator,
    started: Option<Instant>,
}

impl Animation {
    fn frame(
        &mut self,
        next: Indicator,
        now: Instant,
        reduced: impl FnOnce() -> bool,
    ) -> Option<usize> {
        if next != self.state {
            self.state = next;
            self.started = (next == Indicator::Routed && !reduced()).then_some(now);
        }
        let elapsed = now.duration_since(self.started?);
        if elapsed >= STEP * FRAMES as u32 {
            self.started = None;
            return None;
        }
        Some((elapsed.as_millis() / STEP.as_millis()) as usize)
    }
}

impl Indicator {
    pub(super) fn from_snapshot(snap: &RuntimeSnapshot) -> Self {
        if snap.traffic_routed {
            Self::Routed
        } else if snap.kernel_ready || snap.tun_proxy_ready {
            Self::Local
        } else {
            Self::Idle
        }
    }

    pub(super) fn image(self, frame: Option<usize>) -> Image<'static> {
        let base = match self {
            Self::Routed => tauri::include_image!("icons/route/tray.png"),
            _ => tauri::include_image!("icons/route/tray-disconnected.png"),
        };
        let frame = frame.filter(|&i| self == Self::Routed && i < FRAMES);
        let mut pixels = match (self, frame) {
            (Self::Idle, _) | (Self::Routed, None) => return base,
            _ => base.rgba().to_vec(),
        };
        // Coordinates in the 44 px template. Keep the stroke and padding untouched.
        let width = base.width() as usize;
        let mut node = |cx: f32, cy: f32, radius: f32, alpha: f32| {
            for (i, pixel) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let dx = (i % width) as f32 + 0.5 - cx;
                let dy = (i / width) as f32 + 0.5 - cy;
                let distance = (dx * dx + dy * dy).sqrt();
                if distance < 6.0 {
                    let coverage = (radius + 0.5 - distance).clamp(0.0, 1.0);
                    pixel[3] = (255.0 * alpha * coverage).round() as u8;
                }
            }
        };
        if let Some(i) = frame {
            let left = PULSE.get(i).copied().unwrap_or_default();
            let right = PULSE[i.saturating_sub(OFFSET)];
            node(8.5, 34.0, 3.0 + 2.0 * left, 1.0);
            node(
                35.5,
                10.0,
                3.0 + 2.0 * right,
                if i < OFFSET { 0.35 } else { 1.0 },
            );
        } else {
            node(8.5, 34.0, 3.75, 1.0);
        }
        Image::new_owned(pixels, base.width(), base.height())
    }
}

fn reduce_motion() -> bool {
    #[cfg(target_os = "macos")]
    {
        objc2_app_kit::NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion()
    }
    #[cfg(not(target_os = "macos"))]
    false
}

fn status_text(snap: &RuntimeSnapshot, english: bool) -> String {
    let label = |zh: &'static str, en: &'static str| if english { en } else { zh };
    if snap.traffic_routed {
        let path = if matches!(snap.tun, TunState::Active { .. }) && snap.tun_issue.is_none() {
            label("TUN 已接管", "TUN active")
        } else {
            label("系统代理已接管", "System proxy active")
        };
        let mode = match snap.routing_mode {
            RoutingMode::Rule => label("规则分流", "Rule"),
            RoutingMode::Global => label("全局代理", "Global"),
            RoutingMode::Direct => label("全局直连", "Direct"),
        };
        return format!("{path} · {mode}");
    }
    match (&snap.tun, &snap.kernel) {
        _ if snap.tun_issue.is_some() => label("TUN 连接异常", "TUN connection issue"),
        (TunState::ResidualDetected { .. }, _) => label("TUN 待清理", "TUN cleanup required"),
        (TunState::Installing, _) => label("正在准备 TUN…", "Preparing TUN…"),
        (_, KernelState::WaitingForPort { port }) => {
            return if english {
                format!("Waiting for port {port} to be released")
            } else {
                format!("正在等待端口 {port} 释放")
            };
        }
        (_, KernelState::Validating { .. }) => label("正在校验配置…", "Validating profile…"),
        (_, KernelState::Starting { .. }) => label("正在启动内核…", "Starting core…"),
        (_, KernelState::RollingBack { .. }) => label("正在恢复上次配置…", "Restoring profile…"),
        (_, KernelState::Error { .. }) => label("内核运行异常", "Core error"),
        _ if matches!(snap.system_proxy, SystemProxyState::Conflict { .. }) => label(
            "系统代理已更改 · 未接管",
            "System proxy changed · Unmanaged",
        ),
        _ if snap.kernel_ready || snap.tun_proxy_ready => {
            label("内核就绪 · 未接管", "Core ready · Unmanaged")
        }
        _ => label("待机 · 未连接", "Idle · Disconnected"),
    }
    .to_owned()
}

#[cfg(test)]
mod tests;

fn tooltip(snap: &RuntimeSnapshot, eval: &EvalStateSnapshot, english: bool) -> String {
    let status = status_text(snap, english);
    match &eval.report {
        Some(report) => format!(
            "NodalRoute · {status}\nNet {} · Claude {} · GPT {} · Gemini {} · AGY {} ({})",
            report.network_score,
            report.claude_score,
            report.gpt_score,
            report.gemini_score,
            report.antigravity_score,
            eval.engine_version,
        ),
        None => format!("NodalRoute · {status}"),
    }
}

// One writer keeps icon and tooltip in sync, independently of native menu I/O.
pub(super) fn watch(
    tray: TrayIcon,
    mut snapshots: Receiver<RuntimeSnapshot>,
    mut evaluations: Receiver<Arc<EvalStateSnapshot>>,
    mut english: Receiver<bool>,
    initial: Indicator,
) {
    tauri::async_runtime::spawn(async move {
        let mut last_tip = String::new();
        let mut shown = (initial, None);
        let mut animation = Animation {
            state: initial,
            started: None,
        };
        loop {
            // Release all watch borrows before making a blocking AppKit call.
            let snap = snapshots.borrow_and_update().clone();
            let next = Indicator::from_snapshot(&snap);
            let frame = animation.frame(next, Instant::now(), reduce_motion);
            if shown != (next, frame) {
                if let Err(error) = tray.set_icon_templated(Some(next.image(frame))) {
                    tracing::warn!("Cannot update tray icon: {error}");
                } else {
                    shown = (next, frame);
                }
            }
            let tip = tooltip(
                &snap,
                &evaluations.borrow_and_update(),
                *english.borrow_and_update(),
            );
            if tip != last_tip && tray.set_tooltip(Some(&tip)).is_ok() {
                last_tip = tip;
            }
            let changed = tokio::select! {
                result = snapshots.changed() => result,
                result = evaluations.changed() => result,
                result = english.changed() => result,
                _ = tokio::time::sleep(STEP), if frame.is_some() => continue,
            };
            if changed.is_err() {
                break;
            }
        }
    });
}
