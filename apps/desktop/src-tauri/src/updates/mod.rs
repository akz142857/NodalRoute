//! The WebView can request a transition, never choose a URL, key, path or payload.
#[cfg_attr(windows, path = "windows.rs")]
mod package;
mod source;
#[cfg(test)]
mod tests;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewWindow};
use tauri_plugin_updater::Update;
use tokio::sync::oneshot;

use crate::{AppState, tray};

pub const CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    #[default]
    Idle,
    Checking,
    Current,
    Available,
    Downloading,
    Verifying,
    Ready,
    Installing,
    Restoring,
    Installed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    Missing,
    Network,
    Manifest,
    Platform,
    TooLarge,
    Verification,
    Location,
    Busy,
    Protection,
    RouteChanged,
    SessionStorage,
    ProxyRestored,
    ProxyAuth,
    StopRestored,
    TunStop,
    Recovery,
    Install,
    InstallRecovery,
    Restart,
    RestartRecovery,
}

impl From<orchestrator::UpdateBlock> for Failure {
    fn from(block: orchestrator::UpdateBlock) -> Self {
        use orchestrator::UpdateBlock;
        match block {
            UpdateBlock::Busy => Self::Busy,
            UpdateBlock::Protection => Self::Protection,
            UpdateBlock::Network => Self::RouteChanged,
            UpdateBlock::Storage => Self::SessionStorage,
            UpdateBlock::ProxyRestored => Self::ProxyRestored,
            UpdateBlock::ProxyAuth => Self::ProxyAuth,
            UpdateBlock::StopRestored => Self::StopRestored,
            UpdateBlock::TunStop => Self::TunStop,
            UpdateBlock::Recovery => Self::Recovery,
        }
    }
}

#[derive(Clone, Default, Serialize)]
pub struct Status {
    revision: u64,
    phase: Phase,
    current: String,
    version: Option<String>,
    notes: Option<String>,
    checked_at: Option<String>,
    downloaded: usize,
    total: Option<u64>,
    error: Option<Failure>,
}

#[derive(Default)]
struct Session {
    status: Status,
    update: Option<Update>,
    verified: Option<Arc<Vec<u8>>>,
    cancel: Option<oneshot::Sender<()>>,
    exit_guard: Option<orchestrator::AppUpdateGuard>,
    background_checking: bool,
}

impl Session {
    fn transition(&mut self, phase: Phase, error: Option<Failure>) {
        self.status.phase = phase;
        self.status.error = error;
    }

    fn begin_check(&mut self, startup: bool) -> Result<(), &'static str> {
        if !matches!(
            self.status.phase,
            Phase::Idle | Phase::Current | Phase::Available
        ) || (startup && self.status.revision != 0)
        {
            return Err("busy");
        }
        self.update = None;
        self.status.version = None;
        self.status.notes = None;
        self.status.downloaded = 0;
        self.status.total = None;
        self.transition(Phase::Checking, None);
        Ok(())
    }

    fn finish_check(&mut self, result: Result<Option<Update>, Failure>) {
        self.status.checked_at = Some(chrono::Utc::now().to_rfc3339());
        match result {
            Ok(Some(update)) => {
                self.status.version = Some(update.version.clone());
                self.status.notes = update.body.clone();
                self.update = Some(update);
                self.transition(Phase::Available, None);
            }
            Ok(None) => self.transition(Phase::Current, None),
            Err(error) => self.transition(Phase::Idle, Some(error)),
        }
    }

    /// Starts a silent periodic background check without flickering the UI into `Checking`
    /// or clearing an already-discovered `Available` update.
    fn begin_background_check(&mut self) -> Option<u64> {
        if self.background_checking
            || !matches!(
                self.status.phase,
                Phase::Idle | Phase::Current | Phase::Available
            )
        {
            return None;
        }
        self.background_checking = true;
        Some(self.status.revision)
    }

    /// Applies the result of a periodic background check only if no manual transition
    /// occurred while the fetch was in flight. Transient errors are ignored silently so
    /// offline/sleep periods never wipe an available update or flash an error banner.
    fn finish_background_check(
        &mut self,
        start_revision: u64,
        result: Result<Option<Update>, Failure>,
    ) -> bool {
        self.background_checking = false;
        if self.status.revision != start_revision
            || !matches!(
                self.status.phase,
                Phase::Idle | Phase::Current | Phase::Available
            )
        {
            return false;
        }
        match result {
            Ok(Some(update)) => {
                self.status.checked_at = Some(chrono::Utc::now().to_rfc3339());
                self.status.version = Some(update.version.clone());
                self.status.notes = update.body.clone();
                self.update = Some(update);
                self.transition(Phase::Available, None);
                true
            }
            Ok(None) => {
                self.status.checked_at = Some(chrono::Utc::now().to_rfc3339());
                self.update = None;
                self.status.version = None;
                self.status.notes = None;
                self.transition(Phase::Current, None);
                true
            }
            Err(_) => false,
        }
    }

    fn finish_download(&mut self, result: Option<Result<Vec<u8>, Failure>>) -> Option<Vec<u8>> {
        // Cancellation can race the last HTTP chunk. An accepted cancel always wins.
        match (self.cancel.take(), result) {
            (Some(_), Some(Ok(bytes))) => {
                self.status.downloaded = bytes.len();
                self.transition(Phase::Verifying, None);
                Some(bytes)
            }
            (Some(_), Some(Err(error))) => {
                self.transition(Phase::Available, Some(error));
                None
            }
            _ => {
                self.transition(Phase::Available, None);
                None
            }
        }
    }
}

#[derive(Default)]
pub struct Updates(Mutex<Session>);

pub enum ExitAction {
    Cancel,
    Prepared,
    Prepare,
}

impl Updates {
    pub fn new(version: String) -> Self {
        let mut session = Session::default();
        session.status.current = version;
        Self(Mutex::new(session))
    }

    // A transition and its prerequisites are one critical section. Never hold it
    // across network I/O, blocking verification, installation or event delivery.
    fn change<T>(
        &self,
        app: &AppHandle,
        change: impl FnOnce(&mut Session) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        let (value, status) = {
            let mut session = self.0.lock().expect("update state");
            let value = change(&mut session)?;
            session.status.revision += 1;
            (value, session.status.clone())
        };
        let _ = app.emit_to("main", "nodalroute://app-update", status);
        Ok(value)
    }

    #[cfg(target_os = "macos")]
    pub fn hold_handoff(&self, guard: orchestrator::AppUpdateGuard) {
        self.0.lock().expect("update state").exit_guard = Some(guard);
    }

    #[cfg(target_os = "macos")]
    pub fn pending_manual_restart(&self) -> Option<String> {
        let session = self.0.lock().expect("update state");
        if session.status.phase == Phase::Installed
            && session.status.error == Some(Failure::Restart)
        {
            session.status.version.clone()
        } else {
            None
        }
    }

    pub fn exit_action(&self) -> ExitAction {
        let session = self.0.lock().expect("update state");
        if matches!(session.status.phase, Phase::Installing | Phase::Restoring) {
            return ExitAction::Cancel;
        }
        tray::mark_quitting();
        // A successful install already owns the operation lock on a stopped route.
        if session.exit_guard.is_some() {
            ExitAction::Prepared
        } else {
            ExitAction::Prepare
        }
    }
}

fn main_window(window: &WebviewWindow) -> Result<(), &'static str> {
    (window.label() == "main")
        .then_some(())
        .ok_or("main window required")
}

#[tauri::command]
pub fn app_update_status(window: WebviewWindow) -> Result<Status, &'static str> {
    main_window(&window)?;
    let updates = window.state::<Updates>();
    Ok(updates.0.lock().expect("update state").status.clone())
}

pub async fn check(app: &AppHandle, startup: bool) -> Result<(), &'static str> {
    let updates = app.state::<Updates>();
    updates.change(app, |session| session.begin_check(startup))?;
    let result = source::check(app).await;
    updates.change(app, |session| {
        session.finish_check(result);
        Ok(())
    })
}

pub async fn check_background(app: &AppHandle) {
    let updates = app.state::<Updates>();
    let start_rev = {
        let mut session = updates.0.lock().expect("update state");
        session.begin_background_check()
    };
    let Some(start_rev) = start_rev else {
        return;
    };
    let result = source::check(app).await;
    let emit = {
        let mut session = updates.0.lock().expect("update state");
        if session.finish_background_check(start_rev, result) {
            session.status.revision += 1;
            Some(session.status.clone())
        } else {
            None
        }
    };
    if let Some(status) = emit {
        let _ = app.emit_to("main", "nodalroute://app-update", status);
    }
}

pub fn spawn_periodic_checker(
    app: AppHandle,
    orch: orchestrator::Orchestrator,
) -> tauri::async_runtime::JoinHandle<()> {
    tauri::async_runtime::spawn(async move {
        let start = tokio::time::Instant::now() + CHECK_INTERVAL;
        let mut ticker = tokio::time::interval_at(start, CHECK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if !orch.get_settings().await.check_app_updates_on_startup {
                continue;
            }
            check_background(&app).await;
        }
    })
}

#[tauri::command]
pub async fn check_app_update(window: WebviewWindow) -> Result<(), &'static str> {
    main_window(&window)?;
    check(window.app_handle(), false).await
}

#[tauri::command]
pub async fn download_app_update(window: WebviewWindow) -> Result<(), &'static str> {
    main_window(&window)?;
    let app = window.app_handle();
    let updates = app.state::<Updates>();
    let (update, cancel) = updates.change(app, |s| {
        if s.status.phase != Phase::Available {
            return Err("no available update");
        }
        let update = s.update.clone().ok_or("missing update")?;
        let (tx, rx) = oneshot::channel();
        s.cancel = Some(tx);
        s.status.downloaded = 0;
        s.status.total = None;
        s.transition(Phase::Downloading, None);
        Ok((update, rx))
    })?;

    let mut last_event = Instant::now();
    let fetch = source::fetch(
        app,
        update.download_url.as_str(),
        source::MAX_PACKAGE,
        Duration::from_secs(1800),
        |downloaded, total| {
            if last_event.elapsed() >= Duration::from_millis(150) {
                last_event = Instant::now();
                let _ = updates.change(app, |s| {
                    s.status.downloaded = downloaded;
                    s.status.total = total;
                    Ok(())
                });
            }
        },
    );
    let result = tokio::select! {
        biased;
        _ = cancel => None,
        result = fetch => Some(result),
    };
    let bytes = updates.change(app, |s| Ok(s.finish_download(result)))?;
    let Some(bytes) = bytes else { return Ok(()) };
    let identifier = app.config().identifier.clone();
    let verified = tokio::task::spawn_blocking(move || {
        update.verify(&bytes).ok()?;
        package::validate(&bytes, &update.version, &identifier).ok()?;
        Some(Arc::new(bytes))
    })
    .await
    .ok()
    .flatten();

    updates.change(app, |s| {
        s.verified = verified;
        if s.verified.is_some() {
            s.transition(Phase::Ready, None);
        } else {
            s.transition(Phase::Available, Some(Failure::Verification));
        }
        Ok(())
    })
}

#[tauri::command]
pub fn cancel_app_update(window: WebviewWindow) -> Result<(), &'static str> {
    main_window(&window)?;
    let updates = window.state::<Updates>();
    if let Some(cancel) = updates.0.lock().expect("update state").cancel.take() {
        let _ = cancel.send(());
    }
    Ok(())
}

#[tauri::command]
pub async fn install_app_update(window: WebviewWindow) -> Result<(), &'static str> {
    main_window(&window)?;
    let app = window.app_handle();
    let updates = app.state::<Updates>();
    let (update, bytes) = updates.change(app, |s| {
        if s.status.phase != Phase::Ready || tray::is_quitting() {
            return Err("not ready");
        }
        let update = s.update.clone().ok_or("missing update")?;
        let bytes = s.verified.clone().ok_or("missing verified package")?;
        s.transition(Phase::Installing, None);
        Ok((update, bytes))
    })?;

    let result = async {
        // Check that replacement is possible before interrupting a working route.
        let exe = std::env::current_exe().map_err(|_| Failure::Location)?;
        let bundle = package::installed_bundle(&exe)?;
        app.state::<orchestrator::local_ai::Access>().prepare_exit().await;
        let guard = app
            .state::<AppState>()
            .orch
            .reserve_app_update_checked(&update.version)
            .await?;
        // Tauri re-verifies the payload, then swaps the bundle or hands off to NSIS.
        let version = update.version.clone();
        let installed = tokio::task::spawn_blocking(move || update.install(bytes.as_slice())).await;
        let replaced = matches!(installed, Ok(Ok(())));
        if replaced {
            let root = app.state::<AppState>().orch.data_dir().await;
            let launched =
                tokio::task::spawn_blocking(move || package::relaunch(&bundle, &root, &version))
                    .await;
            if matches!(launched, Ok(Ok(()))) {
                return Ok::<_, Failure>(guard);
            }
        }
        let _ = updates.change(app, |s| {
            s.transition(Phase::Restoring, None);
            Ok(())
        });
        Err(if replaced {
            if guard.recover_after_restart_failure(exe).await {
                Failure::Restart
            } else {
                Failure::RestartRecovery
            }
        } else if guard.rollback().await {
            Failure::Install
        } else {
            Failure::InstallRecovery
        })
    }
    .await;

    let restart = updates.change(app, |s| {
        match result {
            Err(error @ (Failure::Restart | Failure::RestartRecovery)) => {
                s.verified = None;
                s.transition(Phase::Installed, Some(error));
            }
            Err(error) => s.transition(Phase::Ready, Some(error)),
            Ok(guard) => {
                s.verified = None;
                s.exit_guard = Some(guard);
                s.transition(Phase::Installed, None);
                return Ok(true);
            }
        }
        Ok(false)
    })?;
    if restart {
        app.exit(0);
    }
    Ok(())
}

#[tauri::command]
pub async fn open_app_releases(window: WebviewWindow) -> Result<(), &'static str> {
    main_window(&window)?;
    crate::open_public_page(source::RELEASES).await
}
