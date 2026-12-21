//! The OS may wake with the same interface, DNS and default route. In that
//! case SystemConfiguration does not necessarily publish a change.
use block2::RcBlock;
use objc2::{
    rc::Retained,
    runtime::{NSObjectProtocol, ProtocolObject},
};
use objc2_app_kit::{NSWorkspace, NSWorkspaceDidWakeNotification};
use objc2_foundation::NSNotification;
use orchestrator::Orchestrator;
use std::ptr::NonNull;

pub struct Observer(Retained<ProtocolObject<dyn NSObjectProtocol>>);

impl Observer {
    pub fn install(app: Orchestrator) -> Self {
        let callback = RcBlock::new(move |_: NonNull<NSNotification>| {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { app.invalidate_on_wake().await });
        });
        let center = NSWorkspace::sharedWorkspace().notificationCenter();
        // SAFETY: installed once from the main-thread Ready handler. AppKit
        // copies the block, whose only captured value is Send + Sync.
        unsafe {
            Self(center.addObserverForName_object_queue_usingBlock(
                Some(NSWorkspaceDidWakeNotification),
                None,
                None,
                &callback,
            ))
        }
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        // SAFETY: remove our token from its original notification center.
        unsafe {
            NSWorkspace::sharedWorkspace()
                .notificationCenter()
                .removeObserver(self.0.as_ref());
        }
    }
}
