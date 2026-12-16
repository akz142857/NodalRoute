//! Keep the overlay's native window buttons aligned after AppKit relayout.
use block2::RcBlock;
use objc2::{
    MainThreadMarker,
    rc::{Retained, Weak},
    runtime::{NSObjectProtocol, ProtocolObject},
};
use objc2_app_kit::{
    NSViewFrameDidChangeNotification, NSWindow, NSWindowButton,
    NSWindowDidExitFullScreenNotification, NSWindowStyleMask,
};
use objc2_foundation::{NSNotification, NSNotificationCenter};
use std::ptr::NonNull;

pub(crate) struct Observers([Retained<ProtocolObject<dyn NSObjectProtocol>>; 2]);

impl Observers {
    pub(crate) fn install(main: &tauri::WebviewWindow) -> Option<Self> {
        MainThreadMarker::new()?;
        // SAFETY: the main webview owns this NSWindow for the Ready callback.
        let window = unsafe { main.ns_window().ok()?.cast::<NSWindow>().as_ref()? };
        let close = window.standardWindowButton(NSWindowButton::CloseButton)?;
        // The initial page title may have changed before Ready.
        window.contentView()?.setNeedsDisplay(true);
        let weak = Weak::new(window);
        // AppKit can reset the buttons without invalidating Wry's parent view.
        // Request its normal draw pass so trafficLightPosition remains the only
        // source of geometry. Do not move buttons during fullscreen transitions.
        let redraw = RcBlock::new(move |_: NonNull<NSNotification>| {
            if let Some(w) = weak.load()
                && !w.styleMask().contains(NSWindowStyleMask::FullScreen)
                && let Some(content) = w.contentView()
            {
                content.setNeedsDisplay(true);
            }
        });
        let center = NSNotificationCenter::defaultCenter();
        close.setPostsFrameChangedNotifications(true);
        // SAFETY: these view/window notifications are posted on the main thread.
        // The center copies the block and we unregister both tokens on exit.
        unsafe {
            Some(Self([
                center.addObserverForName_object_queue_usingBlock(
                    Some(NSViewFrameDidChangeNotification),
                    Some(&close),
                    None,
                    &redraw,
                ),
                center.addObserverForName_object_queue_usingBlock(
                    Some(NSWindowDidExitFullScreenNotification),
                    Some(window),
                    None,
                    &redraw,
                ),
            ]))
        }
    }
}

impl Drop for Observers {
    fn drop(&mut self) {
        let center = NSNotificationCenter::defaultCenter();
        for token in &self.0 {
            // SAFETY: each token belongs to this center and is removed once.
            unsafe { center.removeObserver(token.as_ref()) };
        }
    }
}
