//! Run on macOS with cargo run -p nodalroute-desktop --example check_titlebar.
//! Use the real window configuration with a blank page and no proxy backend.
#[cfg(target_os = "macos")]
#[path = "../src/titlebar.rs"]
mod titlebar;

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() {
    use tauri::{
        Manager,
        test::{mock_context, noop_assets},
    };
    let mut context = mock_context(noop_assets());
    let mut config: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    let window = &mut config["app"]["windows"][0];
    window["url"] = serde_json::json!("about:blank");
    window["title"] = serde_json::json!("Titlebar test");
    context.config_mut().identifier = "com.claycosmos.nodalroute.titlebar-test".into();
    context
        .config_mut()
        .app
        .windows
        .push(serde_json::from_value(window.take()).unwrap());
    let mut observer = None;
    tauri::Builder::default()
        .build(context)
        .unwrap()
        .run(move |handle, event| match event {
            tauri::RunEvent::Ready => {
                let main = handle.get_webview_window("main").unwrap();
                observer = titlebar::Observers::install(&main);
                let app = handle.clone();
                std::thread::spawn(move || {
                    let result =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(&main)));
                    app.exit(if result.is_ok() { 0 } else { 1 });
                });
            }
            tauri::RunEvent::Exit => drop(observer.take()),
            _ => {}
        });
}

#[cfg(target_os = "macos")]
fn check(main: &tauri::WebviewWindow) {
    use objc2_app_kit::{NSWindow, NSWindowButton};
    use objc2_foundation::NSString;
    use std::time::Duration;
    use tauri::{LogicalSize, Manager, Theme};

    for stage in [
        "launch",
        "small",
        "native title",
        "large",
        "hide/show",
        "light",
        "dark",
    ] {
        match stage {
            "small" => main.set_size(LogicalSize::new(880., 600.)).unwrap(),
            // AppKit resets the button frames here. Tauri's own set_title
            // reapplies the inset immediately and would mask the regression.
            "native title" => main
                .with_webview(|webview| {
                    // SAFETY: the WebView callback owns a live window on the main thread.
                    let window = unsafe { &*webview.ns_window().cast::<NSWindow>() };
                    window.setTitle(&NSString::from_str("Updated native title"));
                })
                .unwrap(),
            "large" => main.set_size(LogicalSize::new(1080., 890.)).unwrap(),
            "hide/show" => {
                main.hide().unwrap();
                main.show().unwrap();
            }
            "light" => main.app_handle().set_theme(Some(Theme::Light)),
            "dark" => main.app_handle().set_theme(Some(Theme::Dark)),
            _ => (),
        }
        std::thread::sleep(Duration::from_millis(250));
        let (tx, rx) = std::sync::mpsc::channel();
        main.with_webview(move |webview| {
            // SAFETY: same main-thread callback as above.
            let window = unsafe { &*webview.ns_window().cast::<NSWindow>() };
            let frames = [
                NSWindowButton::CloseButton,
                NSWindowButton::MiniaturizeButton,
                NSWindowButton::ZoomButton,
            ]
            .map(|kind| {
                let button = window.standardWindowButton(kind)?;
                let rect = button.convertRect_toView(button.bounds(), None);
                let y = window.frame().size.height - rect.origin.y - rect.size.height / 2.;
                Some((rect.origin.x, y))
            });
            let _ = tx.send(frames);
        })
        .unwrap();
        let frames = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        println!("{stage}: {frames:?}");
        let [(x, _), _, _] = frames.map(Option::unwrap);
        assert!((x - 16.).abs() <= 0.5, "{stage}");
        // SidebarVersion and the main toolbar are both 48 points high.
        assert!(
            frames
                .into_iter()
                .all(|f| (f.unwrap().1 - 24.).abs() <= 0.5),
            "{stage}"
        );
    }
}
