use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::timeout;

const MAX_BATCH: usize = 64;
const MAX_CACHE_ENTRIES: usize = 512;
const RENDER_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct CacheState {
    entries: HashMap<String, Option<String>>,
    order: VecDeque<String>,
    in_flight: HashMap<String, watch::Sender<bool>>,
}

impl CacheState {
    fn insert_bounded(&mut self, key: String, value: Option<String>) {
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.entries.len() >= MAX_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }
}

#[derive(Default)]
pub struct AppIconCache {
    state: Mutex<CacheState>,
}

/// Ensures `in_flight` notifications are always released even if a blocking render
/// panics or times out.
struct FlightCleanup {
    cache: Arc<AppIconCache>,
    keys: Vec<String>,
}

impl Drop for FlightCleanup {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        let mut st = self.cache.state.lock().unwrap_or_else(|e| e.into_inner());
        for key in self.keys.drain(..) {
            if let Some(tx) = st.in_flight.remove(&key) {
                let _ = tx.send(true);
            }
        }
    }
}

impl AppIconCache {
    /// Resolves icons strictly from backend-recorded `.app` bundle paths and canonicalized
    /// local macOS application directories. Deduplicates concurrent renders and bounds
    /// cache size via FIFO eviction.
    pub async fn resolve_batch(
        self: &Arc<Self>,
        apps: Vec<String>,
        trusted_bundles: HashMap<String, String>,
    ) -> HashMap<String, String> {
        let mut out = HashMap::new();
        let mut to_render = Vec::new();
        let mut waits = Vec::new();
        let mut seen_apps = HashSet::new();

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for app in apps.into_iter().take(MAX_BATCH) {
                if app.is_empty() || !seen_apps.insert(app.clone()) {
                    continue;
                }
                let trusted = trusted_bundles.get(&app).map(String::as_str);
                let key = cache_key(&app, trusted);
                if let Some(cached) = st.entries.get(&key) {
                    if let Some(uri) = cached {
                        out.insert(app, uri.clone());
                    }
                } else if let Some(tx) = st.in_flight.get(&key) {
                    waits.push((app, key, tx.subscribe()));
                } else {
                    let (tx, _) = watch::channel(false);
                    st.in_flight.insert(key.clone(), tx);
                    to_render.push((key, app, trusted.map(ToOwned::to_owned)));
                }
            }
        }

        if !to_render.is_empty() {
            let mut cleanup = FlightCleanup {
                cache: self.clone(),
                keys: to_render.iter().map(|(k, _, _)| k.clone()).collect(),
            };
            let work = to_render;
            let rendered = timeout(
                RENDER_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    work.into_iter()
                        .map(|(key, app, trusted)| {
                            let uri = render_icon_for_app(&app, trusted.as_deref());
                            (key, app, uri)
                        })
                        .collect::<Vec<_>>()
                }),
            )
            .await;

            if let Ok(Ok(results)) = rendered {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                for (key, app, uri) in results {
                    if let Some(data_url) = &uri {
                        out.insert(app, data_url.clone());
                    }
                    st.insert_bounded(key.clone(), uri);
                    if let Some(tx) = st.in_flight.remove(&key) {
                        let _ = tx.send(true);
                    }
                }
                cleanup.keys.clear();
            }
            drop(cleanup);
        }

        if !waits.is_empty() {
            let _ = timeout(RENDER_TIMEOUT, async {
                for (_, _, rx) in &mut waits {
                    let _ = rx.wait_for(|&done| done).await;
                }
            })
            .await;
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for (app, key, _) in waits {
                if let Some(Some(uri)) = st.entries.get(&key) {
                    out.insert(app, uri.clone());
                }
            }
        }

        out
    }
}

fn cache_key(app: &str, bundle_path: Option<&str>) -> String {
    match bundle_path {
        Some(p) if !p.is_empty() => format!("{app}\0{p}"),
        _ => app.to_owned(),
    }
}

#[cfg(target_os = "macos")]
fn render_icon_for_app(app: &str, bundle_path: Option<&str>) -> Option<String> {
    let path = resolve_bundle_path(app, bundle_path)?;
    render_bundle_icon_data_url(&path)
}

#[cfg(not(target_os = "macos"))]
fn render_icon_for_app(_app: &str, _bundle_path: Option<&str>) -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
fn allowed_app_roots() -> (Vec<std::path::PathBuf>, Vec<std::path::PathBuf>) {
    use std::path::PathBuf;

    let mut raw = vec![
        PathBuf::from("/Applications"),
        PathBuf::from("/System/Applications"),
        PathBuf::from("/System/Cryptexes/App/System/Applications"),
        PathBuf::from("/System/Volumes/Preboot/Cryptexes/App/System/Applications"),
        PathBuf::from("/System/Library/CoreServices"),
    ];
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        raw.push(PathBuf::from(home).join("Applications"));
    }
    let canonical = raw
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .collect();
    (raw, canonical)
}

#[cfg(target_os = "macos")]
fn resolve_bundle_path(app: &str, trusted_bundle: Option<&str>) -> Option<std::path::PathBuf> {
    use std::path::{Component, Path, PathBuf};

    let (raw_roots, canonical_roots) = allowed_app_roots();

    let validate = |candidate: &Path| -> Option<PathBuf> {
        if !candidate.is_absolute()
            || candidate
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return None;
        }
        // Lexical pre-check avoids touching untrusted or automounted roots like /Volumes.
        if !raw_roots.iter().any(|root| candidate.starts_with(root)) {
            return None;
        }
        let ext = candidate.extension().and_then(|e| e.to_str())?;
        if !ext.eq_ignore_ascii_case("app") {
            return None;
        }
        let meta = std::fs::symlink_metadata(candidate).ok()?;
        if meta.is_symlink() || !meta.is_dir() {
            return None;
        }
        // Canonical check blocks ancestor-directory symlink escapes.
        let canonical = std::fs::canonicalize(candidate).ok()?;
        if !canonical_roots
            .iter()
            .any(|root| canonical.starts_with(root))
        {
            return None;
        }
        let canonical_ext = canonical.extension().and_then(|e| e.to_str())?;
        if !canonical_ext.eq_ignore_ascii_case("app") {
            return None;
        }
        let plist = canonical.join("Contents").join("Info.plist");
        let plist_meta = std::fs::symlink_metadata(&plist).ok()?;
        if plist_meta.is_symlink() || !plist_meta.is_file() {
            return None;
        }
        Some(canonical)
    };

    if let Some(raw) = trusted_bundle.map(str::trim).filter(|s| !s.is_empty())
        && let Some(valid) = validate(Path::new(raw))
    {
        return Some(valid);
    }

    if app.is_empty()
        || app.contains('/')
        || app.contains('\\')
        || app.contains('\0')
        || app == "."
        || app == ".."
    {
        return None;
    }

    let bundle_name = format!("{app}.app");
    let mut probe_dirs = raw_roots.clone();
    probe_dirs.push(PathBuf::from("/System/Applications/Utilities"));
    for dir in probe_dirs {
        if let Some(valid) = validate(&dir.join(&bundle_name)) {
            return Some(valid);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn render_bundle_icon_data_url(bundle: &std::path::Path) -> Option<String> {
    use objc2::AnyThread;
    use objc2::rc::autoreleasepool;
    use objc2_app_kit::{
        NSBitmapImageFileType, NSBitmapImageRep, NSCalibratedRGBColorSpace,
        NSCompositingOperation, NSGraphicsContext, NSWorkspace,
    };
    use objc2_foundation::{
        NSDataBase64EncodingOptions, NSDictionary, NSPoint, NSRect, NSSize, NSString,
    };

    const ICON_PX: isize = 48;

    let path_str = bundle.to_str()?;
    autoreleasepool(|_| {
        let ns_path = NSString::from_str(path_str);
        let workspace = NSWorkspace::sharedWorkspace();
        let image = workspace.iconForFile(&ns_path);

        // SAFETY: Passing a null `planes` pointer allocates an RGBA bitmap buffer
        // managed by `NSBitmapImageRep` with valid 48x48 dimensions.
        let rep = unsafe {
            NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
                NSBitmapImageRep::alloc(),
                std::ptr::null_mut(),
                ICON_PX,
                ICON_PX,
                8,
                4,
                true,
                false,
                NSCalibratedRGBColorSpace,
                0,
                0,
            )
        }?;

        let ctx = NSGraphicsContext::graphicsContextWithBitmapImageRep(&rep)?;
        NSGraphicsContext::saveGraphicsState_class();
        NSGraphicsContext::setCurrentContext(Some(&ctx));

        let dst = NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(ICON_PX as f64, ICON_PX as f64),
        );
        let zero = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(0.0, 0.0));
        image.drawInRect_fromRect_operation_fraction(
            dst,
            zero,
            NSCompositingOperation::SourceOver,
            1.0,
        );
        ctx.flushGraphics();
        NSGraphicsContext::restoreGraphicsState_class();

        let empty_props = NSDictionary::new();
        // SAFETY: `empty_props` is a valid empty dictionary for PNG encoding.
        let png = unsafe {
            rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &empty_props)
        }?;
        if png.is_empty() {
            return None;
        }
        let b64 = png.base64EncodedStringWithOptions(NSDataBase64EncodingOptions::empty());
        Some(format!("data:image/png;base64,{b64}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_eviction_keeps_recent_entries_without_clearing_cache() {
        let mut st = CacheState::default();
        for i in 0..=MAX_CACHE_ENTRIES {
            st.insert_bounded(format!("app-{i}"), Some(format!("uri-{i}")));
        }
        assert_eq!(st.entries.len(), MAX_CACHE_ENTRIES);
        assert!(!st.entries.contains_key("app-0"));
        assert!(st.entries.contains_key("app-1"));
        assert!(st.entries.contains_key(&format!("app-{MAX_CACHE_ENTRIES}")));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn renders_valid_png_and_rejects_untrusted_roots_and_symlinks() {
        let cache = Arc::new(AppIconCache::default());
        let dir = tempfile::tempdir().unwrap();
        let symlink_bundle = dir.path().join("Link.app");
        let _ = std::os::unix::fs::symlink("/Applications/Safari.app", &symlink_bundle);

        let mut trusted = HashMap::new();
        trusted.insert(
            "Link".into(),
            symlink_bundle.to_string_lossy().into_owned(),
        );
        trusted.insert("VolumeApp".into(), "/Volumes/Untrusted/Evil.app".into());
        trusted.insert("../etc/passwd".into(), "/etc/passwd".into());

        let result = cache
            .resolve_batch(
                vec![
                    "Safari".into(),
                    "Calculator".into(),
                    "Link".into(),
                    "VolumeApp".into(),
                    "../etc/passwd".into(),
                ],
                trusted,
            )
            .await;
        let uri = result
            .get("Safari")
            .expect("expected Safari icon via Cryptex root");
        assert!(uri.starts_with("data:image/png;base64,iVBORw0KGgo"));
        assert!(!result.contains_key("Link"));
        assert!(!result.contains_key("VolumeApp"));
        assert!(!result.contains_key("../etc/passwd"));
    }

    #[tokio::test]
    async fn in_flight_waiter_does_not_hang_if_sender_completes_first() {
        let cache = Arc::new(AppIconCache::default());
        let (tx, _) = watch::channel(false);
        {
            let mut st = cache.state.lock().unwrap();
            st.in_flight.insert("PendingApp".into(), tx.clone());
        }
        let waiter = cache.clone();
        let handle = tokio::spawn(async move {
            waiter
                .resolve_batch(vec!["PendingApp".into()], HashMap::new())
                .await
        });
        // Complete before or during wait: watch channel never loses the completion signal.
        {
            let mut st = cache.state.lock().unwrap();
            st.insert_bounded("PendingApp".into(), Some("data:image/png;base64,AA==".into()));
            if let Some(sender) = st.in_flight.remove("PendingApp") {
                let _ = sender.send(true);
            }
        }
        let resolved = timeout(Duration::from_millis(500), handle)
            .await
            .expect("waiter must not stall until RENDER_TIMEOUT")
            .unwrap();
        assert_eq!(
            resolved.get("PendingApp").map(String::as_str),
            Some("data:image/png;base64,AA==")
        );
    }
}
