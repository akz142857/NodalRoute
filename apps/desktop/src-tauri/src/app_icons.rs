use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::timeout;

const MAX_BATCH: usize = 64;
const MAX_APP_KEY_BYTES: usize = 256;
const MAX_CACHE_ENTRIES: usize = 512;
const RENDER_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_ICON_PX: u32 = 48;
const HERO_ICON_PX: u32 = 128;

fn normalize_icon_px(size_px: Option<u32>) -> u32 {
    match size_px {
        Some(px) if px > DEFAULT_ICON_PX => HERO_ICON_PX,
        _ => DEFAULT_ICON_PX,
    }
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<String, Option<Arc<str>>>,
    order: VecDeque<String>,
    in_flight: HashMap<String, watch::Sender<bool>>,
}

impl CacheState {
    fn insert_bounded(&mut self, key: String, value: Option<Arc<str>>) {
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

/// Ensures `in_flight` watchers are always released even if a blocking render
/// panics or times out before completing all items.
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
    /// local macOS application directories. Hoists root canonicalization once per batch,
    /// commits each icon incrementally as it renders, and deduplicates concurrent waiters
    /// via a loss-free watch channel (Invariant T8).
    pub async fn resolve_batch(
        self: &Arc<Self>,
        apps: Vec<String>,
        trusted_bundles: HashMap<String, String>,
        size_px: Option<u32>,
    ) -> HashMap<String, String> {
        let icon_px = normalize_icon_px(size_px);
        let mut out = HashMap::new();
        let mut to_render = Vec::new();
        let mut waits = Vec::new();
        let mut seen_apps = HashSet::new();

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for app in apps.into_iter().take(MAX_BATCH) {
                if app.is_empty()
                    || app.len() > MAX_APP_KEY_BYTES
                    || app.chars().any(char::is_control)
                    || !seen_apps.insert(app.clone())
                {
                    continue;
                }
                let trusted = trusted_bundles.get(&app).map(String::as_str);
                let key = cache_key(&app, trusted, icon_px);
                let plain_key = cache_key(&app, None, icon_px);
                if let Some(cached) = st
                    .entries
                    .get(&key)
                    .or_else(|| st.entries.get(&plain_key).filter(|v| v.is_some()))
                {
                    if let Some(uri) = cached {
                        out.insert(app, uri.to_string());
                    }
                } else if let Some(tx) = st.in_flight.get(&key) {
                    waits.push((app, key, tx.subscribe()));
                } else {
                    let (tx, _) = watch::channel(false);
                    st.in_flight.insert(key.clone(), tx);
                    to_render.push((key, plain_key, app, trusted.map(ToOwned::to_owned)));
                }
            }
        }

        if !to_render.is_empty() {
            let rendered_keys: Vec<(String, String)> = to_render
                .iter()
                .map(|(k, _, app, _)| (app.clone(), k.clone()))
                .collect();
            let cache_for_task = self.clone();
            let handle = tokio::task::spawn_blocking(move || {
                let mut cleanup = FlightCleanup {
                    cache: cache_for_task.clone(),
                    keys: to_render.iter().map(|(k, _, _, _)| k.clone()).collect(),
                };
                #[cfg(target_os = "macos")]
                let roots = AllowedRoots::discover();
                for (key, plain_key, app, trusted) in to_render {
                    #[cfg(target_os = "macos")]
                    let uri: Option<Arc<str>> = roots
                        .resolve_bundle_path(&app, trusted.as_deref())
                        .and_then(|path| render_bundle_icon_data_url(&path, icon_px as isize))
                        .map(Arc::<str>::from);
                    #[cfg(not(target_os = "macos"))]
                    let uri: Option<Arc<str>> = {
                        let _ = (&app, &trusted, icon_px);
                        None
                    };
                    let mut st = cache_for_task
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if uri.is_some() && key != plain_key {
                        st.insert_bounded(plain_key, uri.clone());
                    }
                    st.insert_bounded(key.clone(), uri);
                    if let Some(tx) = st.in_flight.remove(&key) {
                        let _ = tx.send(true);
                    }
                    cleanup.keys.retain(|k| k != &key);
                }
            });
            // Even if the batch times out midway, every icon completed so far is already cached.
            let _ = timeout(RENDER_TIMEOUT, handle).await;
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for (app, key) in rendered_keys {
                if let Some(Some(uri)) = st.entries.get(&key) {
                    out.insert(app, uri.to_string());
                }
            }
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
                    out.insert(app, uri.to_string());
                }
            }
        }

        out
    }
}

fn cache_key(app: &str, bundle_path: Option<&str>, size_px: u32) -> String {
    match bundle_path {
        Some(p) if !p.is_empty() => format!("{size_px}\0{app}\0{p}"),
        _ => format!("{size_px}\0{app}"),
    }
}

#[cfg(target_os = "macos")]
struct AllowedRoots {
    raw: Vec<std::path::PathBuf>,
    canonical: Vec<std::path::PathBuf>,
}

#[cfg(target_os = "macos")]
impl AllowedRoots {
    fn discover() -> Self {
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
        Self { raw, canonical }
    }

    fn validate(&self, candidate: &std::path::Path) -> Option<std::path::PathBuf> {
        use std::path::Component;
        if !candidate.is_absolute()
            || candidate
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            || !self.raw.iter().any(|root| candidate.starts_with(root))
        {
            return None;
        }
        if !candidate
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            return None;
        }
        let meta = std::fs::symlink_metadata(candidate).ok()?;
        if meta.is_symlink() || !meta.is_dir() {
            return None;
        }
        let canonical = std::fs::canonicalize(candidate).ok()?;
        if !self
            .canonical
            .iter()
            .any(|root| canonical.starts_with(root))
            || !canonical
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            return None;
        }
        let plist = canonical.join("Contents").join("Info.plist");
        let plist_meta = std::fs::symlink_metadata(&plist).ok()?;
        (!plist_meta.is_symlink() && plist_meta.is_file()).then_some(canonical)
    }

    fn resolve_bundle_path(
        &self,
        app: &str,
        trusted_bundle: Option<&str>,
    ) -> Option<std::path::PathBuf> {
        if let Some(raw) = trusted_bundle.map(str::trim).filter(|s| !s.is_empty())
            && let Some(valid) = self.validate(std::path::Path::new(raw))
        {
            return Some(valid);
        }
        if app.is_empty()
            || app.contains(['/', '\\', '\0'])
            || matches!(app, "." | "..")
        {
            return None;
        }
        let bundle_name = format!("{app}.app");
        for dir in self
            .raw
            .iter()
            .map(std::path::Path::new)
            .chain(std::iter::once(std::path::Path::new(
                "/System/Applications/Utilities",
            )))
        {
            if let Some(valid) = self.validate(&dir.join(&bundle_name)) {
                return Some(valid);
            }
        }
        None
    }
}

#[cfg(target_os = "macos")]
fn render_bundle_icon_data_url(bundle: &std::path::Path, icon_px: isize) -> Option<String> {
    use objc2::AnyThread;
    use objc2::rc::autoreleasepool;
    use objc2_app_kit::{
        NSBitmapImageFileType, NSBitmapImageRep, NSCalibratedRGBColorSpace,
        NSCompositingOperation, NSGraphicsContext, NSWorkspace,
    };
    use objc2_foundation::{
        NSDataBase64EncodingOptions, NSDictionary, NSPoint, NSRect, NSSize, NSString,
    };

    let path_str = bundle.to_str()?;
    autoreleasepool(|_| {
        let ns_path = NSString::from_str(path_str);
        let image = NSWorkspace::sharedWorkspace().iconForFile(&ns_path);

        // SAFETY: Passing a null `planes` pointer allocates an RGBA bitmap buffer
        // managed by `NSBitmapImageRep` with valid `icon_px`x`icon_px` dimensions.
        let rep = unsafe {
            NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
                NSBitmapImageRep::alloc(),
                std::ptr::null_mut(),
                icon_px,
                icon_px,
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
            NSSize::new(icon_px as f64, icon_px as f64),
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
            st.insert_bounded(format!("app-{i}"), Some(Arc::from(format!("uri-{i}"))));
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
                None,
            )
            .await;
        let uri = result
            .get("Safari")
            .expect("expected Safari icon via Cryptex root");
        assert!(uri.starts_with("data:image/png;base64,iVBORw0KGgo"));
        assert!(!result.contains_key("Link"));
        assert!(!result.contains_key("VolumeApp"));
        assert!(!result.contains_key("../etc/passwd"));

        let hero = cache
            .resolve_batch(vec!["Safari".into()], HashMap::new(), Some(128))
            .await;
        assert!(
            hero.get("Safari")
                .is_some_and(|u| u.starts_with("data:image/png;base64,iVBORw0KGgo"))
        );
    }

    #[tokio::test]
    async fn in_flight_waiter_does_not_hang_if_sender_completes_first() {
        let cache = Arc::new(AppIconCache::default());
        let (tx, _) = watch::channel(false);
        let key = cache_key("PendingApp", None, DEFAULT_ICON_PX);
        {
            let mut st = cache.state.lock().unwrap();
            st.in_flight.insert(key.clone(), tx.clone());
        }
        let waiter = cache.clone();
        let handle = tokio::spawn(async move {
            waiter
                .resolve_batch(vec!["PendingApp".into()], HashMap::new(), None)
                .await
        });
        {
            let mut st = cache.state.lock().unwrap();
            st.insert_bounded(
                key.clone(),
                Some(Arc::from("data:image/png;base64,AA==")),
            );
            if let Some(sender) = st.in_flight.remove(&key) {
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
