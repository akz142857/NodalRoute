use std::time::Duration;

use reqwest::{Client, StatusCode, redirect::Policy};
use tauri::{AppHandle, Manager};
use tauri_plugin_updater::{Update, Updater, UpdaterExt};

use super::Failure;

pub(super) const RELEASES: &str = "https://github.com/akz142857/NodalRoute/releases";
const MAX_MANIFEST: usize = 256 * 1024;
pub(super) const MAX_PACKAGE: usize = 256 * 1024 * 1024;

// Bound both metadata and package reads, including chunked responses. Only GitHub's
// release hosts may receive redirects. No user profile or GitHub credentials are sent.
pub(super) async fn fetch(
    app: &AppHandle,
    url: &str,
    limit: usize,
    timeout: Duration,
    mut progress: impl FnMut(usize, Option<u64>),
) -> Result<Vec<u8>, Failure> {
    let mut builder = Client::builder();
    // Use the same live mixed port as network diagnostics. Never retry a failed
    // proxied request over a direct connection.
    if let Some(port) = app
        .state::<crate::AppState>()
        .orch
        .active_mixed_port_nonblocking()
    {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
            .map_err(|_| Failure::Network)?;
        builder = builder.proxy(proxy);
    }
    let client = builder
        .user_agent("NodalRoute-Updater")
        .https_only(true)
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30))
        .timeout(timeout)
        .redirect(Policy::custom(|attempt| {
            let url = attempt.url();
            if attempt.previous().len() < 6
                && url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && matches!(
                    url.host_str(),
                    Some(
                        "github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                    )
                )
            {
                attempt.follow()
            } else {
                attempt.error("unexpected update redirect")
            }
        }))
        .build()
        .map_err(|_| Failure::Network)?;
    let mut res = client.get(url).send().await.map_err(|_| Failure::Network)?;
    match res.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => return Err(Failure::Missing),
        _ => return Err(Failure::Network),
    }
    let total = res.content_length();
    if total.is_some_and(|n| n > limit as u64) {
        return Err(Failure::TooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| Failure::Network)? {
        if chunk.len() > limit - bytes.len() {
            return Err(Failure::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
        progress(bytes.len(), total);
    }
    Ok(bytes)
}

pub(super) fn select(updater: &Updater, bytes: &[u8]) -> Result<Option<Update>, Failure> {
    let manifest = serde_json::from_slice(bytes).map_err(|_| Failure::Manifest)?;
    // restore_update applies the runtime target/version checks and requires a
    // version-bound signature even though we fetched the bounded JSON ourselves.
    let update = updater.restore_update(manifest).map_err(|e| match e {
        tauri_plugin_updater::Error::TargetsNotFound(_)
        | tauri_plugin_updater::Error::TargetNotFound(_) => Failure::Platform,
        _ => Failure::Manifest,
    })?;
    if let Some(candidate) = &update {
        #[cfg(windows)]
        let expected = format!(
            "{RELEASES}/download/v{0}/NodalRoute_{0}_x64-setup.exe",
            candidate.version
        );
        #[cfg(not(windows))]
        let expected = format!(
            "{RELEASES}/download/v{}/NodalRoute.app.tar.gz",
            candidate.version
        );
        if candidate.download_url.as_str() != expected || candidate.signature.trim().is_empty() {
            return Err(Failure::Manifest);
        }
    }
    Ok(update)
}

pub(super) fn stable(builder: tauri_plugin_updater::UpdaterBuilder) -> Result<Updater, Failure> {
    builder
        .version_comparator(|current, remote| {
            remote.version.pre.is_empty() && remote.version.cmp_precedence(&current).is_gt()
        })
        .build()
        .map_err(|_| Failure::Manifest)
}

pub(super) async fn check(app: &AppHandle) -> Result<Option<Update>, Failure> {
    let updater = stable(app.updater_builder())?;
    let endpoint = app
        .config()
        .plugins
        .0
        .get("updater")
        .and_then(|c| c["endpoints"][0].as_str())
        .ok_or(Failure::Manifest)?;
    let bytes = fetch(
        app,
        endpoint,
        MAX_MANIFEST,
        Duration::from_secs(30),
        |_, _| {},
    )
    .await?;
    select(&updater, &bytes)
}
