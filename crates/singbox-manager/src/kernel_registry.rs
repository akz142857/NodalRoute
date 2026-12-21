use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use core_model::{
    FailureStage, KernelSource, KernelUpdateInfo, KernelVersionRecord, RouteError, RouteResult,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const SINGBOX_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/SagerNet/sing-box/releases/latest";

/// Stream large binaries without retaining an executable-sized allocation on the heap.
pub fn kernel_sha256(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut hash = Sha256::new();
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok(hex::encode(hash.finalize())),
            Ok(n) => hash.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Inspects a `sing-box` binary on disk, computes its SHA-256 hash, and queries `sing-box version`.
pub fn inspect_kernel_binary(
    id: impl Into<String>,
    name: impl Into<String>,
    path: &Path,
    source: KernelSource,
) -> RouteResult<KernelVersionRecord> {
    if !path.exists() {
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            format!("sing-box binary not found at {}", path.display()),
        ));
    }

    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        RouteError::new(
            FailureStage::KernelPreflight,
            format!("sing-box binary not found at {}", path.display()),
        )
        .with_detail(e.to_string())
    })?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            format!(
                "Refusing non-regular or symlinked binary at {}",
                path.display()
            ),
        ));
    }

    let sha256 = kernel_sha256(path).map_err(|e| {
        RouteError::new(
            FailureStage::StorageIo,
            format!("Failed reading sing-box binary at {}", path.display()),
        )
        .with_detail(e.to_string())
    })?;

    let mut cmd = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let output = cmd.arg("version").output().map_err(|e| {
        RouteError::new(
            FailureStage::KernelPreflight,
            format!("Failed executing '{} version'", path.display()),
        )
        .with_detail(e.to_string())
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            "sing-box version check failed",
        )
        .with_detail(stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed_version = stdout
        .lines()
        .find(|l| l.contains("sing-box version"))
        .map(|l| l.replace("sing-box version", "").trim().to_string());
    let version = match parsed_version {
        Some(v) if !v.is_empty() => v,
        _ => {
            return Err(RouteError::new(
                FailureStage::KernelPreflight,
                "Selected binary did not report a valid 'sing-box version' banner",
            ));
        }
    };

    Ok(KernelVersionRecord {
        id: id.into(),
        name: name.into(),
        path: path.to_string_lossy().to_string(),
        version,
        sha256,
        source,
        added_at: Utc::now(),
    })
}

/// Returns the sing-box release target suffix for the current platform.
pub fn current_arch_suffix() -> &'static str {
    if cfg!(windows) {
        "windows-amd64.zip"
    } else if cfg!(target_arch = "aarch64") {
        "darwin-arm64.tar.gz"
    } else {
        "darwin-amd64.tar.gz"
    }
}

struct ReleaseCache {
    proxy: Option<String>,
    expires: i64,
    result: RouteResult<KernelUpdateInfo>,
}

impl ReleaseCache {
    fn lookup(
        &self,
        proxy: Option<&str>,
        current: Option<&str>,
        now: i64,
    ) -> Option<RouteResult<KernelUpdateInfo>> {
        if now >= self.expires || proxy != self.proxy.as_deref() {
            return None;
        }
        Some(self.result.clone().map(|mut info| {
            info.current_version = current.map(str::to_owned);
            info.has_update = current.is_none_or(|v| is_newer_version(v, &info.latest_version));
            info
        }))
    }
}

fn rate_limit_until(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    now: i64,
) -> Option<i64> {
    let delay = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok()?.parse::<i64>().ok());
    let exhausted = headers
        .get("x-ratelimit-remaining")
        .is_some_and(|v| v == "0");
    if status != reqwest::StatusCode::TOO_MANY_REQUESTS
        && !(status == reqwest::StatusCode::FORBIDDEN && (exhausted || delay.is_some()))
    {
        return None;
    }
    let reset = headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok()?.parse::<i64>().ok())
        .filter(|&t| exhausted && t > now);
    Some(
        delay
            .filter(|&s| s > 0)
            .map(|s| now.saturating_add(s))
            .into_iter()
            .chain(reset)
            .max()
            .unwrap_or(now + 60)
            .min(now + 86400),
    )
}

/// Share the release lookup between background checks, manual checks and downloads.
/// Only metadata is cached. Every archive must still pass the digest check.
pub async fn check_latest_singbox_release(
    current_version: Option<&str>,
    proxy_addr: Option<&str>,
) -> RouteResult<KernelUpdateInfo> {
    static CACHE: tokio::sync::Mutex<Option<ReleaseCache>> = tokio::sync::Mutex::const_new(None);
    {
        let cache = CACHE.lock().await;
        if let Some(hit) = cache
            .as_ref()
            .and_then(|c| c.lookup(proxy_addr, current_version, Utc::now().timestamp()))
        {
            return hit;
        }
    }
    let client = build_download_client(proxy_addr, 20)?;
    let mut resp = client
        .get(SINGBOX_LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| {
            RouteError::new(
                FailureStage::KernelPreflight,
                "Failed querying GitHub for latest sing-box release",
            )
            .with_detail(e.to_string())
        })?;

    let now = Utc::now().timestamp();
    if let Some(expires) = rate_limit_until(resp.status(), resp.headers(), now) {
        let retry = chrono::DateTime::from_timestamp(expires, 0)
            .unwrap()
            .with_timezone(&chrono::Local);
        let error = RouteError::new(
            FailureStage::KernelPreflight,
            format!(
                "GitHub 暂时限制了更新请求。请在本地时间 {} 后重试。",
                retry.format("%H:%M:%S")
            ),
        );
        let mut cache = CACHE.lock().await;
        *cache = Some(ReleaseCache {
            proxy: proxy_addr.map(str::to_owned),
            expires,
            result: Err(error.clone()),
        });
        return Err(error);
    }
    if resp.status() == reqwest::StatusCode::FORBIDDEN {
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            "GitHub 拒绝了更新请求（403）。请检查网络或稍后重试。",
        ));
    }
    if !resp.status().is_success() {
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            format!("GitHub Releases API returned HTTP {}", resp.status()),
        ));
    }

    const MAX_RELEASE_META_BYTES: usize = 4 * 1024 * 1024;
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        RouteError::new(
            FailureStage::KernelPreflight,
            "Failed reading GitHub release metadata",
        )
        .with_detail(e.to_string())
    })? {
        if chunk.len() > MAX_RELEASE_META_BYTES - body.len() {
            return Err(RouteError::new(
                FailureStage::KernelPreflight,
                "GitHub release metadata exceeds 4 MiB safety limit",
            ));
        }
        body.extend_from_slice(&chunk);
    }
    let release: Value = serde_json::from_slice(&body).map_err(|e| {
        RouteError::new(
            FailureStage::KernelPreflight,
            "Invalid GitHub release metadata JSON",
        )
        .with_detail(e.to_string())
    })?;

    let suffix = current_arch_suffix();
    let info = parse_release_info(&release, current_version, suffix)?;
    let mut cache = CACHE.lock().await;
    *cache = Some(ReleaseCache {
        proxy: proxy_addr.map(str::to_owned),
        expires: now + 300,
        result: Ok(info.clone()),
    });
    Ok(info)
}

/// Downloads the latest official `sing-box` release tarball, extracts the verified binary into
/// `cores_dir/sing-box-<version>` (preserving prior versions for rollback), refreshes
/// `cores_dir/sing-box`, and returns the inspected `KernelVersionRecord`.
pub async fn download_and_install_singbox(
    cores_dir: &Path,
    proxy_addr: Option<&str>,
) -> RouteResult<KernelVersionRecord> {
    let info = check_latest_singbox_release(None, proxy_addr).await?;
    let client = build_download_client(proxy_addr, 120)?;

    let mut resp = client.get(&info.download_url).send().await.map_err(|e| {
        RouteError::new(
            FailureStage::KernelPreflight,
            format!("Failed downloading {}", info.asset_name),
        )
        .with_detail(e.to_string())
    })?;

    if !resp.status().is_success() {
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            format!(
                "Downloading {} failed with HTTP {}",
                info.asset_name,
                resp.status()
            ),
        ));
    }

    const MAX_ARCHIVE: usize = 128 * 1024 * 1024;
    let mut archive_bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        RouteError::new(
            FailureStage::KernelPreflight,
            "Failed reading sing-box archive",
        )
        .with_detail(err.without_url().to_string())
    })? {
        if chunk.len() > MAX_ARCHIVE - archive_bytes.len() {
            return Err(RouteError::new(
                FailureStage::KernelPreflight,
                "Archive exceeds 128 MiB",
            ));
        }
        archive_bytes.extend_from_slice(&chunk);
    }
    verify_archive(&archive_bytes, info.asset_digest.as_deref())?;

    let cores_owned = cores_dir.to_path_buf();
    let version = info.latest_version.clone();
    let asset_name = info.asset_name.clone();

    tokio::task::spawn_blocking(move || {
        extract_and_verify_archive(&cores_owned, &version, &asset_name, &archive_bytes)
    })
    .await
    .map_err(|e| RouteError::new(FailureStage::KernelPreflight, e.to_string()))?
}

fn verify_archive(bytes: &[u8], digest: Option<&str>) -> RouteResult<()> {
    let actual = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    if digest != Some(actual.as_str()) {
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            "Missing or mismatched GitHub release SHA-256. Installation cancelled.",
        ));
    }
    Ok(())
}

fn extract_and_verify_archive(
    cores_dir: &Path,
    version: &str,
    asset_name: &str,
    archive_bytes: &[u8],
) -> RouteResult<KernelVersionRecord> {
    std::fs::create_dir_all(cores_dir).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed creating cores directory")
            .with_detail(e.to_string())
    })?;

    let stage_dir = cores_dir.join(format!(".staging-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&stage_dir).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed creating staging directory")
            .with_detail(e.to_string())
    })?;

    let result = (|| -> RouteResult<KernelVersionRecord> {
        let extracted_bin = unpack_kernel(&stage_dir, asset_name, archive_bytes)?;

        let safe_ver: String = version
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let versioned_path = cores_dir.join(format!(
            "sing-box-{safe_ver}{}",
            std::env::consts::EXE_SUFFIX
        ));
        let mut record = inspect_kernel_binary(
            format!("core-official-{safe_ver}"),
            format!("sing-box (Official v{safe_ver})"),
            &extracted_bin,
            KernelSource::ManagedDownload,
        )?;
        if record.version != version {
            return Err(RouteError::new(
                FailureStage::KernelPreflight,
                "Downloaded kernel version differs from release",
            ));
        }
        std::fs::rename(&extracted_bin, &versioned_path).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed committing sing-box binary")
                .with_detail(e.to_string())
        })?;
        record.path = versioned_path.to_string_lossy().into_owned();

        // Keep `cores/sing-box` pointing to the latest downloaded binary for quick discovery
        let canonical = cores_dir.join(KERNEL_FILENAME);
        let tmp_canon = cores_dir.join(format!(".sing-box-cur.{}.tmp", uuid::Uuid::new_v4()));
        if std::fs::copy(&versioned_path, &tmp_canon).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ =
                    std::fs::set_permissions(&tmp_canon, std::fs::Permissions::from_mode(0o755));
            }
            if std::fs::rename(&tmp_canon, &canonical).is_err() {
                let _ = std::fs::remove_file(&tmp_canon);
            }
        } else {
            let _ = std::fs::remove_file(&tmp_canon);
        }

        Ok(record)
    })();

    let _ = std::fs::remove_dir_all(&stage_dir);
    result
}

pub const KERNEL_FILENAME: &str = if cfg!(windows) {
    "sing-box.exe"
} else {
    "sing-box"
};

#[cfg(windows)]
fn unpack_kernel(stage_dir: &Path, asset_name: &str, archive_bytes: &[u8]) -> RouteResult<PathBuf> {
    use std::io::{Cursor, Read};
    const LIMIT: u64 = 256 * 1024 * 1024;
    let invalid = || {
        RouteError::new(
            FailureStage::KernelPreflight,
            "Invalid Windows sing-box ZIP",
        )
    };
    let mut zip = zip::ZipArchive::new(Cursor::new(archive_bytes)).map_err(|_| invalid())?;
    // Copy only the expected member to our own path, never a path chosen by the ZIP.
    let directory = asset_name.strip_suffix(".zip").ok_or_else(invalid)?;
    let source = zip
        .by_name(&format!("{directory}/{KERNEL_FILENAME}"))
        .map_err(|_| invalid())?;
    let size = source.size();
    if !source.is_file() || size == 0 || size > LIMIT {
        return Err(invalid());
    }
    let dest = stage_dir.join(KERNEL_FILENAME);
    let mut file = std::fs::File::create_new(&dest).map_err(|_| invalid())?;
    if std::io::copy(&mut source.take(LIMIT + 1), &mut file).map_err(|_| invalid())? != size {
        return Err(invalid());
    }
    Ok(dest)
}

#[cfg(unix)]
fn unpack_kernel(stage_dir: &Path, asset_name: &str, archive_bytes: &[u8]) -> RouteResult<PathBuf> {
    let archive_path = stage_dir.join(asset_name);
    std::fs::write(&archive_path, archive_bytes).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed writing downloaded archive")
            .with_detail(e.to_string())
    })?;

    let tar_out = Command::new("/usr/bin/tar")
        .args(["-xzf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(stage_dir)
        .output()
        .map_err(|e| {
            RouteError::new(FailureStage::KernelPreflight, "Failed invoking tar")
                .with_detail(e.to_string())
        })?;

    if !tar_out.status.success() {
        let stderr = String::from_utf8_lossy(&tar_out.stderr).trim().to_string();
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            "Failed extracting sing-box tarball",
        )
        .with_detail(stderr));
    }

    let extracted_bin = find_singbox_binary(stage_dir).ok_or_else(|| {
        RouteError::new(
            FailureStage::KernelPreflight,
            "sing-box executable not found inside downloaded archive",
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&extracted_bin, std::fs::Permissions::from_mode(0o755));
    }

    Ok(extracted_bin)
}

#[cfg(unix)]
fn find_singbox_binary(root: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_file() && p.file_name().and_then(|n| n.to_str()) == Some("sing-box") {
            return Some(p);
        }
        if kind.is_dir()
            && let Some(found) = find_singbox_binary(&p)
        {
            return Some(found);
        }
    }
    None
}

fn build_download_client(
    proxy_addr: Option<&str>,
    timeout_secs: u64,
) -> RouteResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .user_agent(concat!("NodalRoute/", env!("CARGO_PKG_VERSION")));
    if let Some(addr) = proxy_addr {
        let proxy = reqwest::Proxy::all(format!("http://{addr}")).map_err(|e| {
            RouteError::new(
                FailureStage::KernelPreflight,
                "Invalid local proxy address for kernel download",
            )
            .with_detail(e.to_string())
        })?;
        builder = builder.proxy(proxy);
    }
    builder.build().map_err(|e| {
        RouteError::new(
            FailureStage::KernelPreflight,
            "Failed creating HTTP client for kernel download",
        )
        .with_detail(e.to_string())
    })
}

pub fn parse_release_info(
    release: &Value,
    current_version: Option<&str>,
    arch_suffix: &str,
) -> RouteResult<KernelUpdateInfo> {
    let release_tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            RouteError::new(
                FailureStage::KernelPreflight,
                "GitHub release missing tag_name",
            )
        })?
        .to_string();
    let latest_version = release_tag.trim_start_matches('v').to_string();
    let published_at = release
        .get("published_at")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let assets = release
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            RouteError::new(
                FailureStage::KernelPreflight,
                "GitHub release missing assets list",
            )
        })?;

    let asset = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(|n| n.as_str())
                .is_some_and(|name| name.ends_with(arch_suffix) && !name.contains("legacy"))
        })
        .ok_or_else(|| {
            RouteError::new(
                FailureStage::KernelPreflight,
                format!("No sing-box asset matching '{arch_suffix}' found in {release_tag}"),
            )
        })?;

    let asset_name = asset
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(arch_suffix)
        .to_string();
    let download_url = asset
        .get("browser_download_url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            RouteError::new(
                FailureStage::KernelPreflight,
                "Release asset missing browser_download_url",
            )
        })?
        .to_string();

    if asset_name != format!("sing-box-{latest_version}-{arch_suffix}")
        || !asset_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || download_url
            != format!(
                "https://github.com/SagerNet/sing-box/releases/download/{release_tag}/{asset_name}"
            )
    {
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            "Unexpected release asset name or URL",
        ));
    }
    let has_update = match current_version {
        Some(curr) => is_newer_version(curr, &latest_version),
        None => true,
    };

    Ok(KernelUpdateInfo {
        current_version: current_version.map(|s| s.to_string()),
        latest_version,
        release_tag,
        download_url,
        asset_name,
        asset_digest: asset
            .get("digest")
            .and_then(Value::as_str)
            .map(str::to_owned),
        has_update,
        published_at,
    })
}

/// Compares semantic versions (`1.12.4` vs `1.13.14`, respecting prerelease precedence:
/// `1.13.0-beta.1 < 1.13.0-rc.1 < 1.13.0`).
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let split_ver = |raw: &str| -> (Vec<u64>, Option<String>) {
        let s = raw.trim().trim_start_matches('v').trim_start_matches('V');
        let s = s.split('+').next().unwrap_or(s);
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p.to_ascii_lowercase())),
            None => (s, None),
        };
        let nums = core
            .split('.')
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse::<u64>().ok())
            .collect();
        (nums, pre)
    };
    let (c, c_pre) = split_ver(current);
    let (l, l_pre) = split_ver(latest);
    let max_len = c.len().max(l.len());
    for i in 0..max_len {
        let cv = *c.get(i).unwrap_or(&0);
        let lv = *l.get(i).unwrap_or(&0);
        if lv != cv {
            return lv > cv;
        }
    }
    match (c_pre, l_pre) {
        // Stable is newer than prerelease of same core version.
        (Some(_), None) => true,
        (None, Some(_)) | (None, None) => false,
        (Some(cp), Some(lp)) => {
            for (a, b) in cp.split('.').zip(lp.split('.')) {
                if a == b {
                    continue;
                }
                return match (a.parse::<u64>(), b.parse::<u64>()) {
                    (Ok(an), Ok(bn)) => bn > an,
                    _ => b > a,
                };
            }
            lp.split('.').count() > cp.split('.').count()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn release_cooldown_distinguishes_access_denied_and_exhausted_quota() {
        use reqwest::{StatusCode, header::HeaderMap};
        let mut headers = HeaderMap::new();
        assert_eq!(rate_limit_until(StatusCode::FORBIDDEN, &headers, 100), None);
        headers.insert("x-ratelimit-remaining", "0".parse().unwrap());
        headers.insert("x-ratelimit-reset", "240".parse().unwrap());
        assert_eq!(rate_limit_until(StatusCode::OK, &headers, 100), None);
        assert_eq!(
            rate_limit_until(StatusCode::FORBIDDEN, &headers, 100),
            Some(240)
        );
        headers.clear();
        headers.insert("retry-after", "35".parse().unwrap());
        assert_eq!(
            rate_limit_until(StatusCode::TOO_MANY_REQUESTS, &headers, 100),
            Some(135)
        );
        let cache = ReleaseCache {
            proxy: None,
            expires: 135,
            result: Err(RouteError::new(FailureStage::KernelPreflight, "限流")),
        };
        assert!(cache.lookup(None, None, 134).unwrap().is_err());
        assert!(cache.lookup(None, None, 135).is_none());
        assert!(cache.lookup(Some("127.0.0.1:7890"), None, 101).is_none());
    }

    #[test]
    fn compares_semver_versions_accurately() {
        assert!(is_newer_version("1.11.4", "1.12.0"));
        assert!(is_newer_version("1.12.9", "1.12.14"));
        assert!(!is_newer_version("1.13.14", "1.13.14"));
        assert!(!is_newer_version("1.13.14", "1.12.9"));
        assert!(is_newer_version("v1.11.0", "v1.12.1"));
        assert!(!is_newer_version("1.13.0", "1.13.0-beta.1"));
        assert!(is_newer_version("1.13.0-beta.1", "1.13.0-rc.1"));
        assert!(is_newer_version("1.13.0-rc.1", "1.13.0"));
        assert!(!is_newer_version("1.13.0-rc.2", "1.13.0-rc.1"));
    }

    #[test]
    fn streaming_digest_matches_multiblock_file() {
        let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let bytes = vec![42u8; 131073];
        std::fs::write(&path, &bytes).unwrap();
        let hash = kernel_sha256(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(hash, hex::encode(Sha256::digest(&bytes)));
    }

    #[test]
    fn checks_archive_digest_before_extraction() {
        let digest = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify_archive(b"abc", Some(digest)).is_ok());
        assert!(verify_archive(b"abd", Some(digest)).is_err());
        assert!(verify_archive(b"abc", None).is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "uses the pinned upstream Windows archive on disposable CI runners"]
    async fn windows_official_core_lifecycle() {
        use crate::{
            ManagedKernelProcess, allocate_loopback_port, generate_session_secret,
            preflight_check_config,
        };
        let dir = tempfile::tempdir().unwrap();
        let asset = format!("sing-box-1.14.9-{}", current_arch_suffix());
        let bytes = std::fs::read(std::env::var_os("NODALROUTE_TEST_ARCHIVE").unwrap()).unwrap();
        verify_archive(
            &bytes,
            Some("sha256:51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1"),
        )
        .unwrap();
        let core = extract_and_verify_archive(dir.path(), "1.14.9", &asset, &bytes).unwrap();
        assert_eq!(
            kernel_sha256(&dir.path().join(KERNEL_FILENAME)).unwrap(),
            core.sha256
        );
        let port = allocate_loopback_port().unwrap();
        let controller = format!("127.0.0.1:{}", allocate_loopback_port().unwrap());
        let secret = generate_session_secret();
        let config = dir.path().join("test config.json");
        let doc = serde_json::json!({
            "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":port}],
            "outbounds":[{"type":"direct"}],
            "experimental":{"clash_api":{"external_controller":controller,"secret":secret}}
        });
        std::fs::write(&config, doc.to_string()).unwrap();
        let binary = PathBuf::from(core.path);
        preflight_check_config(&binary, &config).await.unwrap();
        let mut process = ManagedKernelProcess::spawn_and_probe(
            "windows-test".into(),
            binary,
            config,
            dir.path().into(),
            controller,
            secret,
            port,
        )
        .await
        .unwrap();
        assert!(process.pid().is_some());
        process.shutdown().await.unwrap();
        assert!(process.pid().is_none());
        assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_ok());
    }

    #[test]
    fn selects_non_legacy_macos_arm64_asset() {
        let release = json!({
            "tag_name": "v1.13.14",
            "published_at": "2026-10-01T00:00:00Z",
            "assets": [
                {
                    "name": "sing-box-1.13.14-darwin-arm64-legacy.tar.gz",
                    "browser_download_url": "https://example.com/legacy.tar.gz"
                },
                {
                    "name": "sing-box-1.13.14-darwin-arm64.tar.gz",
                    "browser_download_url": "https://github.com/SagerNet/sing-box/releases/download/v1.13.14/sing-box-1.13.14-darwin-arm64.tar.gz"
                }
            ]
        });
        let info = parse_release_info(&release, Some("1.12.0"), "darwin-arm64.tar.gz").unwrap();
        assert!(info.has_update);
        assert_eq!(info.latest_version, "1.13.14");
        assert_eq!(
            info.download_url,
            "https://github.com/SagerNet/sing-box/releases/download/v1.13.14/sing-box-1.13.14-darwin-arm64.tar.gz"
        );
    }
}
