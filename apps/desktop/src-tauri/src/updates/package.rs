#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use std::{
    collections::HashSet,
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

use serde::Deserialize;

use super::Failure;

const MAX_EXPANDED: u64 = 512 * 1024 * 1024;

#[derive(Deserialize)]
struct Metadata {
    #[serde(rename = "CFBundleIdentifier")]
    identifier: String,
    #[serde(rename = "CFBundleShortVersionString")]
    version: String,
    #[serde(rename = "CFBundleExecutable")]
    executable: String,
}

// Only inspect bytes after the updater has verified the signature and signed version.
// Match the single top-level .app that the macOS installer strips during extraction.
pub(super) fn validate(bytes: &[u8], version: &str, identifier: &str) -> io::Result<()> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let reader = flate2::read::GzDecoder::new(bytes).take(MAX_EXPANDED + 1);
    let mut archive = tar::Archive::new(reader);
    let mut paths = HashSet::new();
    let mut executables = HashSet::new();
    let mut metadata = None;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let kind = entry.header().entry_type();
        if !path.components().all(|p| matches!(p, Component::Normal(_)))
            || !(kind.is_file() || kind.is_dir())
            || paths.len() >= 16_384
            || !paths.insert(path.clone())
        {
            return Err(invalid());
        }
        let path = path.strip_prefix("NodalRoute.app").map_err(|_| invalid())?;
        if path.as_os_str().is_empty() && !kind.is_dir() {
            return Err(invalid());
        }
        if path == Path::new("Contents/Info.plist") {
            if !kind.is_file() || entry.size() > 128 * 1024 {
                return Err(invalid());
            }
            let mut contents = Vec::new();
            entry.read_to_end(&mut contents)?;
            metadata = Some(plist::from_bytes::<Metadata>(&contents).map_err(|_| invalid())?);
        }
        if path.parent() == Some(Path::new("Contents/MacOS"))
            && kind.is_file()
            && entry.size() > 0
            && entry.header().mode()? & 0o100 != 0
        {
            executables.insert(path.file_name().ok_or_else(invalid)?.to_owned());
        }
    }
    // tar stops at its end marker. Consume through the gzip checksum under the same limit.
    let mut tail = archive.into_inner();
    io::copy(&mut tail, &mut io::sink())?;
    let meta = metadata.ok_or_else(invalid)?;
    if tail.limit() == 0
        || meta.identifier != identifier
        || meta.version != version
        || !executables.contains(std::ffi::OsStr::new(&meta.executable))
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn installed_bundle(exe: &Path) -> Result<PathBuf, Failure> {
    let bundle = exe.ancestors().nth(3).ok_or(Failure::Location)?;
    if !cfg!(target_os = "macos")
        || bundle.extension().is_none_or(|ext| ext != "app")
        || exe.parent() != Some(bundle.join("Contents/MacOS").as_path())
        || bundle.starts_with("/Volumes")
        || bundle.iter().any(|part| part == "AppTranslocation")
    {
        return Err(Failure::Location);
    }
    // Refuse read-only and administrator-only destinations before starting replacement.
    tempfile::tempdir_in(bundle.parent().ok_or(Failure::Location)?)
        .map_err(|_| Failure::Location)?;
    Ok(bundle.to_owned())
}

// The replacement holds .desktop.handoff while waiting for our vault lock.
// Wait for that version-bound acknowledgement, not just a successful open(1).
#[cfg(any(target_os = "macos", test))]
fn wait_for_handoff(
    timeout: std::time::Duration,
    mut launcher_finished: impl FnMut() -> io::Result<bool>,
    mut acknowledged: impl FnMut() -> bool,
) -> io::Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    let mut opened = false;
    loop {
        opened = opened || launcher_finished()?;
        if opened && acknowledged() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[cfg(target_os = "macos")]
pub(super) fn relaunch(bundle: &Path, root: &Path, version: &str) -> io::Result<()> {
    let exe = bundle.join("Contents/MacOS/NodalRoute");
    if !crate::instance::installed(&exe, version) {
        return Err(io::Error::other("Installed bundle does not match update"));
    }
    let mut open = Command::new("/usr/bin/open")
        .arg("-n")
        .arg(bundle)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // The acquiring instance waits up to 20 seconds for the old owner.
    let result = wait_for_handoff(
        std::time::Duration::from_secs(12),
        || match open.try_wait()? {
            None => Ok(false),
            Some(status) if status.success() => Ok(true),
            Some(_) => Err(io::Error::other("LaunchServices rejected update")),
        },
        || crate::instance::waiting_version(root, &exe).as_deref() == Some(version),
    );
    if result.is_err() && matches!(open.try_wait(), Ok(None)) {
        // Only reap our open(1) child, never signal either desktop process.
        std::thread::spawn(move || {
            let _ = open.wait();
        });
    }
    result
}

#[cfg(not(target_os = "macos"))]
pub(super) fn relaunch(_: &Path, _: &Path, _: &str) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
#[test]
fn opening_the_bundle_alone_is_not_a_handoff() {
    use std::time::Duration;
    let err = wait_for_handoff(Duration::ZERO, || Ok(true), || false).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(
        wait_for_handoff(
            Duration::ZERO,
            || Err(io::ErrorKind::PermissionDenied.into()),
            || true
        )
        .is_err()
    );
    assert!(wait_for_handoff(Duration::ZERO, || Ok(false), || true).is_err());
    assert!(wait_for_handoff(Duration::ZERO, || Ok(true), || true).is_ok());
}
