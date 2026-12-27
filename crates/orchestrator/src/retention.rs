//! Rotate private launchd streams and the optional core output. Never walk the vault.
#[cfg(unix)]
use std::fs::Metadata;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::vault;
use core_model::{CompilationOutput, FailureStage, RouteError, RouteResult};
use serde_json::Value;

const LIMIT: u64 = 4 * 1024 * 1024;
const DAY: Duration = Duration::from_secs(86_400);
const CORE: &str = "nodalroute.core.log";
const STREAMS: [&str; 2] = ["tun.stdout.log", "tun.stderr.log"];

#[cfg(unix)]
fn inspect(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m)
            if m.is_file()
                && m.nlink() == 1
                && (m.uid() == nix::unistd::Uid::current().as_raw() || m.uid() == 0) =>
        {
            Ok(Some(m))
        }
        Ok(_) => Err(io::Error::other(
            "Unexpected TUN log file type, links or owner",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn open(path: &Path, expected: &Metadata, write: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 || (m.dev(), m.ino()) != (expected.dev(), expected.ino()) {
        return Err(io::Error::other("TUN log changed during rotation"));
    }
    Ok(file)
}

fn age(now: SystemTime, t: SystemTime) -> Duration {
    now.duration_since(t).unwrap_or_default()
}

#[cfg(unix)]
fn maintain(dir: &Path, name: &str, now: SystemTime, prepare: bool) -> io::Result<()> {
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::Error::other("Invalid run directory"));
    }
    let path = dir.join(name);
    let archive = dir.join(format!("{name}.1"));
    let backup = inspect(&archive)?;
    let rotated = backup.as_ref().map(Metadata::modified).transpose()?;
    let current = inspect(&path)?;
    let Some(m) = current else {
        if rotated.is_some_and(|t| age(now, t) >= DAY * 3)
            || backup.is_some_and(|b| b.len() > LIMIT)
        {
            fs::remove_file(archive)?;
        }
        if prepare {
            create(&path)?;
        }
        return Ok(());
    };
    // A rotation creates a fresh archive atomically. Its mtime starts the next
    // segment, even if the open launchd descriptor keeps appending for weeks.
    let born = m.created().unwrap_or(m.modified()?);
    let since = rotated.map_or(born, |t| t.max(born));
    let elapsed = age(now, since);
    let legacy = m.uid() != nix::unistd::Uid::current().as_raw();
    let stale = m.len() > 0 && age(now, m.modified()?) >= DAY * 7;
    let due = stale
        || elapsed >= DAY * 3
        || m.len() >= LIMIT
        || rotated.is_some_and(|t| age(now, t) >= DAY * 3)
        || backup.is_some_and(|b| b.len() > LIMIT);
    if !(due || prepare && legacy) {
        if prepare {
            open(&path, &m, true)?.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        return Ok(());
    }
    // Legacy files may be owned by root. Do not unlink a daemon's live sink.
    if legacy && !prepare && tun_provider::LaunchdTunProvider::daemon_running() {
        return Ok(());
    }
    let expired = stale || elapsed >= DAY * 4;
    let file = if legacy && expired {
        None
    } else {
        Some(open(&path, &m, !legacy)?)
    };
    let mut tail = Vec::new();
    if !expired && let Some(mut input) = file.as_ref() {
        let n = m.len().min(LIMIT);
        input.seek(SeekFrom::Start(m.len() - n))?;
        input.take(n).read_to_end(&mut tail)?;
    }
    // Expired data is not copied forward. A zero-byte archive carries only
    // the rotation time. A failed archive write leaves the source intact.
    vault::write_bytes_atomic(&archive, &tail).map_err(io::Error::other)?;
    if legacy {
        fs::remove_file(&path)?;
        if prepare {
            create(&path)?;
        }
    } else if let Some(file) = file {
        // Preserve launchd's open descriptor. This is copytruncate: a write
        // between snapshot and truncation can be lost, even under heavy load.
        // Never let a busy writer postpone rotation indefinitely.
        if prepare {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.set_len(0)?;
    }
    Ok(())
}

#[cfg(unix)]
fn create(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    Ok(())
}

// Rotate by replacement. Never truncate a Windows file that might have other links.
#[cfg(windows)]
fn maintain(dir: &Path, name: &str, now: SystemTime, prepare: bool) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let path = dir.join(name);
    let archive = dir.join(format!("{name}.1"));
    if vault::unsafe_link(&fs::symlink_metadata(dir)?) {
        return Err(io::Error::other("Invalid run directory"));
    }
    if let Ok(m) = fs::symlink_metadata(&archive) {
        if vault::unsafe_link(&m) || !m.is_file() {
            return Err(io::Error::other("Invalid archive"));
        }
        if age(now, m.modified()?) >= DAY * 3 || m.len() > LIMIT {
            fs::remove_file(&archive)?;
        }
    }
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(0x00200000)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if prepare {
                File::create_new(&path)?;
            }
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let m = file.metadata()?;
    if !m.is_file() || vault::unsafe_link(&m) {
        return Err(io::Error::other("Invalid log file"));
    }
    if m.len() >= LIMIT || age(now, m.modified()?) >= DAY * 3 {
        let mut tail = Vec::new();
        if age(now, m.modified()?) < DAY * 4 {
            file.seek(SeekFrom::Start(m.len().saturating_sub(LIMIT)))?;
            file.take(LIMIT).read_to_end(&mut tail)?;
        }
        vault::write_bytes_atomic(&archive, &tail).map_err(io::Error::other)?;
        vault::write_bytes_atomic(&path, &[]).map_err(io::Error::other)?;
    }
    Ok(())
}

/// Only inspect the current managed stream. Reuse the rotation checks so a
/// substituted file, link or device cannot be read through the doctor.
pub(crate) fn recent_stream(dir: &Path, tun: bool) -> io::Result<String> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || vault::unsafe_link(&meta) {
        return Err(io::Error::other("Invalid run directory"));
    }
    let path = dir.join(if tun { "tun.stderr.log" } else { CORE });
    #[cfg(unix)]
    let mut file = {
        let Some(meta) = inspect(&path)? else {
            return Ok(String::new());
        };
        open(&path, &meta, false)?
    };
    #[cfg(windows)]
    let mut file = {
        use std::os::windows::fs::OpenOptionsExt;
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(0x00200000)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || vault::unsafe_link(&meta) {
            return Err(io::Error::other("Invalid log file"));
        }
        file
    };
    const MAX: u64 = 1024 * 1024;
    let offset = file.metadata()?.len().saturating_sub(MAX);
    file.seek(SeekFrom::Start(offset))?;
    let mut tail = Vec::new();
    file.take(MAX).read_to_end(&mut tail)?;
    let text = String::from_utf8_lossy(&tail);
    Ok(if offset == 0 {
        text.into_owned()
    } else {
        text.split_once('\n')
            .map_or_else(String::new, |(_, rest)| rest.to_owned())
    })
}

pub(crate) fn prepare(dir: &Path) -> RouteResult<()> {
    for name in STREAMS {
        maintain(dir, name, SystemTime::now(), true).map_err(|e| {
            RouteError::new(FailureStage::TunStart, "无法准备 TUN 私有日志")
                .with_detail(e.to_string())
        })?;
    }
    Ok(())
}

pub(crate) fn sweep(dir: &Path) {
    for name in STREAMS.into_iter().chain([CORE]) {
        if let Err(e) = maintain(dir, name, SystemTime::now(), false) {
            tracing::warn!(error=%e,"Could not rotate a TUN log");
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Sink {
    // TUN inherits the two managed launchd streams. A check needs no disk sink.
    Inherit,
    UserKernel,
}

fn has_output(doc: &Value) -> bool {
    doc.pointer("/log/output")
        .and_then(Value::as_str)
        .is_some_and(|path| !matches!(path, "" | "/dev/null"))
}

// Never open, truncate or delete an arbitrary path supplied by a subscription.
// Apply this after all overrides, and also to old rollback documents.
pub(super) fn constrain(dir: &Path, doc: &mut Value, sink: Sink) -> RouteResult<()> {
    if !has_output(doc) {
        return Ok(());
    }
    match sink {
        Sink::Inherit => {
            if let Some(log) = doc.get_mut("log").and_then(Value::as_object_mut) {
                log.remove("output");
            }
        }
        Sink::UserKernel => {
            maintain(dir, CORE, SystemTime::now(), true).map_err(|error| {
                RouteError::new(FailureStage::StorageIo, "无法准备内核私有日志")
                    .with_detail(error.to_string())
            })?;
            let output = dir.join(CORE).canonicalize().map_err(|error| {
                RouteError::new(FailureStage::StorageIo, "无法定位内核私有日志")
                    .with_detail(error.to_string())
            })?;
            doc["log"]["output"] = Value::String(output.to_string_lossy().into_owned());
        }
    }
    Ok(())
}

pub(super) fn stage(
    dir: &Path,
    compiled: &CompilationOutput,
    sink: Sink,
    plan: Option<&mut super::exit_protection::Plan>,
    egress: Option<&super::tailscale_egress::Egress>,
    seed_rules: bool,
) -> RouteResult<tempfile::NamedTempFile> {
    let tun = matches!(sink, Sink::Inherit) && plan.is_some();
    let overlay = plan.filter(|p| {
        p.live_path.is_some() || p.policy.mode != super::exit_protection::Mode::Notify
            || super::exit_protection::Plan::needs_mode_registration(&compiled.compiled_json)
    });
    let seeds = seed_rules && compiled.compiled_json.pointer("/route/rule_set").is_some();
    if !seeds && !tun && overlay.is_none() && egress.is_none() && !has_output(&compiled.compiled_json) {
        return vault::stage_json(dir, compiled.compiled_pretty.as_bytes());
    }
    let mut doc = compiled.compiled_json.clone();
    if seeds {
        super::rule_seeds::install(dir, &mut doc)?;
    }
    if let Some(egress) = egress {
        egress.apply(&mut doc);
    }
    if tun {
        tun_provider::dns::install_probe(&mut doc);
    }
    if let Some(plan) = overlay {
        plan.install(&mut doc)?;
    }
    constrain(dir, &mut doc, sink)?;
    let bytes = serde_json::to_vec(&doc)
        .map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))?;
    vault::stage_json(dir, &bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn bounded_tail_rotates_without_detaching_writer_or_touching_data() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let keep = [
            "other.log",
            "cache.db",
            "profile.runtime.json",
            "recovery_ledger.json",
        ];
        for f in keep {
            fs::write(dir.join(f), "unrelated").unwrap();
        }
        sweep(dir);
        let path = dir.join(STREAMS[0]);
        assert!(!path.exists());
        prepare(dir).unwrap();
        let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
        let inode = writer.metadata().unwrap().ino();
        assert_eq!(writer.metadata().unwrap().mode() & 0o777, 0o600);
        writer.write_all(&vec![b'a'; LIMIT as usize]).unwrap();
        writer.write_all(b"last").unwrap();
        sweep(dir);
        let backup = dir.join("tun.stdout.log.1");
        let old = fs::read(&backup).unwrap();
        assert_eq!(old.len(), LIMIT as usize);
        assert!(old.ends_with(b"last"));
        assert_eq!(fs::metadata(&backup).unwrap().mode() & 0o777, 0o600);
        writer.write_all(b"new").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let now = SystemTime::now();
        maintain(dir, STREAMS[0], now + DAY * 3, false).unwrap();
        assert_eq!(fs::read(&backup).unwrap(), b"new");
        writer.write_all(b"expired").unwrap();
        maintain(dir, STREAMS[0], now + DAY * 8, false).unwrap();
        assert_eq!(fs::metadata(&backup).unwrap().len(), 0);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        for f in keep {
            assert_eq!(fs::read(dir.join(f)).unwrap(), b"unrelated");
        }
    }

    #[test]
    fn file_output_is_opt_in_and_never_uses_profile_path() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let other = dir.join("other.log");
        fs::write(&other, b"unchanged").unwrap();
        let mut doc = serde_json::json!({"log":{"level":"info","output":other}});
        let mut privileged = doc.clone();
        constrain(dir, &mut privileged, Sink::Inherit).unwrap();
        assert_eq!(privileged, serde_json::json!({"log":{"level":"info"}}));
        constrain(dir, &mut privileged, Sink::UserKernel).unwrap();
        assert!(!dir.join(CORE).exists());
        constrain(dir, &mut doc, Sink::UserKernel).unwrap();
        assert_eq!(
            doc["log"]["output"],
            dir.join(CORE).canonicalize().unwrap().to_str().unwrap()
        );
        fs::write(dir.join(CORE), vec![42u8; LIMIT as usize]).unwrap();
        sweep(dir);
        assert_eq!(fs::metadata(dir.join(CORE)).unwrap().len(), 0);
        assert_eq!(fs::read(other).unwrap(), b"unchanged");
    }

    #[test]
    fn rejects_links_including_archives_and_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let target = dir.join("config");
        fs::write(&target, "secret").unwrap();
        let link = dir.join(STREAMS[0]);
        symlink(&target, &link).unwrap();
        assert!(prepare(dir).is_err());
        fs::remove_file(&link).unwrap();
        fs::hard_link(&target, &link).unwrap();
        assert!(prepare(dir).is_err());
        fs::remove_file(&link).unwrap();
        symlink(&target, dir.join("tun.stderr.log.1")).unwrap();
        assert!(prepare(dir).is_err());
        symlink(dir, dir.join("run")).unwrap();
        assert!(prepare(&dir.join("run")).is_err());
        sweep(dir);
        assert_eq!(fs::read(target).unwrap(), b"secret");
    }
}
