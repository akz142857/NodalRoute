//! A user-session pipe, never a login item. A clean exit or release writes
//! a byte. Only unexpected EOF while this same protected session is armed
//! may reopen this exact client. Limit to one launch per minute.
use std::{
    io::{Read, Write},
    process::{Child, Command, Stdio},
    sync::Mutex,
    time::Duration,
};

const WATCH: &str = "--watch-protected-client";
const RETRY: &str = "--protected-relaunch";
const RECORD: &str = "/private/var/run/com.claycosmos.nodalroute.pf/live";
static CHILD: Mutex<Option<Child>> = Mutex::new(None);

fn generation() -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let dir = std::path::Path::new(RECORD).parent()?;
    let metadata = dir.symlink_metadata().ok()?;
    (metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0)
        .then_some(metadata.ino())
}

pub fn helper() -> bool {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(WATCH)) {
        return false;
    }
    let Some(session) = generation() else {
        return true;
    };
    let start = std::time::Instant::now();
    let retry = std::env::args_os().nth(2).is_some();
    if let Ok(0) = std::io::stdin().read(&mut [0]) {
        if retry && start.elapsed() < Duration::from_secs(60) {
            return true;
        }
        // Let launchd publish the new daemon identity before reconciliation.
        std::thread::sleep(Duration::from_secs(2));
        if generation() == Some(session)
            && std::path::Path::new(RECORD).is_file()
            && let Ok(exe) = std::env::current_exe()
        {
            let _ = Command::new(exe).arg(RETRY).stdin(Stdio::null()).spawn();
        }
    }
    true
}

pub fn sync() {
    if !tun_provider::kill_switch::installed() {
        stop();
        return;
    }
    let mut child = CHILD.lock().unwrap_or_else(|e| e.into_inner());
    if child
        .as_mut()
        .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut command = Command::new(exe);
    command.arg(WATCH);
    if std::env::args_os().nth(1).is_some_and(|v| v == RETRY) {
        command.arg(RETRY);
    }
    *child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok();
    if child.is_none() {
        tracing::warn!("Could not start protected client monitor");
    }
}

pub fn stop() {
    if let Some(mut child) = CHILD.lock().unwrap_or_else(|e| e.into_inner()).take() {
        if let Some(mut input) = child.stdin.take() {
            let _ = input.write_all(b"q");
        }
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}
