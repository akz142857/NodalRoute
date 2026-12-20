//! Acquire before opening the vault: two reconcilers must never restore each
//! other's proxy ledger. Only the original app stops its own active route.
use objc2::MainThreadMarker;
use objc2_app_kit::{NSAlert, NSApplication, NSRunningApplication};
use objc2_foundation::NSString;
use std::{
    fs::{File, TryLockError},
    io::{self, Read, Seek, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const ID: &str = "com.claycosmos.nodalroute";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const LOCK: &str = ".desktop.lock";
const REQUEST: &str = ".desktop.handoff";

pub struct Instance {
    _lock: File,
    root: PathBuf,
    executable: PathBuf,
}

fn open(root: &Path, name: &str) -> io::Result<File> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(name))?;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn write(file: &mut File, pid: i32, version: &str) -> io::Result<()> {
    file.rewind()?;
    file.set_len(0)?;
    write!(file, "{pid} {version}")
}

fn read(file: &mut File) -> Option<(i32, String)> {
    if file.metadata().ok()?.len() > 80 {
        return None;
    }
    file.rewind().ok()?;
    let mut value = String::new();
    file.take(81).read_to_string(&mut value).ok()?;
    let (pid, version) = value.split_once(' ')?;
    Some((pid.parse().ok()?, version.into()))
}

fn newer(new: &str, old: &str) -> bool {
    fn parse(s: &str) -> Option<[u32; 3]> {
        let mut parts = s.split('.');
        let mut result = [0; 3];
        for x in &mut result {
            *x = parts.next()?.parse().ok()?;
        }
        parts.next().is_none().then_some(result)
    }
    matches!((parse(new), parse(old)), (Some(a), Some(b)) if a > b)
}

pub(crate) fn installed(exe: &Path, version: &str) -> bool {
    if !exe.ends_with("NodalRoute.app/Contents/MacOS/NodalRoute") || exe.starts_with("/Volumes") {
        return false;
    }
    let path = exe.parent().unwrap().parent().unwrap().join("Info.plist");
    let Ok(plist::Value::Dictionary(info)) = plist::Value::from_file(path) else {
        return false;
    };
    let field = |key: &str| info.get(key).and_then(plist::Value::as_string);
    field("CFBundleIdentifier") == Some(ID)
        && field("CFBundleExecutable") == Some("NodalRoute")
        && field("CFBundleShortVersionString") == Some(version)
}

impl Instance {
    // An obsolete request left by a crashed contender cannot turn a normal
    // quit into an update. Check the live lock and actual replacement bundle.
    pub fn replacement_version(&self) -> Option<String> {
        let mut request = open(&self.root, REQUEST).ok()?;
        if !matches!(request.try_lock(), Err(TryLockError::WouldBlock)) {
            return None;
        }
        let (target, version) = read(&mut request)?;
        (target == std::process::id() as i32
            && newer(&version, VERSION)
            && installed(&self.executable, &version))
        .then_some(version)
    }
}

fn blocked() {
    if let Some(mtm) = MainThreadMarker::new() {
        NSApplication::sharedApplication(mtm);
        let alert = NSAlert::new(mtm);
        alert.setMessageText(&NSString::from_str("无法安全接管 NodalRoute"));
        alert.setInformativeText(&NSString::from_str(
            "请先从菜单栏退出旧版 NodalRoute，再打开新版。未强制结束任何进程。",
        ));
        alert.runModal();
    }
}

fn acquire_inner(root: &Path) -> io::Result<Option<Instance>> {
    let mut lock = open(root, LOCK)?;
    let mut held = match lock.try_lock() {
        Ok(()) => true,
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Error(err)) => return Err(err),
    };
    let executable = std::env::current_exe()?;
    let pid = std::process::id() as i32;
    // Never ask another copy, a development build or a different vault to quit.
    if installed(&executable, VERSION) && std::env::var_os("NODAL_ROUTE_HOME").is_none() {
        let running =
            NSRunningApplication::runningApplicationsWithBundleIdentifier(&NSString::from_str(ID));
        let mut others = running.iter().filter(|app| {
            app.processIdentifier() != pid
                && app.processIdentifier() > 1
                && !app.isTerminated()
                && app.isFinishedLaunching()
        });
        if let Some(old) = others.next() {
            let old_pid = old.processIdentifier();
            if others.next().is_some()
                || old
                    .executableURL()
                    .and_then(|url| url.path())
                    .is_none_or(|p| Path::new(&p.to_string()) != executable)
            {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            // A running pre-lock release (1.2.2 or older) knows only normal
            // application quit. Do not write any network state on its behalf.
            let mut request = open(root, REQUEST)?;
            if !held {
                if !read(&mut lock).is_some_and(|(owner, v)| owner == old_pid && newer(VERSION, &v))
                {
                    old.activateWithOptions(objc2_app_kit::NSApplicationActivationOptions::empty());
                    return Ok(None);
                }
                request.try_lock().map_err(io::Error::from)?;
                write(&mut request, old_pid, VERSION)?;
            }
            // LaunchServices addresses the application object. Never signal
            // a desktop PID or escalate if the old instance declines to quit.
            if !old.terminate() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let until = Instant::now() + Duration::from_secs(20);
            loop {
                if !held {
                    held = match lock.try_lock() {
                        Ok(()) => true,
                        Err(TryLockError::WouldBlock) => false,
                        Err(TryLockError::Error(e)) => return Err(e),
                    };
                }
                // SAFETY: signal zero is only an existence check; it delivers no signal.
                if held
                    && unsafe { libc::kill(old_pid, 0) } != 0
                    && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                {
                    break;
                }
                if Instant::now() >= until {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    if !held {
        return Ok(None);
    }
    write(&mut lock, pid, VERSION)?;
    Ok(Some(Instance {
        _lock: lock,
        root: root.into(),
        executable,
    }))
}

pub fn acquire(root: &Path) -> Option<Instance> {
    objc2::rc::autoreleasepool(|_| match acquire_inner(root) {
        Ok(instance) => instance,
        Err(_) => {
            blocked();
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_desktop_per_vault_and_restart_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        let first = acquire_inner(dir.path()).unwrap().unwrap();
        assert!(acquire_inner(dir.path()).unwrap().is_none());
        let second = tempfile::tempdir().unwrap();
        assert!(acquire_inner(second.path()).unwrap().is_some());
        drop(first);
        assert!(acquire_inner(dir.path()).unwrap().is_some());
    }

    #[test]
    fn versions_are_ordered_numerically_and_only_upgrades_can_take_over() {
        assert!(newer("1.10.0", "1.9.9"));
        assert!(newer("2.0.0", "1.10.0"));
        for bad in ["1.1.0", "1.2.2", "1.3", "1.4.0-beta", "", "1.3.0.1"] {
            assert!(!newer(bad, "1.2.2"));
        }
    }

    #[test]
    fn handoff_requires_a_live_request_matching_the_target_and_installed_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let mut instance = acquire_inner(dir.path()).unwrap().unwrap();
        let contents = dir.path().join("NodalRoute.app/Contents");
        std::fs::create_dir_all(contents.join("MacOS")).unwrap();
        instance.executable = contents.join("MacOS/NodalRoute");
        let version = "999.0.0";
        let pid = std::process::id() as i32;
        let mut request = open(dir.path(), REQUEST).unwrap();
        request.try_lock().unwrap();
        write(&mut request, pid, version).unwrap();
        assert_eq!(instance.replacement_version(), None);
        let set_bundle = |id: &str| {
            let info = plist::Value::Dictionary(
                [
                    ("CFBundleIdentifier", id),
                    ("CFBundleExecutable", "NodalRoute"),
                    ("CFBundleShortVersionString", version),
                ]
                .into_iter()
                .collect(),
            );
            info.to_file_xml(contents.join("Info.plist")).unwrap();
        };
        set_bundle("com.example.other");
        assert_eq!(instance.replacement_version(), None);
        set_bundle(ID);
        assert_eq!(instance.replacement_version().as_deref(), Some(version));
        write(&mut request, pid + 1, version).unwrap();
        assert_eq!(instance.replacement_version(), None);
        write(&mut request, pid, version).unwrap();
        drop(request);
        assert_eq!(instance.replacement_version(), None);
    }

    #[test]
    fn rejects_lock_redirection_without_modifying_the_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("unrelated");
        std::fs::write(&target, "safe").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(LOCK)).unwrap();
        assert!(acquire_inner(dir.path()).is_err());
        assert_eq!(std::fs::read_to_string(target).unwrap(), "safe");
    }
}
