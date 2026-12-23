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

// LaunchServices can decline to send a second quit to an app which
// itself just took over. A notification only wakes the existing owner.
// No path, version, PID or authorization is accepted from the notification.
unsafe extern "C" {
    fn notify_post(name: *const libc::c_char) -> u32;
    fn notify_register_dispatch(
        name: *const libc::c_char,
        token: *mut i32,
        queue: *const libc::c_void,
        handler: *mut libc::c_void,
    ) -> u32;
    fn notify_cancel(token: i32) -> u32;
}

fn wake_name(pid: i32) -> std::ffi::CString {
    std::ffi::CString::new(format!("{ID}.handoff.{pid}")).expect("static identifier and PID")
}

pub struct HandoffObserver(i32);

impl HandoffObserver {
    pub fn install(wake: impl Fn() + Send + Sync + 'static) -> Option<Self> {
        let name = wake_name(std::process::id() as i32);
        let callback = block2::RcBlock::new(move |_: i32| wake());
        let mut token = 0;
        // SAFETY: libnotify copies the void (^)(int) block. The main queue
        // has static lifetime and the token is valid on success only.
        let status = unsafe {
            notify_register_dispatch(
                name.as_ptr(),
                &mut token,
                std::ptr::from_ref(dispatch2::DispatchQueue::main()).cast(),
                block2::RcBlock::as_ptr(&callback).cast(),
            )
        };
        (status == 0).then(|| Self(token))
    }
}

impl Drop for HandoffObserver {
    fn drop(&mut self) {
        // SAFETY: we own this successful registration.
        unsafe { notify_cancel(self.0) };
    }
}

/// NSRunningApplication.terminate() asks AppKit, not Tauri, to quit. Tao
/// only emits LoopDestroyed at applicationWillTerminate, too late to veto
/// an unsafe handoff. Supply the optional delegate method before that point.
pub fn install_native_quit(request: impl Fn() -> bool + Send + Sync + 'static) {
    let mtm = MainThreadMarker::new().expect("AppKit main thread");
    let app = NSApplication::sharedApplication(mtm);
    let delegate = app.delegate().expect("Tao application delegate");
    add_native_quit(delegate.as_ref(), request);
}

fn add_native_quit(
    delegate: &objc2::runtime::AnyObject,
    request: impl Fn() -> bool + Send + Sync + 'static,
) {
    use block2::RcBlock;
    use objc2::{ffi, runtime::AnyObject, sel};
    use objc2_app_kit::NSApplicationTerminateReply as Reply;

    let class = delegate.class();
    let selector = sel!(applicationShouldTerminate:);
    // Never replace a delegate implementation supplied by the runtime.
    if class.instance_method(selector).is_some() {
        return;
    }
    let callback = RcBlock::new(move |_: *mut AnyObject, _: *mut AnyObject| {
        if request() {
            Reply::TerminateNow
        } else {
            Reply::TerminateCancel
        }
    });
    // SAFETY: imp_implementationWithBlock copies the block for the lifetime
    // of the method. AppKit passes self and sender (no _cmd to the block).
    // On both supported macOS architectures the reply is NSUInteger (Q).
    unsafe {
        let imp = ffi::imp_implementationWithBlock(RcBlock::as_ptr(&callback).cast());
        if !ffi::class_addMethod(
            std::ptr::from_ref(class).cast_mut(),
            selector,
            imp,
            c"Q@:@".as_ptr(),
        )
        .as_bool()
        {
            ffi::imp_removeBlock(imp);
        }
    }
}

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
        waiting_version(&self.root, &self.executable)
    }
}

pub(crate) fn waiting_version(root: &Path, executable: &Path) -> Option<String> {
    let mut request = open(root, REQUEST).ok()?;
    // Avoid racing the new process for the lock while the request is empty.
    let (target, version) = read(&mut request)?;
    (target == std::process::id() as i32
        && newer(&version, VERSION)
        && installed(executable, &version)
        && matches!(request.try_lock(), Err(TryLockError::WouldBlock))
        && read(&mut request).is_some_and(|(pid, v)| pid == target && v == version))
    .then_some(version)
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
            // SAFETY: notify_post only borrows this NUL-terminated name.
            // Never notify a pre-lock app. A refusal leaves it in control.
            if !old.terminate()
                && (held || unsafe { notify_post(wake_name(old_pid).as_ptr()) } != 0)
            {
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
    fn native_termination_can_veto_then_allow_without_replacing_a_handler() {
        use objc2::{
            class, msg_send,
            rc::Retained,
            runtime::{AnyObject, ClassBuilder},
        };
        use objc2_app_kit::NSApplicationTerminateReply as Reply;
        use std::sync::atomic::{AtomicBool, Ordering};

        let class = ClassBuilder::new(c"NodalRouteTestQuitDelegate", class!(NSObject))
            .unwrap()
            .register();
        // SAFETY: this private test subclass uses NSObject's initializer.
        let delegate: Retained<AnyObject> = unsafe { msg_send![class, new] };
        let ready = AtomicBool::new(false);
        add_native_quit(&delegate, move || ready.swap(true, Ordering::SeqCst));
        add_native_quit(&delegate, || true);
        // SAFETY: the handler above ignores the sender and returns the AppKit reply.
        let request = || -> Reply {
            unsafe { msg_send![&*delegate, applicationShouldTerminate: &*delegate] }
        };
        assert_eq!(request(), Reply::TerminateCancel);
        assert_eq!(request(), Reply::TerminateNow);
    }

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
