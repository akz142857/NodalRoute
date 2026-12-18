//! The only automatic signal is TERM to a specific, previously recorded child.
//! A PID can be reused between the last listener check and the signal. Darwin
//! checks the audit token's execution generation atomically at delivery.
use super::{Identity, eligible, listeners};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct AuditToken([u32; 8]);

unsafe extern "C" {
    fn task_name_for_pid(task: u32, pid: i32, port: *mut u32) -> i32;
    fn mach_port_deallocate(task: u32, port: u32) -> i32;
    fn proc_signal_with_audittoken(token: *mut [u32; 8], signal: i32) -> i32;
}

impl AuditToken {
    #[allow(deprecated)] // libc exposes the Mach task name without an extra dependency.
    pub(super) fn read(pid: u32) -> Option<Self> {
        const TASK_AUDIT_TOKEN: u32 = 15;
        let mut port = 0;
        let mut words = [0u32; 8];
        let mut count = words.len() as u32;
        let pid = i32::try_from(pid).ok().filter(|p| *p > 1)?;
        // SAFETY: the name right is released on every path after acquisition.
        // task_info writes at most count natural_t words to the aligned array.
        unsafe {
            let task = libc::mach_task_self();
            if task_name_for_pid(task, pid, &mut port) != 0 {
                return None;
            }
            let result = libc::task_info(
                port,
                TASK_AUDIT_TOKEN,
                words.as_mut_ptr().cast(),
                &mut count,
            );
            mach_port_deallocate(task, port);
            (result == 0 && count == 8 && words != [0; 8]).then_some(Self(words))
        }
    }

    pub(super) fn signal(&self, signal: i32) -> bool {
        let mut token = self.0;
        // SAFETY: token contains exactly the eight words returned by task_info.
        unsafe { proc_signal_with_audittoken(&mut token, signal) == 0 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildIdentity {
    pid: u32,
    execution: AuditToken,
    process: Identity,
}

impl ChildIdentity {
    fn read(pid: u32, parent: u32) -> Option<Self> {
        let execution = AuditToken::read(pid)?;
        let (process, ppid) = super::identity_with_parent(pid)?;
        (ppid == parent && eligible(&process) && AuditToken::read(pid)? == execution).then_some(
            Self {
                pid,
                execution,
                process,
            },
        )
    }

    /// Only a live child handle owned by this process may mint a receipt.
    pub fn capture(pid: u32, binary: &Path) -> Option<Self> {
        let child = Self::read(pid, std::process::id())?;
        (child.process.path == binary.canonicalize().ok()?).then_some(child)
    }

    pub fn binary(&self) -> &Path {
        &self.process.path
    }

    fn matches_launch(&self, config: &Path) -> bool {
        let Some(dir) = config.parent() else {
            return false;
        };
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, self.pid as i32];
        let mut bytes = vec![0u8; 1024 * 1024];
        let mut len = bytes.len();
        // SAFETY: sysctl receives a bounded write buffer and no new value.
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                bytes.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
            || len < 5
            || len > bytes.len()
        {
            return false;
        }
        // KERN_PROCARGS2: argc, executable, NUL padding, argv, environment.
        // Ignore argv[0] (possibly a symlink). Never log or persist the buffer.
        let count = i32::from_ne_bytes(bytes[..4].try_into().unwrap());
        let mut fields = bytes[4..len]
            .split(|b| *b == 0)
            .skip(1)
            .skip_while(|f| f.is_empty());
        count == 7
            && fields.next().is_some()
            && fields.take(6).eq([
                b"run".as_slice(),
                b"--disable-color",
                b"-c",
                config.as_os_str().as_encoded_bytes(),
                b"-D",
                dir.as_os_str().as_encoded_bytes(),
            ])
    }

    /// launchd becomes the parent of an orphaned *user* process. Root TUN
    /// helpers, live parents, ambiguous listeners and different executions fail closed.
    pub fn retire_if_orphan(&self, mixed: u16, api: u16, config: &Path) -> bool {
        let orphan = || Self::read(self.pid, 1).as_ref() == Some(self);
        let sole_listener = |port, addr: &str| {
            matches!(listeners(port, true, true).as_slice(), [o]
                if o.pid == self.pid && o.identity.as_ref() == Some(&self.process)
                && o.address == addr)
        };
        if mixed == api
            || mixed == 0
            || api == 0
            || !orphan()
            || !self.matches_launch(config)
            || !sole_listener(api, &format!("127.0.0.1:{api}"))
        {
            return false;
        }
        let mixed_owners = listeners(mixed, true, true);
        matches!(mixed_owners.as_slice(), [o]
            if o.pid == self.pid && o.identity.as_ref() == Some(&self.process))
            && orphan()
            && self.execution.signal(libc::SIGTERM)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_direct_child_is_recorded_and_live_parent_is_protected() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let pid = child.id();
        let token = AuditToken::read(pid);
        let info = super::super::identity_with_parent(pid);
        let excluded = ChildIdentity::capture(pid, Path::new("/bin/sleep")).is_none();
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(info.unwrap().1, std::process::id());
        assert!(excluded);
        assert!(!token.unwrap().signal(0));
    }
}
