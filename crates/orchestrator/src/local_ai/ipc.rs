//! One frame per local connection. A registration ID is not a bearer token.
//! Both sides check the OS peer against this installation before sending data.
use super::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};
    pub type Listener = UnixListener;
    fn path(paths: &Path) -> PathBuf {
        paths.join(".ai.sock")
    }
    pub fn listen(paths: &Path) -> Result<Listener> {
        let p = path(paths);
        if let Ok(meta) = p.symlink_metadata() {
            if !meta.file_type().is_socket() || meta.uid() != unsafe { libc::geteuid() } {
                return Err("ipc_unavailable");
            }
            std::fs::remove_file(&p).map_err(|_| "ipc_unavailable")?;
        }
        let l = UnixListener::bind(&p).map_err(|_| "ipc_unavailable")?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "ipc_unavailable")?;
        Ok(l)
    }
    pub async fn connect(paths: &Path) -> Result<UnixStream> {
        let s = UnixStream::connect(path(paths))
            .await
            .map_err(|_| "desktop_offline")?;
        identity(&s, false)?;
        Ok(s)
    }
    pub async fn accept(l: &mut Listener, _: &Path) -> Result<(UnixStream, String)> {
        let (s, _) = l.accept().await.map_err(|_| "ipc_unavailable")?;
        let parent = identity(&s, true)?;
        Ok((s, parent))
    }
    fn identity(s: &UnixStream, client: bool) -> Result<String> {
        let cred = s.peer_cred().map_err(|_| "invalid_peer")?;
        if cred.uid() != unsafe { libc::geteuid() } {
            return Err("invalid_peer");
        }
        #[cfg(target_os = "macos")]
        let (exe, parent) = unsafe {
            use std::os::fd::AsRawFd;
            let mut pid = 0i32;
            let mut len = size_of::<i32>() as libc::socklen_t;
            if libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut i32).cast(),
                &mut len,
            ) != 0
                || pid <= 1
            {
                return Err("invalid_peer");
            }
            let path = |pid: i32| -> Result<PathBuf> {
                let mut b = [0u8; 4096];
                let n = libc::proc_pidpath(pid, b.as_mut_ptr().cast(), b.len() as u32);
                if n <= 0 {
                    return Err("invalid_peer");
                }
                Ok(PathBuf::from(
                    std::str::from_utf8(&b[..n as usize])
                        .map_err(|_| "invalid_peer")?
                        .trim_end_matches('\0'),
                ))
            };
            let exe = path(pid)?;
            let mut info: libc::proc_bsdinfo = std::mem::zeroed();
            let len = size_of::<libc::proc_bsdinfo>() as i32;
            let parent = if client {
                if libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDTBSDINFO,
                    0,
                    (&mut info as *mut libc::proc_bsdinfo).cast(),
                    len,
                ) != len
                    || info.pbi_ppid <= 1
                {
                    return Err("invalid_peer");
                }
                path(info.pbi_ppid as i32)?
            } else {
                exe.clone()
            };
            (exe, parent)
        };
        #[cfg(not(target_os = "macos"))]
        let (exe, parent) = {
            let pid = cred.pid().ok_or("invalid_peer")?;
            let path =
                |p: i32| std::fs::read_link(format!("/proc/{p}/exe")).map_err(|_| "invalid_peer");
            let stat =
                std::fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| "invalid_peer")?;
            let ppid = stat
                .rsplit_once(')')
                .and_then(|(_, s)| s.split_whitespace().nth(1)?.parse().ok())
                .ok_or("invalid_peer")?;
            (path(pid)?, path(if client { ppid } else { pid })?)
        };
        if exe != std::env::current_exe().map_err(|_| "invalid_peer")? {
            return Err("invalid_peer");
        }
        parent
            .into_os_string()
            .into_string()
            .map_err(|_| "invalid_peer")
    }
}

async fn read(s: &mut (impl AsyncRead + Unpin), limit: usize) -> Result<Value> {
    let n = s.read_u32().await.map_err(|_| "ipc_closed")? as usize;
    if n > limit {
        return Err("too_large");
    }
    let mut data = vec![0; n];
    s.read_exact(&mut data).await.map_err(|_| "ipc_closed")?;
    serde_json::from_slice(&data).map_err(|_| "bad_request")
}
async fn write(s: &mut (impl AsyncWrite + Unpin), value: &Value) -> Result<()> {
    let data = serde_json::to_vec(value).map_err(|_| "bad_request")?;
    s.write_u32(data.len() as u32)
        .await
        .map_err(|_| "ipc_closed")?;
    s.write_all(&data).await.map_err(|_| "ipc_closed")
}
pub(super) async fn request(paths: &Path, v: &Value) -> Result<Value> {
    let mut s = platform::connect(paths).await?;
    write(&mut s, v).await?;
    read(&mut s, 262144).await
}
impl Access {
    pub(super) fn listen_ipc(&self, s: &mut State) -> Result<()> {
        if s.ipc.as_ref().is_some_and(|h| !h.is_finished()) {
            return Ok(());
        }
        let mut l = platform::listen(&self.0.paths.root)?;
        let this = self.clone();
        s.ipc = Some(tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                while tasks.try_join_next().is_some() {}
                if tasks.len() >= 8 {
                    tasks.join_next().await;
                    continue;
                }
                let Ok((mut stream, exe)) = platform::accept(&mut l, &this.0.paths.root).await
                else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let a = this.clone();
                tasks.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(16), async {
                        let Ok(req) = read(&mut stream, 65536).await else {
                            return;
                        };
                        let reply = a
                            .adapter(req, exe)
                            .await
                            .unwrap_or_else(|e| json!({"error":e}));
                        let _ = write(&mut stream, &reply).await;
                    })
                    .await;
                });
            }
        }));
        Ok(())
    }
    async fn adapter(&self, req: Value, exe: String) -> Result<Value> {
        let mut s = self.0.state.lock().await;
        s.prune();
        s.rate()?;
        let c = s
            .prefs
            .clients
            .iter()
            .find(|c| req["client"] == c.id)
            .ok_or("unauthorized")?
            .clone();
        if c.executable.is_none() {
            if s.binding.is_none() {
                s.binding = Some(Binding {
                    id: id(),
                    client: c.id,
                    exe,
                    until: Instant::now() + Duration::from_secs(120),
                });
                drop(s);
                self.notify();
            }
            return Err("confirm_client_in_desktop_then_retry");
        }
        if c.executable.as_ref() != Some(&exe) {
            return Err("client_changed");
        }
        let grant = Grant {
            owner: c.id,
            checks: c.checks,
            proposals: c.proposals,
            until: None,
        };
        drop(s);
        self.call(
            &grant,
            req["name"].as_str().ok_or("bad_request")?,
            req["arguments"].clone(),
        )
        .await
    }
}
