//! Per-vault receipt for the ordinary child only. No API secret, TUN helper,
//! process name or user-supplied PID is used as authority to stop a listener.
use super::*;
use local_net::port_owner::owned::ChildIdentity;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::Duration;

const FILE: &str = "user-kernel-owner.json";

#[derive(Serialize, Deserialize)]
struct Receipt {
    child: ChildIdentity,
    profile: String,
    mixed: u16,
    api: u16,
    config_sha256: String,
}

fn private_file(path: &Path) -> Option<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    (meta.is_file()
        && meta.nlink() == 1
        && meta.mode() & 0o077 == 0
        && meta.uid() == nix::unistd::Uid::current().as_raw())
    .then_some(file)
}

fn digest(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    std::io::copy(&mut private_file(path)?, &mut hash).ok()?;
    Some(hex::encode(hash.finalize()))
}

impl Receipt {
    fn capture(handle: &ManagedKernelProcess) -> Option<Self> {
        let api = handle.api_addr.parse::<std::net::SocketAddrV4>().ok()?;
        if !api.ip().is_loopback() {
            return None;
        }
        Some(Self {
            child: ChildIdentity::capture(handle.pid()?, &handle.binary_path)?,
            profile: handle.profile_id.clone(),
            mixed: handle.mixed_port,
            api: api.port(),
            config_sha256: digest(&handle.config_path)?,
        })
    }
}

pub(super) fn remember(handle: &ManagedKernelProcess) {
    let Some(dir) = handle.config_path.parent() else {
        return;
    };
    let path = dir.join(FILE);
    if Receipt::capture(handle)
        .is_none_or(|record| vault::save_json_atomic(&path, &record).is_err())
    {
        // Failure to record must never make an unverified listener eligible.
        let _ = std::fs::remove_file(path);
        tracing::warn!("Could not record user kernel ownership for crash recovery");
    }
}

pub(super) fn forget(paths: &VaultPaths) {
    let _ = std::fs::remove_file(paths.run_dir.join(FILE));
}

fn retire(paths: &VaultPaths, port: u16, kernels: &[KernelVersionRecord]) -> Option<()> {
    let file = private_file(&paths.run_dir.join(FILE))?;
    if file.metadata().ok()?.len() > 16384 {
        return None;
    }
    let record: Receipt = serde_json::from_reader(file).ok()?;
    if record.mixed != port
        || !kernels.iter().any(|k| {
            Path::new(&k.path).canonicalize().ok().as_deref() == Some(record.child.binary())
        })
    {
        return None;
    }
    paths.validate_profile(&record.profile).ok()?;
    let config = paths.profile_runtime_path(&record.profile);
    if digest(&config)? != record.config_sha256 {
        return None;
    }
    record
        .child
        .retire_if_orphan(port, record.api, &config)
        .then_some(())
}

impl Orchestrator {
    /// Called only by an explicit start or a permitted automatic restart under
    /// op_lock. Merely inspecting a conflict must never terminate anything.
    pub(super) async fn check_or_recover_port(&self, port: u16, lan: bool) -> RouteResult<()> {
        let Err(err) = check_mixed_port(port, lan) else {
            return Ok(());
        };
        if !err.port_conflict.as_ref().is_some_and(|c| c.tcp) {
            return Err(err);
        }
        // A different UDP owner would still block launch after the TCP
        // listener exits. Do not interrupt service for an impossible handoff.
        if std::net::UdpSocket::bind((if lan { "0.0.0.0" } else { "127.0.0.1" }, port)).is_err() {
            return Err(err);
        }
        let (paths, kernels) = {
            let data = self.data.read().await;
            if data.active_kernel.is_some() || !matches!(data.snapshot.tun, TunState::Disabled) {
                return Err(err);
            }
            (data.paths.clone(), data.state.kernels.clone())
        };
        let retired = tokio::task::spawn_blocking(move || retire(&paths, port, &kernels))
            .await
            .ok()
            .flatten()
            .is_some();
        if retired {
            // Signal exactly once. A relaunch or a different owner during the
            // wait is always a new conflict, never a reason to escalate.
            for _ in 0..30 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if check_mixed_port(port, lan).is_ok() {
                    return Ok(());
                }
            }
        }
        check_mixed_port(port, lan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_must_be_private_and_unlinked() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let other = dir.path().join("other");
        vault::save_json_atomic(&path, &"test").unwrap();
        assert!(private_file(&path).is_some());
        symlink(&path, &other).unwrap();
        assert!(private_file(&other).is_none());
        std::fs::remove_file(&other).unwrap();
        std::fs::hard_link(&path, &other).unwrap();
        assert!(private_file(&path).is_none());
        std::fs::remove_file(other).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(private_file(&path).is_none());
    }

    #[tokio::test]
    async fn unrecorded_listener_is_never_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        for malformed in [false, true] {
            if malformed {
                vault::save_json_atomic(&paths.run_dir.join(FILE), &serde_json::json!({"pid": 1}))
                    .unwrap();
            }
            let err = app.check_or_recover_port(port, false).await.unwrap_err();
            assert_eq!(err.port_conflict.unwrap().port, port);
            assert!(std::net::TcpStream::connect(listener.local_addr().unwrap()).is_ok());
        }
    }

    // Run a real kernel on disposable loopback ports. Exit the test host without
    // destructors to model a crash; the parent then exercises normal recovery.
    #[tokio::test]
    #[ignore = "requires standalone NODAL_ROUTE_TEST_SING_BOX without the parent-pipe watchdog and local loopback sockets"]
    async fn orphan_round_trip() {
        const FIXTURE: &str = "NODAL_TEST_ORPHAN_VAULT";
        if let Some(path) = std::env::var_os(FIXTURE) {
            let paths = VaultPaths::from_root(path.into()).unwrap();
            let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
            app.register_kernel(
                "test".into(),
                std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
                KernelSource::CustomBinary,
            )
            .await
            .unwrap();
            let mut settings = app.get_settings().await;
            settings.mixed_port = allocate_loopback_port().unwrap();
            let port = settings.mixed_port;
            app.update_settings(settings).await.unwrap();
            let profile = app
                .import_profile_text(
                    "test".into(),
                    r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#.into(),
                    None,
                )
                .await
                .unwrap();
            app.start_or_reload_profile(&profile.id).await.unwrap();
            assert!(paths.run_dir.join(FILE).exists());
            let second = Orchestrator::open_with_paths(paths).unwrap();
            assert!(second.check_or_recover_port(port, false).await.is_err());
            assert!(app.get_snapshot().await.kernel_ready);
            std::process::exit(0);
        }
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().canonicalize().unwrap()).unwrap();
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "kernel_handoff::tests::orphan_round_trip",
                    "--nocapture"
                ])
                .env(FIXTURE, &paths.root)
                .status()
                .unwrap()
                .success()
        );
        let path = paths.run_dir.join(FILE);
        let mut record: Receipt = serde_json::from_reader(private_file(&path).unwrap()).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let port = record.mixed;
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let real_api = record.api;
        record.api = other.local_addr().unwrap().port();
        vault::save_json_atomic(&path, &record).unwrap();
        assert!(app.check_or_recover_port(port, false).await.is_err());
        assert!(std::net::TcpStream::connect(other.local_addr().unwrap()).is_ok());
        record.api = real_api;
        vault::save_json_atomic(&path, &record).unwrap();
        let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
        assert!(app.check_or_recover_port(port, false).await.is_err());
        drop(udp);
        let hash = std::mem::take(&mut record.config_sha256);
        vault::save_json_atomic(&path, &record).unwrap();
        assert!(app.check_or_recover_port(port, false).await.is_err());
        record.config_sha256 = hash;
        vault::save_json_atomic(&path, &record).unwrap();
        app.start_or_reload_profile(&record.profile).await.unwrap();
        let snap = app.get_snapshot().await;
        assert!(matches!(snap.kernel, KernelState::Running {mixed_port, ..} if mixed_port == port));
        app.stop_kernel().await.unwrap();
        assert!(!path.exists());
        check_mixed_port(port, false).unwrap();
    }
}
