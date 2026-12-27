//! Keep the installed bundle available without changing the user's preferred executable.
use super::*;
use singbox_manager::kernel_registry::KERNEL_FILENAME;

pub(super) fn supports_1_14(version: &str) -> bool {
    let clean = version
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let mut parts = clean.split('.');
    let Some(major) = parts.next().and_then(|n| n.parse::<u32>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|n| n.parse::<u32>().ok()) else {
        return false;
    };
    major > 1 || (major == 1 && minor >= 14)
}

pub(super) fn supports_1_14_path(data: &super::OrchestratorData, bin: &Path) -> bool {
    data.state
        .kernels
        .iter()
        .any(|k| Path::new(&k.path) == bin && supports_1_14(&k.version))
}

/// Official macOS builds started by an application cannot see which process owns
/// a connection, so rules per application stop matching without an error. The
/// bundled build fixes this and is updated together with the application.
pub(super) fn auto_update_allowed(state: &VaultState) -> bool {
    state.settings.auto_update_kernel
        && state.kernels.first().is_none_or(|k| {
            k.source == KernelSource::ManagedDownload
                || (k.source == KernelSource::Bundled && !cfg!(target_os = "macos"))
        })
}

fn bundled_paths(exe: &Path) -> Vec<PathBuf> {
    bundled_paths_for(exe, cfg!(target_os = "macos") && !cfg!(any(debug_assertions, test)))
}

fn bundled_paths_for(exe: &Path, strict_macos: bool) -> Vec<PathBuf> {
    let Some(dir) = exe.parent() else {
        return Vec::new();
    };
    #[cfg(target_os = "macos")]
    if strict_macos {
        return if dir.ends_with("Contents/MacOS") {
            vec![dir.join("sing-box")] // Signed helper in Contents/MacOS only.
        } else {
            Vec::new()
        };
    }
    #[cfg(not(target_os = "macos"))]
    let _ = strict_macos;
    #[cfg(windows)]
    let paths = vec![dir.join("cores/sing-box.exe")];
    #[cfg(unix)]
    let paths = vec![
        dir.join("sing-box"), // Signed helper in Contents/MacOS.
        dir.join("../Resources/cores/sing-box"),
        dir.join("../Resources/resources/cores/sing-box"),
        #[cfg(debug_assertions)]
        dir.join("cores/sing-box"),
        #[cfg(debug_assertions)]
        dir.join("../../apps/desktop/src-tauri/resources/cores/sing-box"),
    ];
    paths
}

fn inspect(path: &Path, source: KernelSource) -> Option<KernelVersionRecord> {
    if (source == KernelSource::Bundled && path.is_symlink()) || !path.is_file() {
        return None;
    }
    // Authenticate every release helper before executing it or refreshing the TUN digest.
    #[cfg(target_os = "macos")]
    if !cfg!(any(debug_assertions, test))
        && source == KernelSource::Bundled
        && !std::process::Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", "--all-architectures",
                   r#"-R=identifier "com.claycosmos.nodalroute.sing-box" and anchor apple generic and certificate leaf[subject.OU] = "V49J3X8K3S" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"#])
            .arg(path)
            .status()
            .is_ok_and(|status| status.success())
    {
        return None;
    }
    let path = path.canonicalize().ok()?;
    let (id, name) = match source {
        KernelSource::Bundled => ("core-bundled", "Bundled sing-box"),
        KernelSource::Homebrew => ("core-default", "Homebrew sing-box"),
        KernelSource::SystemPath => ("core-default", "System sing-box"),
        KernelSource::ManagedDownload => ("core-default", "Managed sing-box"),
        KernelSource::CustomBinary => return None,
    };
    inspect_kernel_binary(id, name, &path, source).ok()
}

// The first record is the user's selection. Replace an old bundled record in place
// after an application upgrade or move, including its digest for the TUN preflight.
pub(super) fn discover(
    cores: &Path,
    mut known: Vec<KernelVersionRecord>,
    exe: Option<&Path>,
) -> Option<Vec<KernelVersionRecord>> {
    let fresh = known.is_empty();
    if fresh
        && let Some(managed) = inspect(&cores.join(KERNEL_FILENAME), KernelSource::ManagedDownload)
    {
        known.push(managed);
    }
    let paths = exe.map(bundled_paths).unwrap_or_default();
    let bundled = paths.iter().find_map(|p| inspect(p, KernelSource::Bundled));
    if let Some(mut new) = bundled {
        if let Some(old) = known.iter_mut().find(|k| k.source == KernelSource::Bundled) {
            if old.path == new.path && old.sha256 == new.sha256 && old.version == new.version {
                return None;
            }
            new.id = old.id.clone();
            *old = new;
        } else {
            known.push(new);
        }
        return Some(known);
    }
    // A missing or rejected helper must not leave a runnable stale path in the vault.
    if !paths.is_empty() && known.iter().any(|k| k.source == KernelSource::Bundled) {
        known.retain(|k| k.source != KernelSource::Bundled);
        return Some(known);
    }
    #[cfg(unix)]
    if known.is_empty() {
        for (path, source) in [
            ("/opt/homebrew/bin/sing-box", KernelSource::Homebrew),
            ("/usr/local/bin/sing-box", KernelSource::SystemPath),
        ] {
            if let Some(rec) = inspect(Path::new(path), source) {
                known.push(rec);
                break;
            }
        }
    }
    (fresh && !known.is_empty()).then_some(known)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn supports_initial_rules_and_lan_dns() {
        assert!(supports_1_14("1.14.9"));
        assert!(supports_1_14("v1.14.0-rc.1"));
        assert!(supports_1_14("2.0.0"));
        assert!(!supports_1_14("1.13.12"));
        assert!(!supports_1_14("custom"));
    }

    fn fixture(dir: &Path, version: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let file = dir.join("sing-box");
        std::fs::write(
            &file,
            format!("#!/bin/sh\necho 'sing-box version {version}'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        file
    }

    #[tokio::test]
    async fn failed_restart_refreshes_the_bundled_digest_even_when_idle() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = VaultPaths::from_root(tmp.path().join("data")).unwrap();
        let bin = tmp.path().join("NodalRoute.app/Contents/MacOS");
        let exe = bin.join("NodalRoute");
        fixture(&bin, "1.0.0");
        let first = discover(&vault.cores_dir, vec![], Some(&exe)).unwrap();
        let original = first[0].clone();
        let app = Orchestrator::open_with_paths(vault.clone()).unwrap();
        app.data.write().await.commit_kernels(first).unwrap();
        let guard = app.reserve_app_update("1.2.16").await.unwrap();
        fixture(&bin, "1.1.0");
        assert!(guard.recover_after_restart_failure(exe).await);
        let data = app.data.read().await;
        let refreshed = &data.state.kernels[0];
        assert_eq!(refreshed.id, original.id);
        assert_ne!(refreshed.sha256, original.sha256);
        assert_eq!(refreshed.version, "1.1.0");
        assert!(vault.root.join("update-session.json").is_file());
    }

    #[tokio::test]
    async fn bundled_core_tracks_app_upgrades_without_replacing_custom_or_downloaded_choices() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = VaultPaths::from_root(tmp.path().join("data")).unwrap();
        let cores = vault.cores_dir.clone();
        let bin = tmp.path().join("NodalRoute.app/Contents/MacOS");
        let exe = bin.join("NodalRoute");
        fixture(&bin, "1.0.0");
        let first = discover(&cores, vec![], Some(&exe)).unwrap();
        assert_eq!(first.len(), 1);
        let bundled = first[0].clone();
        assert_eq!(bundled.source, KernelSource::Bundled);
        assert!(discover(&cores, first.clone(), Some(&exe)).is_none());

        let app = Orchestrator::open_with_paths(vault.clone()).unwrap();
        app.data.write().await.commit_kernels(first).unwrap();
        assert_eq!(
            auto_update_allowed(&app.data.read().await.state),
            !cfg!(target_os = "macos")
        );
        let custom = fixture(&tmp.path().join("custom"), "1.2.0");
        let local = app
            .register_kernel(
                "mine".into(),
                custom.display().to_string(),
                KernelSource::CustomBinary,
            )
            .await
            .unwrap();
        assert!(!auto_update_allowed(&app.data.read().await.state));
        let moved = tmp.path().join("Moved.app/Contents/MacOS");
        let path = fixture(&moved, "1.1.0");
        let records = discover(
            &cores,
            app.list_kernels().await,
            Some(&moved.join("NodalRoute")),
        )
        .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].id, local.id);
        assert_eq!(records[1].id, bundled.id);
        assert_eq!(
            records[1].path,
            path.canonicalize().unwrap().to_string_lossy()
        );
        assert_eq!(records[1].version, "1.1.0");
        assert_ne!(records[1].sha256, bundled.sha256);
        app.data.write().await.commit_kernels(records).unwrap();
        assert!(app.delete_kernel(&bundled.id).await.is_err());
        assert_eq!(app.rollback_kernel().await.unwrap(), bundled.id);
        app.switch_kernel(&local.id).await.unwrap();
        let reopened = Orchestrator::open_with_paths(vault).unwrap();
        assert_eq!(reopened.list_kernels().await[0].id, local.id);

        fixture(&cores, "1.3.0");
        let managed = discover(&cores, vec![], Some(&exe)).unwrap();
        assert_eq!(managed[0].source, KernelSource::ManagedDownload);
        let state = VaultState { kernels: managed.clone(), ..Default::default() };
        assert!(auto_update_allowed(&state));
        assert_eq!(managed[1].source, KernelSource::Bundled);
        fixture(&bin, "1.4.0");
        let updated = discover(&cores, managed, Some(&exe)).unwrap();
        assert_eq!(updated[0].version, "1.3.0");
        assert_eq!(updated[1].version, "1.4.0");
        std::fs::remove_file(bin.join("sing-box")).unwrap();
        let remaining = discover(&cores, updated, Some(&exe)).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].source, KernelSource::ManagedDownload);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn strict_macos_release_only_checks_signed_helper_in_macos_dir() {
        let exe = Path::new("/Applications/NodalRoute.app/Contents/MacOS/NodalRoute");
        assert_eq!(
            bundled_paths_for(exe, true),
            vec![PathBuf::from(
                "/Applications/NodalRoute.app/Contents/MacOS/sing-box"
            )]
        );
        assert!(bundled_paths_for(Path::new("/usr/local/bin/nodalroute"), true).is_empty());
    }
}
