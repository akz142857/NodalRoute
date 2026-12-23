use std::{fs, path::Path};

use serde_json::json;
use tauri::test::{mock_builder, mock_context, noop_assets};
use tauri_plugin_updater::UpdaterExt;

use super::*;

fn updater(current: &str, exe: &Path, key: Option<String>) -> tauri_plugin_updater::Updater {
    build_updater(current, exe, key, None)
}

fn build_updater(
    current: &str,
    exe: &Path,
    key: Option<String>,
    target: Option<&str>,
) -> tauri_plugin_updater::Updater {
    let mut ctx = mock_context(noop_assets());
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../../tauri.conf.json")).unwrap();
    ctx.config_mut().plugins = serde_json::from_value(config["plugins"].clone()).unwrap();
    ctx.package_info_mut().version = current.parse().unwrap();
    let app = mock_builder()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .build(ctx)
        .unwrap();
    let mut builder = app.updater_builder().executable_path(exe);
    if let Some(target) = target {
        builder = builder.target(target);
    }
    if let Some(key) = key {
        builder = builder.pubkey(key);
    }
    source::stable(builder).unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn manual_quit_only_refreshes_a_successfully_restored_session() {
    let updates = Updates::new("1.2.14".into());
    assert_eq!(updates.pending_manual_restart(), None);
    for (error, expected) in [
        (None, None),
        (Some(Failure::RestartRecovery), None),
        (Some(Failure::Restart), Some("1.2.15")),
    ] {
        {
            let mut session = updates.0.lock().unwrap();
            session.status.version = Some("1.2.15".into());
            session.transition(Phase::Installed, error);
        }
        assert_eq!(updates.pending_manual_restart().as_deref(), expected);
    }
}

#[test]
fn stable_only_and_no_untrusted_download_locations() {
    let client = updater(
        "1.1.0",
        Path::new("/tmp/NodalRoute.app/Contents/MacOS/NodalRoute"),
        None,
    );
    let release = |version: &str, url: &str| {
        let entry = json!({"url":url, "signature":"placeholder"});
        let value = json!({"version":version, "platforms":{"darwin-aarch64":entry, "darwin-x86_64":entry, "windows-x86_64":entry}});
        source::select(&client, &serde_json::to_vec(&value).unwrap())
    };
    #[cfg(windows)]
    let url = format!(
        "{}/download/v1.2.0/NodalRoute_1.2.0_x64-setup.exe",
        source::RELEASES
    );
    #[cfg(not(windows))]
    let url = format!("{}/download/v1.2.0/NodalRoute.app.tar.gz", source::RELEASES);
    for v in ["1.0.0", "1.1.0", "1.1.0+other", "1.2.0-rc.1"] {
        assert!(release(v, &url).unwrap().is_none());
    }
    assert!(release("1.2.0", &url).unwrap().is_some());
    for invalid in [
        url.replace("https:", "http:"),
        url.replace("github.com", "github.com.example.org"),
        url.replace("v1.2.0", "v1.0.0"),
        url.replace("github.com", "user@github.com"),
    ] {
        assert!(matches!(release("1.2.0", &invalid), Err(Failure::Manifest)));
    }
    assert!(matches!(
        source::select(&client, br#"{"version":"2.0.0","platforms":{}}"#),
        Err(Failure::Platform)
    ));
    assert!(matches!(
        source::select(&client, b"not JSON"),
        Err(Failure::Manifest)
    ));
}

#[test]
fn concurrent_checks_do_not_replace_a_download_or_install() {
    let mut s = Session::default();
    s.begin_check(false).unwrap();
    assert!(s.begin_check(true).is_err());
    s.finish_check(Err(Failure::Missing));
    assert_eq!(s.status.phase, Phase::Idle);
    assert_eq!(s.status.error, Some(Failure::Missing));
    s.status.revision = 2;
    assert!(s.begin_check(true).is_err());
    s.begin_check(false).unwrap();
    s.finish_check(Ok(None));
    assert_eq!(s.status.phase, Phase::Current);
    for phase in [
        Phase::Downloading,
        Phase::Verifying,
        Phase::Ready,
        Phase::Installing,
        Phase::Restoring,
        Phase::Installed,
    ] {
        s.transition(phase, None);
        assert!(s.begin_check(false).is_err());
        assert_eq!(s.status.phase, phase);
    }
}

#[test]
fn restoring_network_blocks_exit_and_keeps_distinct_failure_reasons() {
    let updates = Updates::default();
    updates.0.lock().unwrap().transition(Phase::Restoring, None);
    assert!(matches!(updates.exit_action(), ExitAction::Cancel));
    assert_eq!(
        Failure::from(orchestrator::UpdateBlock::ProxyRestored),
        Failure::ProxyRestored
    );
    assert_eq!(
        Failure::from(orchestrator::UpdateBlock::TunStop),
        Failure::TunStop
    );
    assert_eq!(
        Failure::from(orchestrator::UpdateBlock::Recovery),
        Failure::Recovery
    );
}

#[test]
fn periodic_background_check_is_non_disruptive_and_respects_revisions() {
    assert_eq!(CHECK_INTERVAL, Duration::from_secs(5 * 60));

    let client = updater(
        "1.1.0",
        Path::new("/tmp/NodalRoute.app/Contents/MacOS/NodalRoute"),
        None,
    );
    #[cfg(windows)]
    let url = format!(
        "{}/download/v1.2.0/NodalRoute_1.2.0_x64-setup.exe",
        source::RELEASES
    );
    #[cfg(not(windows))]
    let url = format!("{}/download/v1.2.0/NodalRoute.app.tar.gz", source::RELEASES);
    let entry = json!({"url": url, "signature": "placeholder"});
    let manifest = json!({
        "version": "1.2.0",
        "notes": "Bug fixes",
        "platforms": {
            "darwin-aarch64": entry,
            "darwin-x86_64": entry,
            "windows-x86_64": entry
        }
    });
    let update = source::select(&client, &serde_json::to_vec(&manifest).unwrap())
        .unwrap()
        .unwrap();

    let mut s = Session::default();
    let rev = s.begin_background_check().unwrap();
    // Overlapping background checks are rejected and phase does not flicker to Checking.
    assert!(s.begin_background_check().is_none());
    assert_eq!(s.status.phase, Phase::Idle);

    // Discovers available update cleanly.
    assert!(s.finish_background_check(rev, Ok(Some(update.clone()))));
    s.status.revision += 1;
    assert_eq!(s.status.phase, Phase::Available);
    assert_eq!(s.status.version.as_deref(), Some("1.2.0"));
    assert_eq!(s.status.error, None);

    // Transient network failure does not wipe Available or flash an error.
    let rev = s.begin_background_check().unwrap();
    assert!(!s.finish_background_check(rev, Err(Failure::Network)));
    assert_eq!(s.status.phase, Phase::Available);
    assert_eq!(s.status.version.as_deref(), Some("1.2.0"));
    assert_eq!(s.status.error, None);

    // Stale background completion is discarded if revision changed while in flight.
    let rev = s.begin_background_check().unwrap();
    s.status.revision += 1;
    assert!(!s.finish_background_check(rev, Ok(None)));
    assert_eq!(s.status.phase, Phase::Available);
    assert_eq!(s.status.version.as_deref(), Some("1.2.0"));

    // Never runs during active download, verification, ready, or installation phases.
    for phase in [
        Phase::Checking,
        Phase::Downloading,
        Phase::Verifying,
        Phase::Ready,
        Phase::Installing,
        Phase::Restoring,
        Phase::Installed,
    ] {
        s.transition(phase, None);
        assert!(s.begin_background_check().is_none());
    }
}

#[test]
fn cancellation_at_last_chunk_discards_payload_and_allows_retry() {
    let mut session = Session::default();
    session.transition(Phase::Downloading, None);
    assert_eq!(session.finish_download(Some(Ok(vec![1]))), None);
    assert_eq!(session.status.phase, Phase::Available);
    assert!(session.verified.is_none());
    session.cancel = Some(oneshot::channel().0);
    assert_eq!(session.finish_download(Some(Err(Failure::Network))), None);
    assert_eq!(session.status.error, Some(Failure::Network));
    session.cancel = Some(oneshot::channel().0);
    assert_eq!(session.finish_download(Some(Ok(vec![2]))), Some(vec![2]));
    assert_eq!(session.status.phase, Phase::Verifying);
    assert!(session.status.error.is_none() && session.verified.is_none());
}

#[test]
#[cfg(not(windows))]
fn require_installed_application() {
    for path in [
        "/Volumes/Disk/NodalRoute.app/Contents/MacOS/NodalRoute",
        "/tmp/AppTranslocation/NodalRoute.app/Contents/MacOS/NodalRoute",
        "/tmp/target/debug/nodalroute-desktop",
        "/tmp/X.app/unexpected/MacOS/Test",
    ] {
        assert!(package::installed_bundle(Path::new(path)).is_err());
    }
}

#[test]
fn old_preferences_default_to_checks_and_preserve_opt_out() {
    let old: core_model::AppSettings =
        serde_json::from_str(r#"{"auto_update_kernel":false}"#).unwrap();
    assert!(old.check_app_updates_on_startup && !old.auto_update_kernel);
    let disabled: core_model::AppSettings =
        serde_json::from_str(r#"{"check_app_updates_on_startup":false}"#).unwrap();
    assert!(!disabled.check_app_updates_on_startup && disabled.auto_update_kernel);
}

#[tokio::test]
async fn route_mutations_and_unresolved_recovery_block_updates() {
    let dir = tempfile::tempdir().unwrap();
    let paths = orchestrator::vault::VaultPaths::from_root(dir.path().into()).unwrap();
    let ledger = paths.recovery_ledger.clone();
    let orch = orchestrator::Orchestrator::open_with_paths(paths).unwrap();
    let guard = orch.reserve_app_update(env!("CARGO_PKG_VERSION")).await.unwrap();
    assert!(orch.reserve_app_update(env!("CARGO_PKG_VERSION")).await.is_none());
    drop(guard);
    fs::write(ledger, b"unresolved").unwrap();
    assert!(orch.reserve_app_update(env!("CARGO_PKG_VERSION")).await.is_none());
}

// Offline acceptance with a real signed archive. Only the test binary may override
// the key for disposable fixtures. The production verifier uses the embedded key.
#[test]
#[ignore = "requires signed macOS artifacts"]
#[cfg(not(windows))]
fn signed_archive_round_trip() {
    let out = std::path::PathBuf::from(std::env::var_os("NODALROUTE_UPDATE_DIR").unwrap());
    let root = tempfile::tempdir().unwrap();
    let bundle = root.path().join("NodalRoute.app");
    let exe = bundle.join("Contents/MacOS/NodalRoute");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    fs::write(&exe, b"previous").unwrap();
    let key = std::env::var("NODALROUTE_TEST_PUBLIC_KEY").ok();
    let client = updater("0.0.0", &exe, key);
    let manifest = fs::read(out.join("latest.json")).unwrap();
    let update = source::select(&client, &manifest).unwrap().unwrap();
    let mut bytes = fs::read(out.join("NodalRoute.app.tar.gz")).unwrap();
    assert!(bytes.len() <= source::MAX_PACKAGE);
    update.verify(&bytes).unwrap();
    package::validate(&bytes, &update.version, "com.claycosmos.nodalroute").unwrap();
    assert!(package::validate(&bytes, "99.0.0", "com.claycosmos.nodalroute").is_err());
    assert!(package::validate(&bytes, &update.version, "other.app").is_err());
    let mut mismatch = update.clone();
    mismatch.version = "999.999.999".into();
    assert!(mismatch.verify(&bytes).is_err());
    bytes[0] ^= 1;
    assert!(update.install(&bytes).is_err());
    assert_eq!(fs::read(&exe).unwrap(), b"previous");
    bytes[0] ^= 1;
    update.install(&bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let helper = fs::metadata(bundle.join("Contents/MacOS/sing-box")).unwrap();
        assert!(helper.is_file() && helper.permissions().mode() & 0o100 != 0);
        let notices = bundle.join("Contents/Resources/cores");
        assert_eq!(
            fs::read(notices.join("GPL-3.0.txt")).unwrap(),
            include_bytes!("../../../../../licenses/GPL-3.0.txt").as_slice()
        );
        assert!(fs::read_to_string(notices.join("SOURCE.txt")).unwrap().contains("-source.zip"));
    }
    let info = plist::Value::from_file(bundle.join("Contents/Info.plist")).unwrap();
    assert_eq!(
        info.as_dictionary().unwrap()["CFBundleShortVersionString"].as_string(),
        Some(update.version.as_str())
    );
}

/// On a signing host, verify the exact release bytes with the embedded key.
/// The disposable Windows runner also exercises NSIS handoff using a test key.
#[test]
#[ignore = "requires a signed Windows installer"]
fn signed_windows_installer() {
    let out = std::path::PathBuf::from(std::env::var_os("NODALROUTE_UPDATE_DIR").unwrap());
    let key = std::env::var("NODALROUTE_TEST_PUBLIC_KEY").ok();
    let exe = std::env::current_exe().unwrap();
    let client = build_updater("0.0.0", &exe, key.clone(), Some("windows-x86_64"));
    let manifest = fs::read(out.join("latest-windows.json")).unwrap();
    let update = client
        .restore_update(serde_json::from_slice(&manifest).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(update.version, env!("CARGO_PKG_VERSION"));
    let name = format!("NodalRoute_{}_x64-setup.exe", update.version);
    let url = format!("{}/download/v{}/{}", source::RELEASES, update.version, name);
    assert_eq!(update.download_url.as_str(), url);
    let mut bytes = fs::read(out.join(&name)).unwrap();
    assert!(bytes.len() <= source::MAX_PACKAGE);
    assert_eq!(
        fs::read_to_string(out.join(format!("{name}.sig")))
            .unwrap()
            .trim(),
        update.signature
    );
    update.verify(&bytes).unwrap();
    let mut wrong = update.clone();
    wrong.version = "99.0.0".into();
    assert!(wrong.verify(&bytes).is_err());
    bytes[0] ^= 1;
    assert!(update.verify(&bytes).is_err());
    bytes[0] ^= 1;
    #[cfg(windows)]
    if key.is_some() && std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
        let client = updater("0.0.0", &exe, key);
        let candidate = source::select(&client, &manifest).unwrap().unwrap();
        package::validate(&bytes, &candidate.version, "com.claycosmos.nodalroute").unwrap();
        candidate.install(&bytes).unwrap();
        panic!("successful NSIS handoff must exit the test process");
    }
}
