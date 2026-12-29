use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use core_model::{
    AppSettings, FailureStage, KernelVersionRecord, OverrideKind, OverrideLayer, OverrideScope,
    ProfileMeta, RouteError, RouteResult, SourceKind,
};
use serde::{Serialize, de::DeserializeOwned};

#[derive(Debug, Clone)]
pub struct VaultPaths {
    pub root: PathBuf,
    pub profiles_dir: PathBuf,
    pub run_dir: PathBuf,
    pub cores_dir: PathBuf,
    pub profiles_index: PathBuf,
    pub overrides_index: PathBuf,
    pub kernels_index: PathBuf,
    pub settings_file: PathBuf,
    pub self_hosted_nodes: PathBuf,
    pub self_hosted_patrol: PathBuf,
    pub service_routes_file: PathBuf,
    pub recovery_ledger: PathBuf,
    pub scoring_policy_file: PathBuf,
    pub eval_history_file: PathBuf,
    pub traffic_stats_file: PathBuf,
    pub cache_db: PathBuf,
}

impl VaultPaths {
    pub fn resolve() -> RouteResult<Self> {
        Self::from_root(Self::locate()?)
    }

    /// Compute the IPC address without creating or chmod-ing the vault in an adapter.
    pub(crate) fn locate() -> RouteResult<PathBuf> {
        let root = if let Ok(custom) = std::env::var("NODAL_ROUTE_HOME") {
            PathBuf::from(custom)
        } else {
            dirs::data_local_dir()
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::StorageIo,
                        "Unable to resolve user data directory",
                    )
                })?
                .join(if cfg!(windows) {
                    "com.claycosmos.nodalroute/data"
                } else {
                    "NodalRoute"
                })
        };
        Ok(root)
    }

    pub fn from_root(root: PathBuf) -> RouteResult<Self> {
        let profiles_dir = root.join("profiles");
        let run_dir = root.join("run");
        let cores_dir = root.join("cores");

        for dir in [&root, &profiles_dir, &run_dir, &cores_dir] {
            private_dir(dir)?;
        }

        Ok(Self {
            profiles_index: root.join("profiles.json"),
            overrides_index: root.join("overrides.json"),
            kernels_index: root.join("kernels.json"),
            settings_file: root.join("settings.json"),
            self_hosted_nodes: root.join("self-hosted-nodes.json"),
            self_hosted_patrol: root.join("self-hosted-patrol.json"),
            service_routes_file: root.join("service-routes.json"),
            recovery_ledger: root.join("recovery_ledger.json"),
            scoring_policy_file: root.join("scoring-policy.json"),
            eval_history_file: root.join("eval-history.json"),
            traffic_stats_file: root.join("traffic-stats.json"),
            cache_db: run_dir.join("cache.db"),
            root,
            profiles_dir,
            run_dir,
            cores_dir,
        })
    }

    pub fn profile_dir(&self, id: &str) -> PathBuf {
        self.profiles_dir.join(id)
    }

    pub fn profile_raw_path(&self, id: &str) -> PathBuf {
        self.profile_dir(id).join("raw.txt")
    }

    pub fn profile_compiled_path(&self, id: &str) -> PathBuf {
        self.profile_dir(id).join("compiled.json")
    }

    pub fn profile_candidate_path(&self, id: &str) -> PathBuf {
        self.profile_dir(id).join("candidate.json")
    }

    pub fn profile_lkg_path(&self, id: &str) -> PathBuf {
        self.profile_dir(id).join("last_known_good.json")
    }

    pub fn profile_runtime_path(&self, id: &str) -> PathBuf {
        self.run_dir.join(format!("{id}.runtime.json"))
    }

    pub fn tun_cache_db(&self) -> PathBuf {
        self.run_dir.join("tun-cache.db")
    }

    // User-mode and launchd lifetimes are independent.
    pub(crate) fn purge_kernel_configs(&self) {
        #[cfg(target_os = "macos")]
        super::kernel_handoff::forget(self);
        self.purge_configs(".runtime.json", None);
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn purge_guard_dns(&self, keep: Option<&Path>) {
        self.purge_configs(".tun-dns.json", keep);
    }

    pub(crate) fn purge_tun_configs(&self) {
        #[cfg(target_os = "macos")]
        self.purge_guard_dns(None);
        self.purge_old_tun_configs(None);
    }

    pub(crate) fn purge_old_tun_configs(&self, keep: Option<&Path>) {
        self.purge_configs(".tun.json", None);
        self.purge_configs(".tun-exit.json", keep);
    }

    fn purge_configs(&self, suffix: &str, keep: Option<&Path>) {
        if let Ok(entries) = fs::read_dir(&self.run_dir) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().ends_with(suffix)
                    && Some(entry.path().as_path()) != keep
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    pub(crate) fn validate_profile(&self, id: &str) -> RouteResult<()> {
        if id.is_empty()
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(RouteError::new(
                FailureStage::StorageIo,
                "Invalid profile identifier",
            ));
        }
        for path in [
            self.profiles_dir.clone(),
            self.profile_dir(id),
            self.profile_raw_path(id),
            self.profile_compiled_path(id),
            self.profile_lkg_path(id),
        ] {
            reject_symlink(&path)?;
        }
        Ok(())
    }
}

fn io_error(error: std::io::Error) -> RouteError {
    RouteError::new(FailureStage::StorageIo, "Private vault operation failed")
        .with_detail(error.to_string())
}

pub(crate) fn unsafe_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(unix)]
    meta.is_symlink()
}

pub(crate) fn reject_symlink(path: &Path) -> RouteResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if unsafe_link(&meta) => Err(RouteError::new(
            FailureStage::StorageIo,
            "Unexpected symbolic link in private vault",
        )),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_error(e)),
        _ => Ok(()),
    }
}

fn create_dir(dir: &Path) -> RouteResult<()> {
    reject_symlink(dir)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir).map_err(io_error)?;
    reject_symlink(dir)
}

fn private_dir(dir: &Path) -> RouteResult<()> {
    create_dir(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_error)?;
    }
    Ok(())
}

/// Same-directory staging keeps rename atomic. A failed check drops the private file.
pub(crate) fn stage_json(dir: &Path, data: &[u8]) -> RouteResult<tempfile::NamedTempFile> {
    use std::io::Write;
    // The LaunchAgent writer also uses this helper. Never chmod an existing shared parent.
    create_dir(dir)?;
    let mut file = tempfile::Builder::new()
        .prefix(".staged-")
        .suffix(".json")
        .tempfile_in(dir)
        .map_err(io_error)?;
    file.write_all(data).map_err(io_error)?;
    file.as_file().sync_all().map_err(io_error)?;
    Ok(file)
}

pub(crate) fn commit_file(file: tempfile::NamedTempFile, path: &Path) -> RouteResult<()> {
    file.persist(path).map_err(|e| io_error(e.error))?;
    Ok(())
}

pub fn write_bytes_atomic(path: &Path, data: &[u8]) -> RouteResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| RouteError::new(FailureStage::StorageIo, "Missing vault directory"))?;
    commit_file(stage_json(parent, data)?, path)
}

pub fn load_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> RouteResult<T> {
    reject_symlink(path)?;
    if !path.try_exists().map_err(io_error)? {
        return Ok(T::default());
    }
    let bytes = fs::read(path).map_err(|e| {
        RouteError::new(
            FailureStage::StorageIo,
            format!("Failed reading {}", path.display()),
        )
        .with_detail(e.to_string())
    })?;
    serde_json::from_slice(&bytes).map_err(|e| {
        RouteError::new(
            FailureStage::StorageIo,
            format!("Corrupted JSON in {}", path.display()),
        )
        .with_detail(e.to_string())
    })
}

pub fn save_json_atomic<T: Serialize>(path: &Path, val: &T) -> RouteResult<()> {
    let data = serde_json::to_vec_pretty(val).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed serializing vault JSON")
            .with_detail(e.to_string())
    })?;
    write_bytes_atomic(path, &data)
}

pub fn save_json_compact_atomic<T: Serialize>(path: &Path, val: &T) -> RouteResult<()> {
    let data = serde_json::to_vec(val).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed serializing vault JSON")
            .with_detail(e.to_string())
    })?;
    write_bytes_atomic(path, &data)
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct VaultState {
    pub profiles: Vec<ProfileMeta>,
    pub overrides: Vec<OverrideLayer>,
    pub kernels: Vec<KernelVersionRecord>,
    pub settings: AppSettings,
    pub active_profile_id: Option<String>,
    pub active_kernel_id: Option<String>,
    pub previous_kernel_id: Option<String>,
}

pub struct ImportedProfileEntry {
    pub name: String,
    pub content: String,
    pub kind: SourceKind,
}

pub struct ClashPartyImport {
    pub profiles: Vec<ImportedProfileEntry>,
    pub overrides: Vec<OverrideLayer>,
}

/// Imports Clash Party profiles (`profiles/*.yaml`) and overrides (`override/*.yaml|*.js`)
/// from an existing Clash Party data folder into NodalRoute.
/// Rejects symlinks and enforces per-file (16 MiB) and count caps (Invariant I5).
pub fn scan_clash_party_directory(dir: &Path) -> RouteResult<ClashPartyImport> {
    const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_ENTRIES: usize = 256;

    let read_safe_text = |p: &Path| -> Option<String> {
        let meta = fs::symlink_metadata(p).ok()?;
        if meta.is_symlink() || !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            return None;
        }
        fs::read_to_string(p).ok()
    };

    let dir_meta = fs::symlink_metadata(dir).map_err(|_| {
        RouteError::new(
            FailureStage::StorageIo,
            format!("Clash Party directory not found: {}", dir.display()),
        )
    })?;
    if dir_meta.is_symlink() || !dir_meta.is_dir() {
        return Err(RouteError::new(
            FailureStage::StorageIo,
            "Refusing symlink or non-directory Clash Party import path",
        ));
    }

    let mut profiles = Vec::new();
    let mut overrides = Vec::new();

    let profiles_sub = dir.join("profiles");
    if fs::symlink_metadata(&profiles_sub).is_ok_and(|m| !m.is_symlink() && m.is_dir())
        && let Ok(entries) = fs::read_dir(&profiles_sub)
    {
        for entry in entries.flatten().take(MAX_ENTRIES) {
            let p = entry.path();
            if matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("yaml" | "yml" | "json")
            ) && let Some(content) = read_safe_text(&p)
            {
                let name = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Imported")
                    .to_string();
                let kind = singbox_compiler::detect_source_kind(&content)?;
                profiles.push(ImportedProfileEntry {
                    name,
                    content,
                    kind,
                });
            }
        }
    }

    let override_sub = dir.join("override");
    if fs::symlink_metadata(&override_sub).is_ok_and(|m| !m.is_symlink() && m.is_dir())
        && let Ok(entries) = fs::read_dir(&override_sub)
    {
        for (idx, entry) in entries.flatten().take(MAX_ENTRIES).enumerate() {
            let p = entry.path();
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            let kind = match ext {
                "yaml" | "yml" => Some(OverrideKind::YamlPatch),
                "json" => Some(OverrideKind::JsonPatch),
                "js" => Some(OverrideKind::JsScript),
                _ => None,
            };
            if let Some(ov_kind) = kind
                && let Some(content) = read_safe_text(&p)
            {
                let name = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Clash Party Override")
                    .to_string();
                overrides.push(OverrideLayer {
                    id: format!("cp-ov-{}", uuid::Uuid::new_v4()),
                    name,
                    scope: OverrideScope::Global,
                    profile_id: None,
                    kind: ov_kind,
                    enabled: false,
                    order: idx as i32,
                    content,
                    remote_url: None,
                    updated_at: Utc::now(),
                });
            }
        }
    }

    Ok(ClashPartyImport {
        profiles,
        overrides,
    })
}

// A single undo record is sufficient under op_lock. Paths are derived from a
// validated ID, never from serialized filenames. Refresh never writes Keychain.
// v2 stores raw backup files in `.refresh-undo/` (avoiding JSON-escaping tens
// of MiB of compiled configs) and commits a small manifest at `refresh-undo.json`.
// v3 also records exactly which service policy the transaction intends to write.
// v1 inline manifests remain readable for seamless recovery across upgrades.
#[derive(Serialize, serde::Deserialize)]
#[serde(untagged)]
enum RefreshUndo {
    Files {
        version: u8,
        id: String,
        has_lkg: bool,
        #[serde(default)]
        compiled_missing: bool,
        #[serde(default)]
        has_routes: bool,
    },
    V1 {
        id: String,
        raw: String,
        compiled: String,
        lkg: Option<String>,
        index: String,
    },
}

/// The desktop application holds this file for as long as it runs (macOS).
pub(super) fn lock_desktop(paths: &VaultPaths) -> RouteResult<fs::File> {
    let path = paths.root.join(".desktop.lock");
    reject_symlink(&path)?;
    let mut options = fs::File::options();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path).map_err(io_error)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(RouteError::new(
            FailureStage::StorageIo,
            "NodalRoute is running. Quit it first, or make this change in the application.",
        )),
        Err(fs::TryLockError::Error(e)) => Err(io_error(e)),
    }
}

fn refresh_record(paths: &VaultPaths) -> PathBuf {
    paths.root.join("refresh-undo.json")
}

fn refresh_backup_dir(paths: &VaultPaths) -> PathBuf {
    paths.root.join(".refresh-undo")
}

// A missing store is a clean first start. An unsafe or unreadable store
// must never be mistaken for one, followed, or opened as a blocking FIFO.
pub(super) fn read_service_routes(path: &Path) -> RouteResult<Option<Vec<u8>>> {
    use std::io::Read;
    let invalid = || {
        RouteError::new(
            FailureStage::StorageIo,
            "服务策略文件必须是独立的普通文件。",
        )
    };
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error(e)),
    };
    if !meta.is_file() || unsafe_link(&meta) {
        return Err(invalid());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path).map_err(io_error)?;
    let opened = file.metadata().map_err(io_error)?;
    if !opened.is_file() || unsafe_link(&opened) {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.nlink() != 1 || (meta.dev(), meta.ino()) != (opened.dev(), opened.ino()) {
            return Err(invalid());
        }
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io_error)?;
    Ok(Some(bytes))
}

fn copy_private_file(src: &Path, dst: &Path) -> RouteResult<()> {
    reject_symlink(src)?;
    reject_symlink(dst)?;
    let bytes = fs::read(src).map_err(io_error)?;
    write_bytes_atomic(dst, &bytes)
}

pub(super) fn begin_refresh(
    paths: &VaultPaths,
    id: &str,
    expected_version: Option<&str>,
) -> RouteResult<()> {
    paths.validate_profile(id)?;
    let record = refresh_record(paths);
    let dir = refresh_backup_dir(paths);
    reject_symlink(&record)?;
    reject_symlink(&dir)?;
    reject_symlink(&paths.profiles_index)?;
    if record.try_exists().map_err(io_error)? {
        return Err(RouteError::new(
            FailureStage::StorageIo,
            "Unfinished refresh. Restart to recover before writing.",
        ));
    }
    let raw = fs::read(paths.profile_raw_path(id)).map_err(io_error)?;
    if let Some(expected) = expected_version {
        use sha2::{Digest, Sha256};
        if hex::encode(Sha256::digest(&raw)) != expected {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "订阅源码已更新，草稿尚未保存。请复制草稿后重新打开编辑器。",
            )
            .with_code("source_changed"));
        }
    }
    if dir.try_exists().map_err(io_error)? {
        fs::remove_dir_all(&dir).map_err(io_error)?;
    }
    private_dir(&dir)?;
    write_bytes_atomic(&dir.join("raw.txt"), &raw)?;
    drop(raw);
    let compiled = paths.profile_compiled_path(id);
    reject_symlink(&compiled)?;
    let compiled_missing = !compiled.try_exists().map_err(io_error)?;
    if !compiled_missing {
        copy_private_file(&compiled, &dir.join("compiled.json"))?;
    }
    let lkg = paths.profile_lkg_path(id);
    let has_lkg = lkg.try_exists().map_err(io_error)?;
    if has_lkg {
        copy_private_file(&lkg, &dir.join("lkg.json"))?;
    }
    copy_private_file(&paths.profiles_index, &dir.join("profiles.json"))?;
    let routes = read_service_routes(&paths.service_routes_file)?;
    if let Some(bytes) = &routes {
        write_bytes_atomic(&dir.join("service-routes.json"), bytes)?;
    }
    let manifest = RefreshUndo::Files {
        has_routes: routes.is_some(),
        compiled_missing,
        version: 3,
        id: id.to_owned(),
        has_lkg,
    };
    save_json_atomic(&record, &manifest)
}

// Stage the exact replacement before committing it. Until this point even a
// crash during a kernel restart gives recovery no authority over the policy.
pub(super) fn stage_refresh_routes(
    paths: &VaultPaths,
    next: &core_model::ServiceRouteStore,
) -> RouteResult<tempfile::NamedTempFile> {
    let dir = refresh_backup_dir(paths);
    reject_symlink(&dir)?;
    let bytes = serde_json::to_vec_pretty(next)
        .map_err(|_| RouteError::new(FailureStage::StorageIo, "服务策略序列化失败。"))?;
    write_bytes_atomic(&dir.join("routes-intended.json"), &bytes)?;
    stage_json(&paths.root, &bytes)
}

pub(super) fn finish_refresh(paths: &VaultPaths) -> RouteResult<()> {
    let record = refresh_record(paths);
    fs::remove_file(&record).map_err(io_error)?;
    let dir = refresh_backup_dir(paths);
    if dir.try_exists().map_err(io_error)? {
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}

pub(super) fn recover_refresh(paths: &VaultPaths) -> RouteResult<()> {
    if refresh_record(paths).try_exists().map_err(io_error)? {
        restore_refresh(paths)?;
        finish_refresh(paths)?;
    } else {
        let dir = refresh_backup_dir(paths);
        if dir.try_exists().map_err(io_error)? {
            reject_symlink(&dir)?;
            let _ = fs::remove_dir_all(&dir);
        }
    }
    Ok(())
}

pub(super) fn restore_refresh(paths: &VaultPaths) -> RouteResult<()> {
    let record = refresh_record(paths);
    reject_symlink(&record)?;
    if !record.try_exists().map_err(io_error)? {
        return Ok(());
    }
    let undo: RefreshUndo =
        serde_json::from_slice(&fs::read(&record).map_err(io_error)?).map_err(|_| {
            RouteError::new(
                FailureStage::StorageIo,
                "Invalid refresh recovery record. Preserve the vault for recovery.",
            )
        })?;
    match undo {
        RefreshUndo::Files {
            version: version @ (2 | 3),
            id,
            has_lkg,
            has_routes,
            compiled_missing,
        } => {
            paths.validate_profile(&id)?;
            reject_symlink(&paths.profiles_index)?;
            let dir = refresh_backup_dir(paths);
            reject_symlink(&dir)?;
            copy_private_file(&dir.join("raw.txt"), &paths.profile_raw_path(&id))?;
            let compiled = paths.profile_compiled_path(&id);
            if version == 3 && compiled_missing {
                if compiled.try_exists().map_err(io_error)? {
                    fs::remove_file(&compiled).map_err(io_error)?;
                }
            } else {
                copy_private_file(&dir.join("compiled.json"), &compiled)?;
            }
            let lkg_dst = paths.profile_lkg_path(&id);
            if has_lkg {
                copy_private_file(&dir.join("lkg.json"), &lkg_dst)?;
            } else if lkg_dst.try_exists().map_err(io_error)? {
                fs::remove_file(&lkg_dst).map_err(io_error)?;
            }
            copy_private_file(&dir.join("profiles.json"), &paths.profiles_index)?;
            if has_routes {
                if version == 3 {
                    let intended = read_service_routes(&dir.join("routes-intended.json"))?;
                    if intended.is_none()
                        || read_service_routes(&paths.service_routes_file)? != intended
                    {
                        // No write or an external change. Never replace a different policy.
                        return Ok(());
                    }
                }
                // Restore the committed backup by renaming over the destination.
                // Never read through a substituted link or write to its target.
                let routes =
                    read_service_routes(&dir.join("service-routes.json"))?.ok_or_else(|| {
                        RouteError::new(FailureStage::StorageIo, "服务策略恢复副本缺失。")
                    })?;
                write_bytes_atomic(&paths.service_routes_file, &routes)?;
            }
        }
        RefreshUndo::Files { .. } => {
            return Err(RouteError::new(
                FailureStage::StorageIo,
                "Invalid refresh recovery record. Preserve the vault for recovery.",
            ));
        }
        RefreshUndo::V1 {
            id,
            raw,
            compiled,
            lkg,
            index,
        } => {
            paths.validate_profile(&id)?;
            reject_symlink(&paths.profiles_index)?;
            write_bytes_atomic(&paths.profile_raw_path(&id), raw.as_bytes())?;
            write_bytes_atomic(&paths.profile_compiled_path(&id), compiled.as_bytes())?;
            let path = paths.profile_lkg_path(&id);
            if let Some(lkg) = lkg {
                write_bytes_atomic(&path, lkg.as_bytes())?
            } else if path.try_exists().map_err(io_error)? {
                fs::remove_file(path).map_err(io_error)?
            }
            write_bytes_atomic(&paths.profiles_index, index.as_bytes())?;
        }
    }
    Ok(())
}
