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
    pub recovery_ledger: PathBuf,
    pub cache_db: PathBuf,
}

impl VaultPaths {
    pub fn resolve() -> RouteResult<Self> {
        let root = if let Ok(custom) = std::env::var("NODAL_ROUTE_HOME") {
            PathBuf::from(custom)
        } else {
            dirs::data_dir()
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::StorageIo,
                        "Unable to resolve macOS Application Support directory",
                    )
                })?
                .join("NodalRoute")
        };
        Self::from_root(root)
    }

    pub fn from_root(root: PathBuf) -> RouteResult<Self> {
        let profiles_dir = root.join("profiles");
        let run_dir = root.join("run");
        let cores_dir = root.join("cores");

        for dir in [&root, &profiles_dir, &run_dir, &cores_dir] {
            fs::create_dir_all(dir).map_err(|e| {
                RouteError::new(
                    FailureStage::StorageIo,
                    format!("Failed creating vault directory {}", dir.display()),
                )
                .with_detail(e.to_string())
            })?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));
        }

        Ok(Self {
            profiles_index: root.join("profiles.json"),
            overrides_index: root.join("overrides.json"),
            kernels_index: root.join("kernels.json"),
            settings_file: root.join("settings.json"),
            recovery_ledger: root.join("recovery_ledger.json"),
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
}

pub fn load_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> RouteResult<T> {
    if !path.exists() {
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
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed creating parent dir")
                .with_detail(e.to_string())
        })?;
    }
    let tmp = path.with_extension("tmp");
    let data = serde_json::to_vec_pretty(val).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed serializing vault JSON")
            .with_detail(e.to_string())
    })?;
    fs::write(&tmp, data).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed writing temp vault JSON")
            .with_detail(e.to_string())
    })?;
    fs::rename(&tmp, path).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed committing vault JSON")
            .with_detail(e.to_string())
    })?;
    Ok(())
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
pub fn scan_clash_party_directory(dir: &Path) -> RouteResult<ClashPartyImport> {
    if !dir.exists() {
        return Err(RouteError::new(
            FailureStage::StorageIo,
            format!("Clash Party directory not found: {}", dir.display()),
        ));
    }

    let mut profiles = Vec::new();
    let mut overrides = Vec::new();

    let profiles_sub = dir.join("profiles");
    if profiles_sub.is_dir() {
        if let Ok(entries) = fs::read_dir(&profiles_sub) {
            for entry in entries.flatten() {
                let p = entry.path();
                if matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("yaml" | "yml" | "json")
                ) {
                    if let Ok(content) = fs::read_to_string(&p) {
                        let name = p
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("Imported")
                            .to_string();
                        let kind = singbox_compiler::detect_source_kind(&content);
                        profiles.push(ImportedProfileEntry { name, content, kind });
                    }
                }
            }
        }
    }

    let override_sub = dir.join("override");
    if override_sub.is_dir() {
        if let Ok(entries) = fs::read_dir(&override_sub) {
            for (idx, entry) in entries.flatten().enumerate() {
                let p = entry.path();
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                let kind = match ext {
                    "yaml" | "yml" => Some(OverrideKind::YamlPatch),
                    "json" => Some(OverrideKind::JsonPatch),
                    "js" => Some(OverrideKind::JsScript),
                    _ => None,
                };
                if let Some(ov_kind) = kind {
                    if let Ok(content) = fs::read_to_string(&p) {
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
                            updated_at: Utc::now(),
                        });
                    }
                }
            }
        }
    }

    Ok(ClashPartyImport {
        profiles,
        overrides,
    })
}
