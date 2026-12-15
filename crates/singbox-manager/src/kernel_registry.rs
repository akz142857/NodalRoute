use std::path::Path;
use std::process::Command;

use chrono::Utc;
use core_model::{FailureStage, KernelSource, KernelVersionRecord, RouteError, RouteResult};
use sha2::{Digest, Sha256};

/// Inspects a `sing-box` binary on disk, computes its SHA-256 hash, and queries `sing-box version`.
pub fn inspect_kernel_binary(
    id: impl Into<String>,
    name: impl Into<String>,
    path: &Path,
    source: KernelSource,
) -> RouteResult<KernelVersionRecord> {
    if !path.exists() {
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            format!("sing-box binary not found at {}", path.display()),
        ));
    }

    let bytes = std::fs::read(path).map_err(|e| {
        RouteError::new(
            FailureStage::StorageIo,
            format!("Failed reading sing-box binary at {}", path.display()),
        )
        .with_detail(e.to_string())
    })?;

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = hex::encode(hasher.finalize());

    let output = Command::new(path).arg("version").output().map_err(|e| {
        RouteError::new(
            FailureStage::KernelPreflight,
            format!("Failed executing '{} version'", path.display()),
        )
        .with_detail(e.to_string())
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(RouteError::new(
            FailureStage::KernelPreflight,
            "sing-box version check failed",
        )
        .with_detail(stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let version = stdout
        .lines()
        .find(|l| l.contains("sing-box version"))
        .map(|l| l.replace("sing-box version", "").trim().to_string())
        .unwrap_or_else(|| stdout.lines().next().unwrap_or("unknown").trim().to_string());

    Ok(KernelVersionRecord {
        id: id.into(),
        name: name.into(),
        path: path.to_string_lossy().to_string(),
        version,
        sha256,
        source,
        added_at: Utc::now(),
    })
}
