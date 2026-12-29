use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use chrono::Utc;
use core_model::{
    FailureStage, NetworkServiceProxy, ProxyConflict, RecoveryLedger, RouteError, RouteResult,
    ServiceRecoveryRecord,
};
use uuid::Uuid;

/// Outcome of reconciling a persisted RecoveryLedger against live macOS state.
#[derive(Debug, Clone)]
pub struct RecoveryPlan {
    pub to_restore: Vec<NetworkServiceProxy>,
    pub conflicts: Vec<ProxyConflict>,
    pub remaining_records: Vec<ServiceRecoveryRecord>,
}

/// Atomically persists the RecoveryLedger to disk with `fsync` before mutating SystemConfiguration.
pub fn write_ledger_atomic(path: &Path, ledger: &RecoveryLedger) -> RouteResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let storage_error = |e: std::io::Error| {
        RouteError::new(FailureStage::StorageIo, "Failed committing recovery ledger")
            .with_detail(e.to_string())
    };
    fs::create_dir_all(parent).map_err(storage_error)?;

    let data = serde_json::to_vec_pretty(ledger).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed serializing recovery ledger")
            .with_detail(e.to_string())
    })?;
    let tmp_path = parent.join(format!(".recovery-{}.tmp", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp_path).map_err(storage_error)?;
    let result = (|| {
        file.write_all(&data)?;
        file.sync_all()?;
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result.map_err(storage_error)?;
    Ok(())
}

pub fn load_ledger(path: &Path) -> RouteResult<Option<RecoveryLedger>> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Failed reading recovery ledger")
            .with_detail(e.to_string())
    })?;
    let ledger: RecoveryLedger = serde_json::from_slice(&bytes).map_err(|e| {
        RouteError::new(FailureStage::StorageIo, "Corrupted recovery ledger JSON")
            .with_detail(e.to_string())
    })?;
    Ok(Some(ledger))
}

pub fn remove_ledger(path: &Path) -> RouteResult<()> {
    if path.exists() {
        fs::remove_file(path).map_err(|e| {
            RouteError::new(FailureStage::StorageIo, "Failed removing recovery ledger")
                .with_detail(e.to_string())
        })?;
    }
    Ok(())
}

pub fn new_ledger(records: Vec<ServiceRecoveryRecord>) -> RecoveryLedger {
    RecoveryLedger {
        session_id: Uuid::new_v4().to_string(),
        owner_pid: std::process::id(),
        created_at: Utc::now(),
        services: records,
    }
}

/// Evaluates each tracked service in the ledger against current live proxy state.
/// Only fields still equal to what NodalRoute wrote are eligible for automatic restoration.
pub fn compute_recovery_plan(
    ledger: &RecoveryLedger,
    current_services: &[NetworkServiceProxy],
) -> RecoveryPlan {
    let mut to_restore = Vec::new();
    let mut conflicts = Vec::new();
    let mut remaining_records = Vec::new();

    for record in &ledger.services {
        let Some(current) = current_services
            .iter()
            .find(|s| s.service_id == record.service_id)
        else {
            conflicts.push(ProxyConflict {
                service_id: record.service_id.clone(),
                service_name: record.service_name.clone(),
                field: "network_service".to_string(),
                written_value: "present".to_string(),
                current_value: "missing".to_string(),
                original_value: "present".to_string(),
            });
            remaining_records.push(record.clone());
            continue;
        };

        let svc_conflicts = detect_service_conflicts(record, current);
        if svc_conflicts.is_empty() {
            let mut original = record.original.clone();
            original.service_name.clone_from(&current.service_name);
            to_restore.push(original);
        } else if proxy_settings_match(&record.original, current) {
            // Live state already matches pre-NodalRoute original (e.g. external tool turned proxy off);
            // no restoration write needed and no conflict to keep in the ledger.
        } else {
            conflicts.extend(svc_conflicts);
            remaining_records.push(record.clone());
        }
    }

    RecoveryPlan {
        to_restore,
        conflicts,
        remaining_records,
    }
}

pub fn detect_service_conflicts(
    record: &ServiceRecoveryRecord,
    current: &NetworkServiceProxy,
) -> Vec<ProxyConflict> {
    let mut conflicts = Vec::new();
    let w = &record.written;
    let o = &record.original;

    let mut check = |field: &str, written_val: String, current_val: String, orig_val: String| {
        if written_val != current_val {
            conflicts.push(ProxyConflict {
                service_id: record.service_id.clone(),
                service_name: record.service_name.clone(),
                field: field.to_string(),
                written_value: written_val,
                current_value: current_val,
                original_value: orig_val,
            });
        }
    };

    #[cfg(windows)]
    if !w.windows_matches(current) {
        check("windows_proxy", "managed".into(), "changed".into(), "original".into());
    }
    check(
        "http_proxy",
        fmt_endpoint(w.http_enabled, &w.http_host, w.http_port),
        fmt_endpoint(current.http_enabled, &current.http_host, current.http_port),
        fmt_endpoint(o.http_enabled, &o.http_host, o.http_port),
    );
    check(
        "https_proxy",
        fmt_endpoint(w.https_enabled, &w.https_host, w.https_port),
        fmt_endpoint(current.https_enabled, &current.https_host, current.https_port),
        fmt_endpoint(o.https_enabled, &o.https_host, o.https_port),
    );
    check(
        "socks_proxy",
        fmt_endpoint(w.socks_enabled, &w.socks_host, w.socks_port),
        fmt_endpoint(current.socks_enabled, &current.socks_host, current.socks_port),
        fmt_endpoint(o.socks_enabled, &o.socks_host, o.socks_port),
    );
    // Disabling PAC leaves the URL in place. A later edit still belongs to
    // the other writer, even if PAC was never switched back on.
    if !pac_matches(w, current) {
        // Conflict summaries cross IPC. A PAC URL can contain credentials.
        let state = |s: &NetworkServiceProxy, label: &str| {
            format!("{}:{label}", if s.pac_enabled { "on" } else { "off" })
        };
        check(
            "pac_proxy",
            state(w, "managed"),
            state(current, "changed"),
            state(o, "original"),
        );
    }
    if normalized_bypass(&w.bypass_domains) != normalized_bypass(&current.bypass_domains) {
        conflicts.push(ProxyConflict {
            service_id: record.service_id.clone(),
            service_name: record.service_name.clone(),
            field: "bypass_domains".to_string(),
            written_value: w.bypass_domains.join(","),
            current_value: current.bypass_domains.join(","),
            original_value: o.bypass_domains.join(","),
        });
    }

    conflicts
}

/// Bind a one-shot upgrade to the settings we released, without copying PAC URLs
/// or proxy addresses into the update marker. Ignore dormant macOS endpoints.
pub fn proxy_fingerprint<'a>(services: impl Iterator<Item = &'a NetworkServiceProxy>) -> String {
    use sha2::{Digest, Sha256};
    let mut entries = services
        .map(|s| {
            (
                &s.service_id,
                fmt_endpoint(s.http_enabled, &s.http_host, s.http_port),
                fmt_endpoint(s.https_enabled, &s.https_host, s.https_port),
                fmt_endpoint(s.socks_enabled, &s.socks_host, s.socks_port),
                fmt_pac(s.pac_enabled, &s.pac_url),
                normalized_bypass(&s.bypass_domains),
                #[cfg(windows)]
                (&s.wininet, &s.pac_url),
            )
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry.0);
    let bytes = serde_json::to_vec(&entries).expect("serializable proxy fields");
    format!("{:x}", Sha256::digest(bytes))
}

/// networksetup writes one protocol at a time. A partial write may contain a
/// mix of the two states, but no third value belongs to this transaction.
pub(crate) fn can_undo(
    before: &NetworkServiceProxy,
    target: &NetworkServiceProxy,
    live: &NetworkServiceProxy,
) -> bool {
    #[cfg(windows)]
    if !before.windows_matches(live) && !target.windows_matches(live) {
        return false;
    }
    let record = ServiceRecoveryRecord {
        service_id: before.service_id.clone(),
        service_name: before.service_name.clone(),
        original: before.clone(),
        written: target.clone(),
    };
    detect_service_conflicts(&record, live)
        .iter()
        .all(|field| match field.field.as_str() {
            "bypass_domains" => {
                normalized_bypass(&before.bypass_domains) == normalized_bypass(&live.bypass_domains)
            }
            "windows_proxy" => true, // raw values checked above
            "pac_proxy" => pac_matches(before, live),
            _ => field.current_value == field.original_value,
        })
}

pub(crate) fn proxy_settings_match(a: &NetworkServiceProxy, b: &NetworkServiceProxy) -> bool {
    endpoints_match(a, b)
        && normalized_bypass(&a.bypass_domains) == normalized_bypass(&b.bypass_domains)
}

pub fn endpoints_match(a: &NetworkServiceProxy, b: &NetworkServiceProxy) -> bool {
    #[cfg(windows)]
    if !a.windows_matches(b) { return false; }
    fmt_endpoint(a.http_enabled, &a.http_host, a.http_port)
        == fmt_endpoint(b.http_enabled, &b.http_host, b.http_port)
        && fmt_endpoint(a.https_enabled, &a.https_host, a.https_port)
            == fmt_endpoint(b.https_enabled, &b.https_host, b.https_port)
        && fmt_endpoint(a.socks_enabled, &a.socks_host, a.socks_port)
            == fmt_endpoint(b.socks_enabled, &b.socks_host, b.socks_port)
        && pac_matches(a, b)
}

fn pac_matches(a: &NetworkServiceProxy, b: &NetworkServiceProxy) -> bool {
    a.pac_enabled == b.pac_enabled && a.pac_url == b.pac_url
}

fn normalized_bypass(items: &[String]) -> Vec<String> {
    let mut set: Vec<String> = items
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    set.sort();
    set.dedup();
    set
}

fn fmt_endpoint(enabled: bool, host: &Option<String>, port: Option<u16>) -> String {
    if !enabled {
        "off".to_string()
    } else {
        format!(
            "on:{}:{}",
            host.as_deref().unwrap_or(""),
            port.unwrap_or(0)
        )
    }
}

fn fmt_pac(enabled: bool, url: &Option<String>) -> String {
    if !enabled {
        "off".to_string()
    } else {
        format!("on:{}", url.as_deref().unwrap_or(""))
    }
}
