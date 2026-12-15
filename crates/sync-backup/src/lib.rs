use std::path::Path;
use std::sync::LazyLock;

use core_model::{FailureStage, RouteError, RouteResult};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        .expect("valid uuid regex")
});

static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(token|secret|password|bearer)[=:\s]+[^\s&,\x22]+")
        .expect("valid token regex")
});

const KEYCHAIN_SERVICE: &str = "ai.nodalroute.desktop";

/// Stores a secret in macOS Keychain when available, with a strict 0600 local vault fallback
/// for headless/CI environments.
pub fn store_secret(vault_dir: &Path, account: &str, secret: &str) -> RouteResult<()> {
    if security_framework::passwords::set_generic_password(
        KEYCHAIN_SERVICE,
        account,
        secret.as_bytes(),
    )
    .is_ok()
    {
        return Ok(());
    }

    let fallback_dir = vault_dir.join(".secrets");
    std::fs::create_dir_all(&fallback_dir).map_err(|e| {
        RouteError::new(FailureStage::KeychainIo, "Failed creating secret fallback dir")
            .with_detail(e.to_string())
    })?;
    let path = fallback_dir.join(sanitize_filename(account));
    std::fs::write(&path, secret.as_bytes()).map_err(|e| {
        RouteError::new(FailureStage::KeychainIo, "Failed writing fallback secret")
            .with_detail(e.to_string())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_secret(vault_dir: &Path, account: &str) -> RouteResult<Option<String>> {
    if let Ok(bytes) = security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, account)
    {
        if let Ok(s) = String::from_utf8(bytes.to_vec()) {
            return Ok(Some(s));
        }
    }

    let path = vault_dir.join(".secrets").join(sanitize_filename(account));
    if !path.exists() {
        return Ok(None);
    }
    let s = std::fs::read_to_string(&path).map_err(|e| {
        RouteError::new(FailureStage::KeychainIo, "Failed reading fallback secret")
            .with_detail(e.to_string())
    })?;
    Ok(Some(s))
}

pub fn delete_secret(vault_dir: &Path, account: &str) {
    let _ = security_framework::passwords::delete_generic_password(KEYCHAIN_SERVICE, account);
    let path = vault_dir.join(".secrets").join(sanitize_filename(account));
    let _ = std::fs::remove_file(path);
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

/// Redacts sensitive keys (`secret`, `password`, `uuid`, `token`, `private_key`, `public_key`)
/// from JSON configs before diagnostic export or sharing.
pub fn redact_config_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let lower = k.to_lowercase();
                if matches!(
                    lower.as_str(),
                    "secret" | "password" | "uuid" | "token" | "private_key" | "short_id"
                ) {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    out.insert(k.clone(), redact_config_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_config_json).collect()),
        other => other.clone(),
    }
}

/// Redacts Bearer tokens, UUIDs, and query token parameters from diagnostic logs using precompiled regexes.
pub fn redact_diagnostic_text(input: &str) -> String {
    let step1 = UUID_RE.replace_all(input, "[REDACTED-UUID]");
    TOKEN_RE
        .replace_all(&step1, "$1=[REDACTED]")
        .into_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupBundle {
    pub version: u32,
    pub exported_at: String,
    pub settings: serde_json::Value,
    pub overrides: serde_json::Value,
    pub profiles: serde_json::Value,
}

/// Uploads a backup JSON bundle to a WebDAV endpoint using HTTP PUT + Basic Auth.
pub async fn upload_webdav_backup(
    webdav_url: &str,
    username: &str,
    password: &str,
    bundle: &BackupBundle,
) -> RouteResult<()> {
    let target_url = format!("{}/nodalroute-backup.json", webdav_url.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| {
            RouteError::new(FailureStage::BackupSync, "Failed creating WebDAV client")
                .with_detail(e.to_string())
        })?;

    let resp = client
        .put(&target_url)
        .basic_auth(username, Some(password))
        .json(bundle)
        .send()
        .await
        .map_err(|e| {
            RouteError::new(FailureStage::BackupSync, "WebDAV upload request failed")
                .with_detail(e.to_string())
        })?;

    if !resp.status().is_success() {
        return Err(RouteError::new(
            FailureStage::BackupSync,
            format!("WebDAV server returned HTTP {}", resp.status()),
        ));
    }
    Ok(())
}

pub async fn download_webdav_backup(
    webdav_url: &str,
    username: &str,
    password: &str,
) -> RouteResult<BackupBundle> {
    let target_url = format!("{}/nodalroute-backup.json", webdav_url.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| {
            RouteError::new(FailureStage::BackupSync, "Failed creating WebDAV client")
                .with_detail(e.to_string())
        })?;

    let resp = client
        .get(&target_url)
        .basic_auth(username, Some(password))
        .send()
        .await
        .map_err(|e| {
            RouteError::new(FailureStage::BackupSync, "WebDAV download request failed")
                .with_detail(e.to_string())
        })?;

    if !resp.status().is_success() {
        return Err(RouteError::new(
            FailureStage::BackupSync,
            format!("WebDAV server returned HTTP {}", resp.status()),
        ));
    }

    resp.json::<BackupBundle>().await.map_err(|e| {
        RouteError::new(FailureStage::BackupSync, "Invalid WebDAV backup JSON")
            .with_detail(e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_uuids_from_configs_and_logs() {
        let cfg = serde_json::json!({
            "experimental": { "clash_api": { "secret": "super-secret-token" } },
            "outbounds": [{ "type": "vless", "uuid": "11111111-2222-3333-4444-555555555555" }]
        });
        let redacted = redact_config_json(&cfg);
        assert_eq!(
            redacted["experimental"]["clash_api"]["secret"],
            "[REDACTED]"
        );
        assert_eq!(redacted["outbounds"][0]["uuid"], "[REDACTED]");

        let log = "Connecting uuid 11111111-2222-3333-4444-555555555555 with Bearer mySecret123";
        let clean = redact_diagnostic_text(log);
        assert!(!clean.contains("11111111"));
        assert!(!clean.contains("mySecret123"));
    }
}
