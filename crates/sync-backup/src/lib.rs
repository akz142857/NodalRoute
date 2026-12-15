use std::num::NonZeroU32;
use std::path::Path;
use std::sync::LazyLock;

use base64::Engine;
use core_model::{FailureStage, RouteError, RouteResult};
use regex::Regex;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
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

const KEYCHAIN_SERVICE: &str = "com.claycosmos.nodalroute";
const LEGACY_KEYCHAIN_SERVICE: &str = "ai.nodalroute.desktop";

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
        && let Ok(s) = String::from_utf8(bytes.to_vec())
    {
        return Ok(Some(s));
    }

    // Transparently read legacy Keychain items saved before migrating to `com.claycosmos.nodalroute`
    if let Ok(bytes) =
        security_framework::passwords::get_generic_password(LEGACY_KEYCHAIN_SERVICE, account)
        && let Ok(s) = String::from_utf8(bytes.to_vec())
    {
        let _ = security_framework::passwords::set_generic_password(
            KEYCHAIN_SERVICE,
            account,
            s.as_bytes(),
        );
        return Ok(Some(s));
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
    let _ = security_framework::passwords::delete_generic_password(LEGACY_KEYCHAIN_SERVICE, account);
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
                    "secret"
                        | "password"
                        | "obfs-password"
                        | "obfs_password"
                        | "uuid"
                        | "token"
                        | "private_key"
                        | "public_key"
                        | "pre_shared_key"
                        | "short_id"
                        | "auth_str"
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupEnvelope {
    pub format: String,
    pub kdf: String,
    pub iterations: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

const BACKUP_FORMAT: &str = "nodalroute-e2e-v1";
const BACKUP_KDF_ITERATIONS: u32 = 100_000;

/// Encrypts a `BackupBundle` using PBKDF2-HMAC-SHA256 (100k iterations) + AES-256-GCM.
pub fn encrypt_backup_bundle(
    bundle: &BackupBundle,
    passphrase: &str,
) -> RouteResult<EncryptedBackupEnvelope> {
    if passphrase.is_empty() {
        return Err(RouteError::new(
            FailureStage::BackupSync,
            "Backup encryption passphrase must not be empty",
        ));
    }

    let plaintext = serde_json::to_vec(bundle).map_err(|e| {
        RouteError::new(FailureStage::BackupSync, "Failed serializing backup bundle")
            .with_detail(e.to_string())
    })?;

    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut salt).map_err(|_| {
        RouteError::new(FailureStage::BackupSync, "CSPRNG failed generating salt")
    })?;
    rng.fill(&mut nonce_bytes).map_err(|_| {
        RouteError::new(FailureStage::BackupSync, "CSPRNG failed generating nonce")
    })?;

    let mut key_bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(BACKUP_KDF_ITERATIONS).unwrap(),
        &salt,
        passphrase.as_bytes(),
        &mut key_bytes,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| {
        RouteError::new(FailureStage::BackupSync, "Failed initializing AES-256-GCM key")
    })?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext;
    key.seal_in_place_append_tag(nonce, Aad::from(BACKUP_FORMAT.as_bytes()), &mut in_out)
        .map_err(|_| {
            RouteError::new(FailureStage::BackupSync, "Failed encrypting backup bundle")
        })?;

    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(EncryptedBackupEnvelope {
        format: BACKUP_FORMAT.to_string(),
        kdf: "pbkdf2-hmac-sha256".to_string(),
        iterations: BACKUP_KDF_ITERATIONS,
        salt_b64: b64.encode(salt),
        nonce_b64: b64.encode(nonce_bytes),
        ciphertext_b64: b64.encode(in_out),
    })
}

/// Decrypts an `EncryptedBackupEnvelope` using PBKDF2-HMAC-SHA256 + AES-256-GCM.
pub fn decrypt_backup_bundle(
    envelope: &EncryptedBackupEnvelope,
    passphrase: &str,
) -> RouteResult<BackupBundle> {
    if envelope.format != BACKUP_FORMAT {
        return Err(RouteError::new(
            FailureStage::BackupSync,
            format!("Unsupported encrypted backup format '{}'", envelope.format),
        ));
    }
    let iters = NonZeroU32::new(envelope.iterations).ok_or_else(|| {
        RouteError::new(FailureStage::BackupSync, "Invalid PBKDF2 iteration count")
    })?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64.decode(&envelope.salt_b64).map_err(|e| {
        RouteError::new(FailureStage::BackupSync, "Invalid backup salt base64")
            .with_detail(e.to_string())
    })?;
    let nonce_vec = b64.decode(&envelope.nonce_b64).map_err(|e| {
        RouteError::new(FailureStage::BackupSync, "Invalid backup nonce base64")
            .with_detail(e.to_string())
    })?;
    let nonce_arr: [u8; NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
        RouteError::new(FailureStage::BackupSync, "Invalid AES-GCM nonce length")
    })?;
    let mut ciphertext = b64.decode(&envelope.ciphertext_b64).map_err(|e| {
        RouteError::new(FailureStage::BackupSync, "Invalid backup ciphertext base64")
            .with_detail(e.to_string())
    })?;

    let mut key_bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        passphrase.as_bytes(),
        &mut key_bytes,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| {
        RouteError::new(FailureStage::BackupSync, "Failed initializing AES-256-GCM key")
    })?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);

    let plaintext = key
        .open_in_place(nonce, Aad::from(BACKUP_FORMAT.as_bytes()), &mut ciphertext)
        .map_err(|_| {
            RouteError::new(
                FailureStage::BackupSync,
                "Backup decryption failed (wrong passphrase or corrupted payload)",
            )
        })?;

    serde_json::from_slice::<BackupBundle>(plaintext).map_err(|e| {
        RouteError::new(FailureStage::BackupSync, "Decrypted backup JSON is malformed")
            .with_detail(e.to_string())
    })
}

/// Uploads an end-to-end encrypted backup envelope to a WebDAV endpoint using HTTP PUT + Basic Auth.
pub async fn upload_webdav_encrypted_backup(
    webdav_url: &str,
    username: &str,
    password: &str,
    passphrase: &str,
    bundle: &BackupBundle,
) -> RouteResult<()> {
    let envelope = encrypt_backup_bundle(bundle, passphrase)?;
    let target_url = format!(
        "{}/nodalroute-backup.enc.json",
        webdav_url.trim_end_matches('/')
    );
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
        .json(&envelope)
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

/// Downloads and decrypts an end-to-end encrypted backup envelope from WebDAV.
pub async fn download_webdav_encrypted_backup(
    webdav_url: &str,
    username: &str,
    password: &str,
    passphrase: &str,
) -> RouteResult<BackupBundle> {
    let target_url = format!(
        "{}/nodalroute-backup.enc.json",
        webdav_url.trim_end_matches('/')
    );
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

    let envelope = resp.json::<EncryptedBackupEnvelope>().await.map_err(|e| {
        RouteError::new(FailureStage::BackupSync, "Invalid encrypted WebDAV envelope JSON")
            .with_detail(e.to_string())
    })?;
    decrypt_backup_bundle(&envelope, passphrase)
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

    #[test]
    fn e2e_backup_encryption_roundtrips_and_rejects_wrong_passphrase() {
        let bundle = BackupBundle {
            version: 1,
            exported_at: "2026-12-15T00:00:00Z".into(),
            settings: serde_json::json!({ "mixed_port": 7890 }),
            overrides: serde_json::json!([]),
            profiles: serde_json::json!([{ "name": "Work" }]),
        };

        let env = encrypt_backup_bundle(&bundle, "correct-horse-battery").unwrap();
        assert_eq!(env.format, BACKUP_FORMAT);
        assert!(!env.ciphertext_b64.contains("Work"));

        let decoded = decrypt_backup_bundle(&env, "correct-horse-battery").unwrap();
        assert_eq!(decoded.profiles[0]["name"], "Work");

        let wrong = decrypt_backup_bundle(&env, "wrong-passphrase");
        assert!(wrong.is_err());
    }
}
