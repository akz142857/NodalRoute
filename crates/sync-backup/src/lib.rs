use std::num::NonZeroU32;
use std::path::Path;

use base64::Engine;
pub use core_model::redaction::redact_diagnostic_text;
use core_model::{FailureStage, RouteError, RouteResult};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(unix)]
const KEYCHAIN_SERVICE: &str = "com.claycosmos.nodalroute";
#[cfg(unix)]
const LEGACY_KEYCHAIN_SERVICE: &str = "ai.nodalroute.desktop";

/// Stores a secret in macOS Keychain when available, with a strict 0600 local vault fallback
/// for headless/CI environments.
///
/// Invariant I23 (Single Authoritative Secret Store):
/// - On Keychain success, any stale plaintext fallback file is purged.
/// - On Keychain write failure, fallback is refused if Keychain already holds a shadowing entry.
#[cfg(unix)]
pub fn store_secret(vault_dir: &Path, account: &str, secret: &str) -> RouteResult<()> {
    if account.trim().is_empty() {
        return Err(RouteError::new(
            FailureStage::KeychainIo,
            "Refusing empty secret account identifier",
        ));
    }
    if security_framework::passwords::set_generic_password(
        KEYCHAIN_SERVICE,
        account,
        secret.as_bytes(),
    )
    .is_ok()
    {
        if let Ok(path) = fallback_path(vault_dir, account) {
            let _ = std::fs::remove_file(path);
        }
        if let Ok(legacy) = legacy_fallback_path(vault_dir, account) {
            let _ = std::fs::remove_file(legacy);
        }
        return Ok(());
    }

    if security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, account).is_ok()
        || security_framework::passwords::get_generic_password(LEGACY_KEYCHAIN_SERVICE, account)
            .is_ok()
    {
        return Err(RouteError::new(
            FailureStage::KeychainIo,
            "Keychain update failed while an existing Keychain entry is present",
        ));
    }

    save_fallback_secret(vault_dir, account, secret)
}

#[cfg(windows)]
mod dpapi;
#[cfg(windows)]
pub use dpapi::{store_secret, load_secret, delete_secret};

fn unsafe_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(unix)]
    meta.is_symlink()
}

fn secret_error(error: std::io::Error) -> RouteError {
    RouteError::new(FailureStage::KeychainIo, "Private secret storage failed")
        .with_detail(error.to_string())
}

fn checked_secret_path(vault: &Path, filename: String) -> RouteResult<std::path::PathBuf> {
    let dir = vault.join(".secrets");
    let path = dir.join(filename);
    for node in [&dir, &path] {
        match std::fs::symlink_metadata(node) {
            Ok(meta) if unsafe_link(&meta) => {
                return Err(RouteError::new(
                    FailureStage::KeychainIo,
                    "Refusing symlink in private secret storage",
                ));
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(secret_error(error));
            }
            _ => {}
        }
    }
    Ok(path)
}

fn hashed_account_filename(account: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, account.as_bytes());
    let mut out = String::with_capacity(68);
    out.push_str("v2_");
    for b in digest.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn fallback_path(vault: &Path, account: &str) -> RouteResult<std::path::PathBuf> {
    if account.trim().is_empty() {
        return Err(RouteError::new(
            FailureStage::KeychainIo,
            "Refusing empty secret account identifier",
        ));
    }
    checked_secret_path(vault, hashed_account_filename(account))
}

fn legacy_fallback_path(vault: &Path, account: &str) -> RouteResult<std::path::PathBuf> {
    if account.trim().is_empty() {
        return Err(RouteError::new(
            FailureStage::KeychainIo,
            "Refusing empty secret account identifier",
        ));
    }
    checked_secret_path(vault, sanitize_filename(account))
}

#[cfg(unix)]
fn save_fallback_secret(vault: &Path, account: &str, secret: &str) -> RouteResult<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let path = fallback_path(vault, account)?;
    let legacy = legacy_fallback_path(vault, account)?;
    let dir = vault.join(".secrets");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(secret_error)?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let mut file = tempfile::NamedTempFile::new_in(&dir).map_err(secret_error)?;
    file.write_all(secret.as_bytes()).map_err(secret_error)?;
    file.as_file().sync_all().map_err(secret_error)?;
    file.persist(path).map_err(|err| secret_error(err.error))?;
    let _ = std::fs::remove_file(legacy);
    if let Ok(d) = std::fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(unix)]
pub fn load_secret(vault_dir: &Path, account: &str) -> RouteResult<Option<String>> {
    if let Ok(bytes) =
        security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, account)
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

    let path = fallback_path(vault_dir, account)?;
    if path.try_exists().map_err(secret_error)? {
        let s = std::fs::read_to_string(&path).map_err(|e| {
            RouteError::new(FailureStage::KeychainIo, "Failed reading fallback secret")
                .with_detail(e.to_string())
        })?;
        return Ok(Some(s));
    }
    let legacy = legacy_fallback_path(vault_dir, account)?;
    if !legacy.try_exists().map_err(secret_error)? {
        return Ok(None);
    }
    let s = std::fs::read_to_string(&legacy).map_err(|e| {
        RouteError::new(FailureStage::KeychainIo, "Failed reading fallback secret")
            .with_detail(e.to_string())
    })?;
    Ok(Some(s))
}

#[cfg(unix)]
pub fn delete_secret(vault_dir: &Path, account: &str) {
    let _ = security_framework::passwords::delete_generic_password(KEYCHAIN_SERVICE, account);
    let _ =
        security_framework::passwords::delete_generic_password(LEGACY_KEYCHAIN_SERVICE, account);
    if let Ok(path) = fallback_path(vault_dir, account) {
        let _ = std::fs::remove_file(path);
    }
    if let Ok(legacy) = legacy_fallback_path(vault_dir, account) {
        let _ = std::fs::remove_file(legacy);
    }
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Redacts sensitive keys (`secret`, `password`, `uuid`, `token`, `private_key`, `public_key`)
/// from JSON configs before diagnostic export or sharing.
pub fn redact_config_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase().replace('-', "_");
                if matches!(
                    lower.as_str(),
                    "secret"
                        | "password"
                        | "passwd"
                        | "passphrase"
                        | "private_key_passphrase"
                        | "key"
                        | "cookie"
                        | "set_cookie"
                        | "authorization"
                        | "proxy_authorization"
                        | "api_key"
                        | "auth"
                        | "auth_key"
                        | "headers"
                        | "url"
                        | "download_url"
                        | "username"
                        | "user"
                        | "users"
                        | "credentials"
                        | "client_id"
                        | "access_token"
                        | "refresh_token"
                        | "obfs_password"
                        | "uuid"
                        | "token"
                        | "private_key"
                        | "public_key"
                        | "peer_public_key"
                        | "pre_shared_key"
                        | "psk"
                        | "shared_key"
                        | "server_key"
                        | "host_key"
                        | "certificate"
                        | "certificate_path"
                        | "key_path"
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
        Value::String(text) => Value::String(redact_diagnostic_text(text)),
        other => other.clone(),
    }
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
const BACKUP_KDF: &str = "pbkdf2-hmac-sha256";
/// OWASP (2023) recommends 600k PBKDF2-HMAC-SHA256 iterations. Envelopes written
/// before 1.2.4 used 100k. Decryption accepts exactly these two counts so a
/// downloaded envelope can neither choose an unbounded cost nor a weaker one.
const BACKUP_KDF_ITERATIONS: u32 = 600_000;
const LEGACY_KDF_ITERATIONS: u32 = 100_000;

/// Encrypts a `BackupBundle` using PBKDF2-HMAC-SHA256 (600k iterations) + AES-256-GCM.
pub fn encrypt_backup_bundle(
    bundle: &BackupBundle,
    passphrase: &str,
) -> RouteResult<EncryptedBackupEnvelope> {
    encrypt_with_iterations(bundle, passphrase, BACKUP_KDF_ITERATIONS)
}

fn encrypt_with_iterations(
    bundle: &BackupBundle,
    passphrase: &str,
    iterations: u32,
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
    rng.fill(&mut salt)
        .map_err(|_| RouteError::new(FailureStage::BackupSync, "CSPRNG failed generating salt"))?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| RouteError::new(FailureStage::BackupSync, "CSPRNG failed generating nonce"))?;

    let mut key_bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iterations).unwrap(),
        &salt,
        passphrase.as_bytes(),
        &mut key_bytes,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| {
        RouteError::new(
            FailureStage::BackupSync,
            "Failed initializing AES-256-GCM key",
        )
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
        kdf: BACKUP_KDF.to_string(),
        iterations,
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
    if envelope.kdf != BACKUP_KDF
        || !matches!(envelope.iterations, BACKUP_KDF_ITERATIONS | LEGACY_KDF_ITERATIONS)
        || passphrase.is_empty()
        || envelope.salt_b64.len() != 24
        || envelope.nonce_b64.len() != 16
    {
        return Err(RouteError::new(
            FailureStage::BackupSync,
            "Invalid v1 backup parameters",
        ));
    }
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
    if salt.len() != 16 {
        return Err(RouteError::new(
            FailureStage::BackupSync,
            "Invalid v1 salt length",
        ));
    }
    let nonce_vec = b64.decode(&envelope.nonce_b64).map_err(|e| {
        RouteError::new(FailureStage::BackupSync, "Invalid backup nonce base64")
            .with_detail(e.to_string())
    })?;
    let nonce_arr: [u8; NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| RouteError::new(FailureStage::BackupSync, "Invalid AES-GCM nonce length"))?;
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
        RouteError::new(
            FailureStage::BackupSync,
            "Failed initializing AES-256-GCM key",
        )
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
        RouteError::new(
            FailureStage::BackupSync,
            "Decrypted backup JSON is malformed",
        )
        .with_detail(e.to_string())
    })
}

// Limit the serialized document in both directions, including base64 and
// metadata. Chunked HTTP responses need the same guard as Content-Length.
const MAX_WEBDAV_BYTES: usize = 256 * 1024 * 1024;
const ENCRYPTED: &str = "nodalroute-backup.enc.json";

fn size_error() -> RouteError {
    RouteError::new(FailureStage::BackupSync, "WebDAV 备份文件超过 256 MiB")
}

fn dav_error(err: reqwest::Error) -> RouteError {
    RouteError::new(FailureStage::BackupSync, "WebDAV 请求失败")
        .with_detail(err.without_url().to_string())
}

fn dav_request(
    method: reqwest::Method,
    base: &str,
    name: &str,
    user: &str,
    password: &str,
) -> RouteResult<reqwest::RequestBuilder> {
    let mut parsed = reqwest::Url::parse(base.trim()).map_err(|_| {
        RouteError::new(FailureStage::BackupSync, "WebDAV 地址格式无效")
    })?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(RouteError::new(
            FailureStage::BackupSync,
            "WebDAV 地址不支持查询参数或片段",
        ));
    }
    {
        let mut segs = parsed.path_segments_mut().map_err(|_| {
            RouteError::new(FailureStage::BackupSync, "WebDAV 地址格式无效")
        })?;
        segs.pop_if_empty();
        segs.push(name);
    }
    if !credentials_may_travel(&parsed) {
        return Err(RouteError::new(
            FailureStage::BackupSync,
            "WebDAV 公网地址必须使用 https://，以免明文发送账号密码",
        ));
    }
    let mut builder = reqwest::Client::builder()
        .connect_timeout(IDLE)
        // Basic auth must never follow a redirect to another origin or scheme.
        .redirect(reqwest::redirect::Policy::none());
    // Plain-HTTP local NAS targets must never route Basic Auth through a system HTTP proxy.
    if parsed.scheme() == "http" {
        builder = builder.no_proxy();
    }
    let client = builder.build().map_err(dav_error)?;
    Ok(client.request(method, parsed).basic_auth(user, Some(password)))
}

/// Basic auth sends the password in every request. Plain HTTP is accepted only
/// for hosts that stay on this machine or the local network (a typical NAS).
fn credentials_may_travel(url: &reqwest::Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            Some(url::Host::Ipv6(ip)) => {
                ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
            }
            Some(url::Host::Domain(host)) => {
                let host = host.trim_end_matches('.').to_ascii_lowercase();
                host == "localhost" || host.ends_with(".local") || host.ends_with(".lan")
                    || host.ends_with(".home.arpa")
            }
            None => false,
        },
        _ => false,
    }
}

/// A large backup may take minutes. Only silence means the server is gone.
const IDLE: std::time::Duration = std::time::Duration::from_secs(15);
/// The slowest upload still accepted, in bytes per second.
const MIN_UPLOAD_RATE: usize = 32 * 1024;

fn timed_out<T>(_: T) -> RouteError {
    RouteError::new(FailureStage::BackupSync, "WebDAV 请求超时")
}

async fn send(
    request: reqwest::RequestBuilder,
    limit: std::time::Duration,
) -> RouteResult<reqwest::Response> {
    let resp = tokio::time::timeout(limit, request.send())
        .await
        .map_err(timed_out)?
        .map_err(dav_error)?;
    if !resp.status().is_success() {
        return Err(RouteError::new(
            FailureStage::BackupSync,
            format!("WebDAV server returned HTTP {}", resp.status()),
        ));
    }
    Ok(resp)
}

async fn upload(request: reqwest::RequestBuilder, body: &impl Serialize) -> RouteResult<()> {
    let bytes = serde_json::to_vec(body)
        .map_err(|_| RouteError::new(FailureStage::BackupSync, "备份序列化失败"))?;
    if bytes.len() > MAX_WEBDAV_BYTES {
        return Err(size_error());
    }
    let limit = IDLE + std::time::Duration::from_secs((bytes.len() / MIN_UPLOAD_RATE) as u64);
    send(
        request
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes),
        limit,
    )
    .await?;
    Ok(())
}

async fn download<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
) -> RouteResult<T> {
    let mut resp = send(request, IDLE).await?;
    if resp
        .content_length()
        .is_some_and(|size| size > MAX_WEBDAV_BYTES as u64)
    {
        return Err(size_error());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = tokio::time::timeout(IDLE, resp.chunk())
        .await
        .map_err(timed_out)?
        .map_err(dav_error)?
    {
        if chunk.len() > MAX_WEBDAV_BYTES - bytes.len() {
            return Err(size_error());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| RouteError::new(FailureStage::BackupSync, "Invalid WebDAV backup JSON"))
}

pub async fn upload_webdav_encrypted_backup(
    webdav_url: &str,
    username: &str,
    password: &str,
    passphrase: &str,
    bundle: &BackupBundle,
) -> RouteResult<()> {
    let request = dav_request(
        reqwest::Method::PUT,
        webdav_url,
        ENCRYPTED,
        username,
        password,
    )?;
    let bundle_owned = bundle.clone();
    let pass_owned = passphrase.to_owned();
    let envelope = tokio::task::spawn_blocking(move || {
        encrypt_backup_bundle(&bundle_owned, &pass_owned)
    })
    .await
    .map_err(|_| RouteError::new(FailureStage::BackupSync, "备份加密任务异常中断"))??;
    upload(request, &envelope).await
}

pub async fn download_webdav_encrypted_backup(
    webdav_url: &str,
    username: &str,
    password: &str,
    passphrase: &str,
) -> RouteResult<BackupBundle> {
    let request = dav_request(
        reqwest::Method::GET,
        webdav_url,
        ENCRYPTED,
        username,
        password,
    )?;
    let envelope: EncryptedBackupEnvelope = download(request).await?;
    let pass_owned = passphrase.to_owned();
    tokio::task::spawn_blocking(move || decrypt_backup_bundle(&envelope, &pass_owned))
        .await
        .map_err(|_| RouteError::new(FailureStage::BackupSync, "备份解密任务异常中断"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webdav_credentials_never_cross_public_plain_http() {
        for (raw, ok) in [
            ("https://dav.example.com/backup", true),
            ("http://dav.example.com/backup", false),
            ("http://203.0.113.5:5005/dav", false),
            ("ftp://192.168.1.2/dav", false),
            ("http://192.168.1.20:5005/dav", true),
            ("http://nas.local/dav", true),
            ("http://127.0.0.1:8080/", true),
            ("http://[fd00::2]/dav", true),
            ("http://[2001:db8::2]/dav", false),
        ] {
            let url = reqwest::Url::parse(raw).unwrap();
            assert_eq!(credentials_may_travel(&url), ok, "{raw}");
        }
        assert!(dav_request(reqwest::Method::GET, "http://dav.example.com", "x", "u", "p").is_err());
    }

    #[test]
    #[cfg(unix)]
    fn private_fallback_is_atomic_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let vault = tempfile::tempdir().unwrap();
        let path = fallback_path(vault.path(), "account").unwrap();
        save_fallback_secret(vault.path(), "account", "first").unwrap();
        let old = std::fs::File::open(&path).unwrap();
        save_fallback_secret(vault.path(), "account", "second").unwrap();
        assert_eq!(old.metadata().unwrap().len(), 5);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        symlink(&path, path.with_file_name("alias")).unwrap();
        assert!(save_fallback_secret(vault.path(), "alias", "no").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");
    }

    #[tokio::test]
    async fn rejects_oversized_webdav_header_before_waiting_for_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request).await.unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                MAX_WEBDAV_BYTES + 1
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            std::future::pending::<()>().await;
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            download_webdav_encrypted_backup(&format!("http://{addr}"), "demo", "demo", "demo"),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(result.message, size_error().message);
        task.abort();
    }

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
        let nested = serde_json::json!({
            "http_client": {"headers": {"X-Custom": "sensitive"}},
            "extra": [
                "https://host/sensitive",
                "Authorization: Basic sensitive",
                "api-key=sensitive",
                "password=\"multi word sensitive\"",
                "tskey-auth-k1234567890abcdef"
            ],
            "private-key": "sensitive",
            "auth_key": "sensitive",
            "peer_public_key": "sensitive"
        });
        assert!(
            !redact_config_json(&nested)
                .to_string()
                .contains("sensitive")
        );
        assert!(
            !redact_config_json(&nested)
                .to_string()
                .contains("tskey-auth-")
        );
        assert!(store_secret(tempfile::tempdir().unwrap().path(), "  ", "x").is_err());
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
        let mut invalid = env;
        invalid.kdf = "other".into();
        assert!(decrypt_backup_bundle(&invalid, "correct-horse-battery").is_err());
        invalid.kdf = BACKUP_KDF.into();
        invalid.iterations = u32::MAX;
        assert!(decrypt_backup_bundle(&invalid, "correct-horse-battery").is_err());
    }

    #[test]
    fn new_backups_use_current_kdf_and_legacy_envelopes_still_open() {
        let bundle = BackupBundle {
            version: 1,
            exported_at: "2026-12-15T00:00:00Z".into(),
            settings: serde_json::json!({}),
            overrides: serde_json::json!([]),
            profiles: serde_json::json!([{ "name": "Legacy" }]),
        };
        assert_eq!(
            encrypt_backup_bundle(&bundle, "pw").unwrap().iterations,
            600_000
        );
        let legacy = encrypt_with_iterations(&bundle, "pw", LEGACY_KDF_ITERATIONS).unwrap();
        assert_eq!(legacy.iterations, 100_000);
        assert_eq!(
            decrypt_backup_bundle(&legacy, "pw").unwrap().profiles[0]["name"],
            "Legacy"
        );
        // Any other count, weaker or stronger, is refused before key derivation.
        for iterations in [1, 99_999, 100_001, 599_999, 600_001] {
            let mut env = legacy.clone();
            env.iterations = iterations;
            assert!(decrypt_backup_bundle(&env, "pw").is_err(), "{iterations}");
        }
    }

    #[test]
    fn fallback_secret_store_isolates_similar_account_names() {
        let dir = tempfile::tempdir().unwrap();
        let a = fallback_path(dir.path(), "profile:a_b").unwrap();
        let b = fallback_path(dir.path(), "profile_a:b").unwrap();
        let c = fallback_path(dir.path(), "Profile:a_b").unwrap();
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
        #[cfg(unix)]
        {
            save_fallback_secret(dir.path(), "profile:a_b", "secret-1").unwrap();
            save_fallback_secret(dir.path(), "profile_a:b", "secret-2").unwrap();
            assert_eq!(std::fs::read_to_string(&a).unwrap(), "secret-1");
            assert_eq!(std::fs::read_to_string(&b).unwrap(), "secret-2");
        }
        #[cfg(windows)]
        {
            store_secret(dir.path(), "profile:a_b", "secret-1").unwrap();
            store_secret(dir.path(), "profile_a:b", "secret-2").unwrap();
            assert_eq!(load_secret(dir.path(), "profile:a_b").unwrap().as_deref(), Some("secret-1"));
            assert_eq!(load_secret(dir.path(), "profile_a:b").unwrap().as_deref(), Some("secret-2"));
        }
    }
}
