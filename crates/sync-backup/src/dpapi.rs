//! Current-user DPAPI protection. No plaintext fallback on Windows.
use super::*;
use std::{
    io::Write,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};

fn transform(bytes: &[u8], protect: bool) -> RouteResult<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into().map_err(|_| size_error())?,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input is valid for the synchronous call, output is allocated by DPAPI.
    unsafe {
        let result = if protect {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if result == 0 {
            return Err(secret_error(std::io::Error::last_os_error()));
        }
        let data = if output.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        LocalFree(output.pbData.cast());
        Ok(data)
    }
}

pub fn store_secret(vault: &Path, account: &str, secret: &str) -> RouteResult<()> {
    let path = fallback_path(vault, account)?;
    let legacy = legacy_fallback_path(vault, account)?;
    let dir = vault.join(".secrets");
    std::fs::create_dir_all(&dir).map_err(secret_error)?;
    let mut file = tempfile::NamedTempFile::new_in(dir).map_err(secret_error)?;
    file.write_all(&transform(secret.as_bytes(), true)?)
        .map_err(secret_error)?;
    file.as_file().sync_all().map_err(secret_error)?;
    file.persist(path).map_err(|e| secret_error(e.error))?;
    let _ = std::fs::remove_file(legacy);
    Ok(())
}

pub fn load_secret(vault: &Path, account: &str) -> RouteResult<Option<String>> {
    let mut path = fallback_path(vault, account)?;
    if !path.try_exists().map_err(secret_error)? {
        // Upgrades from 1.2.7 and earlier still have DPAPI blobs under the old names.
        path = legacy_fallback_path(vault, account)?;
        if !path.try_exists().map_err(secret_error)? {
            return Ok(None);
        }
    }
    let data = transform(&std::fs::read(path).map_err(secret_error)?, false)?;
    String::from_utf8(data)
        .map(Some)
        .map_err(|_| RouteError::new(FailureStage::KeychainIo, "Invalid data"))
}

pub fn delete_secret(vault: &Path, account: &str) {
    if let Ok(path) = fallback_path(vault, account) {
        let _ = std::fs::remove_file(path);
    }
    if let Ok(legacy) = legacy_fallback_path(vault, account) {
        let _ = std::fs::remove_file(legacy);
    }
}

#[test]
fn windows_upgrade_preserves_legacy_dpapi_and_prefers_current_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let account = "webdav-password";
    std::fs::create_dir(dir.join(".secrets")).unwrap();
    let old = legacy_fallback_path(dir, account).unwrap();
    let blob = transform(b"previous", true).unwrap();
    std::fs::write(&old, &blob).unwrap();
    assert_eq!(load_secret(dir, account).unwrap().as_deref(), Some("previous"));
    store_secret(dir, account, "updated").unwrap();
    assert!(!old.exists());
    std::fs::write(&old, blob).unwrap();
    assert_eq!(load_secret(dir, account).unwrap().as_deref(), Some("updated"));
    delete_secret(dir, account);
    assert!(load_secret(dir, account).unwrap().is_none());
}

#[test]
fn windows_secret_roundtrip_and_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    store_secret(dir, "test", "first").unwrap();
    store_secret(dir, "test", "second").unwrap();
    let path = fallback_path(dir, "test").unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(6).any(|b| b == b"second"));
    assert_eq!(load_secret(dir, "test").unwrap().as_deref(), Some("second"));
    std::fs::write(path, b"plaintext").unwrap();
    assert!(load_secret(dir, "test").is_err());
    delete_secret(dir, "test");
    assert!(load_secret(dir, "test").unwrap().is_none());
}
