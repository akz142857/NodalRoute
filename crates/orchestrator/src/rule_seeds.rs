//! Offline bootstrap for Clash translations on sing-box >= 1.14. The core
//! prefers its URL-bound cache and refreshes through the original HTTP client.
//! Install only on the staged copy, after user-managed local mappings.
use super::*;
use std::io::{Cursor, Read};
use std::sync::OnceLock;
use zip::ZipArchive;

const PACK: &[u8] = include_bytes!("../assets/rule-seeds.zip");

fn seed(dir: &Path, entry: &Value) -> Option<(PathBuf, Vec<u8>)> {
    let tag = entry["tag"].as_str()?;
    let (family, _) = tag.split_once('-')?;
    if !matches!(family, "geoip" | "geosite")
        || entry["type"] != "remote"
        || entry["format"] != "binary"
        || entry["url"]
            != format!(
                "https://raw.githubusercontent.com/SagerNet/sing-{family}/rule-set/{tag}.srs"
            )
        || entry.get("http_client").is_some_and(|client| {
            !client
                .as_object()
                .is_some_and(|o| o.len() == 1 && client["detour"].is_string())
        })
    {
        return None;
    }
    static INDEX: OnceLock<Option<ZipArchive<Cursor<&[u8]>>>> = OnceLock::new();
    let mut archive = INDEX
        .get_or_init(|| ZipArchive::new(Cursor::new(PACK)).ok())
        .clone()?;
    let mut file = archive.by_name(&format!("{tag}.srs")).ok()?;
    let mut bytes = Vec::with_capacity(file.size() as usize);
    file.read_to_end(&mut bytes).ok()?;
    // No part of the subscription tag is used in a filesystem path.
    let sha = hex::encode(Sha256::digest(&bytes));
    Some((dir.join(format!("nr-seed-{sha}.srs")), bytes))
}

pub(super) fn install(dir: &Path, doc: &mut Value) -> RouteResult<()> {
    let Some(sets) = doc
        .pointer_mut("/route/rule_set")
        .and_then(Value::as_array_mut)
    else {
        return Ok(());
    };
    for entry in sets {
        if entry.get("initial_path").is_none()
            && let Some((path, bytes)) = seed(dir, entry)
        {
            vault::reject_symlink(&path)?;
            if !managed_rules::matches_file(&path, &bytes) {
                vault::write_bytes_atomic(&path, &bytes)?;
            }
            entry["initial_path"] = serde_json::json!(path);
        }
    }
    Ok(())
}

// Compare the actual route with the preview without hiding other path changes.
pub(super) fn normalize(dir: &Path, runtime: &mut Value, preview: &Value) {
    let Some(sets) = runtime
        .pointer_mut("/route/rule_set")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let Some(original) = preview.pointer("/route/rule_set").and_then(Value::as_array) else {
        return;
    };
    for (entry, source) in sets.iter_mut().zip(original) {
        if source.get("initial_path").is_none()
            && let Some(actual) = entry["initial_path"].as_str()
            && let Some((path, _)) = seed(dir, source)
            && path == Path::new(actual)
            && let Some(object) = entry.as_object_mut()
        {
            object.remove("initial_path");
        }
    }
}

#[cfg(test)]
mod tests;
