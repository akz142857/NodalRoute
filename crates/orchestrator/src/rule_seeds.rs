//! Offline bootstrap for official remote rules on sing-box >= 1.14. The core
//! prefers its URL-bound cache and refreshes through the original HTTP client.
//! Install only on the staged copy, after user-managed local mappings.
use super::*;
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::sync::OnceLock;
use zip::{CompressionMethod, ZipArchive};

const PACK: &[u8] = include_bytes!("../assets/rule-seeds.zip");

enum SeedPayload {
    Borrowed(&'static [u8]),
    Owned(Vec<u8>),
}

impl SeedPayload {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

struct SeedEntry {
    payload: SeedPayload,
    sha256: OnceLock<String>,
}

impl SeedEntry {
    fn digest(&self) -> &str {
        self.sha256
            .get_or_init(|| hex::encode(Sha256::digest(self.payload.as_bytes())))
            .as_str()
    }
}

// Build a zero-copy lookup table once from the embedded ZIP so `available`,
// `install`, and `normalize` run in O(1) without cloning 2,270 ZIP entries (I108).
fn seed_index() -> &'static HashMap<String, SeedEntry> {
    static INDEX: OnceLock<HashMap<String, SeedEntry>> = OnceLock::new();
    INDEX.get_or_init(|| {
        let Ok(mut archive) = ZipArchive::new(Cursor::new(PACK)) else {
            return HashMap::new();
        };
        let mut map = HashMap::with_capacity(archive.len());
        for i in 0..archive.len() {
            let Ok(mut file) = archive.by_index(i) else {
                continue;
            };
            let name = file.name().to_owned();
            let payload = if file.compression() == CompressionMethod::Stored {
                let start = file.data_start() as usize;
                let end = start.saturating_add(file.size() as usize);
                if let Some(slice) = PACK.get(start..end) {
                    SeedPayload::Borrowed(slice)
                } else {
                    continue;
                }
            } else {
                let mut bytes = Vec::with_capacity(file.size() as usize);
                if file.read_to_end(&mut bytes).is_err() {
                    continue;
                }
                SeedPayload::Owned(bytes)
            };
            map.insert(
                name,
                SeedEntry {
                    payload,
                    sha256: OnceLock::new(),
                },
            );
        }
        map
    })
}

// Only exact HTTPS source identities qualify. Allow aliases and sing-box's
// {tag} template, but never mirror URLs, credentials or custom clients.
fn member(entry: &Value) -> Option<String> {
    let tag = entry["tag"].as_str()?;
    if tag.is_empty()
        || entry["type"] != "remote"
        || entry.get("format").is_some_and(|v| v != "binary")
        || entry.get("initial_path").is_some()
        || entry.get("http_client").is_some_and(|client| {
            !client
                .as_object()
                .is_some_and(|o| o.len() == 1 && client["detour"].is_string())
        })
    {
        return None;
    }
    let url = entry["url"].as_str()?.replace("{tag}", tag);
    let (family, file) = url
        .strip_prefix("https://raw.githubusercontent.com/SagerNet/sing-")?
        .split_once("/rule-set/")?;
    if !matches!(family, "geoip" | "geosite")
        || !file.starts_with(&format!("{family}-"))
        || !file.ends_with(".srs")
        || file.contains(['/', '\\', '?', '#'])
    {
        return None;
    }
    let name = file.trim_end_matches(".srs");
    if (tag.starts_with("geoip-") || tag.starts_with("geosite-")) && tag != name {
        return None;
    }
    Some(file.to_owned())
}

pub(super) fn available(entry: &Value) -> bool {
    member(entry).is_some_and(|name| seed_index().contains_key(&name))
}

fn seed_ref(dir: &Path, entry: &Value) -> Option<(PathBuf, &'static [u8])> {
    let name = member(entry)?;
    let item = seed_index().get(&name)?;
    // No part of the subscription tag is used in a filesystem path.
    let path = dir.join(format!("nr-seed-{}.srs", item.digest()));
    Some((path, item.payload.as_bytes()))
}

#[cfg(test)]
fn seed(dir: &Path, entry: &Value) -> Option<(PathBuf, Vec<u8>)> {
    let (path, bytes) = seed_ref(dir, entry)?;
    Some((path, bytes.to_vec()))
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
            && let Some((path, bytes)) = seed_ref(dir, entry)
        {
            vault::reject_symlink(&path)?;
            if !managed_rules::matches_file(&path, bytes) {
                vault::write_bytes_atomic(&path, bytes)?;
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
            && let Some((path, _)) = seed_ref(dir, source)
            && path == Path::new(actual)
            && let Some(object) = entry.as_object_mut()
        {
            object.remove("initial_path");
        }
    }
}

#[cfg(test)]
mod tests;
