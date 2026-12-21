use core_model::{FailureStage, RouteError, RouteResult};
use serde_json::{Map, Value};

/// Applies a Clash Party-compatible override object (`+key`, `key+`, `key!`, deep merge)
/// onto a mutable JSON object.
pub fn apply_layered_patch(target: &mut Value, patch: &Value) -> RouteResult<()> {
    let Some(target_map) = target.as_object_mut() else {
        return Err(RouteError::new(
            FailureStage::CompileOverride,
            "Root configuration must be a JSON/YAML object",
        ));
    };
    let Some(patch_map) = patch.as_object() else {
        return Err(RouteError::new(
            FailureStage::CompileOverride,
            "Override layer must be a JSON/YAML mapping object",
        ));
    };

    merge_object(target_map, patch_map);
    Ok(())
}

fn merge_object(target: &mut Map<String, Value>, patch: &Map<String, Value>) {
    for (raw_key, patch_val) in patch {
        if let Some(real_key) = raw_key.strip_suffix('!') {
            if real_key.is_empty() {
                continue;
            }
            // Force overwrite without merging.
            target.insert(real_key.to_string(), patch_val.clone());
            continue;
        }

        if let Some(real_key) = raw_key.strip_prefix('+') {
            if real_key.is_empty() {
                continue;
            }
            // Prepend array items (`+rules`).
            if let Some(patch_arr) = patch_val.as_array() {
                let existing = target
                    .entry(real_key.to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(arr) = existing.as_array_mut() {
                    let mut combined = patch_arr.clone();
                    combined.append(arr);
                    *arr = combined;
                } else {
                    *existing = Value::Array(patch_arr.clone());
                }
            }
            continue;
        }

        if let Some(real_key) = raw_key.strip_suffix('+') {
            if real_key.is_empty() {
                continue;
            }
            // Append array items (`rules+`).
            if let Some(patch_arr) = patch_val.as_array() {
                let existing = target
                    .entry(real_key.to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(arr) = existing.as_array_mut() {
                    arr.extend(patch_arr.iter().cloned());
                } else {
                    *existing = Value::Array(patch_arr.clone());
                }
            }
            continue;
        }

        match (target.get_mut(raw_key), patch_val) {
            (Some(Value::Object(t_obj)), Value::Object(p_obj)) => {
                merge_object(t_obj, p_obj);
            }
            _ => {
                target.insert(raw_key.clone(), patch_val.clone());
            }
        }
    }
}

/// Guard against YAML alias bombs (Billion Laughs) before deserializing into
/// an expanded value tree. Limits total anchors/aliases to a safe ceiling.
pub(crate) fn check_yaml_alias_budget(text: &str) -> RouteResult<()> {
    const MAX_YAML_ALIASES: usize = 64;
    let mut anchors = 0usize;
    let mut aliases = 0usize;
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'&' | b'*' => {
                let boundary = i == 0
                    || matches!(
                        bytes[i - 1],
                        b' ' | b'\t' | b'\n' | b'\r' | b':' | b'-' | b'[' | b'{' | b','
                    );
                let next_ident = bytes.get(i + 1).is_some_and(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
                });
                if boundary && next_ident {
                    if b == b'&' {
                        anchors += 1;
                    } else {
                        aliases += 1;
                    }
                    if anchors > MAX_YAML_ALIASES || aliases > MAX_YAML_ALIASES {
                        return Err(RouteError::new(
                            FailureStage::ParseSource,
                            "YAML contains too many anchors or aliases",
                        ));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

/// Parses either JSON or YAML override content into a `serde_json::Value`.
pub fn parse_patch_text(content: &str) -> RouteResult<Value> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        return Ok(val);
    }
    check_yaml_alias_budget(trimmed).map_err(|e| {
        RouteError::new(FailureStage::CompileOverride, e.message)
    })?;
    let yaml_val: serde_yaml_ng::Value = serde_yaml_ng::from_str(trimmed).map_err(|e| {
        RouteError::new(FailureStage::CompileOverride, "Invalid YAML override layer")
            .with_detail(e.to_string())
    })?;
    serde_json::to_value(yaml_val).map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "Failed converting YAML override to JSON",
        )
        .with_detail(e.to_string())
    })
}
