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
            // Force overwrite without merging.
            target.insert(real_key.to_string(), patch_val.clone());
            continue;
        }

        if let Some(real_key) = raw_key.strip_prefix('+') {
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

/// Parses either JSON or YAML override content into a `serde_json::Value`.
pub fn parse_patch_text(content: &str) -> RouteResult<Value> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    if trimmed.starts_with('{') {
        serde_json::from_str::<Value>(trimmed).map_err(|e| {
            RouteError::new(FailureStage::CompileOverride, "Invalid JSON override layer")
                .with_detail(e.to_string())
        })
    } else {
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
}
