use std::collections::{HashMap, HashSet};

use core_model::{ConfigDiffItem, DiffKind, ProvenanceOrigin, RuleProvenance, RuleSetStatus};
use serde_json::Value;

/// Computes a flattened semantic diff between two compiled JSON documents.
pub fn compute_semantic_diff(previous: Option<&Value>, current: &Value) -> Vec<ConfigDiffItem> {
    let Some(prev) = previous else {
        return Vec::new();
    };
    let mut diffs = Vec::new();
    diff_values("", prev, current, &mut diffs);
    diffs
}

fn diff_values(path: &str, prev: &Value, curr: &Value, out: &mut Vec<ConfigDiffItem>) {
    match (prev, curr) {
        (Value::Object(p_map), Value::Object(c_map)) => {
            for (k, pv) in p_map {
                let child_path = join_path(path, k);
                match c_map.get(k) {
                    Some(cv) => diff_values(&child_path, pv, cv, out),
                    None => out.push(ConfigDiffItem {
                        kind: DiffKind::Removed,
                        path: child_path,
                        before: Some(summarize(pv)),
                        after: None,
                    }),
                }
            }
            for (k, cv) in c_map {
                if !p_map.contains_key(k) {
                    out.push(ConfigDiffItem {
                        kind: DiffKind::Added,
                        path: join_path(path, k),
                        before: None,
                        after: Some(summarize(cv)),
                    });
                }
            }
        }
        (Value::Array(p_arr), Value::Array(c_arr)) => {
            if p_arr.len() != c_arr.len() {
                out.push(ConfigDiffItem {
                    kind: DiffKind::Modified,
                    path: path.to_string(),
                    before: Some(format!("{} items", p_arr.len())),
                    after: Some(format!("{} items", c_arr.len())),
                });
            } else if path.ends_with(".rules") {
                if p_arr != c_arr {
                    out.push(ConfigDiffItem {
                        kind: DiffKind::Modified,
                        path: path.to_string(),
                        before: Some(format!("{} items", p_arr.len())),
                        after: Some(format!("{} items", c_arr.len())),
                    });
                }
            } else {
                for (i, (pv, cv)) in p_arr.iter().zip(c_arr.iter()).enumerate() {
                    diff_values(&format!("{path}[{i}]"), pv, cv, out);
                }
            }
        }
        _ if prev == curr => {}
        _ => {
            out.push(ConfigDiffItem {
                kind: DiffKind::Modified,
                path: path.to_string(),
                before: Some(summarize(prev)),
                after: Some(summarize(curr)),
            });
        }
    }
}

fn join_path(base: &str, key: &str) -> String {
    if base.is_empty() {
        key.to_string()
    } else {
        format!("{base}.{key}")
    }
}

struct BoundedSummaryWriter {
    buf: Vec<u8>,
    truncated: bool,
}

impl std::io::Write for BoundedSummaryWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        // 96 UTF-8 chars occupy at most 384 bytes; cap at 512 bytes for O(1) summary.
        const MAX_BYTES: usize = 512;
        if self.buf.len() >= MAX_BYTES {
            self.truncated = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "summary limit reached",
            ));
        }
        let room = MAX_BYTES - self.buf.len();
        if data.len() > room {
            self.buf.extend_from_slice(&data[..room]);
            self.truncated = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "summary limit reached",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn summarize(v: &Value) -> String {
    let mut writer = BoundedSummaryWriter {
        buf: Vec::with_capacity(128),
        truncated: false,
    };
    let _ = serde_json::to_writer(&mut writer, v);
    let text = String::from_utf8_lossy(&writer.buf);
    if writer.truncated || text.chars().count() > 96 {
        let prefix: String = text.chars().take(93).collect();
        format!("{prefix}...")
    } else {
        text.into_owned()
    }
}

/// Checks Invariant I1 (referential integrity), sing-box 1.11–1.14 schema hazards,
/// control-plane security (Invariant I2), and `.srs` `download_detour` proxy loops.
pub fn run_schema_guards(doc: &Value) -> Vec<String> {
    let mut warnings = Vec::new();

    if let Err(violations) = verify_referential_integrity(doc) {
        warnings.extend(violations);
    }

    warnings.extend(schema_warnings(doc));
    warnings
}

pub(super) fn schema_warnings(doc: &Value) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(ctrl) = doc
        .pointer("/experimental/clash_api/external_controller")
        .and_then(|v| v.as_str())
        && !ctrl.starts_with("127.0.0.1:")
        && !ctrl.starts_with("[::1]:")
    {
        warnings.push(format!(
                "Security: clash_api.external_controller '{ctrl}' is non-loopback; runtime injection will pin it to 127.0.0.1"
            ));
    }

    if let Some(dns) = doc.get("dns").and_then(|v| v.as_object())
        && let Some(servers) = dns.get("servers").and_then(|v| v.as_array())
    {
        for (i, srv) in servers.iter().enumerate() {
            if srv.get("address").is_some() && srv.get("type").is_none() {
                warnings.push(format!(
                        "dns.servers[{i}] uses legacy 'address' field; sing-box 1.12+ prefers typed servers"
                    ));
            }
        }
    }

    if let Some(route) = doc.get("route").and_then(|v| v.as_object())
        && let Some(rules) = route.get("rules").and_then(|v| v.as_array())
    {
        for (i, rule) in rules.iter().enumerate() {
            if let Some(ob) = rule.get("outbound").and_then(|v| v.as_str())
                && (ob.eq_ignore_ascii_case("dns-out") || ob.eq_ignore_ascii_case("block"))
            {
                warnings.push(format!(
                            "route.rules[{i}] uses legacy outbound '{ob}'; sing-box 1.11+ prefers rule actions ('hijack-dns' / 'reject')"
                        ));
            }
        }
    }

    for rs in inspect_rule_sets(doc) {
        if rs.potential_loop_risk {
            warnings.push(format!(
                "rule_set '{}' downloads via '{:?}' which may stall if that selector depends on the rule_set itself during cold start",
                rs.tag, rs.download_detour
            ));
        }
    }

    warnings
}

/// Formal Invariant I1 checker: verifies tag uniqueness, no self-references, and that every
/// outbound, DNS server, and rule_set reference resolves.
pub fn verify_referential_integrity(doc: &Value) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();

    let outbounds = doc.get("outbounds").and_then(|v| v.as_array());
    let mut outbound_tags: HashSet<&str> = HashSet::with_capacity(outbounds.map_or(0, Vec::len));
    if let Some(outbounds) = outbounds {
        for ob in outbounds {
            if let Some(tag) = ob.get("tag").and_then(|t| t.as_str())
                && !outbound_tags.insert(tag)
            {
                violations.push(format!(
                    "Referential integrity violation: duplicate outbound tag '{tag}'"
                ));
            }
        }
    }

    let mut rule_set_tags: HashSet<&str> = HashSet::new();
    if let Some(rule_sets) = doc.pointer("/route/rule_set").and_then(|v| v.as_array()) {
        for rs in rule_sets {
            if let Some(tag) = rs.get("tag").and_then(|t| t.as_str()) {
                if !rule_set_tags.insert(tag) {
                    violations.push(format!(
                        "Referential integrity violation: duplicate rule_set tag '{tag}'"
                    ));
                }
                if let Some(detour) = rs
                    .get("download_detour")
                    .or_else(|| rs.pointer("/http_client/detour"))
                    .and_then(|v| v.as_str())
                    && !outbound_tags.contains(detour)
                {
                    violations.push(format!(
                        "Referential integrity violation: rule_set '{tag}' detour references missing outbound '{detour}'"
                    ));
                }
            }
        }
    }

    let mut dns_server_tags: HashSet<&str> = HashSet::new();
    if let Some(arr) = doc.pointer("/dns/servers").and_then(|v| v.as_array()) {
        for srv in arr {
            if let Some(tag) = srv.get("tag").and_then(|t| t.as_str())
                && !dns_server_tags.insert(tag)
            {
                violations.push(format!(
                    "Referential integrity violation: duplicate DNS server tag '{tag}'"
                ));
            }
            if let Some(detour) = srv.get("detour").and_then(|v| v.as_str())
                && !outbound_tags.contains(detour)
            {
                let tag = srv.get("tag").and_then(|t| t.as_str()).unwrap_or("?");
                violations.push(format!(
                    "Referential integrity violation: DNS server '{tag}' detour references missing outbound '{detour}'"
                ));
            }
        }
    }

    let mut detour_edges: HashMap<&str, &str> = HashMap::new();
    if let Some(outbounds) = doc.get("outbounds").and_then(|v| v.as_array()) {
        for ob in outbounds {
            let tag = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("?");
            if let Some(members) = ob.get("outbounds").and_then(|v| v.as_array()) {
                for m in members.iter().filter_map(|v| v.as_str()) {
                    if m == tag {
                        violations.push(format!(
                            "Referential integrity violation: group '{tag}' references itself"
                        ));
                    } else if !outbound_tags.contains(m) {
                        violations.push(format!(
                            "Referential integrity violation: group '{tag}' references missing outbound '{m}'"
                        ));
                    }
                }
                if let Some(default) = ob
                    .get("default")
                    .and_then(Value::as_str)
                    .filter(|tag| !tag.is_empty())
                    && !members
                        .iter()
                        .any(|member| member.as_str() == Some(default))
                {
                    violations.push(format!(
                        "Referential integrity violation: group '{tag}' default '{default}' is not a member"
                    ));
                }
            }
            if let Some(detour) = ob.get("detour").and_then(|v| v.as_str()) {
                if detour == tag {
                    violations.push(format!(
                        "Detour DAG violation (I6): outbound '{tag}' detours to itself"
                    ));
                } else if !outbound_tags.contains(detour) {
                    violations.push(format!(
                        "Referential integrity violation (I6): outbound '{tag}' detour references missing outbound '{detour}'"
                    ));
                } else {
                    detour_edges.insert(tag, detour);
                }
            }
        }
    }

    // Formal Invariant I6: Verify outbound detour graph is strictly acyclic (detects cycles of any length k >= 2)
    if !detour_edges.is_empty() {
        let mut visited_global: HashSet<&str> = HashSet::with_capacity(detour_edges.len());
        for &start in detour_edges.keys() {
            if visited_global.contains(start) {
                continue;
            }
            let mut path_seen: HashSet<&str> = HashSet::new();
            let mut cur = start;
            while let Some(&next) = detour_edges.get(cur) {
                if !path_seen.insert(cur) {
                    violations.push(format!(
                        "Detour DAG violation (I6): circular outbound detour cycle detected involving '{cur}'"
                    ));
                    break;
                }
                if path_seen.contains(next) {
                    violations.push(format!(
                        "Detour DAG violation (I6): circular outbound detour cycle detected '{cur}' -> '{next}'"
                    ));
                    break;
                }
                if visited_global.contains(next) {
                    break;
                }
                cur = next;
            }
            visited_global.extend(path_seen);
        }
    }

    if let Some(final_ob) = doc.pointer("/route/final").and_then(|v| v.as_str())
        && !outbound_tags.contains(final_ob)
    {
        violations.push(format!(
            "Referential integrity violation: route.final references missing outbound '{final_ob}'"
        ));
    }

    if let Some(final_dns) = doc.pointer("/dns/final").and_then(Value::as_str)
        && !final_dns.is_empty()
        && !dns_server_tags.contains(final_dns)
    {
        violations.push(format!(
            "Referential integrity violation: dns.final references missing DNS server '{final_dns}'"
        ));
    }

    for (section, target_key, tags) in [
        ("route", "outbound", &outbound_tags),
        ("dns", "server", &dns_server_tags),
    ] {
        if let Some(rules) = doc
            .get(section)
            .and_then(|v| v.get("rules"))
            .and_then(Value::as_array)
        {
            verify_rule_references(
                rules,
                &format!("{section}.rules"),
                target_key,
                tags,
                &rule_set_tags,
                &mut violations,
            );
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn verify_rule_references(
    rules: &[Value],
    path: &str,
    target_key: &str,
    target_tags: &HashSet<&str>,
    rule_set_tags: &HashSet<&str>,
    violations: &mut Vec<String>,
) {
    for (index, rule) in rules.iter().enumerate() {
        if let Some(target) = rule.get(target_key).and_then(Value::as_str)
            && !target.is_empty()
            && !target_tags.contains(target)
        {
            violations.push(format!(
                "Referential integrity violation: {path}[{index}] references missing {target_key} '{target}'"
            ));
        }

        if let Some(reference) = rule.get("rule_set") {
            let references = reference
                .as_array()
                .map_or(std::slice::from_ref(reference), Vec::as_slice);
            for tag in references.iter().filter_map(Value::as_str) {
                if !rule_set_tags.contains(tag) {
                    violations.push(format!(
                        "Referential integrity violation: {path}[{index}] references missing rule_set '{tag}'"
                    ));
                }
            }
        }

        if let Some(nested) = rule.get("rules").and_then(Value::as_array) {
            verify_rule_references(
                nested,
                &format!("{path}[{index}].rules"),
                target_key,
                target_tags,
                rule_set_tags,
                violations,
            );
        }
    }
}

pub fn inspect_rule_sets(doc: &Value) -> Vec<RuleSetStatus> {
    let Some(arr) = doc.pointer("/route/rule_set").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    arr.iter()
        .filter_map(|item| {
            let tag = item.get("tag")?.as_str()?.to_string();
            let source_type = item
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("inline")
                .to_string();
            let format = item
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("binary")
                .to_string();
            let url = item
                .get("url")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let download_detour = item
                .get("download_detour")
                .or_else(|| item.pointer("/http_client/detour"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            let potential_loop_risk = source_type == "remote"
                && url.as_deref().is_some_and(|u| u.contains("github"))
                && download_detour.as_deref() == Some("direct");

            Some(RuleSetStatus {
                tag,
                source_type,
                format,
                url,
                update_interval: item
                    .get("update_interval")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                download_detour,
                cached_size_bytes: None,
                potential_loop_risk,
            })
        })
        .collect()
}

/// O(N) rule provenance builder backed by a HashMap index.
pub fn build_rule_provenance(
    doc: &Value,
    default_origin: &ProvenanceOrigin,
    injected_rules: &[(String, ProvenanceOrigin)],
) -> Vec<RuleProvenance> {
    let Some(rules) = doc.pointer("/route/rules").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut lookup: HashMap<&str, &ProvenanceOrigin> = HashMap::with_capacity(injected_rules.len());
    for (sig, origin) in injected_rules {
        lookup.insert(sig.as_str(), origin);
    }

    let mut result = Vec::with_capacity(rules.len());
    for (idx, rule) in rules.iter().enumerate() {
        let summary = rule.to_string();
        let origin = lookup
            .get(summary.as_str())
            .map(|o| (*o).clone())
            .unwrap_or_else(|| default_origin.clone());
        result.push(RuleProvenance {
            index: idx,
            section: "route.rules".to_string(),
            summary,
            origin,
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn checks_nested_scalar_rule_sets_and_empty_dns_server_index() {
        let config = json!({
            "route": {
                "rules": [{"type":"logical", "mode":"or", "rules":[{"rule_set":"missing-set"}]}]
            },
            "dns": {
                "servers":[],
                "final":"missing-dns",
                "rules":[{"server":"missing-dns"}]
            }
        });
        let errors = verify_referential_integrity(&config).unwrap_err();
        assert_eq!(errors.len(), 3);
        assert!(errors.iter().any(
            |error| error.contains("route.rules[0].rules[0]") && error.contains("missing-set")
        ));
    }
}
