//! Supplement the existing local telemetry block list without changing its
//! priority. A remote rule must have a proxy path and offline bootstrap support.
use super::*;

pub const TAG: &str = "nr-ads";
pub const URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs";

pub(super) fn install(doc: &mut Value, injected: &[(String, ProvenanceOrigin)]) {
    let mut paths = exit_protection::Outbounds::new(doc);
    let Some(detour) = doc
        .pointer("/dns/servers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| s["detour"].as_str())
        .find(|tag| paths.kind(tag) == exit_protection::PathKind::Proxy)
        .map(str::to_owned)
    else {
        return;
    };
    let Some(route) = doc.get_mut("route").and_then(Value::as_object_mut) else {
        return;
    };
    if !route
        .get("rules")
        .and_then(Value::as_array)
        .is_some_and(|rules| {
            rules.iter().any(|rule| {
                rule["action"] == "reject"
                    && rule["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|d| d == "doubleclick.net"))
                    && injected.iter().any(|(sig, origin)| {
                        matches!(origin, ProvenanceOrigin::RuntimeInjected)
                            && sig == &rule.to_string()
                    })
            })
        })
    {
        return;
    }
    let Some(sets) = route
        .entry("rule_set")
        .or_insert_with(|| json!([]))
        .as_array_mut()
    else {
        return;
    };
    if sets.iter().any(|item| item["tag"] == TAG) {
        return;
    }
    sets.push(json!({"tag":TAG,"type":"remote","format":"binary","url":URL,"http_client":{"detour":detour}}));
    // Keep the local route baseline. A mutable SRS reject in front of
    // every route would make all offline exit proofs indeterminate. Place
    // this DNS filter before public resolvers, behind LAN and split DNS
    // (both are installed in the subsequent compilation phases).
    if let Some(dns) = doc["dns"].as_object_mut()
        && let Some(rules) = dns
            .entry("rules")
            .or_insert_with(|| json!([]))
            .as_array_mut()
    {
        let at = rules
            .iter()
            .take_while(|rule| {
                matches!(
                    rule["server"].as_str(),
                    Some("hosts-dns" | "tailscale-magic-dns")
                )
            })
            .count();
        rules.insert(at, json!({"rule_set":[TAG],"action":"reject"}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_download_never_adds_a_direct_or_mixed_exit() {
        let mut doc = json!({
            "route":{"rules":[]},
            "outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"p"},
                {"type":"selector","tag":"mixed","outbounds":["p","direct"]}]
        });
        let mut injected = Vec::new();
        apply_ads_telemetry_shield(&mut doc, &mut injected);
        for path in [None, Some("direct"), Some("mixed"), Some("missing")] {
            if let Some(tag) = path {
                doc["dns"] = json!({"servers":[{"detour":tag}]});
            }
            let expected = doc.clone();
            install(&mut doc, &injected);
            assert_eq!(doc, expected);
        }
        doc["dns"]["servers"][0]["detour"] = json!("p");
        install(&mut doc, &injected);
        install(&mut doc, &injected);
        assert_eq!(doc["route"]["rule_set"].as_array().unwrap().len(), 1);
        assert_eq!(doc["dns"]["rules"].as_array().unwrap().len(), 1);
    }
}
