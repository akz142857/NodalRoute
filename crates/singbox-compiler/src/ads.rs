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
    // Verify both route.rule_set and dns.rules can be updated atomically before
    // mutating either section so malformed dns.rules never leaves an orphaned set (I110).
    let dns_rules_writable = doc
        .get("dns")
        .and_then(Value::as_object)
        .is_some_and(|dns| dns.get("rules").is_none_or(Value::is_array));
    if !dns_rules_writable {
        return;
    }
    let Some(route) = doc.get_mut("route").and_then(Value::as_object_mut) else {
        return;
    };
    if !route
        .get("rules")
        .and_then(Value::as_array)
        .is_some_and(|rules| {
            rules.iter().any(|rule| {
                if rule["action"] != "reject"
                    || !rule["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|d| d == "doubleclick.net"))
                {
                    return false;
                }
                let rendered = rule.to_string();
                injected.iter().any(|(sig, origin)| {
                    matches!(origin, ProvenanceOrigin::RuntimeInjected) && sig == &rendered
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
    // A user-owned source may already have a confirmed local revision.
    // Keep its tag, download path and unique URL identity intact.
    if sets.iter().any(|item| {
        item["tag"] == TAG
            || item["url"].as_str().is_some_and(|url| {
                url == URL
                    || (url.contains("{tag}")
                        && item["tag"]
                            .as_str()
                            .is_some_and(|tag| url.replace("{tag}", tag) == URL))
            })
    }) {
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
    fn standalone_exports_keep_local_filters_and_explicit_user_sources() {
        let local = "proxies:\n  - {name: demo, type: socks5, server: 127.0.0.1, port: 9001}\nrules:\n  - MATCH,demo\n";
        let kind = SourceKind::ClashYaml;
        let export = compile_standalone(local, kind).unwrap();
        assert!(!export.compiled_pretty.contains(TAG));
        assert!(export.compiled_pretty.contains("doubleclick.net"));
        assert!(
            export.compiled_json["route"]["rule_set"]
                .as_array()
                .is_none_or(|sets| sets.iter().all(|s| s["type"] != "remote"))
        );
        let desktop =
            compile_profile("p", local, kind, &[], &AppSettings::default(), None, None).unwrap();
        assert!(desktop.compiled_pretty.contains(TAG));

        let custom = json!({"type":"remote","tag":"custom","url":"https://example.invalid/user.srs","format":"binary"});
        let doc = json!({"outbounds":[{"tag":"D","type":"direct"}],"route":{"rule_set":[custom]}});
        let out = compile_standalone(&doc.to_string(), SourceKind::SingBoxJson).unwrap();
        assert_eq!(out.compiled_json["route"]["rule_set"], json!([custom]));
    }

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
        // I110: non-array dns.rules must not leave an orphaned rule_set behind.
        doc["dns"] = json!({"servers":[{"detour":"p"}],"rules":"invalid"});
        let malformed = doc.clone();
        install(&mut doc, &injected);
        assert_eq!(doc, malformed);

        doc["dns"] = json!({"servers":[{"detour":"p"}]});
        let mut owned = doc.clone();
        owned["route"]["rule_set"] = json!([{"tag":"geosite-category-ads-all",
            "type":"remote","url":URL.replace("geosite-category-ads-all", "{tag}")}]);
        let expected = owned.clone();
        install(&mut owned, &injected);
        assert_eq!(owned, expected);
        install(&mut doc, &injected);
        install(&mut doc, &injected);
        assert_eq!(doc["route"]["rule_set"].as_array().unwrap().len(), 1);
        assert_eq!(doc["dns"]["rules"].as_array().unwrap().len(), 1);
    }
}
