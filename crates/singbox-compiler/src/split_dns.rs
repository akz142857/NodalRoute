//! Let explicitly named split-horizon zones use the profile's normal ordered
//! DNS program, without sending arbitrary failed public lookups to local DNS.
use serde_json::{Value, json};
use std::collections::HashSet;
use std::net::IpAddr;

pub(super) fn local_resolver(server: &Value) -> bool {
    if !server["detour"].is_null() || server["type"] == "fakeip" {
        return false;
    }
    server["tag"] == "local-dns"
        || matches!(server["type"].as_str(), Some("local" | "hosts"))
        || server["server"]
            .as_str()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .is_some_and(|ip| match ip {
                IpAddr::V4(v) => {
                    let o = v.octets();
                    v.is_private()
                        || v.is_loopback()
                        || v.is_link_local()
                        || (o[0] == 100 && (o[1] & 0xc0) == 64)
                }
                IpAddr::V6(v) => {
                    v.is_unique_local() || v.is_loopback() || v.is_unicast_link_local()
                }
            })
}

pub(super) fn is_generated_global(rule: &Value) -> bool {
    rule["type"] == "logical"
        && rule["mode"] == "and"
        && rule["server"].is_string()
        && rule.as_object().is_some_and(|m| m.len() == 4)
        && rule["rules"].as_array().is_some_and(|parts| {
            parts.len() == 2
                && parts[0] == json!({"clash_mode": "global"})
                && parts[1]["type"] == "logical"
                && parts[1]["mode"] == "or"
                && parts[1]["invert"] == true
        })
}

fn is_unconditional_global_dns_rule(rule: &Value) -> bool {
    rule["clash_mode"]
        .as_str()
        .is_some_and(|m| m.eq_ignore_ascii_case("global"))
        && rule["invert"] != true
        && rule.as_object().is_some_and(|obj| {
            obj.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "clash_mode"
                        | "server"
                        | "action"
                        | "disable_cache"
                        | "rewrite_ttl"
                        | "strategy"
                        | "client_subnet"
                )
            })
        })
}

pub(super) fn fallback(dns: &Value, remote: &str) -> Option<Value> {
    let rules = dns["rules"].as_array().map_or(&[][..], Vec::as_slice);
    if rules
        .iter()
        .any(|r| is_unconditional_global_dns_rule(r) || is_generated_global(r))
    {
        return None;
    }
    let local: HashSet<_> = dns["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| local_resolver(s) && s["tag"] != remote)
        .filter_map(|s| s["tag"].as_str())
        .collect();
    let mut exceptions = Vec::new();
    for rule in rules {
        if !rule["server"].as_str().is_some_and(|s| local.contains(s))
            || !matches!(rule["action"].as_str(), None | Some("route"))
            || !rule.as_object().is_some_and(|m| {
                m.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "domain"
                            | "domain_suffix"
                            | "server"
                            | "action"
                            | "disable_cache"
                            | "rewrite_ttl"
                    )
                })
            })
        {
            continue;
        }
        // Never turn an inverted, conditional, rule-set or catch-all match
        // into an unconditional exception. Keep all higher priority matches.
        let mut names = json!({});
        for field in ["domain", "domain_suffix"] {
            let values = &rule[field];
            let valid = |v: &Value| {
                v.as_str().is_some_and(|s| {
                    super::internal_dns::normalize(s.trim_start_matches('.')).is_some()
                })
            };
            if valid(values)
                || values
                    .as_array()
                    .is_some_and(|a| !a.is_empty() && a.iter().all(valid))
            {
                names[field] = values.clone();
            }
        }
        if names.get("domain").is_some() || names.get("domain_suffix").is_some() {
            exceptions.push(names);
        }
    }
    let default = if exceptions.is_empty() {
        json!({"clash_mode":"global","server":remote})
    } else {
        json!({"type":"logical","mode":"and","rules":[
            {"clash_mode":"global"},
            {"type":"logical","mode":"or","invert":true,"rules":exceptions}
        ],"server":remote})
    };
    // A nested mode check in an unrelated logical rule (possibly inverted)
    // does not replace the default. Only deduplicate our own generated rule.
    (!rules.contains(&default)).then_some(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::{AppSettings, RoutingMode, RuleLabInput, SourceKind};

    #[test]
    fn inverted_mode_and_conditional_zones_do_not_disable_global_dns() {
        let mut dns = json!({
            "servers":[{"tag":"office","type":"local"}],
            "rules":[
                {"type":"logical","mode":"and","rules":[
                    {"clash_mode":"global","invert":true},
                    {"domain_suffix":"office.test"}
                ],"server":"office"},
                {"domain":"printer.test","query_type":"A","server":"office"},
                {"domain_suffix":"test","invert":true,"server":"office"}
            ]
        });
        assert_eq!(
            fallback(&dns, "remote-dns"),
            Some(json!({"clash_mode":"global","server":"remote-dns"}))
        );
        dns["rules"][0] = json!({"clash_mode":"global","server":"office"});
        assert_eq!(fallback(&dns, "remote-dns"), None);
    }

    #[test]
    fn only_explicit_zones_escape_the_global_default_and_keep_order() {
        let input = json!({
          "dns":{"servers":[
            {"type":"udp","tag":"remote-dns","server":"192.0.2.1"},
            {"type":"udp","tag":"local-dns","server":"192.0.2.2"},
            {"type":"udp","tag":"office","server":"10.0.0.53"}
          ],"rules":[
            {"domain":"public.office.test","server":"remote-dns"},
            {"domain_suffix":["office.test"],"server":"office"},
            {"domain":"lan.test","server":"local-dns"},
            {"domain_suffix":"skip.test","invert":true,"server":"local-dns"}
          ],"final":"remote-dns"},
          "outbounds":[{"type":"direct","tag":"direct"},{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":1080}]
        });
        let compiled = crate::compile_profile(
            "split",
            &input.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap();
        for policy in [
            crate::RuntimeProtectedDns::from_value(&compiled.compiled_json).unwrap(),
            crate::RuntimeProtectedDns::from_bytes(compiled.compiled_pretty.as_bytes()).unwrap(),
        ] {
            assert!(policy.is_protected("db.office.test"));
            assert!(policy.is_protected("lan.test"));
            assert!(!policy.is_protected("not.lan.test"));
            assert!(!policy.is_protected("notoffice.test"));
        }
        let mut again = compiled.compiled_json.clone();
        crate::ensure_clash_mode_rules(&mut again, &mut vec![]);
        assert_eq!(again["dns"], compiled.compiled_json["dns"]);
        let predict = crate::rule_lab::predictor(&compiled.compiled_json);
        for (host, mode, expected) in [
            ("db.office.test", RoutingMode::Global, "office"),
            ("public.office.test", RoutingMode::Global, "remote-dns"),
            ("notoffice.test", RoutingMode::Global, "remote-dns"),
            ("lan.test", RoutingMode::Global, "local-dns"),
            ("not.lan.test", RoutingMode::Global, "remote-dns"),
            ("db.office.test", RoutingMode::Direct, "local-dns"),
            ("db.office.test", RoutingMode::Rule, "office"),
            ("other.test", RoutingMode::Global, "remote-dns"),
        ] {
            let trace = predict(
                &RuleLabInput {
                    target: host.into(),
                    port: Some(443),
                    network: "tcp".into(),
                    process_name: None,
                },
                mode,
            );
            assert_eq!(
                trace.dns_server.as_deref(),
                Some(expected),
                "{host} {mode:?}"
            );
        }
    }

    #[test]
    fn cgnat_local_dns_trailing_dot_protection_and_fakeip_override_work() {
        let input = json!({
          "dns":{"servers":[
            {"type":"udp","tag":"remote-dns","server":"192.0.2.1"},
            {"type":"udp","tag":"local-dns","server":"192.0.2.2"},
            {"type":"udp","tag":"corp-cgnat","server":"100.100.2.136"}
          ],"rules":[
            {"clash_mode":"direct","server":"local-dns"},
            {"domain_suffix":["corp.test"],"server":"corp-cgnat"},
            {"domain_suffix":["trailing.test."],"server":"corp-cgnat"}
          ],"final":"remote-dns"},
          "outbounds":[{"type":"direct","tag":"direct"},{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":1080}]
        });
        let settings = AppSettings {
            ai_core_stability: true,
            ..Default::default()
        };
        let compiled = crate::compile_profile(
            "cgnat-split",
            &input.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        let policy = crate::RuntimeProtectedDns::from_value(&compiled.compiled_json).unwrap();
        assert!(policy.is_protected("app.corp.test"));
        assert!(policy.is_protected("app.trailing.test"));
        let predict = crate::rule_lab::predictor(&compiled.compiled_json);
        let trace = |host: &str, mode| {
            predict(
                &RuleLabInput {
                    target: host.into(),
                    port: Some(443),
                    network: "tcp".into(),
                    process_name: None,
                },
                mode,
            )
            .dns_server
        };
        assert_eq!(trace("app.corp.test", RoutingMode::Global).as_deref(), Some("corp-cgnat"));
        assert_eq!(trace("api.openai.com", RoutingMode::Direct).as_deref(), Some("local-dns"));
        assert_eq!(trace("api.openai.com", RoutingMode::Rule).as_deref(), Some("remote-dns"));

        // An override that adds a fakeip server must drop the runtime-injected stale fakeip guard.
        let fakeip_override = core_model::OverrideLayer {
            id: "fakeip".into(),
            name: "enable fakeip".into(),
            scope: core_model::OverrideScope::Profile,
            profile_id: Some("cgnat-split".into()),
            kind: core_model::OverrideKind::JsonPatch,
            content: json!({
                "dns": {
                    "servers+": [{"type":"fakeip","tag":"fakeip-dns","inet4_range":"198.18.0.0/15"}]
                }
            })
            .to_string(),
            enabled: true,
            order: 0,
            remote_url: None,
            updated_at: chrono::Utc::now(),
        };
        let with_fakeip = crate::compile_profile(
            "cgnat-split",
            &input.to_string(),
            SourceKind::SingBoxJson,
            &[fakeip_override],
            &settings,
            None,
            None,
        )
        .unwrap();
        assert!(
            !with_fakeip.compiled_json["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(crate::is_stale_fakeip_guard)
        );
    }
}
