pub mod clash_translator;
pub mod diff_and_guard;
pub mod js_sandbox;
pub mod override_engine;
pub mod rule_lab;
pub mod uri_parser;

use core_model::{
    AppSettings, CompilationOutput, FailureStage, OverrideKind, OverrideLayer, OverrideScope,
    ProvenanceOrigin, RouteError, RouteResult, SourceKind,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct RuntimeInjection {
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub clash_api_addr: String,
    pub clash_api_secret: String,
    pub cache_file_path: Option<String>,
    pub enable_tun: bool,
    pub tun_stack: String,
}

/// Automatically detects whether raw text is sing-box JSON, Clash YAML, or URI subscription.
pub fn detect_source_kind(raw: &str) -> SourceKind {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return SourceKind::SingBoxJson;
    }
    if trimmed.contains("proxies:") || trimmed.contains("proxy-groups:") || trimmed.contains("rules:")
    {
        return SourceKind::ClashYaml;
    }
    if trimmed.contains("vless://")
        || trimmed.contains("hy2://")
        || trimmed.contains("hysteria2://")
        || trimmed.contains("trojan://")
    {
        return SourceKind::UriList;
    }
    // Base64 URI list check
    if !trimmed.contains('\n') && trimmed.len() > 24 && !trimmed.contains(':') {
        return SourceKind::UriList;
    }
    SourceKind::ClashYaml
}

/// Compiles raw profile + global overrides + per-profile overrides + runtime security injections
/// into a deterministic `sing-box` JSON document with provenance and semantic diff.
pub fn compile_profile(
    profile_id: &str,
    raw_source: &str,
    source_kind: SourceKind,
    overrides: &[OverrideLayer],
    settings: &AppSettings,
    runtime: Option<&RuntimeInjection>,
    previous_compiled: Option<&Value>,
) -> RouteResult<CompilationOutput> {
    let mut warnings = Vec::new();

    let (mut doc, default_origin) = match source_kind {
        SourceKind::SingBoxJson => {
            let val: Value = serde_json::from_str(raw_source).map_err(|e| {
                RouteError::new(FailureStage::ParseSource, "Invalid sing-box JSON profile")
                    .with_detail(e.to_string())
            })?;
            (
                val,
                ProvenanceOrigin::RawProfile {
                    profile_id: profile_id.to_string(),
                },
            )
        }
        SourceKind::ClashYaml => {
            let (val, report) = clash_translator::translate_clash_yaml(raw_source)?;
            warnings.extend(report.warnings);
            (
                val,
                ProvenanceOrigin::TranslatedFromClash {
                    profile_id: profile_id.to_string(),
                },
            )
        }
        SourceKind::UriList => {
            let (val, w) = uri_parser::parse_uri_subscription(raw_source)?;
            warnings.extend(w);
            (
                val,
                ProvenanceOrigin::RawProfile {
                    profile_id: profile_id.to_string(),
                },
            )
        }
    };

    // Apply enabled overrides in deterministic order: Global first, then Profile-specific.
    let mut ordered: Vec<&OverrideLayer> = overrides.iter().filter(|o| o.enabled).collect();
    ordered.sort_by_key(|o| {
        let tier = match o.scope {
            OverrideScope::Global => 0,
            OverrideScope::Profile => 1,
        };
        (tier, o.order)
    });

    let mut injected_rules: Vec<(String, ProvenanceOrigin)> = Vec::new();

    for layer in ordered {
        match layer.scope {
            OverrideScope::Profile if layer.profile_id.as_deref() != Some(profile_id) => continue,
            _ => {}
        }

        let origin = match layer.scope {
            OverrideScope::Global => ProvenanceOrigin::GlobalOverride {
                layer_id: layer.id.clone(),
                name: layer.name.clone(),
            },
            OverrideScope::Profile => ProvenanceOrigin::ProfileOverride {
                layer_id: layer.id.clone(),
                name: layer.name.clone(),
            },
        };

        match layer.kind {
            OverrideKind::YamlPatch | OverrideKind::JsonPatch => {
                let patch = override_engine::parse_patch_text(&layer.content)?;
                record_override_rule_signatures(&patch, &origin, &mut injected_rules);
                override_engine::apply_layered_patch(&mut doc, &patch)?;
            }
            OverrideKind::JsScript => {
                doc = js_sandbox::run_js_override(&layer.content, &doc)?;
            }
        }
    }

    // Apply runtime safety & local inbound/API constraints
    if let Some(rt) = runtime {
        inject_runtime_settings(&mut doc, rt, &mut injected_rules);
    } else {
        // Still apply configured mixed_port safely when previewing
        inject_preview_ports(&mut doc, settings);
    }

    warnings.extend(diff_and_guard::run_schema_guards(&doc));

    let provenance = diff_and_guard::build_rule_provenance(&doc, &default_origin, &injected_rules);
    let diff_from_previous = diff_and_guard::compute_semantic_diff(previous_compiled, &doc);
    let compiled_pretty = serde_json::to_string_pretty(&doc).map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "Failed serializing compiled sing-box JSON",
        )
        .with_detail(e.to_string())
    })?;

    let mut hasher = Sha256::new();
    hasher.update(compiled_pretty.as_bytes());
    let sha256 = hex::encode(hasher.finalize());

    Ok(CompilationOutput {
        compiled_json: doc,
        compiled_pretty,
        sha256,
        provenance,
        diff_from_previous,
        warnings,
    })
}

fn record_override_rule_signatures(
    patch: &Value,
    origin: &ProvenanceOrigin,
    out: &mut Vec<(String, ProvenanceOrigin)>,
) {
    let Some(route) = patch.get("route").and_then(|v| v.as_object()) else {
        return;
    };
    for key in ["+rules", "rules+", "rules", "rules!"] {
        if let Some(arr) = route.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                out.push((item.to_string(), origin.clone()));
            }
        }
    }
}

fn inject_preview_ports(doc: &mut Value, settings: &AppSettings) {
    let listen = if settings.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    if let Some(inbounds) = doc.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
        if let Some(mixed) = inbounds
            .iter_mut()
            .find(|i| i.get("type").and_then(|v| v.as_str()) == Some("mixed"))
        {
            mixed["listen"] = Value::String(listen.to_string());
            mixed["listen_port"] = json!(settings.mixed_port);
        }
    }
}

fn inject_runtime_settings(
    doc: &mut Value,
    rt: &RuntimeInjection,
    injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
) {
    let listen = if rt.allow_lan { "0.0.0.0" } else { "127.0.0.1" };

    // Ensure mixed inbound exists and uses controlled loopback/port
    let inbounds = doc
        .as_object_mut()
        .unwrap()
        .entry("inbounds")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(arr) = inbounds.as_array_mut() {
        arr.retain(|i| {
            let t = i.get("type").and_then(|v| v.as_str());
            t != Some("tun")
        });
        if let Some(mixed) = arr
            .iter_mut()
            .find(|i| i.get("type").and_then(|v| v.as_str()) == Some("mixed"))
        {
            mixed["listen"] = Value::String(listen.to_string());
            mixed["listen_port"] = json!(rt.mixed_port);
        } else {
            arr.insert(
                0,
                json!({
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": listen,
                    "listen_port": rt.mixed_port
                }),
            );
        }

        if rt.enable_tun {
            arr.push(json!({
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30", "fd00::1/126"],
                "auto_route": true,
                "strict_route": false,
                "stack": rt.tun_stack
            }));
        }
    }

    // Secure clash_api injection (loopback + ephemeral port + random per-run secret)
    let exp = doc
        .as_object_mut()
        .unwrap()
        .entry("experimental")
        .or_insert_with(|| json!({}));
    if let Some(exp_obj) = exp.as_object_mut() {
        let clash_api = exp_obj
            .entry("clash_api")
            .or_insert_with(|| json!({}));
        if let Some(api_obj) = clash_api.as_object_mut() {
            api_obj.insert(
                "external_controller".to_string(),
                Value::String(rt.clash_api_addr.clone()),
            );
            api_obj.insert(
                "secret".to_string(),
                Value::String(rt.clash_api_secret.clone()),
            );
        }

        if let Some(ref cache_path) = rt.cache_file_path {
            exp_obj.insert(
                "cache_file".to_string(),
                json!({
                    "enabled": true,
                    "path": cache_path,
                    "store_rdrc": true
                }),
            );
        }
    }

    // Ensure sniff + hijack-dns exist at head if absent
    if let Some(rules) = doc
        .pointer_mut("/route/rules")
        .and_then(|v| v.as_array_mut())
    {
        let has_hijack = rules
            .iter()
            .any(|r| r.get("action").and_then(|v| v.as_str()) == Some("hijack-dns"));
        if !has_hijack {
            let hijack = json!({ "protocol": "dns", "action": "hijack-dns" });
            injected_rules.push((hijack.to_string(), ProvenanceOrigin::RuntimeInjected));
            rules.insert(0, hijack);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::RuleLabInput;

    const SAMPLE_CLASH_YAML: &str = r#"
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
dns:
  enable: true
  direct-nameserver:
    - 223.5.5.5
proxies:
  - name: SG-VLESS
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: example.com
    client-fingerprint: chrome
    flow: xtls-rprx-vision
    reality-opts:
      public-key: abcdef123456
      short-id: 01ab
  - name: US-HY2
    type: hysteria2
    server: 198.51.100.20
    port: 8443
    password: secret-pass
    up: 100
    down: 200
    sni: hy2.example.com
  - name: Local-Socks
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - SG-VLESS
      - US-HY2
      - Local-Socks
      - DIRECT
rules:
  - DOMAIN,claude.ai,Proxy
  - DOMAIN-SUFFIX,openai.com,Proxy
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT,no-resolve
  - DST-PORT,22,DIRECT
  - MATCH,Proxy
"#;

    #[test]
    fn compiles_clash_yaml_with_clash_party_overrides_and_provenance() {
        let global_override = OverrideLayer {
            id: "ov-global".into(),
            name: "Global Block Ads".into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::YamlPatch,
            enabled: true,
            order: 1,
            content: r#"
route:
  +rules:
    - domain_suffix: ["ads.example.com"]
      action: reject
  rules+:
    - domain: ["tail.example.com"]
      outbound: direct
"#
            .into(),
            updated_at: chrono::Utc::now(),
        };

        let profile_override = OverrideLayer {
            id: "ov-prof".into(),
            name: "Force Log Level".into(),
            scope: OverrideScope::Profile,
            profile_id: Some("p1".into()),
            kind: OverrideKind::YamlPatch,
            enabled: true,
            order: 1,
            content: r#"
log!:
  level: debug
  timestamp: false
"#
            .into(),
            updated_at: chrono::Utc::now(),
        };

        let out = compile_profile(
            "p1",
            SAMPLE_CLASH_YAML,
            SourceKind::ClashYaml,
            &[profile_override, global_override],
            &AppSettings::default(),
            None,
            None,
        )
        .expect("compile should succeed");

        assert_eq!(out.compiled_json["log"]["level"], "debug");
        assert_eq!(out.compiled_json["log"]["timestamp"], false);
        assert_eq!(out.compiled_json["route"]["rules"][0]["domain_suffix"][0], "ads.example.com");
        assert_eq!(
            out.compiled_json["route"]["rules"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()["domain"][0],
            "tail.example.com"
        );
        assert!(matches!(
            out.provenance[0].origin,
            ProvenanceOrigin::GlobalOverride { .. }
        ));

        let trace = rule_lab::simulate_rule_lab(
            &out.compiled_json,
            &out.provenance,
            &RuleLabInput {
                target: "sub.ads.example.com".into(),
                port: Some(443),
                network: "tcp".into(),
                process_name: None,
            },
        );
        assert_eq!(trace.final_outbound, "action:reject");
        assert!(matches!(
            trace.rule_origin,
            Some(ProvenanceOrigin::GlobalOverride { .. })
        ));
    }

    #[test]
    fn parses_uri_subscription_and_computes_semantic_diff() {
        let uris = "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=reality&sni=example.com&pbk=pub123#SG-Node\nhy2://pass@198.51.100.2:443?sni=hy.example.com#US-HY2";
        let out1 = compile_profile(
            "u1",
            uris,
            SourceKind::UriList,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap();

        let settings2 = AppSettings {
            mixed_port: 7891,
            ..Default::default()
        };
        let out2 = compile_profile(
            "u1",
            uris,
            SourceKind::UriList,
            &[],
            &settings2,
            None,
            Some(&out1.compiled_json),
        )
        .unwrap();

        assert!(out2
            .diff_from_previous
            .iter()
            .any(|d| d.path.contains("listen_port")));
    }

    #[test]
    fn executes_js_override_in_isolated_sandbox() {
        let js_layer = OverrideLayer {
            id: "js-1".into(),
            name: "Inject Custom Rule".into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::JsScript,
            enabled: true,
            order: 1,
            content: r#"
function main(config) {
  config.route.rules.unshift({ domain: ["js-test.example"], outbound: "direct" });
  return config;
}
"#
            .into(),
            updated_at: chrono::Utc::now(),
        };

        let out = compile_profile(
            "p1",
            SAMPLE_CLASH_YAML,
            SourceKind::ClashYaml,
            &[js_layer],
            &AppSettings::default(),
            None,
            None,
        )
        .expect("js override should compile");
        assert_eq!(out.compiled_json["route"]["rules"][0]["domain"][0], "js-test.example");
    }

    #[test]
    fn js_sandbox_blocks_filesystem_access() {
        let malicious = OverrideLayer {
            id: "js-bad".into(),
            name: "Read Passwd".into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::JsScript,
            enabled: true,
            order: 1,
            content: r#"
function main(config) {
  const fs = require("fs");
  config.leak = fs.readFileSync("/etc/passwd", "utf8");
  return config;
}
"#
            .into(),
            updated_at: chrono::Utc::now(),
        };

        let res = compile_profile(
            "p1",
            SAMPLE_CLASH_YAML,
            SourceKind::ClashYaml,
            &[malicious],
            &AppSettings::default(),
            None,
            None,
        );
        assert!(res.is_err());
    }

    #[test]
    fn js_sandbox_blocks_env_and_infinite_loops() {
        let env_probe = OverrideLayer {
            id: "js-env".into(),
            name: "Env Leak".into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::JsScript,
            enabled: true,
            order: 1,
            content: "function main(config) { config.env = process.env.HOME; return config; }".into(),
            updated_at: chrono::Utc::now(),
        };
        assert!(
            compile_profile(
                "p1",
                SAMPLE_CLASH_YAML,
                SourceKind::ClashYaml,
                &[env_probe],
                &AppSettings::default(),
                None,
                None,
            )
            .is_err()
        );

        let dos_loop = OverrideLayer {
            id: "js-loop".into(),
            name: "Infinite Loop".into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::JsScript,
            enabled: true,
            order: 1,
            content: "function main(config) { while (true) {} return config; }".into(),
            updated_at: chrono::Utc::now(),
        };
        let t0 = std::time::Instant::now();
        let res = compile_profile(
            "p1",
            SAMPLE_CLASH_YAML,
            SourceKind::ClashYaml,
            &[dos_loop],
            &AppSettings::default(),
            None,
            None,
        );
        assert!(res.is_err());
        assert!(t0.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    fn clash_translator_enforces_referential_integrity_on_messy_inputs() {
        let messy_yaml = r#"
dns:
  enable: true
  nameserver-policy:
    "+.internal.corp": 223.5.5.5
proxies:
  - name: DupNode
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: DupNode
    type: socks5
    server: 127.0.0.1
    port: 1081
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DupNode
      - NonExistentGhostNode
rules:
  - RULE-SET,unsupported-yaml-provider,Proxy
  - DOMAIN,valid.example,GhostGroup
  - MATCH,Proxy
"#;
        let out = compile_profile(
            "messy",
            messy_yaml,
            SourceKind::ClashYaml,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .expect("messy yaml should still compile safely");

        diff_and_guard::verify_referential_integrity(&out.compiled_json)
            .expect("Invariant I1 must hold even on messy Clash YAML");
        assert!(
            out.compiled_json["dns"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["domain_suffix"][0] == "internal.corp")
        );
    }
}
