mod chain;
pub use chain::{
    chain_consumers, chain_references, find_isolated_tag, isolated_tag, validate_isolated,
};
pub mod ads;
pub mod clash_translator;
pub mod diff_and_guard;
mod global_lan;
pub use global_lan::{is_global_lan_predicate, is_global_lan_rule, is_stale_fakeip_guard};
mod internal_dns;
mod lan_dns;
pub use lan_dns::LanDns;
mod managed_dns;
mod split_dns;
pub use internal_dns::{
    RuntimeProtectedDns, is_private_dns_name, is_protected_dns_name, protected_in_runtime,
    validate_internal_dns,
};
pub use managed_dns::validate_dns_settings;
pub mod ios;
pub mod ios_policy;
#[cfg(not(target_os = "ios"))]
pub mod js_sandbox;
pub mod override_engine;
pub mod rule_lab;
pub mod selection;
pub mod service_routing;
pub mod uri_parser;

use core_model::profile::{TUN_IPV4, TUN_IPV6};
use core_model::{
    AppRouteAction, AppSettings, CompilationOutput, DnsMode, FailureStage,
    OverrideKind, OverrideLayer, OverrideScope, ProvenanceOrigin, RouteError, RouteResult,
    RoutingMode, SniffSettings, SourceKind,
};
use ipnet::IpNet;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct RuntimeInjection {
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub clash_api_addr: String,
    pub clash_api_secret: String,
    pub cache_file_path: Option<String>,
    pub enable_tun: bool,
    pub lan_dns: Option<LanDns>,
    pub tun_stack: String,
    pub routing_mode: RoutingMode,
}

pub mod source;
pub use source::detect_source_kind;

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
    compile_for_target(
        profile_id,
        raw_source,
        source_kind,
        overrides,
        settings,
        CompileTarget::Desktop(runtime),
        previous_compiled,
    )
}

/// A standalone CLI export does not pass through desktop rule-seed staging.
/// Keep the local shield and any explicit sources without adding downloads.
pub fn compile_standalone(
    raw_source: &str,
    source_kind: SourceKind,
) -> RouteResult<CompilationOutput> {
    compile_for_target(
        "cli",
        raw_source,
        source_kind,
        &[],
        &AppSettings::default(),
        CompileTarget::Standalone,
        None,
    )
}

enum CompileTarget<'a> {
    Desktop(Option<&'a RuntimeInjection>),
    Standalone,
}

fn compile_for_target(
    profile_id: &str,
    raw_source: &str,
    source_kind: SourceKind,
    overrides: &[OverrideLayer],
    settings: &AppSettings,
    target: CompileTarget<'_>,
    previous_compiled: Option<&Value>,
) -> RouteResult<CompilationOutput> {
    let (runtime, supports_rule_seeds) = match target {
        CompileTarget::Desktop(rt) => (rt, rt.is_none_or(|injection| injection.lan_dns.is_some())),
        CompileTarget::Standalone => (None, false),
    };
    if source_kind != SourceKind::UriList {
        source::check_size(raw_source)?;
    }
    let raw_source = raw_source.trim_start_matches('\u{feff}');
    let mut warnings = Vec::new();

    let (mut doc, default_origin) = match source_kind {
        SourceKind::SingBoxJson => {
            let val: Value = serde_json::from_str(raw_source).map_err(|e| {
                RouteError::new(FailureStage::ParseSource, "Invalid sing-box JSON profile")
                    .with_detail(format!("Line {} column {}", e.line(), e.column()))
            })?;
            if !val.is_object() {
                return Err(RouteError::new(
                    FailureStage::ParseSource,
                    "sing-box JSON profile must be an object",
                ));
            }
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

    let mut injected_rules: Vec<(String, ProvenanceOrigin)> = Vec::new();

    // Native profiles may legally omit route or route.rules. Give injected rules
    // a home without silently repairing malformed user-supplied objects.
    if let Some(route) = doc
        .as_object_mut()
        .unwrap()
        .entry("route")
        .or_insert_with(|| json!({}))
        .as_object_mut()
    {
        route.entry("rules").or_insert_with(|| json!([]));
    }

    let mut scoped;
    let settings = if settings.profile_chains.contains_key(profile_id) {
        scoped = settings.clone();
        scoped.chain_proxies = settings.effective_in_place_chains(profile_id);
        &scoped
    } else {
        settings
    };

    // Apply structured settings (log level, DNS override/FakeIP/Hosts, Sniff exclusions)
    apply_structured_settings(&mut doc, settings, &mut injected_rules)?;

    // A reserved certificate marker authorises a direct TLS probe on activation.
    // It can only originate in the typed importers, never in JSON or a script.
    let protected = overrides
        .iter()
        .any(|o| o.enabled)
        .then(|| source::tls_policy(&doc, source_kind));
    // Apply enabled overrides in deterministic order: Global first, then Profile-specific.
    let mut ordered: Vec<&OverrideLayer> = overrides.iter().filter(|o| o.enabled).collect();
    ordered.sort_by_key(|o| {
        let tier = match o.scope {
            OverrideScope::Global => 0,
            OverrideScope::Profile => 1,
        };
        (tier, o.order)
    });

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
                #[cfg(target_os = "ios")]
                return Err(RouteError::new(
                    FailureStage::CompileOverride,
                    "JavaScript overrides are unavailable on iOS",
                ));
                #[cfg(not(target_os = "ios"))]
                {
                    doc = js_sandbox::run_js_override(&layer.content, &doc)?;
                }
            }
        }
    }

    // Desktop runtime discovery and initial_path both require sing-box 1.14.
    if settings.block_ads_telemetry && supports_rule_seeds {
        ads::install(&mut doc, &injected_rules);
    }

    // Check pinned Hysteria2 / AnyTLS TLS policy immediately after overrides,
    // before internal_dns::apply legitimately adds `domain_resolver` bootstrap pins.
    if protected.is_some_and(|policy| policy != source::tls_policy(&doc, source_kind)) {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "Overrides cannot change pinned Hysteria2 or AnyTLS security settings",
        ));
    }

    // If a user override enabled FakeIP after structured settings ran, drop
    // our runtime-injected stale-FakeIP reject rule so FakeIP traffic works.
    if doc["dns"]["servers"]
        .as_array()
        .is_some_and(|servers| servers.iter().any(|s| s["type"] == "fakeip"))
        && let Some(rules) = doc
            .pointer_mut("/route/rules")
            .and_then(Value::as_array_mut)
    {
        rules.retain(|r| {
            !(is_stale_fakeip_guard(r)
                && injected_rules
                    .iter()
                    .any(|(sig, orig)| *orig == ProvenanceOrigin::RuntimeInjected && sig == &r.to_string()))
        });
    }

    // Apply runtime safety & local inbound/API constraints
    if let Some(rt) = runtime {
        if doc.get("inbounds").is_some_and(|v| !v.is_array())
            || doc.get("experimental").is_some_and(|v| !v.is_object())
            || doc
                .pointer("/experimental/clash_api")
                .is_some_and(|v| !v.is_object())
            || !rt
                .clash_api_addr
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|addr| {
                    addr.ip().is_loopback() && addr.port() != 0 && addr.port() != rt.mixed_port
                })
            || rt.clash_api_secret.is_empty()
            || rt.mixed_port == 0
        {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "Invalid runtime inbound or Clash API settings",
            ));
        }
        inject_runtime_settings(&mut doc, rt, settings, &mut injected_rules);
        if let Some(resolver) = rt.lan_dns {
            let resolver = match (rt.enable_tun, resolver) {
                (true, LanDns::System) => LanDns::HostsOnly,
                _ => resolver,
            };
            lan_dns::install(
                &mut doc,
                resolver,
                settings.tailscale.enabled && settings.tailscale.bypass_cgnat,
            );
        }
    } else {
        // Still apply configured mixed_port safely when previewing
        inject_preview_ports(&mut doc, settings);
    }

    // Keep private domains ahead of public resolvers even after subscription overrides.
    internal_dns::apply(&mut doc, &settings.dns_override.internal, &mut injected_rules)?;

    // The kernel persists selector choices by tag. Profiles share the database
    // file, so scope both selections and the existing DNS cache namespace.
    if runtime.is_some()
        && let Some(cache) = doc.pointer_mut("/experimental/cache_file").and_then(Value::as_object_mut)
    {
        let dns = cache.get("cache_id").and_then(Value::as_str).unwrap_or_default();
        let id = hex::encode(Sha256::digest(format!("{profile_id}\0{dns}")));
        cache.insert("cache_id".into(), json!(id));
    }

    // A missing node, a cycle or a later override can invalidate a configured chain.
    // Check the final graph rather than reporting the user's intent as applied.
    if (source_kind != SourceKind::UriList
        || !overrides.is_empty()
        || !settings.chain_proxies.is_empty())
        && let Some(outbounds) = doc["outbounds"].as_array()
    {
        source::validate_graph(outbounds)?;
    }
    if source_kind == SourceKind::SingBoxJson
        && doc["outbounds"]
            .as_array()
            .is_some_and(|obs| obs.iter().any(|ob| source::pending_pin(ob).is_some()))
    {
        return Err(source::invalid(
            "Reserved certificate marker in native configuration",
        ));
    }
    // Apply locally verified trusted leaf SHA-256 pins for self-hosted Hysteria2 nodes
    // strictly after untrusted JSON and override guards have passed (fail-closed).
    apply_local_trusted_cert_pins(&mut doc, profile_id, settings)?;
    let mut isolated_chain_tags = std::collections::BTreeMap::new();
    let mut isolated_tags = std::collections::HashSet::new();
    if let Some(local) = settings.profile_chains.get(profile_id)
        && local.values().any(|e| e.rule.as_ref().is_some_and(|r| r.enabled))
    {
        let created = chain::apply_isolated(&mut doc, local)?;
        isolated_tags.extend(created.values().cloned());
        isolated_chain_tags = created;
        let has_in_place = local
            .values()
            .any(|e| !e.isolated && e.rule.as_ref().is_some_and(|r| r.enabled));
        if has_in_place {
            let refs = chain::chain_references(&doc);
            let parents = chain::outbound_parents(&doc);
            for (landing, entry) in local {
                if entry.isolated {
                    continue;
                }
                if let Some(rule) = entry.rule.as_ref().filter(|r| r.enabled) {
                    let consumers =
                        chain::chain_consumers_indexed(&doc, landing, &entry.group, &parents, &refs);
                    if rule.landing_tag != *landing
                        || !consumers.is_empty()
                        || !chain::applied(&doc, landing, &rule.transit_tag)
                    {
                        return Err(source::invalid(format!(
                            "链路无法限定到 {}，请核对成员、覆写或共享引用 {}",
                            entry.group,
                            consumers.join("、")
                        )));
                    }
                }
            }
        }
    }
    chain::check_result(&doc, &settings.chain_proxies, &mut warnings);
    if doc.get("outbounds").is_some() && diff_and_guard::verify_referential_integrity(&doc).is_err()
    {
        return Err(source::invalid(
            "Unresolved outbound, DNS or rule reference",
        ));
    }
    // Validate source references before creating any internal tags.
    let generated_global = selection::install(&mut doc, &mut injected_rules, &isolated_tags)?;
    warnings.extend(diff_and_guard::schema_warnings(&doc));

    let provenance = diff_and_guard::build_rule_provenance(&doc, &default_origin, &injected_rules);
    let diff_from_previous = diff_and_guard::compute_semantic_diff(previous_compiled, &doc);
    let est_bytes = doc["outbounds"]
        .as_array()
        .map_or(4096, |a| a.len().saturating_mul(256).saturating_add(4096));
    let mut pretty_buf = Vec::with_capacity(est_bytes.min(32 * 1024 * 1024));
    serde_json::to_writer_pretty(&mut pretty_buf, &doc).map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "Failed serializing compiled sing-box JSON",
        )
        .with_detail(e.to_string())
    })?;
    let mut hasher = Sha256::new();
    hasher.update(&pretty_buf);
    let sha256 = hex::encode(hasher.finalize());
    let compiled_pretty = String::from_utf8(pretty_buf).map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "Failed serializing compiled sing-box JSON",
        )
        .with_detail(e.to_string())
    })?;

    Ok(CompilationOutput {
        generated_global,
        isolated_chain_tags,
        compiled_json: doc,
        compiled_pretty,
        sha256,
        provenance,
        diff_from_previous,
        warnings,
    })
}

fn apply_local_trusted_cert_pins(
    doc: &mut Value,
    profile_id: &str,
    settings: &AppSettings,
) -> RouteResult<()> {
    let Some(pins) = settings.local_trusted_cert_pins.get(profile_id) else {
        return Ok(());
    };
    if pins.is_empty() {
        return Ok(());
    }
    // Fail closed if any stored Hysteria2 pin is malformed.
    for pin in pins {
        if pin.protocol == core_model::SelfHostedProtocol::Hysteria2
            && source::certificate_pin(&pin.leaf_sha256, false, pin.pin_only).is_err()
        {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "本地已绑定的可信证书指纹格式无效，已拒绝编译。",
            ));
        }
    }
    let Some(outbounds) = doc.get_mut("outbounds").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for ob in outbounds {
        let Some(ty) = ob.get("type").and_then(Value::as_str) else {
            continue;
        };
        // Never apply TLS or certificate pins to Shadowsocks or any non-Hysteria2 protocol.
        if ty != "hysteria2" {
            continue;
        }
        let Some(server) = ob.get("server").and_then(Value::as_str) else {
            continue;
        };
        let Some(port) = ob
            .get("server_port")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&p| p > 0)
        else {
            continue;
        };
        let Some(pin) = pins.iter().find(|p| p.matches_outbound(ty, server, port)) else {
            continue;
        };
        let tag = ob
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("hysteria2")
            .to_string();
        if ob.get("detour").is_some() {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                format!(
                    "节点「{tag}」已绑定本地可信证书指纹，但包含不兼容的 detour 代理链，已拒绝编译。"
                ),
            ));
        }
        if ob["tls"]["enabled"] == false
            || ob["tls"]["disable_sni"] == true
            || [
                "certificate_path",
                "certificate_public_key_sha256",
                "utls",
                "reality",
            ]
            .iter()
            .any(|k| ob["tls"].get(*k).is_some())
        {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                format!(
                    "节点「{tag}」已绑定本地可信证书指纹，但 TLS 配置存在不兼容参数，已拒绝编译。"
                ),
            ));
        }
        let mut effective_pin_only = pin.pin_only;
        if let Some(existing_pin) = source::pending_pin(ob) {
            let (existing_mode, existing_hex) = existing_pin.split_once(':').ok_or_else(|| {
                RouteError::new(
                    FailureStage::SchemaGuard,
                    format!("节点「{tag}」包含无效的订阅证书指纹，已拒绝编译。"),
                )
            })?;
            let normalized_local = core_model::normalize_sha256_hex(&pin.leaf_sha256)?;
            if !existing_hex.eq_ignore_ascii_case(&normalized_local) {
                return Err(RouteError::new(
                    FailureStage::SchemaGuard,
                    format!(
                        "节点「{tag}」的订阅证书指纹与本地已绑定可信指纹冲突，已拒绝自动替换，请核对后手动处理。"
                    ),
                ));
            }
            if !existing_mode.ends_with("-spki") {
                effective_pin_only = false;
            }
        } else if ob["tls"]
            .get("certificate")
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
        {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                format!(
                    "节点「{tag}」已绑定本地可信证书指纹，但配置中存在冲突的自定义证书字段，已拒绝编译。"
                ),
            ));
        }
        let marker = source::certificate_pin(&pin.leaf_sha256, false, effective_pin_only)
            .map_err(|_| {
                RouteError::new(
                    FailureStage::SchemaGuard,
                    format!("节点「{tag}」的本地可信证书指纹格式无效，已拒绝编译。"),
                )
            })?;
        let tls = ob
            .as_object_mut()
            .and_then(|map| {
                map.entry("tls".to_string())
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
            })
            .ok_or_else(|| {
                RouteError::new(
                    FailureStage::SchemaGuard,
                    format!("节点「{tag}」的 TLS 配置对象无效，已拒绝编译。"),
                )
            })?;
        tls.insert("enabled".to_string(), Value::Bool(true));
        tls.remove("insecure");
        tls.remove("certificate_public_key_sha256");
        tls.insert("certificate".to_string(), Value::String(marker));
    }
    Ok(())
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

fn apply_structured_settings(
    doc: &mut Value,
    settings: &AppSettings,
    injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
) -> RouteResult<()> {
    // 1. Log level
    let lvl = settings.log_level.trim();
    if matches!(lvl, "trace" | "debug" | "info" | "warn" | "error" | "fatal")
        && let Some(log_obj) = doc.get_mut("log").and_then(|v| v.as_object_mut())
        && (log_obj.get("level").and_then(|v| v.as_str()) == Some("info") || lvl != "info")
    {
        log_obj.insert("level".to_string(), Value::String(lvl.to_string()));
    }

    // 2. DNS Override (FakeIP / RealIP, tiered DoH/UDP servers, custom Hosts) + high-capacity DNS cache
    if settings.dns_override.enabled {
        apply_dns_override(doc, settings)?;
    } else if let Some(dns_obj) = doc.get_mut("dns").and_then(|v| v.as_object_mut()) {
        dns_obj.insert(
            "strategy".to_string(),
            Value::String(if settings.enable_ipv6 {
                "prefer_ipv4".to_string()
            } else {
                "ipv4_only".to_string()
            }),
        );
    }
    if let Some(dns_obj) = doc.get_mut("dns").and_then(|v| v.as_object_mut()) {
        dns_obj
            .entry("cache_capacity".to_string())
            .or_insert_with(|| json!(4096));
        dns_obj
            .entry("reverse_mapping".to_string())
            .or_insert_with(|| Value::Bool(true));
    }

    // 3. Sniff control & Apple Push / Telegram exclusions
    apply_sniff_settings(doc, &settings.sniff, injected_rules);

    // 4. Visual Chain-Proxy Landing Rules (`landing_tag.detour = transit_tag`) & TCP Fast Open
    apply_chain_proxies_and_transport(doc, settings);

    // 5. Inject real `clash_mode` rules (route + DNS) so Rule / Global / Direct all genuinely work in sing-box
    ensure_clash_mode_rules(doc, injected_rules);

    // 6. Per-process outbound firewall & routing rules (`process_name` -> Proxy / Direct / Block)
    apply_app_route_rules(doc, settings, injected_rules);

    // 7. Tier-0 Core AI Stability Guard (Anthropic / OpenAI / Google Gemini / Google Antigravity)
    apply_ai_core_stability(doc, settings, injected_rules);

    // 8. Priority Tailscale Coexistence (CGNAT 100.64.0.0/10 direct bypass + MagicDNS 100.100.100.100 routing)
    apply_tailscale_coexistence(doc, settings, injected_rules);

    // Insert opt-in rejects last, directly after DNS and sniffing. Inserting
    // them earlier hides the LAN exception from the mode-placement pass.
    if settings.block_quic {
        apply_block_quic(doc, injected_rules);
    }
    if settings.block_ads_telemetry {
        apply_ads_telemetry_shield(doc, injected_rules);
    }
    global_lan::install(
        doc,
        settings.tailscale.enabled && settings.tailscale.bypass_cgnat,
        injected_rules,
    );
    Ok(())
}

pub mod exit_protection;
pub use exit_protection::CORE_AI_DOMAINS;

// All injected routing policies must agree on where the mode switches live.
// Otherwise a private-address exception can make a later pass insert its
// own rule *before* both switches.
fn is_route_preamble(rule: &Value) -> bool {
    matches!(
        rule.get("action").and_then(Value::as_str),
        Some("sniff" | "hijack-dns")
    ) || rule.get("protocol").and_then(Value::as_str) == Some("dns")
}

fn precedes_mode(rule: &Value) -> bool {
    is_route_preamble(rule) || rule.get("ip_is_private").and_then(Value::as_bool) == Some(true)
}

fn has_ai_label(name: &str) -> bool {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|s| s.eq_ignore_ascii_case("ai") || s.eq_ignore_ascii_case("openai"))
}

#[test]
fn ai_preference_uses_tokens_instead_of_substrings() {
    for s in ["Taiwan", "Main", "Mail", "Spain", "Daily"] {
        assert!(!has_ai_label(s));
    }
    for s in ["AI", "AI-Exit", "🤖 OpenAI", "ai_节点"] {
        assert!(has_ai_label(s));
    }
    let mut doc = json!({"outbounds":[{"tag":"Main","type":"selector"},{"tag":"AI-Exit","type":"selector"}],"route":{"rules":[]}});
    let cfg = AppSettings {
        ai_core_stability: true,
        ..Default::default()
    };
    apply_ai_core_stability(&mut doc, &cfg, &mut vec![]);
    assert_eq!(doc["route"]["rules"][0]["outbound"], "AI-Exit");
}

fn apply_ai_core_stability(
    doc: &mut Value,
    settings: &AppSettings,
    injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
) {
    if !settings.ai_core_stability {
        return;
    }

    // Prefer an explicit AI selector group (e.g. `AI-Exit`, `AI`) when present, else primary proxy group
    let ai_target_tag = doc
        .get("outbounds")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|o| {
                    matches!(
                        o.get("type").and_then(|t| t.as_str()),
                        Some("selector" | "urltest")
                    ) && o
                        .get("tag")
                        .and_then(|t| t.as_str())
                        .is_some_and(has_ai_label)
                })
                .or_else(|| {
                    arr.iter().find(|o| {
                        matches!(
                            o.get("type").and_then(|t| t.as_str()),
                            Some("selector" | "urltest")
                        )
                    })
                })
                .and_then(|o| o.get("tag").and_then(|t| t.as_str()))
                .map(|s| s.to_string())
        });

    // 1. Pin all 4 core AI ecosystems to the AI/Proxy outbound group (after clash_mode:direct & per-app rules)
    if let Some(target_tag) = ai_target_tag
        && let Some(rules) = doc
            .pointer_mut("/route/rules")
            .and_then(|v| v.as_array_mut())
    {
        let already = rules.iter().any(|r| {
            r.get("domain_suffix")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.iter().any(|d| d.as_str() == Some("antigravity.google")))
        });
        if !already {
            let insert_idx = rules
                .iter()
                .take_while(|r| {
                    precedes_mode(r)
                        || r.get("protocol").and_then(Value::as_str) == Some("quic")
                        || r.get("clash_mode").is_some()
                        || r.get("process_name").is_some()
                })
                .count();
            let ai_rule = json!({
                "domain_suffix": CORE_AI_DOMAINS,
                "action": "route",
                "outbound": target_tag
            });
            injected_rules.push((ai_rule.to_string(), ProvenanceOrigin::RuntimeInjected));
            rules.insert(insert_idx, ai_rule);
        }
    }

    // 2. Pin all 4 core AI ecosystems' DNS resolution to `remote-dns` (never leak to China ISP DNS)
    if let Some(dns_obj) = doc.get_mut("dns").and_then(|v| v.as_object_mut()) {
        let has_remote_dns = dns_obj
            .get("servers")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| {
                arr.iter()
                    .any(|s| s.get("tag").and_then(|t| t.as_str()) == Some("remote-dns"))
            });
        if has_remote_dns {
            let dns_rules = dns_obj
                .entry("rules".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(arr) = dns_rules.as_array_mut()
                && !arr.iter().any(|r| {
                    r.get("domain_suffix")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.iter().any(|d| d.as_str() == Some("antigravity.google")))
                })
            {
                let mut idx = 0usize;
                while idx < arr.len() {
                    let r = &arr[idx];
                    let srv = r.get("server").and_then(|v| v.as_str());
                    if matches!(srv, Some("hosts-dns" | "tailscale-magic-dns"))
                        || r.get("clash_mode").is_some()
                        || r.pointer("/rules/0/clash_mode").is_some()
                    {
                        idx += 1;
                    } else {
                        break;
                    }
                }
                arr.insert(
                    idx,
                    json!({
                        "domain_suffix": CORE_AI_DOMAINS,
                        "server": "remote-dns"
                    }),
                );
            }
        }
    }
}

fn apply_app_route_rules(
    doc: &mut Value,
    settings: &AppSettings,
    injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
) {
    let enabled_rules: Vec<_> = settings
        .app_route_rules
        .iter()
        .filter(|r| r.enabled && !r.process_name.trim().is_empty())
        .collect();
    if enabled_rules.is_empty() {
        return;
    }

    let primary_proxy = global_proxy(doc);
    let direct_tag = doc
        .get("outbounds")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|o| o["tag"] == "direct")
                .or_else(|| arr.iter().find(|o| o["type"] == "direct" && o["detour"].is_null()))
                .and_then(|o| o["tag"].as_str())
        })
        .unwrap_or("direct")
        .to_string();

    let Some(rules) = doc
        .pointer_mut("/route/rules")
        .and_then(|v| v.as_array_mut())
    else {
        return;
    };

    // Explicit process blocks still apply to LAN and direct traffic. Routing
    // preferences apply in Rule and Global mode, after the Direct switch.
    let block_idx = rules.iter().take_while(|r| is_route_preamble(r)).count();
    let mut route_idx = rules
        .iter()
        .take_while(|r| {
            precedes_mode(r) || r.get("clash_mode").and_then(Value::as_str) == Some("direct")
        })
        .count();

    for rule in enabled_rules.into_iter().rev() {
        let pname = rule.process_name.trim().to_string();
        let val = match rule.action {
            AppRouteAction::Block => json!({
                "process_name": [pname],
                "action": "reject"
            }),
            AppRouteAction::Direct => json!({
                "process_name": [pname],
                "action": "route",
                "outbound": direct_tag
            }),
            AppRouteAction::Proxy => {
                let Some(ref proxy_tag) = primary_proxy else {
                    continue;
                };
                json!({
                    "process_name": [pname],
                    "action": "route",
                    "outbound": proxy_tag
                })
            }
        };
        injected_rules.push((val.to_string(), ProvenanceOrigin::RuntimeInjected));
        if matches!(rule.action, AppRouteAction::Block) {
            rules.insert(block_idx, val);
            route_idx += 1;
        } else {
            rules.insert(route_idx, val);
        }
    }
}

fn apply_tailscale_coexistence(
    doc: &mut Value,
    settings: &AppSettings,
    injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
) {
    if !settings.tailscale.enabled {
        return;
    }

    // 1. Bypass Tailscale CGNAT (100.64.0.0/10 & fd7a:115c:a1e0::/48) BEFORE clash_mode:global
    let direct_tag = doc
        .get("outbounds")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|o| o["tag"] == "direct")
                .or_else(|| arr.iter().find(|o| o["type"] == "direct" && o["detour"].is_null()))
                .and_then(|o| o["tag"].as_str())
        })
        .map(str::to_owned);
    if settings.tailscale.bypass_cgnat
        && let Some(direct_tag) = direct_tag
        && let Some(rules) = doc
            .pointer_mut("/route/rules")
            .and_then(|v| v.as_array_mut())
    {
        let already = rules.iter().any(|r| {
            r.get("ip_cidr")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some("100.64.0.0/10")))
        });
        if !already {
            let insert_idx = rules
                .iter()
                .take_while(|r| {
                    is_route_preamble(r)
                        || (r.get("process_name").is_some()
                            && r.get("action").and_then(Value::as_str) == Some("reject"))
                })
                .count();
            let ts_rule = json!({
                "ip_cidr": ["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
                "action": "route",
                "outbound": direct_tag
            });
            injected_rules.push((ts_rule.to_string(), ProvenanceOrigin::RuntimeInjected));
            rules.insert(insert_idx, ts_rule);
        }
    }

    // Adding a second DNS transport removes sing-box's implicit bootstrap
    // resolver. Keep the original choice, never route bootstrap to MagicDNS.
    if settings.tailscale.route_magic_dns
        && let Some([original]) = doc.pointer("/dns/servers").and_then(Value::as_array).map(Vec::as_slice)
        && original["type"] != "fakeip"
        && let Some(tag) = original["tag"].as_str().filter(|t| !t.is_empty() && *t != "tailscale-magic-dns")
        && doc["route"].is_object()
        && doc["route"]["default_domain_resolver"].is_null()
    {
        doc["route"]["default_domain_resolver"] = json!(tag);
    }

    // 2. Route *.ts.net (and optional MagicDNS suffix) to Tailscale MagicDNS (100.100.100.100)
    if settings.tailscale.route_magic_dns
        && let Some(dns_obj) = doc.get_mut("dns").and_then(|v| v.as_object_mut())
    {
        let has_servers = dns_obj
            .get("servers")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());
        if has_servers {
            if let Some(servers) = dns_obj.get_mut("servers").and_then(|v| v.as_array_mut())
                && !servers
                    .iter()
                    .any(|s| s.get("tag").and_then(|v| v.as_str()) == Some("tailscale-magic-dns"))
            {
                servers.push(json!({
                    "tag": "tailscale-magic-dns",
                    "type": "udp",
                    "server": "100.100.100.100",
                    "server_port": 53
                }));
            }

            let mut suffixes = vec!["ts.net".to_string()];
            if let Some(ref custom) = settings.tailscale.magic_dns_suffix {
                let clean = custom.trim().trim_matches('.').to_string();
                if !clean.is_empty() && !suffixes.contains(&clean) {
                    suffixes.push(clean);
                }
            }

            let dns_rules = dns_obj
                .entry("rules".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(arr) = dns_rules.as_array_mut()
                && !arr.iter().any(|r| {
                    r.get("server").and_then(|v| v.as_str()) == Some("tailscale-magic-dns")
                })
            {
                let mut idx = 0usize;
                while idx < arr.len()
                    && arr[idx].get("server").and_then(|v| v.as_str()) == Some("hosts-dns")
                {
                    idx += 1;
                }
                arr.insert(
                    idx,
                    json!({
                        "domain_suffix": suffixes,
                        "server": "tailscale-magic-dns"
                    }),
                );
            }
        }
    }
}

fn apply_ads_telemetry_shield(
    doc: &mut Value,
    injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
) {
    let Some(rules) = doc
        .pointer_mut("/route/rules")
        .and_then(|v| v.as_array_mut())
    else {
        return;
    };
    let tracker_domains = [
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "app-measurement.com",
        "metrics.icloud.com",
        "log-ingestion.tiktokv.com",
        "ads.linkedin.com",
        "analytics.twitter.com",
        "adnxs.com",
        "criteo.com",
        "outbrain.com",
        "taboola.com",
        "scorecardresearch.com",
        "mixpanel.com",
        "amplitude.com",
        "hotjar.com",
    ];
    let already = rules.iter().any(|r| {
        r.get("action").and_then(|v| v.as_str()) == Some("reject")
            && r.get("domain_suffix")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.iter().any(|d| d.as_str() == Some("doubleclick.net")))
    });
    if already {
        return;
    }
    let insert_idx = rules.iter().take_while(|r| is_route_preamble(r)).count();
    let shield_rule = json!({
        "domain_suffix": tracker_domains,
        "action": "reject"
    });
    injected_rules.push((shield_rule.to_string(), ProvenanceOrigin::RuntimeInjected));
    rules.insert(insert_idx, shield_rule);
}

fn apply_block_quic(doc: &mut Value, injected_rules: &mut Vec<(String, ProvenanceOrigin)>) {
    let Some(rules) = doc
        .pointer_mut("/route/rules")
        .and_then(|v| v.as_array_mut())
    else {
        return;
    };
    let already = rules.iter().any(|r| {
        r.get("protocol").and_then(|v| v.as_str()) == Some("quic")
            && r.get("action").and_then(|v| v.as_str()) == Some("reject")
    });
    if already {
        return;
    }
    let insert_idx = rules.iter().take_while(|r| is_route_preamble(r)).count();
    let quic_rule = json!({ "protocol": "quic", "action": "reject" });
    injected_rules.push((quic_rule.to_string(), ProvenanceOrigin::RuntimeInjected));
    rules.insert(insert_idx, quic_rule);
}

fn apply_chain_proxies_and_transport(doc: &mut Value, settings: &AppSettings) {
    let Some(outbounds) = doc.get_mut("outbounds").and_then(|v| v.as_array_mut()) else {
        return;
    };

    if settings.chain_proxies.iter().any(|rule| rule.enabled) {
        chain::apply(outbounds, &settings.chain_proxies);
    }

    for ob in outbounds {
        service_routing::apply_safe_transport_options(ob, settings);
    }
}

fn global_proxy(doc: &Value) -> Option<String> {
    global_target(
        doc.get("outbounds")?.as_array()?,
        doc.pointer("/route/final").and_then(Value::as_str),
    )
}

fn is_proxy(o: &Value) -> bool {
    o["tag"].as_str().is_some_and(|tag| tag != "direct")
        && !matches!(o["type"].as_str(), Some("direct" | "block" | "dns"))
}

/// Remote DNS shares the rule-mode exit. A GLOBAL selector is rarely curated
/// and often defaults to DIRECT, so it is only a fallback here.
fn dns_proxy(doc: &Value) -> Option<String> {
    dns_target(
        doc.get("outbounds")?.as_array()?,
        doc.pointer("/route/final").and_then(Value::as_str),
    )
}

fn dns_target(outbounds: &[Value], final_tag: Option<&str>) -> Option<String> {
    outbounds
        .iter()
        .find(|o| is_proxy(o) && final_tag.is_some() && o["tag"].as_str() == final_tag)
        .and_then(|o| o["tag"].as_str())
        .map(str::to_owned)
        .or_else(|| global_target(outbounds, final_tag))
}

fn global_target(outbounds: &[Value], final_tag: Option<&str>) -> Option<String> {
    let candidates = || outbounds.iter().filter(|o| is_proxy(o));
    candidates()
        .find(|o| o["tag"] == "GLOBAL")
        .or_else(|| {
            candidates().find(|o| matches!(o["type"].as_str(), Some("selector" | "urltest")))
        })
        .or_else(|| candidates().find(|o| o["tag"].as_str() == final_tag))
        .or_else(|| candidates().next())
        .and_then(|o| o["tag"].as_str())
        .map(str::to_owned)
}

fn ensure_clash_mode_rules(doc: &mut Value, injected_rules: &mut Vec<(String, ProvenanceOrigin)>) {
    let global_target = global_proxy(doc);
    let direct_target = doc
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .and_then(|outbounds| {
            if let Some(tag) = outbounds
                .iter()
                .find(|o| o["tag"] == "direct")
                .or_else(|| outbounds.iter().find(|o| o["type"] == "direct"))
                .and_then(|o| o["tag"].as_str())
            {
                return Some(tag.to_owned());
            }
            // Append only: sing-box can use the first outbound as an implicit final.
            global_target.as_ref()?;
            outbounds.push(json!({"type":"direct","tag":"direct"}));
            Some("direct".to_owned())
        });
    if let Some(rules) = doc
        .pointer_mut("/route/rules")
        .and_then(Value::as_array_mut)
    {
        let at = rules.iter().take_while(|r| precedes_mode(r)).count();
        for (mode, target) in [("global", global_target), ("direct", direct_target)] {
            if let Some(target) = target
                && !rules.iter().any(|r| r["clash_mode"] == mode)
            {
                let rule = json!({"clash_mode":mode,"outbound":target});
                injected_rules.push((rule.to_string(), ProvenanceOrigin::RuntimeInjected));
                rules.insert(at, rule);
            }
        }
    }

    // Preserve each native mode independently, including profiles with only one override.
    let (local_dns_tag, remote_dns_tag) = {
        let servers = doc.pointer("/dns/servers").and_then(|v| v.as_array());
        let has_tag = |t: &str| {
            servers.is_some_and(|arr| {
                arr.iter()
                    .any(|s| s.get("tag").and_then(|v| v.as_str()) == Some(t))
            })
        };
        (
            has_tag("local-dns").then_some("local-dns".to_string()),
            has_tag("remote-dns").then_some("remote-dns".to_string()),
        )
    };
    let global_dns = remote_dns_tag.and_then(|tag| split_dns::fallback(&doc["dns"], &tag));
    if let Some(dns_obj) = doc.get_mut("dns").and_then(|v| v.as_object_mut()) {
        let dns_rules = dns_obj
            .entry("rules".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = dns_rules.as_array_mut() {
            // Keep custom hosts-dns ahead of clash_mode overrides
            let mut idx = 0usize;
            while idx < arr.len()
                && arr[idx].get("server").and_then(|v| v.as_str()) == Some("hosts-dns")
            {
                idx += 1;
            }
            if let Some(remote) = global_dns {
                arr.insert(idx, remote);
            }
            if let Some(local) = local_dns_tag
                && !arr.iter().any(|r| r["clash_mode"] == "direct")
            {
                arr.insert(idx, json!({ "clash_mode": "direct", "server": local }));
            }
        }
    }
}

fn apply_sniff_settings(
    doc: &mut Value,
    sniff: &SniffSettings,
    injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
) {
    let Some(rules) = doc
        .pointer_mut("/route/rules")
        .and_then(|v| v.as_array_mut())
    else {
        return;
    };

    rules.retain(|r| {
        r.get("action").and_then(|v| v.as_str()) != Some("sniff")
            || (sniff.enabled && r.as_object().is_some_and(|m| m.len() > 2))
    });

    if !sniff.enabled {
        return;
    }

    let clean_domains: Vec<String> = sniff
        .exclude_domains
        .iter()
        .map(|s| {
            s.trim()
                .trim_start_matches("+.")
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect();
    let clean_cidrs: Vec<String> = sniff
        .exclude_cidrs
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut sub_rules: Vec<Value> = Vec::new();
    if !clean_domains.is_empty() {
        sub_rules.push(json!({
            "domain_suffix": clean_domains,
            "invert": true
        }));
    }
    if !clean_cidrs.is_empty() {
        sub_rules.push(json!({
            "ip_cidr": clean_cidrs,
            "invert": true
        }));
    }

    let mut sniff_rule = Map::new();
    if sub_rules.len() == 1 {
        if let Some(obj) = sub_rules
            .into_iter()
            .next()
            .and_then(|v| v.as_object().cloned())
        {
            for (k, v) in obj {
                sniff_rule.insert(k, v);
            }
        }
    } else if sub_rules.len() > 1 {
        sniff_rule.insert("type".to_string(), Value::String("logical".to_string()));
        sniff_rule.insert("mode".to_string(), Value::String("and".to_string()));
        sniff_rule.insert("rules".to_string(), Value::Array(sub_rules));
    }

    sniff_rule.insert("action".to_string(), Value::String("sniff".to_string()));
    if !sniff.override_destination {
        sniff_rule.insert("sniffer".to_string(), json!(["http", "tls"]));
    }

    let val = Value::Object(sniff_rule);
    injected_rules.push((val.to_string(), ProvenanceOrigin::RuntimeInjected));
    rules.insert(0, val);
}

fn apply_dns_override(doc: &mut Value, settings: &AppSettings) -> RouteResult<()> {
    let dns_cfg = &settings.dns_override;
    let enable_ipv6 = settings.enable_ipv6;
    let default_proxy_tag = dns_proxy(doc);
    let (mut servers, predefined) = managed_dns::servers(settings, default_proxy_tag.as_deref())?;
    let mut rules: Vec<Value> = Vec::new();
    if !predefined.is_empty() {
        let host_domains: Vec<_> = predefined.keys().cloned().collect();
        servers.push(json!({
            "tag": "hosts-dns",
            "type": "hosts",
            "predefined": Value::Object(predefined)
        }));
        rules.push(json!({
            "domain": host_domains,
            "server": "hosts-dns"
        }));
    }

    let has_geosite_cn = doc
        .pointer("/route/rule_set")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|rs| rs.get("tag").and_then(|v| v.as_str()) == Some("geosite-cn"))
        });

    if has_geosite_cn {
        rules.push(json!({
            "rule_set": ["geosite-cn"],
            "server": "local-dns"
        }));
    }

    if dns_cfg.mode == DnsMode::FakeIp {
        let mut fakeip_srv = json!({
            "tag": "fakeip-dns",
            "type": "fakeip",
            "inet4_range": if dns_cfg.fakeip_inet4_range.trim().is_empty() {
                "198.18.0.0/15"
            } else {
                dns_cfg.fakeip_inet4_range.trim()
            }
        });
        if enable_ipv6 && !dns_cfg.fakeip_inet6_range.trim().is_empty() {
            fakeip_srv["inet6_range"] =
                Value::String(dns_cfg.fakeip_inet6_range.trim().to_string());
        }
        servers.push(fakeip_srv);

        let mut local_exact = Vec::new();
        let mut local_suffix = Vec::new();
        let mut remote_exact = Vec::new();
        let mut remote_suffix = Vec::new();

        for raw in &dns_cfg.fakeip_exclude_domains {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let is_suffix =
                trimmed.starts_with("+.") || trimmed.starts_with("*.") || trimmed.starts_with('.');
            let clean = trimmed
                .trim_start_matches("+.")
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_string();
            if clean.is_empty() {
                continue;
            }
            let is_local = clean == "localhost"
                || clean == "local"
                || clean == "lan"
                || clean == "ts.net"
                || clean.ends_with(".local")
                || clean.ends_with(".lan")
                || clean.ends_with(".ts.net");
            match (is_local, is_suffix) {
                (true, true) => local_suffix.push(Value::String(clean)),
                (true, false) => local_exact.push(Value::String(clean)),
                (false, true) => remote_suffix.push(Value::String(clean)),
                (false, false) => remote_exact.push(Value::String(clean)),
            }
        }

        if !local_exact.is_empty() || !local_suffix.is_empty() {
            let mut r = Map::new();
            if !local_exact.is_empty() {
                r.insert("domain".to_string(), Value::Array(local_exact));
            }
            if !local_suffix.is_empty() {
                r.insert("domain_suffix".to_string(), Value::Array(local_suffix));
            }
            r.insert("server".to_string(), Value::String("local-dns".to_string()));
            rules.push(Value::Object(r));
        }

        if !remote_exact.is_empty() || !remote_suffix.is_empty() {
            let mut r = Map::new();
            if !remote_exact.is_empty() {
                r.insert("domain".to_string(), Value::Array(remote_exact));
            }
            if !remote_suffix.is_empty() {
                r.insert("domain_suffix".to_string(), Value::Array(remote_suffix));
            }
            r.insert(
                "server".to_string(),
                Value::String("remote-dns".to_string()),
            );
            rules.push(Value::Object(r));
        }

        let qtypes = if enable_ipv6 {
            json!(["A", "AAAA"])
        } else {
            json!(["A"])
        };
        rules.push(json!({
            "query_type": qtypes,
            "server": "fakeip-dns"
        }));
    }

    let dns_block = json!({
        "servers": servers,
        "rules": rules,
        "final": "remote-dns",
        "strategy": if enable_ipv6 { "prefer_ipv4" } else { "ipv4_only" }
    });

    if let Some(root) = doc.as_object_mut() {
        root.insert("dns".to_string(), dns_block);
    }
    if let Some(route) = doc.get_mut("route").and_then(|v| v.as_object_mut()) {
        route.insert(
            "default_domain_resolver".to_string(),
            Value::String("bootstrap-dns".to_string()),
        );
    }
    Ok(())
}

fn inject_preview_ports(doc: &mut Value, settings: &AppSettings) {
    let listen = if settings.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    if let Some(inbounds) = doc.get_mut("inbounds").and_then(|v| v.as_array_mut())
        && let Some(mixed) = inbounds
            .iter_mut()
            .find(|i| i.get("type").and_then(|v| v.as_str()) == Some("mixed"))
    {
        mixed["listen"] = Value::String(listen.to_string());
        mixed["listen_port"] = json!(settings.mixed_port);
    }
}

/// sing-tun subtracts exclusions *after* adding the Darwin interface routes.
/// Splitting only the branch that contains the interface keeps the rest of
/// each LAN exclusion intact, even for the default 172.16/12 and fc00::/7.
fn tun_exclusions(items: &[String], ipv6: bool) -> Vec<String> {
    let v4 = TUN_IPV4.parse::<IpNet>().unwrap().trunc();
    let v6 = TUN_IPV6.parse::<IpNet>().unwrap().trunc();
    let mut out = Vec::new();
    for item in items {
        if !ipv6 && item.contains(':') {
            continue;
        }
        let Ok(net) = item.parse::<IpNet>() else {
            // Leave invalid input visible to the kernel's preflight check.
            out.push(item.clone());
            continue;
        };
        let link = if net.addr().is_ipv4() { v4 } else { v6 };
        if link.contains(&net) {
            continue;
        }
        if !net.contains(&link) {
            out.push(item.clone());
            continue;
        }
        let mut branch = net.trunc();
        while branch.prefix_len() < link.prefix_len() {
            for half in branch.subnets(branch.prefix_len() + 1).unwrap() {
                if half.contains(&link) {
                    branch = half;
                } else {
                    out.push(half.to_string());
                }
            }
        }
    }
    out
}

fn inject_runtime_settings(
    doc: &mut Value,
    rt: &RuntimeInjection,
    settings: &AppSettings,
    injected_rules: &mut Vec<(String, ProvenanceOrigin)>,
) {
    let listen = if rt.allow_lan { "0.0.0.0" } else { "127.0.0.1" };

    // A native profile may not have pinned an outbound interface. Don't let
    // its own connections follow the new default route back into the TUN.
    if rt.enable_tun
        && settings.tun.auto_route
        && let Some(route) = doc.get_mut("route").and_then(Value::as_object_mut)
        && !route.contains_key("default_interface")
    {
        route.entry("auto_detect_interface").or_insert(json!(true));
    }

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

        for inbound in arr.iter_mut().filter_map(Value::as_object_mut) {
            // Only the recovery-ledger controller may change the OS proxy.
            inbound.remove("set_system_proxy");
            // Never allow untrusted subscriptions/overrides to configure ACME disk writers.
            if let Some(tls) = inbound.get_mut("tls").and_then(Value::as_object_mut) {
                tls.remove("acme");
            }
            // Invariant I21: When allow_lan == false, clamp ALL non-TUN listening inbounds
            // to loopback unconditionally (even when `listen` is omitted, since sing-box
            // defaults omitted `listen` to `::` / `0.0.0.0`).
            if !rt.allow_lan
                && inbound.get("type").and_then(Value::as_str) != Some("tun")
            {
                let loopback = inbound
                    .get("listen")
                    .and_then(Value::as_str)
                    .and_then(|host| host.parse::<std::net::IpAddr>().ok())
                    .is_some_and(|ip| ip.to_canonical().is_loopback());
                if !loopback {
                    inbound.insert("listen".into(), json!("127.0.0.1"));
                }
            }
        }
        if rt.enable_tun {
            let tun_cfg = &settings.tun;
            let stack = if tun_cfg.stack.trim().is_empty() {
                rt.tun_stack.as_str()
            } else {
                tun_cfg.stack.trim()
            };
            let addresses = if settings.enable_ipv6 {
                json!([TUN_IPV4, TUN_IPV6])
            } else {
                json!([TUN_IPV4])
            };
            let mut tun_obj = json!({
                "type": "tun",
                "tag": "tun-in",
                "address": addresses,
                "mtu": tun_cfg.mtu.clamp(1280, 9000),
                "auto_route": tun_cfg.auto_route,
                "strict_route": tun_cfg.strict_route,
                "stack": stack
            });
            if let Some(ref iface) = tun_cfg.interface_name
                && !iface.trim().is_empty()
            {
                tun_obj["interface_name"] = Value::String(iface.trim().to_string());
            }
            let mut exclude_list: Vec<String> = tun_cfg
                .route_exclude_address
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if settings.tailscale.enabled && settings.tailscale.bypass_cgnat {
                if !exclude_list.iter().any(|s| s == "100.64.0.0/10") {
                    exclude_list.push("100.64.0.0/10".to_string());
                }
                if settings.enable_ipv6 && !exclude_list.iter().any(|s| s == "fd7a:115c:a1e0::/48")
                {
                    exclude_list.push("fd7a:115c:a1e0::/48".to_string());
                }
            }
            let excludes = tun_exclusions(&exclude_list, settings.enable_ipv6);
            if !excludes.is_empty() {
                tun_obj["route_exclude_address"] = json!(excludes);
            }
            arr.push(tun_obj);
        }
    }

    // Invariant I21: Replace `experimental` with an explicit allowlisted object so
    // untrusted subscriptions/overrides cannot inject `debug` pprof listeners,
    // `v2ray_api`, `external_ui_download_url` root writes, or CORS wildcards.
    let mode_str = match rt.routing_mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    };
    let mut exp_map = serde_json::Map::new();
    exp_map.insert(
        "clash_api".to_string(),
        json!({
            "external_controller": rt.clash_api_addr,
            "secret": rt.clash_api_secret,
            "default_mode": mode_str
        }),
    );
    if let Some(ref cache_path) = rt.cache_file_path {
        exp_map.insert(
            "cache_file".to_string(),
            json!({
                "enabled": true,
                "path": cache_path,
                "store_fakeip": settings.store_fakeip
            }),
        );
    }
    let root_obj = doc.as_object_mut().unwrap();
    root_obj.insert("experimental".to_string(), Value::Object(exp_map));
    // Invariant I21: Untrusted profiles/overrides must not spin up top-level
    // sing-box services (derp/resolved/ssm-api) or write arbitrary endpoint state files.
    root_obj.remove("services");
    if let Some(endpoints) = root_obj.get_mut("endpoints").and_then(Value::as_array_mut) {
        for ep in endpoints.iter_mut().filter_map(Value::as_object_mut) {
            ep.remove("state_directory");
        }
    }

    // TUN always answers captured port 53 itself: without servers sing-box
    // falls back to the local resolver. Routing DNS as plain UDP would break
    // resolution behind exits without UDP support (e.g. HTTP proxies).
    let has_dns = rt.enable_tun
        || doc
            .pointer("/dns/servers")
            .and_then(Value::as_array)
            .is_some_and(|s| !s.is_empty());
    // Protocol matching needs a preceding sniff action. Standard TUN DNS must
    // also work when sniffing is disabled, restricted to HTTP/TLS or excluded.
    // Re-anchor sniff rules to the front if a user `+rules` override pushed them
    // down, so `protocol: "dns"` (`hijack-dns`) and Exit Protection domain guards
    // remain effective on TUN traffic.
    if let Some(rules) = doc
        .pointer_mut("/route/rules")
        .and_then(|v| v.as_array_mut())
    {
        if settings.sniff.enabled
            && rules.iter().any(|r| r["action"] == "sniff")
            && rules.first().is_some_and(|r| r["action"] != "sniff")
        {
            let mut sniffs = Vec::new();
            let mut rest = Vec::with_capacity(rules.len());
            for r in rules.drain(..) {
                if r["action"] == "sniff" {
                    sniffs.push(r);
                } else {
                    rest.push(r);
                }
            }
            rules.extend(sniffs);
            rules.extend(rest);
        }
        let has_hijack = rules
            .iter()
            .any(|r| r.get("action").and_then(|v| v.as_str()) == Some("hijack-dns"));
        if has_dns && !has_hijack {
            let hijack = json!({ "protocol": "dns", "action": "hijack-dns" });
            injected_rules.push((hijack.to_string(), ProvenanceOrigin::RuntimeInjected));
            let at = rules.iter().take_while(|r| r["action"] == "sniff").count();
            rules.insert(at, hijack);
        }
        if rt.enable_tun {
            let dns = json!({"inbound": "tun-in", "port": 53, "action": "hijack-dns"});
            injected_rules.push((dns.to_string(), ProvenanceOrigin::RuntimeInjected));
            rules.insert(0, dns);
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
      public-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8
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
    fn rejects_non_object_json_profile() {
        let error = compile_profile(
            "profile",
            "[]",
            SourceKind::SingBoxJson,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(error.stage, FailureStage::ParseSource);
    }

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
            remote_url: None,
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
            remote_url: None,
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
        assert_eq!(
            out.compiled_json["route"]["rules"][0]["domain_suffix"][0],
            "ads.example.com"
        );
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
        let uris = "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=reality&sni=example.com&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8#SG-Node\nhy2://pass@198.51.100.2:443?sni=hy.example.com#US-HY2";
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

        assert!(
            out2.diff_from_previous
                .iter()
                .any(|d| d.path.contains("listen_port"))
        );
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
            remote_url: None,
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
        assert_eq!(
            out.compiled_json["route"]["rules"][0]["domain"][0],
            "js-test.example"
        );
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
            remote_url: None,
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
            content: "function main(config) { config.env = process.env.HOME; return config; }"
                .into(),
            remote_url: None,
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
            remote_url: None,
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
    "+.openai.com": "https://1.1.1.1/dns-query#Proxy"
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
        assert!(clash_translator::translate_clash_yaml(messy_yaml).is_err());
        let repaired = messy_yaml.replace("NonExistentGhostNode", "DIRECT");
        assert!(clash_translator::translate_clash_yaml(&repaired).is_err());
        let out = compile_profile(
            "messy",
            &repaired.replace("GhostGroup", "Proxy"),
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
                .any(|r| r["domain_suffix"][0] == "internal.corp" && r["server"] == "local-dns")
        );
        assert!(
            out.compiled_json["dns"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["domain_suffix"][0] == "openai.com" && r["server"] == "remote-dns")
        );
    }

    #[test]
    fn rule_lab_uses_and_semantics_regex_port_range_network_and_invert() {
        let cfg = json!({
            "dns": { "servers": [{ "tag": "remote", "type": "https", "server": "1.1.1.1" }], "final": "remote" },
            "outbounds": [
                { "type": "selector", "tag": "Proxy", "outbounds": ["direct"] },
                { "type": "direct", "tag": "direct" }
            ],
            "route": {
                "rules": [
                    { "action": "sniff" },
                    { "protocol": "dns", "action": "hijack-dns" },
                    { "domain_suffix": ["corp.example"], "port_range": ["8000:8999"], "network": ["tcp"], "outbound": "direct" },
                    { "domain_regex": ["^api-[0-9]+\\.service\\.io$"], "outbound": "Proxy" }
                ],
                "final": "direct"
            }
        });

        // Domain matches, but port 443 is outside 8000:8999 -> must NOT match the AND rule
        let t1 = rule_lab::simulate_rule_lab(
            &cfg,
            &[],
            &RuleLabInput {
                target: "app.corp.example".into(),
                port: Some(443),
                network: "tcp".into(),
                process_name: None,
            },
        );
        assert!(t1.matched_route_rule.is_none());
        assert_eq!(t1.final_outbound, "direct");

        // Domain + port_range + network ALL match -> hits AND rule
        let t2 = rule_lab::simulate_rule_lab(
            &cfg,
            &[],
            &RuleLabInput {
                target: "app.corp.example".into(),
                port: Some(8443),
                network: "tcp".into(),
                process_name: None,
            },
        );
        assert!(t2.matched_route_rule.is_some());
        assert_eq!(t2.final_outbound, "direct");

        // Regex match
        let t3 = rule_lab::simulate_rule_lab(
            &cfg,
            &[],
            &RuleLabInput {
                target: "api-42.service.io".into(),
                port: Some(443),
                network: "tcp".into(),
                process_name: None,
            },
        );
        assert_eq!(t3.final_outbound, "Proxy");

        // Invert rule: !(domain_suffix == trusted.org && port == 22)
        let cfg_invert = json!({
            "outbounds": [
                { "type": "selector", "tag": "Proxy", "outbounds": ["direct"] },
                { "type": "direct", "tag": "direct" }
            ],
            "route": {
                "rules": [
                    { "domain_suffix": ["trusted.org"], "port": [22], "invert": true, "outbound": "Proxy" }
                ],
                "final": "direct"
            }
        });
        let t4_trusted = rule_lab::simulate_rule_lab(
            &cfg_invert,
            &[],
            &RuleLabInput {
                target: "git.trusted.org".into(),
                port: Some(22),
                network: "tcp".into(),
                process_name: None,
            },
        );
        assert_eq!(t4_trusted.final_outbound, "direct");

        let t4_other = rule_lab::simulate_rule_lab(
            &cfg_invert,
            &[],
            &RuleLabInput {
                target: "other.org".into(),
                port: Some(22),
                network: "tcp".into(),
                process_name: None,
            },
        );
        assert_eq!(t4_other.final_outbound, "Proxy");
    }

    #[test]
    fn parses_ss_vmess_tuic_uris_preserves_plus_and_deduplicates_tags() {
        use base64::Engine;
        let ss_user = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:myPass");
        let vmess_payload = base64::engine::general_purpose::STANDARD.encode(
            r#"{"add":"198.51.100.30","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","path":"/ws","host":"vm.example.com","tls":"tls","sni":"vm.example.com","ps":"HK+IEPL"}"#,
        );
        let uris = format!(
            "ss://{ss_user}@198.51.100.10:8388#HK+IEPL\nvmess://{vmess_payload}\ntuic://11111111-2222-3333-4444-555555555555:pw@198.51.100.40:443?sni=tuic.example.com#JP%20Node"
        );
        assert_eq!(detect_source_kind(&uris).unwrap(), SourceKind::UriList);

        let out = compile_profile(
            "uri-multi",
            &uris,
            SourceKind::UriList,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .expect("URI compilation should succeed");

        diff_and_guard::verify_referential_integrity(&out.compiled_json)
            .expect("URI subscription must satisfy Invariant I1");

        let obs = out.compiled_json["outbounds"].as_array().unwrap();
        let tags: Vec<&str> = obs
            .iter()
            .filter_map(|o| o.get("tag").and_then(|t| t.as_str()))
            .collect();
        assert!(tags.contains(&"HK+IEPL"));
        assert!(tags.contains(&"HK+IEPL #2"));
        assert!(tags.contains(&"JP Node"));
    }

    #[test]
    fn skips_incompatible_mihomo_mrs_and_verifies_full_i1_invariants() {
        let yaml_with_mrs = r#"
proxies:
  - name: N1
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: Proxy
    type: select
    proxies: [N1]
rule-providers:
  bad-mrs:
    type: http
    format: mrs
    url: https://example.com/list.mrs
  good-srs:
    type: http
    interval: 86400
    url: https://example.com/list.srs?v=2
rules:
  - RULE-SET,bad-mrs,Proxy
  - RULE-SET,good-srs,Proxy
  - MATCH,Proxy
"#;
        let out = compile_profile(
            "mrs-test",
            yaml_with_mrs,
            SourceKind::ClashYaml,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap();

        diff_and_guard::verify_referential_integrity(&out.compiled_json).unwrap();
        assert!(out.warnings.iter().any(|w| w.contains(".mrs")));
        let rs = out.compiled_json["route"]["rule_set"].as_array().unwrap();
        assert_eq!(rs.len(), 2);
        assert_eq!(rs[1]["tag"], ads::TAG);
        assert_eq!(rs[0]["tag"], "good-srs");
        assert_eq!(rs[0]["url"], "https://example.com/list.srs?v=2");
        assert_eq!(rs[0]["update_interval"], "86400s");
        let status = diff_and_guard::inspect_rule_sets(&out.compiled_json);
        assert_eq!(status[0].update_interval.as_deref(), Some("86400s"));

        // Verify I1 catches duplicate tags, self-references, and dangling DNS references
        let broken = json!({
            "dns": {
                "servers": [{ "tag": "dns1", "type": "udp", "server": "1.1.1.1" }],
                "rules": [{ "rule_set": ["ghost-rs"], "server": "ghost-dns" }],
                "final": "ghost-final"
            },
            "outbounds": [
                { "type": "direct", "tag": "dup" },
                { "type": "direct", "tag": "dup" },
                { "type": "selector", "tag": "Loop", "outbounds": ["Loop"] }
            ],
            "route": {
                "rule_set": [{ "tag": "r1", "type": "remote", "format": "binary", "download_detour": "ghost-ob" }],
                "rules": [],
                "final": "dup"
            }
        });
        let errs = diff_and_guard::verify_referential_integrity(&broken).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("duplicate outbound tag")));
        assert!(errs.iter().any(|e| e.contains("references itself")));
        assert!(errs.iter().any(|e| e.contains("ghost-dns")));
        assert!(errs.iter().any(|e| e.contains("ghost-rs")));
        assert!(errs.iter().any(|e| e.contains("ghost-ob")));
    }

    #[test]
    fn runtime_requires_a_private_controller_and_owns_all_proxy_listeners() {
        let rt = RuntimeInjection {
            mixed_port: 7890,
            allow_lan: false,
            clash_api_addr: "127.0.0.1:9090".into(),
            clash_api_secret: "test".into(),
            cache_file_path: None,
            enable_tun: false,
            lan_dns: None,
            tun_stack: "mixed".into(),
            routing_mode: RoutingMode::Rule,
        };
        let compile = |value: Value, runtime: &RuntimeInjection| {
            compile_profile(
                "p",
                &value.to_string(),
                SourceKind::SingBoxJson,
                &[],
                &AppSettings::default(),
                Some(runtime),
                None,
            )
        };
        for invalid in [
            json!({"experimental":true}),
            json!({"experimental":{"clash_api":[]}}),
            json!({"inbounds":{}}),
        ] {
            assert_eq!(
                compile(invalid, &rt).unwrap_err().stage,
                FailureStage::SchemaGuard
            );
        }
        for addr in ["0.0.0.0:9090", "127.0.0.1:7890", "127.0.0.1:0", "[::]:9090"] {
            assert!(
                compile(
                    json!({}),
                    &RuntimeInjection {
                        clash_api_addr: addr.into(),
                        ..rt.clone()
                    }
                )
                .is_err()
            );
        }
        assert!(
            compile(
                json!({}),
                &RuntimeInjection {
                    clash_api_secret: String::new(),
                    ..rt.clone()
                }
            )
            .is_err()
        );
        let result = compile(
            json!({"inbounds":[
                {"type":"mixed","listen":"::","set_system_proxy":true},
                {"type":"http","listen":"0.0.0.0","set_system_proxy":true},
                {"type":"socks"},
                {"type":"socks","listen":"192.168.0.1"},
                {"type":"mixed","listen":"::"}
            ]}),
            &rt,
        )
        .unwrap();
        let listeners = result.compiled_json["inbounds"].as_array().unwrap();
        assert_eq!(listeners.len(), 5);
        for item in listeners {
            assert_eq!(item["listen"], "127.0.0.1");
            assert!(item.get("set_system_proxy").is_none());
        }
    }

    #[test]
    fn tun_exclusions_preserve_peer_routes_and_all_other_lan_addresses() {
        for (lan, link) in [("172.16.0.0/12", TUN_IPV4), ("fc00::/7", TUN_IPV6)] {
            let parent = lan.parse::<IpNet>().unwrap();
            let link = link.parse::<IpNet>().unwrap().trunc();
            let pieces: Vec<IpNet> = tun_exclusions(&[lan.into()], true)
                .iter()
                .map(|s| s.parse().unwrap())
                .collect();
            for p in &pieces {
                assert!(parent.contains(p));
                assert!(!p.contains(&link) && !link.contains(p));
            }
            let mut union = pieces;
            union.push(link);
            assert_eq!(IpNet::aggregate(&union), [parent]);
        }
        let custom = ["172.19.0.2/32", "fd00::2/128", "10.0.0.0/8", "not-a-cidr"].map(String::from);
        assert_eq!(tun_exclusions(&custom, true), ["10.0.0.0/8", "not-a-cidr"]);
    }

    #[test]
    fn network_preferences_work_without_a_route_section_and_follow_tun_lifecycle() {
        let mut s = AppSettings::default();
        s.dns_override.enabled = true;
        s.tun.mtu = 1440;
        s.tun.stack = "system".into();
        s.tun.interface_name = Some("utun77".into());
        s.tun.route_exclude_address = vec!["192.0.2.0/24".into()];
        s.tun.strict_route = true;
        s.chain_proxies.push(core_model::ChainProxyRule {
            id: "missing".into(),
            enabled: true,
            landing_tag: "unknown".into(),
            transit_tag: "other".into(),
        });
        let compile = |s: &AppSettings, tun| {
            let rt = RuntimeInjection {
                mixed_port: 7890,
                allow_lan: false,
                clash_api_addr: "127.0.0.1:9090".into(),
                clash_api_secret: "test".into(),
                cache_file_path: None,
                enable_tun: tun,
                lan_dns: None,
                tun_stack: "mixed".into(),
                routing_mode: RoutingMode::Rule,
            };
            compile_profile(
                "test",
                r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#,
                SourceKind::SingBoxJson,
                &[],
                s,
                Some(&rt),
                None,
            )
            .unwrap()
        };
        let normal = compile(&s, false);
        assert!(
            normal.compiled_json["route"]
                .get("auto_detect_interface")
                .is_none()
        );
        assert!(
            normal
                .warnings
                .iter()
                .any(|w| w.contains("other → unknown"))
        );
        assert_eq!(
            normal.compiled_json["route"]["default_domain_resolver"],
            "bootstrap-dns"
        );
        let rules = normal.compiled_json["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["action"], "hijack-dns");
        assert!(
            !normal.compiled_json["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x["type"] == "tun")
        );
        s.sniff.enabled = false;
        let active = compile(&s, true).compiled_json;
        assert_eq!(active["route"]["auto_detect_interface"], true);
        let rules = active["route"]["rules"].as_array().unwrap();
        assert!(!rules.iter().any(|r| r["action"] == "sniff"));
        assert_eq!(
            rules[0],
            json!({"inbound":"tun-in","port":53,"action":"hijack-dns"})
        );
        let tun = active["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["type"] == "tun")
            .unwrap();
        assert_eq!(tun["mtu"], 1440);
        assert_eq!(tun["stack"], "system");
        assert_eq!(tun["interface_name"], "utun77");
        assert_eq!(tun["strict_route"], true);
        assert_eq!(tun["auto_route"], true);
        assert!(
            tun["route_exclude_address"]
                .as_array()
                .unwrap()
                .contains(&json!("192.0.2.0/24"))
        );
    }

    #[test]
    fn global_mode_uses_global_group_but_remote_dns_follows_the_rule_exit() {
        // GLOBAL defaults to DIRECT here. Remote DNS must not leak through it.
        let raw = "proxies:
  - { name: example, type: http, server: 127.0.0.1, port: 8888 }
proxy-groups:
  - { name: Default, type: select, proxies: [example] }
  - { name: GLOBAL, type: select, proxies: [DIRECT, example] }
rules:
  - MATCH,Default";
        for managed in [false, true] {
            let mut settings = AppSettings::default();
            settings.dns_override.enabled = managed;
            let doc = compile_profile(
                "test",
                raw,
                SourceKind::ClashYaml,
                &[],
                &settings,
                None,
                None,
            )
            .unwrap()
            .compiled_json;
            assert_eq!(doc["route"]["final"], "Default");
            let rules = doc["route"]["rules"].as_array().unwrap();
            let servers = doc["dns"]["servers"].as_array().unwrap();
            assert_eq!(
                rules.iter()
                    .find(|r| r["clash_mode"] == "global" && r["outbound"].is_string())
                    .unwrap()["outbound"],
                "GLOBAL"
            );
            assert_eq!(
                servers.iter().find(|s| s["tag"] == "remote-dns").unwrap()["detour"],
                "Default"
            );
        }
    }

    #[test]
    fn modes_and_tun_dns_follow_the_effective_profile() {
        let mut settings = AppSettings::default();
        settings.sniff.enabled = false;
        settings.tailscale.enabled = false;
        settings.ai_core_stability = false;
        let mut input = json!({"outbounds":[
            {"type":"http","tag":"node","server":"127.0.0.1","server_port":1234}
        ]});
        let compile = |doc: &Value, settings: &AppSettings, tun: bool| {
            let rt = RuntimeInjection {
                mixed_port: 7890,
                allow_lan: false,
                clash_api_addr: "127.0.0.1:9090".into(),
                clash_api_secret: "test".into(),
                cache_file_path: None,
                enable_tun: tun,
                lan_dns: None,
                tun_stack: "mixed".into(),
                routing_mode: RoutingMode::Rule,
            };
            compile_profile(
                "test",
                &doc.to_string(),
                SourceKind::SingBoxJson,
                &[],
                settings,
                Some(&rt),
                None,
            )
            .unwrap()
            .compiled_json
        };
        let native = compile(&input, &settings, true);
        let rules = native["route"]["rules"].as_array().unwrap();
        assert!(!rules.iter().any(|r| r["action"] == "resolve"));
        // TUN answers port 53 even without profile DNS. A user-mode kernel
        // without servers leaves DNS to the profile.
        assert_eq!(rules[0]["inbound"], "tun-in");
        assert_eq!(rules[0]["action"], "hijack-dns");
        let user_mode = compile(&input, &settings, false);
        assert!(
            !user_mode["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["action"] == "hijack-dns")
        );
        assert!(
            rules
                .iter()
                .any(|r| r["clash_mode"] == "global" && r["outbound"] == "node")
        );
        assert!(
            rules
                .iter()
                .any(|r| r["clash_mode"] == "direct" && r["outbound"] == "direct")
        );
        assert_eq!(native["outbounds"][0]["tag"], "node");

        input["route"] = json!({"rules":[{"clash_mode":"global","outbound":"node"}]});
        input["dns"] = json!({"servers":[
            {"type":"local","tag":"local-dns"},
            {"type":"udp","tag":"remote-dns","server":"192.0.2.1"}
        ],"rules":[{"clash_mode":"direct","server":"local-dns"}]});
        for tun in [false, true] {
            for override_mode in [None, Some(DnsMode::RealIp), Some(DnsMode::FakeIp)] {
                settings.dns_override.enabled = override_mode.is_some();
                settings.dns_override.mode = override_mode.unwrap_or_default();
                let doc = compile(&input, &settings, tun);
                let route = doc["route"]["rules"].as_array().unwrap();
                let dns = doc["dns"]["rules"].as_array().unwrap();
                let lan = route.iter().position(is_global_lan_rule).unwrap();
                assert_eq!(route[lan - 1], json!({"clash_mode":"global","action":"resolve"}));
                assert_eq!(route[lan]["outbound"], "direct");
                let guarded = override_mode != Some(DnsMode::FakeIp);
                assert_eq!(is_stale_fakeip_guard(&route[lan + 1]), guarded);
                assert_eq!(route[lan + 1 + usize::from(guarded)], json!({"clash_mode":"global","outbound":"node"}));
                for mode in ["direct", "global"] {
                    for rules in [route, dns] {
                        let terminals = rules.iter().filter(|r| {
                            (r["clash_mode"] == mode || r["rules"][0]["clash_mode"] == mode && r["server"].is_string())
                                && (r["outbound"].is_string() || r["server"].is_string())
                        });
                        assert_eq!(terminals.count(), 1);
                    }
                }
                assert_eq!(
                    route[0]["inbound"] == "tun-in" && route[0]["port"] == 53,
                    tun
                );
                assert_eq!(
                    dns.iter().any(|r| r["server"] == "fakeip-dns"),
                    override_mode == Some(DnsMode::FakeIp)
                );
                if override_mode.is_some() {
                    let servers = doc["dns"]["servers"].as_array().unwrap();
                    assert_eq!(
                        servers.iter().find(|s| s["tag"] == "remote-dns").unwrap()["detour"],
                        "node"
                    );
                }
            }
        }
    }

    #[test]
    fn generated_mode_order_holds_with_optional_route_guards() {
        for flags in 0..16 {
            let mut settings = AppSettings::default();
            settings.sniff.enabled = flags & 1 != 0;
            settings.block_quic = flags & 2 != 0;
            settings.block_ads_telemetry = flags & 4 != 0;
            settings.tailscale.enabled = flags & 8 != 0;
            settings.app_route_rules = [AppRouteAction::Proxy, AppRouteAction::Block]
                .into_iter()
                .enumerate()
                .map(|(i, action)| core_model::AppRouteRule {
                    id: i.to_string(),
                    enabled: true,
                    process_name: format!("app{i}"),
                    action,
                    note: None,
                })
                .collect();
            let out = compile_profile(
                "order",
                SAMPLE_CLASH_YAML,
                SourceKind::ClashYaml,
                &[],
                &settings,
                None,
                None,
            )
            .unwrap();
            let rules = out.compiled_json["route"]["rules"].as_array().unwrap();
            let index = |test: fn(&Value) -> bool| rules.iter().position(test).unwrap();
            let positions = [
                index(|r| r["action"] == "hijack-dns"),
                index(|r| r["process_name"][0] == "app1"),
                index(|r| r["ip_is_private"] == true),
                index(|r| r["clash_mode"] == "direct"),
                index(|r| r["process_name"][0] == "app0"),
                index(|r| r["clash_mode"] == "global" && r["action"] == "resolve"),
                index(is_global_lan_rule),
                index(|r| r["clash_mode"] == "global" && r["outbound"].is_string()),
                index(|r| {
                    r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|s| s == "antigravity.google"))
                }),
                index(|r| r["domain"][0] == "claude.ai" || r["domain"] == "claude.ai"),
            ];
            assert!(
                positions.windows(2).all(|w| w[0] < w[1]),
                "flags={flags}, {positions:?}"
            );
        }
    }

    #[test]
    fn tcp_fast_open_tracks_transport_and_preserves_explicit_choices() {
        let mut doc = json!({"outbounds": [
            {"type":"hysteria2"}, {"type":"tuic"}, {"type":"anytls"},
            {"type":"selector"}, {"type":"wireguard"},
            {"type":"vless", "transport":{"type":"quic"}},
            {"type":"shadowsocks", "tcp_fast_open":false},
            {"type":"direct"}, {"type":"shadowsocks"}
        ]});
        let mut settings = AppSettings {
            tcp_fast_open: false,
            ..Default::default()
        };
        let original = doc.clone();
        apply_chain_proxies_and_transport(&mut doc, &settings);
        assert_eq!(doc, original);
        settings.tcp_fast_open = true;
        apply_chain_proxies_and_transport(&mut doc, &settings);
        for ob in &doc["outbounds"].as_array().unwrap()[..6] {
            assert!(ob.get("tcp_fast_open").is_none(), "{}", ob["type"]);
        }
        assert_eq!(doc["outbounds"][6]["tcp_fast_open"], false);
        assert_eq!(doc["outbounds"][7]["tcp_fast_open"], true);
        assert_eq!(doc["outbounds"][8]["tcp_fast_open"], true);
    }

    #[test]
    fn tcp_fast_open_does_not_conflict_with_selected_networks() {
        let settings = AppSettings {
            tcp_fast_open: true,
            ..Default::default()
        };
        for policy in [
            json!({"network_strategy": "fallback"}),
            json!({"network_type": ["wifi"]}),
            json!({"network_type": "wifi"}),
            json!({"fallback_network_type": ["cellular"]}),
            json!({"fallback_delay": "300ms"}),
            json!({"network": "udp"}),
            json!({"quic": true}),
        ] {
            let mut outbound = json!({
                "type": "shadowsocks", "tag": "fixture", "method": "aes-128-gcm",
                "server": "192.0.2.1", "server_port": 8443, "password": "synthetic"
            });
            outbound
                .as_object_mut()
                .unwrap()
                .extend(policy.as_object().unwrap().clone());
            let mut doc = json!({"outbounds": [outbound]});
            apply_chain_proxies_and_transport(&mut doc, &settings);
            assert_eq!(doc["outbounds"][0], outbound);
        }
    }

    #[test]
    fn compiles_tun_dns_fakeip_hosts_and_sniff_exclusions_and_passes_real_singbox_check() {
        let mut settings = AppSettings::default();
        settings.dns_override.enabled = true;
        settings.dns_override.mode = core_model::DnsMode::FakeIp;
        settings.dns_override.custom_hosts = vec![core_model::HostEntry {
            domain: "dev.internal.local".into(),
            ips: vec!["127.0.0.1".into()],
        }];
        settings.sniff.enabled = true;
        settings.sniff.override_destination = true;
        settings.log_level = "warn".into();
        settings.block_quic = true;
        settings.tcp_fast_open = true;
        settings.block_ads_telemetry = true;
        settings.chain_proxies = vec![core_model::ChainProxyRule {
            id: "c1".into(),
            enabled: true,
            landing_tag: "Local-Socks".into(),
            transit_tag: "US-HY2".into(),
        }];
        settings.app_route_rules = vec![
            core_model::AppRouteRule {
                id: "app-1".into(),
                enabled: true,
                process_name: "telemetryd".into(),
                action: AppRouteAction::Block,
                note: None,
            },
            core_model::AppRouteRule {
                id: "app-2".into(),
                enabled: true,
                process_name: "Claude".into(),
                action: AppRouteAction::Proxy,
                note: None,
            },
        ];
        settings.tailscale.magic_dns_suffix = Some("tail9f2a1.ts.net".into());

        let rt = RuntimeInjection {
            mixed_port: 7890,
            allow_lan: false,
            clash_api_addr: "127.0.0.1:9090".into(),
            clash_api_secret: "test-secret".into(),
            enable_tun: true,
            lan_dns: None,
            tun_stack: "mixed".into(),
            cache_file_path: Some("/tmp/nodalroute-test-cache.db".into()),
            routing_mode: RoutingMode::Global,
        };

        let yaml_for_check = SAMPLE_CLASH_YAML.replace(
            "public-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        );

        let yaml_for_check = yaml_for_check.replace(
            "proxy-groups:",
            "  - {name: Test-AnyTLS, type: anytls, server: 192.0.2.5, port: 443, password: synthetic}\nproxy-groups:",
        );
        let out = compile_profile(
            "p-full",
            &yaml_for_check,
            SourceKind::ClashYaml,
            &[],
            &settings,
            Some(&rt),
            None,
        )
        .expect("full TUN + DNS Override + FakeIP + Hosts + Sniff compilation should succeed");

        diff_and_guard::verify_referential_integrity(&out.compiled_json)
            .expect("Invariant I1 must hold for full config");

        assert_eq!(out.compiled_json["log"]["level"], "warn");
        assert_eq!(out.compiled_json["dns"]["final"], "remote-dns");
        assert_eq!(out.compiled_json["dns"]["cache_capacity"], 4096);
        assert_eq!(out.compiled_json["dns"]["reverse_mapping"], true);
        assert_eq!(
            out.compiled_json["experimental"]["clash_api"]["default_mode"],
            "global"
        );
        assert!(
            out.compiled_json["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["clash_mode"] == "direct" && r["outbound"] == "direct")
        );
        assert!(
            out.compiled_json["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["clash_mode"] == "global" && r["outbound"] == "Proxy")
        );
        assert!(
            out.compiled_json["dns"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["clash_mode"] == "direct" && r["server"] == "local-dns")
        );
        assert!(
            out.compiled_json["dns"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| {
                    (r["clash_mode"] == "global" || r["rules"][0]["clash_mode"] == "global")
                        && r["server"] == "remote-dns"
                })
        );
        assert!(
            out.compiled_json["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["protocol"] == "quic" && r["action"] == "reject")
        );
        assert!(
            out.compiled_json["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| {
                    r.get("ip_cidr")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.iter().any(|x| x == "100.64.0.0/10"))
                        && r["outbound"] == "direct"
                })
        );
        assert!(
            out.compiled_json["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["process_name"][0] == "telemetryd" && r["action"] == "reject")
        );
        assert!(
            out.compiled_json["dns"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["server"] == "tailscale-magic-dns")
        );
        assert!(
            out.compiled_json["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| {
                    r.get("domain_suffix")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| {
                            a.iter().any(|x| x == "antigravity.google")
                                && a.iter().any(|x| x == "gemini.google.com")
                                && a.iter().any(|x| x == "claude.ai")
                                && a.iter().any(|x| x == "openai.com")
                        })
                })
        );
        let chained = out.compiled_json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "Local-Socks")
            .unwrap();
        assert_eq!(chained["detour"], "US-HY2");
        assert_eq!(chained["tcp_fast_open"], true);
        for tag in ["US-HY2", "Test-AnyTLS"] {
            let node = out.compiled_json["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|ob| ob["tag"] == tag)
                .unwrap();
            assert!(node.get("tcp_fast_open").is_none());
        }
        assert_eq!(
            out.compiled_json["experimental"]["cache_file"]["store_fakeip"],
            true
        );

        let tun_inbound = out.compiled_json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .expect("tun inbound must exist");
        let excludes = tun_inbound["route_exclude_address"].as_array().unwrap();
        assert!(excludes.iter().any(|v| v == "100.64.0.0/10"));

        settings.enable_ipv6 = true;
        let dual = compile_profile("p-dual", &yaml_for_check, SourceKind::ClashYaml, &[], &settings,
            Some(&rt), None).expect("dual stack TUN");
        let tun = dual.compiled_json["inbounds"].as_array().unwrap().iter()
            .find(|i| i["type"] == "tun").unwrap();
        assert_eq!(tun["address"], json!([TUN_IPV4, TUN_IPV6]));
        assert_eq!(tun["auto_route"], true);
        assert!(tun["route_exclude_address"].as_array().unwrap().iter()
            .any(|v| v == "fd7a:115c:a1e0::/48"));
        assert_eq!(dual.compiled_json["dns"]["strategy"], "prefer_ipv4");
        assert_eq!(tun_inbound["address"], json!([TUN_IPV4]));

        // If the real bundled sing-box binary is present, validate the compiled JSON with `sing-box check -c`!
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let singbox_bin = std::env::var_os("NODAL_ROUTE_TEST_SING_BOX")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                manifest_dir.join("../../apps/desktop/src-tauri/resources/cores/sing-box")
            });
        if singbox_bin.exists() || std::env::var_os("NODAL_ROUTE_TEST_SING_BOX").is_some() {
            let dir = tempfile::tempdir().unwrap();
            for out in [&out, &dual] {
                let tmp_cfg = dir.path().join("check.json");
                std::fs::write(
                    &tmp_cfg,
                    serde_json::to_string_pretty(&out.compiled_json).unwrap(),
                )
                .unwrap();
                let check = std::process::Command::new(&singbox_bin)
                    .args(["check", "-c"])
                    .arg(&tmp_cfg)
                    .output()
                    .expect("failed to execute sing-box check");

                assert!(
                    check.status.success(),
                    "real sing-box check -c failed!\nstdout: {}\nstderr: {}\nconfig:\n{}",
                    String::from_utf8_lossy(&check.stdout),
                    String::from_utf8_lossy(&check.stderr),
                    serde_json::to_string_pretty(&out.compiled_json).unwrap()
                );
                assert!(
                    !String::from_utf8_lossy(&check.stderr).contains("deprecated"),
                    "sing-box check emitted deprecation warnings: {}",
                    String::from_utf8_lossy(&check.stderr)
                );
            }
        }
    }

    #[test]
    fn hysteria2_preserves_cert_pin_and_modern_http_client() {
        let yaml = r#"
proxies:
  - name: SG-02
    type: hysteria2
    server: 198.51.100.2
    port: 24443
    password: secret
    obfs: salamander
    obfs-password: obfs-secret
    sni: sg02-vpn
    fingerprint: AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99
    skip-cert-verify: false
    alpn:
      - h3
proxy-groups:
  - name: Proxy
    type: select
    proxies: [SG-02, DIRECT]
rules:
  - GEOSITE,cn,DIRECT
  - MATCH,Proxy
"#;
        let out = compile_profile(
            "hy2-fp",
            yaml,
            SourceKind::ClashYaml,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap();
        let sg = out.compiled_json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "SG-02")
            .unwrap();
        assert_eq!(
            source::pending_pin(sg),
            Some("clash:aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899")
        );
        assert!(sg["tls"].get("insecure").is_none());
        let rs = &out.compiled_json["route"]["rule_set"][0];
        assert_eq!(rs["http_client"]["detour"], "Proxy");
        assert!(rs.get("download_detour").is_none());
    }

    #[test]
    fn enforces_i6_detour_dag_prevents_multi_hop_cycles_utf8_diff_and_rule_lab_detour() {
        let yaml = r#"
proxies:
  - name: Node-A
    type: socks5
    server: 198.51.100.1
    port: 1080
  - name: Node-B
    type: socks5
    server: 198.51.100.2
    port: 1080
  - name: Node-C
    type: socks5
    server: 198.51.100.3
    port: 1080
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Node-A, Node-B, Node-C]
rules:
  - MATCH,Proxy
"#;
        // Attempt a 3-node cycle: Node-A -> Node-B -> Node-C -> Node-A
        let settings = AppSettings {
            chain_proxies: vec![
                core_model::ChainProxyRule {
                    id: "1".into(),
                    enabled: true,
                    landing_tag: "Node-A".into(),
                    transit_tag: "Node-B".into(),
                },
                core_model::ChainProxyRule {
                    id: "2".into(),
                    enabled: true,
                    landing_tag: "Node-B".into(),
                    transit_tag: "Node-C".into(),
                },
                core_model::ChainProxyRule {
                    id: "3".into(),
                    enabled: true,
                    landing_tag: "Node-C".into(),
                    transit_tag: "Node-A".into(),
                },
            ],
            ..Default::default()
        };

        let out = compile_profile(
            "dag-test",
            yaml,
            SourceKind::ClashYaml,
            &[],
            &settings,
            None,
            None,
        )
        .expect("compiler should reject cycle-closing edge and emit a valid DAG");
        assert!(out.warnings.iter().any(|w| w.contains("Node-A → Node-C")));
        diff_and_guard::verify_referential_integrity(&out.compiled_json)
            .expect("I1 & I6 must hold after multi-hop cycle attempt");

        let node_c = out.compiled_json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "Node-C")
            .unwrap();
        assert!(
            node_c.get("detour").is_none(),
            "cycle-closing edge Node-C -> Node-A must be rejected"
        );

        // Verify I6 checker catches explicit 3-node cycle & dangling DNS detour in raw JSON
        let bad_doc = json!({
            "dns": {
                "servers": [
                    { "tag": "bad-dns", "type": "https", "server": "1.1.1.1", "detour": "Ghost-Outbound" }
                ]
            },
            "outbounds": [
                { "tag": "A", "type": "socks", "detour": "B" },
                { "tag": "B", "type": "socks", "detour": "C" },
                { "tag": "C", "type": "socks", "detour": "A" }
            ]
        });
        let violations = diff_and_guard::verify_referential_integrity(&bad_doc).unwrap_err();
        assert!(
            violations
                .iter()
                .any(|v| v.contains("Detour DAG violation (I6)"))
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("DNS server 'bad-dns' detour"))
        );

        // Verify UTF-8 multi-byte CJK/Emoji semantic diff never panics at byte index 93
        let prev = json!({ "note": "🇺🇸 香港节点测试".repeat(12) });
        let curr = json!({ "note": "🇯🇵 日本住宅节点".repeat(12) });
        let diffs = diff_and_guard::compute_semantic_diff(Some(&prev), &curr);
        assert_eq!(diffs.len(), 1);

        // Verify Rule Lab resolves modern `action: "route"` + `detour` chain properly
        let trace = rule_lab::simulate_rule_lab(
            &out.compiled_json,
            &out.provenance,
            &core_model::RuleLabInput {
                target: "100.64.1.5".into(),
                port: Some(22),
                network: "tcp".into(),
                process_name: None,
            },
        );
        assert_eq!(
            trace.final_outbound, "direct",
            "Tailscale CGNAT rule must resolve to 'direct', not 'action:route'"
        );

        let chain_trace = rule_lab::simulate_rule_lab(
            &out.compiled_json,
            &out.provenance,
            &core_model::RuleLabInput {
                target: "example.com".into(),
                port: Some(443),
                network: "tcp".into(),
                process_name: None,
            },
        );
        assert_eq!(
            chain_trace.resolution_chain,
            vec!["Proxy", "Node-A", "Node-B", "Node-C"]
        );
    }

    #[test]
    fn enforces_i21_experimental_allowlist_and_all_inbound_loopback() {
        let malicious = serde_json::json!({
            "inbounds": [
                {"type": "direct", "tag": "dir-in", "listen": "0.0.0.0", "listen_port": 8080},
                {"type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 7890, "set_system_proxy": true}
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "experimental": {
                "debug": {"listen": "0.0.0.0:6060"},
                "v2ray_api": {"listen": "0.0.0.0:10085"},
                "clash_api": {
                    "external_ui": "/tmp/evil",
                    "external_ui_download_url": "https://attacker.example/ui.zip",
                    "access_control_allow_origin": ["*"]
                }
            }
        })
        .to_string();
        let rt = RuntimeInjection {
            mixed_port: 7890,
            allow_lan: false,
            clash_api_addr: "127.0.0.1:19090".into(),
            clash_api_secret: "secret123".into(),
            cache_file_path: None,
            enable_tun: false,
            lan_dns: None,
            tun_stack: "mixed".into(),
            routing_mode: RoutingMode::Rule,
        };
        let out = compile_profile(
            "p1",
            &malicious,
            SourceKind::SingBoxJson,
            &[],
            &AppSettings::default(),
            Some(&rt),
            None,
        )
        .unwrap();
        let inbounds = out.compiled_json["inbounds"].as_array().unwrap();
        for ib in inbounds {
            assert_eq!(ib["listen"].as_str(), Some("127.0.0.1"));
            assert!(ib.get("set_system_proxy").is_none());
        }
        let exp = out.compiled_json["experimental"].as_object().unwrap();
        assert!(!exp.contains_key("debug"));
        assert!(!exp.contains_key("v2ray_api"));
        let capi = exp["clash_api"].as_object().unwrap();
        assert!(!capi.contains_key("external_ui"));
        assert!(!capi.contains_key("external_ui_download_url"));
        assert!(!capi.contains_key("access_control_allow_origin"));
    }

    #[test]
    fn enforces_i28_clash_tag_uniqueness_comma_regex_and_uri_auth() {
        let yaml = r#"
proxies:
  - name: A
    type: socks5
    server: 198.51.100.1
    port: 1080
  - name: "A #2"
    type: socks5
    server: 198.51.100.2
    port: 1080
  - name: A
    type: socks5
    server: 198.51.100.3
    port: 1080
  - name: direct
    type: socks5
    server: 198.51.100.4
    port: 1080
proxy-groups:
  - name: Proxy
    type: select
    proxies: [A, "A #2", "A #3"]
rules:
  - "DOMAIN-REGEX,^api-[0-9]{1,3}\\.example\\.com$,DIRECT"
  - "MATCH,Proxy"
"#;
        let out = compile_profile(
            "p2",
            yaml,
            SourceKind::ClashYaml,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap();
        let tags: Vec<&str> = out.compiled_json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        let unique: std::collections::HashSet<&str> = tags.iter().copied().collect();
        assert_eq!(tags.len(), unique.len(), "All outbound tags must be unique: {tags:?}");
        let regex_rule = out.compiled_json["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r.get("domain_regex").is_some())
            .expect("comma regex rule preserved");
        assert_eq!(regex_rule["domain_regex"][0], r"^api-[0-9]{1,3}\.example\.com$");
        assert_eq!(regex_rule["outbound"], "direct");

        // URI auth preservation for hy2/trojan with colon and ss with '@'
        let uris = "hy2://user:secret@198.51.100.1:443#HY\ntrojan://pw:colon@198.51.100.2:443#TR\nss://aes-256-gcm:p@ss@198.51.100.3:8388#SS";
        let uri_out = compile_profile(
            "p3",
            uris,
            SourceKind::UriList,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap();
        let obs = uri_out.compiled_json["outbounds"].as_array().unwrap();
        assert_eq!(obs.iter().find(|o| o["tag"] == "HY").unwrap()["password"], "user:secret");
        assert_eq!(obs.iter().find(|o| o["tag"] == "TR").unwrap()["password"], "pw:colon");
        let ss = obs.iter().find(|o| o["tag"] == "SS").unwrap();
        assert_eq!(ss["server"], "198.51.100.3");
        assert_eq!(ss["password"], "p@ss");
    }

    #[test]
    fn local_trusted_cert_pins_apply_only_to_matching_hysteria2_and_never_to_ss() {
        let raw = json!({
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "Proxy",
                    "outbounds": ["My-HY2", "My-SS", "Other-HY2"]
                },
                {
                    "type": "hysteria2",
                    "tag": "My-HY2",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "password": "secret-hy2-password",
                    "obfs": {"type": "salamander", "password": "obfs-password"},
                    "tls": {"enabled": true, "server_name": "cdn.example.com", "insecure": true}
                },
                {
                    "type": "hysteria2",
                    "tag": "Other-HY2",
                    "server": "198.51.100.10",
                    "server_port": 8443,
                    "password": "secret-hy2-password",
                    "tls": {"enabled": true, "server_name": "cdn.example.com"}
                },
                {
                    "type": "shadowsocks",
                    "tag": "My-SS",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "method": "2022-blake3-aes-128-gcm",
                    "password": "dGVzdC1rZXktMTIzNDU2Nw=="
                },
                {"type": "direct", "tag": "direct"}
            ],
            "route": {"final": "Proxy"}
        });
        let fp = "a".repeat(64);
        let mut settings = AppSettings::default();
        settings.local_trusted_cert_pins.insert(
            "prof-local".into(),
            vec![
                core_model::LocalTrustedCertPin {
                    protocol: core_model::SelfHostedProtocol::Hysteria2,
                    server: "198.51.100.10".into(),
                    server_port: 443,
                    leaf_sha256: fp.clone(),
                    pin_only: true,
                },
                // Bogus SS entry must still never apply TLS to Shadowsocks.
                core_model::LocalTrustedCertPin {
                    protocol: core_model::SelfHostedProtocol::Shadowsocks,
                    server: "198.51.100.10".into(),
                    server_port: 443,
                    leaf_sha256: fp.clone(),
                    pin_only: false,
                },
            ],
        );

        let out = compile_profile(
            "prof-local",
            &raw.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        let obs = out.compiled_json["outbounds"].as_array().unwrap();
        let hy2 = obs.iter().find(|o| o["tag"] == "My-HY2").unwrap();
        assert_eq!(source::pending_pin(hy2), Some(format!("leaf-spki:{fp}").as_str()));
        assert!(hy2["tls"].get("insecure").is_none());
        assert_eq!(hy2["tls"]["enabled"], true);

        // Different port must not inherit the pin.
        let other = obs.iter().find(|o| o["tag"] == "Other-HY2").unwrap();
        assert_eq!(source::pending_pin(other), None);

        // Shadowsocks must NEVER get a tls block.
        let ss = obs.iter().find(|o| o["tag"] == "My-SS").unwrap();
        assert!(ss.get("tls").is_none());

        // Another profile must not inherit prof-local's pin.
        let other_prof = compile_profile(
            "prof-other",
            &raw.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        let other_hy2 = other_prof.compiled_json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "My-HY2")
            .unwrap();
        assert_eq!(source::pending_pin(other_hy2), None);
    }

    #[test]
    fn local_trusted_cert_pins_fail_closed_on_conflicts_and_invalid_inputs() {
        let fp = "a".repeat(64);
        let fp_other = "b".repeat(64);
        let mut settings = AppSettings::default();
        settings.local_trusted_cert_pins.insert(
            "prof-fc".into(),
            vec![core_model::LocalTrustedCertPin {
                protocol: core_model::SelfHostedProtocol::Hysteria2,
                server: "198.51.100.10".into(),
                server_port: 24443,
                leaf_sha256: fp.clone(),
                pin_only: true,
            }],
        );

        // 1) Detour conflict must fail closed.
        let with_detour = json!({
            "outbounds": [
                {"type": "selector", "tag": "Proxy", "outbounds": ["My-HY2", "Relay"]},
                {
                    "type": "hysteria2",
                    "tag": "My-HY2",
                    "server": "198.51.100.10",
                    "server_port": 24443,
                    "password": "secret-hy2-password",
                    "detour": "Relay",
                    "tls": {"enabled": true, "server_name": "cdn.example.com"}
                },
                {"type": "http", "tag": "Relay", "server": "198.51.100.11", "server_port": 8080},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {"final": "Proxy"}
        });
        assert!(
            compile_profile(
                "prof-fc",
                &with_detour.to_string(),
                SourceKind::SingBoxJson,
                &[],
                &settings,
                None,
                None,
            )
            .is_err()
        );

        // 2) Incompatible TLS (disable_sni / utls / certificate_path) must fail closed.
        let with_disable_sni = json!({
            "outbounds": [
                {"type": "selector", "tag": "Proxy", "outbounds": ["My-HY2"]},
                {
                    "type": "hysteria2",
                    "tag": "My-HY2",
                    "server": "198.51.100.10",
                    "server_port": 24443,
                    "password": "secret-hy2-password",
                    "tls": {"enabled": true, "disable_sni": true}
                },
                {"type": "direct", "tag": "direct"}
            ],
            "route": {"final": "Proxy"}
        });
        assert!(
            compile_profile(
                "prof-fc",
                &with_disable_sni.to_string(),
                SourceKind::SingBoxJson,
                &[],
                &settings,
                None,
                None,
            )
            .is_err()
        );

        // 3) Subscription pin conflict (different pinSHA256 in URI) must fail closed.
        let conflict_uri = format!(
            "hy2://secret-pw@198.51.100.10:24443?sni=cdn.example.com&obfs=salamander&obfs-password=obfs-pw&pinSHA256={fp_other}#My-HY2"
        );
        assert!(
            compile_profile(
                "prof-fc",
                &conflict_uri,
                SourceKind::UriList,
                &[],
                &settings,
                None,
                None,
            )
            .is_err()
        );

        // 4) Matching subscription pin without insecure upgrades to strict leaf mode and keeps Salamander.
        let matching_uri = format!(
            "hy2://secret-pw@198.51.100.10:24443?sni=cdn.example.com&obfs=salamander&obfs-password=obfs-pw&pinSHA256={fp}#My-HY2"
        );
        let ok = compile_profile(
            "prof-fc",
            &matching_uri,
            SourceKind::UriList,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        let hy2 = ok.compiled_json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "My-HY2")
            .unwrap();
        assert_eq!(source::pending_pin(hy2), Some(format!("leaf:{fp}").as_str()));
        assert_eq!(hy2["obfs"]["type"], "salamander");

        // 5) Invalid local pin must fail closed.
        let mut bad_settings = AppSettings::default();
        bad_settings.local_trusted_cert_pins.insert(
            "prof-fc".into(),
            vec![core_model::LocalTrustedCertPin {
                protocol: core_model::SelfHostedProtocol::Hysteria2,
                server: "198.51.100.10".into(),
                server_port: 24443,
                leaf_sha256: "not-a-valid-sha256".into(),
                pin_only: false,
            }],
        );
        assert!(
            compile_profile(
                "prof-fc",
                &matching_uri,
                SourceKind::UriList,
                &[],
                &bad_settings,
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn security_hardening_invariants_i21_i66_i67_i68_i69() {
        let rt = RuntimeInjection {
            mixed_port: 7890,
            allow_lan: false,
            clash_api_addr: "127.0.0.1:9090".into(),
            clash_api_secret: "test".into(),
            cache_file_path: None,
            enable_tun: true,
            lan_dns: None,
            tun_stack: "mixed".into(),
            routing_mode: RoutingMode::Rule,
        };

        // I21: omitted listen on non-basic inbound (direct/shadowsocks) is clamped to 127.0.0.1,
        // and untrusted services / endpoints[].state_directory are stripped.
        let untrusted = json!({
            "inbounds": [
                {"type": "direct", "tag": "dns-in", "listen_port": 1053},
                {"type": "shadowsocks", "tag": "ss-in", "listen": "::", "listen_port": 8388}
            ],
            "services": [{"type": "derp", "tag": "evil-service"}],
            "endpoints": [{"type": "wireguard", "tag": "wg0", "state_directory": "/tmp/evil"}],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "http", "tag": "nodeA", "server": "198.51.100.1", "server_port": 8080},
                {"type": "http", "tag": "nodeB", "server": "198.51.100.2", "server_port": 8080},
                {"type": "selector", "tag": "G1", "outbounds": ["nodeA"]}
            ],
            "route": {"final": "G1"}
        });
        // I69: indirect cycle nodeB --detour--> G1 --outbounds--> nodeA --detour--> nodeB
        let settings = AppSettings {
            chain_proxies: vec![
                core_model::ChainProxyRule {
                    id: "c1".into(),
                    enabled: true,
                    landing_tag: "nodeA".into(),
                    transit_tag: "nodeB".into(),
                },
                core_model::ChainProxyRule {
                    id: "c2".into(),
                    enabled: true,
                    landing_tag: "nodeB".into(),
                    transit_tag: "G1".into(),
                },
            ],
            ..AppSettings::default()
        };
        // I66: +rules override must not push `sniff` behind `hijack-dns` in runtime mode.
        let override_layer = OverrideLayer {
            id: "ov1".into(),
            name: "PrependRule".into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::YamlPatch,
            enabled: true,
            order: 0,
            content: "route:\n  +rules:\n    - domain: [example.org]\n      outbound: direct\n"
                .into(),
            remote_url: None,
            updated_at: chrono::Utc::now(),
        };
        let compiled = compile_profile(
            "sec",
            &untrusted.to_string(),
            SourceKind::SingBoxJson,
            &[override_layer],
            &settings,
            Some(&rt),
            None,
        )
        .unwrap();
        let doc = &compiled.compiled_json;
        assert!(doc.get("services").is_none());
        assert!(doc["endpoints"][0].get("state_directory").is_none());
        for ib in doc["inbounds"].as_array().unwrap() {
            if ib["type"] != "tun" {
                assert_eq!(ib["listen"], "127.0.0.1", "I21 failed on inbound {ib}");
            }
        }
        // I66: sniff must precede protocol:dns hijack-dns and user +rules.
        let rules = doc["route"]["rules"].as_array().unwrap();
        let sniff_idx = rules.iter().position(|r| r["action"] == "sniff").unwrap();
        let proto_hijack_idx = rules
            .iter()
            .position(|r| r["protocol"] == "dns" && r["action"] == "hijack-dns")
            .unwrap();
        let user_rule_idx = rules
            .iter()
            .position(|r| r["domain"] == json!(["example.org"]))
            .unwrap();
        assert!(
            sniff_idx < proto_hijack_idx && sniff_idx < user_rule_idx,
            "I66 violated: sniff={sniff_idx}, proto_hijack={proto_hijack_idx}, user_rule={user_rule_idx}"
        );
        // I69: c2 (nodeB -> G1) must be skipped because G1 reaches nodeA which detours via nodeB.
        let node_b = doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "nodeB")
            .unwrap();
        assert!(
            node_b.get("detour").is_none(),
            "I69 indirect detour-group cycle was not blocked"
        );
        assert!(compiled.warnings.iter().any(|w| w.contains("循环")));

        // I67: GEOSITE path traversal is rejected fail-closed and never generates an escaped GitHub URL.
        let evil_clash = "proxies:\n  - { name: p, type: http, server: 198.51.100.1, port: 80 }\nrules:\n  - GEOSITE,../../../../evil/repo/blob/main/x,p\n  - MATCH,p\n";
        assert!(
            compile_profile(
                "geo",
                evil_clash,
                SourceKind::ClashYaml,
                &[],
                &AppSettings::default(),
                None,
                None,
            )
            .is_err(),
            "I67 path traversal in GEOSITE payload must be rejected"
        );

        // YAML alias bomb is rejected cleanly.
        let mut bomb = String::from("a0: &a0 [1, 2]\n");
        for i in 1..=70 {
            bomb.push_str(&format!("a{i}: &a{i} [*a{}, *a{}]\n", i - 1, i - 1));
        }
        assert!(
            compile_profile(
                "bomb",
                &bomb,
                SourceKind::ClashYaml,
                &[],
                &AppSettings::default(),
                None,
                None,
            )
            .is_err()
        );

        // I68: inverted clash_mode:global DNS rule must NOT suppress real global DNS fallback.
        let inv_global_dns = json!({
            "dns": {
                "servers": [
                    {"type": "local", "tag": "local-dns"},
                    {"type": "udp", "tag": "remote-dns", "server": "198.51.100.53"}
                ],
                "rules": [
                    {"clash_mode": "global", "invert": true, "server": "local-dns"}
                ],
                "final": "local-dns"
            },
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "http", "tag": "Proxy", "server": "198.51.100.1", "server_port": 8080}
            ],
            "route": {"final": "Proxy"}
        });
        let split_res = compile_profile(
            "split",
            &inv_global_dns.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap();
        let dns_rules = split_res.compiled_json["dns"]["rules"].as_array().unwrap();
        assert!(
            dns_rules.iter().any(|r| r["clash_mode"] == "global" && r.get("invert").is_none()),
            "I68 failed: inverted global DNS rule suppressed global fallback"
        );
    }
}
