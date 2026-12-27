//! Service Routing P0 compiler pass, node catalog, normalized identity, and conflict analysis.
//!
//! Guarantees:
//! - Empty bindings leave compiled output 100% equivalent to baseline (T01).
//! - Service-specific outbounds use isolated `__nr_svc_*` tags, never enter global/selector pools,
//!   and never mutate shared outbounds or base profile archives (SR2, SR6).
//! - Fixed-node bindings emit explicit `direct => reject`, `rule|global => dedicated_outbound`,
//!   and catch-all `reject` branches compatible with Exit Protection's Confirm-mode alias expansion
//!   (SR1, T03, T13).
//! - Unprovable post-insertion reject rules fail closed with `rule_conflict` (SR1, T03, T12).
//! - Non-loopback / LAN-shared inbounds fail closed with `unsupported_dependency` (SR6, T16).

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use core_model::{
    AppSettings, CompilationOutput, FailureStage, NODE_IDENTITY_VERSION, NodeRef, OverrideKind,
    OverrideLayer, OverrideScope, ProvenanceOrigin, RouteError, RouteResult, ServiceRouteId,
    SourceKind,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::exit_protection::Service as ExitService;

pub const SERVICE_OUTBOUND_PREFIX: &str = "__nr_svc_";
const MAX_CATALOG_NODES: usize = 8_192;
const ALIAS_HEX_LEN: usize = 12;

pub fn is_service_outbound_tag(tag: &str) -> bool {
    tag.starts_with(SERVICE_OUTBOUND_PREFIX)
}

// The prefix is reserved when compiling new bindings. Legacy subscriptions
// may already use it. Only the complete compiler format marks a private alias
// during recovery or projection, and never grants authority to adopt a plan.
pub fn is_generated_alias(tag: &str) -> bool {
    let Some((slug, suffix)) = tag
        .strip_prefix(SERVICE_OUTBOUND_PREFIX)
        .and_then(|s| s.rsplit_once('_'))
    else {
        return false;
    };
    suffix.len() == ALIAS_HEX_LEN
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        && ServiceRouteId::ALL.into_iter().any(|id| id.slug() == slug)
}

pub fn to_exit_service(id: ServiceRouteId) -> ExitService {
    match id {
        ServiceRouteId::Openai => ExitService::Openai,
        ServiceRouteId::Claude => ExitService::Claude,
        ServiceRouteId::Gemini => ExitService::Gemini,
        ServiceRouteId::Antigravity => ExitService::Antigravity,
    }
}

pub fn from_exit_service(service: ExitService) -> ServiceRouteId {
    match service {
        ExitService::Openai => ServiceRouteId::Openai,
        ExitService::Claude => ServiceRouteId::Claude,
        ExitService::Gemini => ServiceRouteId::Gemini,
        ExitService::Antigravity => ServiceRouteId::Antigravity,
    }
}

/// Single source of truth for built-in service domains (`exit_protection::Service`).
pub fn service_domains(id: ServiceRouteId) -> Vec<String> {
    to_exit_service(id)
        .domains()
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

pub fn service_probe_hosts(id: ServiceRouteId) -> &'static [&'static str] {
    match id {
        ServiceRouteId::Claude => &["claude.ai", "api.anthropic.com"],
        ServiceRouteId::Openai => &["chatgpt.com", "api.openai.com"],
        ServiceRouteId::Gemini => &["gemini.google.com", "generativelanguage.googleapis.com"],
        ServiceRouteId::Antigravity => &["cloudcode-pa.googleapis.com", "antigravity.google"],
    }
}

/// Validates and normalizes DNS domain suffixes (case folding, single trailing dot removal,
/// IDN punycode normalization, strict label boundary check).
pub fn validate_and_normalize_domains(domains: &[String]) -> RouteResult<Vec<String>> {
    if domains.is_empty() {
        return Err(
            RouteError::new(FailureStage::SchemaGuard, "服务域名列表不能为空。")
                .with_code("rule_conflict"),
        );
    }
    let mut normalized = Vec::with_capacity(domains.len());
    let mut seen = HashSet::new();
    for raw in domains {
        let trimmed = raw.trim();
        let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
        if without_dot.is_empty()
            || without_dot.len() > 253
            || without_dot.starts_with('.')
            || without_dot.contains("..")
            || without_dot.chars().any(char::is_whitespace)
        {
            return Err(
                RouteError::new(FailureStage::SchemaGuard, format!("无效服务域名：{raw}"))
                    .with_code("rule_conflict"),
            );
        }
        let norm = if without_dot.is_ascii() {
            without_dot.to_ascii_lowercase()
        } else {
            crate::internal_dns::normalize(without_dot).ok_or_else(|| {
                RouteError::new(FailureStage::SchemaGuard, format!("无效国际化域名：{raw}"))
                    .with_code("rule_conflict")
            })?
        };
        if !norm.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }) {
            return Err(
                RouteError::new(FailureStage::SchemaGuard, format!("无效域名标签：{raw}"))
                    .with_code("rule_conflict"),
            );
        }
        if seen.insert(norm.clone()) {
            normalized.push(norm);
        }
    }
    Ok(normalized)
}

pub fn domain_regex_pattern(domains: &[String]) -> RouteResult<String> {
    let normalized = validate_and_normalize_domains(domains)?;
    let joined = normalized
        .iter()
        .map(|d| regex::escape(d))
        .collect::<Vec<_>>()
        .join("|");
    Ok(format!(r"(?i)(^|\.)({joined})\.*$"))
}

pub fn host_matches_domains(host: &str, domains: &[String]) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    let norm = if trimmed.is_ascii() {
        trimmed.to_ascii_lowercase()
    } else {
        match crate::internal_dns::normalize(trimmed) {
            Some(v) => v,
            None => return false,
        }
    };
    domains
        .iter()
        .any(|suffix| crate::rule_lab::ends_with_domain_suffix(&norm, suffix))
}

fn domains_overlap(a: &str, b: &str) -> bool {
    let a = a.trim().trim_matches('.');
    let b = b.trim().trim_matches('.');
    if a.is_empty() || b.is_empty() {
        return false;
    }
    crate::rule_lab::ends_with_domain_suffix(a, b) || crate::rule_lab::ends_with_domain_suffix(b, a)
}

/// Deterministic internal outbound tag with zero user input, server address, or credentials.
pub fn make_internal_outbound_tag(
    service: ServiceRouteId,
    revision: u64,
    nonce_salt: &str,
) -> String {
    let digest = hex::encode(Sha256::digest(format!(
        "{}:{}:{revision}:{nonce_salt}",
        SERVICE_OUTBOUND_PREFIX,
        service.slug()
    )));
    format!(
        "{}{}_{}",
        SERVICE_OUTBOUND_PREFIX,
        service.slug(),
        &digest[..ALIAS_HEX_LEN]
    )
}

pub fn source_content_sha256(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Parses outbounds directly from a raw subscription source without executing overrides or scripts.
pub fn parse_source_outbounds(raw: &str, kind: SourceKind) -> RouteResult<Vec<Value>> {
    if kind != SourceKind::UriList {
        crate::source::check_size(raw)?;
    }
    let raw = raw.trim_start_matches('\u{feff}');
    let doc = match kind {
        SourceKind::SingBoxJson => {
            let val: Value = serde_json::from_str(raw).map_err(|e| {
                RouteError::new(FailureStage::ParseSource, "Invalid sing-box JSON profile")
                    .with_detail(format!("Line {} column {}", e.line(), e.column()))
            })?;
            if !val.is_object() {
                return Err(RouteError::new(
                    FailureStage::ParseSource,
                    "sing-box JSON profile must be an object",
                ));
            }
            val
        }
        SourceKind::ClashYaml => crate::clash_translator::translate_clash_yaml(raw)?.0,
        SourceKind::UriList => crate::uri_parser::parse_uri_subscription(raw)?.0,
    };
    let outbounds = doc["outbounds"].as_array().cloned().unwrap_or_default();
    if outbounds.len() > MAX_CATALOG_NODES {
        return Err(
            RouteError::new(FailureStage::SchemaGuard, "订阅节点数量超过目录安全上限。")
                .with_code("unsupported_dependency"),
        );
    }
    if kind == SourceKind::SingBoxJson
        && outbounds
            .iter()
            .any(|ob| crate::source::pending_pin(ob).is_some())
    {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "原生配置包含保留证书标记，已拒绝解析。",
        )
        .with_code("unsupported_dependency"));
    }
    Ok(outbounds)
}

/// Checks whether enabled overrides targeting `profile_id` (or global overrides)
/// may alter outbounds, TLS, or execute opaque JS scripts.
/// Declarative route-only patches do not disqualify node eligibility.
pub fn override_disqualifies_borrowing(
    overrides: &[OverrideLayer],
    profile_id: &str,
) -> Option<String> {
    for layer in overrides.iter().filter(|o| o.enabled) {
        let applies = match layer.scope {
            OverrideScope::Global => true,
            OverrideScope::Profile => layer.profile_id.as_deref() == Some(profile_id),
        };
        if !applies {
            continue;
        }
        match layer.kind {
            OverrideKind::JsScript => {
                return Some(format!(
                    "存在已启用的 JS 覆写脚本「{}」，P0 禁止跳过脚本借用节点。",
                    layer.name
                ));
            }
            OverrideKind::YamlPatch | OverrideKind::JsonPatch => {
                let Ok(patch) = crate::override_engine::parse_patch_text(&layer.content) else {
                    return Some(format!(
                        "覆写「{}」无法解析，无法证明不影响出站参数。",
                        layer.name
                    ));
                };
                let Some(obj) = patch.as_object() else {
                    return Some(format!(
                        "覆写「{}」格式不是对象，无法证明不影响出站参数。",
                        layer.name
                    ));
                };
                let safe_only = obj.keys().all(|k| {
                    matches!(k.as_str(), "route" | "log" | "experimental") || k.starts_with("route")
                });
                if !safe_only {
                    return Some(format!(
                        "覆写「{}」可能修改出站或安全配置，当前版本不允许借用该来源节点。",
                        layer.name
                    ));
                }
            }
        }
    }
    None
}

fn is_supported_p0_protocol(ty: &str) -> bool {
    matches!(
        ty,
        "http"
            | "socks"
            | "shadowsocks"
            | "vmess"
            | "vless"
            | "trojan"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "anytls"
            | "shadowtls"
            | "ssh"
            | "naive"
    )
}

/// Validates whether a single outbound JSON object is eligible as a P0 standalone fixed node.
pub fn inspect_node_eligibility(ob: &Value) -> Result<(), String> {
    let Some(obj) = ob.as_object() else {
        return Err("节点对象无效".to_string());
    };
    let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
    if tag.trim().is_empty() {
        return Err("节点缺少名称标签".to_string());
    }
    if is_service_outbound_tag(tag) {
        return Err("节点名称与内部保留前缀冲突".to_string());
    }
    let ty = obj.get("type").and_then(Value::as_str).unwrap_or("");
    match ty {
        "selector" | "urltest" => {
            return Err("P0 仅支持独立固定节点，暂不支持策略组".to_string());
        }
        "direct" | "block" | "dns" => {
            return Err("不支持直连、拒绝或 DNS 出站作为固定服务出口".to_string());
        }
        _ if !is_supported_p0_protocol(ty) => {
            return Err(format!("暂不支持协议类型「{ty}」作为固定服务出口"));
        }
        _ => {}
    }
    if obj
        .get("detour")
        .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.is_empty()))
    {
        return Err("该节点包含前置中转依赖（detour），P0 禁止拆链直拨".to_string());
    }
    if obj.get("domain_resolver").is_some_and(|v| !v.is_null()) {
        return Err("该节点显式依赖源订阅私有 DNS 解析器，暂不支持跨订阅借用".to_string());
    }
    if crate::source::pending_pin(ob).is_some() {
        return Err("跨订阅证书固定尚未通过验证，无法安全借用此节点".into());
    }
    if ob["tls"]["insecure"] == true {
        return Err("节点跳过证书验证，无法用作服务出口".into());
    }
    if obj.keys().any(|key| key.ends_with("_path"))
        || ob["tls"]
            .as_object()
            .is_some_and(|tls| tls.keys().any(|key| key.ends_with("_path")))
    {
        return Err("该节点依赖本机外部证书文件，暂不支持借用".to_string());
    }
    let mut clone = ob.clone();
    crate::source::validate_node(&mut clone)
        .map_err(|reason| format!("节点参数校验未通过：{reason}"))?;
    Ok(())
}

/// Computes a versioned SHA-256 identity digest over normalized PUBLIC routing/transport/TLS
/// parameters ONLY. Excludes display `tag`, ordering, latency scores, and raw secrets
/// (`password`, `uuid`, `username`, `obfs.password`, `private_key`, etc.).
pub fn node_public_identity(profile_id: &str, ob: &Value) -> String {
    let mut map = BTreeMap::<&str, Value>::new();
    map.insert("identity_version", json!(NODE_IDENTITY_VERSION));
    map.insert("profile_id", json!(profile_id));
    for key in [
        "type",
        "server",
        "server_port",
        "server_ports",
        "method",
        "flow",
        "security",
        "congestion_control",
        "udp_relay_mode",
        "version",
        "network",
        "packet_encoding",
        "multiplex",
        "plugin",
    ] {
        if let Some(v) = ob.get(key)
            && !v.is_null()
        {
            map.insert(key, v.clone());
        }
    }
    if let Some(obfs) = ob.get("obfs").and_then(Value::as_object)
        && let Some(ty) = obfs.get("type")
    {
        map.insert("obfs_type", ty.clone());
    }
    if let Some(transport) = ob.get("transport").and_then(Value::as_object) {
        let mut t = BTreeMap::<&str, Value>::new();
        for key in [
            "type",
            "path",
            "service_name",
            "early_data_header_name",
            "max_early_data",
        ] {
            if let Some(v) = transport.get(key)
                && !v.is_null()
            {
                t.insert(key, v.clone());
            }
        }
        if let Some(host) = transport.get("host") {
            t.insert("host", host.clone());
        }
        if let Some(headers) = transport.get("headers").and_then(Value::as_object)
            && let Some(host_hdr) = headers.get("Host").or_else(|| headers.get("host"))
        {
            t.insert("header_host", host_hdr.clone());
        }
        if !t.is_empty() {
            map.insert("transport", json!(t));
        }
    }
    if let Some(tls) = ob.get("tls").and_then(Value::as_object) {
        let mut t = BTreeMap::<&str, Value>::new();
        for key in [
            "enabled",
            "server_name",
            "disable_sni",
            "insecure",
            "alpn",
            "utls",
            "certificate_public_key_sha256",
        ] {
            if let Some(v) = tls.get(key)
                && !v.is_null()
            {
                t.insert(key, v.clone());
            }
        }
        if let Some(reality) = tls.get("reality").and_then(Value::as_object) {
            let mut r = BTreeMap::<&str, Value>::new();
            for key in ["enabled", "public_key", "short_id"] {
                if let Some(v) = reality.get(key)
                    && !v.is_null()
                {
                    r.insert(key, v.clone());
                }
            }
            if !r.is_empty() {
                t.insert("reality", json!(r));
            }
        }
        if let Some(pin) = crate::source::pending_pin(ob) {
            t.insert("certificate_pin", json!(pin));
        } else if let Some(cert) = tls.get("certificate").and_then(Value::as_str)
            && !cert.is_empty()
        {
            t.insert(
                "certificate_sha256",
                json!(hex::encode(Sha256::digest(cert.as_bytes()))),
            );
        }
        if !t.is_empty() {
            map.insert("tls", json!(t));
        }
    }
    let canonical = serde_json::to_vec(&map).unwrap_or_default();
    hex::encode(Sha256::digest(&canonical))
}

// Compare the entire node in memory. An allow-list of "known secrets" misses
// protocol extensions and custom headers. Only a label change is harmless.
fn same_node(a: &Value, b: &Value) -> bool {
    let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else {
        return false;
    };
    a.len() == b.len() && a.iter().all(|(k, v)| k == "tag" || b.get(k) == Some(v))
}

#[derive(Debug, Clone)]
pub struct CatalogNode {
    pub tag: String,
    pub protocol: String,
    pub server_display: String,
    pub selectable: bool,
    pub unavailable_reason: Option<String>,
    pub requires_certificate_probe: bool,
    pub identity_digest: Option<String>,
}

/// Builds a read-only, desensitized node catalog for one profile without executing scripts.
pub fn extract_catalog(
    profile_id: &str,
    raw: &str,
    kind: SourceKind,
    overrides: &[OverrideLayer],
) -> RouteResult<Vec<CatalogNode>> {
    let outbounds = parse_source_outbounds(raw, kind)?;
    let source_blocker = override_disqualifies_borrowing(overrides, profile_id);
    let mut items = Vec::with_capacity(outbounds.len());
    for ob in &outbounds {
        let tag = ob["tag"].as_str().unwrap_or("").trim().to_string();
        if tag.is_empty() {
            continue;
        }
        let protocol = ob["type"].as_str().unwrap_or("unknown").to_string();
        let server_display = match (ob["server"].as_str(), ob["server_port"].as_u64()) {
            (Some(s), Some(p)) if !s.is_empty() && p > 0 => format!("{s}:{p}"),
            (Some(s), _) if !s.is_empty() => s.to_string(),
            _ => String::new(),
        };
        let requires_certificate_probe = crate::source::pending_pin(ob).is_some();
        let eligibility = if let Some(reason) = &source_blocker {
            Err(reason.clone())
        } else {
            inspect_node_eligibility(ob)
        };
        match eligibility {
            Ok(()) => {
                let digest = node_public_identity(profile_id, ob);
                items.push(CatalogNode {
                    tag,
                    protocol,
                    server_display,
                    selectable: true,
                    unavailable_reason: None,
                    requires_certificate_probe,
                    identity_digest: Some(digest),
                });
            }
            Err(reason) => {
                items.push(CatalogNode {
                    tag,
                    protocol,
                    server_display,
                    selectable: false,
                    unavailable_reason: Some(reason),
                    requires_certificate_probe,
                    identity_digest: None,
                });
            }
        }
    }
    Ok(items)
}

/// Resolves an approved `NodeRef` from a profile's raw source.
/// Requires exact `source_content_sha256` match when `strict_source_hash` is true,
/// and ALWAYS requires a unique selectable node matching `identity_digest`.
pub fn resolve_node_from_source(
    profile_id: &str,
    raw: &str,
    kind: SourceKind,
    overrides: &[OverrideLayer],
    node_ref: &NodeRef,
    strict_source_hash: bool,
) -> RouteResult<Value> {
    if node_ref.profile_id != profile_id || node_ref.identity_version != NODE_IDENTITY_VERSION {
        return Err(
            RouteError::new(FailureStage::SchemaGuard, "节点来源订阅标识不匹配。")
                .with_code("identity_changed"),
        );
    }
    if strict_source_hash && source_content_sha256(raw) != node_ref.source_content_sha256 {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            format!(
                "来源订阅内容已变更，节点「{}」需要重新核对。",
                node_ref.tag_hint
            ),
        )
        .with_code("identity_changed"));
    }
    if let Some(reason) = override_disqualifies_borrowing(overrides, profile_id) {
        return Err(
            RouteError::new(FailureStage::SchemaGuard, reason).with_code("unsupported_dependency")
        );
    }
    let outbounds = parse_source_outbounds(raw, kind)?;
    let mut matches = Vec::new();
    for ob in outbounds {
        if inspect_node_eligibility(&ob).is_ok()
            && node_public_identity(profile_id, &ob) == node_ref.identity_digest
        {
            matches.push(ob);
        }
    }
    match matches.len() {
        1 => Ok(matches.pop().unwrap()),
        0 => Err(RouteError::new(
            FailureStage::SchemaGuard,
            format!(
                "来源订阅中未找到已批准的节点「{}」（节点可能已删除、改址或变更证书）。",
                node_ref.tag_hint
            ),
        )
        .with_code("identity_changed")),
        _ => Err(RouteError::new(
            FailureStage::SchemaGuard,
            format!(
                "来源订阅中存在多个相同身份的节点「{}」，无法自动唯一匹配，请重新选择。",
                node_ref.tag_hint
            ),
        )
        .with_code("identity_changed")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceUpdateClassification {
    /// All referenced bindings keep unique identical public identity + identical in-memory secrets.
    /// Map carries updated `tag_hint` for any safely renamed node.
    Safe {
        renamed_tags: BTreeMap<ServiceRouteId, String>,
    },
    /// One or more referenced bindings were removed, duplicated, changed server/TLS/cert/secrets,
    /// or became ineligible. Update MUST pause and require user action.
    Breaking {
        affected: Vec<ServiceRouteId>,
        reasons: Vec<String>,
    },
}

/// Compares `old_raw` and `new_raw` for all service bindings referencing `profile_id`.
/// Performs in-memory secret comparison without persisting credential digests.
pub fn classify_source_update(
    profile_id: &str,
    old_raw: &str,
    new_raw: &str,
    old_kind: SourceKind,
    new_kind: SourceKind,
    overrides: &[OverrideLayer],
    bindings: &[(ServiceRouteId, &NodeRef)],
) -> SourceUpdateClassification {
    if bindings.is_empty() {
        return SourceUpdateClassification::Safe {
            renamed_tags: BTreeMap::new(),
        };
    }
    if let Some(reason) = override_disqualifies_borrowing(overrides, profile_id) {
        return SourceUpdateClassification::Breaking {
            affected: bindings.iter().map(|(s, _)| *s).collect(),
            reasons: vec![reason],
        };
    }
    let Ok(old_obs) = parse_source_outbounds(old_raw, old_kind) else {
        return SourceUpdateClassification::Breaking {
            affected: bindings.iter().map(|(s, _)| *s).collect(),
            reasons: vec!["无法解析原来源订阅以核对已批准节点。".to_string()],
        };
    };
    let Ok(new_obs) = parse_source_outbounds(new_raw, new_kind) else {
        return SourceUpdateClassification::Breaking {
            affected: bindings.iter().map(|(s, _)| *s).collect(),
            reasons: vec!["候选订阅内容无法解析。".to_string()],
        };
    };

    let mut renamed_tags = BTreeMap::new();
    let mut affected = Vec::new();
    let mut reasons = Vec::new();

    for &(service, node_ref) in bindings {
        let old_matches: Vec<&Value> = old_obs
            .iter()
            .filter(|ob| {
                inspect_node_eligibility(ob).is_ok()
                    && node_public_identity(profile_id, ob) == node_ref.identity_digest
            })
            .collect();
        if old_matches.len() != 1
            || node_ref.source_content_sha256 != source_content_sha256(old_raw)
            || node_ref.identity_version != NODE_IDENTITY_VERSION
        {
            affected.push(service);
            reasons.push(format!(
                "{} 引用的节点「{}」在原订阅中无法唯一核验。",
                service.display_name(),
                node_ref.tag_hint
            ));
            continue;
        }
        let old_node = old_matches[0];

        let new_matches: Vec<&Value> = new_obs
            .iter()
            .filter(|ob| {
                inspect_node_eligibility(ob).is_ok()
                    && node_public_identity(profile_id, ob) == node_ref.identity_digest
            })
            .collect();

        if new_matches.len() == 1 && same_node(old_node, new_matches[0]) {
            let new_tag = new_matches[0]["tag"]
                .as_str()
                .unwrap_or(&node_ref.tag_hint)
                .to_string();
            if new_tag != node_ref.tag_hint {
                renamed_tags.insert(service, new_tag);
            }
        } else if new_matches.len() <= 1 {
            let same_name = new_obs
                .iter()
                .find(|ob| ob["tag"].as_str() == Some(node_ref.tag_hint.as_str()));
            affected.push(service);
            if same_name.is_some() {
                reasons.push(format!(
                    "{} 引用的「{}」服务器、证书或认证参数已变化，尚未应用。",
                    service.display_name(),
                    node_ref.tag_hint
                ));
            } else {
                reasons.push(format!(
                    "更新中缺少 {} 引用的「{}」，当前仍使用已批准版本。",
                    service.display_name(),
                    node_ref.tag_hint
                ));
            }
        } else {
            affected.push(service);
            reasons.push(format!(
                "更新中存在多个与「{}」身份相同的节点，影响 {}，需重新确认。",
                node_ref.tag_hint,
                service.display_name()
            ));
        }
    }

    if affected.is_empty() {
        SourceUpdateClassification::Safe { renamed_tags }
    } else {
        SourceUpdateClassification::Breaking { affected, reasons }
    }
}

/// Keep main-profile and borrowed service outbounds on the same transport defaults.
pub fn apply_safe_transport_options(ob: &mut Value, settings: &AppSettings) {
    // sing-box rejects TFO with explicit dialer network selection options, and
    // QUIC/UDP-only transports do not use TCP Fast Open (I101).
    if !settings.tcp_fast_open
        || !ob["network_strategy"].is_null()
        || !ob["network_type"].is_null()
        || !ob["fallback_network_type"].is_null()
        || !ob["fallback_delay"].is_null()
        || ob["transport"]["type"] == "quic"
        || ob["quic"] == true
        || ob["network"] == "udp"
    {
        return;
    }
    let ty = ob.get("type").and_then(Value::as_str).unwrap_or("");
    // Built-in sing-box 1.14.9 rejects `tcp_fast_open` on AnyTLS; QUIC/UDP protocols don't use TFO.
    if matches!(
        ty,
        "direct"
            | "http"
            | "socks"
            | "shadowsocks"
            | "vmess"
            | "vless"
            | "trojan"
            | "shadowtls"
            | "ssh"
            | "naive"
    ) && let Some(obj) = ob.as_object_mut()
    {
        obj.entry("tcp_fast_open".to_string())
            .or_insert(Value::Bool(true));
    }
}

#[derive(Debug, Clone)]
pub enum ResolvedServiceTarget {
    FixedOutbound {
        internal_tag: String,
        outbound: Value,
        source_profile_id: String,
        original_tag: String,
    },
    Blocked {
        reason: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct ResolvedServiceRoute {
    pub service: ServiceRouteId,
    pub domains: Vec<String>,
    pub target: ResolvedServiceTarget,
}

#[derive(Debug, Clone)]
pub struct ServiceRouteCompilation {
    pub output: CompilationOutput,
    pub overridden_rules: Vec<String>,
    pub service_outbound_tags: BTreeMap<ServiceRouteId, String>,
}

fn is_safe_preamble_or_reject(rule: &Value, block_tags: &HashSet<&str>) -> bool {
    let action = rule.get("action").and_then(Value::as_str);
    if matches!(action, Some("sniff" | "hijack-dns")) {
        return true;
    }
    // Keep pure unconditional security rejects at the top ahead of service routes.
    if action == Some("reject") && rule.get("clash_mode").is_none() {
        return true;
    }
    if matches!(action, None | Some("route"))
        && rule.get("clash_mode").is_none()
        && rule
            .get("outbound")
            .and_then(Value::as_str)
            .is_some_and(|tag| block_tags.contains(tag))
    {
        return true;
    }
    false
}

fn is_reject_rule(rule: &Value, block_tags: &HashSet<&str>) -> bool {
    rule.get("action").and_then(Value::as_str) == Some("reject")
        || (matches!(
            rule.get("action").and_then(Value::as_str),
            None | Some("route")
        ) && rule
            .get("outbound")
            .and_then(Value::as_str)
            .is_some_and(|t| block_tags.contains(t)))
}

enum RejectCheck {
    Disjoint,
    HoistPredicate(Value),
    Conflict(String),
}

fn extract_str_list(v: &Value) -> Option<Vec<&str>> {
    if let Some(s) = v.as_str() {
        Some(vec![s])
    } else if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(item.as_str()?);
        }
        Some(out)
    } else {
        None
    }
}

fn classify_post_reject_rule(rule: &Value, all_bound_domains: &[String]) -> RejectCheck {
    // Stale FakeIP guard only targets 198.18.0.0/15 literal IPs.
    if crate::is_stale_fakeip_guard(rule) {
        return RejectCheck::Disjoint;
    }
    let Some(map) = rule.as_object() else {
        return RejectCheck::Conflict("拒绝规则结构不可分析".to_string());
    };
    if map.get("type").and_then(Value::as_str) == Some("logical")
        || map.get("invert").and_then(Value::as_bool) == Some(true)
    {
        return RejectCheck::Conflict("包含复杂逻辑或取反条件的后置拒绝规则".to_string());
    }
    // Dynamic rule_set, regex, keyword, or unknown keys cannot be proven disjoint.
    for key in map.keys() {
        if matches!(key.as_str(), "action" | "outbound" | "method" | "no_drop") {
            continue;
        }
        if !matches!(
            key.as_str(),
            "domain"
                | "domain_suffix"
                | "ip_cidr"
                | "ip_is_private"
                | "process_name"
                | "protocol"
                | "network"
                | "port"
                | "port_range"
                | "clash_mode"
        ) {
            return RejectCheck::Conflict(format!(
                "后置拒绝规则包含无法静态证明不相交的条件 `{key}`"
            ));
        }
    }
    // Direct-mode-only reject is already satisfied because bound services are rejected in direct mode.
    if map.get("clash_mode").and_then(Value::as_str) == Some("direct") {
        return RejectCheck::Disjoint;
    }
    let has_domain = map.contains_key("domain") || map.contains_key("domain_suffix");
    let has_ip = map.contains_key("ip_cidr")
        || map.get("ip_is_private").and_then(Value::as_bool) == Some(true);
    // A CONNECT hostname may have an address after sniffing or resolution.
    // An IP predicate combined with a domain is also an alternative match.
    if has_ip {
        return RejectCheck::Conflict("后置 IP 拒绝条件依赖运行时解析结果".into());
    }

    if has_domain {
        let mut any_overlap = false;
        for key in ["domain", "domain_suffix"] {
            if let Some(val) = map.get(key) {
                let Some(list) = extract_str_list(val) else {
                    return RejectCheck::Conflict(format!("后置拒绝规则字段 `{key}` 格式无效"));
                };
                for item in list {
                    if all_bound_domains.iter().any(|bd| domains_overlap(item, bd)) {
                        any_overlap = true;
                        break;
                    }
                }
            }
        }
        if !any_overlap {
            return RejectCheck::Disjoint;
        }
    }

    // Supported simple post-reject that may overlap (e.g., process_name, protocol, overlapping domain):
    // strip action/outbound to hoist as a predicate intersected with bound service domains.
    if !has_ip {
        let mut pred = map.clone();
        pred.remove("action");
        pred.remove("outbound");
        pred.remove("method");
        pred.remove("no_drop");
        if !pred.is_empty() {
            return RejectCheck::HoistPredicate(Value::Object(pred));
        }
    }

    RejectCheck::Conflict("后置拒绝规则与已绑定服务可能存在交集，无法安全前置".to_string())
}

fn check_no_internal_prefix_in_value(val: &Value) -> bool {
    match val {
        Value::String(s) => is_service_outbound_tag(s),
        Value::Array(arr) => arr.iter().any(check_no_internal_prefix_in_value),
        Value::Object(map) => map.values().any(check_no_internal_prefix_in_value),
        _ => false,
    }
}

fn verify_inbounds(
    doc: &Value,
    settings: &AppSettings,
    allow_managed_tun: bool,
) -> RouteResult<()> {
    if settings.allow_lan {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "已开启局域网代理共享（allow_lan），P0 不允许启用服务固定出口以防外部设备共享借用线路。",
        )
        .with_code("unsupported_dependency"));
    }
    let mut tun_count = 0usize;
    if let Some(inbounds) = doc.get("inbounds").and_then(Value::as_array) {
        for inbound in inbounds {
            if inbound.get("type").and_then(Value::as_str) == Some("tun") {
                if !allow_managed_tun {
                    return Err(RouteError::new(
                        FailureStage::SchemaGuard,
                        "当前配置包含 TUN 入站，服务路由仅可预览。",
                    )
                    .with_code("protection_conflict"));
                }
                let addresses = if settings.enable_ipv6 {
                    json!([crate::TUN_IPV4, crate::TUN_IPV6])
                } else {
                    json!([crate::TUN_IPV4])
                };
                if inbound.get("tag").and_then(Value::as_str) != Some("tun-in")
                    || inbound["address"] != addresses
                    || inbound["auto_route"] != true
                    || inbound.get("listen").is_some()
                {
                    return Err(RouteError::new(
                        FailureStage::SchemaGuard,
                        "当前配置包含非受管 TUN 入站，无法安全应用服务路由。",
                    )
                    .with_code("unsupported_dependency"));
                }
                tun_count += 1;
                if tun_count > 1 {
                    return Err(RouteError::new(
                        FailureStage::SchemaGuard,
                        "当前配置包含多个 TUN 入站，无法安全应用服务路由。",
                    )
                    .with_code("unsupported_dependency"));
                }
                continue;
            }
            let listen = inbound.get("listen").and_then(Value::as_str);
            let is_loopback = listen
                .and_then(|s| s.parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.to_canonical().is_loopback());
            if !is_loopback {
                return Err(RouteError::new(
                    FailureStage::SchemaGuard,
                    "当前配置包含非本机回环入站，无法阻止局域网客户端访问借用线路。",
                )
                .with_code("unsupported_dependency"));
            }
        }
    }
    if allow_managed_tun && tun_count != 1 {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "受管 TUN 候选配置缺少受管 tun-in 入站，已拒绝应用服务路由。",
        )
        .with_code("unsupported_dependency"));
    }
    Ok(())
}

fn rule_could_affect_service(rule: &Value, domains: &[String]) -> bool {
    if rule.get("clash_mode").and_then(Value::as_str) == Some("global")
        && rule.get("outbound").is_some()
    {
        return true;
    }
    if rule.get("process_name").is_some() && rule.get("outbound").is_some() {
        return true;
    }
    for key in ["domain", "domain_suffix"] {
        if let Some(list) = rule.get(key).and_then(extract_str_list)
            && list
                .iter()
                .any(|d| domains.iter().any(|bd| domains_overlap(d, bd)))
        {
            return true;
        }
    }
    false
}

pub fn source_settings_conflict(
    settings: &AppSettings,
    profile_id: &str,
    tag: &str,
) -> Option<String> {
    if settings
        .local_trusted_cert_pins
        .get(profile_id)
        .is_some_and(|pins| !pins.is_empty())
    {
        return Some("来源订阅有本机证书固定要求，不能跨订阅借用。".into());
    }
    if settings
        .effective_in_place_chains(profile_id)
        .iter()
        .any(|chain| chain.enabled && chain.landing_tag.trim() == tag)
    {
        return Some("节点已有前置中转，不能拆链借用。".into());
    }
    None
}

fn build_global_lan_service_rules(resolved: &[ResolvedServiceRoute]) -> RouteResult<Vec<Value>> {
    let fixed: Vec<_> = resolved
        .iter()
        .filter(|item| matches!(item.target, ResolvedServiceTarget::FixedOutbound { .. }))
        .flat_map(|item| item.domains.iter().cloned())
        .collect();
    if fixed.is_empty() {
        return Ok(Vec::new());
    }
    let names = domain_regex_pattern(&fixed)?;
    // Keep `domain_regex` out of `rules[0]` so `exit_protection::is_tun_guard`
    // never misclassifies this Service Routing rule during TUN recovery.
    Ok(vec![
        json!({"clash_mode":"global","domain_regex":[names],"action":"resolve"}),
        json!({"type":"logical","mode":"and","rules":[
            {"ip_is_private":true, "ip_cidr":["100.64.0.0/10","198.18.0.0/15"]},
            {"clash_mode":"global","domain_regex":[names]}
        ],"action":"reject"}),
    ])
}

// The daemon is privileged. A borrowed node may not introduce local
// file reads, plugin execution or a second user-defined physical route.
fn check_tun_dependencies(out: &Value) -> RouteResult<()> {
    fn external(value: &Value) -> bool {
        match value {
            Value::Array(values) => values.iter().any(external),
            Value::Object(fields) => fields.iter().any(|(key, value)| {
                !value.is_null()
                    && (key.ends_with("_path")
                        || matches!(
                            key.as_str(),
                            "bind_interface"
                                | "inet4_bind_address"
                                | "inet6_bind_address"
                                | "routing_mark"
                                | "netns"
                                | "network_strategy"
                                | "network_type"
                                | "fallback_network_type"
                                | "plugin"
                                | "plugin_opts"
                                | "detour"
                                | "domain_resolver"
                                | "server_ports"
                                | "protect_path"
                        )
                        || external(value))
            }),
            _ => false,
        }
    }
    if external(out) {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "服务节点依赖外部文件、插件或自定义拨号路径，无法交给受管 TUN。",
        )
        .with_code("unsupported_dependency"));
    }
    Ok(())
}

// A separate duplicate outbound would make a formerly unique PF peer
// ambiguous. Only reuse an exact, unique base node, including authentication
// and transport, and never another service alias or a selector.
fn reusable_tun_node<'a>(base: &'a [Value], expected: &Value) -> Option<&'a str> {
    let mut matching = base.iter().filter_map(|node| {
        let tag = node["tag"].as_str()?;
        (!tag.is_empty() && !is_service_outbound_tag(tag) && same_node(node, expected))
            .then_some(tag)
    });
    let tag = matching.next()?;
    matching.next().is_none().then_some(tag)
}

fn build_per_service_rules(
    resolved: &[ResolvedServiceRoute],
    targets: &BTreeMap<ServiceRouteId, String>,
) -> RouteResult<Vec<Value>> {
    let mut ordered: Vec<&ResolvedServiceRoute> = resolved.iter().collect();
    ordered.sort_by_key(|r| r.service);
    let mut out = Vec::new();
    for item in ordered {
        let regex = domain_regex_pattern(&item.domains)?;
        match &item.target {
            ResolvedServiceTarget::Blocked { .. } => {
                out.push(json!({
                    "domain_regex": [regex],
                    "action": "reject"
                }));
            }
            ResolvedServiceTarget::FixedOutbound { .. } => {
                let internal_tag = targets
                    .get(&item.service)
                    .ok_or_else(|| RouteError::new(FailureStage::SchemaGuard, "服务出站缺失。"))?;
                out.push(json!({
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        {"clash_mode": "direct"},
                        {"domain_regex": [regex]}
                    ],
                    "action": "reject"
                }));
                out.push(json!({
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        {
                            "type": "logical",
                            "mode": "or",
                            "rules": [
                                {"clash_mode": "rule"},
                                {"clash_mode": "global"}
                            ]
                        },
                        {"domain_regex": [regex]}
                    ],
                    "action": "route",
                    "outbound": internal_tag
                }));
                out.push(json!({
                    "domain_regex": [regex],
                    "action": "reject"
                }));
            }
        }
    }
    Ok(out)
}

fn prepare_expected_service_outbound(
    internal_tag: &str,
    outbound: &Value,
    source_profile_id: &str,
    original_tag: &str,
    settings: &AppSettings,
) -> RouteResult<Value> {
    if let Some(reason) = source_settings_conflict(settings, source_profile_id, original_tag) {
        return Err(
            RouteError::new(FailureStage::SchemaGuard, reason).with_code("unsupported_dependency")
        );
    }
    if !is_service_outbound_tag(internal_tag) {
        return Err(
            RouteError::new(FailureStage::SchemaGuard, "内部服务出站标签格式无效。")
                .with_code("rule_conflict"),
        );
    }
    inspect_node_eligibility(outbound).map_err(|reason| {
        RouteError::new(FailureStage::SchemaGuard, reason).with_code("unsupported_dependency")
    })?;
    let mut ob = outbound.clone();
    ob["tag"] = Value::String(internal_tag.to_string());
    apply_safe_transport_options(&mut ob, settings);
    crate::source::validate_node(&mut ob).map_err(|reason| {
        RouteError::new(
            FailureStage::SchemaGuard,
            format!("借用节点校验失败：{reason}"),
        )
        .with_code("unsupported_dependency")
    })?;
    Ok(ob)
}

/// Applies resolved P0 Service Routing bindings onto a compiled base configuration
/// for user-mode kernel / preview / Rule Lab (rejects any TUN inbound).
///
/// If `resolved` is empty, returns `base.clone()` untouched (guaranteed baseline equivalence).
pub fn apply_service_routes(
    base: &CompilationOutput,
    resolved: &[ResolvedServiceRoute],
    settings: &AppSettings,
) -> RouteResult<ServiceRouteCompilation> {
    apply_service_routes_inner(base, resolved, settings, false)
}

/// Applies resolved P0 Service Routing bindings onto a managed macOS TUN candidate.
/// Permits exactly one managed `tun-in` inbound alongside loopback-only listeners,
/// while preserving all existing DNS, private-network, LAN-exclusion, and reject semantics.
pub fn apply_service_routes_for_tun(
    base: &CompilationOutput,
    resolved: &[ResolvedServiceRoute],
    settings: &AppSettings,
) -> RouteResult<ServiceRouteCompilation> {
    apply_service_routes_inner(base, resolved, settings, true)
}

fn apply_service_routes_inner(
    base: &CompilationOutput,
    resolved: &[ResolvedServiceRoute],
    settings: &AppSettings,
    allow_managed_tun: bool,
) -> RouteResult<ServiceRouteCompilation> {
    if resolved.is_empty() {
        return Ok(ServiceRouteCompilation {
            output: base.clone(),
            overridden_rules: Vec::new(),
            service_outbound_tags: BTreeMap::new(),
        });
    }

    let mut doc = base.compiled_json.clone();

    // 1. Refuse LAN / non-loopback shared inbounds (and non-managed TUN inbounds).
    verify_inbounds(&doc, settings, allow_managed_tun)?;

    // 2. Refuse any base config or override referencing internal `__nr_svc_*` tags.
    if check_no_internal_prefix_in_value(&doc) {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "基础配置或覆写引用了内部保留的服务路由标签前缀，已拒绝应用。",
        )
        .with_code("rule_conflict"));
    }

    // 3. Validate all domains and ensure no duplicate services in `resolved`.
    let mut seen_services = HashSet::new();
    let mut all_bound_domains = Vec::new();
    for item in resolved {
        if !seen_services.insert(item.service) {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "服务路由计划包含重复服务条目。",
            )
            .with_code("rule_conflict"));
        }
        let normalized = validate_and_normalize_domains(&item.domains)?;
        all_bound_domains.extend(normalized);
    }

    // 4. Lock implicit `route.final` before appending any service outbound so a borrowed
    //    node can never become the implicit default route.
    let first_outbound_tag = doc
        .pointer("/outbounds/0/tag")
        .and_then(Value::as_str)
        .map(str::to_owned);
    {
        let route = doc
            .as_object_mut()
            .ok_or_else(|| RouteError::new(FailureStage::SchemaGuard, "编译配置根节点无效"))?
            .entry("route".to_string())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| RouteError::new(FailureStage::SchemaGuard, "route 字段不是对象"))?;
        route
            .entry("rules".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if route
            .get("final")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
            && let Some(first) = first_outbound_tag
        {
            route.insert("final".to_string(), Value::String(first));
        }
    }

    // 5. Collect existing outbound/endpoint tags & block-type tags for collision/reject checks.
    let mut existing_tags: HashSet<String> = HashSet::new();
    let mut block_tags: HashSet<String> = HashSet::new();
    for section in ["outbounds", "endpoints"] {
        if let Some(arr) = doc.get(section).and_then(Value::as_array) {
            for item in arr {
                if let Some(tag) = item.get("tag").and_then(Value::as_str) {
                    existing_tags.insert(tag.to_string());
                    if section == "outbounds"
                        && item.get("type").and_then(Value::as_str) == Some("block")
                    {
                        block_tags.insert(tag.to_string());
                    }
                }
            }
        }
    }
    let block_tag_refs: HashSet<&str> = block_tags.iter().map(String::as_str).collect();

    // 6. Inspect route rules: find insertion point, verify post-insertion rejects, collect overridden summaries.
    let rules_snapshot = doc
        .pointer("/route/rules")
        .and_then(Value::as_array)
        .ok_or_else(|| RouteError::new(FailureStage::SchemaGuard, "route.rules 不是数组"))?
        .clone();

    let insert_idx = rules_snapshot
        .iter()
        .take_while(|r| is_safe_preamble_or_reject(r, &block_tag_refs))
        .count();

    let mut hoisted_reject_predicates: Vec<Value> = Vec::new();
    let mut overridden_rules: Vec<String> = Vec::new();

    for (idx, rule) in rules_snapshot.iter().enumerate().skip(insert_idx) {
        if is_reject_rule(rule, &block_tag_refs) {
            match classify_post_reject_rule(rule, &all_bound_domains) {
                RejectCheck::Disjoint => {}
                RejectCheck::HoistPredicate(pred) => {
                    hoisted_reject_predicates.push(pred);
                }
                RejectCheck::Conflict(reason) => {
                    let origin_label = base
                        .provenance
                        .get(idx)
                        .map(|p| format!("{:?}", p.origin))
                        .unwrap_or_else(|| "unknown".to_string());
                    return Err(RouteError::new(
                        FailureStage::SchemaGuard,
                        format!(
                            "规则 #{idx}（{origin_label}）存在冲突：{reason}。尚未应用，当前配置仍有效。"
                        ),
                    )
                    .with_code("rule_conflict"));
                }
            }
        } else if rule_could_affect_service(rule, &all_bound_domains) {
            let summary = if let Some(prov) = base.provenance.get(idx) {
                prov.summary.clone()
            } else {
                rule.to_string()
            };
            if overridden_rules.len() < 16 {
                overridden_rules.push(summary);
            }
        }
    }

    // 7. Append isolated dedicated service outbounds.
    let mut service_outbound_tags = BTreeMap::new();
    let mut new_outbounds = Vec::new();
    for item in resolved {
        if let ResolvedServiceTarget::FixedOutbound {
            internal_tag,
            outbound,
            source_profile_id,
            original_tag,
        } = &item.target
        {
            let ob = prepare_expected_service_outbound(
                internal_tag,
                outbound,
                source_profile_id,
                original_tag,
                settings,
            )?;
            if allow_managed_tun {
                check_tun_dependencies(&ob)?;
            }
            if !existing_tags.insert(internal_tag.clone()) {
                return Err(RouteError::new(
                    FailureStage::SchemaGuard,
                    format!("内部出站标签碰撞：{internal_tag}"),
                )
                .with_code("rule_conflict"));
            }
            if allow_managed_tun
                && let Some(tag) = doc["outbounds"]
                    .as_array()
                    .and_then(|obs| reusable_tun_node(obs, &ob))
            {
                service_outbound_tags.insert(item.service, tag.to_owned());
                continue;
            }
            new_outbounds.push(ob);
            service_outbound_tags.insert(item.service, internal_tag.clone());
        }
    }

    if !new_outbounds.is_empty() {
        let outbounds_arr = doc
            .as_object_mut()
            .unwrap()
            .entry("outbounds".to_string())
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| RouteError::new(FailureStage::SchemaGuard, "outbounds 不是数组"))?;
        outbounds_arr.extend(new_outbounds);
    }

    // 8. Build service routing rules in deterministic order:
    //    (a) Hoisted intersecting post-reject predicates (preserving user/app/domain blocks)
    //    (b) Per-service mode-explicit rules:
    //        - Blocked: unconditional reject
    //        - FixedOutbound:
    //            1) clash_mode: direct && domain_regex => reject
    //            2) (clash_mode: rule || clash_mode: global) && domain_regex => internal_tag
    //            3) domain_regex => reject (fail-closed catch-all for any unknown mode)
    let mut service_rules: Vec<Value> = Vec::new();
    if !hoisted_reject_predicates.is_empty() {
        let all_regex = domain_regex_pattern(&all_bound_domains)?;
        for pred in hoisted_reject_predicates {
            // Put `pred` first so `exit_protection::is_tun_guard` never matches this rule.
            service_rules.push(json!({
                "type": "logical",
                "mode": "and",
                "rules": [
                    pred,
                    {"domain_regex": [all_regex]}
                ],
                "action": "reject"
            }));
        }
    }

    // Preserve Global's managed resolution before choosing the borrowed hop.
    // Private/mixed addresses must not reach that hop or fall through to LAN.
    if rules_snapshot.iter().any(crate::is_global_lan_rule) {
        service_rules.extend(build_global_lan_service_rules(resolved)?);
    }

    service_rules.extend(build_per_service_rules(resolved, &service_outbound_tags)?);

    let inserted_count = service_rules.len();
    let mut injected_sigs: Vec<(String, ProvenanceOrigin)> = service_rules
        .iter()
        .map(|r| (r.to_string(), ProvenanceOrigin::RuntimeInjected))
        .collect();

    if let Some(rules_arr) = doc
        .pointer_mut("/route/rules")
        .and_then(Value::as_array_mut)
    {
        rules_arr.splice(insert_idx..insert_idx, service_rules);
    }

    // 9. Re-validate final graph & referential integrity.
    if let Some(outbounds) = doc.get("outbounds").and_then(Value::as_array) {
        crate::source::validate_graph(outbounds)?;
    }
    if crate::diff_and_guard::verify_referential_integrity(&doc).is_err() {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "服务路由编译后存在未解析的出站或规则引用。",
        )
        .with_code("rule_conflict"));
    }

    // 10. Synchronize serialized pretty JSON, SHA-256, and provenance (T18).
    let compiled_pretty = serde_json::to_string_pretty(&doc).map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "Failed serializing service-routed sing-box JSON",
        )
        .with_detail(e.to_string())
    })?;
    let sha256 = hex::encode(Sha256::digest(compiled_pretty.as_bytes()));

    // Shift base provenance indexes cleanly and mark newly inserted rules as RuntimeInjected.
    let mut provenance = Vec::with_capacity(base.provenance.len() + inserted_count);
    let mut base_route_idx = 0usize;
    for p in &base.provenance {
        if p.section == "route" && base_route_idx == insert_idx {
            for (offset, (sig, origin)) in injected_sigs.drain(..).enumerate() {
                provenance.push(core_model::RuleProvenance {
                    index: insert_idx + offset,
                    section: "route".to_string(),
                    summary: sig,
                    origin,
                });
            }
        }
        let mut entry = p.clone();
        if entry.section == "route" {
            if base_route_idx >= insert_idx {
                entry.index += inserted_count;
            }
            base_route_idx += 1;
        }
        provenance.push(entry);
    }
    for (offset, (sig, origin)) in injected_sigs.into_iter().enumerate() {
        provenance.push(core_model::RuleProvenance {
            index: insert_idx + offset,
            section: "route".to_string(),
            summary: sig,
            origin,
        });
    }

    let generated_global = base.generated_global.as_ref().map(|(idx, target)| {
        let shifted = if *idx >= insert_idx {
            *idx + inserted_count
        } else {
            *idx
        };
        (shifted, target.clone())
    });

    Ok(ServiceRouteCompilation {
        output: CompilationOutput {
            generated_global,
            isolated_chain_tags: base.isolated_chain_tags.clone(),
            compiled_json: doc,
            compiled_pretty,
            sha256,
            provenance,
            diff_from_previous: base.diff_from_previous.clone(),
            warnings: base.warnings.clone(),
        },
        overridden_rules,
        service_outbound_tags,
    })
}

/// A block-only policy or a reused base node has no private outbound.
/// Both still contain the compiler's exact unconditional reject fallback.
pub fn contains_service_plan(doc: &Value) -> bool {
    let rules = doc.pointer("/route/rules").and_then(Value::as_array);
    fn alias(value: &Value) -> bool {
        value.as_str().is_some_and(is_generated_alias)
    }
    fn route_ref(rule: &Value) -> bool {
        alias(&rule["outbound"])
            || rule["rules"]
                .as_array()
                .is_some_and(|rs| rs.iter().any(route_ref))
    }
    // Hostnames, process names and credentials are not routing references.
    if doc["outbounds"].as_array().is_some_and(|nodes| {
        nodes.iter().any(|node| {
            ["tag", "detour", "default"]
                .iter()
                .any(|key| alias(&node[*key]))
                || node["outbounds"]
                    .as_array()
                    .is_some_and(|members| members.iter().any(alias))
        })
    }) || alias(&doc["route"]["final"])
        || rules.is_some_and(|r| r.iter().any(route_ref))
    {
        return true;
    }
    ServiceRouteId::ALL.into_iter().any(|id| {
        domain_regex_pattern(&service_domains(id)).is_ok_and(|pattern| {
            let reject = json!({"domain_regex":[pattern],"action":"reject"});
            rules.is_some_and(|r| r.contains(&reject))
        })
    })
}

/// Verifies that the final staged managed TUN config (`doc`) contains the exact
/// enforcement of `resolved` service routes (with zero stale/orphan internal outbounds,
/// zero selector leakage, valid managed TUN inbounds, and exact rule placement ahead of
/// every forwarding rule). File contents alone cannot attest a recovered process.
pub fn verify_tun_runtime_config(
    doc: &Value,
    resolved: &[ResolvedServiceRoute],
    settings: &AppSettings,
) -> RouteResult<BTreeMap<ServiceRouteId, String>> {
    let fail = |msg: &str| {
        RouteError::new(FailureStage::SchemaGuard, msg).with_code("protection_conflict")
    };
    let outbounds = doc
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("TUN 运行配置缺少出站列表，无法证明服务路由状态。"))?;
    let rules = doc
        .pointer("/route/rules")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("TUN 运行配置缺少路由规则，无法证明服务路由状态。"))?;

    if resolved.is_empty() {
        if contains_service_plan(doc) {
            return Err(fail(
                "检测到残留 TUN 仍包含旧的服务路由规则或出站，拒绝自动接管。",
            ));
        }
        return Ok(BTreeMap::new());
    }

    verify_inbounds(doc, settings, true)?;

    let mut seen_services = HashSet::new();
    for item in resolved {
        if !seen_services.insert(item.service) {
            return Err(fail("服务路由计划包含重复条目。"));
        }
        let _ = validate_and_normalize_domains(&item.domains)?;
    }

    if doc
        .pointer("/route/final")
        .and_then(Value::as_str)
        .is_none_or(|tag| tag.is_empty() || is_service_outbound_tag(tag))
    {
        return Err(fail("TUN 运行配置默认出站无效或指向服务专用出站。"));
    }

    let mut block_tags: HashSet<&str> = HashSet::new();
    let mut actual_svc_outbounds: BTreeMap<&str, &Value> = BTreeMap::new();
    for ob in outbounds {
        let Some(tag) = ob.get("tag").and_then(Value::as_str) else {
            continue;
        };
        if ob.get("type").and_then(Value::as_str) == Some("block") {
            block_tags.insert(tag);
        }
        if matches!(
            ob.get("type").and_then(Value::as_str),
            Some("selector" | "urltest")
        ) && ob
            .get("outbounds")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|m| m.as_str().is_some_and(is_service_outbound_tag))
            })
        {
            return Err(fail("TUN 运行配置中策略组引用了内部服务出站，拒绝接管。"));
        }
        if is_service_outbound_tag(tag) && actual_svc_outbounds.insert(tag, ob).is_some() {
            return Err(fail("TUN 运行配置包含重复的服务专用出站标签。"));
        }
    }

    let mut expected_tags = BTreeMap::new();
    for item in resolved {
        if let ResolvedServiceTarget::FixedOutbound {
            internal_tag,
            outbound,
            source_profile_id,
            original_tag,
        } = &item.target
        {
            let expected_ob = prepare_expected_service_outbound(
                internal_tag,
                outbound,
                source_profile_id,
                original_tag,
                settings,
            )?;
            check_tun_dependencies(&expected_ob)?;
            if let Some(tag) = reusable_tun_node(outbounds, &expected_ob) {
                expected_tags.insert(item.service, tag.to_owned());
                continue;
            }
            let Some(&actual_ob) = actual_svc_outbounds.get(internal_tag.as_str()) else {
                return Err(fail("TUN 运行配置缺少已批准的服务专用出站，拒绝接管。"));
            };
            if actual_ob != &expected_ob {
                return Err(fail(
                    "TUN 运行配置中的服务专用出站与当前批准参数不一致，拒绝接管。",
                ));
            }
            expected_tags.insert(item.service, internal_tag.clone());
        }
    }

    if actual_svc_outbounds.len()
        != expected_tags
            .values()
            .filter(|tag| is_service_outbound_tag(tag))
            .count()
    {
        return Err(fail("TUN 运行配置包含多余的旧服务专用出站，拒绝接管。"));
    }

    let expected_rules = build_per_service_rules(resolved, &expected_tags)?;
    let expected_global_lan = if rules.iter().any(crate::is_global_lan_rule) {
        build_global_lan_service_rules(resolved)?
    } else {
        Vec::new()
    };
    let expected_resolve_rule = expected_global_lan.first();

    let mut matched_at = None;
    for i in 0..=rules.len() {
        if rules[i..].starts_with(&expected_rules) {
            matched_at = Some(i);
            break;
        }
        let Some(rule) = rules.get(i) else {
            break;
        };
        let is_allowed_preamble = is_safe_preamble_or_reject(rule, &block_tags)
            || expected_resolve_rule.is_some_and(|r| r == rule);
        if !is_allowed_preamble {
            return Err(fail(
                "TUN 运行配置在服务路由规则之前存在转发规则，拒绝接管。",
            ));
        }
    }

    let Some(start_idx) = matched_at else {
        return Err(fail("TUN 运行配置缺少完整的服务路由规则，拒绝接管。"));
    };

    if !expected_global_lan.is_empty()
        && !rules[..start_idx]
            .windows(expected_global_lan.len())
            .any(|w| w == expected_global_lan.as_slice())
    {
        return Err(fail(
            "TUN 运行配置缺少服务路由的全局私网防穿透规则，拒绝接管。",
        ));
    }

    crate::source::validate_graph(outbounds)?;
    if crate::diff_and_guard::verify_referential_integrity(doc).is_err() {
        return Err(fail("TUN 运行配置引用完整性校验未通过，拒绝接管。"));
    }

    Ok(expected_tags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_plan_detection_distinguishes_legacy_names_from_generated_routes() {
        let alias = make_internal_outbound_tag(ServiceRouteId::Claude, 7, "fixture");
        let mut doc = json!({"outbounds":[{"tag":"__nr_svc_legacy","password":alias}],
            "route":{"rules":[{"process_name":[alias]}],"final":"__nr_svc_legacy"}});
        assert!(!contains_service_plan(&doc));
        let layout = crate::selection::Layout::from_config(&doc);
        assert!(!layout.is_internal("__nr_svc_legacy"));
        for id in ServiceRouteId::ALL {
            let tag = make_internal_outbound_tag(id, 3, "fixture");
            assert!(contains_service_plan(&json!({"outbounds":[{"tag":tag}]})));
            assert!(contains_service_plan(&json!({"route":{"final":tag}})));
            assert!(contains_service_plan(&json!({"route":{"rules":[
                {"type":"logical","rules":[{"outbound":tag}]}
            ]}})));
            let fallback = domain_regex_pattern(&service_domains(id)).unwrap();
            assert!(contains_service_plan(&json!({"route":{"rules":[
                {"domain_regex":[fallback],"action":"reject"}
            ]}})));
        }
        doc["outbounds"][0]["detour"] = json!(alias);
        assert!(contains_service_plan(&doc));
    }

    use core_model::{AppRouteAction, AppRouteRule, RoutingMode, RuleLabInput};

    fn sample_profile_a() -> String {
        json!({
            "dns": {"servers": [{"type": "local", "tag": "dns"}]},
            "outbounds": [
                {"type": "selector", "tag": "Proxy", "outbounds": ["A1", "A2"]},
                {"type": "http", "tag": "A1", "server": "198.51.100.11", "server_port": 8080},
                {"type": "http", "tag": "A2", "server": "198.51.100.12", "server_port": 8080},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {
                "final": "Proxy",
                "rules": []
            }
        })
        .to_string()
    }

    fn sample_profile_b() -> String {
        json!({
            "outbounds": [
                {"type": "selector", "tag": "ProxyB", "outbounds": ["B1", "A1"]},
                {"type": "socks", "tag": "B1", "server": "203.0.113.21", "server_port": 1080, "username": "u", "password": "secret-b1-only"},
                {"type": "socks", "tag": "A1", "server": "203.0.113.22", "server_port": 1080},
                {"type": "socks", "tag": "Chained", "server": "203.0.113.23", "server_port": 1080, "detour": "B1"},
                {"type": "anytls", "tag": "AnyTLS-B", "server": "203.0.113.24", "server_port": 443, "password": "pw", "tls": {"enabled": true}},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {"final": "ProxyB"}
        })
        .to_string()
    }

    fn compile_a(settings: &AppSettings) -> CompilationOutput {
        crate::compile_profile(
            "prof-a",
            &sample_profile_a(),
            SourceKind::SingBoxJson,
            &[],
            settings,
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn empty_bindings_produce_identical_baseline() {
        let settings = AppSettings::default();
        let base = compile_a(&settings);
        let result = apply_service_routes(&base, &[], &settings).unwrap();
        assert_eq!(result.output.compiled_json, base.compiled_json);
        assert_eq!(result.output.sha256, base.sha256);
    }

    #[test]
    fn mode_branches_direct_reject_and_allow_alias_expansion() {
        let settings = AppSettings {
            app_route_rules: vec![AppRouteRule {
                id: "block-term".into(),
                enabled: true,
                process_name: "Terminal".into(),
                action: AppRouteAction::Block,
                note: None,
            }],
            ..Default::default()
        };
        let base = compile_a(&settings);
        let b_outbounds =
            parse_source_outbounds(&sample_profile_b(), SourceKind::SingBoxJson).unwrap();
        let b1 = b_outbounds.into_iter().find(|o| o["tag"] == "B1").unwrap();
        let internal_tag = make_internal_outbound_tag(ServiceRouteId::Claude, 1, "test");

        let compiled = apply_service_routes(
            &base,
            &[ResolvedServiceRoute {
                service: ServiceRouteId::Claude,
                domains: service_domains(ServiceRouteId::Claude),
                target: ResolvedServiceTarget::FixedOutbound {
                    internal_tag: internal_tag.clone(),
                    outbound: b1,
                    source_profile_id: "prof-b".into(),
                    original_tag: "B1".into(),
                },
            }],
            &settings,
        )
        .unwrap();

        let doc = &compiled.output.compiled_json;

        // 1. Internal service outbound never leaks into GLOBAL or Proxy selectors.
        let layout = crate::selection::Layout::from_config(doc);
        assert!(layout.is_internal(&internal_tag));
        assert!(!layout.global_candidates.contains(&internal_tag));

        // 2. Check Rule, Global, and Direct modes for Claude, anti-examples, OpenAI, and blocked process.
        let trace = |target: &str, mode: RoutingMode, process: Option<&str>| {
            crate::rule_lab::simulate_rule_lab_in_mode(
                doc,
                &compiled.output.provenance,
                &RuleLabInput {
                    target: target.into(),
                    port: Some(443),
                    network: "tcp".into(),
                    process_name: Some(process.unwrap_or("Browser").into()),
                },
                mode,
            )
            .final_outbound
        };

        // Claude goes to dedicated internal outbound in Rule and Global, and is REJECTED in Direct.
        assert_eq!(
            trace("api.anthropic.com", RoutingMode::Rule, None),
            internal_tag
        );
        assert_eq!(trace("claude.ai.", RoutingMode::Global, None), internal_tag);
        assert_eq!(
            trace("api.anthropic.com", RoutingMode::Direct, None),
            "action:reject"
        );

        // Blocked process STILL rejected even for bound Claude!
        assert_eq!(
            trace("api.anthropic.com", RoutingMode::Rule, Some("Terminal")),
            "action:reject"
        );
        assert_eq!(
            trace("api.anthropic.com", RoutingMode::Global, Some("Terminal")),
            "action:reject"
        );

        // Anti-examples and unbound OpenAI / shared OAuth follow original rules!
        assert_eq!(trace("notclaude.ai", RoutingMode::Rule, None), "Proxy");
        assert_eq!(
            trace("claude.ai.example.org", RoutingMode::Global, None),
            "GLOBAL"
        );
        assert_eq!(trace("api.openai.com", RoutingMode::Rule, None), "Proxy");
        assert_eq!(trace("api.openai.com", RoutingMode::Direct, None), "direct");
        assert_eq!(
            trace("oauth2.googleapis.com", RoutingMode::Rule, None),
            "Proxy"
        );

        // 3. Apply Exit Protection Confirm mode with grant aliases and verify:
        //    - OpenAI allow alias in Rule/Global keeps Claude on B1
        //    - OpenAI allow alias in Direct keeps Claude REJECTED
        let mut protected_doc = doc.clone();
        let policy = crate::exit_protection::Policy {
            mode: crate::exit_protection::Mode::Confirm,
            ..Default::default()
        };
        crate::exit_protection::install(&mut protected_doc, &policy, Some("nonce42")).unwrap();
        let rendered = protected_doc.to_string();
        let openai_rule_alias = ExitService::Openai.alias("nonce42", "rule");
        let openai_global_alias = ExitService::Openai.alias("nonce42", "global");
        let openai_direct_alias = ExitService::Openai.alias("nonce42", "direct");
        assert!(rendered.contains(&openai_rule_alias));
        assert!(rendered.contains(&openai_global_alias));
        assert!(rendered.contains(&openai_direct_alias));

        // Verify the expanded service rules contain the OpenAI aliases in BOTH the direct-reject
        // rule and the rule|global-route rule.
        let rules = protected_doc["route"]["rules"].as_array().unwrap();
        let svc_route_rule = rules
            .iter()
            .find(|r| r["outbound"].as_str() == Some(internal_tag.as_str()))
            .expect("service route rule");
        assert!(svc_route_rule.to_string().contains(&openai_rule_alias));
        assert!(svc_route_rule.to_string().contains(&openai_global_alias));
        let svc_direct_reject = rules
            .iter()
            .find(|r| {
                r["action"] == "reject"
                    && r.to_string().contains("anthropic")
                    && r.to_string().contains(&openai_direct_alias)
            })
            .expect("service direct reject rule with alias expansion");
        assert!(svc_direct_reject.to_string().contains(&openai_direct_alias));
    }

    #[test]
    fn rejects_unprovable_post_reject_rule_and_hoists_simple_post_reject() {
        let settings = AppSettings::default();
        // Profile with a dynamic rule_set reject after a forward rule -> must fail closed with rule_conflict.
        let conflict_raw = json!({
            "outbounds": [
                {"type": "http", "tag": "A1", "server": "198.51.100.11", "server_port": 8080},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {
                "final": "A1",
                "rule_set": [{"tag": "dyn-block", "type": "local", "format": "source", "path": "/tmp/x.json"}],
                "rules": [
                    {"domain": ["example.com"], "outbound": "direct"},
                    {"rule_set": ["dyn-block"], "action": "reject"}
                ]
            }
        })
        .to_string();
        let base = crate::compile_profile(
            "prof-conflict",
            &conflict_raw,
            SourceKind::SingBoxJson,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        let b_out = parse_source_outbounds(&sample_profile_b(), SourceKind::SingBoxJson)
            .unwrap()
            .into_iter()
            .find(|o| o["tag"] == "B1")
            .unwrap();
        let err = apply_service_routes(
            &base,
            &[ResolvedServiceRoute {
                service: ServiceRouteId::Claude,
                domains: service_domains(ServiceRouteId::Claude),
                target: ResolvedServiceTarget::FixedOutbound {
                    internal_tag: make_internal_outbound_tag(ServiceRouteId::Claude, 1, "c"),
                    outbound: b_out.clone(),
                    source_profile_id: "prof-b".into(),
                    original_tag: "B1".into(),
                },
            }],
            &settings,
        )
        .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("rule_conflict"));

        // Profile with a simple overlapping domain reject after a forward rule -> hoisted safely.
        let simple_raw = json!({
            "outbounds": [
                {"type": "http", "tag": "A1", "server": "198.51.100.11", "server_port": 8080},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {
                "final": "A1",
                "rules": [
                    {"domain": ["example.com"], "outbound": "direct"},
                    {"domain": ["blocked.anthropic.com"], "action": "reject"}
                ]
            }
        })
        .to_string();
        let base_simple = crate::compile_profile(
            "prof-simple",
            &simple_raw,
            SourceKind::SingBoxJson,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        let internal_tag = make_internal_outbound_tag(ServiceRouteId::Claude, 1, "s");
        let ok = apply_service_routes(
            &base_simple,
            &[ResolvedServiceRoute {
                service: ServiceRouteId::Claude,
                domains: service_domains(ServiceRouteId::Claude),
                target: ResolvedServiceTarget::FixedOutbound {
                    internal_tag: internal_tag.clone(),
                    outbound: b_out,
                    source_profile_id: "prof-b".into(),
                    original_tag: "B1".into(),
                },
            }],
            &settings,
        )
        .unwrap();
        assert_eq!(
            crate::rule_lab::simulate_rule_lab_in_mode(
                &ok.output.compiled_json,
                &ok.output.provenance,
                &RuleLabInput {
                    target: "blocked.anthropic.com".into(),
                    port: Some(443),
                    network: "tcp".into(),
                    process_name: None,
                },
                RoutingMode::Rule,
            )
            .final_outbound,
            "action:reject"
        );
        assert_eq!(
            crate::rule_lab::simulate_rule_lab_in_mode(
                &ok.output.compiled_json,
                &ok.output.provenance,
                &RuleLabInput {
                    target: "api.anthropic.com".into(),
                    port: Some(443),
                    network: "tcp".into(),
                    process_name: None,
                },
                RoutingMode::Rule,
            )
            .final_outbound,
            internal_tag
        );
    }

    #[test]
    fn rejects_lan_shared_inbounds_and_omits_tfo_on_anytls() {
        let lan_settings = AppSettings {
            allow_lan: true,
            ..Default::default()
        };
        let base = compile_a(&lan_settings);
        let b_out = parse_source_outbounds(&sample_profile_b(), SourceKind::SingBoxJson)
            .unwrap()
            .into_iter()
            .find(|o| o["tag"] == "B1")
            .unwrap();
        let err = apply_service_routes(
            &base,
            &[ResolvedServiceRoute {
                service: ServiceRouteId::Claude,
                domains: service_domains(ServiceRouteId::Claude),
                target: ResolvedServiceTarget::FixedOutbound {
                    internal_tag: make_internal_outbound_tag(ServiceRouteId::Claude, 1, "l"),
                    outbound: b_out,
                    source_profile_id: "prof-b".into(),
                    original_tag: "B1".into(),
                },
            }],
            &lan_settings,
        )
        .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("unsupported_dependency"));

        // AnyTLS must NOT get tcp_fast_open auto-injected even when tcp_fast_open is enabled.
        let tfo_settings = AppSettings {
            tcp_fast_open: true,
            ..Default::default()
        };
        let base_tfo = compile_a(&tfo_settings);
        let anytls = parse_source_outbounds(&sample_profile_b(), SourceKind::SingBoxJson)
            .unwrap()
            .into_iter()
            .find(|o| o["tag"] == "AnyTLS-B")
            .unwrap();
        let internal_tag = make_internal_outbound_tag(ServiceRouteId::Claude, 1, "t");
        let compiled = apply_service_routes(
            &base_tfo,
            &[ResolvedServiceRoute {
                service: ServiceRouteId::Claude,
                domains: service_domains(ServiceRouteId::Claude),
                target: ResolvedServiceTarget::FixedOutbound {
                    internal_tag: internal_tag.clone(),
                    outbound: anytls,
                    source_profile_id: "prof-b".into(),
                    original_tag: "AnyTLS-B".into(),
                },
            }],
            &tfo_settings,
        )
        .unwrap();
        let injected = compiled.output.compiled_json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == internal_tag)
            .unwrap();
        assert!(injected.get("tcp_fast_open").is_none());
    }

    #[test]
    fn identity_distinguishes_rename_from_server_or_secret_change() {
        let old_raw = sample_profile_b();
        let catalog = extract_catalog("prof-b", &old_raw, SourceKind::SingBoxJson, &[]).unwrap();
        let b1 = catalog.iter().find(|n| n.tag == "B1").unwrap();
        assert!(b1.selectable);
        // Chained node with detour MUST be rejected in P0.
        let chained = catalog.iter().find(|n| n.tag == "Chained").unwrap();
        assert!(!chained.selectable);

        let node_ref = NodeRef {
            profile_id: "prof-b".into(),
            tag_hint: "B1".into(),
            identity_version: NODE_IDENTITY_VERSION,
            identity_digest: b1.identity_digest.clone().unwrap(),
            source_content_sha256: source_content_sha256(&old_raw),
        };

        // Rename only -> Safe with updated tag_hint.
        let renamed_raw = old_raw.replace("\"B1\"", "\"B1-Renamed\"");
        let res = classify_source_update(
            "prof-b",
            &old_raw,
            &renamed_raw,
            SourceKind::SingBoxJson,
            SourceKind::SingBoxJson,
            &[],
            &[(ServiceRouteId::Claude, &node_ref)],
        );
        match res {
            SourceUpdateClassification::Safe { renamed_tags } => {
                assert_eq!(
                    renamed_tags
                        .get(&ServiceRouteId::Claude)
                        .map(String::as_str),
                    Some("B1-Renamed")
                );
            }
            _ => panic!("rename with identical identity & secrets should be safe"),
        }

        // Password changed in memory -> Breaking!
        let pw_changed = old_raw.replace("secret-b1-only", "secret-b1-rotated");
        let res = classify_source_update(
            "prof-b",
            &old_raw,
            &pw_changed,
            SourceKind::SingBoxJson,
            SourceKind::SingBoxJson,
            &[],
            &[(ServiceRouteId::Claude, &node_ref)],
        );
        assert!(matches!(res, SourceUpdateClassification::Breaking { .. }));

        // Server IP changed -> Breaking!
        let ip_changed = old_raw.replace("203.0.113.21", "203.0.113.99");
        let res = classify_source_update(
            "prof-b",
            &old_raw,
            &ip_changed,
            SourceKind::SingBoxJson,
            SourceKind::SingBoxJson,
            &[],
            &[(ServiceRouteId::Claude, &node_ref)],
        );
        assert!(matches!(res, SourceUpdateClassification::Breaking { .. }));
    }

    #[test]
    fn managed_tun_reuse_requires_exact_unique_credentials_and_transport() {
        let a =
            json!({"tag":"A","type":"http","server":"1.1.1.1","server_port":443,"password":"one"});
        let mut alias = a.clone();
        alias["tag"] = json!("__nr_svc_1");
        assert!(check_tun_dependencies(&alias).is_ok());
        for dep in [
            json!({"tls":{"ech":{"config_path":"/private/test"}}}),
            json!({"plugin":"external"}),
            json!({"bind_interface":"en0"}),
        ] {
            assert!(check_tun_dependencies(&dep).is_err());
        }
        let base = [a.clone()];
        assert_eq!(reusable_tun_node(&base, &alias), Some("A"));
        assert_eq!(reusable_tun_node(&[a.clone(), a], &alias), None);
        for (key, v) in [
            ("password", json!("two")),
            ("detour", json!("B")),
            ("tls", json!({"enabled":true})),
            ("server_port", json!(8443)),
        ] {
            let mut changed = alias.clone();
            changed[key] = v;
            assert_eq!(reusable_tun_node(&base, &changed), None);
        }
    }

    #[test]
    fn managed_tun_compilation_preserves_dns_protection_and_verifies_roundtrip() {
        let settings = AppSettings {
            block_quic: true,
            ..Default::default()
        };
        let rt = crate::RuntimeInjection {
            mixed_port: 7890,
            allow_lan: false,
            clash_api_addr: "127.0.0.1:19090".into(),
            clash_api_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .into(),
            cache_file_path: None,
            enable_tun: true,
            lan_dns: None,
            tun_stack: "mixed".into(),
            routing_mode: RoutingMode::Rule,
        };
        let base_tun = crate::compile_profile(
            "prof-a",
            &sample_profile_a(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            Some(&rt),
            None,
        )
        .unwrap();
        let b1 = parse_source_outbounds(&sample_profile_b(), SourceKind::SingBoxJson)
            .unwrap()
            .into_iter()
            .find(|o| o["tag"] == "B1")
            .unwrap();
        let claude_tag =
            make_internal_outbound_tag(ServiceRouteId::Claude, 1, &rt.clash_api_secret);
        let resolved = vec![
            ResolvedServiceRoute {
                service: ServiceRouteId::Claude,
                domains: service_domains(ServiceRouteId::Claude),
                target: ResolvedServiceTarget::FixedOutbound {
                    internal_tag: claude_tag.clone(),
                    outbound: b1,
                    source_profile_id: "prof-b".into(),
                    original_tag: "B1".into(),
                },
            },
            ResolvedServiceRoute {
                service: ServiceRouteId::Openai,
                domains: service_domains(ServiceRouteId::Openai),
                target: ResolvedServiceTarget::Blocked {
                    reason: Some("blocked".into()),
                },
            },
        ];

        // Non-TUN path MUST still reject TUN inbounds.
        let non_tun_err = apply_service_routes(&base_tun, &resolved, &settings).unwrap_err();
        assert_eq!(non_tun_err.code.as_deref(), Some("protection_conflict"));

        // Managed TUN path succeeds and preserves tun-in hijack-dns, sniff, global_lan, and SR rules.
        let compiled = apply_service_routes_for_tun(&base_tun, &resolved, &settings).unwrap();
        let mut doc = compiled.output.compiled_json.clone();
        assert_eq!(
            compiled.service_outbound_tags.get(&ServiceRouteId::Claude),
            Some(&claude_tag)
        );
        assert_eq!(doc["route"]["rules"][0]["inbound"], "tun-in");
        assert_eq!(doc["route"]["rules"][0]["action"], "hijack-dns");

        // None of the injected SR rules may be misclassified by exit_protection::is_tun_guard.
        for rule in doc["route"]["rules"].as_array().unwrap() {
            assert!(
                !crate::exit_protection::is_tun_guard(rule),
                "SR rule must not match is_tun_guard: {rule}"
            );
        }

        // Apply live TUN Exit Protection on top of the SR-compiled TUN config and verify both
        // routing predictions AND verify_tun_runtime_config!
        let _indexes = crate::exit_protection::install_live_tun(
            &mut doc,
            std::path::Path::new("/tmp/test-tun-exit.json"),
        )
        .unwrap();
        let verified_tags = verify_tun_runtime_config(&doc, &resolved, &settings).unwrap();
        assert_eq!(verified_tags, compiled.service_outbound_tags);

        // Real traffic routing in Rule, Global, and Direct modes:
        let trace = |host: &str, mode: RoutingMode| {
            crate::rule_lab::simulate_rule_lab_in_mode(
                &doc,
                &[],
                &RuleLabInput {
                    target: host.into(),
                    port: Some(443),
                    network: "tcp".into(),
                    process_name: None,
                },
                mode,
            )
            .final_outbound
        };
        assert_eq!(trace("api.anthropic.com", RoutingMode::Rule), claude_tag);
        assert_eq!(trace("claude.ai", RoutingMode::Global), claude_tag);
        assert_eq!(
            trace("api.anthropic.com", RoutingMode::Direct),
            "action:reject"
        );
        assert_eq!(trace("api.openai.com", RoutingMode::Rule), "action:reject");
        assert_eq!(
            trace("api.openai.com", RoutingMode::Global),
            "action:reject"
        );
        assert_eq!(trace("gemini.google.com", RoutingMode::Rule), "Proxy");
        assert_eq!(trace("gemini.google.com", RoutingMode::Global), "GLOBAL");

        // Tamper checks: verify_tun_runtime_config MUST fail closed.
        // 1. Stale SR outbound when store is empty.
        assert!(verify_tun_runtime_config(&doc, &[], &settings).is_err());

        // 2. Modified outbound secret.
        let mut tampered_pw = doc.clone();
        tampered_pw["outbounds"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|o| o["tag"] == claude_tag)
            .unwrap()["password"] = json!("wrong-secret");
        assert!(verify_tun_runtime_config(&tampered_pw, &resolved, &settings).is_err());

        // 3. Forward rule inserted ahead of SR rules.
        let mut tampered_rule = doc.clone();
        tampered_rule["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .insert(
                2,
                json!({"domain_suffix": ["anthropic.com"], "outbound": "direct"}),
            );
        assert!(verify_tun_runtime_config(&tampered_rule, &resolved, &settings).is_err());

        // 4. Extra orphan internal outbound.
        let mut extra_ob = doc.clone();
        extra_ob["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "socks", "tag": "__nr_svc_gemini_deadbeef0000", "server": "203.0.113.99", "server_port": 1080}));
        assert!(verify_tun_runtime_config(&extra_ob, &resolved, &settings).is_err());

        // 5. Custom/duplicate TUN inbound rejected by apply_service_routes_for_tun.
        let mut bad_tun = base_tun.clone();
        bad_tun.compiled_json["inbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "tun", "tag": "extra-tun"}));
        let dup_err = apply_service_routes_for_tun(&bad_tun, &resolved, &settings).unwrap_err();
        assert_eq!(dup_err.code.as_deref(), Some("unsupported_dependency"));
    }
}
