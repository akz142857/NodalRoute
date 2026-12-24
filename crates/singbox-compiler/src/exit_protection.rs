//! The guard belongs to the forwarding plane. A prediction, a past score or
//! an observed connection must never be used as permission to send a packet.
use core_model::{FailureStage, RouteError, RouteResult, RoutingMode, RuleLabInput};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Notify,
    Confirm,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    Openai,
    Claude,
    Gemini,
    Antigravity,
}

// Keep the existing AI routing catalog. Shared Google OAuth is deliberately
// outside the deny scope: it is used by many unrelated apps.
macro_rules! catalog {
    ($($service:ident : $host:literal => [$($domain:literal),+]),+) => {
        pub const CORE_AI_DOMAINS: &[&str] = &[$($($domain,)+)+ "oauth2.googleapis.com"];
        impl Service {
            pub const ALL: [Self; 4] = [$(Self::$service),+];
            pub fn domains(self) -> &'static [&'static str] {
                match self {$(Self::$service => &[$($domain),+]),+}
            }
            pub fn host(self) -> &'static str {
                match self {$(Self::$service => $host),+}
            }
        }
    }
}
catalog! {
    Claude: "api.anthropic.com" => ["anthropic.com","claude.ai","claude.com","claudeusercontent.com"],
    Openai: "api.openai.com" => ["openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com"],
    Gemini: "generativelanguage.googleapis.com" => ["gemini.google.com","aistudio.google.com","generativelanguage.googleapis.com","deepmind.google","labs.google"],
    Antigravity: "cloudcode-pa.googleapis.com" => ["antigravity.google","cloudcode-pa.googleapis.com","daily-cloudcode-pa.googleapis.com","autopush-cloudcode-pa.googleapis.com"]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub mode: Mode,
    pub services: BTreeSet<Service>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Notify,
            services: Service::ALL.into(),
        }
    }
}

impl Policy {
    pub fn domains(&self) -> Vec<&'static str> {
        self.services
            .iter()
            .flat_map(|s| s.domains().iter().copied())
            .collect()
    }
}

impl Service {
    pub fn alias(self, nonce: &str, mode: &str) -> String {
        format!("nr-{nonce}-{}-{mode}", self as u8)
    }

    pub fn matches(self, host: &str) -> bool {
        self.domains().iter().any(|suffix| {
            crate::rule_lab::ends_with_domain_suffix(host.trim_end_matches('.'), suffix)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    Proxy,
    Direct,
    Mixed,
    Unknown,
    Rejected,
}

pub(super) struct Outbounds<'a> {
    by_tag: HashMap<&'a str, &'a Value>,
    known: HashMap<String, PathKind>,
}

impl<'a> Outbounds<'a> {
    pub(super) fn new(doc: &'a Value) -> Self {
        let by_tag = doc["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| Some((o["tag"].as_str()?, o)))
            .collect();
        Self {
            by_tag,
            known: HashMap::new(),
        }
    }

    // A selector may change without any UI event (URLTest, cached selection).
    // Only a non-empty group whose EVERY member is a proxy is proxy-only.
    pub(super) fn kind(&mut self, tag: &str) -> PathKind {
        self.resolve(tag, 0)
    }

    fn resolve(&mut self, tag: &str, depth: u8) -> PathKind {
        if depth > 32 {
            return PathKind::Unknown;
        }
        if let Some(kind) = self.known.get(tag) {
            return *kind;
        }
        let Some(out) = self.by_tag.get(tag).copied() else {
            return PathKind::Unknown;
        };
        self.known.insert(tag.into(), PathKind::Unknown);
        let result = match out["type"].as_str() {
            Some("direct") => PathKind::Direct,
            Some("selector" | "urltest") => match out["outbounds"].as_array() {
                Some(members)
                    if !members.is_empty()
                        && members.iter().all(|s| {
                            s.as_str()
                                .is_some_and(|t| self.resolve(t, depth + 1) == PathKind::Proxy)
                        }) =>
                {
                    PathKind::Proxy
                }
                _ => PathKind::Mixed,
            },
            Some(
                "http" | "socks" | "shadowsocks" | "vmess" | "vless" | "trojan" | "hysteria"
                | "hysteria2" | "tuic" | "anytls" | "shadowtls" | "ssh" | "naive",
            ) => PathKind::Proxy,
            _ => PathKind::Unknown,
        };
        self.known.insert(tag.into(), result);
        result
    }
}

/// Whether every member this tag can currently resolve to is a proxy.
pub fn is_proxy_only(doc: &Value, tag: &str) -> bool {
    Outbounds::new(doc).kind(tag) == PathKind::Proxy
}

/// Classify only concrete outbound tags observed in live connection chains.
/// Selector names and the configured default do not prove where traffic went.
pub fn concrete_paths(doc: &Value) -> HashMap<String, PathKind> {
    let mut out = Outbounds::new(doc);
    for item in doc["outbounds"].as_array().into_iter().flatten() {
        if !matches!(item["type"].as_str(), Some("selector" | "urltest"))
            && (item["type"] != "direct" || item["detour"].is_null())
            && let Some(tag) = item["tag"].as_str()
        {
            out.kind(tag);
        }
    }
    out.known
        .retain(|_, kind| matches!(kind, PathKind::Proxy | PathKind::Direct));
    out.known
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Prediction {
    pub service: Service,
    pub host: &'static str,
    pub path: PathKind,
}

pub fn predict(doc: &Value) -> [Vec<Prediction>; 3] {
    let mut outs = Outbounds::new(doc);
    let simulate = crate::rule_lab::predictor(doc);
    [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct].map(|mode| {
        Service::ALL
            .into_iter()
            .map(|service| {
                let host = service.host();
                let trace = simulate(
                    &RuleLabInput {
                        target: host.into(),
                        port: Some(443),
                        network: "tcp".into(),
                        process_name: None,
                    },
                    mode,
                );
                let path = if trace.final_outbound == "action:reject" {
                    PathKind::Rejected
                } else {
                    outs.kind(&trace.final_outbound)
                };
                Prediction {
                    service,
                    host,
                    path,
                }
            })
            .collect()
    })
}

pub fn mode_name(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Direct => "direct",
        RoutingMode::Global => "global",
        RoutingMode::Rule => "rule",
    }
}

fn invalid() -> RouteError {
    RouteError::new(
        FailureStage::SchemaGuard,
        "出口保护无法安全处理此配置的路由条件，请检查分流覆写。",
    )
}

// Grant aliases are unique per launch. Preserve ALL original route and DNS
// conditions in the alias, including inverted and nested logical conditions.
fn expand_mode(rule: &mut Value, nonce: &str, policy: &Policy) -> RouteResult<()> {
    if let Some(nested) = rule.get_mut("rules").and_then(Value::as_array_mut) {
        for item in nested {
            expand_mode(item, nonce, policy)?;
        }
    }
    let Some(mode_raw) = rule.get("clash_mode").and_then(Value::as_str) else {
        return Ok(());
    };
    let mode = match mode_raw.to_ascii_lowercase().as_str() {
        "rule" => "rule",
        "direct" => "direct",
        "global" => "global",
        _ => return Ok(()),
    };
    let mut modes = vec![json!({"clash_mode":mode})];
    modes.extend(
        policy
            .services
            .iter()
            .map(|s| json!({"clash_mode":s.alias(nonce,mode)})),
    );
    let mut flags = json!({"type":"logical","mode":"or","rules":modes});
    let map = rule.as_object_mut().ok_or_else(invalid)?;
    map.remove("clash_mode");
    let mut action = serde_json::Map::new();
    for name in ACTION_KEYS {
        if let Some(value) = map.remove(*name) {
            action.insert((*name).to_owned(), value);
        }
    }
    let inverted = map.remove("invert");
    if !map.is_empty() {
        flags = json!({"type":"logical","mode":"and","rules":[flags,rule]});
    }
    if let Some(invert) = inverted {
        flags["invert"] = invert;
    }
    flags.as_object_mut().unwrap().extend(action);
    *rule = flags;
    Ok(())
}

const ACTION_KEYS: &[&str] = &[
    "action",
    "outbound",
    "server",
    "method",
    "no_drop",
    "strategy",
    "disable_cache",
    "rewrite_ttl",
    "client_subnet",
    "override_address",
    "override_port",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "udp_disable_domain_unmapping",
    "udp_connect",
    "udp_timeout",
    "udp_fragment",
    "tls_fragment",
    "tls_fragment_fallback_delay",
    "tls_record_fragment",
    "tls_spoof",
    "tls_spoof_method",
    "sniffer",
    "timeout",
    "rcode",
    "answer",
    "ns",
    "extra",
    "domain_resolver",
];

// HTTP CONNECT can carry an explicitly rooted DNS name. Match it at a
// label boundary, with ASCII case folding, including a terminal dot.
fn domain_condition(domains: &[&str]) -> Value {
    let names = domains
        .iter()
        .map(|name| regex::escape(name))
        .collect::<Vec<_>>()
        .join("|");
    json!({"domain_regex": [format!(r"(?i)(^|\.)({names})\.*$")]})
}

// Identify candidate non-leased guards only. The caller must reinstall the
// policy and compare the complete ordered rules before trusting the result.
pub fn is_tun_guard(rule: &Value) -> bool {
    rule["action"] == "reject"
        && rule["type"] == "logical"
        && rule["mode"] == "and"
        && (rule["rules"][0]["rule_set"] == TUN_GUARD
            || rule
                .pointer("/rules/0/domain_regex/0")
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with(r"(?i)(^|\.)(") && s.ends_with(r")\.*$")))
}

pub const TUN_GUARD: &str = "nodalroute-tun-exit";
pub const CHECK_SUFFIX: &str = ".nodalroute-exit.invalid";

/// The only fields that change during a live policy switch are the protected
/// names and the matching revision. The forwarding table stays in place.
pub fn tun_domains(policy: &Policy, revision: &str) -> Value {
    let mut rules = vec![json!({"domain_suffix":format!(".{revision}{CHECK_SUFFIX}")})];
    if policy.mode != Mode::Notify {
        rules.push(domain_condition(&policy.domains()));
    }
    json!({"version": 3, "rules": rules})
}

pub fn install_live_tun(doc: &mut Value, path: &std::path::Path) -> RouteResult<Vec<usize>> {
    let sets = doc["route"]
        .as_object_mut()
        .ok_or_else(invalid)?
        .entry("rule_set")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(invalid)?;
    if sets.iter().any(|s| s["tag"] == TUN_GUARD) {
        return Err(invalid());
    }
    sets.push(json!({"tag":TUN_GUARD,"type":"local","format":"source","path":path}));
    let indexes = install_guard(doc, json!({"rule_set": TUN_GUARD}))?;
    // Both outcomes terminate locally. A probe never falls through to a
    // profile route or DNS lookup, including while the file watcher reloads.
    let rules = doc["route"]["rules"].as_array_mut().ok_or_else(invalid)?;
    rules.insert(0, json!({"domain_suffix":CHECK_SUFFIX,"action":"reject"}));
    rules.insert(
        0,
        json!({"type":"logical","mode":"and","rules":[
        {"domain_suffix":CHECK_SUFFIX},{"rule_set":TUN_GUARD}],"action":"reject"}),
    );
    Ok(indexes.into_iter().map(|i| i + 2).collect())
}

// The kernel evaluates the original condition immediately before a potentially
// unsafe terminal route. Earlier rejects, sniffing, private and process rules
// retain their order. An unmatched protected request cannot fall out to direct.
pub fn install(
    doc: &mut Value,
    policy: &Policy,
    grant_nonce: Option<&str>,
) -> RouteResult<Vec<usize>> {
    if policy.mode == Mode::Notify {
        return Ok(vec![]);
    }
    if policy.services.is_empty() {
        return Err(invalid());
    }
    let guard = if let Some(nonce) = grant_nonce {
        if policy.mode != Mode::Confirm {
            return Err(invalid());
        }
        for key in ["/route/rules", "/dns/rules"] {
            if let Some(rules) = doc.pointer_mut(key).and_then(Value::as_array_mut) {
                for rule in rules {
                    expand_mode(rule, nonce, policy)?;
                }
            }
        }
        let services: Vec<_> = policy
            .services
            .iter()
            .map(|s| {
                let bypass = ["rule", "global", "direct"]
                    .map(|mode| json!({"clash_mode":s.alias(nonce,mode)}));
                json!({"type":"logical","mode":"and","rules":[
                    domain_condition(s.domains()),
                    {"type":"logical","mode":"or","invert":true,"rules":bypass}
                ]})
            })
            .collect();
        json!({"type":"logical","mode":"or","rules":services})
    } else {
        domain_condition(&policy.domains())
    };
    install_guard(doc, guard)
}

fn install_guard(doc: &mut Value, guard: Value) -> RouteResult<Vec<usize>> {
    let mut indexes = Vec::new();
    let reject = |condition: Option<Value>| {
        let mut tests = vec![guard.clone()];
        if let Some(c) = condition {
            tests.push(c);
        }
        json!({"type":"logical","mode":"and","rules":tests,"action":"reject"})
    };
    let mut outs = Outbounds::new(doc);
    let fallback = doc["route"]["final"]
        .as_str()
        .or_else(|| doc["outbounds"][0]["tag"].as_str())
        .unwrap_or("");
    let mut built = Vec::new();
    // Combine contiguous terminal routes. One predicate per run avoids
    // multiplying the domain list and the grant clauses by the size of a feed.
    let mut predicates = Vec::new();
    let mut first = 0;
    let rules = doc["route"]["rules"].as_array().ok_or_else(invalid)?;
    for (index, rule) in rules.iter().enumerate() {
        if matches!(rule["action"].as_str(), None | Some("route" | "bypass"))
            && outs.kind(rule["outbound"].as_str().unwrap_or("")) != PathKind::Proxy
        {
            let mut predicate = rule.clone();
            let fields = predicate.as_object_mut().ok_or_else(invalid)?;
            for k in ACTION_KEYS {
                fields.remove(*k);
            }
            if fields.is_empty() {
                // An unconditional non-proxy rule terminates all remaining traffic;
                // flush any preceding predicates and emit an unconditional guard.
                if !predicates.is_empty() {
                    let condition = if predicates.len() == 1 {
                        predicates.pop().unwrap()
                    } else {
                        json!({"type":"logical","mode":"or","rules":predicates})
                    };
                    indexes.push(built.len());
                    built.push(reject(Some(condition)));
                    predicates.clear();
                }
                indexes.push(built.len());
                built.push(reject(None));
                built.extend_from_slice(&rules[first..=index]);
                first = index + 1;
            } else {
                predicates.push(predicate);
            }
        } else {
            if !predicates.is_empty() {
                let condition = if predicates.len() == 1 {
                    predicates.pop().unwrap()
                } else {
                    json!({"type":"logical","mode":"or","rules":predicates})
                };
                indexes.push(built.len());
                built.push(reject(Some(condition)));
                predicates.clear();
            }
            built.extend_from_slice(&rules[first..=index]);
            first = index + 1;
        }
    }
    if outs.kind(fallback) != PathKind::Proxy {
        indexes.push(built.len());
        built.push(reject(None));
    } else if !predicates.is_empty() {
        indexes.push(built.len());
        built.push(reject(Some(
            json!({"type":"logical","mode":"or","rules":predicates}),
        )));
    }
    built.extend_from_slice(&rules[first..]);
    doc["route"]["rules"] = Value::Array(built);
    Ok(indexes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_nonempty_proven_proxy_groups_are_trusted() {
        let doc = json!({"outbounds":[
            {"type":"direct","tag":"safe-looking"},
            {"type":"socks","tag":"direct"},
            {"type":"urltest","tag":"pool","outbounds":["direct"]},
            {"type":"selector","tag":"good","outbounds":["pool","direct"]},
            {"type":"selector","tag":"mixed","outbounds":["pool","safe-looking"]},
            {"type":"selector","tag":"cycle","outbounds":["cycle"]},
            {"type":"selector","tag":"empty","outbounds":[]}
        ]});
        let mut out = Outbounds::new(&doc);
        assert_eq!(out.kind("good"), PathKind::Proxy);
        assert_eq!(out.kind("safe-looking"), PathKind::Direct);
        for name in ["mixed", "cycle", "empty", "missing"] {
            assert_ne!(out.kind(name), PathKind::Proxy);
        }
    }

    #[test]
    fn preserve_prior_rejections_and_guard_final_even_with_no_explicit_routes() {
        let mut doc = json!({"outbounds":[{"tag":"d","type":"direct"}],"route":{"rules":[
            {"domain":["blocked.openai.com"],"action":"reject"}]}});
        let original = doc.clone();
        assert!(
            install(&mut doc, &Policy::default(), None)
                .unwrap()
                .is_empty()
        );
        assert_eq!(original, doc);
        let confirm = Policy {
            mode: Mode::Confirm,
            ..Default::default()
        };
        assert_eq!(install(&mut doc, &confirm, Some("test")).unwrap(), vec![1]);
        assert_eq!(original["route"]["rules"][0], doc["route"]["rules"][0]);
        // TUN uses no grant aliases, even if confirmation was selected.
        let mut tun = original;
        tun["route"]["rules"] = json!([]);
        assert_eq!(install(&mut tun, &confirm, None).unwrap(), vec![0]);
        assert!(!tun.to_string().contains("clash_mode"));
        assert!(!tun.to_string().contains("oauth2"));
        assert!(Service::Openai.matches("API.OpenAI.com."));
        assert!(!Service::Openai.matches("otheropenai.com"));
        assert!(!Service::Openai.matches("openai.com.example.org"));
    }
}
