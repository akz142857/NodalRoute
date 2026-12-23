//! Conservative proof for a flat, dedicated selector in the applied configuration.
//! Do not infer ownership from an "AI" substring, the public exit IP or /delay.
use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use core_model::{ProxiesSnapshot, RoutingMode, ScoringPolicy};
use serde_json::Value;
use singbox_manager::ClashApiClient;

use super::digest;
use crate::Orchestrator;

/// Never combine samples from incompatible evidence, auth, or scoring versions.
/// The network UUID is fresh on launch and after a network change.
pub(super) fn control_epoch(data: &crate::OrchestratorData) -> String {
    digest((
        "transport-control-v2",
        core_model::EXIT_EVIDENCE_SCHEMA_VERSION,
        data.ai_guard.network.as_bytes(),
        data.intel_auth_generation,
        &data.scoring_policy.policy,
        data.state.settings.scoring_profile_mode,
    ))
}

pub(crate) struct GuardPath {
    pub group: String,
    pub current: String,
    pub members: Vec<String>,
    pub(super) scope: String,
    pub(super) group_id: String,
    pub(super) client: ClashApiClient,
    pub(super) port: u16,
    pub(super) targets: HashMap<String, String>,
    pub(super) observed: HashMap<String, String>,
}

fn values(v: &Value) -> Option<Vec<&str>> {
    if let Some(s) = v.as_str() {
        return Some(vec![s]);
    }
    v.as_array()?.iter().map(Value::as_str).collect()
}

fn contains_ref(v: &Value, target: &str) -> bool {
    match v {
        Value::Array(items) => items.iter().any(|x| contains_ref(x, target)),
        Value::Object(items) => items.iter().any(|(k, x)| {
            (matches!(
                k.as_str(),
                "detour" | "download_detour" | "outbound" | "outbounds"
            ) && values(x).is_some_and(|items| items.contains(&target)))
                || contains_ref(x, target)
        }),
        _ => false,
    }
}

fn domain_matches(host: &str, d: &str) -> bool {
    host == d || host.strip_suffix(d).is_some_and(|s| s.ends_with('.'))
}

fn permits_https_probe(rule: &Value) -> bool {
    let simple_destination = |field: &str| {
        rule.as_object().is_some_and(|r| {
            r.keys()
                .all(|key| key == field || matches!(key.as_str(), "action" | "outbound"))
        })
    };
    if rule["invert"] == true {
        return false;
    }
    // Confirm mode groups equivalent non-Rule branches. An OR is
    // ineligible only if every alternative is, an AND if any one is.
    if rule["type"] == "logical" && let Some(parts) = rule["rules"].as_array() {
        return !parts.is_empty() && match rule["mode"].as_str() {
            Some("or") => parts.iter().all(permits_https_probe),
            Some("and") => parts.iter().any(permits_https_probe),
            _ => false,
        };
    }
    matches!(rule["action"].as_str(), Some("sniff" | "hijack-dns"))
        || rule["clash_mode"].as_str().is_some_and(|m| m.starts_with("nr-"))
        || matches!(rule["clash_mode"].as_str(), Some("direct" | "global"))
        || rule["protocol"] == "quic"
        || (rule["ip_is_private"] == true && simple_destination("ip_is_private"))
        || ((rule["outbound"] == "direct" || rule["outbound"].is_null())
            && simple_destination("ip_cidr")
            && rule["ip_cidr"] == serde_json::json!(["100.64.0.0/10", "fd7a:115c:a1e0::/48"]))
}

// Only accept a simple allowlist of AI domains. If an earlier policy could
// override the result for HTTPS, decline the proof rather than guess.
pub(super) fn bindings(
    config: &Value,
    group: &str,
    members: &[String],
) -> Option<HashMap<String, String>> {
    let rules = config["route"]["rules"].as_array()?;
    if !rules.iter().any(|r| {
        r["outbound"] == group && (!r["domain"].is_null() || !r["domain_suffix"].is_null())
    }) {
        return None;
    }
    let outs = config["outbounds"].as_array()?;
    let by_tag: HashMap<_, _> = outs
        .iter()
        .filter_map(|o| Some((o["tag"].as_str()?, o)))
        .collect();
    let find = |name: &str| by_tag.get(name).copied();
    let selector = find(group)?;
    if selector["type"] != "selector"
        || selector["interrupt_exist_connections"] == true
        || values(&selector["outbounds"])? != members
        || config["route"]["final"]
            .as_str()
            .or_else(|| outs.first()?["tag"].as_str())?
            == group
        || outs.iter().any(|o| contains_ref(o, group))
        || ["dns", "endpoints", "services", "inbounds", "experimental"]
            .iter()
            .any(|key| contains_ref(&config[key], group))
        || contains_ref(&config["route"]["rule_set"], group)
        || members.len() < 2
        || members.iter().any(|name| {
            find(name).is_none_or(|node| {
                !matches!(
                    node["type"].as_str(),
                    Some(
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
                ) || !node["detour"].is_null()
            })
        })
    {
        return None;
    }

    let mut targets = HashMap::new();
    for rule in rules {
        if rule["outbound"] != group {
            if contains_ref(rule, group) {
                return None;
            }
            if targets.is_empty() && !permits_https_probe(rule) {
                return None;
            }
            continue;
        }
        // Multiple independent routing rules can have interposed exceptions.
        if !targets.is_empty()
            || !rule.as_object()?.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "action" | "outbound" | "domain" | "domain_suffix"
                )
            })
            || !matches!(rule["action"].as_str(), None | Some("route"))
        {
            return None;
        }
        let mut addrs = Vec::new();
        for key in ["domain", "domain_suffix"] {
            if rule[key].is_null() {
                continue;
            }
            for domain in values(&rule[key])? {
                if !singbox_compiler::CORE_AI_DOMAINS
                    .iter()
                    .any(|d| domain_matches(domain, d))
                {
                    return None;
                }
                addrs.push((domain, key == "domain_suffix"));
            }
        }
        if addrs.is_empty() {
            return None;
        }
        for service in ScoringPolicy::default_services() {
            for ep in service.endpoints {
                let host = url::Url::parse(&ep.url).ok()?.host_str()?.to_owned();
                if addrs
                    .iter()
                    .any(|(d, suffix)| host == *d || (*suffix && domain_matches(&host, d)))
                {
                    targets.insert(host, ep.url);
                }
            }
        }
        if targets.is_empty() {
            return None;
        }
    }
    (!targets.is_empty()).then_some(targets)
}

async fn live(client: &ClashApiClient) -> Option<ProxiesSnapshot> {
    let mode = tokio::time::timeout(Duration::from_secs(2), client.current_mode()).await.ok()?.ok()?;
    if !mode.eq_ignore_ascii_case("rule") {
        return None;
    }
    client.get_proxies().await.ok()
}

impl GuardPath {
    pub(super) fn node_key(&self, node: &str) -> String {
        digest((&self.scope, node))
    }

    pub(super) fn saw(&self, host: &str) -> bool {
        self.observed.contains_key(host)
    }

    // Re-reading the same connection is fine. Two different connections to
    // the same endpoint during a probe cannot establish which one was ours.
    pub(super) fn observe_connection(
        &mut self,
        c: core_model::ConnectionRecord,
        since: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> bool {
        if !self.targets.contains_key(&c.host) || c.network != "tcp" {
            return true;
        }
        let Ok(start) = DateTime::parse_from_rfc3339(&c.start) else {
            return false;
        };
        if start < since {
            return true;
        }
        if start > now
            || c.id.is_empty()
            || c.destination_port != "443"
            || c.chains.len() != 2
            || !c.chains.contains(&self.group)
            || !c.chains.contains(&self.current)
        {
            return false;
        }
        self.observed.entry(c.host).or_insert_with(|| c.id.clone()) == &c.id
    }

    pub(super) async fn owns(&self, node: &str) -> bool {
        live(&self.client).await.is_some_and(|p| {
            p.groups.iter().any(|g| {
                g.name == self.group
                    && g.now.as_deref() == Some(node)
                    && g.all == self.members
                    && g.is_selector()
            })
        })
    }
}

impl Orchestrator {
    pub(crate) async fn guard_path(&self, route: u64) -> Option<GuardPath> {
        #[cfg(target_os = "macos")]
        if tun_provider::kill_switch::installed() { return None; }
        let (config_path, profile, client, port, epoch) = {
            let data = self.data.read().await;
            if data.eval_route != route
                || data.exit.uncertain
                || data.exit.tun_unverified
                || data.exit.lease.is_some()
                || data.snapshot.routing_mode != RoutingMode::Rule
                || !data.snapshot.kernel_ready
            {
                return None;
            }
            let kernel = data.active_kernel.as_ref()?;
            let policy = &data.scoring_policy.policy;
            // A downloaded policy may change scoring, never automatic probe destinations.
            if !policy.services.is_empty() && policy.services != ScoringPolicy::default_services() {
                return None;
            }
            (
                kernel.config_path.clone(),
                kernel.profile_id.clone(),
                kernel.api_client.clone(),
                kernel.mixed_port,
                control_epoch(&data),
            )
        };
        let raw = tokio::fs::read(config_path).await.ok()?;
        let config: Value = serde_json::from_slice(&raw).ok()?;
        let proxies = live(&client).await?;
        let mut choices = proxies.groups.into_iter().filter_map(|g| {
            if !g.is_selector() || !g.all.contains(g.now.as_ref()?) {
                return None;
            }
            let targets = bindings(&config, &g.name, &g.all)?;
            Some((g, targets))
        });
        let (group, targets) = choices.next()?;
        if choices.next().is_some() {
            return None;
        }
        let group_id = digest((&profile, &group.name));
        // Includes the session nonce, original labels, selected policy and raw runtime bytes
        // (hashing raw bytes directly avoids re-serializing the entire parsed JSON AST).
        let scope = digest((&epoch, &group_id, &raw));
        Some(GuardPath {
            group: group.name,
            current: group.now?,
            members: group.all,
            group_id,
            scope,
            client,
            port,
            targets,
            observed: HashMap::new(),
        })
    }
}

// Piggyback on the normal evaluation. At most three loopback snapshots, no
// additional target requests. Reject old connections, ambiguous or changed paths.
pub(crate) async fn observe<F: Future>(path: &mut Option<GuardPath>, probe: F) -> F::Output {
    let Some(p) = path.as_mut() else {
        return probe.await;
    };
    let since = Utc::now();
    let mut valid = true;
    tokio::pin!(probe);
    let result = 'probe: {
        // Start sampling at 30ms so fast proxies (<120ms) still capture live connection evidence.
        for wait in [30, 140, 420] {
            let batch = async {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                tokio::time::timeout(Duration::from_millis(400), p.client.get_connections()).await
            };
            let snapshot = tokio::select! {
                output = &mut probe => break 'probe output,
                snapshot = batch => snapshot,
            };
            let Ok(Ok(snapshot)) = snapshot else {
                continue;
            };
            let now = Utc::now();
            valid = snapshot
                .connections
                .into_iter()
                .all(|c| p.observe_connection(c, since, now));
            if !valid {
                break;
            }
        }
        probe.await
    };
    if !valid || p.observed.is_empty() || !p.owns(&p.current).await {
        *path = None;
    }
    result
}
