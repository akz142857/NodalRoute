use super::*;
use hyper_util::client::legacy::connect::HttpInfo;
use std::net::SocketAddr;

pub(super) const HOSTS: &[&str] = &[
    #[cfg(test)]
    "profile.example.org",
    #[cfg(test)]
    "control.example.org",
    "claude.ai",
    "api.anthropic.com",
    "chatgpt.com",
    "api.openai.com",
    "gemini.google.com",
    "antigravity.google",
];

#[derive(Clone)]
pub(super) struct Baseline {
    pub rev: String,
    pub measured: Instant,
    pub target: String,
    pub control: String,
    pub group: String,
    pub node: String,
    pub outcome: &'static str,
}
fn classify(status: u16, mitigated: bool, body: &str) -> &'static str {
    if mitigated {
        return "cf_mitigated";
    }
    let lower = body.to_ascii_lowercase();
    if [
        "unsupported_country",
        "country_not_supported",
        "user location is not supported",
        "not available in your country",
        "not available in your region",
        "not available in your location",
        "access from your country",
        "restricted territory",
        "geo_blocked",
    ]
    .iter()
    .any(|x| lower.contains(x))
    {
        return "geo_blocked";
    }
    match status {
        200..=299 => "reachable",
        401 => "auth_required",
        403 => "forbidden",
        429 => "rate_limited",
        500..=599 => "server_error",
        _ => "inconclusive",
    }
}
pub(super) fn good(outcome: &str) -> bool {
    matches!(outcome, "reachable" | "auth_required")
}
pub(super) fn repairable(before: &str) -> bool {
    // An anonymous challenge can coexist with a working signed-in session.
    // Never use it to propose changing that session's exit.
    matches!(
        before,
        "forbidden" | "geo_blocked" | "transport" | "server_error"
    )
}
pub(super) fn resolved(before: &str, after: &str) -> bool {
    repairable(before) && good(after)
}
// Only a verified path with a healthy control produces a baseline. This
// describes what the measurement supports, never permission to apply it.
fn evidence_for(baseline: Option<&Baseline>) -> Option<&'static str> {
    let outcome = baseline?.outcome;
    if good(outcome) {
        Some("set_app_proxy")
    } else if repairable(outcome) {
        Some("select_node")
    } else {
        None
    }
}
fn endpoint(host: &str) -> String {
    let path = if matches!(host, "api.openai.com" | "api.anthropic.com") {
        "/v1/models"
    } else {
        "/"
    };
    format!("https://{host}{path}")
}
// Never export socket identity or executable paths to the caller.
#[derive(PartialEq, Eq)]
struct Observation {
    id: String,
    local: SocketAddr,
    desktop: bool,
}
impl Observation {
    fn read(row: &core_model::ConnectionRecord, desktop: Option<&Path>) -> Option<Self> {
        let ip = row
            .source_ip
            .parse::<std::net::IpAddr>()
            .ok()?
            .to_canonical();
        let port = row.source_port.parse::<u16>().ok()?;
        if !ip.is_loopback() || port == 0 || row.id.is_empty() {
            return None;
        }
        Some(Self {
            id: row.id.clone(),
            local: SocketAddr::new(ip, port),
            desktop: desktop.is_some_and(|exe| row.process.as_deref().map(Path::new) == Some(exe)),
        })
    }

    fn matches(&self, outcome: &str, socket: Option<SocketAddr>) -> bool {
        match socket {
            Some(addr) => self.local == SocketAddr::new(addr.ip().to_canonical(), addr.port()),
            // A failed CONNECT or TLS handshake has no HTTP response. Only
            // accept a unique connection attributed to this desktop binary.
            None => outcome == "transport" && self.desktop,
        }
    }
}

async fn fetch(c: reqwest::Client, host: &str) -> (&'static str, Option<SocketAddr>) {
    let Ok(mut response) = c.get(endpoint(host)).send().await else {
        return ("transport", None);
    };
    let local = response
        .extensions()
        .get::<HttpInfo>()
        .map(HttpInfo::local_addr);
    let status = response.status().as_u16();
    let mitigated = response.headers().contains_key("cf-mitigated");
    if mitigated {
        return (classify(status, true, ""), local);
    }
    let mut buf = vec![];
    while buf.len() < 16384 {
        match response.chunk().await {
            Ok(Some(chunk)) => buf.extend_from_slice(&chunk[..chunk.len().min(16384 - buf.len())]),
            Ok(None) => break,
            Err(_) => return ("inconclusive", local),
        }
    }
    (
        classify(status, mitigated, &String::from_utf8_lossy(&buf)),
        local,
    )
}

pub(super) fn leaf(doc: &Value, name: &str) -> bool {
    doc["outbounds"].as_array().is_some_and(|items| {
        items.iter().any(|n| {
            n["tag"] == name
                && n["detour"].is_null()
                && matches!(
                    n["type"].as_str(),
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
                            | "naive"
                    )
                )
        })
    })
}
fn values(v: &Value) -> Option<Vec<&str>> {
    if let Some(s) = v.as_str() {
        return Some(vec![s]);
    }
    v.as_array()?.iter().map(|v| v.as_str()).collect()
}
// A simulated route is insufficient to authorize an outbound request. Reject
// earlier opaque rules (rule sets, logical expressions, CIDRs, rewrites).
pub(super) fn safe_target(doc: &Value, host: &str, process: Option<&str>) -> Option<String> {
    for r in doc["route"]["rules"].as_array()? {
        if r["invert"] == true {
            return None;
        }
        if matches!(r["action"].as_str(), Some("sniff" | "hijack-dns"))
            || matches!(r["protocol"].as_str(), Some("dns" | "quic"))
            || r["clash_mode"]
                .as_str()
                .is_some_and(|m| m == "direct" || m == "global" || m.starts_with("nr-"))
        {
            continue;
        }
        if singbox_compiler::is_global_lan_rule(r)
            || singbox_compiler::is_stale_fakeip_guard(r)
            || r["ip_is_private"] == true
            || r["ip_cidr"] == json!(["100.64.0.0/10", "fd7a:115c:a1e0::/48"])
        {
            continue;
        }
        if !r["process_name"].is_null() {
            let names = values(&r["process_name"])?;
            if !names.iter().any(|n| {
                process.is_some_and(|p| p.eq_ignore_ascii_case(n))
                    || process.is_none() && n.to_lowercase().contains("nodalroute")
            }) {
                continue;
            }
        }
        if !r.as_object()?.keys().all(|k| {
            matches!(
                k.as_str(),
                "action" | "domain" | "domain_suffix" | "process_name" | "outbound"
            )
        }) {
            return None;
        }
        let mut matched = r["domain"].is_null() && r["domain_suffix"].is_null();
        for key in ["domain", "domain_suffix"] {
            if !r[key].is_null() {
                matched |= values(&r[key])?.iter().any(|d| {
                    let d = d.trim_start_matches('.');
                    host.eq_ignore_ascii_case(d)
                        || key == "domain_suffix"
                            && host.ends_with(&format!(".{}", d.to_lowercase()))
                });
            }
        }
        if matched {
            if !matches!(r["action"].as_str(), None | Some("route")) {
                return None;
            }
            return r["outbound"].as_str().map(str::to_owned);
        }
    }
    doc["route"]["final"].as_str().map(str::to_owned)
}
pub(super) fn exact(c: &core_model::ConnectionRecord, group: &str, node: &str) -> bool {
    c.chains.len() == 2 && c.chains.iter().any(|n| n == group) && c.chains.iter().any(|n| n == node)
}
impl Access {
    pub(super) async fn run_check(&self, jid: &str, spec: &Value) -> Result<(&'static str, Value)> {
        let (owner, rev, target, control) = {
            let mut s = self.0.state.lock().await;
            if s.last_check
                .is_some_and(|t| t.elapsed() < Duration::from_secs(15))
            {
                return Err("cooldown");
            }
            s.last_check = Some(Instant::now());
            let owner = s
                .jobs
                .iter()
                .find(|j| j.id == jid)
                .ok_or("expired")?
                .owner
                .clone();
            (
                owner,
                spec["expected_revision"].as_str().ok_or("invalid")?,
                spec["target"].as_str().ok_or("invalid")?,
                spec["control"].as_str().ok_or("invalid")?,
            )
        };
        let (b, mut result) = self.measure(&owner, rev, target, control).await?;
        result["evidence_for"] = json!(evidence_for(b.as_ref()));
        if let Some(baseline) = &b {
            result["verified_group_ref"] = json!(tools::reference(rev, "out", &baseline.group));
            result["verified_node_ref"] = json!(tools::reference(rev, "out", &baseline.node));
        }
        if let Some(j) = self
            .0
            .state
            .lock()
            .await
            .jobs
            .iter_mut()
            .find(|j| j.id == jid)
        {
            j.baseline = b
        }
        Ok(("checked", result))
    }
    pub(super) async fn measure(
        &self,
        owner: &str,
        rev: &str,
        target: &str,
        control: &str,
    ) -> Result<(Option<Baseline>, Value)> {
        if !HOSTS.contains(&target) || !HOSTS.contains(&control) || target == control {
            return Err("invalid_target");
        }
        let app = &self.0.orch;
        let (epoch, Some(port), [true, true]) = app
            .public_probe_hosts([Some(target), Some(control)])
            .await
            .map_err(|_| "private_or_busy")?
        else {
            return Err("private_or_offline");
        };
        let (doc, api) = {
            let g = app.data.read().await;
            if self.revision(&g, owner) != rev || epoch != g.eval_route {
                return Err("stale");
            }
            if g.snapshot.routing_mode != RoutingMode::Rule {
                return Err("rule_mode_required");
            }
            g.check_ai_probe(None, Some(port))
                .map_err(|_| "protected")?;
            let k = g.active_kernel.as_ref().ok_or("normal_kernel_required")?;
            (repair::doc(&k.config_path)?, k.api_client.clone())
        };
        if !api
            .current_mode()
            .await
            .is_ok_and(|m| m.eq_ignore_ascii_case("rule"))
        {
            return Err("mode_changed");
        }
        let group = safe_target(&doc, target, None).ok_or("unproven_route")?;
        if safe_target(&doc, control, None).as_deref() != Some(&group) {
            return Err("different_paths");
        }
        let proxies = app.get_proxies().await.map_err(|_| "offline")?;
        let node = proxies
            .groups
            .iter()
            .find(|g| g.name == group && g.is_selector())
            .and_then(|g| g.now.clone())
            .filter(|n| leaf(&doc, n))
            .ok_or("flat_selector_required")?;
        let proxy =
            reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(|_| "offline")?;
        let builder = reqwest::Client::builder();
        #[cfg(test)]
        let builder = if let Some(cert) = &self.0.cert {
            builder.add_root_certificate(cert.clone())
        } else {
            builder
        };
        let client = builder
            .no_proxy()
            .proxy(proxy)
            .timeout(Duration::from_secs(7))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(net_probe::PROBE_USER_AGENT)
            .build()
            .map_err(|_| "offline")?;
        if self.rev(owner).await != rev {
            return Err("stale");
        }
        let start = Utc::now();
        let probes = async { tokio::join!(fetch(client.clone(), target), fetch(client, control)) };
        tokio::pin!(probes);
        let desktop = std::env::current_exe().ok();
        let mut seen: [Option<Observation>; 2] = [None, None];
        let mut valid = true;
        let mut polls = 0;
        let ((outcome, target_socket), (comparison, control_socket)) = loop {
            if polls == 12 {
                break probes.await;
            }
            let pause = match polls {
                0 => 30,
                1 => 90,
                2 => 180,
                _ => 550,
            };
            polls += 1;
            let batch = tokio::select! {
                result = &mut probes => break result,
                batch = async {
                    tokio::time::sleep(Duration::from_millis(pause)).await;
                    api.get_connections().await
                } => batch,
            };
            let Ok(batch) = batch else { continue };
            for c in batch.connections {
                let Some(idx) = [target, control].iter().position(|h| *h == c.host) else {
                    continue;
                };
                if c.destination_port != "443" || c.network != "tcp" {
                    continue;
                }
                let Ok(time) = chrono::DateTime::parse_from_rfc3339(&c.start) else {
                    valid = false;
                    continue;
                };
                if time < start {
                    continue;
                }
                let Some(connection) = Observation::read(&c, desktop.as_deref()) else {
                    valid = false;
                    continue;
                };
                valid &= time <= Utc::now()
                    && exact(&c, &group, &node)
                    && seen[idx].as_ref().is_none_or(|old| *old == connection);
                seen[idx] = Some(connection);
            }
        };
        if self.rev(owner).await != rev {
            return Err("stale");
        }
        let proven = valid
            && seen[0]
                .as_ref()
                .is_some_and(|c| c.matches(outcome, target_socket))
            && seen[1]
                .as_ref()
                .is_some_and(|c| c.matches(comparison, control_socket))
            && repair::owns(&api, &group, &node).await;
        if self.rev(owner).await != rev {
            return Err("stale");
        }
        let b = (proven && good(comparison)).then(|| Baseline {
            rev: rev.to_owned(),
            measured: Instant::now(),
            target: target.into(),
            control: control.into(),
            group,
            node,
            outcome,
        });
        Ok((
            b,
            json!({"expected_revision":rev,"network_epoch":epoch,"observed_at":Utc::now(),"target":target,"control":control,"target_status":outcome,"control_status":comparison,"same_path_verified":proven,"source":"https_and_controller"}),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unrelated_connections_cannot_prove_a_probe_path() {
        let mut row: core_model::ConnectionRecord = serde_json::from_value(json!({
            "id":"test", "source_ip":"::ffff:127.0.0.1","source_port":"32000",
            "host":"claude.ai","destination_ip":"","destination_port":"443","network":"tcp",
            "process":"/other","rule":"","rule_payload":"","chains":["A","Choice"],
            "upload":0,"download":0,"start":Utc::now()
        }))
        .unwrap();
        let desktop = Some(Path::new("/desktop"));
        let observed = Observation::read(&row, desktop).unwrap();
        let socket = Some("127.0.0.1:32000".parse().unwrap());
        assert!(observed.matches("reachable", socket));
        assert!(!observed.matches("reachable", Some("127.0.0.1:32001".parse().unwrap())));
        assert!(!observed.matches("transport", None));
        row.process = Some("/desktop".into());
        let owned = Observation::read(&row, desktop).unwrap();
        assert!(owned.matches("transport", None));
        assert!(!owned.matches("reachable", None));
        row.source_ip = "192.0.2.1".into();
        assert!(Observation::read(&row, desktop).is_none());
    }

    #[test]
    fn anonymous_challenge_is_not_evidence_for_a_route_change() {
        let b = Baseline {
            rev: "test".into(),
            measured: Instant::now(),
            target: "claude.ai".into(),
            control: "control.example.org".into(),
            group: "Choice".into(),
            node: "A".into(),
            outcome: classify(403, true, ""),
        };
        assert_eq!(b.outcome, "cf_mitigated");
        assert_eq!(evidence_for(Some(&b)), None);
        assert!(!repairable(b.outcome));
        assert!(!resolved(b.outcome, "reachable"));
        assert!(!resolved("transport", b.outcome));
    }

    #[test]
    fn no_false_recovery_for_denials_redirects_or_challenges() {
        for before in ["geo_blocked", "forbidden", "transport"] {
            for after in [
                classify(403, false, ""),
                classify(200, true, ""),
                classify(200, false, "unsupported_country"),
                classify(302, false, ""),
                classify(429, false, ""),
            ] {
                assert!(!resolved(before, after));
            }
            assert!(resolved(before, classify(200, false, "")));
        }
        assert!(!resolved("reachable", "reachable"));
    }
    #[test]
    fn decline_unknown_earlier_rules_and_mixed_paths() {
        let mut v = json!({"route":{"final":"Proxy","rules":[{"domain_suffix":["claude.ai"],"outbound":"direct"}]}});
        assert_eq!(
            safe_target(&v, "api.claude.ai", None).as_deref(),
            Some("direct")
        );
        assert_eq!(
            safe_target(&v, "notclaude.ai", None).as_deref(),
            Some("Proxy")
        );
        v["route"]["rules"][0] = json!({"rule_set":"unknown","outbound":"direct"});
        assert_eq!(safe_target(&v, "claude.ai", None), None);
    }
}
