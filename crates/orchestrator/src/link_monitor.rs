//! Route-scoped health for the overview and tray. No AI calls or node changes.
use super::{
    AppSettings, KernelState, Orchestrator, OrchestratorData, RoutingMode, TunState, tun_session,
};
use chrono::Utc;
use core_model::probe::{LinkCheck, LinkCondition, LinkHealth, LinkSource, LinkStatus, LinkTiming};
use hyper_util::client::legacy::connect::HttpInfo;
use singbox_compiler::exit_protection::PathKind;
use singbox_manager::clash_api::ProbeConnection;
use std::{collections::HashMap, net::SocketAddr, time::Duration};
use tokio::time::{Instant, sleep, timeout};

#[derive(Clone, Copy)]
struct Target {
    host: &'static str,
    url: &'static str,
    status: u16,
}

const APPLE: Target = Target {
    host: "www.apple.com",
    url: "https://www.apple.com/library/test/success.html",
    status: 200,
};
const GOOGLE: Target = Target {
    host: "www.gstatic.com",
    url: "https://www.gstatic.com/generate_204",
    status: 204,
};
const CLOUDFLARE: Target = Target {
    host: "www.cloudflare.com",
    url: "https://www.cloudflare.com/cdn-cgi/trace",
    status: 200,
};

pub(super) fn targets_changed(old: &AppSettings, new: &AppSettings) -> bool {
    [APPLE, GOOGLE, CLOUDFLARE].iter().any(|t| {
        singbox_compiler::is_protected_dns_name(old, t.host)
            != singbox_compiler::is_protected_dns_name(new, t.host)
    })
}

impl OrchestratorData {
    fn link_port(&self) -> Option<u16> {
        if self.state.settings.link_monitor_enabled != Some(true)
            || self.snapshot.tun_issue.is_some()
        {
            return None;
        }
        match self.snapshot.tun {
            TunState::Disabled | TunState::Error { .. } if self.snapshot.kernel_ready => {
                self.proxy_port()
            }
            TunState::Active { .. } if self.snapshot.tun_proxy_ready => self.proxy_port(),
            _ => None,
        }
    }

    pub(super) fn reset_link(&mut self) {
        self.link_epoch = self.link_epoch.wrapping_add(1);
        self.link_check = None;
        self.link_health = self.link_port().and_then(|port| {
            let source = match (&self.snapshot.tun, &self.snapshot.kernel) {
                (
                    TunState::Active {
                        pid,
                        interface_name,
                        ..
                    },
                    _,
                ) => LinkSource::Tun {
                    pid: *pid,
                    interface_name: interface_name.clone(),
                },
                (
                    _,
                    KernelState::Running {
                        pid, started_at, ..
                    },
                ) => LinkSource::Kernel {
                    pid: *pid,
                    started_at: *started_at,
                },
                _ => return None,
            };
            Some(LinkHealth {
                condition: LinkCondition::Checking,
                checked_at: Utc::now(),
                mode: self.snapshot.routing_mode,
                source,
                port,
                host: None,
                samples: Vec::new(),
            })
        });
    }
}

fn classify(direct: Probe, proxy: Probe) -> Option<LinkStatus> {
    use Probe::*;
    match (direct, proxy) {
        (VerifiedResponse(_), VerifiedResponse(_)) => Some(LinkStatus::Reachable),
        (VerifiedResponse(_), Unavailable) => Some(LinkStatus::ProxyFailed),
        (Unavailable, VerifiedResponse(_)) => Some(LinkStatus::DirectFailed),
        (Unavailable, Unavailable) => Some(LinkStatus::BothFailed),
        _ => None,
    }
}

/// Rule mode may legitimately select a site-specific exit. Global mode must
/// actually traverse the applied global outbound before we can grade it.
pub(super) struct LinkPaths {
    kinds: HashMap<String, PathKind>,
    rule: Option<String>,
    global: Option<String>,
}

impl LinkPaths {
    pub(super) fn from_config(doc: &serde_json::Value) -> Self {
        let rule = doc["route"]["final"]
            .as_str()
            .or_else(|| doc["outbounds"][0]["tag"].as_str());
        let global = doc["route"]["rules"].as_array().and_then(|rules| {
            rules.iter().find(|r| {
                r["clash_mode"] == "global"
                    && (r["action"].is_null() || r["action"] == "route")
                    && r.as_object().is_some_and(|obj| {
                        obj.keys()
                            .all(|key| matches!(key.as_str(), "clash_mode" | "action" | "outbound"))
                    })
            })?["outbound"]
                .as_str()
        });
        Self {
            kinds: singbox_compiler::exit_protection::concrete_paths(doc),
            rule: rule.map(str::to_owned),
            global: global.map(str::to_owned),
        }
    }
}

struct Request {
    host: &'static str,
    latency: u64,
    local: SocketAddr,
    remote: SocketAddr,
}

impl Request {
    // Never attribute a browser's request for the same host to our probe.
    fn route<'a>(&self, rows: &'a [ProbeConnection], tun: bool) -> Option<&'a [String]> {
        let mut matched = rows.iter().filter(|row| {
            let Some(m) = &row.metadata else { return false };
            let inbound = m.inbound.split('/').next().unwrap_or("");
            m.network.eq_ignore_ascii_case("tcp")
                && m.destination_port == 443
                && m.source_port == self.local.port()
                && m.source_ip.parse() == Ok(self.local.ip())
                && if tun {
                    inbound.eq_ignore_ascii_case("tun")
                        && match m.host.as_deref() {
                            Some("") | None => {
                                m.destination_ip.as_deref().and_then(|s| s.parse().ok())
                                    == Some(self.remote.ip())
                            }
                            Some(host) => host.eq_ignore_ascii_case(self.host),
                        }
                } else {
                    inbound.eq_ignore_ascii_case("mixed") && m.host.as_deref() == Some(self.host)
                }
        });
        let chain = matched.next()?.chains.as_deref()?;
        (matched.next().is_none() && !chain.is_empty()).then_some(chain)
    }
}

struct Clients {
    routed: reqwest::Client,
    direct: Option<reqwest::Client>,
}

impl Clients {
    fn new(port: u16, interface: Option<&str>, compare: bool) -> Option<Self> {
        let base = || {
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(4))
        };
        // Keep this round's sockets open until the single /connections read.
        // Expire them before the next poll. A retry uses a fresh client.
        let mut builder = base().pool_idle_timeout(Duration::from_secs(6));
        if let Some(interface) = interface {
            // A normal system request could miss the tunnel. Never silently
            // fall back to the default interface when binding isn't supported.
            #[cfg(target_os = "macos")]
            {
                builder = builder.interface(interface);
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = interface;
                return None;
            }
        } else {
            builder = builder.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).ok()?);
        }
        Some(Self {
            routed: builder.build().ok()?,
            direct: if compare && interface.is_none() {
                base().pool_max_idle_per_host(0).build().ok()
            } else {
                None
            },
        })
    }
}

// Only transport failures count toward an outage. An unexpected server
// response, a skipped target or missing local socket info is inconclusive.
enum Probe {
    VerifiedResponse(Request),
    Unavailable,
    Inconclusive,
}

async fn request(client: &reqwest::Client, target: Target) -> Probe {
    let start = Instant::now();
    let Ok(response) = client.get(target.url).send().await else {
        return Probe::Unavailable;
    };
    if response.status().as_u16() != target.status {
        return Probe::Inconclusive;
    }
    let Some(info) = response.extensions().get::<HttpInfo>() else {
        return Probe::Inconclusive;
    };
    let result = Request {
        host: target.host,
        latency: start.elapsed().as_millis() as u64,
        local: info.local_addr(),
        remote: info.remote_addr(),
    };
    // Finish small responses so HTTP/1.1 sockets stay observable. Never store bodies.
    let mut response = response;
    let mut size = 0;
    loop {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(_) => return Probe::Inconclusive,
        };
        size += chunk.len();
        if size > 8192 {
            return Probe::Inconclusive;
        }
    }
    Probe::VerifiedResponse(result)
}

struct Measurement {
    host: &'static str,
    chain: Vec<String>,
    latency: u64,
    partial: bool,
}

struct Outcome {
    checked_at: chrono::DateTime<Utc>,
    condition: LinkCondition,
    measurement: Option<Measurement>,
    comparison: Option<LinkStatus>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Checks {
    health: bool,
    comparison: bool,
}

impl Checks {
    const ALL: Self = Self {
        health: true,
        comparison: true,
    };
}

impl Outcome {
    fn empty(condition: LinkCondition) -> Self {
        Self {
            checked_at: Utc::now(),
            condition,
            measurement: None,
            comparison: None,
        }
    }

    fn retry(&self) -> Checks {
        Checks {
            health: matches!(
                self.condition,
                LinkCondition::Failed | LinkCondition::PortUnavailable
            ),
            comparison: self.comparison.is_some_and(|s| s != LinkStatus::Reachable),
        }
    }

    // The Apple comparison must never replace a completed route measurement.
    fn confirm(mut self, second: Option<Self>) -> Self {
        let retry = self.retry();
        let second = second.unwrap_or_else(|| Self::empty(LinkCondition::Unknown));
        if retry.health {
            self.checked_at = second.checked_at;
            self.condition = if second.retry().health && second.condition != self.condition {
                LinkCondition::Unknown
            } else {
                second.condition
            };
            self.measurement = second.measurement;
        }
        if retry.comparison {
            self.comparison = second
                .comparison
                .filter(|&s| Some(s) == self.comparison || s == LinkStatus::Reachable);
        }
        self
    }
}

fn evaluate(
    mode: RoutingMode,
    tun: bool,
    probes: &[Probe],
    rows: &[ProbeConnection],
    paths: &LinkPaths,
) -> Outcome {
    let wanted = if mode == RoutingMode::Direct {
        PathKind::Direct
    } else {
        PathKind::Proxy
    };
    let mut direct = false;
    let primary = match mode {
        RoutingMode::Rule => paths.rule.as_ref(),
        RoutingMode::Global => paths.global.as_ref(),
        RoutingMode::Direct => None,
    };
    let partial = probes
        .iter()
        .any(|p| !matches!(p, Probe::VerifiedResponse(_)));
    let mut fallback = None;
    for probe in probes {
        let Probe::VerifiedResponse(result) = probe else {
            continue;
        };
        let Some(chain) = result.route(rows, tun) else {
            continue;
        };
        let mut kinds = chain.iter().filter_map(|tag| paths.kinds.get(tag));
        let Some(&kind) = kinds.next() else { continue };
        if kinds.any(|&other| other != kind) {
            continue;
        }
        direct |= kind == PathKind::Direct;
        if kind == wanted {
            let measured = Outcome {
                measurement: Some(Measurement {
                    host: result.host,
                    chain: chain.to_vec(),
                    latency: result.latency,
                    partial,
                }),
                ..Outcome::empty(LinkCondition::Healthy)
            };
            if primary.is_some_and(|tag| chain.contains(tag)) || mode == RoutingMode::Direct {
                return measured;
            }
            if mode == RoutingMode::Rule {
                fallback.get_or_insert(measured);
            }
        }
    }
    if let Some(verified) = fallback {
        return verified;
    }
    Outcome::empty(if direct {
        LinkCondition::DirectOnly
    } else {
        LinkCondition::Unverified
    })
}

#[derive(Default)]
struct History {
    chain: Vec<String>,
    stable: u8,
}

impl History {
    fn record(&mut self, health: &mut LinkHealth, result: Outcome) {
        let age = result.checked_at - health.checked_at;
        health.checked_at = result.checked_at;
        health.condition = result.condition;
        let Some(m) = result.measurement else {
            health.samples.clear();
            health.host = None;
            *self = Self::default();
            return;
        };
        if self.chain != m.chain
            || health.host.as_deref() != Some(m.host)
            || !(chrono::Duration::zero()..=chrono::Duration::seconds(90)).contains(&age)
        {
            self.stable = 0;
            health.samples.clear();
        }
        health.host = Some(m.host.into());
        self.chain = m.chain;
        let variation_ms = health
            .samples
            .first()
            .map(|s| s.latency_ms.abs_diff(m.latency));
        self.stable = if !m.partial && variation_ms.is_some_and(|v| v <= 35) {
            self.stable.saturating_add(1)
        } else {
            0
        };
        health.samples.insert(
            0,
            LinkTiming {
                latency_ms: m.latency,
                variation_ms,
                partial: m.partial,
            },
        );
        health.samples.truncate(3);
    }
}

impl Orchestrator {
    async fn link_changed(&self, epoch: u64) {
        let mut rx = self.watch_eval_state();
        while self.data.read().await.link_epoch == epoch {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    async fn link_allowed(&self, epoch: u64, port: u16, target: Target) -> bool {
        let Ok((_, Some(active))) = self.public_probe_context(target.host).await else {
            return false;
        };
        let data = self.data.read().await;
        active == port
            && data.link_epoch == epoch
            && data.link_port() == Some(port)
            && data.check_ai_probe(Some(target.host), Some(port)).is_ok()
    }

    async fn sample_link(
        &self,
        epoch: u64,
        clients: &mut Option<Clients>,
        checks: Checks,
    ) -> Option<Outcome> {
        let (port, mode, interface, controller, paths) = {
            let data = self.data.read().await;
            if data.link_epoch != epoch {
                return None;
            }
            let (interface, plan) = match &data.snapshot.tun {
                TunState::Active { interface_name, .. } => {
                    (Some(interface_name.clone()), data.exit.tun.as_ref())
                }
                _ => (None, data.exit.user.as_ref()),
            };
            (
                data.link_port()?,
                data.snapshot.routing_mode,
                interface,
                data.proxy_client().ok()?,
                plan.map(|p| p.link_paths.clone()),
            )
        };
        if !matches!(
            timeout(Duration::from_secs(1), tun_session::mixed_ready(port)).await,
            Ok(Some(()))
        ) {
            return Some(Outcome::empty(LinkCondition::PortUnavailable));
        }
        let tun = interface.is_some();
        let compare = !tun && mode != RoutingMode::Direct;
        let first = if mode == RoutingMode::Direct {
            APPLE
        } else {
            GOOGLE
        };
        // public_probe_context uses try_lock. Check sequentially to avoid self contention.
        let a = checks.health && self.link_allowed(epoch, port, first).await;
        let b = checks.health && self.link_allowed(epoch, port, CLOUDFLARE).await;
        let apple = checks.comparison && compare && self.link_allowed(epoch, port, APPLE).await;
        if (checks.health && !a && !b) || (!checks.health && !apple) {
            return None;
        }
        if clients.is_none() {
            *clients = Clients::new(port, interface.as_deref(), compare);
        }
        let clients = clients.as_ref()?;
        // Any of the previous checks can yield across a route or settings change.
        {
            let data = self.data.read().await;
            if data.link_epoch != epoch || data.link_port() != Some(port) {
                return None;
            }
        }
        let pair = async {
            if apple && let Some(direct) = &clients.direct {
                let (d, p) = tokio::join!(request(direct, APPLE), request(&clients.routed, APPLE));
                return classify(d, p);
            }
            None
        };
        let measure = async {
            if !checks.health {
                return Outcome::empty(LinkCondition::Unknown);
            }
            let probe = async |allowed, target| {
                if allowed {
                    request(&clients.routed, target).await
                } else {
                    Probe::Inconclusive
                }
            };
            let (one, two) = tokio::join!(probe(a, first), probe(b, CLOUDFLARE));
            if !matches!(one, Probe::VerifiedResponse(_))
                && !matches!(two, Probe::VerifiedResponse(_))
            {
                return Outcome::empty(
                    if matches!((one, two), (Probe::Unavailable, Probe::Unavailable)) {
                        LinkCondition::Failed
                    } else {
                        LinkCondition::Unknown
                    },
                );
            }
            let Some(paths) = paths else {
                return Outcome::empty(LinkCondition::Unverified);
            };
            let Ok(Ok(rows)) =
                timeout(Duration::from_secs(1), controller.probe_connections()).await
            else {
                return Outcome::empty(LinkCondition::Unverified);
            };
            evaluate(mode, tun, &[one, two], &rows, &paths)
        };
        let (mut result, comparison) = tokio::join!(measure, pair);
        result.comparison = comparison;
        Some(result)
    }

    async fn publish_link(&self, epoch: u64, history: &mut History, result: Option<Outcome>) {
        let mut data = self.data.write().await;
        if data.link_epoch != epoch || data.link_port().is_none() {
            return;
        }
        let Some(health) = data.link_health.as_mut() else {
            return;
        };
        // A busy operation lock isn't a network result. Keep the last
        // sample, including its original expiry, until we can try again.
        let result = match result {
            Some(result) => result,
            None if health.condition == LinkCondition::Checking => {
                Outcome::empty(LinkCondition::Unknown)
            }
            None => return,
        };
        let comparison = result.comparison;
        history.record(health, result);
        if data.link_check.as_ref().map(|c| c.status) != comparison {
            data.link_check = comparison.map(|status| LinkCheck {
                status,
                since: Utc::now(),
            });
        }
        self.publish_eval_locked(&mut data);
    }

    async fn monitor_route(&self, epoch: u64) {
        // Coalesce bursts of network/selector changes, with no polling when stopped.
        sleep(Duration::from_millis(600)).await;
        let mut clients = None;
        // Separate pools guarantee a fresh TCP/TLS connection for a retry
        // without rebuilding the TLS root store every time a site is down.
        let mut retry_clients = None;
        let mut history = History::default();
        loop {
            let started = Utc::now();
            let mut result = self.sample_link(epoch, &mut clients, Checks::ALL).await;
            if let Some(first) = result {
                let retry = first.retry();
                result = Some(if retry.health || retry.comparison {
                    sleep(Duration::from_secs(3)).await;
                    first.confirm(self.sample_link(epoch, &mut retry_clients, retry).await)
                } else {
                    first
                });
            }
            // Do not publish a request that straddled sleep or a wall-clock jump.
            if !(0..=18).contains(&(Utc::now() - started).num_seconds()) {
                return;
            }
            // Retry early only when no external request could be made.
            let deferred = result.is_none();
            self.publish_link(epoch, &mut history, result).await;
            let seconds = if deferred {
                10
            } else if history.stable >= 3 {
                60
            } else {
                30
            };
            // macOS monotonic timers pause during sleep. Notice wake even when
            // Wi-Fi and DNS are unchanged and the OS sent no network event.
            let start = Utc::now();
            for i in 1..=seconds / 5 {
                sleep(Duration::from_secs(5)).await;
                if ((Utc::now() - start).num_seconds() - 5 * i).abs() > 4 {
                    return;
                }
            }
        }
    }

    pub fn spawn_link_monitor(&self) -> tokio::task::JoinHandle<()> {
        let app = self.clone();
        tokio::spawn(async move {
            loop {
                let (epoch, enabled) = {
                    let data = app.data.read().await;
                    (data.link_epoch, data.link_port().is_some())
                };
                tokio::select! {
                    biased;
                    _ = app.link_changed(epoch) => {},
                    _ = app.monitor_route(epoch), if enabled => {
                        let mut data = app.data.write().await;
                        if data.link_epoch == epoch {
                            data.reset_link();
                            app.publish_eval_locked(&mut data);
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::VaultPaths;
    use serde_json::json;

    fn request_at(port: u16) -> Request {
        Request {
            host: GOOGLE.host,
            latency: 123,
            local: ([127, 0, 0, 1], port).into(),
            remote: ([192, 0, 2, 1], 443).into(),
        }
    }

    fn row(port: u16, inbound: &str, node: &str) -> ProbeConnection {
        serde_json::from_value(json!({
            "metadata":{"network":"tcp","type":inbound,"sourceIP":"127.0.0.1","sourcePort":port.to_string(),
                "destinationPort":443,"host":GOOGLE.host,"destinationIP":"192.0.2.1"},
            "chains":[node, "selector"]
        })).unwrap()
    }

    #[test]
    fn grades_only_the_observed_socket_and_correct_exit_kind() {
        let paths = LinkPaths::from_config(&json!({"route":{"rules":[
            {"clash_mode":"global","outbound":"selector"}
        ]},"outbounds":[
            {"type":"direct","tag":"proxy-looking"},
            {"type":"socks","tag":"node"},
            {"type":"selector","tag":"selector","outbounds":["node"]}
        ]}));
        let run = |mode, tun, rows: &[ProbeConnection]| {
            evaluate(
                mode,
                tun,
                &[Probe::VerifiedResponse(request_at(11)), Probe::Unavailable],
                rows,
                &paths,
            )
        };
        let proxy = || row(11, "mixed/test", "node");
        let direct = || row(11, "mixed/test", "proxy-looking");
        let other = || row(12, "mixed/test", "node");
        let tunnel = || row(11, "tun/tun-in", "node");
        use LinkCondition::*;
        use RoutingMode::*;
        assert_eq!(run(Rule, false, &[direct(), other()]).condition, DirectOnly);
        assert_eq!(run(Global, false, &[direct()]).condition, DirectOnly);
        assert_eq!(run(Direct, false, &[direct()]).condition, Healthy);
        assert_eq!(run(Direct, false, &[proxy()]).condition, Unverified);
        assert_eq!(run(Global, false, &[other()]).condition, Unverified);
        assert_eq!(run(Rule, false, &[proxy(), proxy()]).condition, Unverified);
        assert_eq!(
            run(Rule, false, &[row(11, "mixed/test", "selector")]).condition,
            Unverified
        );
        assert_eq!(run(Rule, true, &[proxy()]).condition, Unverified);
        assert_eq!(run(Rule, false, &[tunnel()]).condition, Unverified);
        assert_eq!(run(Rule, true, &[tunnel()]).condition, Healthy);
        let mut same_ip = tunnel();
        same_ip.metadata.as_mut().unwrap().host = Some("another.test".into());
        assert_eq!(run(Rule, true, &[same_ip]).condition, Unverified);
        let mut without_sni = tunnel();
        without_sni.metadata.as_mut().unwrap().host = None;
        assert_eq!(run(Rule, true, &[without_sni]).condition, Healthy);
        let measured = run(Global, false, &[proxy(), other()]).measurement.unwrap();
        assert_eq!(measured.latency, 123);
        assert!(measured.partial);
        let mixed = [Probe::VerifiedResponse(request_at(11)), Probe::Inconclusive];
        assert!(
            evaluate(Rule, false, &mixed, &[proxy()], &paths)
                .measurement
                .unwrap()
                .partial
        );
    }

    #[test]
    fn prefers_the_applied_primary_group_over_a_site_override() {
        let paths = LinkPaths::from_config(&json!({
            "route":{"final":"main","rules":[
                {"clash_mode":"global","domain":["custom.test"],"outbound":"main"},
                {"clash_mode":"global","outbound":"special"}
            ]},
            "outbounds":[{"type":"socks","tag":"main"},{"type":"http","tag":"special"}]
        }));
        let rows = [
            row(11, "mixed/test", "special"),
            row(12, "mixed/test", "main"),
        ];
        let probes = [
            Probe::VerifiedResponse(request_at(11)),
            Probe::VerifiedResponse(request_at(12)),
        ];
        for (mode, expected) in [
            (RoutingMode::Rule, "main"),
            (RoutingMode::Global, "special"),
        ] {
            let m = evaluate(mode, false, &probes, &rows, &paths)
                .measurement
                .unwrap();
            assert_eq!(m.chain[0], expected);
        }
        assert_eq!(
            evaluate(RoutingMode::Global, false, &probes, &rows[1..], &paths).condition,
            LinkCondition::Unverified
        );
        assert_eq!(
            evaluate(RoutingMode::Rule, false, &probes, &rows[..1], &paths).condition,
            LinkCondition::Healthy
        );
    }

    #[test]
    fn confirms_only_identical_failures_and_separates_comparison() {
        use LinkCondition::*;
        use Probe::*;
        let ok = || VerifiedResponse(request_at(11));
        assert_eq!(classify(ok(), Unavailable), Some(LinkStatus::ProxyFailed));
        assert_eq!(classify(Unavailable, ok()), Some(LinkStatus::DirectFailed));
        assert_eq!(
            classify(Unavailable, Unavailable),
            Some(LinkStatus::BothFailed)
        );
        assert_eq!(classify(ok(), ok()), Some(LinkStatus::Reachable));
        assert_eq!(classify(Inconclusive, ok()), None);
        assert_eq!(classify(Unavailable, Inconclusive), None);
        for failure in [PortUnavailable, Failed] {
            let first = || Outcome::empty(failure);
            assert_eq!(
                first().retry(),
                Checks {
                    health: true,
                    comparison: false
                }
            );
            assert_eq!(first().confirm(Some(first())).condition, failure);
            assert_eq!(
                first().confirm(Some(Outcome::empty(Healthy))).condition,
                Healthy
            );
            assert_eq!(first().confirm(None).condition, Unknown);
        }
        assert_eq!(
            Outcome::empty(Failed)
                .confirm(Some(Outcome::empty(PortUnavailable)))
                .condition,
            Unknown
        );
        let first = || Outcome {
            measurement: Some(Measurement {
                host: GOOGLE.host,
                chain: vec!["main".into()],
                latency: 52,
                partial: false,
            }),
            comparison: Some(LinkStatus::ProxyFailed),
            ..Outcome::empty(Healthy)
        };
        assert_eq!(
            first().retry(),
            Checks {
                health: false,
                comparison: true
            }
        );
        for second in [None, Some(Outcome::empty(PortUnavailable))] {
            let start = first();
            let checked_at = start.checked_at;
            let result = start.confirm(second);
            assert_eq!(result.checked_at, checked_at);
            assert_eq!(result.condition, Healthy);
            assert_eq!(result.measurement.unwrap().latency, 52);
            assert_eq!(result.comparison, None);
        }
        let mut second = Outcome::empty(Unknown);
        second.comparison = Some(LinkStatus::ProxyFailed);
        assert_eq!(
            first().confirm(Some(second)).comparison,
            Some(LinkStatus::ProxyFailed)
        );
        let mut failed = Outcome::empty(Failed);
        failed.comparison = Some(LinkStatus::Reachable);
        assert_eq!(
            failed.confirm(Some(Outcome::empty(Failed))).comparison,
            Some(LinkStatus::Reachable)
        );
    }

    #[tokio::test]
    async fn independent_setting_routes_and_history() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().into()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let mut history = History::default();
        let sample = |node: &str, latency| {
            Some(Outcome {
                measurement: Some(Measurement {
                    host: GOOGLE.host,
                    chain: vec![node.into()],
                    latency,
                    partial: false,
                }),
                ..Outcome::empty(LinkCondition::Healthy)
            })
        };
        let epoch = {
            let mut data = app.data.write().await;
            assert!(data.link_port().is_none());
            data.snapshot.tun = TunState::Active {
                pid: Some(1),
                interface_name: "utun-test".into(),
                provider: "test".into(),
                stack: "mixed".into(),
                mixed_port: Some(7890),
                profile_id: None,
            };
            data.exit.tun_client =
                Some(singbox_manager::ClashApiClient::new("127.0.0.1:1", "test").unwrap());
            app.publish_locked(&mut data);
            assert_eq!(data.link_port(), Some(7890));
            data.link_epoch
        };
        let read = || app.latest_eval_state().link_health.clone().unwrap();
        assert_eq!(read().condition, LinkCondition::Checking);
        assert!(
            matches!(read().source, LinkSource::Tun {pid:Some(1),ref interface_name} if interface_name=="utun-test")
        );
        app.publish_link(epoch, &mut history, None).await;
        assert_eq!(read().condition, LinkCondition::Unknown);
        app.publish_link(epoch, &mut history, sample("A", 60)).await;
        let observed = read().checked_at;
        app.publish_link(epoch, &mut history, None).await;
        assert_eq!(read().checked_at, observed);
        assert_eq!(read().condition, LinkCondition::Healthy);
        assert_eq!(read().samples.len(), 1);
        app.set_eval_interval(0).await.unwrap();
        app.publish_link(epoch, &mut history, sample("A", 100))
            .await;
        assert_eq!(read().samples[0].variation_ms, Some(40));
        assert_eq!(read().samples.len(), 2);
        {
            let mut data = app.data.write().await;
            app.invalidate_ai_report(&mut data);
            assert_eq!(read().samples.len(), 2);
        }
        app.publish_link(epoch, &mut history, sample("B", 90)).await;
        assert_eq!(read().samples.len(), 1);
        assert_eq!(read().samples[0].variation_ms, None);
        let watch = app.link_changed(epoch);
        let switch = async {
            tokio::task::yield_now().await;
            app.invalidate_eval_network(&mut *app.data.write().await);
        };
        timeout(Duration::from_secs(1), async {
            tokio::join!(watch, switch)
        })
        .await
        .unwrap();
        app.publish_link(epoch, &mut history, sample("A", 50)).await;
        assert_eq!(read().condition, LinkCondition::Checking);
        let old = app.data.read().await.link_epoch;
        let mut settings = app.get_settings().await;
        settings.link_monitor_enabled = Some(false);
        app.update_settings(settings.clone()).await.unwrap();
        assert!(app.latest_eval_state().link_health.is_none());
        assert!(!app.latest_eval_state().link_monitor_enabled);
        settings.link_monitor_enabled = Some(true);
        app.update_settings(settings).await.unwrap();
        app.publish_link(old, &mut history, sample("B", 75)).await;
        assert_eq!(read().condition, LinkCondition::Checking);
        let mut data = app.data.write().await;
        data.snapshot.tun_issue = Some(crate::TunIssue::Interface);
        app.publish_locked(&mut data);
        assert!(data.link_health.is_none());
    }

    #[tokio::test]
    async fn preserves_legacy_manual_opt_out() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().into()).unwrap();
        std::fs::write(&paths.settings_file, r#"{"auto_eval_interval_mins":0}"#).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        assert!(!app.latest_eval_state().link_monitor_enabled);
        app.set_eval_interval(5).await.unwrap();
        assert!(!app.latest_eval_state().link_monitor_enabled);
    }
}
