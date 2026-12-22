//! Route-scoped health for the overview and tray. The background monitor never
//! contacts AI services. Target-specific requests are explicitly user initiated.
mod target;
use super::{
    AppSettings, KernelState, Orchestrator, OrchestratorData, RoutingMode, TunState, tun_session,
};
use chrono::Utc;
use core_model::probe::{
    LinkCheck, LinkCondition, LinkHealth, LinkSource, LinkStatus, LinkStep, LinkStepKind,
    LinkTiming, ObservedPath,
};
use hyper_util::client::legacy::connect::HttpInfo;
use net_probe::ai::trace_country;
use singbox_compiler::exit_protection::PathKind;
use singbox_manager::clash_api::ProbeConnection;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::{Instant, sleep, timeout};

const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(6);
const CLIENT_REUSE_GUARD: Duration = Duration::from_secs(7);

fn host_matches(observed: &str, expected: &str) -> bool {
    observed
        .trim_end_matches('.')
        .eq_ignore_ascii_case(expected)
}

fn ip_matches(observed: &str, expected: IpAddr) -> bool {
    observed.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()) == Some(expected.to_canonical())
}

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
        // Startup and wake can reset the route before the monitor subscribes.
        // send() drops such updates, making link_changed immediately ready forever.
        self.link_epoch_tx.send_replace(self.link_epoch);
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
                observed: None,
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
    peers: HashMap<String, tun_provider::kill_switch::Peer>,
    #[cfg(target_os = "macos")]
    ambiguous: HashSet<(SocketAddr, bool)>,
    transport: HashMap<String, net_probe::privacy::Transport>,
    kinds: HashMap<String, PathKind>,
    groups: HashSet<String>,
    detours: HashMap<String, String>,
    rule: Option<String>,
    pub(super) global: Option<String>,
    pub(super) layout: singbox_compiler::selection::Layout,
}

fn fixed_peer(out: &serde_json::Value) -> Option<tun_provider::kill_switch::Peer> {
    let ip = out["server"].as_str()?.parse::<IpAddr>().ok()?.to_canonical();
    let port = u16::try_from(out["server_port"].as_u64()?).ok()?;
    if net_probe::is_bogon_ip(ip) || port == 0 || !out["server_ports"].is_null() {
        return None;
    }
    let udp = match out["type"].as_str()? {
        "hysteria2" | "tuic" | "hysteria" => true,
        "vmess" | "vless" | "trojan" | "anytls" | "http" => out["transport"]["type"] == "quic",
        _ => return None,
    };
    Some(tun_provider::kill_switch::Peer { address: SocketAddr::new(ip, port), udp })
}

impl LinkPaths {
    // Follow the same live selector chain as the Kill Switch. This describes
    // policy, not a certificate handshake or a specific rule-mode destination.
    pub(super) fn transport(&self, snapshot: core_model::ProxiesSnapshot) -> Vec<net_probe::privacy::Transport> {
        let selected = snapshot.groups.into_iter().filter_map(|g| {
            let target = g.now.filter(|n| g.all.contains(n))?;
            Some((g.name, target))
        }).collect();
        self.selection(RoutingMode::Global, &selected).unwrap_or_default()
            .into_iter().filter(|s| s.kind != LinkStepKind::Group)
            .map(|s| self.transport.get(&s.tag).copied().unwrap_or(net_probe::privacy::Transport::Unknown))
            .collect()
    }

    pub(super) fn standalone_peer(&self, tag: &str) -> Option<tun_provider::kill_switch::Peer> {
        if self.groups.contains(tag) || self.detours.contains_key(tag) { return None; }
        self.peers.get(tag).copied()
    }

    #[cfg(target_os = "macos")]
    pub(super) fn guard_peer(&self, tag: &str) -> Option<tun_provider::kill_switch::Peer> {
        let peer = self.standalone_peer(tag)?;
        // PF cannot distinguish two different subscriptions using the same
        // address, port and transport. Do not claim to lock either of them.
        (self.kinds.get(tag) == Some(&PathKind::Proxy)
            && !self.ambiguous.contains(&(peer.address, peer.udp)))
            .then_some(peer)
    }

    pub(super) fn global_peer(&self, snapshot: core_model::ProxiesSnapshot) -> Option<tun_provider::kill_switch::Peer> {
        let selected = snapshot.groups.into_iter().filter_map(|g| {
            let target = g.now.filter(|n| g.all.contains(n))?;
            Some((g.name, target))
        }).collect();
        let path = self.selection(RoutingMode::Global, &selected)?;
        let entry = path.iter().find(|s| s.kind != LinkStepKind::Group)?;
        if entry.kind != LinkStepKind::Proxy { return None; }
        self.peers.get(&entry.tag).copied()
    }

    pub(super) fn from_config(doc: &serde_json::Value) -> Self {
        let rule = doc["route"]["final"]
            .as_str()
            .or_else(|| doc["outbounds"][0]["tag"].as_str());
        let global = doc["route"]["rules"].as_array().and_then(|rules| {
            rules.iter().find(|r| {
                r["clash_mode"] == "global"
                    && (r["action"].is_null() || r["action"] == "route")
                    && (r["invert"].is_null() || r["invert"] == false)
                    && r.as_object().is_some_and(|obj| {
                        obj.keys().all(|key| {
                            matches!(
                                key.as_str(),
                                "clash_mode" | "action" | "outbound" | "invert"
                            )
                        })
                    })
            })?["outbound"]
                .as_str()
        });
        let mut groups = HashSet::new();
        let mut detours = HashMap::new();
        let mut peers = HashMap::new();
        let mut transport = HashMap::new();
        for out in doc["outbounds"].as_array().into_iter().flatten() {
            let Some(tag) = out["tag"].as_str() else {
                continue;
            };
            if matches!(out["type"].as_str(), Some("selector" | "urltest")) {
                groups.insert(tag.to_owned());
            }
            use net_probe::privacy::Transport;
            let tls = &out["tls"];
            let status = if tls["enabled"] == true && tls["insecure"] == true {
                Transport::UnverifiedTls
            } else if tls["enabled"] == true {
                Transport::TlsConfigured
            } else if matches!(out["type"].as_str(), Some("http" | "socks")) {
                Transport::PlainProxy
            } else {
                Transport::Unknown
            };
            transport.insert(tag.to_owned(), status);
            if let Some(peer) = fixed_peer(out) {
                peers.insert(tag.to_owned(), peer);
            }
            if let Some(via) = out["detour"].as_str() {
                detours.insert(tag.to_owned(), via.to_owned());
            }
        }
        #[cfg(target_os = "macos")]
        let ambiguous = {
            let mut seen = HashSet::new();
            let mut ambiguous = HashSet::new();
            let relays: HashSet<_> = detours.values().collect();
            for (tag, peer) in &peers {
                let key = (peer.address, peer.udp);
                if !seen.insert(key) || relays.contains(tag) {
                    ambiguous.insert(key);
                }
            }
            ambiguous
        };
        Self {
            #[cfg(target_os = "macos")]
            ambiguous,
            peers,
            transport,
            kinds: singbox_compiler::exit_protection::concrete_paths(doc),
            groups,
            detours,
            rule: rule.map(str::to_owned),
            global: global.map(str::to_owned),
            layout: singbox_compiler::selection::Layout::from_config(doc),
        }
    }

    fn step(&self, tag: &str) -> LinkStep {
        let kind = match self.kinds.get(tag) {
            Some(PathKind::Direct) => LinkStepKind::Direct,
            Some(PathKind::Proxy) => LinkStepKind::Proxy,
            _ if self.groups.contains(tag) => LinkStepKind::Group,
            _ => LinkStepKind::Outbound,
        };
        LinkStep {
            tag: tag.to_owned(),
            kind,
        }
    }

    // Applied selectors are policy choices, not physical hops. A detour is
    // dialled before its landing node, including nested selector detours.
    fn selection(&self, mode: RoutingMode, now: &HashMap<String, String>) -> Option<Vec<LinkStep>> {
        let mut tag = match mode {
            RoutingMode::Rule => self.rule.as_ref()?,
            RoutingMode::Global => self.global.as_ref()?,
            RoutingMode::Direct => return None,
        };
        let mut seen = HashSet::new();
        let mut legs = vec![];
        loop {
            let mut leg = vec![];
            while self.groups.contains(tag) {
                if !seen.insert(tag) {
                    return None;
                }
                if !self.layout.is_internal(tag) {
                    leg.push(self.step(tag));
                }
                tag = now.get(tag)?;
            }
            if !seen.insert(tag) {
                return None;
            }
            leg.push(self.step(tag));
            legs.push(leg);
            let Some(via) = self.detours.get(tag) else {
                break;
            };
            tag = via;
        }
        Some(legs.into_iter().rev().flatten().collect())
    }
}

struct Request {
    host: &'static str,
    country_code: Option<String>,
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
                && ip_matches(&m.source_ip, self.local.ip())
                && if tun {
                    inbound.eq_ignore_ascii_case("tun")
                        && match m.host.as_deref() {
                            Some("") | None => m
                                .destination_ip
                                .as_deref()
                                .is_some_and(|ip| ip_matches(ip, self.remote.ip())),
                            Some(host) => host_matches(host, self.host),
                        }
                } else {
                    inbound.eq_ignore_ascii_case("mixed")
                        && m.host
                            .as_deref()
                            .is_some_and(|h| host_matches(h, self.host))
                }
        });
        let chain = matched.next()?.chains.as_deref()?;
        (matched.next().is_none() && !chain.is_empty()).then_some(chain)
    }
}

/// Match an independent, freshly opened mixed-port request to its live socket.
pub(super) async fn response_chain(
    api: &singbox_manager::ClashApiClient,
    host: &'static str,
    response: &reqwest::Response,
) -> Option<Vec<String>> {
    let info = response.extensions().get::<HttpInfo>()?;
    let socket = Request {
        host,
        country_code: None,
        latency: 0,
        local: info.local_addr(),
        remote: info.remote_addr(),
    };
    let rows = timeout(Duration::from_secs(1),
        api.probe_connections_for(&[socket.local.port()])).await.ok()?.ok()?;
    socket.route(&rows, false).map(<[String]>::to_vec)
}


struct ClientSlot {
    client: reqwest::Client,
    last_used: Option<Instant>,
}

impl ClientSlot {
    fn is_fresh(&self, now: Instant) -> bool {
        self.last_used
            .is_none_or(|used| now.saturating_duration_since(used) >= CLIENT_REUSE_GUARD)
    }
}

/// Reuses TLS root stores across polls and route switches while proving zero
/// stale pooled-socket reuse: `POOL_IDLE_TIMEOUT (6s) < CLIENT_REUSE_GUARD (7s)`.
#[derive(Default)]
struct ClientCache {
    routed_key: Option<(u16, Option<String>)>,
    routed: [Option<ClientSlot>; 2],
    direct: Option<reqwest::Client>,
}

impl ClientCache {
    fn base_builder() -> reqwest::ClientBuilder {
        Self::base_builder_with_timeout(Duration::from_secs(4))
    }

    fn base_builder_with_timeout(total: Duration) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(4))
            .timeout(total)
    }

    fn build_routed(port: u16, interface: Option<&str>) -> Option<reqwest::Client> {
        Self::build_routed_with_timeout(port, interface, Duration::from_secs(4))
    }

    fn build_routed_with_timeout(
        port: u16,
        interface: Option<&str>,
        total: Duration,
    ) -> Option<reqwest::Client> {
        // Keep this round's sockets open until the single /connections read,
        // and expire them before CLIENT_REUSE_GUARD allows slot reuse.
        let mut builder =
            Self::base_builder_with_timeout(total).pool_idle_timeout(POOL_IDLE_TIMEOUT);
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
        builder.build().ok()
    }

    fn acquire(
        &mut self,
        port: u16,
        interface: Option<&str>,
        need_direct: bool,
        now: Instant,
    ) -> Option<(usize, reqwest::Client, Option<reqwest::Client>)> {
        let key_matches = self
            .routed_key
            .as_ref()
            .is_some_and(|(p, iface)| *p == port && iface.as_deref() == interface);
        if !key_matches {
            self.routed_key = Some((port, interface.map(str::to_owned)));
            self.routed = [None, None];
        }
        let slot_idx = if self.routed[0].as_ref().is_some_and(|s| s.is_fresh(now)) {
            0
        } else if self.routed[1].as_ref().is_some_and(|s| s.is_fresh(now)) {
            1
        } else {
            // Prefer replacing an empty or older slot.
            let target = match (&self.routed[0], &self.routed[1]) {
                (None, _) => 0,
                (_, None) => 1,
                (Some(a), Some(b)) if a.last_used <= b.last_used => 0,
                _ => 1,
            };
            let client = Self::build_routed(port, interface)?;
            self.routed[target] = Some(ClientSlot {
                client,
                last_used: None,
            });
            target
        };
        let routed = self.routed[slot_idx].as_ref()?.client.clone();
        let direct = if need_direct && interface.is_none() {
            if self.direct.is_none() {
                self.direct = Self::base_builder().pool_max_idle_per_host(0).build().ok();
            }
            self.direct.clone()
        } else {
            None
        };
        Some((slot_idx, routed, direct))
    }

    fn mark_used(&mut self, slot_idx: usize, at: Instant) {
        if let Some(slot) = self.routed[slot_idx].as_mut() {
            slot.last_used = Some(at);
        }
    }
}

/// Stamps `last_used` even if `tokio::select!` cancels `monitor_route` mid-probe,
/// proving zero stale socket reuse across route switches under cancellation.
struct SlotUseGuard<'a> {
    cache: &'a mut ClientCache,
    slot_idx: usize,
}

impl Drop for SlotUseGuard<'_> {
    fn drop(&mut self) {
        self.cache.mark_used(self.slot_idx, Instant::now());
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
    if target.host == CLOUDFLARE.host && !net_probe::ai::complete_probe_response(&response) {
        return Probe::Inconclusive;
    }
    if response.content_length().is_some_and(|n| n > 8192) {
        return Probe::Inconclusive;
    }
    let Some(info) = response.extensions().get::<HttpInfo>() else {
        return Probe::Inconclusive;
    };
    let mut result = Request {
        host: target.host,
        country_code: None,
        latency: start.elapsed().as_millis() as u64,
        local: info.local_addr(),
        remote: info.remote_addr(),
    };
    // Finish small responses so HTTP/1.1 sockets stay observable. Never store bodies.
    let mut response = response;
    let mut size = 0;
    let mut trace = Vec::new();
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
        if target.host == CLOUDFLARE.host {
            trace.extend_from_slice(&chunk);
        }
    }
    if !trace.is_empty() {
        result.country_code = trace_country(target.host, &trace);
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
    observed: Option<ObservedPath>,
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
            observed: None,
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
            self.observed = second.observed;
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
    // The timing sample may prefer Google or Apple. Never attach a Cloudflare
    // country to that socket: split rules can send them to different exits.
    let mut outcome = grade_route(mode, tun, probes, rows, paths);
    outcome.observed = probes
        .iter()
        .filter_map(|probe| {
            let Probe::VerifiedResponse(req) = probe else {
                return None;
            };
            let chain = req.route(rows, tun)?;
            Some(ObservedPath {
                host: req.host.to_owned(),
                steps: chain
                    .iter()
                    .rev()
                    .filter(|tag| !paths.layout.is_internal(tag))
                    .map(|tag| paths.step(tag))
                    .collect(),
                country_code: req.country_code.clone(),
            })
        })
        .max_by_key(|p| p.country_code.is_some());
    outcome
}

fn grade_route(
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
    let mut proxy_seen = false;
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
        proxy_seen |= kind == PathKind::Proxy;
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
    Outcome::empty(if direct && !proxy_seen {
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
        health.observed = result.observed;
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

enum SampleStatus {
    Ready(Outcome),
    /// Transient contention (e.g. operation lock held during startup/settings).
    Deferred,
    /// Policy-denied targets or unsupported TUN interface binding.
    Ineligible,
}

/// Sleep for `total`, waking in <=5s slices so macOS sleep/wake or wall-clock
/// jumps are detected promptly without busy-looping for short durations.
async fn sleep_with_wake_check(total: Duration) -> bool {
    let mono_start = Instant::now();
    let wall_start = Utc::now();
    let mut remaining = total;
    while !remaining.is_zero() {
        let step = remaining.min(Duration::from_secs(5));
        sleep(step).await;
        remaining = remaining.saturating_sub(step);
        let mono_ms = mono_start.elapsed().as_millis() as i64;
        let wall_ms = (Utc::now() - wall_start).num_milliseconds();
        if (wall_ms - mono_ms).abs() > 4_000 {
            return false;
        }
    }
    true
}

impl Orchestrator {
    /// Only return tags on the selected path, even for very large profiles.
    pub async fn overview_selection(&self) -> Option<Vec<LinkStep>> {
        let (client, paths, mode, epoch) = {
            let data = self.data.read().await;
            let plan = match data.snapshot.tun {
                TunState::Active { .. } => data.exit.tun.as_ref(),
                _ => data.exit.user.as_ref(),
            }?;
            (
                data.proxy_client().ok()?,
                plan.link_paths.clone(),
                data.snapshot.routing_mode,
                data.link_epoch,
            )
        };
        let mut now = HashMap::new();
        if !paths.groups.is_empty() && mode != RoutingMode::Direct {
            for group in client.get_proxies().await.ok()?.groups {
                if let Some(target) = group.now.filter(|n| group.all.contains(n)) {
                    now.insert(group.name, target);
                }
            }
        }
        if self.data.read().await.link_epoch != epoch {
            return None;
        }
        paths.selection(mode, &now)
    }

    async fn link_changed(&self, epoch: u64) {
        let mut rx = self.link_epoch_tx.subscribe();
        let _ = rx.wait_for(|&current| current != epoch).await;
    }

    async fn sample_link(
        &self,
        epoch: u64,
        cache: &mut ClientCache,
        checks: Checks,
    ) -> SampleStatus {
        let (port, mode, interface, controller, paths) = {
            let data = self.data.read().await;
            if data.link_epoch != epoch {
                return SampleStatus::Deferred;
            }
            let (interface, plan) = match &data.snapshot.tun {
                TunState::Active { interface_name, .. } => {
                    (Some(interface_name.clone()), data.exit.tun.as_ref())
                }
                _ => (None, data.exit.user.as_ref()),
            };
            let Some(port) = data.link_port() else {
                return SampleStatus::Deferred;
            };
            let Ok(controller) = data.proxy_client() else {
                return SampleStatus::Deferred;
            };
            (
                port,
                data.snapshot.routing_mode,
                interface,
                controller,
                plan.map(|p| p.link_paths.clone()),
            )
        };
        if !matches!(
            timeout(Duration::from_secs(1), tun_session::mixed_ready(port)).await,
            Ok(Some(()))
        ) {
            return SampleStatus::Ready(Outcome::empty(LinkCondition::PortUnavailable));
        }
        let tun = interface.is_some();
        let compare = !tun && mode != RoutingMode::Direct;
        let first = if mode == RoutingMode::Direct {
            APPLE
        } else {
            GOOGLE
        };
        let requested = [
            checks.health.then_some(first.host),
            checks.health.then_some(CLOUDFLARE.host),
            (checks.comparison && compare).then_some(APPLE.host),
        ];
        // Single batched DNS/context check (1 op_lock, 1 stat per config file).
        let Ok((_, active_port, mut allowed)) = self.public_probe_hosts(requested).await else {
            return SampleStatus::Deferred;
        };
        if active_port != Some(port) {
            return SampleStatus::Deferred;
        }
        {
            let data = self.data.read().await;
            if data.link_epoch != epoch || data.link_port() != Some(port) {
                return SampleStatus::Deferred;
            }
            for (slot, host) in allowed.iter_mut().zip(requested) {
                if *slot && host.is_some_and(|h| data.check_ai_probe(Some(h), Some(port)).is_err())
                {
                    *slot = false;
                }
            }
        }
        let [a, b, apple] = allowed;
        if (checks.health && !a && !b) || (!checks.health && !apple) {
            return SampleStatus::Ineligible;
        }
        let Some((slot_idx, routed, direct_client)) =
            cache.acquire(port, interface.as_deref(), apple, Instant::now())
        else {
            return SampleStatus::Ineligible;
        };
        let _slot_guard = SlotUseGuard { cache, slot_idx };
        let pair = async {
            if apple && let Some(direct) = &direct_client {
                let (d, p) = tokio::join!(request(direct, APPLE), request(&routed, APPLE));
                return classify(d, p);
            }
            None
        };
        let measure = async {
            if !checks.health {
                return Outcome::empty(LinkCondition::Unknown);
            }
            let probe = async |ok, target| {
                if ok {
                    request(&routed, target).await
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
            let mut ports = [0u16; 2];
            let mut port_count = 0;
            for p in [&one, &two] {
                if let Probe::VerifiedResponse(req) = p {
                    ports[port_count] = req.local.port();
                    port_count += 1;
                }
            }
            let Ok(Ok(rows)) = timeout(
                Duration::from_secs(1),
                controller.probe_connections_for(&ports[..port_count]),
            )
            .await
            else {
                return Outcome::empty(LinkCondition::Unverified);
            };
            evaluate(mode, tun, &[one, two], &rows, &paths)
        };
        let (mut result, comparison) = tokio::join!(measure, pair);
        drop(_slot_guard);
        result.comparison = comparison;
        SampleStatus::Ready(result)
    }

    async fn publish_link(&self, epoch: u64, history: &mut History, result: Option<Outcome>) {
        let mut data = self.data.write().await;
        if data.link_epoch != epoch || data.link_port().is_none() {
            return;
        }
        #[cfg(target_os = "macos")]
        if let Some(sample) = &result && let Some(observed) = &sample.observed {
            super::protection::observe(&mut data, observed, sample.checked_at);
        }
        let Some(health) = data.link_health.as_mut() else {
            return;
        };
        // An ineligible probe transitions initial Checking -> Unknown, while
        // preserving an existing sample's original expiry on later polls.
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

    async fn monitor_route(&self, epoch: u64, cache: &mut ClientCache) {
        // Coalesce bursts of network/selector changes, with no polling when stopped.
        sleep(Duration::from_millis(600)).await;
        let mut history = History::default();
        loop {
            let mono_started = Instant::now();
            let wall_started = Utc::now();
            let sample = self.sample_link(epoch, cache, Checks::ALL).await;
            let final_sample = match sample {
                SampleStatus::Ready(first) => {
                    let retry = first.retry();
                    if retry.health || retry.comparison {
                        sleep(Duration::from_secs(3)).await;
                        let second = match self.sample_link(epoch, cache, retry).await {
                            SampleStatus::Ready(outcome) => Some(outcome),
                            SampleStatus::Deferred | SampleStatus::Ineligible => None,
                        };
                        SampleStatus::Ready(first.confirm(second))
                    } else {
                        SampleStatus::Ready(first)
                    }
                }
                other => other,
            };
            // Do not publish a request that straddled sleep or a wall-clock jump.
            let mono_ms = mono_started.elapsed().as_millis() as i64;
            let wall_ms = (Utc::now() - wall_started).num_milliseconds();
            if (wall_ms - mono_ms).abs() > 5_000 {
                return;
            }
            let wait = match final_sample {
                SampleStatus::Deferred => Duration::from_secs(2),
                SampleStatus::Ineligible => {
                    self.publish_link(epoch, &mut history, None).await;
                    Duration::from_secs(10)
                }
                SampleStatus::Ready(outcome) => {
                    self.publish_link(epoch, &mut history, Some(outcome)).await;
                    Duration::from_secs(if history.stable >= 3 { 60 } else { 30 })
                }
            };
            if !sleep_with_wake_check(wait).await {
                return;
            }
        }
    }

    pub fn spawn_link_monitor(&self) -> tokio::task::JoinHandle<()> {
        let app = self.clone();
        tokio::spawn(async move {
            let mut cache = ClientCache::default();
            loop {
                let (epoch, enabled) = {
                    let data = app.data.read().await;
                    (data.link_epoch, data.link_port().is_some())
                };
                tokio::select! {
                    biased;
                    _ = app.link_changed(epoch) => {},
                    _ = app.monitor_route(epoch, &mut cache), if enabled => {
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
            country_code: None,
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
    fn kill_switch_only_allows_fixed_proxy_peers() {
        let mut peer = json!({"type":"hysteria2","server":"1.1.1.1","server_port":443});
        assert!(fixed_peer(&peer).unwrap().udp);
        for (key,value) in [("server",json!("resolver.example")),("server",json!("127.0.0.1")),
            ("server_port",json!(0)),("server_port",json!(65536)),("type",json!("direct")),
            ("server_ports",json!(["3000:5000"]))] {
            let mut bad = peer.clone();
            bad[key]=value;
            assert!(fixed_peer(&bad).is_none());
        }
        peer["type"] = json!("vless");
        assert!(!fixed_peer(&peer).unwrap().udp);
    }

    #[test]
    fn transport_requires_live_selection_and_includes_detours() {
        use net_probe::privacy::Transport::*;
        let paths = LinkPaths::from_config(&json!({
            "route":{"rules":[{"clash_mode":"global","outbound":"choose"}]},
            "outbounds":[
                {"type":"selector","tag":"choose","outbounds":["exit","other"]},
                {"type":"http","tag":"other"},
                {"type":"http","tag":"exit","tls":{"enabled":true,"insecure":true},"detour":"entry"},
                {"type":"hysteria2","tag":"entry","tls":{"enabled":true}}
            ]
        }));
        let snapshot = |now: &str| serde_json::from_value(json!({
            "groups":[{"name":"choose","type":"Selector","now":now,"all":["exit","other"]}],
            "nodes":{}
        })).unwrap();
        assert_eq!(paths.transport(snapshot("exit")), [TlsConfigured,UnverifiedTls]);
        assert_eq!(paths.transport(snapshot("other")), [PlainProxy]);
        assert!(paths.transport(snapshot("missing")).is_empty());
    }

    #[test]
    fn kill_switch_requires_live_selection_and_only_opens_the_entry_peer() {
        let paths = LinkPaths::from_config(&json!({
            "route":{"rules":[{"clash_mode":"global","outbound":"choose"}]},
            "outbounds":[
                {"type":"selector","tag":"choose","outbounds":["exit","direct"]},
                {"type":"direct","tag":"direct"},
                {"type":"vless","tag":"exit","server":"8.8.8.8","server_port":8443,"detour":"entry"},
                {"type":"hysteria2","tag":"entry","server":"1.1.1.1","server_port":443}
            ]
        }));
        let snapshot = |now: Option<&str>| serde_json::from_value(json!({
            "groups":[{"name":"choose","type":"Selector","now":now,"all":["exit","direct"]}],
            "nodes":{}
        })).unwrap();
        for selected in [None, Some("direct"), Some("entry")] {
            assert!(paths.global_peer(snapshot(selected)).is_none());
        }
        let peer = paths.global_peer(snapshot(Some("exit"))).unwrap();
        assert_eq!(peer.address, "1.1.1.1:443".parse().unwrap());
        assert!(peer.udp);
    }

    #[test]
    fn selection_resolves_nested_groups_and_detours_without_inventing_a_selection() {
        let paths = LinkPaths::from_config(&json!({
            "route":{"final":"A","rules":[{"clash_mode":"global","outbound":"B"}]},
            "outbounds":[
                {"type":"selector","tag":"A","outbounds":["B"]},
                {"type":"urltest","tag":"B","outbounds":["exit"]},
                {"type":"socks","tag":"exit","detour":"middle"},
                {"type":"socks","tag":"middle","detour":"entry"},
                {"type":"socks","tag":"entry"}
            ]
        }));
        let mut now = HashMap::from([("A".into(), "B".into()), ("B".into(), "exit".into())]);
        let tags = |mode, now: &HashMap<_, _>| {
            paths
                .selection(mode, now)
                .map(|v| v.into_iter().map(|s| s.tag).collect::<Vec<_>>())
        };
        assert_eq!(
            tags(RoutingMode::Rule, &now).unwrap(),
            ["entry", "middle", "A", "B", "exit"]
        );
        assert_eq!(
            tags(RoutingMode::Global, &now).unwrap(),
            ["entry", "middle", "B", "exit"]
        );
        assert!(tags(RoutingMode::Direct, &now).is_none());
        now.remove("B");
        assert!(tags(RoutingMode::Rule, &now).is_none());
        now.insert("B".into(), "A".into());
        assert!(tags(RoutingMode::Rule, &now).is_none());
    }

    #[test]
    fn trace_country_and_chain_belong_to_the_same_observed_socket() {
        let paths = LinkPaths::from_config(&json!({"route":{"final":"selector"},
            "outbounds":[{"type":"socks","tag":"node"},{"type":"direct","tag":"bypass"},
                {"type":"selector","tag":"selector","outbounds":["node"]}]}));
        let probes = [
            Probe::VerifiedResponse(request_at(11)),
            Probe::VerifiedResponse(Request {
                host: CLOUDFLARE.host,
                country_code: trace_country(CLOUDFLARE.host, b"ip=1.1.1.1\nloc=JP\n"),
                ..request_at(12)
            }),
        ];
        let mut cf = row(12, "mixed", "bypass");
        cf.metadata.as_mut().unwrap().host = Some(CLOUDFLARE.host.into());
        cf.chains = Some(vec!["bypass".into()]);
        let measure =
            |rows: &[ProbeConnection]| evaluate(RoutingMode::Rule, false, &probes, rows, &paths);
        let google = || row(11, "mixed", "node");
        let result = measure(&[google(), cf]);
        assert_eq!(result.measurement.unwrap().host, GOOGLE.host);
        let observed = result.observed.unwrap();
        assert_eq!(observed.country_code.as_deref(), Some("JP"));
        assert_eq!(observed.steps[0].kind, LinkStepKind::Direct);
        let other = measure(&[google()]).observed.unwrap();
        assert!(other.country_code.is_none());
        assert_eq!(other.steps[0].kind, LinkStepKind::Group);
        assert_eq!(other.steps[1].tag, "node");
        assert!(measure(&[google(), google()]).observed.is_none());
        for sample in [
            "ip=1\nloc=JP",
            "ip=1.1.1.1\nloc=XX",
            "ip=1.1.1.1\nloc=ZZ",
            "ip=192.0.2.1\nloc=JP",
            "ip=1.1.1.1\nloc=JP\nloc=US",
            "ip=1.1.1.1\nloc=JP\nh=chatgpt.com",
        ] {
            assert!(trace_country(CLOUDFLARE.host, sample.as_bytes()).is_none());
        }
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
        let source = app.get_snapshot().await.telemetry_id.unwrap();
        app.data.write().await.service_routing.kill_switch_override = Some(true);
        for _ in 0..4 {
            app.handle_network_change(macos_net::watcher::NetworkChangeEvent::WifiMetadataChanged)
                .await;
        }
        assert_eq!(
            app.get_snapshot().await.telemetry_id.as_ref(),
            Some(&source)
        );
        {
            let data = app.data.read().await;
            assert!(data.service_routing.kill_switch_active());
            assert_eq!(data.link_epoch, epoch);
        }
        assert_eq!(read().condition, LinkCondition::Healthy);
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
        // No receiver was alive during the initial reset. A late subscriber
        // must wait for the next change instead of starving monitor_route.
        assert!(
            timeout(Duration::from_millis(20), app.link_changed(epoch))
                .await
                .is_err()
        );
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
        let before_wake = app.data.read().await.link_epoch;
        app.publish_link(before_wake, &mut history, sample("B", 44))
            .await;
        assert_eq!(read().condition, LinkCondition::Healthy);
        app.invalidate_on_wake().await;
        assert_eq!(read().condition, LinkCondition::Checking);
        let old = app.data.read().await.link_epoch;
        assert_ne!(old, before_wake);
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

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6_and_mixed_host_case_and_global_proxy_seen() {
        let paths = LinkPaths::from_config(&json!({
            "route":{"final":"main","rules":[
                {"clash_mode":"global","invert":false,"outbound":"global-out"}
            ]},
            "outbounds":[
                {"type":"direct","tag":"dir"},
                {"type":"socks","tag":"main"},
                {"type":"socks","tag":"global-out"}
            ]
        }));
        // Counterexample I1: dual-stack sing-box reports ::ffff:127.0.0.1 and mixed-case rooted host.
        let mut mapped = row(11, "mixed/in", "global-out");
        let meta = mapped.metadata.as_mut().unwrap();
        meta.source_ip = "::ffff:127.0.0.1".into();
        meta.host = Some("WWW.GSTATIC.COM.".into());
        assert_eq!(
            evaluate(
                RoutingMode::Global,
                false,
                &[Probe::VerifiedResponse(request_at(11)), Probe::Unavailable],
                &[mapped],
                &paths,
            )
            .condition,
            LinkCondition::Healthy
        );

        // Counterexample I2: in Global mode, if one probe traversed a non-global proxy
        // and the other traversed direct, we must report Unverified (NOT DirectOnly).
        let probes = [
            Probe::VerifiedResponse(request_at(11)),
            Probe::VerifiedResponse(request_at(12)),
        ];
        let rows = [row(11, "mixed/in", "main"), row(12, "mixed/in", "dir")];
        assert_eq!(
            evaluate(RoutingMode::Global, false, &probes, &rows, &paths).condition,
            LinkCondition::Unverified
        );
    }

    #[test]
    fn client_cache_reuses_fresh_slots_and_separates_recent_ones() {
        let mut cache = ClientCache::default();
        let t0 = Instant::now();
        let (s0, _, d0) = cache.acquire(7890, None, true, t0).unwrap();
        assert_eq!(s0, 0);
        assert!(d0.is_some());
        cache.mark_used(s0, t0);
        // Immediate retry (t0 + 3s < 7s guard) MUST use slot 1, never stale slot 0.
        let (s1, _, _) = cache
            .acquire(7890, None, false, t0 + Duration::from_secs(3))
            .unwrap();
        assert_eq!(s1, 1);
        cache.mark_used(s1, t0 + Duration::from_secs(3));
        // After guard expires (t0 + 8s >= 7s), slot 0 is reused without rebuilding.
        let (s2, _, _) = cache
            .acquire(7890, None, false, t0 + Duration::from_secs(8))
            .unwrap();
        assert_eq!(s2, 0);
        // Port change invalidates routed slots while keeping the direct client cached.
        let (s3, _, d3) = cache
            .acquire(7891, None, true, t0 + Duration::from_secs(8))
            .unwrap();
        assert_eq!(s3, 0);
        assert!(d3.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn sleep_with_wake_check_handles_short_durations_without_busy_loop() {
        let start = Instant::now();
        assert!(sleep_with_wake_check(Duration::from_secs(2)).await);
        assert_eq!(start.elapsed(), Duration::from_secs(2));
    }
}
