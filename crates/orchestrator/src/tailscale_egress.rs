//! A TUN route exclusion does not override sing-box's socket-level interface
//! selection. Bind only dials to verified peers, on the staged runtime copy.
use super::*;
use core_model::NetworkInterfaceInfo;
use std::{collections::HashSet, net::IpAddr};

pub(super) struct Egress {
    interface: String,
    peers: HashSet<IpAddr>,
    names: HashSet<String>,
}

const MAGIC_DNS_TAG: &str = "tailscale-magic-dns";
const MAGIC_DNS_IP: &str = "100.100.100.100";

fn tailnet_ip(s: &str) -> Option<IpAddr> {
    let ip = s
        .trim()
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .ok()?
        .to_canonical();
    match ip {
        IpAddr::V4(v4) if matches!(v4.octets(), [100, 64..=127, ..]) => Some(ip),
        IpAddr::V6(v6) if matches!(v6.segments(), [0xfd7a, 0x115c, 0xa1e0, ..]) => Some(ip),
        _ => None,
    }
}

fn field_set(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        _ => true,
    }
}

fn has_explicit_dialer(entry: &Value) -> bool {
    [
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "network_strategy",
        "network_type",
        "fallback_network_type",
    ]
    .iter()
    .any(|k| entry.get(*k).is_some_and(field_set))
}

fn server(node: &Value) -> Option<&str> {
    if matches!(
        node.get("type").and_then(Value::as_str),
        Some("selector" | "urltest" | "direct" | "block" | "dns")
    ) {
        return None;
    }
    // A detour dials through its upstream. Never override an explicit dialer.
    if has_explicit_dialer(node) {
        return None;
    }
    node.get("server")?.as_str()
}

fn automatic(doc: &Value) -> bool {
    doc["route"]["auto_detect_interface"] == true
        && doc["route"]
            .get("default_interface")
            .is_none_or(|v| !field_set(v))
}

fn is_valid_utun(name: &str) -> bool {
    name.strip_prefix("utun")
        .is_some_and(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

fn has_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn is_candidate_magic_dns_host(host: &str, custom_suffix: Option<&str>) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    has_suffix(&lower, "ts.net")
        || has_suffix(&lower, "beta.tailscale.net")
        || custom_suffix
            .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .is_some_and(|suffix| has_suffix(&lower, &suffix))
}

impl Egress {
    pub(super) fn discover(
        settings: &AppSettings,
        report: &TailscaleStatusReport,
        interfaces: &[NetworkInterfaceInfo],
    ) -> Option<Self> {
        let ts = &settings.tailscale;
        if !ts.enabled
            || !ts.bypass_cgnat
            || !report.running
            || report.error.is_some()
            || !report.addresses_checked
            || report.address_conflict
        {
            return None;
        }
        // utun numbers are ephemeral. Never infer ownership from a CGNAT
        // address alone: another VPN can occupy the same range.
        let own: HashSet<_> = report
            .self_ips
            .iter()
            .filter_map(|s| tailnet_ip(s))
            .collect();
        let mut owners = interfaces.iter().filter(|i| {
            matches!(i.status.as_str(), "active" | "up")
                && is_valid_utun(&i.name)
                && i.ipv4
                    .iter()
                    .chain(&i.ipv6)
                    .filter_map(|s| tailnet_ip(s))
                    .any(|ip| own.contains(&ip))
        });
        let interface = owners.next()?.name.clone();
        if owners.next().is_some() {
            return None;
        }
        let mut peers = HashSet::new();
        let mut names = HashSet::new();
        for peer in &report.peers {
            peers.extend(peer.tailscale_ips.iter().filter_map(|ip| tailnet_ip(ip)));
            if ts.route_magic_dns && !peer.dns_name.is_empty() {
                names.insert(peer.dns_name.trim_end_matches('.').to_ascii_lowercase());
            }
        }
        Some(Self {
            interface,
            peers,
            names,
        })
    }

    pub(super) fn apply(&self, doc: &mut Value) {
        if !automatic(doc) {
            return;
        }
        // Bind MagicDNS (100.100.100.100) to the active Tailscale utun as well,
        // otherwise macOS auto_detect_interface can bind UDP DNS queries to en0.
        let mut has_magic_dns = false;
        if let Some(servers) = doc
            .pointer_mut("/dns/servers")
            .and_then(Value::as_array_mut)
        {
            for dns_server in servers {
                if dns_server["tag"] == MAGIC_DNS_TAG {
                    has_magic_dns = true;
                }
                if matches!(dns_server["type"].as_str(), Some("udp" | "tcp"))
                    && dns_server["server"] == MAGIC_DNS_IP
                    && !has_explicit_dialer(dns_server)
                {
                    dns_server["bind_interface"] = Value::String(self.interface.clone());
                }
            }
        }
        if let Some(nodes) = doc.get_mut("outbounds").and_then(Value::as_array_mut) {
            for node in nodes {
                let Some(host) = server(node) else { continue };
                let by_ip = tailnet_ip(host).is_some_and(|ip| self.peers.contains(&ip));
                let by_name = !by_ip
                    && self
                        .names
                        .contains(&host.trim().trim_end_matches('.').to_ascii_lowercase());
                if by_ip || by_name {
                    node["bind_interface"] = Value::String(self.interface.clone());
                    // Outbound server resolution uses domain_resolver / default_domain_resolver,
                    // bypassing dns.rules. Pin verified MagicDNS peer names to MagicDNS unless
                    // the user already configured an explicit domain_resolver.
                    if by_name
                        && has_magic_dns
                        && node.get("domain_resolver").is_none_or(|v| !field_set(v))
                    {
                        node["domain_resolver"] = Value::String(MAGIC_DNS_TAG.into());
                    }
                }
            }
        }
    }
}

impl Orchestrator {
    // TUN already performs a fresh inspection before startup. Ordinary
    // kernels need one only if an outbound could be a tailnet peer.
    pub(super) async fn user_egress(&self, doc: &Value) -> Option<Egress> {
        if !cfg!(target_os = "macos") || !automatic(doc) {
            return None;
        }
        let (enabled, route_magic_dns, custom_suffix) = {
            let data = self.data.read().await;
            let ts = &data.state.settings.tailscale;
            (
                ts.enabled && ts.bypass_cgnat,
                ts.route_magic_dns,
                ts.magic_dns_suffix.clone(),
            )
        };
        if !enabled {
            return None;
        }
        let has_candidate = doc["outbounds"]
            .as_array()?
            .iter()
            .filter_map(server)
            .any(|host| {
                tailnet_ip(host).is_some()
                    || (route_magic_dns
                        && is_candidate_magic_dns_host(host, custom_suffix.as_deref()))
            });
        if !has_candidate {
            return None;
        }
        self.probe_tailscale_egress().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn snapshot() -> (TailscaleStatusReport, Vec<NetworkInterfaceInfo>) {
        let mut report = local_net::tailscale::parse_tailscale_status_json(
            r#"{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.1.2","fd7a:115c:a1e0::2"]},
                "Peer":{"p":{"DNSName":"home.example.ts.net.","TailscaleIPs":["100.80.1.3","fd7a:115c:a1e0::3"]}}}"#,
            None,
            None,
            &AppSettings::default(),
            &RuntimeSnapshot::default(),
        );
        report.addresses_checked = true;
        let interfaces = local_net::interfaces::parse_ifconfig_interfaces(
            "en1: flags=8863<UP,RUNNING>\n inet 192.168.1.3\nutun4: flags=8051<UP,RUNNING>\n inet 172.19.0.1\nutun17: flags=8051<UP,RUNNING>\n inet 100.64.1.2 --> 100.64.1.2\n inet6 fd7a:115c:a1e0::2",
            &HashMap::new(),
            Some("en1"),
        );
        (report, interfaces)
    }

    #[test]
    fn staged_clash_socks_uses_current_peer_interface_only_at_runtime() {
        let (report, mut interfaces) = snapshot();
        let settings = AppSettings::default();
        let dir = tempfile::tempdir().unwrap();
        let yaml = r#"
proxies:
  - {name: home, type: socks5, server: 100.80.1.3, port: 10808, username: test, password: example}
  - {name: public, type: socks5, server: 192.0.2.1, port: 10808}
rules: [ "MATCH,public" ]
"#;
        for (tun, interface) in [(true, "utun17"), (false, "utun21")] {
            interfaces
                .iter_mut()
                .find(|i| i.name == "utun17")
                .unwrap()
                .name = interface.into();
            let binding = Egress::discover(&settings, &report, &interfaces).unwrap();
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
            let compiled = singbox_compiler::compile_profile(
                "test",
                yaml,
                SourceKind::ClashYaml,
                &[],
                &settings,
                Some(&rt),
                None,
            )
            .unwrap();
            let sink = if tun {
                retention::Sink::Inherit
            } else {
                retention::Sink::UserKernel
            };
            let mut plan =
                exit_protection::Plan::prepare(&compiled.compiled_json, Default::default(), tun);
            let file =
                retention::stage(dir.path(), &compiled, sink, Some(&mut plan), Some(&binding), false)
                    .unwrap();
            let staged: Value = vault::load_json_or_default(file.path()).unwrap();
            assert_eq!(staged["route"]["auto_detect_interface"], true);
            let mut nodes = staged["outbounds"].clone();
            let home = nodes
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|o| o["tag"] == "home")
                .unwrap();
            assert_eq!(home["type"], "socks");
            assert_eq!(home["server_port"], 10808);
            assert_eq!(
                home.as_object_mut().unwrap().remove("bind_interface"),
                Some(json!(interface))
            );
            assert_eq!(nodes, compiled.compiled_json["outbounds"]);
            let magic = staged["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["tag"] == MAGIC_DNS_TAG)
                .unwrap();
            assert_eq!(magic["bind_interface"], interface);
            assert!(!compiled.compiled_pretty.contains("bind_interface"));
            if let Some(bin) = std::env::var_os("NODAL_ROUTE_TEST_SING_BOX") {
                let result = std::process::Command::new(bin)
                    .args(["check", "-c"])
                    .arg(file.path())
                    .current_dir(dir.path())
                    .output()
                    .unwrap();
                assert!(
                    result.status.success(),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
        }
    }

    #[test]
    fn respects_dialer_overrides_and_requires_a_known_peer() {
        let (report, interfaces) = snapshot();
        let binding = Egress::discover(&AppSettings::default(), &report, &interfaces).unwrap();
        let mut doc = json!({"route":{"auto_detect_interface":true},"outbounds":[
            {"type":"http","server":"fd7a:115c:a1e0:0::3"},
            {"type":"socks","server":"HOME.example.ts.net."},
            {"type":"socks","server":"100.80.1.4"},
            {"type":"socks","server":"other.example.ts.net"},
            {"type":"socks","server":"100.80.1.3","bind_interface":"en1"},
            {"type":"socks","server":"100.80.1.3","detour":"proxy"},
            {"type":"socks","server":"100.80.1.3","inet4_bind_address":"192.168.1.3"},
            {"type":"selector","outbounds":["home"]}
        ]});
        let mut expected = doc.clone();
        expected["outbounds"][0]["bind_interface"] = json!("utun17");
        expected["outbounds"][1]["bind_interface"] = json!("utun17");
        for route in [
            json!({"auto_detect_interface":false}),
            json!({"auto_detect_interface":true,"default_interface":"en1"}),
        ] {
            let mut explicit = doc.clone();
            explicit["route"] = route;
            binding.apply(&mut explicit);
            assert_eq!(explicit["outbounds"], doc["outbounds"]);
        }
        binding.apply(&mut doc);
        assert_eq!(doc, expected);
    }

    #[test]
    fn no_guessing_on_disabled_stopped_conflicting_or_ambiguous_networks() {
        let (mut report, mut interfaces) = snapshot();
        let mut settings = AppSettings::default();
        settings.tailscale.bypass_cgnat = false;
        assert!(Egress::discover(&settings, &report, &interfaces).is_none());
        settings.tailscale.bypass_cgnat = true;
        settings.tailscale.enabled = false;
        assert!(Egress::discover(&settings, &report, &interfaces).is_none());
        settings.tailscale.enabled = true;
        report.running = false;
        assert!(Egress::discover(&settings, &report, &interfaces).is_none());
        report.running = true;
        report.address_conflict = true;
        assert!(Egress::discover(&settings, &report, &interfaces).is_none());
        report.address_conflict = false;
        let mut duplicate = interfaces
            .iter()
            .find(|i| i.name == "utun17")
            .unwrap()
            .clone();
        duplicate.name = "utun18".into();
        interfaces.push(duplicate);
        assert!(Egress::discover(&settings, &report, &interfaces).is_none());
        interfaces.retain(|i| !i.name.starts_with("utun1"));
        assert!(Egress::discover(&settings, &report, &interfaces).is_none());
    }

    #[test]
    fn binds_magic_dns_server_and_pins_peer_domain_resolver() {
        let (report, interfaces) = snapshot();
        let binding = Egress::discover(&AppSettings::default(), &report, &interfaces).unwrap();
        let mut doc = json!({
            "route": {"auto_detect_interface": true, "default_interface": ""},
            "dns": {
                "servers": [
                    {"tag": "local-dns", "type": "udp", "server": "223.5.5.5"},
                    {"tag": "tailscale-magic-dns", "type": "udp", "server": "100.100.100.100", "server_port": 53},
                    {"tag": "pinned-magic", "type": "udp", "server": "100.100.100.100", "bind_interface": "utun99"}
                ]
            },
            "outbounds": [
                {"type": "socks", "tag": "by-name", "server": "HOME.example.ts.net.", "detour": ""},
                {"type": "socks", "tag": "custom-resolver", "server": "home.example.ts.net", "domain_resolver": "local-dns"},
                {"type": "socks", "tag": "bracketed-v6", "server": "[fd7a:115c:a1e0::3]", "bind_interface": null},
                {"type": "socks", "tag": "mapped-v4", "server": "::ffff:100.80.1.3", "network_type": []}
            ]
        });
        binding.apply(&mut doc);
        assert!(doc["dns"]["servers"][0].get("bind_interface").is_none());
        assert_eq!(doc["dns"]["servers"][1]["bind_interface"], "utun17");
        assert_eq!(doc["dns"]["servers"][2]["bind_interface"], "utun99");
        assert_eq!(doc["outbounds"][0]["bind_interface"], "utun17");
        assert_eq!(doc["outbounds"][0]["domain_resolver"], MAGIC_DNS_TAG);
        assert_eq!(doc["outbounds"][1]["bind_interface"], "utun17");
        assert_eq!(doc["outbounds"][1]["domain_resolver"], "local-dns");
        assert_eq!(doc["outbounds"][2]["bind_interface"], "utun17");
        assert!(doc["outbounds"][2].get("domain_resolver").is_none());
        assert_eq!(doc["outbounds"][3]["bind_interface"], "utun17");
    }

    #[test]
    fn rejects_non_digit_utun_names_and_checks_candidate_suffixes() {
        let (report, mut interfaces) = snapshot();
        interfaces
            .iter_mut()
            .find(|i| i.name == "utun17")
            .unwrap()
            .name = "utun+1".into();
        assert!(Egress::discover(&AppSettings::default(), &report, &interfaces).is_none());

        assert!(is_candidate_magic_dns_host("home.example.ts.net.", None));
        assert!(is_candidate_magic_dns_host("node.tail.beta.tailscale.net", None));
        assert!(!is_candidate_magic_dns_host("evilts.net", None));
        assert!(is_candidate_magic_dns_host("box.corp.internal", Some(".corp.internal.")));
        assert!(!is_candidate_magic_dns_host("box.notcorp.internal", Some("corp.internal")));
    }
}
