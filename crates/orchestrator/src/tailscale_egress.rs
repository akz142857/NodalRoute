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

fn tailnet_ip(s: &str) -> Option<IpAddr> {
    let ip = s.parse::<IpAddr>().ok()?;
    match ip {
        IpAddr::V4(v4) if matches!(v4.octets(), [100, 64..=127, ..]) => Some(ip),
        IpAddr::V6(v6) if matches!(v6.segments(), [0xfd7a, 0x115c, 0xa1e0, ..]) => Some(ip),
        _ => None,
    }
}

fn server(node: &Value) -> Option<&str> {
    // A detour dials through its upstream. Never override an explicit dialer.
    if [
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "network_strategy",
        "network_type",
        "fallback_network_type",
    ]
    .iter()
    .any(|k| node.get(*k).is_some())
    {
        return None;
    }
    node.get("server")?.as_str()
}

fn automatic(doc: &Value) -> bool {
    doc["route"]["auto_detect_interface"] == true && doc["route"].get("default_interface").is_none()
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
                && i.name
                    .strip_prefix("utun")
                    .is_some_and(|n| n.parse::<u32>().is_ok())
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
        if let Some(nodes) = doc.get_mut("outbounds").and_then(Value::as_array_mut) {
            for node in nodes {
                let Some(host) = server(node) else { continue };
                if tailnet_ip(host).is_some_and(|ip| self.peers.contains(&ip))
                    || self
                        .names
                        .contains(&host.trim_end_matches('.').to_ascii_lowercase())
                {
                    node["bind_interface"] = Value::String(self.interface.clone());
                }
            }
        }
    }
}

impl Orchestrator {
    // TUN already performs a fresh inspection before startup. Ordinary
    // kernels need one only if an outbound could be a tailnet peer.
    pub(super) async fn user_egress(&self, doc: &Value) -> Option<Egress> {
        if !cfg!(target_os = "macos")
            || !automatic(doc)
            || !doc["outbounds"]
                .as_array()?
                .iter()
                .filter_map(server)
                .any(|host| {
                    tailnet_ip(host).is_some()
                        || host
                            .trim_end_matches('.')
                            .to_ascii_lowercase()
                            .ends_with(".ts.net")
                })
        {
            return None;
        }
        let enabled = {
            let data = self.data.read().await;
            let ts = &data.state.settings.tailscale;
            ts.enabled && ts.bypass_cgnat
        };
        if !enabled {
            return None;
        }
        self.fresh_tailscale().await.ok()?.1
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
                retention::stage(dir.path(), &compiled, sink, Some(&mut plan), Some(&binding))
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
}
