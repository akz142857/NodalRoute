//! Isolated sing-box on loopback. No platform DNS, proxy settings or TUN changes.
use core_model::{AppSettings, RoutingMode, SourceKind};
use serde_json::json;
use singbox_compiler::{
    LanDns, RuntimeInjection, compile_profile,
    exit_protection::{Mode, Policy, install},
};
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

#[allow(dead_code)]
#[path = "support/loopback.rs"]
mod loopback;

fn upstream(office: bool) -> (SocketAddr, Receiver<String>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut packet = [0; 2048];
        while let Ok((size, peer)) = socket.recv_from(&mut packet) {
            let mut end = 12;
            let mut labels = Vec::new();
            while end < size && packet[end] != 0 {
                let next = end + packet[end] as usize + 1;
                labels.push(String::from_utf8_lossy(&packet[end + 1..next]));
                end = next;
            }
            let name = labels.join(".");
            if tx.send(name.clone()).is_err() {
                break;
            }
            let kind = packet[end + 2];
            let mut reply = packet[..end + 5].to_vec();
            reply[2..4].copy_from_slice(&[0x81, 0x80]);
            reply[6..12].fill(0);
            let answers: &[[u8; 4]] = match (office, name.as_str()) {
                (false, "public.invalid") if kind == 28 => &[],
                (
                    false,
                    "public.invalid"
                    | "portal.test.office.invalid"
                    | "portal.test.split.invalid"
                    | "web.dev.split.invalid"
                    | "contest.office.invalid"
                    | "website.dev"
                    | "web.dev.office.invalid",
                )
                | (true, "outside.invalid" | "web.dev.office.invalid" | "web.dev.split.invalid") => {
                    &[[192, 0, 2, 1]]
                }
                (false, "nodata.invalid") => &[],
                (false, "refused.invalid") => {
                    reply[3] |= 5;
                    &[]
                }
                (false, _) => {
                    reply[3] |= 3;
                    &[]
                }
                (true, "mixed.invalid") => &[[10, 0, 0, 1], [192, 0, 2, 1]],
                (true, "stale.invalid") => &[[198, 18, 0, 22]],
                (
                    true,
                    "portal.test.office.invalid" | "portal.test.split.invalid" | "nodata.invalid",
                ) => &[[127, 0, 0, 1]],
                (true, _) => &[[10, 1, 2, 3]],
            };
            if kind == 28 && office {
                reply[7] = 1;
                reply.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                reply.extend_from_slice(&"fd12::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
            } else {
                reply[7] = answers.len() as u8;
                for ip in answers {
                    reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    reply.extend_from_slice(ip);
                }
            }
            socket.send_to(&reply, peer).unwrap();
        }
    });
    (address, rx)
}

#[test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
fn remote_miss_uses_only_private_office_answers() {
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let wait = Duration::from_secs(3);
    for (mode, ipv6) in [
        (RoutingMode::Global, false),
        (RoutingMode::Global, true),
        (RoutingMode::Rule, true),
    ] {
        let (public, remote_queries) = upstream(false);
        let (office, queries) = upstream(true);
        let listen = || TcpListener::bind("127.0.0.1:0").unwrap();
        let port = |l: &TcpListener| l.local_addr().unwrap().port();
        let (dns, mixed, api, service, proxy) = (listen(), listen(), listen(), listen(), listen());
        let dns_port = port(&dns);
        let raw = json!({
            "log":{"level":"warn"},
            "dns":{"servers":[
                {"type":"udp","tag":"remote-dns","server":public.ip(),"server_port":public.port()},
                {"type":"udp","tag":"local-dns","server":"223.5.5.5","server_port":public.port()},
                {"type":"hosts","tag":"pinned","predefined":{"pinned.invalid":"10.1.2.4"}}
            ],"rules":[{"domain_suffix":"pinned.invalid","server":"pinned"},
                {"domain_suffix":"split.invalid","server":"local-dns"}],"final":"remote-dns"},
            "inbounds":[{"type":"direct","tag":"resolver","listen":"127.0.0.1","listen_port":dns_port,"override_address":"127.0.0.1","override_port":53}],
            "outbounds":[{"type":"direct","tag":"direct"},{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":port(&proxy)}],
            "route":{"default_domain_resolver":"remote-dns","rules":[{"inbound":"resolver","action":"hijack-dns"}],"final":"proxy"}
        });
        let rt = RuntimeInjection {
            mixed_port: port(&mixed),
            allow_lan: false,
            clash_api_addr: api.local_addr().unwrap().to_string(),
            clash_api_secret: "test".into(),
            cache_file_path: None,
            enable_tun: false,
            tun_stack: "mixed".into(),
            routing_mode: mode,
            lan_dns: Some(LanDns::Underlay(office)),
        };
        let mut settings = AppSettings {
            enable_ipv6: ipv6,
            ..Default::default()
        };
        settings.tailscale.enabled = false;
        settings.sniff.enabled = false;
        let mut doc = compile_profile(
            "office",
            &raw.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            Some(&rt),
            None,
        )
        .unwrap()
        .compiled_json;
        install(
            &mut doc,
            &Policy {
                mode: Mode::Confirm,
                ..Policy::default()
            },
            Some("check"),
        )
        .unwrap();
        // The profile pins this suffix to a public DNS server. Only our
        // loopback responder is ever used on the wire.
        let split = doc["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["tag"] == "local-dns")
            .unwrap();
        split["server"] = json!(public.ip());
        for server in doc["dns"]["servers"].as_array().unwrap() {
            assert!(
                server["server"].is_null() || server["server"] == "127.0.0.1",
                "{server}"
            );
        }
        // Simulate a private entry without modifying the machine's Hosts file.
        let hosts = doc["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["tag"] == "nr-lan-hosts")
            .unwrap();
        hosts["predefined"] = json!({"hosts.invalid":"10.2.3.4"});
        std::fs::write(tmp.path().join("config.json"), doc.to_string()).unwrap();
        drop((mixed, api, dns));
        let mut core = loopback::Core(
            Command::new(&binary)
                .current_dir(tmp.path())
                .args(["run", "-c", "config.json"])
                .spawn()
                .unwrap(),
        );
        for _ in 0..150 {
            if TcpStream::connect(("127.0.0.1", rt.mixed_port)).is_ok() {
                break;
            }
            assert!(core.0.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(10));
        }
        let ask = |host, kind| {
            loopback::query(dns_port, host, kind, false).unwrap_or_else(|err| {
                panic!("query {host}, type {kind}, mode {mode:?}, ipv6 {ipv6}: {err}")
            })
        };
        assert!(ask("pinned.invalid", 1).ends_with(&[10, 1, 2, 4]));
        if mode == RoutingMode::Global {
            assert!(ask("hosts.invalid", 1).ends_with(&[10, 2, 3, 4]));
        }
        assert!(remote_queries.try_recv().is_err());
        assert!(ask("public.invalid", 1).ends_with(&[192, 0, 2, 1]));
        assert_eq!(ask("public.invalid", 28)[7], 0);
        assert_eq!(ask("refused.invalid", 1)[3] & 15, 5);
        for host in ["contest.office.invalid", "website.dev"] {
            assert!(ask(host, 1).ends_with(&[192, 0, 2, 1]));
        }
        assert!(queries.try_recv().is_err());
        if mode == RoutingMode::Rule {
            assert_eq!(ask("erp.invalid", 1)[3] & 15, 3);
            assert!(queries.try_recv().is_err());
            continue;
        }
        assert!(ask("web.dev.split.invalid", 1).ends_with(&[192, 0, 2, 1]));
        assert_eq!(queries.recv_timeout(wait).unwrap(), "web.dev.split.invalid");
        assert!(ask("web.dev.office.invalid", 1).ends_with(&[192, 0, 2, 1]));
        assert_eq!(
            queries.recv_timeout(wait).unwrap(),
            "web.dev.office.invalid"
        );
        for host in ["outside.invalid", "mixed.invalid", "stale.invalid"] {
            assert_eq!(ask(host, 1)[3] & 15, 3, "{host}");
            assert_eq!(queries.recv_timeout(wait).unwrap(), host);
        }
        assert!(ask("erp.invalid", 1).ends_with(&[10, 1, 2, 3]));
        assert!(ask("nodata.invalid", 1).ends_with(&[127, 0, 0, 1]));
        if ipv6 {
            assert!(
                ask("v6.invalid", 28)
                    .ends_with(&"fd12::2".parse::<std::net::Ipv6Addr>().unwrap().octets())
            );
        }
        for (host, direct) in [
            ("portal.test.office.invalid", true),
            ("portal.test.split.invalid", true),
            ("public.invalid", false),
        ] {
            let mut client = TcpStream::connect(("127.0.0.1", rt.mixed_port)).unwrap();
            let dest = format!("{host}:{}", port(&service));
            write!(
                client,
                "CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\ndata"
            )
            .unwrap();
            service.set_nonblocking(true).unwrap();
            proxy.set_nonblocking(true).unwrap();
            let start = std::time::Instant::now();
            let reached = loop {
                if service.accept().is_ok() {
                    break true;
                }
                if proxy.accept().is_ok() {
                    break false;
                }
                assert!(start.elapsed() < wait, "no receiver for {host}");
                std::thread::sleep(Duration::from_millis(5));
            };
            assert_eq!(reached, direct, "{host}");
        }
        assert!(!remote_queries.try_iter().any(
            |name| name == "portal.test.office.invalid" || name == "portal.test.split.invalid"
        ));
        let seen = queries.try_iter().collect::<Vec<_>>();
        for expected in ["portal.test.office.invalid", "portal.test.split.invalid"] {
            assert!(seen.iter().any(|name| name == expected), "{expected}");
        }
    }
}

fn runtime(resolver: Option<LanDns>) -> RuntimeInjection {
    RuntimeInjection {
        mixed_port: 18080,
        allow_lan: false,
        clash_api_addr: "127.0.0.1:19090".into(),
        clash_api_secret: "local-fixture".into(),
        cache_file_path: None,
        enable_tun: matches!(resolver, Some(LanDns::Underlay(_) | LanDns::HostsOnly)),
        tun_stack: "mixed".into(),
        routing_mode: RoutingMode::Global,
        lan_dns: resolver,
    }
}

fn sample(rt: &RuntimeInjection) -> serde_json::Value {
    let yaml = r#"proxies:
  - name: Example
    type: http
    server: 192.0.2.1
    port: 8080
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Example]
rules:
  - MATCH,Proxy
"#;
    compile_profile(
        "sample",
        yaml,
        SourceKind::ClashYaml,
        &[],
        &AppSettings::default(),
        Some(rt),
        None,
    )
    .unwrap()
    .compiled_json
}

#[test]
fn discovery_is_scoped_to_supported_runtimes_and_never_loops_back_to_tun() {
    let plain = sample(&runtime(None));
    assert!(!plain.to_string().contains("nr-lan-"));
    for (choice, kind) in [
        (LanDns::System, Some("local")),
        (
            LanDns::Underlay("10.0.0.53:53".parse().unwrap()),
            Some("udp"),
        ),
        (LanDns::HostsOnly, None),
    ] {
        let doc = sample(&runtime(Some(choice)));
        let servers = doc["dns"]["servers"].as_array().unwrap();
        let fallback = servers.iter().find(|s| s["tag"] == "nr-lan-system");
        assert_eq!(fallback.and_then(|s| s["type"].as_str()), kind);
        assert_eq!(doc["dns"]["final"], plain["dns"]["final"]);
        let rules = doc["dns"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["server"] == "nr-lan-hosts"));
        if matches!(choice, LanDns::Underlay(_)) {
            assert_eq!(fallback.unwrap()["server"], "10.0.0.53");
            assert!(!servers.iter().any(|s| s["type"] == "local"));
        }
    }
}

#[test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX"]
fn platform_configs_pass_real_core_check() {
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    for choice in [
        LanDns::System,
        LanDns::Underlay("10.0.0.53:53".parse().unwrap()),
        LanDns::HostsOnly,
    ] {
        let mut doc = sample(&runtime(Some(choice)));
        install(
            &mut doc,
            &Policy {
                mode: Mode::Confirm,
                ..Policy::default()
            },
            Some("check"),
        )
        .unwrap();
        std::fs::write(tmp.path().join("config.json"), doc.to_string()).unwrap();
        let result = Command::new(&binary)
            .current_dir(tmp.path())
            .args(["check", "-c", "config.json"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{choice:?} {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
