//! Real mixed inbound, local DNS fixtures and two independent TCP receivers.
//! No OS proxy, interface or DNS changes.
use core_model::{AppSettings, RoutingMode, SourceKind};
use serde_json::json;
use singbox_compiler::{
    RuntimeInjection, compile_profile,
    exit_protection::{Mode, Policy, install},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    time::{Duration, Instant},
};

#[allow(dead_code)]
#[path = "support/loopback.rs"]
mod loopback;

fn listen() -> TcpListener {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

fn port(listener: &TcpListener) -> u16 {
    listener.local_addr().unwrap().port()
}

#[test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
fn global_connect_uses_dns_before_fallback() {
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let lan = listen();
    let proxy = listen();
    let input = json!({
        "log":{"level":"warn"},
        "dns":{"servers":[{"type":"hosts","tag":"remote-dns","predefined":{
            "lan.invalid":"127.0.0.1",
            "split.office.invalid":"192.0.2.11",
            "stale.invalid":"198.19.0.7",
            "public.invalid":"192.0.2.10",
            "mixed.invalid":["127.0.0.1","192.0.2.10"],
            "api.openai.com":"127.0.0.1"
        }},{"type":"hosts","tag":"local-dns","predefined":{"split.office.invalid":"127.0.0.1"}}],
            "rules":[{"domain_suffix":"office.invalid","server":"local-dns"}],
            "final":"remote-dns"},
        "outbounds":[{"type":"direct","tag":"local"},
            {"type":"http","tag":"proxy","server":"127.0.0.1","server_port":port(&proxy)}],
        "route":{"default_domain_resolver":"local-dns","rules":[{"ip_is_private":true,"outbound":"local"}],"final":"proxy"}
    });
    let mut settings = AppSettings::default();
    settings.tailscale.enabled = false;
    settings.sniff.enabled = false;
    for mode in [RoutingMode::Global, RoutingMode::Rule] {
        let mixed = listen();
        let api = listen();
        let runtime = RuntimeInjection {
            routing_mode: mode,
            mixed_port: port(&mixed),
            allow_lan: false,
            clash_api_addr: api.local_addr().unwrap().to_string(),
            clash_api_secret: "test".into(),
            cache_file_path: None,
            enable_tun: false,
            lan_dns: None,
            tun_stack: "mixed".into(),
        };
        let output = compile_profile(
            "lan",
            &input.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            Some(&runtime),
            None,
        )
        .unwrap();
        let mut doc = output.compiled_json;
        let policy = Policy {
            mode: Mode::Confirm,
            ..Policy::default()
        };
        install(&mut doc, &policy, Some("test")).unwrap();
        std::fs::write(tmp.path().join("config.json"), doc.to_string()).unwrap();
        drop((mixed, api));
        let mut core = loopback::Core(
            Command::new(&binary)
                .current_dir(tmp.path())
                .args(["run", "-c", "config.json"])
                .spawn()
                .unwrap(),
        );
        let wait = Duration::from_secs(3);
        for (host, direct) in [
            ("lan.invalid", mode == RoutingMode::Global),
            ("split.office.invalid", mode == RoutingMode::Global),
            ("public.invalid", false),
            ("mixed.invalid", false),
            ("127.0.0.1", true),
        ] {
            let start = Instant::now();
            let mut client = loop {
                if let Ok(s) = TcpStream::connect(("127.0.0.1", runtime.mixed_port)) {
                    break s;
                }
                assert!(core.0.try_wait().unwrap().is_none() && start.elapsed() < wait);
                std::thread::sleep(Duration::from_millis(10));
            };
            let target = format!("{host}:{}", port(&lan));
            write!(
                client,
                "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\npayload"
            )
            .unwrap();
            let (receiver, via_lan) = loop {
                if let Ok((s, _)) = lan.accept() {
                    break (s, true);
                }
                if let Ok((s, _)) = proxy.accept() {
                    break (s, false);
                }
                assert!(start.elapsed() < wait, "no connection for {mode:?} {host}");
                std::thread::sleep(Duration::from_millis(5));
            };
            assert_eq!(via_lan, direct, "{mode:?} {host}");
            receiver.set_nonblocking(false).unwrap();
            receiver.set_read_timeout(Some(wait)).unwrap();
            let mut receiver = BufReader::new(receiver);
            if !direct {
                // Complete CONNECT so the core won't retry another DNS answer.
                let mut line = String::new();
                receiver.read_line(&mut line).unwrap();
                assert!(line.starts_with("CONNECT "), "{line}");
                while !line.trim().is_empty() {
                    line.clear();
                    assert!(receiver.read_line(&mut line).unwrap() > 0);
                }
                receiver
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                    .unwrap();
            }
            let mut payload = [0; 7];
            receiver.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"payload");
        }
        for host in ["api.openai.com", "198.18.4.6", "stale.invalid"] {
            if mode != RoutingMode::Global {
                continue;
            }
            // A protected domain that resolves to loopback must still hit the
            // exit guard between resolve and the direct route. Stale benchmark
            // addresses must reach neither receiver, even after a DNS lookup.
            let mut client = TcpStream::connect(("127.0.0.1", runtime.mixed_port)).unwrap();
            client.set_read_timeout(Some(wait)).unwrap();
            let target = format!("{host}:{}", port(&lan));
            write!(
                client,
                "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
            )
            .unwrap();
            if let Err(err) = client.read_to_end(&mut Vec::new()) {
                assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
            }
            for listener in [&lan, &proxy] {
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
        }
    }
}
