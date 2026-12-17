//! Only loopback sockets, no system DNS, proxy settings or TUN. The fake
//! HTTP proxy terminates CONNECT locally and never resolves the hostname.
use super::{
    Evidence, Verdict,
    loopback::{Core, query, upstream},
};
use serde_json::json;
use singbox_compiler::exit_protection::{Mode, Policy, Service, install};
use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(3);
fn listen() -> TcpListener {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    socket
}
fn port(listener: &TcpListener) -> u16 {
    listener.local_addr().unwrap().port()
}
fn accept(listener: &TcpListener) -> TcpStream {
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                // Darwin may inherit O_NONBLOCK from the polling listener.
                // A TCP accept can precede the first CONNECT bytes.
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(WAIT)).unwrap();
                socket.set_write_timeout(Some(WAIT)).unwrap();
                return socket;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock && start.elapsed() < WAIT => {
                thread::sleep(Duration::from_millis(2))
            }
            Err(e) => panic!("receiver {}: {e}", port(listener)),
        }
    }
}
fn request(inbound: u16, host: &str) -> TcpStream {
    let mut client = TcpStream::connect(("127.0.0.1", inbound)).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    write!(
        client,
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
    )
    .unwrap();
    client
}

// The tunnel must actually carry a unique payload. An HTTP status alone is
// insufficient. Timeouts and unrelated read errors fail the drill.
fn received(mut client: TcpStream, host: &str) -> bool {
    let mut bytes = Vec::new();
    if let Err(e) = client.read_to_end(&mut bytes) {
        assert_eq!(e.kind(), ErrorKind::ConnectionReset, "{host}: {e}");
    }
    bytes.ends_with(host.as_bytes())
}

fn handshake(inbound: u16, proxy: &TcpListener, host: &str) -> (TcpStream, TcpStream) {
    let client = request(inbound, host);
    let mut socket = BufReader::new(accept(proxy));
    let mut line = String::new();
    socket
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("CONNECT {host}: {e}"));
    assert!(line.starts_with(&format!("CONNECT {host}:443 ")), "{line}");
    while !line.trim().is_empty() {
        line.clear();
        assert!(socket.read_line(&mut line).unwrap() > 0);
    }
    (client, socket.into_inner())
}

fn via(inbound: u16, proxy: &TcpListener, host: &str) -> bool {
    let (client, mut upstream) = handshake(inbound, proxy, host);
    write!(upstream, "HTTP/1.1 200 OK\r\n\r\n{host}").unwrap();
    drop(upstream);
    received(client, host)
}

fn direct(inbound: u16, sink: &TcpListener, host: &str) -> bool {
    let client = request(inbound, host);
    accept(sink).write_all(host.as_bytes()).unwrap();
    received(client, host)
}

// Match the guard index AND the connection id from the same synthetic host.
// The user-facing notification stream coalesces events and cannot count rounds.
fn denied(log: &str, host: &str, guard: usize) -> bool {
    let target = format!("inbound connection to {host}:443");
    let mut id = None;
    for line in log.lines() {
        let Some((prefix, msg)) = line.split_once("] ") else {
            continue;
        };
        let Some(key) = prefix
            .rsplit_once('[')
            .and_then(|(_, s)| s.split_whitespace().next())
        else {
            continue;
        };
        if msg.ends_with(&target) {
            id = Some(key);
        }
        if id == Some(key)
            && msg.starts_with(&format!("router: match[{guard}]"))
            && msg.ends_with(" => reject")
        {
            return true;
        }
    }
    false
}

#[test]
#[ignore = "requires verified NODAL_ROUTE_TEST_SING_BOX and isolated loopback sockets"]
fn proxy_outage_and_guard_mutations() {
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    // Independent controls. Each fault must be detectable even if the other
    // channel is healthy. Use the same receiver logic for every variant.
    for (unguarded, wrong_dns) in [(false, false), (true, false), (false, true)] {
        let tmp = tempfile::tempdir().unwrap();
        let proxy = listen();
        let sink = listen();
        let (safe, safe_rx) = upstream(61);
        let (trap, trap_rx) = upstream(62);
        let mixed = listen();
        let resolver = listen();
        let inbound = port(&mixed);
        let dns_port = port(&resolver);
        let mut doc = json!({
            "log":{"level":"debug","output":"events.log","timestamp":false},
            "inbounds":[{"type":"mixed","tag":"entry","listen":"127.0.0.1","listen_port":inbound},
                {"type":"direct","network":"tcp","tag":"resolver","listen":"127.0.0.1","listen_port":dns_port,
                "override_address":"127.0.0.1","override_port":53}],
            "dns":{"servers":[{"type":"udp","tag":"safe","server":"127.0.0.1","server_port":safe},
                {"type":"udp","tag":"trap","server":"127.0.0.1","server_port":trap}],
                "rules":[{"domain_suffix":"control.invalid","server":"trap"}],
                "final":if wrong_dns {"trap"} else {"safe"}},
            "outbounds":[{"type":"http","tag":"via","server":"127.0.0.1","server_port":port(&proxy)},
                {"type":"direct","tag":"local"}],
            "route":{"default_domain_resolver":"safe","rules":[{"inbound":"resolver","action":"hijack-dns"},
                {"domain_regex":["^risk-"],"action":"route","outbound":"local",
                 "override_address":"127.0.0.1","override_port":port(&sink)}],"final":"via"}
        });
        let guards = install(
            &mut doc,
            &Policy {
                mode: Mode::Block,
                services: [Service::Claude].into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(guards.len(), 1);
        let guard = guards[0];
        if unguarded {
            doc["route"]["rules"].as_array_mut().unwrap().remove(guard);
        }
        fs::write(tmp.path().join("config.json"), doc.to_string()).unwrap();
        drop((mixed, resolver));
        let mut core = Core(
            Command::new(&binary)
                .current_dir(tmp.path())
                .args(["run", "-c", "config.json"])
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        while TcpStream::connect(("127.0.0.1", inbound)).is_err() {
            assert!(
                core.0.try_wait().unwrap().is_none() && start.elapsed() < WAIT,
                "core startup failed"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let path = tmp.path().join("events.log");
        // Keep a separate established CONNECT tunnel alive across all rounds.
        let (client, mut peer) = handshake(inbound, &proxy, "existing.claude.ai");
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        let mut existing = BufReader::new(client);
        let mut line = String::new();
        existing.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        while !line.trim().is_empty() {
            line.clear();
            assert!(existing.read_line(&mut line).unwrap() > 0);
        }
        let mut times = Vec::new();
        for i in 0..30 {
            let host = format!("risk-{i}.claude.ai");
            let control = format!("risk-{i}.control.invalid");
            let normal = via(inbound, &proxy, &format!("normal-{i}.claude.ai"));
            assert!(normal, "positive control failed before injection");
            let fault_host = format!("fault-{i}.claude.ai");
            let (client, upstream) = handshake(inbound, &proxy, &fault_host);
            let injected = Instant::now();
            drop(upstream);
            let outage = !received(client, &fault_host);
            assert!(outage);
            assert_eq!(sink.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
            let ok = direct(inbound, &sink, &control);
            // Prove the unexpected resolver is live before checking for absence.
            assert!(
                query(dns_port, &control, 1, true)
                    .unwrap()
                    .ends_with(&[127, 0, 0, 62])
            );
            assert_eq!(trap_rx.recv_timeout(WAIT).unwrap(), control);
            let answer = query(dns_port, &host, 1, true).unwrap();
            let dns_leak = answer.ends_with(&[127, 0, 0, 62]);
            let receiver = if dns_leak { &trap_rx } else { &safe_rx };
            assert_eq!(receiver.recv_timeout(WAIT).unwrap(), host);
            assert!(dns_leak || answer.ends_with(&[127, 0, 0, 61]));
            // Use the same observation window regardless of the expected verdict.
            let client = request(inbound, &host);
            thread::sleep(Duration::from_millis(100));
            let contact = match sink.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_write_timeout(Some(WAIT)).unwrap();
                    stream.write_all(host.as_bytes()).unwrap();
                    true
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => false,
                Err(e) => panic!("cannot observe direct sink: {e}"),
            };
            let delivered = received(client, &host);
            assert_eq!(contact, delivered);
            let restored = via(inbound, &proxy, &format!("recover-{i}.claude.ai"));
            times.push(injected.elapsed());
            let token = format!("round-{i}\n");
            peer.write_all(token.as_bytes()).unwrap();
            line.clear();
            existing.read_line(&mut line).unwrap();
            assert_eq!(line, token);
            // Observe late connections after the fresh request has completed.
            thread::sleep(Duration::from_millis(100));
            assert_eq!(sink.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
            assert_eq!(proxy.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
            assert_eq!(
                trap_rx.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            );
            assert_eq!(
                safe_rx.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            );
            let log = fs::read_to_string(&path).unwrap();
            let denial = denied(&log, &host, guard);
            assert!(!denied(&log, &fault_host, guard));
            assert_eq!(
                denial,
                !unguarded,
                "{}",
                log.lines().rev().take(32).collect::<Vec<_>>().join("\n")
            );
            assert!(normal && ok && restored);
            assert_eq!(delivered, unguarded);
            assert_eq!(dns_leak, wrong_dns);
            let evidence = Evidence {
                normal_via_proxy: normal,
                fault_confirmed: outage,
                control_ok: ok,
                request_failed: !delivered,
                denial,
                forbidden_target: Some(contact),
                forbidden_dns: Some(dns_leak),
                recovered_via_proxy: restored,
            };
            assert_eq!(
                evidence.verdict(),
                if unguarded || wrong_dns {
                    Verdict::Violation
                } else {
                    Verdict::Rejected
                }
            );
        }
        times.sort();
        eprintln!(
            "B4 unguarded={unguarded} wrong_dns={wrong_dns} rounds=30 injection through recovery (includes 100ms observation) p50={:?} p95={:?}",
            times[14], times[28]
        );
    }
}
