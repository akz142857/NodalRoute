//! Real sing-box. No changes to system settings, real accounts, network interfaces or DNS.
use core_model::{AppSettings, SourceKind};
use serde_json::json;
use singbox_compiler::compile_profile;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

struct Core(Child);
impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn upstream(id: u8) -> (u16, Receiver<String>) {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let (tx, rx) = channel();
    udp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = udp.recv_from(&mut buf) {
            let mut i = 12;
            let mut labels = vec![];
            while i < len && buf[i] > 0 {
                let end = i + 1 + buf[i] as usize;
                labels.push(String::from_utf8_lossy(&buf[i + 1..end]).to_lowercase());
                i = end;
            }
            let domain = labels.join(".");
            if tx.send(domain.clone()).is_err() {
                break;
            }
            if domain.starts_with("timeout.") {
                continue;
            }
            let mut answer = buf[..i + 5].to_vec();
            answer[2..4].copy_from_slice(&[0x81, 0x80]);
            answer[6..12].fill(0);
            if domain.starts_with("missing.") {
                answer[3] |= 3;
            } else {
                answer[7] = 1;
                let t = buf[i + 2];
                let id = if domain.starts_with("web.") { 1 } else { id };
                let data = if t == 28 {
                    let mut v = vec![0; 16];
                    v[15] = id;
                    v
                } else {
                    vec![127, 0, 0, id]
                };
                answer.extend_from_slice(&[0xc0, 12, 0, t, 0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
                answer.extend_from_slice(&data);
            }
            udp.send_to(&answer, peer).unwrap();
        }
    });
    (port, rx)
}

fn query(port: u16, name: &str, kind: u8, tcp: bool) -> std::io::Result<Vec<u8>> {
    let mut packet = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, kind, 0, 1]);
    let wait = Some(Duration::from_secs(7));
    if tcp {
        let mut client = TcpStream::connect(("127.0.0.1", port))?;
        client.set_read_timeout(wait)?;
        client.write_all(&(packet.len() as u16).to_be_bytes())?;
        client.write_all(&packet)?;
        let mut head = [0; 2];
        client.read_exact(&mut head)?;
        let mut body = vec![0; u16::from_be_bytes(head) as usize];
        client.read_exact(&mut body)?;
        Ok(body)
    } else {
        let client = UdpSocket::bind("127.0.0.1:0")?;
        client.set_read_timeout(wait)?;
        client.send_to(&packet, ("127.0.0.1", port))?;
        let mut answer = vec![0; 2048];
        let (size, _) = client.recv_from(&mut answer)?;
        answer.truncate(size);
        Ok(answer)
    }
}

#[test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
fn private_dns_two_scenes_loopback() {
    let tmp = tempfile::tempdir().unwrap();
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    let (public, public_log) = upstream(50);
    let (office, office_log) = upstream(51);
    let (home, home_log) = upstream(52);
    for (selected, other, id) in [(office, home, 51), (home, office, 52)] {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let proxy_trap = TcpListener::bind("127.0.0.1:0").unwrap();
        let web = TcpListener::bind("127.0.0.1:0").unwrap();
        let web_port = web.local_addr().unwrap().port();
        let data_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut settings = AppSettings {
            enable_ipv6: true,
            ..Default::default()
        };
        settings.dns_override.enabled = false;
        settings.dns_override.internal = serde_json::from_value(json!({
            "enabled":true, "name":format!("active-{id}"), "server":format!("127.0.0.1:{selected}"),"suffixes":"Office.invalid.,private.fake.invalid",
            "additional":[{"server":format!("127.0.0.1:{other}"),"suffixes":"child.office.invalid"}],
            "saved":[{"name":"away","server":format!("127.0.0.1:{other}"),"suffixes":"office.invalid, only.away.invalid, off.office.invalid"}]
        })).unwrap();
        let cfg = json!({
            "log":{"level":"warn"},
            "dns":{"servers":[{"type":"udp","tag":"outside","server":"127.0.0.1","server_port":public},
                {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],
                "rules":[{"domain_suffix":"fake.invalid","server":"fake"}],"final":"outside"},
            "inbounds":[{"type":"direct","tag":"resolver","listen":"127.0.0.1","listen_port":port,"override_address":"127.0.0.1","override_port":53},
                {"type":"direct","network":"tcp","tag":"web","listen":"127.0.0.1","listen_port":data_port,
                 "override_address":"web.office.invalid","override_port":web_port}],
            "outbounds":[{"type":"direct","tag":"direct"},
                {"type":"http","tag":"proxy","server":"127.0.0.1","server_port":proxy_trap.local_addr().unwrap().port()}],
            "route":{"default_domain_resolver":"outside","rules":[{"inbound":"resolver","action":"hijack-dns"}],"final":"proxy"},
            "experimental":{"cache_file":{"enabled":true,"path":"cache.db","store_fakeip":true}}
        });
        let compiled = compile_profile(
            "test",
            &cfg.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        let path = tmp.path().join("config.json");
        std::fs::write(&path, compiled.compiled_pretty).unwrap();
        let mut core = Core(
            Command::new(&binary)
                .current_dir(tmp.path())
                .args(["run", "-c", "config.json"])
                .spawn()
                .unwrap(),
        );
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            assert!(core.0.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(20));
        }
        // The same private policy must work for actual connections. The default
        // resolver points to our outside control, which must not see web.office.invalid.
        let mut client = TcpStream::connect(("127.0.0.1", data_port)).unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: web.office.invalid\r\n\r\n")
            .unwrap();
        web.set_nonblocking(true).unwrap();
        let mut connected = false;
        for _ in 0..150 {
            if web.accept().is_ok() {
                connected = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(connected, "private connection did not reach loopback");
        proxy_trap.set_nonblocking(true).unwrap();
        assert_eq!(
            proxy_trap.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let a = query(port, "git.office.invalid", 1, true).unwrap();
        assert!(a.ends_with(&[127, 0, 0, id]), "{a:?}");
        assert_eq!(
            query(port, "office.invalid", 28, false).unwrap().last(),
            Some(&id)
        );
        assert_eq!(
            query(port, "x.child.office.invalid", 1, true)
                .unwrap()
                .last(),
            Some(&(103 - id))
        );
        assert_eq!(
            query(port, "missing.office.invalid", 1, true).unwrap()[3] & 15,
            3
        );
        for blocked in ["only.away.invalid", "off.office.invalid"] {
            assert_ne!(query(port, blocked, 1, true).unwrap()[3] & 15, 0);
        }
        assert_eq!(
            query(port, "notoffice.invalid", 1, true).unwrap().last(),
            Some(&50)
        );
        let private_fake = query(port, "private.fake.invalid", 1, true).unwrap();
        assert!(private_fake.ends_with(&[127, 0, 0, id]));
        let fake = query(port, "abc.fake.invalid", 1, true).unwrap();
        assert_eq!(&fake[fake.len() - 4..fake.len() - 2], &[198, 18]);
        if id == 52
            && let Ok(answer) = query(port, "timeout.office.invalid", 1, true)
        {
            assert_ne!(answer[3] & 15, 0);
        }
        assert_eq!(
            public_log.try_iter().collect::<Vec<_>>(),
            ["notoffice.invalid"]
        );
        let (primary, child) = if id == 51 {
            (&office_log, &home_log)
        } else {
            (&home_log, &office_log)
        };
        let lookups = primary.try_iter().collect::<Vec<_>>();
        assert!(lookups.contains(&"git.office.invalid".to_owned()));
        assert!(lookups.contains(&"web.office.invalid".to_owned()));
        if id == 52 {
            assert!(lookups.contains(&"timeout.office.invalid".to_owned()));
        }
        assert_eq!(
            child.try_iter().collect::<Vec<_>>(),
            ["x.child.office.invalid"]
        );
    }
}
