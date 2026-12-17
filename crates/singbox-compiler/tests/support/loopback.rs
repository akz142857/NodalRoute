use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::process::Child;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

pub struct Core(pub Child);
impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn upstream(id: u8) -> (u16, Receiver<String>) {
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

pub fn query(port: u16, name: &str, kind: u8, tcp: bool) -> std::io::Result<Vec<u8>> {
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
