//! Exercise the exact managed bytes with the selected binary and two loopback
//! HTTP proxies. Neither a resolver, a real outbound, nor a privileged service
//! participates. No user profile fields are interpolated into the probe config.
use super::*;
use std::{io, net::IpAddr, process::Stdio};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

fn valid_sample(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub(crate) async fn probe(
    port: u16,
    password: &str,
    host: &str,
    yes: &TcpListener,
    no: &TcpListener,
) -> io::Result<bool> {
    let mut client = loop {
        match TcpStream::connect(("127.0.0.1", port)).await {
            Ok(c) => break c,
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                sleep(Duration::from_millis(30)).await
            }
            Err(e) => return Err(e),
        }
    };
    // SOCKS5 username/password, followed by the unresolvable test destination.
    client.write_all(&[5, 1, 2]).await?;
    let mut response = [0u8; 2];
    client.read_exact(&mut response).await?;
    if response != [5, 2] {
        return Err(io::Error::other("auth required"));
    }
    client
        .write_all(&[1, 1, b'p', password.len() as u8])
        .await?;
    client.write_all(password.as_bytes()).await?;
    client.read_exact(&mut response).await?;
    if response != [1, 0] {
        return Err(io::Error::other("auth failed"));
    }
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend(ip.octets());
        }
        Err(_) => {
            request.extend([3, host.len() as u8]);
            request.extend(host.as_bytes());
        }
    }
    request.extend(443u16.to_be_bytes());
    client.write_all(&request).await?;
    let (matched, mut sink) = tokio::select! {
        stream=yes.accept()=>(true,stream?.0),
        stream=no.accept()=>(false,stream?.0)
    };
    let canonical_host = match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => format!("[{v6}]"),
        Ok(std::net::IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => host.to_ascii_lowercase(),
    };
    let expected = format!("CONNECT {canonical_host}:443 ");
    let mut buffer = vec![0u8; expected.len()];
    sink.read_exact(&mut buffer).await?;
    if !buffer.eq_ignore_ascii_case(expected.as_bytes()) {
        return Err(io::Error::other("unexpected probe request"));
    }
    Ok(matched)
}

pub(super) async fn verify(
    kernel: &KernelVersionRecord,
    bytes: &[u8],
    hit: &str,
    miss: &str,
) -> RouteResult<()> {
    if bytes.len() > MAX_BYTES
        || !bytes.starts_with(b"SRS")
        || !valid_sample(hit)
        || !valid_sample(miss)
        || hit.eq_ignore_ascii_case(miss)
    {
        return Err(error(VERIFY));
    }
    let (dir, executable) = crate::diagnostics::isolated_kernel(kernel.clone()).await?;
    let path = dir.path().join("test.srs");
    let config = dir.path().join("config.json");
    vault::write_bytes_atomic(&path, bytes)?;
    let yes = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|_| error(VERIFY))?;
    let no = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|_| error(VERIFY))?;
    // Even if a future core tries to resolve a test hostname, fail the check
    // without passing the name to a system resolver.
    let dns = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .map_err(|_| error(VERIFY))?;
    let mut packet = [0; 1];
    let port = allocate_loopback_port()?;
    let password = Uuid::new_v4().to_string();
    let doc = json!({
        "log":{"disabled":true},
        "dns":{"servers":[{"type":"udp","tag":"sink","server":"127.0.0.1","server_port":dns.local_addr().map_err(|_|error(VERIFY))?.port()}],"final":"sink"},
        "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":port,"users":[{"username":"p","password":password}]}],
        "outbounds":[
          {"tag":"yes","type":"http","server":"127.0.0.1","server_port":yes.local_addr().map_err(|_|error(VERIFY))?.port()},
          {"tag":"no","type":"http","server":"127.0.0.1","server_port":no.local_addr().map_err(|_|error(VERIFY))?.port()}
        ],
        "route":{"rule_set":[{"type":"local","format":"binary","tag":"test","path":path}],
                 "rules":[{"rule_set":["test"],"outbound":"yes"}],"final":"no"}
    });
    vault::save_json_atomic(&config, &doc)?;
    let mut child = singbox_manager::process_guard::kernel_command(&executable)
        .args(["run", "-c"])
        .arg(&config)
        .current_dir(dir.path())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| error(VERIFY))?;
    let checks = async {
        let first = probe(port, &password, hit, &yes, &no).await?;
        let second = probe(port, &password, miss, &yes, &no).await?;
        Ok::<bool, io::Error>(first && !second)
    };
    let ok = tokio::select! {
        result=timeout(Duration::from_secs(5),checks)=>matches!(result,Ok(Ok(true))),
        _=child.wait()=>false,
        _=dns.recv_from(&mut packet)=>false,
    };
    let _ = child.kill().await;
    if !ok {
        return Err(error(VERIFY));
    }
    Ok(())
}
