use super::*;
use core_model::{AppSettings, SourceKind};
use rustls::pki_types::pem::PemObject;
use serde_json::json;

fn compiled() -> CompilationOutput {
    singbox_compiler::compile_profile(
        "pin",
        &format!("hy2://private@127.0.0.1:8443?pinSHA256={}", "aa".repeat(32)),
        SourceKind::UriList,
        &[],
        &AppSettings::default(),
        None,
        None,
    )
    .unwrap()
}

#[tokio::test]
async fn passive_preflight_cannot_create_a_forwarding_node_or_weaken_storage() {
    let mut output = compiled();
    let check = offline_check(output.clone()).unwrap();
    assert_eq!(check.compiled_json["outbounds"][1]["type"], "block");
    assert!(!required(&check.compiled_json));
    assert!(required(&output.compiled_json));
    assert!(Verified::default().apply(output.clone()).is_err());
    let evidence = Verified(vec![(
        1,
        binding(&output.compiled_json["outbounds"][1]),
        "certificate".to_owned(),
    )]);
    output.compiled_json["outbounds"][1]["server_port"] = json!(9001);
    assert!(evidence.apply(output).is_err());
    let node = compiled().compiled_json["outbounds"][1].clone();
    let too_many = json!({"outbounds":vec![node;33]});
    assert!(
        Verified::prepare(&too_many)
            .await
            .err()
            .unwrap()
            .message
            .contains("上限")
    );
    for host in [
        "127.0.0.1",
        "localhost.",
        "::ffff:127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "198.18.1.1",
        "example.local",
        "::1",
        "invalid",
        "hidden.lan",
        "0.1.2.3",
        "240.0.0.1",
    ] {
        assert!(address(host, 443).await.is_err(), "{host}");
    }
    for (field, value) in [
        ("detour", json!("via")),
        ("server", json!("private.example.org")),
    ] {
        let mut doc = compiled().compiled_json;
        doc["outbounds"][1]["server"] = json!("example.org");
        doc["outbounds"][1][field] = value;
        doc["dns"]["rules"] = json!([{"server":"hosts-dns","domain":["private.example.org"]}]);
        let e = Verified::prepare(&doc).await.err().unwrap();
        assert!(e.message.contains(INVALID));
        assert!(!e.message.contains("private"));
    }
}

#[tokio::test]
#[ignore = "requires OpenSSL, local TCP and UDP sockets and NODAL_ROUTE_TEST_SING_BOX"]
async fn validates_exact_der_and_name_over_tls_and_salamander_quic() {
    use std::process::Stdio;
    let temp = crate::test_https::Server::identity();
    let dir = temp.path();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let cert = CertificateDer::from_pem_file(dir.join("cert.pem")).unwrap();
    let valid = format!("leaf:{}", hex::encode(Sha256::digest(cert.as_ref())));
    let invalid = format!("leaf:{}", "00".repeat(32));
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let obfs = json!({"type":"salamander","password":"fixture-obfs"});
    let tls = json!({"enabled":true,"certificate_path":"cert.pem","key_path":"key.pem"});
    let cfg = json!({
        "inbounds":[
            {"type":"anytls","tag":"a","listen":"127.0.0.1","listen_port":tcp.port(),
             "users":[{"name":"fixture","password":"fixture"}],"tls":tls},
            {"type":"hysteria2","tag":"h","listen":"127.0.0.1","listen_port":addr.port(),
             "obfs":obfs,"users":[{"password":"fixture"}],"tls":tls}
        ],
        "outbounds":[{"type":"block","tag":"blocked"}]
    });
    std::fs::write(dir.join("server.json"), cfg.to_string()).unwrap();
    let mut peer =
        tokio::process::Command::new(std::env::var_os("NODAL_ROUTE_TEST_SING_BOX").unwrap())
            .args(["run", "-c", "server.json"])
            .current_dir(dir)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while tokio::net::TcpStream::connect(tcp).await.is_err() {
            assert!(peer.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    for (kind, addr) in [("anytls", tcp), ("hysteria2", addr)] {
        let mut node =
            json!({"type":kind,"tls":{"enabled":true,"server_name":"profile.example.org"}});
        if kind == "hysteria2" {
            node["obfs"] = obfs.clone();
        }
        let probe = |node: Value, pin: String| async move {
            tokio::time::timeout(Duration::from_secs(5), probe_at(&node, &pin, addr))
                .await
                .unwrap()
        };
        let pem = probe(node.clone(), valid.clone()).await.unwrap();
        let mut template = compiled();
        let ob = &mut template.compiled_json["outbounds"][1];
        ob["tls"]["certificate"] =
            json!(format!("{}{valid}", singbox_compiler::source::PIN_PREFIX));
        ob["type"] = json!(kind);
        let evidence = Verified(vec![(1, binding(ob), pem.clone())]);
        let saved = evidence.apply(template.clone()).unwrap();
        assert_eq!(
            saved.sha256,
            hex::encode(Sha256::digest(saved.compiled_pretty.as_bytes()))
        );
        assert!(!required(&saved.compiled_json));
        assert!(rollback_matches(
            &template.compiled_json,
            &saved.compiled_json
        ));
        for value in [
            Value::Null,
            json!(format!("{pem}{pem}")),
            json!("-----BEGIN CERTIFICATE-----\nwrong"),
        ] {
            let mut bad = saved.compiled_json.clone();
            bad["outbounds"][1]["tls"]["certificate"] = value;
            assert!(!rollback_matches(&template.compiled_json, &bad));
        }
        template.compiled_json["outbounds"][1]["tls"]["certificate"] =
            json!(format!("{}{invalid}", singbox_compiler::source::PIN_PREFIX));
        assert!(!rollback_matches(
            &template.compiled_json,
            &saved.compiled_json
        ));
        assert_eq!(
            CertificateDer::from_pem_slice(pem.as_bytes()).unwrap(),
            cert
        );
        assert_eq!(
            probe(node.clone(), invalid.clone())
                .await
                .unwrap_err()
                .message,
            MISMATCH
        );
        node["tls"]["server_name"] = json!("wrong.example.org");
        assert_eq!(
            probe(node, valid.clone()).await.unwrap_err().message,
            MISMATCH
        );
    }
    peer.kill().await.unwrap();
}
