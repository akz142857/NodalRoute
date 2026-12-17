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
        Ok("certificate".to_owned()),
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
        let evidence = Verified(vec![(1, binding(ob), Ok(pem.clone()))]);
        let saved = evidence.apply(template.clone()).unwrap().output;
        assert_eq!(
            saved.sha256,
            hex::encode(Sha256::digest(saved.compiled_pretty.as_bytes()))
        );
        assert!(!required(&saved.compiled_json));
        assert!(restore(&template.compiled_json, saved.compiled_json.clone()).is_some());
        for value in [
            Value::Null,
            json!(format!("{pem}{pem}")),
            json!("-----BEGIN CERTIFICATE-----\nwrong"),
        ] {
            let mut bad = saved.compiled_json.clone();
            bad["outbounds"][1]["tls"]["certificate"] = value;
            assert!(restore(&template.compiled_json, bad).is_none());
        }
        template.compiled_json["outbounds"][1]["tls"]["certificate"] =
            json!(format!("{}{invalid}", singbox_compiler::source::PIN_PREFIX));
        assert!(restore(&template.compiled_json, saved.compiled_json.clone()).is_none());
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
            probe(node.clone(), valid.clone())
                .await
                .unwrap_err()
                .message,
            NAME
        );
        let compat = valid.replace("leaf:", "leaf-spki:");
        if kind == "anytls" {
            assert_eq!(probe(node, compat).await.unwrap_err().message, INVALID);
            continue;
        }
        assert_eq!(
            probe(node.clone(), invalid.replace("leaf:", "leaf-spki:"))
                .await
                .unwrap_err()
                .message,
            MISMATCH
        );
        let proof = probe(node, compat.clone()).await.unwrap();
        let ob = &mut template.compiled_json["outbounds"][1];
        ob["tls"]["certificate"] =
            json!(format!("{}{compat}", singbox_compiler::source::PIN_PREFIX));
        ob["tls"]["server_name"] = json!("wrong.example.org");
        let resolved = Verified(vec![(1, binding(ob), Ok(proof))])
            .apply(template.clone())
            .unwrap();
        let runtime = resolved.output.compiled_json.clone();
        let tls = &runtime["outbounds"][1]["tls"];
        assert!(tls.get("certificate").is_none() && tls.get("insecure").is_none());
        let (_, x509) = X509Certificate::from_der(&cert).unwrap();
        assert_eq!(
            tls["certificate_public_key_sha256"][0],
            STANDARD.encode(Sha256::digest(x509.public_key().raw))
        );
        assert!(restore(&template.compiled_json, runtime.clone()).is_none());
        let archive = resolved.into_archive();
        assert_eq!(restore(&template.compiled_json, archive).unwrap(), runtime);
        for (at, why) in [
            (x509.validity().not_before.timestamp() - 1, EARLY),
            (x509.validity().not_after.timestamp() + 1, EXPIRED),
        ] {
            let verifier = Pinned {
                digest: Sha256::digest(cert.as_ref()).into(),
                allow_ca: false,
                pin_only: true,
                reason: Default::default(),
                provider: Arc::new(crypto::ring::default_provider()),
            };
            let name = ServerName::try_from("wrong.example.org").unwrap();
            assert!(
                verifier
                    .verify_server_cert(
                        &cert,
                        &[],
                        &name,
                        &[],
                        UnixTime::since_unix_epoch(Duration::from_secs(at as u64))
                    )
                    .is_err()
            );
            assert_eq!(verifier.reason.get(), Some(&why));
        }
    }
    peer.kill().await.unwrap();
}

#[test]
fn isolating_first_global_candidate_preserves_the_private_selector() {
    use singbox_compiler::selection::{AUTO, Layout};

    for count in [2, 3] {
        let tags = &["bad", "ok", "other"][..count];
        let mut outbounds = vec![json!({"type":"selector","tag":"Main","outbounds":tags})];
        outbounds.extend(tags.iter().map(|tag| {
            json!({"tag":tag,"type":"http","server":"127.0.0.1","server_port":8080})
        }));
        let raw = json!({"outbounds":outbounds,"route":{"final":"Main","rules":[]}});
        let mut doc = singbox_compiler::compile_profile(
            "test",
            &raw.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap()
        .compiled_json;
        assert!(Layout::from_config(&doc).is_internal(AUTO));
        isolation::exclude(&mut doc, &["bad".to_owned()].into()).unwrap();
        let layout = Layout::from_config(&doc);
        assert!(layout.is_internal(AUTO));
        assert_eq!(layout.follow.as_deref(), Some("Main"));
        assert_eq!(layout.global_candidates, &tags[1..]);
        assert_eq!(doc["outbounds"][0]["default"], "ok");
        assert_eq!(doc["outbounds"][1], json!({"type":"block","tag":"bad"}));
    }
}

#[test]
fn isolation_preserves_healthy_members_and_cannot_fall_back_to_direct() {
    let mut output = compiled();
    let mut bad = output.compiled_json["outbounds"][1].clone();
    bad["tag"] = json!("sensitive");
    output.compiled_json = json!({
        "outbounds":[bad, {"tag":"ok","type":"vless"}, {"tag":"local","type":"direct"},
            {"type":"selector","tag":"choice","default":"sensitive","outbounds":["local","sensitive","ok"]},
            {"type":"urltest","tag":"auto","outbounds":["sensitive","ok"]}],
        "route":{"final":"choice"}
    });
    let evidence = || Verified(vec![(0, binding(&bad), Err(error(MISMATCH)))]);
    let resolved = evidence().apply(output.clone()).unwrap();
    assert_eq!(
        resolved.isolated,
        vec![format!("Hysteria2 #1 · {MISMATCH}")]
    );
    assert!(!resolved.output.compiled_pretty.contains("private"));
    let nodes = &resolved.output.compiled_json["outbounds"];
    assert_eq!(nodes[0], json!({"type":"block","tag":"sensitive"}));
    assert_eq!(nodes[3]["outbounds"], json!(["local", "ok"]));
    assert_eq!(nodes[3]["default"], "ok");
    assert_eq!(nodes[4]["outbounds"], json!(["ok"]));
    assert!(restore(&output.compiled_json, resolved.into_archive()).is_some());
    for (path, value) in [
        ("/route/final", json!("sensitive")),
        ("/outbounds/3/outbounds", json!(["sensitive", "local"])),
        ("/outbounds/4/outbounds", json!(["sensitive"])),
        ("/outbounds/0/server_port", json!(12345)),
    ] {
        let mut unsafe_doc = output.clone();
        *unsafe_doc.compiled_json.pointer_mut(path).unwrap() = value;
        assert!(evidence().apply(unsafe_doc).is_err());
    }
    output.compiled_json["outbounds"][1]["detour"] = json!("sensitive");
    assert!(evidence().apply(output.clone()).is_err());

    // Fixed rule-set download_detour and block-only/direct-only nested groups must fail closed.
    let mut download_dep = compiled();
    download_dep.compiled_json = json!({
        "outbounds":[bad.clone(), {"tag":"ok","type":"vless"},
            {"type":"selector","tag":"choice","outbounds":["sensitive","ok"]}],
        "route":{"final":"choice","rule_set":[{"tag":"rs","type":"remote","download_detour":"sensitive"}]}
    });
    assert!(evidence().apply(download_dep).is_err());

    for nested in [
        json!({"type":"selector","tag":"sink","outbounds":["reject"]}),
        json!({"type":"selector","tag":"sink","outbounds":["local"]}),
    ] {
        let mut sink_doc = compiled();
        sink_doc.compiled_json = json!({
            "outbounds":[bad.clone(), {"tag":"ok","type":"vless"},
                {"tag":"local","type":"direct"}, {"tag":"reject","type":"block"},
                nested,
                {"type":"selector","tag":"choice","default":"sensitive","outbounds":["sensitive","sink"]}],
            "route":{"final":"choice"}
        });
        assert!(evidence().apply(sink_doc).is_err());
    }
}
