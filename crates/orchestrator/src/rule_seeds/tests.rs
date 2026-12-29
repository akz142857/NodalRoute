use super::*;
use serde_json::json;
use std::fs;

fn compiled() -> CompilationOutput {
    let yaml = r#"
proxies:
  - {name: test, type: socks5, server: 127.0.0.1, port: 1080}
rules:
  - GEOIP,CN,DIRECT,no-resolve
  - GEOSITE,CN,DIRECT
  - MATCH,test
"#;
    singbox_compiler::compile_profile(
        "synthetic",
        yaml,
        SourceKind::ClashYaml,
        &[],
        &AppSettings {
            block_ads_telemetry: false,
            ..Default::default()
        },
        None,
        None,
    )
    .unwrap()
}

#[test]
fn archive_matches_reviewed_inputs() {
    let pins: Value =
        serde_json::from_str(include_str!("../../assets/offline-sources.json")).unwrap();
    assert_eq!(
        pins["archives"]["rule-seeds.zip"],
        hex::encode(Sha256::digest(PACK))
    );
    let mut archive = ZipArchive::new(Cursor::new(PACK)).unwrap();
    assert_eq!(pins["rules"], archive.len());
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let mut data = vec![];
        entry.read_to_end(&mut data).unwrap();
        assert!(data.starts_with(b"SRS"));
    }
}

#[test]
fn staging_preserves_remote_identity_and_repairs_corrupt_seeds() {
    let dir = tempfile::tempdir().unwrap();
    let output = compiled();
    let original = &output.compiled_json;
    let sets = original["route"]["rule_set"].as_array().unwrap();
    assert_eq!(sets.len(), 2);
    for tun in [false, true] {
        let sink = if tun {
            retention::Sink::Inherit
        } else {
            retention::Sink::UserKernel
        };
        let mut plan = exit_protection::Plan::prepare(original, Default::default(), tun);
        let staged =
            retention::stage(dir.path(), &output, sink, Some(&mut plan), None, true).unwrap();
        let mut doc: Value = vault::load_json_or_default(staged.path()).unwrap();
        for i in 0..2 {
            let entry = &doc["route"]["rule_set"][i];
            assert_eq!(entry["http_client"], sets[i]["http_client"]);
            let path = Path::new(entry["initial_path"].as_str().unwrap());
            assert!(path.starts_with(dir.path()));
            assert_eq!(
                fs::read(path).unwrap(),
                seed(dir.path(), &sets[i]).unwrap().1
            );
            fs::write(path, b"broken").unwrap();
        }
        normalize(dir.path(), &mut doc, original);
        assert_eq!(doc["route"]["rule_set"], original["route"]["rule_set"]);
    }
    let legacy = retention::stage(
        dir.path(),
        &output,
        retention::Sink::UserKernel,
        None,
        None,
        false,
    )
    .unwrap();
    let doc: Value = vault::load_json_or_default(legacy.path()).unwrap();
    assert_eq!(doc["route"]["rule_set"], original["route"]["rule_set"]);
    assert!(sets.iter().all(|item| item.get("initial_path").is_none()));
}

#[test]
fn never_substitute_custom_or_managed_sets() {
    let dir = tempfile::tempdir().unwrap();
    let original = compiled().compiled_json;
    let mut entry = original["route"]["rule_set"][0].clone();
    for (key, value) in [
        ("type", json!("local")),
        ("url", json!("https://example.invalid/geoip-cn.srs")),
        (
            "url",
            json!(format!("{}?custom=1", entry["url"].as_str().unwrap())),
        ),
        ("initial_path", json!("user.srs")),
        ("format", json!("source")),
        ("http_client", json!("custom")),
        ("tag", json!("geoip-us")),
    ] {
        let mut item = entry.clone();
        item[key] = value;
        let mut doc = json!({"route":{"rule_set":[item]}});
        install(dir.path(), &mut doc).unwrap();
        assert_eq!(doc["route"]["rule_set"][0], item);
    }
    entry["initial_path"] = json!("other.srs");
    let mut doc = json!({"route":{"rule_set":[entry]}});
    normalize(dir.path(), &mut doc, &original);
    assert_eq!(doc["route"]["rule_set"][0], entry);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX >= 1.14 plus OpenSSL, Python 3 and loopback sockets"]
async fn real_kernel_bootstraps_then_uses_updated_cache_offline() {
    use singbox_manager::process_guard::kernel_command;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    let bin = PathBuf::from(std::env::var_os("NODAL_ROUTE_TEST_SING_BOX").unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = dir.join("config.json");
    let listen = || TcpListener::bind(("127.0.0.1", 0));
    let server = listen().await.unwrap();
    let yes = listen().await.unwrap();
    let no = listen().await.unwrap();
    let controller = listen().await.unwrap();
    let api = controller.local_addr().unwrap().to_string();
    let port = allocate_loopback_port().unwrap();
    drop(controller);
    let secret = generate_session_secret();
    let password = uuid::Uuid::new_v4().to_string();
    let mut translated = compiled().compiled_json;
    install(dir, &mut translated).unwrap();
    let mut sets = translated["route"]["rule_set"].take();
    for entry in sets.as_array_mut().unwrap() {
        assert!(entry["initial_path"].is_string());
        // Only the loopback fixture may see a download request.
        entry.as_object_mut().unwrap().remove("http_client");
        entry["url"] = json!(format!(
            "http://{}/{}",
            server.local_addr().unwrap(),
            entry["tag"].as_str().unwrap()
        ));
        entry["update_interval"] = json!("1s");
    }
    let mut doc = json!({
        "log":{"level":"error"},
        "experimental":{"clash_api":{"external_controller":api,"secret":secret},"cache_file":{"enabled":true,"path":dir.join("cache.db")}},
        "dns":{"servers":[{"type":"udp","tag":"sink","server":"127.0.0.1","server_port":1}]},
        "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":port,"users":[{"username":"p","password":password}]}],
        "outbounds":[
          {"tag":"download","type":"direct"},
          {"tag":"yes","type":"http","server":"127.0.0.1","server_port":yes.local_addr().unwrap().port()},
          {"tag":"no","type":"http","server":"127.0.0.1","server_port":no.local_addr().unwrap().port()}
        ],
        "route":{"rule_set":sets,"rules":[{"rule_set":["geoip-cn","geosite-cn"],"outbound":"yes"},{"network":"tcp","outbound":"no"}],"final":"download"}
    });
    let run = || {
        ManagedKernelProcess::spawn_and_probe(
            "fixture".into(),
            bin.clone(),
            config.clone(),
            dir.into(),
            api.clone(),
            secret.clone(),
            port,
        )
    };
    let probe = |host: &'static str| managed_rules::probe::probe(port, &password, host, &yes, &no);
    let serve = |bytes: Option<Vec<u8>>| async {
        let (mut conn, _) = server.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = conn.read(&mut buf).await.unwrap();
        let site = buf[..n].starts_with(b"GET /geosite-cn ");
        if let Some(bytes) = bytes.filter(|_| site) {
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            conn.write_all(response.as_bytes()).await.unwrap();
            conn.write_all(&bytes).await.unwrap();
        } else {
            conn.write_all(
                b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        }
        site
    };
    timeout(Duration::from_secs(15), async {
        // Control: the same GeoIP request used to abort startup before the inbound was ready.
        let mut control = doc.clone();
        control["route"]["rule_set"][0]
            .as_object_mut()
            .unwrap()
            .remove("initial_path");
        vault::save_json_atomic(&config, &control).unwrap();
        preflight_check_config(&bin, &config).await.unwrap();
        let (result, site) = tokio::join!(run(), serve(None));
        assert!(!site);
        let err = result.err().expect("missing rule must fail closed");
        assert!(err.message.contains("规则集"));
        assert!(
            err.detail
                .as_deref()
                .unwrap()
                .contains("initial rule-set: geoip-cn")
        );

        vault::save_json_atomic(&config, &doc).unwrap();
        preflight_check_config(&bin, &config).await.unwrap();
        let mut child = run().await.unwrap();
        assert_ne!(serve(None).await, serve(Some(b"invalid".to_vec())).await);
        assert!(probe("1.0.1.1").await.unwrap());
        assert!(probe("fixture.example.cn").await.unwrap());
        assert!(!probe("update.invalid").await.unwrap());

        // Deliver a new, observably different GeoSite rule, then lose the server.
        vault::save_json_atomic(
            &dir.join("update.json"),
            &json!({"version":1,"rules":[{"domain":["update.invalid"]}]}),
        )
        .unwrap();
        assert!(
            kernel_command(&bin)
                .current_dir(dir)
                .args(["rule-set", "compile", "update.json"])
                .status()
                .await
                .unwrap()
                .success()
        );
        let update = fs::read(dir.join("update.srs")).unwrap();
        while !serve(Some(update.clone())).await {}
        while !serve(Some(b"corrupt".to_vec())).await {}
        assert!(probe("update.invalid").await.unwrap());
        assert!(!probe("fixture.example.cn").await.unwrap());
        child.shutdown().await.unwrap();

        // A self-signed fixture must fail TLS without stopping the new process.
        let tls = test_https::Server::new();
        doc["route"]["rule_set"][0]["url"] = json!(format!("{}/sample.srs", tls.origin));
        doc["route"]["rule_set"][1]["update_interval"] = json!("24h");
        vault::save_json_atomic(&config, &doc).unwrap();
        let mut child = run().await.unwrap();
        while !child.recent_logs_text(16).contains("certificate") {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(probe("update.invalid").await.unwrap());
        assert!(!probe("fixture.example.cn").await.unwrap());
        assert!(probe("1.0.1.1").await.unwrap());
        if std::env::var_os("NR_TEST_BUNDLED_RULES").is_some() {
            let live = child.api_client.rule_updates().await.unwrap();
            assert!(
                live.iter()
                    .any(|r| r.source == "initial" && r.failure == "certificate" && r.updated == 0)
            );
            assert!(
                live.iter()
                    .any(|r| r.source == "cache" && r.updated > 0 && r.next > r.updated)
            );
        }
        child.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn native_aliases_templates_and_ad_shield_get_real_seeds() {
    let tmp = tempfile::tempdir().unwrap();
    let input = json!({"outbounds":[{"type":"socks","tag":"node","server":"127.0.0.1","server_port":9099}],
        "dns":{"servers":[{"type":"udp","server":"127.0.0.1","tag":"remote","detour":"node"}]},
        "route":{"final":"node","rule_set":[
            {"type":"remote","tag":"china","url":"https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"},
            {"type":"remote","tag":"geosite-cn","format":"binary","url":"https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs"},
            {"type":"remote","tag":"private","format":"binary","url":"https://example.invalid/private.srs"}]}});
    for enabled in [true, false] {
        let out = singbox_compiler::compile_profile(
            "native",
            &input.to_string(),
            SourceKind::SingBoxJson,
            &[],
            &AppSettings {
                block_ads_telemetry: enabled,
                ..Default::default()
            },
            None,
            None,
        )
        .unwrap();
        let mut doc = out.compiled_json;
        install(tmp.path(), &mut doc).unwrap();
        let sets = doc["route"]["rule_set"].as_array().unwrap();
        assert!(sets[0]["initial_path"].is_string() && sets[1]["initial_path"].is_string());
        assert!(sets[2].get("initial_path").is_none());
        assert_eq!(sets.len(), if enabled { 4 } else { 3 });
        if enabled {
            assert_eq!(sets[3]["http_client"]["detour"], "node");
            assert!(sets[3]["initial_path"].is_string());
            assert!(
                doc["dns"]["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["rule_set"][0] == "nr-ads" && r["action"] == "reject")
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX >= 1.14 and loopback sockets"]
async fn real_kernel_standalone_export_starts_without_seed_staging() {
    let bin = PathBuf::from(std::env::var_os("NODAL_ROUTE_TEST_SING_BOX").unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let raw = "proxies:\n  - {name: demo, type: socks5, server: 127.0.0.1, port: 1}\nrules:\n  - MATCH,demo\n";
    let mut doc = singbox_compiler::compile_standalone(raw, SourceKind::ClashYaml)
        .unwrap()
        .compiled_json;
    assert!(
        doc["route"]["rule_set"]
            .as_array()
            .is_none_or(|sets| sets.iter().all(|s| s["type"] != "remote"))
    );
    // Only replace shared listener defaults and the API secret. No rule-seed installation.
    let port = allocate_loopback_port().unwrap();
    let addr = format!(
        "127.0.0.1:{}",
        crate::lifecycle::separate_api_port(port).unwrap()
    );
    let secret = generate_session_secret();
    doc["inbounds"][0]["listen_port"] = json!(port);
    doc["experimental"]["clash_api"]["external_controller"] = json!(addr);
    doc["experimental"]["clash_api"]["secret"] = json!(secret);
    let config = dir.join("standalone.json");
    vault::save_json_atomic(&config, &doc).unwrap();
    preflight_check_config(&bin, &config).await.unwrap();
    let mut child = ManagedKernelProcess::spawn_and_probe(
        "standalone".into(),
        bin,
        config,
        dir.into(),
        addr,
        secret,
        port,
    )
    .await
    .unwrap();
    child.shutdown().await.unwrap();
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX >= 1.14 and loopback sockets"]
async fn real_kernel_native_json_and_ad_dns_start_offline() {
    let bin = PathBuf::from(std::env::var_os("NODAL_ROUTE_TEST_SING_BOX").unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let port = allocate_loopback_port().unwrap();
    let rt = singbox_compiler::RuntimeInjection {
        mixed_port: port,
        allow_lan: false,
        clash_api_addr: format!(
            "127.0.0.1:{}",
            crate::lifecycle::separate_api_port(port).unwrap()
        ),
        clash_api_secret: generate_session_secret(),
        cache_file_path: Some(dir.join("cache.db").to_string_lossy().into_owned()),
        enable_tun: false,
        lan_dns: Some(singbox_compiler::LanDns::HostsOnly),
        tun_stack: "system".into(),
        routing_mode: Default::default(),
    };
    let input = json!({
        "outbounds":[{"type":"socks","tag":"node","server":"127.0.0.1","server_port":1}],
        "dns":{"servers":[{"type":"udp","server":"127.0.0.1","tag":"remote","detour":"node"}]},
        "route":{"final":"node","rule_set":[
            {"type":"remote","tag":"china","url":"https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs","http_client":{"detour":"node"}},
            {"type":"remote","tag":"geosite-cn","format":"binary","url":"https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs","http_client":{"detour":"node"}}],
            "rules":[{"rule_set":["china","geosite-cn"],"outbound":"node"}]}
    });
    let out = singbox_compiler::compile_profile(
        "offline",
        &input.to_string(),
        SourceKind::SingBoxJson,
        &[],
        &AppSettings {
            block_ads_telemetry: true,
            ..Default::default()
        },
        Some(&rt),
        None,
    )
    .unwrap();
    let staged =
        retention::stage(dir, &out, retention::Sink::UserKernel, None, None, true).unwrap();
    let mut doc: Value = vault::load_json_or_default(staged.path()).unwrap();
    let sets = doc["route"]["rule_set"].as_array_mut().unwrap();
    assert_eq!(sets.len(), 3);
    for item in sets {
        assert!(item["initial_path"].is_string());
        assert_eq!(item["http_client"]["detour"], "node");
        item["url"] = json!("http://127.0.0.1:1/{tag}.srs");
    }
    let config = dir.join("offline.json");
    assert_eq!(doc["route"]["default_domain_resolver"], "remote");
    vault::save_json_atomic(&config, &doc).unwrap();
    preflight_check_config(&bin, &config).await.unwrap();
    let mut child = ManagedKernelProcess::spawn_and_probe(
        "offline".into(),
        bin,
        config,
        dir.into(),
        rt.clash_api_addr,
        rt.clash_api_secret,
        port,
    )
    .await
    .unwrap();
    if std::env::var_os("NR_TEST_BUNDLED_RULES").is_some() {
        let states = child.api_client.rule_updates().await.unwrap();
        assert_eq!(states.len(), 3);
        assert!(states.iter().all(|s| s.source == "initial" && s.size > 0));
    }
    child.shutdown().await.unwrap();
}
