use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use core_model::{AppSettings, CompilationOutput, RouteResult, SourceKind};
use singbox_compiler::{compile_profile, detect_source_kind, source, uri_parser};

fn compile(raw: &str) -> RouteResult<CompilationOutput> {
    compile_profile(
        "test",
        raw,
        detect_source_kind(raw)?,
        &[],
        &AppSettings::default(),
        None,
        None,
    )
}

#[test]
fn no_implicit_fallback_and_no_payload_in_diagnostics() {
    for raw in [
        "",
        "garbage",
        "\u{fffd}",
        "[General]\nfoo",
        "[Rule]\nDOMAIN,foo,DIRECT",
        "DOMAIN,foo,DIRECT",
        "payload:\n  - foo",
        "[Proxy Group]\nfoo",
        "[Proxy]\nfoo",
        "vmess://dW5zdXBwb3J0ZWQ",
        "anytls://secret",
        "hysteria://secret",
        "http://a:b@example.com",
        "proxies: [{name: leak, type: hysteria, server: x, port: 1}]",
    ] {
        let error = compile(raw).unwrap_err();
        for secret in ["secret", "leak", "dW5zdXBwb3J0ZWQ", "a:b", "example.com"] {
            assert!(!format!("{error:?}").contains(secret));
        }
    }
    assert!(detect_source_kind(&"x".repeat(source::MAX_INPUT + 1)).is_err());
    assert!(detect_source_kind(&"x\n".repeat(source::MAX_LINES + 1)).is_err());
    let text = format!("trojan://{}@example.org:443", "x".repeat(65536));
    assert!(compile(&text).is_err());
    let mixed = "trojan://pw@one:443#same\nhysteria://pw@two:443\nsocks://three:1080?tls=true\nhy2://pw@four#same";
    assert!(compile(mixed).is_err());
    let r = uri_parser::review_uri_list(&BASE64.encode(mixed)).unwrap();
    assert_eq!((r.blocked, r.unsupported), (1, 1));
    assert!(r.issues[0].contains("2") && r.issues[1].contains("3"));
    let out = compile(&r.clean).unwrap();
    assert_eq!(source::proxy_count(&out.compiled_json), 2);
    assert_eq!(out.compiled_json["outbounds"][0]["outbounds"][1], "same #2");
}

#[test]
fn common_protocol_variants_agree_and_wrapper_is_not_content() {
    let key = BASE64.encode([9u8; 32]);
    let uri =
        format!("vless://id@one:443?security=reality&pbk={key}&sid=01&flow=xtls-rprx-vision#node");
    let yaml = format!(
        "proxies: [{{name: node, type: vless, server: one, port: 443, uuid: id, flow: xtls-rprx-vision, reality-opts: {{public-key: {key}, short-id: '01'}}}}]"
    );
    let out = compile(&uri).unwrap();
    for link in [format!("shadowrocket://add/{uri}"), BASE64.encode(&uri)] {
        assert_eq!(out.compiled_json, compile(&link).unwrap().compiled_json);
    }
    let y = compile(&yaml).unwrap();
    assert_eq!(
        out.compiled_json["outbounds"][1],
        y.compiled_json["outbounds"][0]
    );
    assert!(
        out.warnings.iter().any(|s| s.contains("chrome"))
            && y.warnings.iter().any(|s| s.contains("chrome"))
    );
    for scheme in ["hy2", "hysteria2"] {
        let node = &compile(&format!("{scheme}://a+b@one?sni=x"))
            .unwrap()
            .compiled_json["outbounds"][1];
        assert_eq!(node["server_port"], 443);
        assert_eq!(node["password"], "a+b");
    }
    let t = compile("trojan://a+b@one:443?peer=example.org&alpn=h2%2Chttp%2F1.1").unwrap();
    let tls = &t.compiled_json["outbounds"][1]["tls"];
    assert_eq!(tls["server_name"], "example.org");
    assert_eq!(tls["alpn"], serde_json::json!(["h2", "http/1.1"]));
    let wrap = |s: &str| format!("shadowrocket://add/sub://{}#remark", BASE64.encode(s));
    let (canonical, decoded) =
        source::unwrap_subscription(&wrap("https://example.org/token")).unwrap();
    assert!(!canonical.contains("remark"));
    assert_eq!(decoded.as_str(), "https://example.org/token");
    for invalid in [
        "http://example.org",
        "https://user:pw@example.org",
        "sub://foo",
    ] {
        assert!(source::unwrap_subscription(&wrap(invalid)).is_err())
    }
    assert_eq!(detect_source_kind(&uri).unwrap(), SourceKind::UriList);
}

#[test]
fn shadowrocket_vless_preserves_reality_vision_h2_and_names() {
    let id = "11111111-2222-3333-4444-555555555555";
    let key = BASE64.encode([7u8; 32]);
    let a = BASE64.encode(format!("none:{id}@192.0.2.1:443"));
    let b = base64::engine::general_purpose::STANDARD.encode(format!(":{id}@[2001:db8::1]:8443"));
    let vision = format!(
        r"vless\://{a}?remarks=Test%20Vision&peer=www\.example.org&tls=1&udp=1&xtls=2&pbk={key}&sid=12ab&fingerprint=chrome"
    );
    let h2 = format!(
        r"vless://{b}?remarks=second&obfs=h2&tls=1&peer=example\.org&udp=1&pbk={key}&path=%2Ftest&host=example\.org"
    );
    let raw = format!("{vision}\n\n{h2}");
    let review = uri_parser::review_uri_list(&raw).unwrap();
    assert_eq!((review.blocked, review.unsupported), (0, 0));
    assert_eq!(review.warnings.len(), 1);
    let out = compile(&review.clean).unwrap().compiled_json;
    assert_eq!(out, compile(&raw).unwrap().compiled_json);
    let first = &out["outbounds"][1];
    let second = &out["outbounds"][2];
    for node in [first, second] {
        assert_eq!(node["uuid"], id);
        assert_eq!(node["tls"]["reality"]["public_key"], key);
        assert_eq!(node["tls"]["utls"]["fingerprint"], "chrome");
        assert!(node["tls"].get("insecure").is_none());
    }
    assert_eq!(first["server"], "192.0.2.1");
    assert_eq!(first["server_port"], 443);
    assert_eq!(first["tag"], "Test Vision");
    assert_eq!(first["flow"], "xtls-rprx-vision");
    assert_eq!(first["tls"]["server_name"], "www.example.org");
    assert_eq!(first["tls"]["reality"]["short_id"], "12ab");
    assert_eq!(second["server"], "2001:db8::1");
    assert_eq!(second["server_port"], 8443);
    assert_eq!(second["tag"], "second");
    assert_eq!(
        second["transport"],
        serde_json::json!({
            "type":"http", "path":"/test", "host":["example.org"]
        })
    );
    assert!(second.get("flow").is_none());
    assert_eq!(
        compile(&format!("{h2}#preferred")).unwrap().compiled_json["outbounds"][1]["tag"],
        "preferred"
    );
}

#[test]
fn encoded_vless_rejects_injected_options_bad_ids_and_incompatible_security() {
    let id = "11111111-2222-3333-4444-555555555555";
    for authority in [
        format!("aes:{id}@example.org:443"),
        format!("none:{id}@example.org:443?insecure=1"),
        format!("none:{id}@example.org:443#new"),
        format!("none:{id}@example.org:443\nextra"),
        format!("none:{id}@example.org:0"),
        format!("none:{id}@example.org"),
        format!("none:{id}@example.org@host:443"),
        "none:bad-uuid@example.org:443".into(),
    ] {
        let encoded = BASE64.encode(authority);
        let error = compile(&format!("vless://{encoded}")).unwrap_err();
        assert!(!error.message.contains(&encoded) && !error.message.contains(id));
    }
    let encoded = BASE64.encode(format!(":{id}@example.org:443"));
    for params in [
        "obfs=h2",
        "tls=1&obfs=h2&xtls=2",
        "tls=1&obfs=h2&type=ws",
        "tls=1&obfs=unsupported",
        "tls=1&fingerprint=chrome&fp=firefox",
        "tls=1&fingerprint=chrome&pinsha256=opaque",
        "tls=1&fingerprint=opaque",
        "tls=1&pbk=invalid",
    ] {
        assert!(compile(&format!("vless://{encoded}?{params}")).is_err());
    }
}

#[test]
fn invalid_security_never_turns_into_plain_tcp() {
    for link in [
        "vless://id@h:443?security=reality",
        "vless://id@h:443?security=reality&pbk=bad",
        "vless://id@h:443?security=tls&fp=unknown",
        "trojan://pw@h:443?peer=one&sni=two",
        "hy2://pw@h?pinSHA256=abc",
        "hy2://pw@h?insecure=1&pinSHA256=abc",
        "ss://aes-128-gcm:pw@h:443?plugin=abc",
        "socks5://h:443?tls=true",
        "socks://h:443?security=tls",
        "trojan://pw@h:443?type=xhttp",
        "vless://id@h:443?type=kcp",
        "vless://id@h:443?network=quic",
    ] {
        assert!(compile(link).is_err(), "{link}");
    }
    for fields in [
        "type: socks5, tls: true",
        "type: vless, uuid: id, reality-opts: {}",
        "type: vless, uuid: id, tls: false, reality-opts: {public-key: key}",
        "type: hysteria2, password: pw, fingerprint: abc",
        "type: trojan, password: pw, network: xhttp",
        "type: ss, cipher: x, password: pw, plugin: obfs",
        "type: socks5, dialer-proxy: absent",
        "type: socks5, dialer-proxy: group",
    ] {
        let yaml = format!(
            "proxies: [{{name: node, server: host, port: 1, {fields}}}]\nproxy-groups: [{{name: group, type: select, proxies: [node]}}]"
        );
        assert!(compile(&yaml).is_err(), "{fields}");
    }
}

#[test]
fn all_group_edges_and_rule_targets_must_resolve() {
    let base = "proxies: [{name: one, type: socks5, server: h, port: 80}]\n";
    for suffix in [
        "proxy-groups: [{name: group, type: select, proxies: []}]",
        "proxy-groups: [{name: group, type: select, proxies: [group]}]",
        "rules: ['MATCH,unknown']",
        "rules: ['DOMAIN,a,missing']",
        "rules: ['MATCH,REJECT']",
        "rules: ['RULE-SET,missing,REJECT']",
    ] {
        assert!(compile(&format!("{base}{suffix}")).is_err(), "{suffix}");
    }
    assert_eq!(
        compile(base).unwrap().compiled_json["route"]["final"],
        "one"
    );
    let explicit = compile(&format!("{base}rules: ['MATCH,DIRECT']")).unwrap();
    assert_eq!(explicit.compiled_json["route"]["final"], "direct");
}

#[test]
fn i54_utf8_prefix_and_yaml_url_values_do_not_misclassify() {
    assert!(source::is_http_url("http://中文.example/sub"));
    assert!(source::is_http_url("HTTPS://例え.jp/sub"));
    assert!(!source::is_http_url("http://a.com\nhttps://b.com"));

    let yaml_with_urls = r#"
dns:
  enable: true
  nameserver:
    - https://1.1.1.1/dns-query
proxies:
  - name: SG-01
    type: trojan
    server: 198.51.100.1
    port: 443
    password: pw
proxy-groups:
  - name: Auto
    type: url-test
    url: https://www.gstatic.com/generate_204
    proxies: [SG-01]
"#;
    assert_eq!(
        detect_source_kind(yaml_with_urls).unwrap(),
        SourceKind::ClashYaml
    );
    compile(yaml_with_urls).unwrap();

    // Base64 subscription with leading comment lines before the first URI.
    let commented = format!(
        "# {}\ntrojan://pw@198.51.100.1:443#A\n",
        "comment ".repeat(60)
    );
    let b64 = BASE64.encode(commented.as_bytes());
    assert_eq!(detect_source_kind(&b64).unwrap(), SourceKind::UriList);
    assert_eq!(source::proxy_count(&compile(&b64).unwrap().compiled_json), 1);
}

#[test]
fn i59_optional_empty_aliases_and_variants_handle_edge_cases_safely() {
    let key = BASE64.encode([7u8; 32]);
    // Empty optional alias `&sni=` alongside `&peer=example.org` must not conflict.
    let t = compile("trojan://pw@198.51.100.1:443?peer=example.org&sni=#A").unwrap();
    assert_eq!(t.compiled_json["outbounds"][1]["tls"]["server_name"], "example.org");

    // Case-insensitive security & encryption values work.
    let v = compile(&format!(
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=REALITY&encryption=NONE&pbk={key}#R"
    ))
    .unwrap();
    assert_eq!(v.compiled_json["outbounds"][1]["tls"]["reality"]["enabled"], true);

    // Shadowrocket VMess with query params (including `?type=kcp`) is classified as unsupported, not blocked.
    let sr_vmess = format!(
        "trojan://pw@198.51.100.1:443#OK\nvmess://{}?remarks=HK&obfs=websocket&tls=1&type=kcp",
        BASE64.encode("auto:11111111-2222-3333-4444-555555555555@198.51.100.2:443")
    );
    let rev = uri_parser::review_uri_list(&sr_vmess).unwrap();
    assert_eq!((rev.blocked, rev.unsupported), (0, 1));

    // V2RayN VMess preserves alpn/fp/httpupgrade and rejects invalid fp.
    let good_vmess = format!(
        "vmess://{}",
        BASE64.encode(r#"{"add":"198.51.100.2","port":443,"id":"11111111-2222-3333-4444-555555555555","tls":"tls","sni":"v.example.org","alpn":"h2,http/1.1","fp":"chrome","net":"httpupgrade","path":"/ws","host":"v.example.org","ps":"VM"}"#)
    );
    let vm = compile(&good_vmess).unwrap();
    assert_eq!(vm.compiled_json["outbounds"][1]["tls"]["utls"]["fingerprint"], "chrome");
    assert_eq!(vm.compiled_json["outbounds"][1]["transport"]["type"], "httpupgrade");
    let bad_vmess = format!(
        "vmess://{}",
        BASE64.encode(r#"{"add":"198.51.100.2","port":443,"id":"11111111-2222-3333-4444-555555555555","tls":"tls","fp":"bogus"}"#)
    );
    assert!(compile(&bad_vmess).is_err());

    // Clash YAML with explicit null / empty optional keys succeeds; empty uuid still fails.
    let clash_nulls = r#"
proxies:
  - name: Clean
    type: vless
    server: 198.51.100.1
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: example.org
    sni: ""
    fingerprint: ""
    plugin: null
    dialer-proxy: ""
    network: tcp
    reality-opts: null
"#;
    assert_eq!(
        source::proxy_count(&compile(clash_nulls).unwrap().compiled_json),
        1
    );
    assert!(
        compile("proxies: [{name: bad, type: vless, server: 198.51.100.1, port: 443, uuid: ''}]")
            .is_err()
    );
}

#[test]
fn anytls_preserves_nodes_and_enforces_tls_for_both_formats() {
    let raw = r#"proxies:
  - {name: test, type: anytls, server: example.org, port: 443, password: 'a@b', sni: peer.example.org, alpn: [h2, http/1.1], skip-cert-verify: true, idle-session-check-interval: 30, idle-session-timeout: '30', min-idle-session: 1}
proxy-groups:
  - {name: group, type: select, proxies: [test, REJECT]}
rules:
  - AND,((NETWORK,UDP),(DST-PORT,443/8000-8010),(GEOIP,private)),REJECT
  - MATCH,group"#;
    let output = compile(raw).unwrap();
    let doc = &output.compiled_json;
    assert_eq!(source::proxy_count(doc), 1);
    let node = &doc["outbounds"][0];
    assert_eq!(node["type"], "anytls");
    assert_eq!(node["password"], "a@b");
    assert_eq!(node["tls"]["enabled"], true);
    assert!(node["tls"].get("insecure").is_none());
    assert_eq!(node["idle_session_check_interval"], "30s");
    assert_eq!(node["idle_session_timeout"], "30s");
    assert_eq!(node["min_idle_session"], 1);
    assert!(output.warnings.iter().any(|w| w.contains("AnyTLS")));
    let uri = compile(
        "anytls://a%40b@example.org?peer=peer.example.org&alpn=h2%2Chttp%2F1.1&insecure=1#test",
    )
    .unwrap();
    let alt = &uri.compiled_json["outbounds"][1];
    for key in ["type", "tag", "server", "server_port", "tls", "password"] {
        assert_eq!(node[key], alt[key], "{key}");
    }
    assert!(
        doc["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["tag"] == "REJECT" && v["type"] == "block")
    );
    let rule = doc["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "logical" && r["action"] == "reject")
        .unwrap();
    assert_eq!(rule["mode"], "and");
    assert_eq!(rule["action"], "reject");
    assert_eq!(rule["rules"][0]["network"][0], "udp");
    assert_eq!(rule["rules"][1]["port"][0], 443);
    assert_eq!(rule["rules"][1]["port_range"][0], "8000:8010");
    assert_eq!(rule["rules"][2]["ip_is_private"], true);
    assert!(
        rule["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|child| child.get("outbound").is_none())
    );
    for (from, to) in [
        ("password: 'a@b'", "password: ''"),
        ("skip-cert-verify: true", "tls: false"),
        ("min-idle-session: 1", "min-idle-session: 9999"),
        ("timeout: '30'", "timeout: -1"),
        ("NETWORK,UDP", "NETWORK,invalid"),
        ("GEOIP,private", "UNKNOWN,private"),
        ("443/8000-8010", "443/9000-1"),
        ("NETWORK,UDP", "NETWORK,UDP,NO-RESOLVE"),
        ("NETWORK,UDP", "AND,((NETWORK,TCP),(NETWORK,UDP))"),
    ] {
        assert!(compile(&raw.replace(from, to)).is_err(), "{to}");
    }
}

#[test]
fn hysteria2_der_pin_is_explicit_strict_and_cannot_be_forged() {
    let hex = "ab".repeat(32);
    let colon = ["AB"; 32].join(":");
    let raw = format!(
        "proxies: [{{name: node, type: hysteria2, server: example.org, port: 443, password: test, skip-cert-verify: true, fingerprint: '{colon}'}}]"
    );
    let yaml = compile(&raw).unwrap();
    let uri = compile(&format!(
        "hy2://test@example.org?pinSHA256={hex}&insecure=1"
    ))
    .unwrap();
    let strict_yaml =
        compile(&raw.replace("skip-cert-verify: true", "skip-cert-verify: false")).unwrap();
    let strict_uri = compile(&format!("hy2://test@example.org?pinSHA256={hex}")).unwrap();
    for (ob, mode) in [
        (&yaml.compiled_json["outbounds"][0], "clash-spki"),
        (&uri.compiled_json["outbounds"][1], "leaf-spki"),
        (&strict_yaml.compiled_json["outbounds"][0], "clash"),
        (&strict_uri.compiled_json["outbounds"][1], "leaf"),
    ] {
        assert_eq!(source::pending_pin(ob).unwrap(), format!("{mode}:{hex}"));
        assert_eq!(ob["tls"]["enabled"], true);
        assert!(ob["tls"].get("insecure").is_none());
        assert!(ob["tls"].get("certificate_public_key_sha256").is_none());
    }
    let anytls = compile(&raw.replace("hysteria2", "anytls")).unwrap();
    let anytls_uri = compile(&format!(
        "anytls://test@example.org?pinSHA256={hex}&insecure=1"
    ))
    .unwrap();
    for (doc, index) in [(&anytls, 0), (&anytls_uri, 1)] {
        let node = &doc.compiled_json["outbounds"][index];
        let pin = source::pending_pin(node).unwrap();
        assert!(pin.ends_with(&hex) && !pin.contains("-spki"));
        assert!(node["tls"].get("insecure").is_none());
    }
    assert!(compile(&yaml.compiled_pretty).is_err());
    for bad in [
        raw.replace(&colon, "ab:cd"),
        raw.replace(&colon, &"zz".repeat(32)),
        raw.replace("fingerprint:", "ca: local.pem, fingerprint:"),
        raw.replace("fingerprint:", "client-fingerprint: chrome, fingerprint:"),
        raw.replace("fingerprint:", "pinSHA256: abc, fingerprint:"),
        raw.replace("fingerprint: '", "ca-str: 'nodalroute-cert-sha256:leaf:"),
        format!("trojan://test@example.org:443?pinSHA256={hex}"),
        format!("hy2://test@example.org?pinSHA256={hex}&fp=chrome"),
    ] {
        assert!(compile(&bad).is_err());
    }
}

#[test]
fn tls_requirements_survive_override_layers() {
    use core_model::{OverrideKind, OverrideLayer, OverrideScope};
    for raw in [
        "anytls://test@example.org:443".to_owned(),
        format!("hy2://test@example.org?pinSHA256={}", "af".repeat(32)),
    ] {
        let mut doc = compile(&raw).unwrap().compiled_json;
        doc["outbounds"][1]["tls"] = serde_json::json!({"enabled":true,"insecure":true});
        let layer = OverrideLayer {
            id: "test".into(),
            name: "test".into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::JsonPatch,
            enabled: true,
            order: 0,
            remote_url: None,
            updated_at: chrono::Utc::now(),
            content: serde_json::json!({"outbounds":doc["outbounds"]}).to_string(),
        };
        let err = compile_profile(
            "test",
            &raw,
            SourceKind::UriList,
            &[layer],
            &AppSettings::default(),
            None,
            None,
        )
        .unwrap_err();
        assert!(err.message.contains("security settings"), "{err}");
    }
}
