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
