//! cargo run --release -p singbox-compiler --example migration_bench -- 10000
use base64::Engine;
use core_model::{AppSettings, SourceKind};
use std::time::{Duration, Instant};

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

fn bench<F: FnMut()>(label: &str, rounds: usize, mut f: F) {
    f(); // warmup
    let mut times = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        f();
        times.push(start.elapsed());
    }
    println!("{label:<32} median={:?}", median(times));
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .map_or(10_000, |s| s.parse().unwrap());
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9u8; 32]);
    let mut uris = String::with_capacity(n * 120);
    let mut yaml = String::with_capacity(n * 130);
    yaml.push_str("proxies:\n");
    for i in 0..n {
        if i % 2 == 0 {
            uris.push_str(&format!(
                "trojan://pass-{i}@node-{i}.example.org:443?peer=sni-{i}.example.org&alpn=h2,http/1.1#Trojan-{i}\n"
            ));
            yaml.push_str(&format!(
                "  - {{name: Trojan-{i}, type: trojan, server: node-{i}.example.org, port: 443, password: pass-{i}, sni: sni-{i}.example.org, alpn: [h2, http/1.1]}}\n"
            ));
        } else {
            uris.push_str(&format!(
                "vless://11111111-2222-3333-4444-{i:012}@node-{i}.example.org:443?security=reality&sni=sni-{i}.example.org&pbk={key}&sid=01ab&fp=chrome&flow=xtls-rprx-vision#VLESS-{i}\n"
            ));
            yaml.push_str(&format!(
                "  - {{name: VLESS-{i}, type: vless, server: node-{i}.example.org, port: 443, uuid: 11111111-2222-3333-4444-{i:012}, tls: true, servername: sni-{i}.example.org, client-fingerprint: chrome, flow: xtls-rprx-vision, reality-opts: {{public-key: {key}, short-id: '01ab'}}}}\n"
            ));
        }
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(uris.as_bytes());
    let settings = AppSettings::default();

    println!("=== migration_bench n={n} ===");
    bench("detect_source_kind (URI)", 7, || {
        assert_eq!(
            singbox_compiler::detect_source_kind(&uris).unwrap(),
            SourceKind::UriList
        );
    });
    bench("detect_source_kind (Base64)", 7, || {
        assert_eq!(
            singbox_compiler::detect_source_kind(&b64).unwrap(),
            SourceKind::UriList
        );
    });
    bench("detect_source_kind (YAML)", 7, || {
        assert_eq!(
            singbox_compiler::detect_source_kind(&yaml).unwrap(),
            SourceKind::ClashYaml
        );
    });
    bench("parse_uri_subscription (plain)", 7, || {
        let (doc, _) = singbox_compiler::uri_parser::parse_uri_subscription(&uris).unwrap();
        assert_eq!(singbox_compiler::source::proxy_count(&doc), n);
    });
    bench("parse_uri_subscription (b64)", 7, || {
        let (doc, _) = singbox_compiler::uri_parser::parse_uri_subscription(&b64).unwrap();
        assert_eq!(singbox_compiler::source::proxy_count(&doc), n);
    });
    bench("translate_clash_yaml", 7, || {
        let (doc, _) = singbox_compiler::clash_translator::translate_clash_yaml(&yaml).unwrap();
        assert_eq!(singbox_compiler::source::proxy_count(&doc), n);
    });
    bench("compile_profile (URI)", 5, || {
        let out = singbox_compiler::compile_profile(
            "bench",
            &uris,
            SourceKind::UriList,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        assert_eq!(singbox_compiler::source::proxy_count(&out.compiled_json), n);
    });
    bench("compile_profile (YAML)", 5, || {
        let out = singbox_compiler::compile_profile(
            "bench",
            &yaml,
            SourceKind::ClashYaml,
            &[],
            &settings,
            None,
            None,
        )
        .unwrap();
        assert_eq!(singbox_compiler::source::proxy_count(&out.compiled_json), n);
    });
}
