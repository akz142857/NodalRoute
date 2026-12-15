//! cargo run --release -p singbox-compiler --example chain_bench -- 10000
use core_model::{AppSettings, ChainProxyRule, SourceKind};
use serde_json::json;
use std::time::Instant;

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .map_or(10_000, |s| s.parse().unwrap());
    assert!(n > 0);
    let nodes = (0..=n).map(|i| json!({"type":"socks","tag":format!("n{i}"),"server":"127.0.0.1","server_port":1080})).collect::<Vec<_>>();
    let source = json!({"outbounds":nodes}).to_string();
    for chain in [false, true] {
        let settings = AppSettings {
            chain_proxies: (1..=n)
                .map(|i| ChainProxyRule {
                    id: i.to_string(),
                    enabled: true,
                    landing_tag: format!("n{i}"),
                    transit_tag: format!("n{}", if chain { i - 1 } else { 0 }),
                })
                .collect(),
            ..Default::default()
        };
        let mut times = Vec::new();
        let mut hash = None;
        for _ in 0..7 {
            let start = Instant::now();
            let out = singbox_compiler::compile_profile(
                "bench",
                &source,
                SourceKind::SingBoxJson,
                &[],
                &settings,
                None,
                None,
            )
            .unwrap();
            times.push(start.elapsed());
            assert_eq!(out.sha256, *hash.get_or_insert(out.sha256.clone()));
            assert_eq!(
                out.compiled_json["outbounds"].as_array().unwrap().len(),
                n + 1
            );
            for (node, rule) in out.compiled_json["outbounds"].as_array().unwrap()[1..]
                .iter()
                .zip(&settings.chain_proxies)
            {
                assert_eq!(node["detour"], rule.transit_tag);
            }
        }
        times.sort();
        println!(
            "n={n} chain={chain} median={:?} sha256={}",
            times[3],
            hash.unwrap()
        );
    }
}
