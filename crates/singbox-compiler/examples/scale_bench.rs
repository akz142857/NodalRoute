//! Scaling check for a realistic grouped profile. Doubling the node count should
//! roughly double every row; a ratio near 4 marks quadratic work.
//! cargo run --release -p singbox-compiler --example scale_bench -- 1000 2000 4000
use core_model::profile::ScopedChain;
use core_model::{AppSettings, ChainProxyRule, SourceKind};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Instant;

fn profile(nodes: usize) -> String {
    let names: Vec<_> = (0..nodes).map(|i| format!("node-{i}")).collect();
    let mut outbounds = vec![json!({"tag":"Proxy","type":"selector","outbounds":names})];
    for g in 0..20 {
        let kind = if g % 2 == 0 { "selector" } else { "urltest" };
        outbounds.push(json!({"tag":format!("group-{g}"),"type":kind,"outbounds":names}));
    }
    for name in &names {
        outbounds.push(json!({"tag":name,"type":"trojan","server":format!("{name}.example.org"),
            "server_port":443,"password":"x","tls":{"enabled":true}}));
    }
    outbounds.push(json!({"tag":"direct","type":"direct"}));
    let rules: Vec<_> = (0..nodes)
        .map(|i| json!({"domain_suffix":[format!("site-{i}.example")],"outbound":format!("group-{}", i % 20)}))
        .collect();
    json!({"outbounds":outbounds,"route":{"rules":rules,"final":"Proxy"}}).to_string()
}

fn rule(landing: String, transit: String) -> ChainProxyRule {
    ChainProxyRule { id: format!("chain-{landing}"), enabled: true, landing_tag: landing, transit_tag: transit }
}

fn millis(mut f: impl FnMut()) -> f64 {
    f();
    let mut samples: Vec<_> = (0..7)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed().as_secs_f64() * 1e3
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[3]
}

fn main() {
    let sizes: Vec<usize> = std::env::args().skip(1).map(|s| s.parse().unwrap()).collect();
    for n in sizes {
        let raw = profile(n);
        let compile = |settings: &AppSettings, previous: Option<&serde_json::Value>| {
            singbox_compiler::compile_profile(
                "bench", &raw, SourceKind::SingBoxJson, &[], settings, None, previous,
            )
            .unwrap()
        };
        let plain = AppSettings::default();
        let mut isolated = AppSettings::default();
        isolated.profile_chains.insert(
            "bench".into(),
            (0..n / 10)
                .map(|i| {
                    let landing = format!("node-{i}");
                    let entry = ScopedChain {
                        group: "Proxy".into(),
                        rule: Some(rule(landing.clone(), format!("node-{}", n - 1 - i))),
                        isolated: true,
                    };
                    (landing, entry)
                })
                .collect::<BTreeMap<_, _>>(),
        );
        // Relays through a group that does not contain the exits.
        let mut relay_raw: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let half: Vec<_> = (n / 2..n).map(|i| format!("node-{i}")).collect();
        relay_raw["outbounds"].as_array_mut().unwrap().push(
            json!({"tag":"relay","type":"selector","outbounds":half}),
        );
        let relay_raw = relay_raw.to_string();
        let relay = AppSettings {
            chain_proxies: (0..n / 10).map(|i| rule(format!("node-{i}"), "relay".into())).collect(),
            ..Default::default()
        };
        let out = compile(&plain, None);
        println!("n={n}");
        println!("  compile                 {:9.2} ms", millis(|| drop(compile(&plain, None))));
        println!("  compile + diff          {:9.2} ms", millis(|| drop(compile(&plain, Some(&out.compiled_json)))));
        println!("  compile + n/10 isolated {:9.2} ms", millis(|| drop(compile(&isolated, None))));
        println!("  compile + n/10 relayed  {:9.2} ms", millis(|| {
            singbox_compiler::compile_profile(
                "bench", &relay_raw, SourceKind::SingBoxJson, &[], &relay, None, None,
            )
            .unwrap();
        }));
        println!("  selection layout        {:9.2} ms", millis(|| {
            singbox_compiler::selection::Layout::from_config(&out.compiled_json);
        }));
        println!("  protection forecast     {:9.2} ms", millis(|| {
            singbox_compiler::exit_protection::predict(&out.compiled_json);
        }));
    }
}
