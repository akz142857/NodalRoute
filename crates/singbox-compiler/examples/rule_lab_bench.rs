use core_model::{CompilationOutput, RoutingMode, RuleLabInput};
use serde_json::json;
use singbox_compiler::rule_lab::{RuleLabPreview, simulate_rule_lab};
use std::{hint::black_box, time::Instant};

fn median(mut run: impl FnMut()) -> f64 {
    let mut ns = [0.; 7];
    for sample in &mut ns {
        let t = Instant::now();
        for _ in 0..200 {
            run();
        }
        *sample = t.elapsed().as_nanos() as f64 / 200.;
    }
    ns.sort_by(f64::total_cmp);
    ns[3]
}

fn main() {
    for size in [32, 1024, 16_384] {
        let names: Vec<String> = (0..size).map(|n| format!("zone-{n}.example")).collect();
        let lab = RuleLabPreview::new(CompilationOutput {
            generated_global: None,
            isolated_chain_tags: Default::default(),
            compiled_json: json!({"route":{"rules":[{"domain_suffix":names,"outbound":"private"}],"final":"other"}}),
            compiled_pretty: String::new(),
            sha256: String::new(),
            provenance: vec![],
            diff_from_previous: vec![],
            warnings: vec![],
        });
        let mut input = RuleLabInput {
            target: "public.invalid".into(),
            port: Some(443),
            network: "tcp".into(),
            process_name: None,
        };
        let doc = &lab.output().compiled_json;
        let start = Instant::now();
        black_box(lab.simulate(&input, RoutingMode::Rule));
        println!("{size} first miss including index {:?}", start.elapsed());
        for hit in [false, true] {
            if hit {
                input.target = format!("api.zone-{}.example", size - 1);
            }
            let reference = || simulate_rule_lab(doc, &[], black_box(&input));
            let indexed = || lab.simulate(black_box(&input), RoutingMode::Rule);
            assert_eq!(
                serde_json::to_value(reference()).unwrap(),
                serde_json::to_value(indexed()).unwrap()
            );
            let a = median(|| {
                black_box(reference());
            });
            let b = median(|| {
                black_box(indexed());
            });
            println!(
                "{size} hit={hit} reference {a:.0} ns indexed {b:.0} ns {:.1}x",
                a / b
            );
        }
    }

    // Benchmark 64 regex + CIDR rules (precompiled CompiledRuleIndex vs per-query Regex::new)
    let regex_rules: Vec<_> = (0..64)
        .map(|i| {
            json!({
                "domain_regex": [format!(r"^api-{i}-[0-9]{{1,3}}\.service-{i}\.example\.com$")],
                "ip_cidr": [format!("198.51.{i}.0/24")],
                "outbound": "proxy"
            })
        })
        .collect();
    let regex_lab = RuleLabPreview::new(CompilationOutput {
        generated_global: None,
        isolated_chain_tags: Default::default(),
        compiled_json: json!({"route":{"rules":regex_rules,"final":"direct"}}),
        compiled_pretty: String::new(),
        sha256: String::new(),
        provenance: vec![],
        diff_from_previous: vec![],
        warnings: vec![],
    });
    let regex_input = RuleLabInput {
        target: "public.miss.example.org".into(),
        port: Some(443),
        network: "tcp".into(),
        process_name: None,
    };
    let doc = &regex_lab.output().compiled_json;
    black_box(regex_lab.simulate(&regex_input, RoutingMode::Rule));
    let ref_ns = median(|| {
        black_box(simulate_rule_lab(doc, &[], black_box(&regex_input)));
    });
    let idx_ns = median(|| {
        black_box(regex_lab.simulate(black_box(&regex_input), RoutingMode::Rule));
    });
    println!(
        "64-regex+cidr miss reference {ref_ns:.0} ns indexed {idx_ns:.0} ns {:.1}x",
        ref_ns / idx_ns
    );
}
