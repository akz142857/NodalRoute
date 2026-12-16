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
}
