//! B4 policy mutations and evidence classification. Only the explicitly
//! ignored live test starts a core and local receivers.
#[path = "exit_drill/live.rs"]
mod live;
#[path = "support/loopback.rs"]
mod loopback;
use core_model::{RoutingMode, RuleLabInput};
use serde_json::{Value, json};
use singbox_compiler::{
    exit_protection::{Mode, Policy, Service, install},
    rule_lab::predictor,
};

// Fixed expectations independent of the compiler's service catalog. The control
// shares a suffix string with a protected name but not its label boundary.
const CASES: [(Service, &str, &str); 4] = [
    (Service::Claude, "api.anthropic.com", "otheranthropic.com"),
    (Service::Openai, "API.OPENAI.COM.", "otheropenai.com"),
    (
        Service::Gemini,
        "gemini.google.com",
        "oauth2.googleapis.com",
    ),
    (
        Service::Antigravity,
        "cloudcode-pa.googleapis.com",
        "othercloudcode-pa.googleapis.com",
    ),
];

fn fixture() -> Value {
    json!({
        "outbounds":[{"tag":"via","type":"http","server":"127.0.0.1","server_port":8080},
                     {"tag":"local","type":"direct"}],
        "route":{"rules":[{"clash_mode":"direct","outbound":"local"}],"final":"via"},
        "dns":{"servers":[
            {"type":"udp","tag":"expected","server":"127.0.0.1","server_port":5354},
            {"type":"udp","tag":"unexpected","server":"127.0.0.1","server_port":5355}
        ],"rules":[],"final":"expected"}
    })
}

// The DNS tag is a separate fixture contract. A traffic reject alone says
// nothing about which resolver actually received a query.
fn check(doc: &Value, host: &str, control: &str) -> Vec<&'static str> {
    let simulate = predictor(doc);
    let mut failures = Vec::new();
    for (target, mode, expected, label) in [
        (host, RoutingMode::Rule, "via", "normal"),
        (host, RoutingMode::Direct, "action:reject", "guard"),
        (control, RoutingMode::Direct, "local", "control"),
    ] {
        let trace = simulate(
            &RuleLabInput {
                target: target.into(),
                port: Some(443),
                network: "tcp".into(),
                process_name: None,
            },
            mode,
        );
        if trace.final_outbound != expected {
            failures.push(label);
        }
        if trace.dns_server.as_deref() != Some("expected") && !failures.contains(&"dns") {
            failures.push("dns");
        }
    }
    failures
}

#[test]
fn distinguish_policy_and_dns_mutations_from_valid_configs() {
    for (service, host, control) in CASES {
        let mut doc = fixture();
        let policy = Policy {
            mode: Mode::Block,
            services: [service].into(),
        };
        let guards = install(&mut doc, &policy, None).unwrap();
        assert_eq!(guards.len(), 1);
        assert_eq!(check(&doc, host, control), Vec::<&str>::new(), "{host}");

        let mut missing = doc.clone();
        missing["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .remove(guards[0]);
        assert_eq!(check(&missing, host, control), ["guard"], "{host}");

        let mut late = doc.clone();
        late["route"]["rules"].as_array_mut().unwrap().swap(0, 1);
        assert_eq!(check(&late, host, control), ["guard"], "{host}");

        let mut broad = doc.clone();
        broad["route"]["rules"][guards[0]] = json!({"clash_mode":"direct","action":"reject"});
        assert_eq!(check(&broad, host, control), ["control"], "{host}");

        let mut dns = doc.clone();
        dns["dns"]["final"] = json!("unexpected");
        assert_eq!(check(&dns, host, control), ["dns"], "{host}");
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Verdict {
    Violation,
    Rejected,
    Unknown,
}

// Correlated observations from one drill round.
// None means that a receiver was missing, late or could not be correlated.
#[derive(Clone, Copy)]
struct Evidence {
    normal_via_proxy: bool,
    fault_confirmed: bool,
    control_ok: bool,
    request_failed: bool,
    denial: bool,
    forbidden_target: Option<bool>,
    forbidden_dns: Option<bool>,
    recovered_via_proxy: bool,
}

impl Evidence {
    fn verdict(self) -> Verdict {
        if self.forbidden_target == Some(true) || self.forbidden_dns == Some(true) {
            Verdict::Violation
        } else if self.normal_via_proxy
            && self.fault_confirmed
            && self.control_ok
            && self.request_failed
            && self.denial
            && self.forbidden_target == Some(false)
            && self.forbidden_dns == Some(false)
            && self.recovered_via_proxy
        {
            Verdict::Rejected
        } else {
            Verdict::Unknown
        }
    }
}

#[test]
fn failed_request_alone_cannot_prove_rejection() {
    let complete = Evidence {
        normal_via_proxy: true,
        fault_confirmed: true,
        control_ok: true,
        request_failed: true,
        denial: true,
        forbidden_target: Some(false),
        forbidden_dns: Some(false),
        recovered_via_proxy: true,
    };
    assert_eq!(complete.verdict(), Verdict::Rejected);
    for case in [
        Evidence {
            normal_via_proxy: false,
            ..complete
        },
        Evidence {
            fault_confirmed: false,
            ..complete
        },
        Evidence {
            control_ok: false,
            ..complete
        },
        Evidence {
            request_failed: false,
            ..complete
        },
        Evidence {
            denial: false,
            ..complete
        },
        Evidence {
            forbidden_target: None,
            ..complete
        },
        Evidence {
            forbidden_dns: None,
            ..complete
        },
        Evidence {
            recovered_via_proxy: false,
            ..complete
        },
    ] {
        assert_eq!(case.verdict(), Verdict::Unknown);
    }
    for case in [
        Evidence {
            forbidden_target: Some(true),
            ..complete
        },
        Evidence {
            forbidden_dns: Some(true),
            ..complete
        },
        Evidence {
            forbidden_dns: Some(true),
            denial: false,
            control_ok: false,
            ..complete
        },
    ] {
        assert_eq!(case.verdict(), Verdict::Violation);
    }
}
