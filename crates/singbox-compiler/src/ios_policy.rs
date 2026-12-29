//! iOS policy is user-authored. Never inherit routing or outbound tags from a feed.
use crate::{internal_dns, ios::ImportError, rule_lab::simulate_rule_lab_in_mode};
use core_model::{RoutingMode, RuleLabInput};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;

use ImportError::Invalid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    policy: Policy,
    query: Option<Query>,
    #[serde(default)]
    audit: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    mode: RoutingMode,
    dns: String,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    kind: String,
    value: String,
    port: u16,
    network: String,
    action: String,
    group: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    target: String,
    port: u16,
    network: String,
}

impl Rule {
    fn compile(&self) -> Result<Value, ImportError> {
        let mut rule = match self.action.as_str() {
            "proxy" => json!({"action":"route","outbound":"probe"}),
            "direct" if self.kind == "cidr" => json!({"action":"route","outbound":"direct"}),
            "block" => json!({"action":"reject"}),
            _ => return Err(Invalid),
        };
        if let Some(group) = self.group {
            if self.action != "proxy" || group >= 4 {
                return Err(Invalid);
            }
            rule["outbound"] = json!(format!("g{group}"));
        }
        let value = self.value.trim();
        match self.kind.as_str() {
            "domain" | "suffix" => {
                let name = internal_dns::normalize(value).ok_or(Invalid)?;
                let field = if self.kind == "domain" {
                    "domain"
                } else {
                    "domain_suffix"
                };
                rule[field] = json!([name]);
            }
            "cidr" => {
                let net = value.parse::<IpNet>().map_err(|_| Invalid)?;
                if net.prefix_len() == 0
                    || net.trunc() != net
                    || matches!(net.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
                {
                    return Err(Invalid);
                }
                rule["ip_cidr"] = json!([net.to_string()]);
            }
            "port" if value.is_empty() && self.port > 0 => {}
            _ => return Err(Invalid),
        }
        if self.port == 53 {
            return Err(Invalid);
        }
        if self.port != 0 {
            rule["port"] = json!(self.port);
        }
        match self.network.as_str() {
            "tcp" | "udp" => rule["network"] = json!(self.network),
            "any" => {}
            _ => return Err(Invalid),
        }
        Ok(rule)
    }
}

// Compare canonical match conditions only. Transport and port are
// intersections. A hostname alone cannot tell us its destination subnet.
fn covers(a: &Value, b: &Value) -> bool {
    if ["port", "network"]
        .iter()
        .any(|k| !a[*k].is_null() && a[*k] != b[*k])
    {
        return false;
    }
    if !a["domain"].is_null() {
        return a["domain"] == b["domain"];
    }
    if let Some(suffix) = a["domain_suffix"][0].as_str() {
        return b["domain"][0]
            .as_str()
            .or_else(|| b["domain_suffix"][0].as_str())
            .is_some_and(|name| {
                name == suffix || name.strip_suffix(suffix).is_some_and(|p| p.ends_with('.'))
            });
    }
    if let Some(cidr) = a["ip_cidr"][0].as_str() {
        return b["ip_cidr"][0]
            .as_str()
            .and_then(|v| v.parse::<IpNet>().ok())
            .is_some_and(|net| {
                cidr.parse::<IpNet>()
                    .is_ok_and(|outer| outer.contains(&net))
            });
    }
    true
}

fn conflicts(rules: &[Value]) -> Value {
    let mut issues = Vec::new();
    for (later, b) in rules.iter().enumerate() {
        let mut partial = None;
        for (earlier, a) in rules[..later].iter().enumerate() {
            let different = a["action"] != b["action"] || a["outbound"] != b["outbound"];
            if covers(a, b) {
                let kind = if a == b {
                    "duplicate"
                } else if different {
                    "conflict"
                } else {
                    "shadow"
                };
                partial = Some(json!({"earlier":earlier, "later":later, "kind":kind}));
                break;
            }
            if different
                && partial.is_none()
                && ["network", "port"]
                    .iter()
                    .all(|k| a[*k].is_null() || b[*k].is_null() || a[*k] == b[*k])
            {
                let mut left = a.clone();
                let mut right = b.clone();
                for key in ["network", "port"] {
                    left[key] = Value::Null;
                    right[key] = Value::Null;
                }
                if covers(&left, &right) || covers(&right, &left) {
                    partial = Some(json!({"earlier":earlier,"later":later,"kind":"overlap"}));
                }
            }
        }
        issues.extend(partial);
    }
    Value::Array(issues)
}

pub fn compile_policy(raw: &str) -> Result<Value, ImportError> {
    if raw.len() > 32 * 1024 {
        return Err(ImportError::Limit);
    }
    let Request {
        policy,
        query,
        audit,
    } = serde_json::from_str(raw).map_err(|_| Invalid)?;
    if policy.rules.len() > 64 {
        return Err(ImportError::Limit);
    }
    if !matches!(
        policy.dns.as_str(),
        "cloudflare" | "quad9" | "google" | "custom" | "doh" | "dot"
    ) || policy.mode == RoutingMode::Direct
    {
        return Err(Invalid);
    }
    let mut rules = policy
        .rules
        .iter()
        .map(Rule::compile)
        .collect::<Result<Vec<_>, _>>()?;
    if audit {
        return Ok(conflicts(&rules));
    }
    if policy.mode == RoutingMode::Global {
        rules.clear();
    }
    let mut program = json!({"mode":policy.mode,"dns":policy.dns,"rules":rules});
    let Some(query) = query else {
        return Ok(program);
    };
    if query.port == 0 || !matches!(query.network.as_str(), "tcp" | "udp") {
        return Err(Invalid);
    }
    let raw = query.target.trim();
    let literal = raw.parse::<IpAddr>().ok();
    let target = if let Some(ip) = literal {
        ip.to_string()
    } else {
        internal_dns::normalize(raw).ok_or(Invalid)?
    };
    let input = RuleLabInput {
        target,
        port: Some(query.port),
        network: query.network,
        process_name: None,
    };
    // The extension enforces the same DNS precedence before sniffing.
    let dns = query.port == 53;
    let mut hit = None;
    let mut needs_ip = false;
    let mut sniff = false;
    let mut outbound = "probe".to_owned();
    if !dns {
        for (index, rule) in rules.iter().enumerate() {
            if rule["network"].as_str().is_some_and(|v| v != input.network)
                || rule["port"]
                    .as_u64()
                    .is_some_and(|v| v != u64::from(query.port))
            {
                continue;
            }
            if literal.is_none() && rule.get("ip_cidr").is_some() {
                needs_ip = true;
                break;
            }
            sniff |= rule.get("domain").is_some() || rule.get("domain_suffix").is_some();
            // The mobile plane pauses at the first applicable domain rule.
            // A destination IP alone cannot prove what sniffing will yield.
            if sniff && literal.is_some() {
                break;
            }
            let doc = json!({"route":{"rules":[rule],"final":"probe"}, "dns":{"final":policy.dns}});
            let trace = simulate_rule_lab_in_mode(&doc, &[], &input, policy.mode);
            if trace.matched_route_rule.is_some() {
                hit = Some(index);
                outbound = trace.final_outbound;
                break;
            }
        }
    }
    let action = match outbound.as_str() {
        _ if needs_ip || (sniff && literal.is_some()) => "unknown",
        "action:reject" => "block",
        "probe" | "g0" | "g1" | "g2" | "g3" => "proxy",
        "direct" => "direct",
        _ => "unknown",
    };
    program["trace"] = json!({"action":action,"index":hit,"literal":literal.is_some(),
        "dnsGuard":dns,"needsIP":needs_ip,"needsSniff":sniff});
    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn predict(mode: &str, target: &str, port: u16, network: &str) -> Value {
        let input = json!({"policy":{"mode":mode,"dns":"quad9","rules":[
            {"kind":"suffix","value":"Example.test","network":"tcp","port":443,"action":"block"},
            {"kind":"domain","value":"x.example.test","network":"any","port":0,"action":"proxy"},
            {"kind":"cidr","value":"2001:db8::/32","network":"any","port":0,"action":"direct"},
            {"kind":"port","value":"","network":"udp","port":123,"action":"block"}
        ]},"query":{"target":target,"network":network,"port":port}});
        compile_policy(&input.to_string()).unwrap()
    }
    #[test]
    fn precedence_and_uncertainty() {
        assert_eq!(
            predict("rule", "x.example.test.", 443, "tcp")["trace"]["index"],
            0
        );
        assert_eq!(
            predict("rule", "X.Example.test", 443, "udp")["trace"]["index"],
            1
        );
        assert_eq!(
            predict("rule", "notexample.test", 443, "tcp")["trace"]["action"],
            "unknown"
        );
        for (ip, port, network) in [("2001:db8::1", 443, "tcp"), ("192.0.2.5", 123, "udp")] {
            let trace = predict("rule", ip, port, network);
            assert_eq!(trace["trace"]["action"], "unknown");
            assert_eq!(trace["trace"]["needsSniff"], true);
            assert!(trace["trace"]["index"].is_null());
        }
        assert_eq!(
            predict("rule", "2001:db8::1", 53, "udp")["trace"]["action"],
            "proxy"
        );
        // Unrelated network/port filters must not hide a known IP match.
        let mut request = json!({"policy":{"mode":"rule","dns":"quad9","rules":[
            {"kind":"suffix","value":"example.test","network":"tcp","port":80,"action":"block"},
            {"kind":"cidr","value":"2001:db8::/32","network":"any","port":0,"action":"direct"},
            {"kind":"port","value":"","network":"udp","port":123,"action":"block"}
        ]},"query":{"target":"2001:db8::1","network":"tcp","port":443}});
        assert_eq!(
            compile_policy(&request.to_string()).unwrap()["trace"]["action"],
            "direct"
        );
        request["query"] = json!({"target":"192.0.2.5","network":"udp","port":123});
        assert_eq!(
            compile_policy(&request.to_string()).unwrap()["trace"]["action"],
            "block"
        );
        assert_eq!(
            predict("global", "x.example.test", 443, "tcp")["trace"]["action"],
            "proxy"
        );
        assert_eq!(
            predict("global", "2001:db8::1", 443, "tcp")["rules"],
            json!([])
        );
    }
    #[test]
    fn policy_groups_and_conflicts() {
        let mut request = json!({"policy":{"mode":"rule","dns":"quad9","rules":[
            {"kind":"suffix","value":"test.example","network":"any","port":0,"action":"proxy","group":0},
            {"kind":"domain","value":"x.test.example","network":"tcp","port":443,"action":"proxy","group":1},
            {"kind":"cidr","value":"192.0.2.0/24","network":"tcp","port":0,"action":"block"},
            {"kind":"cidr","value":"192.0.2.2/32","network":"tcp","port":80,"action":"block"},
            {"kind":"cidr","value":"192.0.2.0/24","network":"tcp","port":0,"action":"block"},
            {"kind":"port","value":"","network":"tcp","port":443,"action":"block"},
            {"kind":"domain","value":"contest.example","network":"udp","port":0,"action":"block"}
        ]},"audit":true});
        let audit = compile_policy(&request.to_string()).unwrap();
        assert_eq!(audit.as_array().unwrap().len(), 4);
        for (i, k) in ["conflict", "shadow", "duplicate", "overlap"]
            .iter()
            .enumerate()
        {
            assert_eq!(audit[i]["kind"], *k);
        }
        request["audit"] = json!(false);
        request["query"] = json!({"target":"x.test.example","network":"tcp","port":443});
        let plan = compile_policy(&request.to_string()).unwrap();
        assert_eq!(plan["rules"][0]["outbound"], "g0");
        assert_eq!(plan["trace"]["action"], "proxy");
        request["policy"]["rules"][0]["group"] = json!(4);
        assert!(compile_policy(&request.to_string()).is_err());
    }
    #[test]
    fn closed_policy_language() {
        for (kind, value, action) in [
            ("domain", "bad.test", "direct"),
            ("cidr", "0.0.0.0/0", "direct"),
            ("cidr", "192.0.2.1/24", "direct"),
            ("domain", "https://a.test", "proxy"),
            ("process", "any", "block"),
            ("domain", "a.test", "bypass"),
        ] {
            let input = json!({"policy":{"mode":"rule","dns":"cloudflare","rules":[
                {"kind":kind,"value":value,"action":action,"network":"any","port":0}]}});
            assert!(compile_policy(&input.to_string()).is_err());
        }
    }
}
