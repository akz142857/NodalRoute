use core_model::profile::InternalDnsSettings;
use core_model::{FailureStage, RouteError, RouteResult};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};

const TAG: &str = "nodalroute-internal-dns";

fn invalid(message: &str) -> RouteError {
    RouteError::new(FailureStage::SchemaGuard, message)
}

fn parse(settings: &InternalDnsSettings) -> RouteResult<(SocketAddr, Vec<String>)> {
    // Require a literal address so contacting this server never needs public DNS.
    let raw = settings.server.trim();
    let server = raw
        .parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, 53))
        .or_else(|_| raw.parse::<SocketAddr>())
        .map_err(|_| invalid("请填写内网 DNS 的 IP 地址，可附加端口。"))?;
    if server.port() == 0 || server.ip().is_unspecified() || server.ip().is_multicast() {
        return Err(invalid("内网 DNS 需要有效的单播地址和非零端口。"));
    }
    let mut suffixes = Vec::new();
    for raw in settings
        .suffixes
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '，' | ';' | '；'))
        .filter(|s| !s.is_empty())
    {
        let name = raw
            .strip_prefix("*.")
            .or_else(|| raw.strip_prefix("+."))
            .or_else(|| raw.strip_prefix('.'))
            .unwrap_or(raw);
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        if name.len() > 253
            || name.parse::<IpAddr>().is_ok()
            || name.split('.').any(|part| {
                part.is_empty()
                    || part.len() > 63
                    || part.starts_with('-')
                    || part.ends_with('-')
                    || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(invalid(
                "内网域名后缀无效，请填写类似 corp.example 的域名，多个域名用逗号分隔。",
            ));
        }
        suffixes.push(name);
    }
    if suffixes.is_empty() {
        return Err(invalid("请至少填写一个内网域名后缀。"));
    }
    suffixes.sort_unstable();
    suffixes.dedup();
    Ok((server, suffixes))
}

pub fn validate_internal_dns(settings: &InternalDnsSettings) -> RouteResult<()> {
    if settings.enabled {
        parse(settings)?;
    }
    Ok(())
}

pub(super) fn apply(doc: &mut Value, settings: &InternalDnsSettings) -> RouteResult<()> {
    if !settings.enabled {
        return Ok(());
    }
    let (address, suffixes) = parse(settings)?;
    // Never let the new server become the implicit default for unrelated domains.
    let servers = doc
        .pointer_mut("/dns/servers")
        .and_then(Value::as_array_mut)
        .filter(|servers| !servers.is_empty())
        .ok_or_else(|| invalid("当前配置没有默认 DNS。请先设置常规 DNS，再使用内网分流。"))?;
    if servers.iter().any(|s| s["tag"] == TAG) {
        return Err(invalid("内网 DNS 与已有服务器名称冲突，请检查配置。"));
    }
    servers.push(json!({
        "type":"udp", "tag":TAG, "server":address.ip(), "server_port":address.port()
    }));
    let rules = doc["dns"]
        .as_object_mut()
        .unwrap()
        .entry("rules")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| invalid("当前配置的 DNS 规则格式无效。"))?;
    // Local hosts and MagicDNS keep precedence. Private queries precede mode
    // switches, regular subscription rules and Fake-IP in all three modes.
    let pos = rules
        .iter()
        .take_while(|r| {
            matches!(
                r["server"].as_str(),
                Some("hosts-dns" | "tailscale-magic-dns")
            )
        })
        .count();
    rules.insert(pos, json!({"domain_suffix":suffixes, "server":TAG}));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_dns_is_opt_in_and_never_the_default() {
        let mut cfg = InternalDnsSettings::default();
        let mut doc = json!({"dns":{"servers":[{"tag":"main"}],"rules":[
            {"server":"hosts-dns"},{"server":"tailscale-magic-dns"},
            {"clash_mode":"global","server":"main"},{"server":"fakeip-dns"}]}});
        let original = doc.clone();
        apply(&mut doc, &cfg).unwrap();
        assert_eq!(doc, original);
        cfg.enabled = true;
        cfg.server = "[fd00::53]:5353".into();
        cfg.suffixes = "*.Corp.Example.,corp.example，lan".into();
        apply(&mut doc, &cfg).unwrap();
        assert_eq!(doc["dns"]["servers"][0]["tag"], "main");
        assert_eq!(doc["dns"]["servers"][1]["server"], "fd00::53");
        assert_eq!(doc["dns"]["servers"][1]["server_port"], 5353);
        assert_eq!(
            doc["dns"]["rules"][2],
            json!({"domain_suffix":["corp.example","lan"],"server":TAG})
        );
        assert!(apply(&mut doc, &cfg).is_err());
        assert!(apply(&mut json!({"dns":{"servers":[]}}), &cfg).is_err());
        for invalid in ["", "*", ".", "a..b", "https://corp.example", "10.0.0.1"] {
            cfg.suffixes = invalid.to_string();
            assert!(validate_internal_dns(&cfg).is_err());
        }
        cfg.suffixes = "corp.example".into();
        for invalid in ["", "0.0.0.0", "10.1.2.3:0", "resolver.example"] {
            cfg.server = invalid.to_string();
            assert!(validate_internal_dns(&cfg).is_err());
        }
    }
}
