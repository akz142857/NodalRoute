//! Validate the same representation at save and compile time. Invalid upstreams
//! must not silently become a public resolver or downgrade encrypted DNS to UDP.
use crate::internal_dns::{invalid, normalize};
use core_model::{AppSettings, RouteResult};
use serde_json::{Map, Value, json};
use std::net::{IpAddr, SocketAddr};

pub fn validate_dns_settings(settings: &AppSettings) -> RouteResult<()> {
    crate::validate_internal_dns(&settings.dns_override.internal)?;
    if settings.dns_override.enabled {
        servers(settings, None)?;
    }
    Ok(())
}

fn upstream(settings: &AppSettings, tag: &str, raw: &str) -> RouteResult<Value> {
    let raw = raw.trim();
    let on_invalid = || invalid("请填写有效的 DNS 地址。支持 IP、UDP、TCP、TLS 和 HTTPS。");
    let url = if let Ok(ip) = raw.parse::<IpAddr>() {
        url::Url::parse(&format!("udp://{}", SocketAddr::new(ip, 53)))
    } else if raw.contains("://") {
        url::Url::parse(raw)
    } else {
        url::Url::parse(&format!("udp://{raw}"))
    }
    .map_err(|_| on_invalid())?;
    if !matches!(url.scheme(), "https" | "tls" | "udp" | "tcp")
        || url.port() == Some(0)
        || url.password().is_some()
        || !url.username().is_empty()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.scheme() != "https" && !matches!(url.path(), "" | "/"))
    {
        return Err(on_invalid());
    }
    let host = url
        .host_str()
        .ok_or_else(on_invalid)?
        .trim_matches(['[', ']']);
    let mut server = json!({"tag":tag,"type":url.scheme()});
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(on_invalid());
        }
        server["server"] = json!(ip);
    } else {
        let domain = normalize(host).ok_or_else(on_invalid)?;
        if crate::is_protected_dns_name(settings, &domain) {
            return Err(invalid(
                "内网域名不能用作需要公共引导解析的 DNS 服务器。请使用 IP 地址。",
            ));
        }
        server["server"] = json!(domain);
        server["domain_resolver"] = json!("bootstrap-dns");
    }
    if let Some(port) = url.port() {
        server["server_port"] = json!(port);
    }
    if url.scheme() == "https" && url.path() != "/" {
        server["path"] = json!(url.path());
    }
    Ok(server)
}

pub(super) fn servers(
    settings: &AppSettings,
    detour: Option<&str>,
) -> RouteResult<(Vec<Value>, Map<String, Value>)> {
    let cfg = &settings.dns_override;
    let ip = cfg
        .bootstrap_dns
        .trim()
        .parse::<IpAddr>()
        .ok()
        .filter(|ip| !ip.is_multicast() && !ip.is_unspecified())
        .ok_or_else(|| invalid("引导 DNS 必须是有效的 IP 地址。"))?;
    let local = upstream(settings, "local-dns", &cfg.direct_dns)?;
    let mut remote = upstream(settings, "remote-dns", &cfg.remote_dns)?;
    if let Some(tag) = detour.filter(|tag| *tag != "direct") {
        remote["detour"] = json!(tag);
    }
    let mut hosts = Map::new();
    for entry in &cfg.custom_hosts {
        let name =
            normalize(entry.domain.trim()).ok_or_else(|| invalid("Hosts 中存在无效域名。"))?;
        let ips = entry
            .ips
            .iter()
            .map(|ip| ip.trim().parse::<IpAddr>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("Hosts 中存在无效 IP 地址。"))?;
        if ips.is_empty() || hosts.insert(name, json!(ips)).is_some() {
            return Err(invalid("Hosts 中每个域名需唯一，且至少有一个 IP 地址。"));
        }
    }
    Ok((
        vec![
            json!({"tag":"bootstrap-dns","type":"udp","server":ip}),
            local,
            remote,
        ],
        hosts,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_dns_never_silently_downgrades_or_substitutes() {
        let mut settings = AppSettings::default();
        settings.dns_override.enabled = true;
        settings.dns_override.direct_dns = "[::1]:5353".into();
        settings.dns_override.remote_dns = "tls://[2001:db8::1]:8853".into();
        let (servers, _) = servers(&settings, Some("Proxy")).unwrap();
        assert_eq!(servers[1]["server"], "::1");
        assert_eq!(servers[1]["server_port"], 5353);
        assert_eq!(servers[2]["type"], "tls");
        assert_eq!(servers[2]["detour"], "Proxy");
        assert_eq!(servers[2]["server_port"], 8853);
        for bad in [
            "",
            "http://dns.invalid",
            "ftp://resolver.invalid",
            "udp://10.0.0.1:0",
            "https://x.ts.net",
        ] {
            settings.dns_override.direct_dns = bad.into();
            assert!(validate_dns_settings(&settings).is_err(), "{bad}");
        }
        settings.dns_override.direct_dns = "https://dns.invalid".into();
        settings.dns_override.bootstrap_dns = "dns.invalid".into();
        assert!(validate_dns_settings(&settings).is_err());
        settings.dns_override.bootstrap_dns = "127.0.0.1".into();
        settings
            .dns_override
            .custom_hosts
            .push(core_model::HostEntry {
                domain: "site.invalid".into(),
                ips: vec!["no-ip".into()],
            });
        assert!(validate_dns_settings(&settings).is_err());
    }
}
