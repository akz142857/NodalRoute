use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        .expect("valid uuid regex")
});

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)[a-z][a-z0-9+.-]*://[^\s"'<>]+"#).expect("valid URL regex"));

static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(token|secret|password|passwd|passphrase|api[_-]?key|auth(?:_?str|_?key)?|authorization|bearer|basic|private[_-]?key|public[_-]?key|pre[_-]?shared[_-]?key|peer[_-]?public[_-]?key|obfs[_-]?password|psk|short[_-]?id|cookie)(?:\\?"|')?[=:\s]+(?:(?:\\?"(?:\\.|[^"\\])*\\?"|'[^']*')|["']?(?:(?:bearer|basic)\s+)?[^\s&,\x22']+)"#,
    )
    .expect("valid token regex")
});

// These headers carry several values separated by spaces or semicolons.
static HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b((?:set-)?cookie|(?:proxy-)?authorization)\s*[:=]\s*[^\s"'\\][^\r\n"]*"#)
        .expect("valid header regex")
});

static STANDALONE_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:\btskey-[A-Za-z0-9_-]{8,}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b)",
    )
    .expect("valid standalone secret regex")
});

#[inline]
fn maybe_has_uuid(s: &str) -> bool {
    // A UUID is 36 bytes containing at least 4 hyphens.
    s.len() >= 36 && s.as_bytes().iter().filter(|&&b| b == b'-').count() >= 4
}

#[inline]
fn maybe_has_standalone_secret(s: &str) -> bool {
    s.contains("tskey-")
        || s.contains("eyJ")
        || s.contains("sk-")
        || s.contains("ghp_")
        || s.contains("github_pat_")
}

#[inline]
fn maybe_has_token_keyword(s: &str) -> bool {
    if !s.bytes().any(|b| matches!(b, b'=' | b':' | b' ' | b'\t')) {
        return false;
    }
    // Cheap ASCII case-insensitive scan for any trigger byte pair of TOKEN_RE prefixes:
    // to(ken), se(cret), pa(ss...), ap(i_key), au(th...), be(arer), ba(sic),
    // pr(ivate/pre_shared), pu(blic), pe(er), ob(fs), sh(ort_id), co(okie).
    let bytes = s.as_bytes();
    bytes.windows(3).any(|w| {
        let a = w[0].to_ascii_lowercase();
        let b = w[1].to_ascii_lowercase();
        let c = w[2].to_ascii_lowercase();
        matches!(
            (a, b, c),
            (b't', b'o', b'k')
                | (b's', b'e', b'c')
                | (b'p', b'a', b's')
                | (b'a', b'p', b'i')
                | (b'a', b'u', b't')
                | (b'b', b'e', b'a')
                | (b'b', b'a', b's')
                | (b'p', b'r', b'i')
                | (b'p', b'r', b'e')
                | (b'p', b'u', b'b')
                | (b'p', b'e', b'e')
                | (b'o', b'b', b'f')
                | (b's', b'h', b'o')
                | (b'p', b's', b'k')
                | (b'c', b'o', b'o')
        )
    })
}

/// Redacts Bearer tokens, UUIDs, URLs, quoted secrets, JWTs, Tailscale auth keys,
/// and query token parameters from diagnostic logs using precompiled regexes with
/// zero-allocation fast-path pre-guards for ordinary log lines.
pub fn redact_diagnostic_text(input: &str) -> String {
    let mut cur: Cow<'_, str> = Cow::Borrowed(input);
    if cur.contains("://")
        && let Cow::Owned(next) = URL_RE.replace_all(&cur, "[REDACTED-URL]")
    {
        cur = Cow::Owned(next);
    }
    if maybe_has_uuid(&cur)
        && let Cow::Owned(next) = UUID_RE.replace_all(&cur, "[REDACTED-UUID]")
    {
        cur = Cow::Owned(next);
    }
    if maybe_has_token_keyword(&cur)
        && let Cow::Owned(next) = HEADER_RE.replace_all(&cur, "$1: [REDACTED]")
    {
        cur = Cow::Owned(next);
    }
    if maybe_has_token_keyword(&cur)
        && let Cow::Owned(next) = TOKEN_RE.replace_all(&cur, "$1=[REDACTED]")
    {
        cur = Cow::Owned(next);
    }
    if maybe_has_standalone_secret(&cur)
        && let Cow::Owned(next) = STANDALONE_SECRET_RE.replace_all(&cur, "[REDACTED]")
    {
        cur = Cow::Owned(next);
    }
    cur.into_owned()
}

static ADDRESS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?\.[a-z][a-z0-9-]*[a-z0-9]\b",
    )
    .expect("valid address regex")
});

/// Replaces public addresses in a shared report with numbered placeholders. The
/// same address keeps the same number, so log lines still relate to nodes.
#[derive(Default)]
pub struct HostMasker {
    seen: std::collections::HashMap<String, usize>,
    /// Servers of the masked configuration, found inside longer names as well.
    known: Option<aho_corasick::AhoCorasick>,
}

/// Shared resolvers say nothing about the user. Others may carry an account.
const PUBLIC_RESOLVERS: [&str; 8] = [
    "dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net",
    "dns.alidns.com", "doh.pub", "dot.pub", "dns.adguard-dns.com",
];

impl HostMasker {
    fn label(&mut self, host: &str) -> String {
        let next = self.seen.len() + 1;
        let id = self.seen.entry(host.trim_end_matches('.').to_ascii_lowercase()).or_insert(next);
        format!("[HOST-{id}]")
    }

    /// Nodes without a name are called `ss-host-port-number`, and a rule may
    /// name a subdomain. Neither equals the server itself.
    fn mask_known<'a>(&mut self, text: &'a str) -> std::borrow::Cow<'a, str> {
        use std::borrow::Cow;
        let Some(known) = self.known.clone() else {
            return Cow::Borrowed(text);
        };
        let bytes = text.as_bytes();
        let mut out = String::new();
        let mut done = 0;
        for found in known.find_iter(text) {
            let (mut start, end) = (found.start(), found.end());
            let name = &text[start..end];
            let numeric = name.parse::<std::net::IpAddr>().is_ok();
            let inside = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
            let before = start.checked_sub(1).map(|i| &bytes[i]);
            if inside(before) || inside(bytes.get(end)) || (numeric && before == Some(&b'.')) {
                continue;
            }
            if before == Some(&b'.') {
                let part = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
                while start > done && part(&bytes[start - 1]) {
                    start -= 1;
                }
            }
            out.push_str(&text[done..start]);
            out.push_str(&self.label(text[start..end].trim_start_matches('.')));
            done = end;
        }
        if done == 0 {
            return Cow::Borrowed(text);
        }
        out.push_str(&text[done..]);
        Cow::Owned(out)
    }

    pub fn mask_text(&mut self, text: &str) -> String {
        let text = self.mask_known(text);
        ADDRESS_RE
            .replace_all(&text, |found: &regex::Captures| {
                let raw = &found[0];
                let host = raw.trim_end_matches(['.', ':']);
                if raw.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err()
                    && raw.parse::<std::net::Ipv6Addr>().is_err()
                {
                    // A clock time or a similar run of digits. An address may
                    // still follow the last colon.
                    let (rest, last) = raw.rsplit_once(':').unwrap_or(("", raw));
                    let host = last.trim_end_matches('.');
                    if host.parse::<std::net::Ipv4Addr>().is_ok() && !stays_local(host) {
                        return format!("{rest}:{}{}", self.label(host), &last[host.len()..]);
                    }
                    return raw.to_string();
                }
                if stays_local(raw) || stays_local(host) {
                    return raw.to_string();
                }
                format!("{}{}", self.label(host), &raw[host.len()..])
            })
            .into_owned()
    }

    /// Masks the servers of outbounds, endpoints and private resolvers wherever
    /// they appear. Rules for well-known services stay readable.
    pub fn mask_config(&mut self, config: &mut serde_json::Value) {
        let mut hosts = std::collections::HashSet::new();
        for list in ["outbounds", "endpoints"] {
            collect_hosts(&config[list], &mut hosts);
        }
        for server in config["dns"]["servers"].as_array_mut().into_iter().flatten() {
            if let Some(host) = server["server"].as_str()
                && host.parse::<std::net::IpAddr>().is_err()
                && !PUBLIC_RESOLVERS.contains(&host.to_ascii_lowercase().as_str())
            {
                hosts.insert(host.to_owned());
            }
            if let Some(path) = server.get_mut("path").filter(|path| *path != "/dns-query") {
                *path = "[REDACTED]".into();
            }
        }
        hosts.retain(|host| !stays_local(host));
        // A single word may be part of any text. Replace it only as a whole.
        let full: Vec<_> = hosts.iter().filter(|h| h.contains(['.', ':'])).collect();
        self.known = aho_corasick::AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(aho_corasick::MatchKind::LeftmostLongest)
            .build(full)
            .ok();
        self.replace(config, &hosts);
    }

    fn replace(&mut self, value: &mut serde_json::Value, hosts: &std::collections::HashSet<String>) {
        match value {
            serde_json::Value::String(text) => {
                let (host, suffix) = text.split_once('/').map_or((text.as_str(), ""), |(h, s)| (h, s));
                if hosts.contains(host) {
                    let label = self.label(host);
                    *text = if suffix.is_empty() { label } else { format!("{label}/{suffix}") };
                } else if let std::borrow::Cow::Owned(masked) = self.mask_known(text) {
                    *text = masked;
                }
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(|v| self.replace(v, hosts)),
            serde_json::Value::Object(map) => map.values_mut().for_each(|v| self.replace(v, hosts)),
            _ => {}
        }
    }
}

fn collect_hosts(value: &serde_json::Value, hosts: &mut std::collections::HashSet<String>) {
    match value {
        serde_json::Value::Array(items) => items.iter().for_each(|v| collect_hosts(v, hosts)),
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                let peer = key == "address" && map.contains_key("allowed_ips");
                if peer || matches!(key.as_str(), "server" | "server_name" | "host" | "override_address") {
                    let items = value.as_array().map_or(std::slice::from_ref(value), Vec::as_slice);
                    hosts.extend(items.iter().filter_map(|v| v.as_str()).map(str::to_owned));
                } else {
                    collect_hosts(value, hosts);
                }
            }
        }
        _ => {}
    }
}

fn stays_local(host: &str) -> bool {
    use std::net::IpAddr;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(ip) => {
                let [a, b, ..] = ip.octets();
                // 198.18.0.0/15 holds the synthetic addresses handed out by FakeIP.
                ip.is_loopback() || ip.is_private() || ip.is_unspecified() || (a == 198 && b & 0xfe == 18)
            }
            IpAddr::V6(ip) => ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local(),
        };
    }
    let host = host.to_ascii_lowercase();
    host.is_empty()
        || host == "localhost"
        || host == "[redacted]"
        || host.starts_with("com.claycosmos.")
        || [".go", ".json", ".db", ".srs", ".plist", ".conf", ".log", ".txt", ".exe", ".sock"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_part_of_a_quoted_or_multi_part_secret_survives() {
        for line in [
            r#"{"password":"x\"HIDDEN"}"#,
            r#"{"psk": "HIDDEN"}"#,
            "psk=HIDDEN",
            "Cookie: a=1; b=HIDDEN",
            "Set-Cookie: a=1; Path=HIDDEN",
            "Authorization: Digest user=HIDDEN, response=HIDDEN",
            "Authorization: Bearer HIDDEN",
            r#"{"authorization":"Digest HIDDEN x=HIDDEN"}"#,
            r#"password="multi word HIDDEN""#,
            r#"{\"password\":\"HIDDEN\"}"#,
        ] {
            let clean = redact_diagnostic_text(line);
            assert!(!clean.contains("HIDDEN"), "{line} became {clean}");
        }
        let plain = "router: updated 12 rules in 3 ms";
        assert_eq!(redact_diagnostic_text(plain), plain);
    }

    #[test]
    fn names_derived_from_a_server_do_not_reveal_it() {
        // Nodes without a name are called scheme-host-port-number.
        let mut masker = HostMasker::default();
        let mut config = serde_json::json!({
            "dns": {"servers": [
                {"tag": "mine", "server": "abc123.dns.example.io", "path": "/dns-query"},
                {"tag": "account", "server": "dns.example.com", "path": "/PRIVATE-ID"},
                {"tag": "public", "server": "dns.alidns.com", "path": "/dns-query"}]},
            "outbounds": [
                {"tag": "ss-Node.example.net-443-1", "server": "Node.example.net"},
                {"tag": "ss-203.0.113.7-443-2", "server": "203.0.113.7"},
                {"tag": "vless-2001:db8::7-443-3", "server": "2001:db8::7"},
                {"tag": "relay-1.203.0.113.77", "server": "relay"},
                {"tag": "Proxy", "outbounds": ["ss-Node.example.net-443-1", "ss-203.0.113.7-443-2"]}],
            "route": {"rules": [{"domain": ["node.example.net", "alice.node.example.net"]}]}
        });
        masker.mask_config(&mut config);
        let text = config.to_string().to_lowercase();
        for host in ["node.example", "203.0.113.7-", "2001:db8", "alice", "abc123", "private-id"] {
            assert!(!text.contains(host), "{host} in {text}");
        }
        assert!(text.contains("dns.alidns.com") && text.contains("relay-1.203.0.113.77"));
        // References still resolve, and logs use the same name for the node.
        assert_eq!(config["outbounds"][4]["outbounds"][0], config["outbounds"][0]["tag"]);
        let tag = config["outbounds"][0]["tag"].as_str().unwrap();
        assert_eq!(
            masker.mask_text("outbound/ss[ss-Node.example.net-443-1]: dial bob.node.example.net:443"),
            format!("outbound/ss[{tag}]: dial [HOST-8]:443")
        );
        assert!(!masker.mask_text("peer :443:198.51.100.9").contains("198.51"));
    }

    #[test]
    fn shared_reports_mask_servers_and_destinations_consistently() {
        let mut masker = HostMasker::default();
        let mut config = serde_json::json!({
            "dns": {"servers": [{"tag": "remote", "server": "1.1.1.1"}],
                "rules": [{"domain": ["node.example.net"], "server": "remote"}]},
            "inbounds": [{"route_exclude_address": ["203.0.113.7/32"]}],
            "outbounds": [
                {"tag": "a", "server": "node.example.net", "tls": {"server_name": "cdn.example.org"}},
                {"tag": "b", "server": "203.0.113.7"},
                {"tag": "c", "server": "127.0.0.1"}],
            "endpoints": [{"peers": [{"address": "2001:db8::7", "allowed_ips": ["0.0.0.0/0"]}]}],
            "route": {"rules": [{"domain_suffix": ["openai.com"], "outbound": "a"}]}
        });
        masker.mask_config(&mut config);
        let text = config.to_string();
        for host in ["node.example.net", "cdn.example.org", "203.0.113.7", "2001:db8::7"] {
            assert!(!text.contains(host), "{host}");
        }
        assert!(text.contains("openai.com") && text.contains("127.0.0.1") && text.contains("1.1.1.1"));
        assert_eq!(config["dns"]["rules"][0]["domain"][0], config["outbounds"][0]["server"]);
        assert_eq!(config["dns"]["rules"][0]["server"], "remote");

        let node = config["outbounds"][0]["server"].as_str().unwrap().to_owned();
        assert_eq!(
            masker.mask_text("dial node.example.net:443 from 127.0.0.1:51000 at 12:30:45: i/o timeout"),
            format!("dial {node}:443 from 127.0.0.1:51000 at 12:30:45: i/o timeout")
        );
        for line in [
            "outbound connection to private.example:443",
            "exchanged private.example. IN A",
            "connection to [2001:db8::9]:443",
            "lookup succeed: 198.51.100.4 ::ffff:198.51.100.4",
        ] {
            let clean = masker.mask_text(line);
            assert!(
                !["private.example", "2001:db8", "198.51"].iter().any(|h| clean.contains(h)),
                "{clean}"
            );
        }
        for kept in ["sing-box 1.14.9 started", "open /tmp/config.json", "198.18.0.7 fc00::7", "utun9: up"] {
            assert_eq!(masker.mask_text(kept), kept);
        }
    }
}
