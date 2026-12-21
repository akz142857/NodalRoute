//! A supplemental resolver owned by a temporary SystemConfiguration session.
//! Never overwrite the user's DHCP/static DNS, VPN suffixes or search domains.
use serde_json::Value;

pub const PEER: &str = "172.19.0.2";

/// Don't send system queries back to a resolver which itself uses the system,
/// a local stub, or the TUN peer. Only opt in for a managed automatic route.
pub fn supports_default_dns(doc: &Value) -> bool {
    let Some(servers) = doc.pointer("/dns/servers").and_then(Value::as_array) else {
        return false;
    };
    let automatic = doc["inbounds"].as_array().is_some_and(|list| {
        list.iter().any(|i| {
            i["type"] == "tun"
                && i["tag"] == "tun-in"
                && i["auto_route"] == true
                && i["address"][0] == core_model::profile::TUN_IPV4
                && i["dns_mode"] != "disabled"
        })
    });
    let mut upstream = false;
    automatic
        && servers.iter().all(|s| match s["type"].as_str() {
            Some("hosts" | "fakeip") => true,
            Some("udp" | "tcp" | "tls" | "https" | "quic" | "h3") => {
                upstream = true;
                let Some(host) = s["server"].as_str() else {
                    return false;
                };
                match host.parse::<std::net::IpAddr>() {
                    Ok(ip) => {
                        !ip.is_loopback()
                            && !ip.is_unspecified()
                            && !matches!(host, PEER | "fd00::2")
                    }
                    Err(_) => {
                        s["domain_resolver"].is_string()
                            && !host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
                    }
                }
            }
            _ => false,
        })
        && upstream
}

fn probe_rule() -> Value {
    serde_json::json!({
        "domain": "nodalroute-health.invalid",
        "query_type": "A",
        "action": "predefined",
        "answer": ["nodalroute-health.invalid. 0 IN A 192.0.2.1"],
    })
}

/// Exercise the managed DNS inbound without contacting upstreams. Place the
/// private name ahead of FakeIP and mode rules in the staged TUN config only.
pub fn install_probe(doc: &mut Value) {
    if !supports_default_dns(doc) {
        return;
    }
    let rules = &mut doc["dns"]["rules"];
    if rules.is_null() {
        *rules = Value::Array(Vec::new());
    }
    if let Some(rules) = rules.as_array_mut() {
        rules.insert(0, probe_rule());
    }
}

#[cfg(unix)]
pub(super) fn managed(doc: &Value) -> bool {
    supports_default_dns(doc) && doc["dns"]["rules"][0] == probe_rule()
}

// Fixed commands only. No profile strings or paths are interpreted as code.
// The main process execs the binary, retaining launchd's PID. The background
// pipe owns one temporary key. Closing stdin releases that session, even if
// the GUI is absent. Never delete, replace or reorder another service's DNS.
// The double fork hands the helper to launchd for reaping; sing-box never
// waits on children, so a direct child would linger as a zombie.
#[cfg(unix)]
pub(super) const LAUNCH: &str = r#"owner=$$
( (
  key="State:/Network/Service/com.claycosmos.nodalroute.$owner/DNS"
  alive() { kill -0 "$owner" 2>/dev/null; }
  ready() {
    /sbin/ifconfig | /usr/bin/awk '/^utun[0-9]+:/ {tun=($0 ~ /[<,]UP[,>]/); next} /^[^[:space:]]/ {tun=0} tun && $1=="inet" && $2=="172.19.0.1" {found=1} END {exit !found}' || return 1
    answer=$(HOME=/var/empty /usr/bin/dig -b 172.19.0.1 @172.19.0.2 nodalroute-health.invalid. A +short +tries=1 +time=1)
    [ "$answer" = "192.0.2.1" ]
  }
  hold() {
    printf '%s\n' 'd.init' 'd.add ServerAddresses * 172.19.0.2' 'd.add SupplementalMatchDomains * ""' 'd.add SupplementalMatchDomainsNoSearch # 1' 'd.add SearchOrder # 10000' "add $key temporary"
    notified=0
    ticks=0
    while alive; do
      /bin/sleep 1
      alive || return
      ticks=$((ticks+1))
      if [ "$ticks" -lt 10 ]; then
        continue
      fi
      ticks=0
      ready || { /bin/sleep 1; alive && ready || return; }
      printf 'show %s\n' "$key" | /usr/sbin/scutil | /usr/bin/grep -q '172\.19\.0\.2$' || return
      if /usr/sbin/scutil --dns | /usr/bin/awk '/nameserver\[0\]/ {found=($NF=="172.19.0.2"); exit} END {exit !found}'; then
        notified=0
      elif [ "$notified" = 0 ]; then
        printf 'notify %s\n' "$key"
        notified=1
      fi
    done
  }
  attempts=0
  while alive; do
    if ready && alive; then
      hold | /usr/sbin/scutil
      attempts=20
    fi
    if [ "$attempts" -lt 20 ]; then
      attempts=$((attempts+1))
      /bin/sleep 0.1
    else
      /bin/sleep 3
    fi
  done
) </dev/null & )
exec "$@""#;

/// Look past the temporary TUN resolver, never into an unrelated DNS zone,
/// an unreachable block, or another utun interface. Prefers IPv4 private DNS
/// over IPv6 ULA so IPv4-only TUN stacks do not pick an unreachable IPv6 server.
pub fn underlay(output: &str) -> Option<std::net::IpAddr> {
    use core_model::profile::{TUN_IPV4, TUN_IPV6};
    use std::net::IpAddr;
    let tunnel = [TUN_IPV4, TUN_IPV6].map(|cidr| cidr.parse::<ipnet::IpNet>().unwrap());
    let mut best_v6: Option<IpAddr> = None;

    let mut in_block = false;
    let mut eligible = false;
    let mut block_ips: Vec<IpAddr> = Vec::new();

    let flush = |eligible: bool, ips: &mut Vec<IpAddr>, best_v6: &mut Option<IpAddr>| -> Option<IpAddr> {
        if eligible {
            let mut v4 = None;
            for ip in ips.drain(..) {
                let ip = ip.to_canonical();
                if tunnel.iter().any(|range| range.contains(&ip)) {
                    continue;
                }
                match ip {
                    IpAddr::V4(v) if v.is_private() => {
                        v4 = Some(ip);
                        break;
                    }
                    IpAddr::V6(v) if v.is_unique_local() && best_v6.is_none() => {
                        *best_v6 = Some(ip);
                    }
                    _ => {}
                }
            }
            v4
        } else {
            ips.clear();
            None
        }
    };

    for line in output.lines().map(str::trim) {
        if line.starts_with("resolver #") || line.starts_with("DNS configuration") {
            if in_block && let Some(v4) = flush(eligible, &mut block_ips, &mut best_v6) {
                return Some(v4);
            }
            in_block = line.starts_with("resolver #");
            eligible = in_block;
        } else if !in_block {
            continue;
        } else if line.starts_with("domain ")
            || line.starts_with("domain:")
            || (line.starts_with("reach") && line.contains("Not Reachable"))
            || (line.starts_with("if_index") && line.contains("(utun"))
        {
            // A scoped VPN resolver, unreachable block, or utun interface is not a general fallback.
            eligible = false;
        } else if eligible
            && line.starts_with("nameserver[")
            && let Some(ip) = line
                .split_once(" : ")
                .and_then(|(_, value)| value.parse::<IpAddr>().ok())
        {
            block_ips.push(ip);
        }
    }
    if in_block && let Some(v4) = flush(eligible, &mut block_ips, &mut best_v6) {
        return Some(v4);
    }
    best_v6
}

pub fn default_resolver_is_tun() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/usr/sbin/scutil")
            .arg("--dns")
            .output()
            .ok()?;
        if output.status.success() {
            return read_default(&String::from_utf8_lossy(&output.stdout));
        }
    }
    None
}

#[cfg(any(target_os = "macos", test))]
fn read_default(raw: &str) -> Option<bool> {
    let mut default = false;
    let mut found = false;
    for line in raw.lines().map(str::trim) {
        if line.starts_with("DNS configuration (") {
            break;
        }
        if line.starts_with("resolver #") {
            if default {
                break;
            }
            default = line == "resolver #1";
        } else if default && line.starts_with("nameserver[") {
            let (_, server) = line.split_once(" : ")?;
            if server != PEER {
                return Some(false);
            }
            found = true;
        }
    }
    found.then_some(true)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;
    fn simulate(commands: &str) -> String {
        // Rewrite only the launcher. The mock delay itself uses /bin/sleep.
        let launcher = LAUNCH
            .replace("/sbin/ifconfig", "interfaces")
            .replace("/usr/bin/dig", "lookup")
            .replace("/usr/sbin/scutil", "store")
            .replace("/bin/sleep", "delay");
        let script = format!("{commands}\n{launcher}");
        let mut daemon = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &script,
                "nodalroute-tun",
                "/bin/sh",
                "-c",
                "printf 'actual=%s\\n' \"$1\"; /bin/sleep 0.4",
                "helper",
                "$(exit 42) 'config'",
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Reap the launchd stand-in before waiting for pipe EOF.
        assert!(daemon.wait().unwrap().success());
        std::io::read_to_string(daemon.stdout.take().unwrap()).unwrap()
    }

    #[test]
    fn temporary_key_lives_only_while_daemon_runs_and_paths_are_positional() {
        let stdout = simulate(
            r#"
interfaces() { printf 'utun8: flags=8051<UP,POINTOPOINT>\n  inet 172.19.0.1\n'; }
lookup() { echo 192.0.2.1; }
delay() { /bin/sleep 0.05; }
store() {
  if [ "$1" = --dns ]; then echo 'nameserver[0] : 172.19.0.2'; return; fi
  while read -r line; do
    case "$line" in show*) echo '0 : 172.19.0.2';; *) echo "$line";; esac
  done
}"#,
        );
        assert!(stdout.contains("actual=$(exit 42) 'config'"));
        assert!(stdout.contains("d.add SupplementalMatchDomains * \"\""));
        assert!(stdout.contains("d.add ServerAddresses * 172.19.0.2"));
        assert_eq!(stdout.matches("/DNS temporary").count(), 1);
    }

    #[test]
    fn renews_lost_key_and_releases_unusable_dns_without_fighting_other_resolvers() {
        // Simulate, in turn, a missing key, interface down, wrong DNS response,
        // and another resolver with priority. Each lease ends only through EOF.
        // Count one-second sleeps, including the retry after a failed check.
        let stdout = simulate(
            r#"
round=0
tick=0
delay() {
  case "$1" in
    1) tick=$((tick+1));;
    3) round=$((round+1)); [ "$round" -lt 4 ] || exit 0;;
  esac
}
interfaces() {
  case "$round:$tick" in 1:10|1:11) return;; esac
  printf 'utun7: flags=8051<UP,POINTOPOINT>\n  inet 172.19.0.1\n'
}
lookup() {
  case "$round:$tick" in
    2:10|2:11) echo 192.0.2.99;;
    *) echo 192.0.2.1;;
  esac
}
store() {
  if [ "$1" = --dns ]; then echo 'nameserver[0] : 192.0.2.54'; return; fi
  while read -r line; do
    case "$line" in
      show*) [ "$round" != 0 ] && [ "$tick" -lt 30 ] && echo '0 : 172.19.0.2'; return;;
      *) echo "$line";;
    esac
  done
  echo released
}"#,
        );
        assert_eq!(stdout.matches("/DNS temporary").count(), 4, "{stdout}");
        assert_eq!(stdout.matches("released").count(), 4);
        assert_eq!(stdout.matches("notify State:").count(), 1);
        assert!(!stdout.contains("remove ") && !stdout.contains("set State:"));
    }

    #[test]
    fn only_safe_auto_route_uses_the_supplemental_resolver() {
        let mut doc = json!({"inbounds":[{"type":"tun","tag":"tun-in","address":[core_model::profile::TUN_IPV4],"auto_route":true}],
            "dns":{"servers":[{"type":"https","server":"1.1.1.1"},{"type":"fakeip"}]}});
        assert!(supports_default_dns(&doc));
        assert!(!managed(&doc));
        install_probe(&mut doc);
        assert!(managed(&doc));
        doc["inbounds"][0]["auto_route"] = json!(false);
        assert!(!supports_default_dns(&doc));
        doc["inbounds"][0]["auto_route"] = json!(true);
        for server in [
            json!({"type":"local"}),
            json!({"type":"udp","server":PEER}),
            json!({"type":"tcp","server":"127.0.0.1"}),
            json!({"type":"https","server":"unresolved.test"}),
        ] {
            doc["dns"]["servers"][0] = server;
            assert!(!supports_default_dns(&doc));
        }
        assert!(LAUNCH.contains(PEER));
        assert!(LAUNCH.contains(core_model::profile::TUN_IPV4.split('/').next().unwrap()));
        assert!(!LAUNCH.contains("networksetup"));
        assert!(LAUNCH.contains("add $key temporary"));
        // The shell health check and the staged rule must agree on name and answer.
        let rule = probe_rule();
        let answer = rule["answer"][0].as_str().unwrap();
        assert!(LAUNCH.contains(&format!("{}. A", rule["domain"].as_str().unwrap())));
        assert!(LAUNCH.contains(&format!("[ \"$answer\" = \"{}\" ]", answer.rsplit(' ').next().unwrap())));
    }
    #[test]
    fn scoped_or_secondary_resolvers_do_not_prove_default_takeover() {
        let wifi = "resolver #1\n  nameserver[0] : 223.5.5.5";
        let tun = "resolver #1\n  nameserver[0] : 172.19.0.2";
        assert_eq!(read_default(tun), Some(true));
        assert_eq!(
            read_default(&format!(
                "{wifi}\nDNS configuration (for scoped queries)\n{tun}"
            )),
            Some(false)
        );
        assert_eq!(
            read_default(&format!("{tun}\n  nameserver[1] : 223.5.5.5")),
            Some(false)
        );
        assert_eq!(read_default("No DNS configuration available"), None);
    }
}
