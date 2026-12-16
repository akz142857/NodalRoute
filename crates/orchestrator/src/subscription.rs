use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use core_model::{FailureStage, RouteError, RouteResult, SubscriptionUserInfo};
use serde::{Deserialize, Serialize};
use singbox_compiler::ir::redact_url_for_warning;
use singbox_compiler::shadowrocket::{
    ShadowrocketRemoteRuleSet, cached_rule_set_filename, convert_text_rule_set_to_singbox_source,
};

pub const CLASH_USER_AGENT: &str = "clash-verge/v2.0.0";
pub const SHADOWROCKET_USER_AGENT: &str = "Shadowrocket/2428 CFNetwork/1498.700.2 Darwin/23.6.0";

#[derive(Debug)]
pub struct FetchedSubscription {
    pub body: String,
    pub userinfo: Option<SubscriptionUserInfo>,
    pub used_user_agent: &'static str,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleSetSyncReport {
    pub total: usize,
    pub synced: usize,
    pub cached: usize,
    pub failed: usize,
    pub failed_sources: Vec<String>,
}

const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_RULE_SET_BYTES: usize = 4 * 1024 * 1024;
const MAX_RULE_SET_COUNT: usize = 128;
const MAX_RULE_SET_SYNC_BUDGET: Duration = Duration::from_secs(60);
const RULE_SET_CONCURRENCY: usize = 6;

/// Private cache directory under the vault root storing converted local Shadowrocket rule-sets.
pub fn rule_sets_dir(paths: &crate::vault::VaultPaths) -> std::path::PathBuf {
    paths.root.join("rule-sets")
}

/// Normalizes a subscription URL, unwrapping Shadowrocket `sub://` and `shadowrocket://add/sub://`
/// wrappers into a validated `http://` or `https://` URL plus an optional remark label.
pub fn normalize_subscription_url(raw: &str) -> RouteResult<(String, Option<String>)> {
    singbox_compiler::uri_parser::decode_subscription_url(raw)
}

pub fn prefers_shadowrocket_ua(original_raw: &str, normalized_url: &str) -> bool {
    let trimmed = original_raw.trim().to_ascii_lowercase();
    if trimmed.starts_with("sub://") || trimmed.starts_with("shadowrocket://add/") {
        return true;
    }
    let lower = normalized_url.to_ascii_lowercase();
    let path = lower.split(['?', '#']).next().unwrap_or_default();
    if path.ends_with(".conf") || path.ends_with(".list") {
        return true;
    }
    lower.contains("target=shadowrocket")
        || lower.contains("flag=shadowrocket")
        || lower.contains("client=shadowrocket")
}

pub fn alternate_user_agent(ua: &str) -> &'static str {
    if ua == SHADOWROCKET_USER_AGENT {
        CLASH_USER_AGENT
    } else {
        SHADOWROCKET_USER_AGENT
    }
}

/// Fetches a remote subscription URL with Clash/Shadowrocket compatible headers and parses
/// `Subscription-Userinfo`. Enforces `http`/`https`/`sub://` scheme, strict proxy discipline,
/// and a 16 MiB streaming body cap.
pub async fn fetch_subscription(
    url: &str,
    use_proxy_addr: Option<&str>,
) -> RouteResult<FetchedSubscription> {
    fetch_subscription_preferring_shadowrocket(url, use_proxy_addr, false).await
}

pub async fn fetch_subscription_preferring_shadowrocket(
    url: &str,
    use_proxy_addr: Option<&str>,
    prefer_shadowrocket: bool,
) -> RouteResult<FetchedSubscription> {
    let (normalized, _) = normalize_subscription_url(url)?;
    let primary_ua = if prefer_shadowrocket || prefers_shadowrocket_ua(url, &normalized) {
        SHADOWROCKET_USER_AGENT
    } else {
        CLASH_USER_AGENT
    };

    match fetch_subscription_with_ua(&normalized, use_proxy_addr, primary_ua).await {
        Ok(fetched) => Ok(fetched),
        Err(first_err) if is_retryable_ua_status(&first_err) => {
            let fallback_ua = alternate_user_agent(primary_ua);
            fetch_subscription_with_ua(&normalized, use_proxy_addr, fallback_ua)
                .await
                .or(Err(first_err))
        }
        Err(err) => Err(err),
    }
}

pub async fn fetch_subscription_with_ua(
    url: &str,
    use_proxy_addr: Option<&str>,
    user_agent: &'static str,
) -> RouteResult<FetchedSubscription> {
    let (normalized, _) = normalize_subscription_url(url)?;
    let parsed = url::Url::parse(&normalized).map_err(|e| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            "Invalid subscription URL format",
        )
        .with_detail(e.to_string())
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            format!(
                "Unsupported URL scheme '{}'; only http/https allowed",
                parsed.scheme()
            ),
        ));
    }

    let client = build_http_client(use_proxy_addr, user_agent, 20)?;

    let mut resp = client.get(parsed).send().await.map_err(|e| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            "Failed downloading subscription URL",
        )
        .with_detail(e.without_url().to_string())
    })?;

    if !resp.status().is_success() {
        return Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            format!("Subscription server returned HTTP {}", resp.status()),
        ));
    }

    if let Some(len) = resp.content_length()
        && len > MAX_SUBSCRIPTION_BYTES as u64
    {
        return Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            format!("Subscription payload exceeds 16 MiB safety limit ({len} bytes)"),
        ));
    }

    let userinfo = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_subscription_userinfo);

    let body = read_bounded_utf8(&mut resp, "Subscription", MAX_SUBSCRIPTION_BYTES).await?;
    Ok(FetchedSubscription {
        body,
        userinfo,
        used_user_agent: user_agent,
    })
}

/// Explicitly syncs remote Shadowrocket text rule-sets (`.list` / `DOMAIN-SET`) into local
/// `sing-box` `version: 3` source JSON files under `rule_sets_dir`.
///
/// Enforces HTTPS-only public-target SSRF validation (initial URL, every redirect hop, final URL,
/// and public-only DNS resolution when direct — I45/I51), bounded count/size/total timeout
/// budgets, and explicit proxy discipline without silent direct fallback.
pub async fn sync_shadowrocket_rule_sets(
    rule_sets_dir: &Path,
    items: &[ShadowrocketRemoteRuleSet],
    use_proxy_addr: Option<&str>,
    force_refresh: bool,
) -> RouteResult<RuleSetSyncReport> {
    let mut report = RuleSetSyncReport {
        total: items.len(),
        ..Default::default()
    };
    if items.is_empty() {
        return Ok(report);
    }

    let proxy_port = parse_local_proxy_port(use_proxy_addr)?;
    let redirect = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        match validate_rule_set_url(attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(msg) => attempt.error(msg),
        }
    });
    let client = net_probe::build_public_http_client(proxy_port, 15, redirect)?;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(RULE_SET_CONCURRENCY));
    let mut join_set = tokio::task::JoinSet::new();

    for (idx, item) in items.iter().enumerate() {
        if idx >= MAX_RULE_SET_COUNT {
            report.failed += 1;
            if idx == MAX_RULE_SET_COUNT {
                report.failed_sources.push(format!(
                    "skipped {} extra rule-sets (max {} per sync)",
                    items.len() - MAX_RULE_SET_COUNT,
                    MAX_RULE_SET_COUNT
                ));
            }
            continue;
        }
        let redacted = redact_url_for_warning(&item.url);
        let parsed = match url::Url::parse(&item.url) {
            Ok(u) => match validate_rule_set_url(&u) {
                Ok(()) => u,
                Err(msg) => {
                    report.failed += 1;
                    report.failed_sources.push(format!("{redacted}: {msg}"));
                    continue;
                }
            },
            Err(_) => {
                report.failed += 1;
                report
                    .failed_sources
                    .push(format!("{redacted}: invalid URL"));
                continue;
            }
        };
        let dest = rule_sets_dir.join(cached_rule_set_filename(&item.url));
        if !force_refresh && dest.is_file() {
            report.cached += 1;
            continue;
        }
        let permit_sem = Arc::clone(&semaphore);
        let client_clone = client.clone();
        join_set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return Err(format!("{redacted}: sync interrupted"));
            };
            fetch_and_store_rule_set(&client_clone, parsed, &redacted, &dest).await
        });
    }

    let drain = async {
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(())) => report.synced += 1,
                Ok(Err(reason)) => {
                    report.failed += 1;
                    report.failed_sources.push(reason);
                }
                Err(join_err) => {
                    report.failed += 1;
                    report
                        .failed_sources
                        .push(format!("task failed: {join_err}"));
                }
            }
        }
    };
    if tokio::time::timeout(MAX_RULE_SET_SYNC_BUDGET, drain)
        .await
        .is_err()
    {
        let timed_out = join_set.len();
        join_set.abort_all();
        if timed_out > 0 {
            report.failed += timed_out;
            report.failed_sources.push(format!(
                "{timed_out} rule-sets timed out after {}s sync budget",
                MAX_RULE_SET_SYNC_BUDGET.as_secs()
            ));
        }
    }

    report.failed_sources.sort();
    Ok(report)
}

/// Returns whether a filename matches our deterministic local Shadowrocket rule-set cache
/// naming convention (`sr-<64 lowercase hex>.json`).
pub fn is_managed_shadowrocket_rule_set_filename(name: &str) -> bool {
    let Some(middle) = name.strip_prefix("sr-").and_then(|s| s.strip_suffix(".json")) else {
        return false;
    };
    middle.len() == 64
        && middle
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Removes unreferenced `sr-<64hex>.json` rule-set cache files under `rule_sets_dir`.
///
/// - Rejects symlinks and subdirectories (`symlink_metadata` check only).
/// - Keeps every filename in `referenced_filenames`.
/// - When `candidates` is `Some(set)`, only considers files in `set` (immune to concurrent imports).
/// - When `min_age` is `Some(age)`, skips files modified more recently than `age`.
pub fn prune_orphaned_rule_sets(
    rule_sets_dir: &Path,
    referenced_filenames: &HashSet<String>,
    candidates: Option<&HashSet<String>>,
    min_age: Option<Duration>,
) -> usize {
    let Ok(dir_meta) = std::fs::symlink_metadata(rule_sets_dir) else {
        return 0;
    };
    if crate::vault::unsafe_link(&dir_meta) || !dir_meta.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(rule_sets_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_managed_shadowrocket_rule_set_filename(&name) {
            continue;
        }
        if referenced_filenames.contains(&name) {
            continue;
        }
        if let Some(only) = candidates
            && !only.contains(&name)
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if crate::vault::unsafe_link(&meta) || !meta.is_file() {
            continue;
        }
        if let Some(required_age) = min_age {
            let age = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .unwrap_or_default();
            if age < required_age {
                continue;
            }
        }
        if std::fs::remove_file(path).is_ok() {
            removed += 1;
        }
    }

    removed
}

fn parse_local_proxy_port(use_proxy_addr: Option<&str>) -> RouteResult<Option<u16>> {
    let Some(addr_str) = use_proxy_addr else {
        return Ok(None);
    };
    let addr: std::net::SocketAddr = addr_str.parse().map_err(|_| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            "Invalid local proxy address for rule-set sync",
        )
    })?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            "Rule-set sync proxy must be a loopback address",
        ));
    }
    Ok(Some(addr.port()))
}

fn validate_rule_set_url(parsed: &url::Url) -> Result<(), &'static str> {
    crate::eval_engine::validate_remote_policy_url(parsed).map_err(|_| {
        if parsed.scheme() != "https" {
            "rule-set URL must use https://"
        } else if !parsed.username().is_empty() || parsed.password().is_some() {
            "rule-set URL must not contain credentials"
        } else {
            "rule-set URL must point to a public host"
        }
    })
}

async fn fetch_and_store_rule_set(
    client: &reqwest::Client,
    parsed: url::Url,
    redacted: &str,
    dest: &Path,
) -> Result<(), String> {
    let mut resp = client
        .get(parsed)
        .send()
        .await
        .map_err(|e| format!("{redacted}: {}", e.without_url()))?;
    validate_rule_set_url(resp.url()).map_err(|msg| format!("{redacted}: {msg}"))?;
    if !resp.status().is_success() {
        return Err(format!("{redacted}: HTTP {}", resp.status()));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_RULE_SET_BYTES as u64
    {
        return Err(format!("{redacted}: exceeds 4 MiB limit"));
    }

    let body = read_bounded_utf8(&mut resp, "Rule-set", MAX_RULE_SET_BYTES)
        .await
        .map_err(|e| format!("{redacted}: {}", e.message))?;

    let Some((source_json, _count)) = convert_text_rule_set_to_singbox_source(&body) else {
        return Err(format!("{redacted}: no convertible sing-box rules found"));
    };

    let bytes = serde_json::to_vec(&source_json)
        .map_err(|e| format!("{redacted}: failed serializing rule-set JSON ({e})"))?;
    crate::vault::write_bytes_atomic(dest, &bytes)
        .map_err(|e| format!("{redacted}: failed writing local cache ({})", e.message))?;
    Ok(())
}

fn build_http_client(
    use_proxy_addr: Option<&str>,
    user_agent: &str,
    timeout_secs: u64,
) -> RouteResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .user_agent(user_agent);

    if let Some(proxy_addr) = use_proxy_addr {
        let proxy = reqwest::Proxy::all(format!("http://{proxy_addr}")).map_err(|e| {
            RouteError::new(
                FailureStage::SubscriptionFetch,
                "Invalid local proxy URL for subscription fetch",
            )
            .with_detail(e.to_string())
        })?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    builder.build().map_err(|e| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            "Failed initializing HTTP client",
        )
        .with_detail(e.to_string())
    })
}

async fn read_bounded_utf8(
    resp: &mut reqwest::Response,
    label: &str,
    max_bytes: usize,
) -> RouteResult<String> {
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            format!("Failed reading {label} response body"),
        )
        .with_detail(e.without_url().to_string())
    })? {
        if chunk.len() > max_bytes - bytes.len() {
            return Err(RouteError::new(
                FailureStage::SubscriptionFetch,
                format!(
                    "{label} payload exceeds {} MiB safety limit",
                    max_bytes / (1024 * 1024)
                ),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn is_retryable_ua_status(err: &RouteError) -> bool {
    let msg = err.message.as_str();
    msg.contains("HTTP 400")
        || msg.contains("HTTP 403")
        || msg.contains("HTTP 404")
        || msg.contains("HTTP 406")
        || msg.contains("HTTP 415")
        || msg.contains("HTTP 422")
}

pub fn parse_subscription_userinfo(header: &str) -> Option<SubscriptionUserInfo> {
    let mut info = SubscriptionUserInfo::default();
    let mut found = false;
    for part in header.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let key = k.trim().to_lowercase();
        let val = v.trim();
        match key.as_str() {
            "upload" => {
                info.upload_bytes = val.parse().unwrap_or(0);
                found = true;
            }
            "download" => {
                info.download_bytes = val.parse().unwrap_or(0);
                found = true;
            }
            "total" => {
                info.total_bytes = val.parse().unwrap_or(0);
                found = true;
            }
            "expire" => {
                info.expire_timestamp = val.parse().ok();
                found = true;
            }
            _ => {}
        }
    }
    if found { Some(info) } else { None }
}

pub fn mask_url(url: &str) -> String {
    let candidate = normalize_subscription_url(url)
        .map(|(u, _)| u)
        .unwrap_or_else(|_| url.to_string());
    if let Ok(parsed) = url::Url::parse(&candidate)
        && matches!(parsed.scheme(), "http" | "https")
        && parsed.has_host()
    {
        return format!("{}/***", parsed.origin().ascii_serialization());
    }
    "***".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn display_contains_only_origin_even_for_single_path_or_userinfo() {
        for url in [
            "https://example.org:9443/key",
            "https://user:pass@example.org:9443/secret/nested?key=value#frag",
        ] {
            assert_eq!(mask_url(url), "https://example.org:9443/***");
        }
        // Base64URL("https://user:pass@sr.example.org/token/secret?flag=1")
        let sub_b64 = "aHR0cHM6Ly91c2VyOnBhc3NAc3IuZXhhbXBsZS5vcmcvdG9rZW4vc2VjcmV0P2ZsYWc9MQ";
        assert_eq!(
            mask_url(&format!("sub://{sub_b64}#MySub")),
            "https://sr.example.org/***"
        );
        assert_eq!(
            mask_url(&format!("shadowrocket://add/sub://{sub_b64}#MySub")),
            "https://sr.example.org/***"
        );
        assert_eq!(mask_url("bad"), "***");
    }

    #[tokio::test]
    async fn rejects_oversized_chunked_subscription_before_response_ends() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            let chunk = [b'a'; 64 * 1024];
            for _ in 0..=MAX_SUBSCRIPTION_BYTES / chunk.len() {
                if stream.write_all(b"10000\r\n").await.is_err()
                    || stream.write_all(&chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
            }
            // A server that has already exceeded the limit keeps the response open.
            std::future::pending::<()>().await;
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            fetch_subscription(&format!("http://{address}"), None),
        )
        .await;
        server.abort();
        let err = result
            .expect("client must stop reading before EOF")
            .unwrap_err();
        assert!(err.message.contains("16 MiB"));
    }

    #[tokio::test]
    async fn retries_with_shadowrocket_ua_when_server_rejects_clash_ua() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    req.push(stream.read_u8().await.unwrap());
                }
                let text = String::from_utf8_lossy(&req);
                if text.contains("Shadowrocket/") {
                    let body = "[General]\ndns-server = 223.5.5.5\n[Rule]\nFINAL,DIRECT\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            }
        });

        let fetched = fetch_subscription(&format!("http://{address}/sub"), None)
            .await
            .unwrap();
        server.abort();
        assert_eq!(fetched.used_user_agent, SHADOWROCKET_USER_AGENT);
        assert!(fetched.body.contains("[General]"));
    }

    #[tokio::test]
    async fn rule_set_sync_rejects_ssrf_caps_count_and_never_falls_back_from_dead_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let dead_proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_proxy_addr = dead_proxy.local_addr().unwrap();
        drop(dead_proxy);

        // 1. Dead local proxy must fail cleanly and redact path/query secrets
        let items = vec![ShadowrocketRemoteRuleSet {
            url: "https://example.invalid/secret-token/rules.list?k=v".to_string(),
            is_domain_set: false,
        }];
        let report = sync_shadowrocket_rule_sets(
            dir.path(),
            &items,
            Some(&dead_proxy_addr.to_string()),
            true,
        )
        .await
        .unwrap();
        assert_eq!(report.total, 1);
        assert_eq!(report.synced, 0);
        assert_eq!(report.failed, 1);
        assert!(!report.failed_sources[0].contains("secret-token"));
        assert!(!report.failed_sources[0].contains("k=v"));

        // 2. Non-HTTPS, loopback, metadata IP, and credential URLs must be rejected before I/O
        let blocked: Vec<ShadowrocketRemoteRuleSet> = [
            "http://example.com/a.list",
            "https://127.0.0.1/a.list",
            "https://169.254.169.254/latest/meta-data",
            "https://user:pass@example.com/a.list",
        ]
        .into_iter()
        .map(|u| ShadowrocketRemoteRuleSet {
            url: u.to_string(),
            is_domain_set: false,
        })
        .collect();
        let blocked_report = sync_shadowrocket_rule_sets(dir.path(), &blocked, None, true)
            .await
            .unwrap();
        assert_eq!(blocked_report.synced, 0);
        assert_eq!(blocked_report.failed, 4);
        assert!(
            blocked_report
                .failed_sources
                .iter()
                .all(|s| !s.contains("user:pass") && !s.contains("策略包"))
        );

        // 3. Excess rule-sets above MAX_RULE_SET_COUNT are bounded cleanly
        let capped: Vec<ShadowrocketRemoteRuleSet> = (0..(MAX_RULE_SET_COUNT + 3))
            .map(|i| ShadowrocketRemoteRuleSet {
                url: format!("http://127.0.0.1/{i}.list"),
                is_domain_set: false,
            })
            .collect();
        let capped_report = sync_shadowrocket_rule_sets(dir.path(), &capped, None, true)
            .await
            .unwrap();
        assert_eq!(capped_report.total, MAX_RULE_SET_COUNT + 3);
        assert_eq!(capped_report.failed, MAX_RULE_SET_COUNT + 3);
        assert!(
            capped_report
                .failed_sources
                .iter()
                .any(|s| s.contains("skipped 3 extra rule-sets"))
        );
    }

    #[test]
    fn prune_orphaned_rule_sets_respects_references_candidates_age_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let keep_name = format!("sr-{}.json", "a".repeat(64));
        let drop_name = format!("sr-{}.json", "b".repeat(64));
        let fresh_name = format!("sr-{}.json", "c".repeat(64));
        let link_name = format!("sr-{}.json", "d".repeat(64));
        let other_name = "custom-user.json";

        let keep_path = dir.path().join(&keep_name);
        let drop_path = dir.path().join(&drop_name);
        let fresh_path = dir.path().join(fresh_name);
        #[cfg(unix)]
        let link_path = dir.path().join(&link_name);
        let other_path = dir.path().join(other_name);

        std::fs::write(&keep_path, "{}").unwrap();
        std::fs::write(&drop_path, "{}").unwrap();
        std::fs::write(&fresh_path, "{}").unwrap();
        std::fs::write(&other_path, "{}").unwrap();
        #[cfg(unix)]
        let outside = dir.path().join("outside.txt");
        #[cfg(unix)]
        {
            std::fs::write(&outside, "keep").unwrap();
            std::os::unix::fs::symlink(&outside, &link_path).unwrap();
        }

        let referenced = HashSet::from([keep_name.clone()]);
        let candidates = HashSet::from([drop_name, keep_name, link_name]);

        // Targeted immediate GC removes only unreferenced candidate regular files
        let removed = prune_orphaned_rule_sets(dir.path(), &referenced, Some(&candidates), None);
        assert_eq!(removed, 1);
        assert!(keep_path.is_file());
        assert!(!drop_path.exists());
        assert!(fresh_path.is_file());
        assert!(other_path.is_file());
        #[cfg(unix)]
        {
            assert!(link_path.symlink_metadata().unwrap().is_symlink());
            assert!(outside.is_file());
        }

        // Periodic GC with 60s grace window preserves freshly written files
        let removed_grace =
            prune_orphaned_rule_sets(dir.path(), &referenced, None, Some(Duration::from_secs(60)));
        assert_eq!(removed_grace, 0);
        assert!(fresh_path.is_file());

        // Full GC with zero grace removes unreferenced regular file while leaving symlinks & non-sr files
        let removed_all = prune_orphaned_rule_sets(dir.path(), &referenced, None, None);
        assert_eq!(removed_all, 1);
        assert!(!fresh_path.exists());
        assert!(keep_path.is_file());
        assert!(other_path.is_file());
    }
}
