use core_model::{FailureStage, RouteError, RouteResult, SubscriptionUserInfo};
use singbox_compiler::source::{is_wrapped, unwrap_subscription};

#[derive(Debug)]
pub struct FetchedSubscription {
    pub body: String,
    pub userinfo: Option<SubscriptionUserInfo>,
}

#[cfg(test)]
tokio::task_local! {pub(super) static FIXTURE: (reqwest::Certificate,std::net::SocketAddr);}
const STANDARD_AGENT: &str = "clash-verge/v2.0.0";
const WRAPPED_AGENT: &str = "Shadowrocket/2070";
const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;

#[cfg(test)]
fn fixture_client(normal: reqwest::Client, agent: &str) -> reqwest::Client {
    FIXTURE
        .try_with(|(cert, addr)| {
            reqwest::Client::builder()
                .user_agent(agent)
                .no_proxy()
                .add_root_certificate(cert.clone())
                .resolve("profile.example.org", *addr)
                .timeout(std::time::Duration::from_millis(800))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap()
        })
        .unwrap_or(normal)
}

/// Fetches a remote subscription URL with Clash/sing-box compatible headers and parses
/// `Subscription-Userinfo`. Enforces `http`/`https` scheme and a 16 MiB body cap.
pub async fn fetch_subscription(
    url: &str,
    use_proxy_addr: Option<&str>,
) -> RouteResult<FetchedSubscription> {
    let parsed = url::Url::parse(url).map_err(|e| {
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

    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent(STANDARD_AGENT);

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

    let client = builder.build().map_err(|e| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            "Failed initializing subscription HTTP client",
        )
        .with_detail(e.to_string())
    })?;

    #[cfg(test)]
    let client = fixture_client(client, STANDARD_AGENT);
    request(&client, parsed, false).await
}

fn invalid(reason: impl Into<String>) -> RouteError {
    RouteError::new(FailureStage::SubscriptionFetch, reason)
}

impl super::Orchestrator {
    /// Only the native clipboard writer receives the private value. Never forward
    /// clipboard helper output, private storage details or the URL over IPC.
    pub async fn copy_subscription_url(
        &self,
        id: String,
        write: impl FnOnce(&str) -> Result<(), String> + Send + 'static,
    ) -> RouteResult<()> {
        let data = self.data.clone();
        let unavailable = || {
            RouteError::new(
                FailureStage::KeychainIo,
                "无法读取订阅链接，请检查凭据访问权限或重新填写链接。",
            )
        };
        tokio::task::spawn_blocking(move || {
            let url = {
                let g = data.blocking_read();
                if !g.profile(&id)?.has_remote_url {
                    return Err(invalid("此配置没有远程订阅。"));
                }
                sync_backup::load_secret(&g.paths.root, &format!("sub-url-{id}"))
                    .ok()
                    .flatten()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(unavailable)?
            };
            write(&url).map_err(|_| {
                RouteError::new(
                    FailureStage::StorageIo,
                    "无法写入剪贴板，请检查权限后重新复制。",
                )
            })
        })
        .await
        .map_err(|_| unavailable())?
    }
}

pub(super) fn normalize(input: &str) -> RouteResult<String> {
    if input.len() > 65536 || input.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid("Invalid subscription link"));
    }
    if is_wrapped(input) {
        let (canonical, url) = unwrap_subscription(input)?;
        crate::eval_engine::validate_remote_policy_url(&url)
            .map_err(|_| invalid("sub:// requires a public HTTPS origin"))?;
        Ok(canonical)
    } else {
        let u = url::Url::parse(input).map_err(|_| invalid("Invalid subscription URL"))?;
        if !matches!(u.scheme(), "http" | "https") || !u.has_host() {
            return Err(invalid("Expected HTTP or HTTPS subscription"));
        }
        Ok(input.into())
    }
}

pub(super) async fn fetch_profile(
    source: &str,
    proxy: Option<&str>,
) -> RouteResult<FetchedSubscription> {
    if !is_wrapped(source) {
        return fetch_subscription(source, proxy).await;
    }
    let (_, url) = unwrap_subscription(source)?;
    crate::eval_engine::validate_remote_policy_url(&url)
        .map_err(|_| invalid("Invalid public HTTPS origin"))?;
    let port = proxy
        .map(|s| {
            s.parse::<std::net::SocketAddr>()
                .map(|a| a.port())
                .map_err(|_| invalid("Invalid local proxy"))
        })
        .transpose()?;
    let client = net_probe::build_public_http_client_with_ua(
        port,
        20,
        reqwest::redirect::Policy::none(),
        WRAPPED_AGENT,
    )?;
    #[cfg(test)]
    let client = fixture_client(client, WRAPPED_AGENT);
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        request(&client, url, true),
    )
    .await
    .map_err(|_| invalid("Subscription request timed out"))?
}

async fn request(
    client: &reqwest::Client,
    mut parsed: url::Url,
    wrapped: bool,
) -> RouteResult<FetchedSubscription> {
    let mut hops = 0;
    let mut resp = loop {
        let req = client.get(parsed.clone());

        let resp = req.send().await.map_err(|e| {
            RouteError::new(
                FailureStage::SubscriptionFetch,
                "Failed downloading subscription URL",
            )
            .with_detail(e.without_url().to_string())
        })?;

        if !wrapped || !resp.status().is_redirection() {
            break resp;
        }
        if hops >= 5 {
            return Err(invalid("Too many subscription redirects"));
        }
        let next = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parsed.join(s).ok())
            .ok_or_else(|| invalid("Invalid subscription redirect"))?;
        if next.origin() != parsed.origin() {
            return Err(invalid(format!(
                "Cross-origin redirect blocked ({})",
                next.host_str().unwrap_or("unknown")
            )));
        }
        crate::eval_engine::validate_remote_policy_url(&next)
            .map_err(|_| invalid("Unsafe subscription redirect"))?;
        parsed = next;
        hops += 1;
    };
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

    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            "Failed reading subscription response body",
        )
        .with_detail(e.without_url().to_string())
    })? {
        if chunk.len() > MAX_SUBSCRIPTION_BYTES - bytes.len() {
            return Err(RouteError::new(
                FailureStage::SubscriptionFetch,
                "Subscription payload exceeds 16 MiB safety limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    let body = String::from_utf8(bytes).map_err(|_| invalid("Invalid text encoding"))?;

    Ok(FetchedSubscription { body, userinfo })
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
    if is_wrapped(url) {
        return unwrap_subscription(url).map_or_else(
            |_| "***".into(),
            |(_, url)| format!("{}/***", url.origin().ascii_serialization()),
        );
    }
    if let Ok(parsed) = url::Url::parse(url)
        && matches!(parsed.scheme(), "http" | "https")
        && parsed.has_host()
    {
        return format!("{}/***", parsed.origin().ascii_serialization());
    }
    "***".to_string()
}

/// Safe human-readable host label for default profile names (never contains tokens or paths).
pub(super) fn host_label(url: &str) -> Option<String> {
    if is_wrapped(url) {
        return unwrap_subscription(url)
            .ok()
            .and_then(|(_, u)| u.host_str().map(str::to_owned));
    }
    url::Url::parse(url)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .and_then(|u| u.host_str().map(str::to_owned))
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
}
