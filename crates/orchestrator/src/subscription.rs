use core_model::{FailureStage, RouteError, RouteResult, SubscriptionUserInfo};

#[derive(Debug)]
pub struct FetchedSubscription {
    pub body: String,
    pub userinfo: Option<SubscriptionUserInfo>,
}

const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;

/// Fetches a remote subscription URL with Clash/sing-box compatible headers and parses
/// `Subscription-Userinfo`. Enforces `http`/`https` scheme and a 16 MiB body cap.
pub async fn fetch_subscription(url: &str, use_proxy_addr: Option<&str>) -> RouteResult<FetchedSubscription> {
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
            format!("Unsupported URL scheme '{}'; only http/https allowed", parsed.scheme()),
        ));
    }

    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("clash-verge/v2.0.0");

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
    let body = String::from_utf8_lossy(&bytes).into_owned();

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
    if let Ok(parsed) = url::Url::parse(url)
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
