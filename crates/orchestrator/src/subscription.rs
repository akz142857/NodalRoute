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

    let resp = client.get(url).send().await.map_err(|e| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            "Failed downloading subscription URL",
        )
        .with_detail(e.to_string())
    })?;

    if !resp.status().is_success() {
        return Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            format!("Subscription server returned HTTP {}", resp.status()),
        ));
    }

    if let Some(len) = resp.content_length()
        && len as usize > MAX_SUBSCRIPTION_BYTES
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

    let bytes = resp.bytes().await.map_err(|e| {
        RouteError::new(
            FailureStage::SubscriptionFetch,
            "Failed reading subscription response body",
        )
        .with_detail(e.to_string())
    })?;
    if bytes.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(RouteError::new(
            FailureStage::SubscriptionFetch,
            format!("Subscription payload exceeds 16 MiB safety limit ({} bytes)", bytes.len()),
        ));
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
    if let Ok(mut parsed) = url::Url::parse(url) {
        if parsed.query().is_some() {
            parsed.set_query(Some("***"));
        }
        let path = parsed.path().to_string();
        if let Some((prefix, _)) = path.rsplit_once('/')
            && !prefix.is_empty() {
                parsed.set_path(&format!("{prefix}/***"));
            }
        return parsed.to_string();
    }
    "***".to_string()
}
