use super::*;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;

impl Access {
    pub(super) async fn listen_http(&self) -> Result<(String, tokio::task::JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|_| "listen_failed")?;
        let host = listener
            .local_addr()
            .map_err(|_| "listen_failed")?
            .to_string();
        let url = format!("http://{host}/v1/ai");
        let this = self.clone();
        let handle = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    Some(_)=connections.join_next(),if !connections.is_empty()=>{},
                    socket=listener.accept(),if connections.len()<12=>{
                        let Ok((socket,_))=socket else{tokio::time::sleep(Duration::from_millis(100)).await;continue};
                        let access=this.clone(); let host=host.clone();
                        connections.spawn(async move {
                            let svc=service_fn(move |req|async_reply(access.clone(),host.clone(),req));
                            let mut builder=http1::Builder::new();
                            let conn=builder.max_buf_size(16384).keep_alive(false).serve_connection(TokioIo::new(socket),svc);
                            let _=tokio::time::timeout(Duration::from_secs(15),conn).await;
                        });
                    }
                }
            }
        });
        Ok((url, handle))
    }
    async fn handle(&self, host: &str, req: Request<Incoming>) -> Result<Value> {
        let h = req.headers();
        let single =
            |name: &str, value: &str| h.get_all(name).iter().count() == 1 && h[name] == value;
        if !single("host", host)
            || h.contains_key("origin")
            || h.contains_key("sec-fetch-site") && !single("sec-fetch-site", "none")
            || req.uri().authority().is_some()
            || req.uri().query().is_some()
        {
            return Err("forbidden");
        }
        let post = match req.method().as_str() {
            "GET" => false,
            "POST" => true,
            _ => return Err("method"),
        };
        if post && !single("content-type", "application/json") {
            return Err("json_required");
        }
        let path = req.uri().path().to_owned();
        if !post && path == "/v1/ai" {
            self.0.state.lock().await.unauth_rate()?;
            return Ok(tools::discovery());
        }
        let auth = h
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("")
            .to_owned();
        let mut args = if post {
            let bytes = Limited::new(req.into_body(), 65536)
                .collect()
                .await
                .map_err(|_| "too_large")?
                .to_bytes();
            serde_json::from_slice::<Value>(&bytes).map_err(|_| "bad_request")?
        } else {
            json!({})
        };
        if !args.is_object() {
            return Err("bad_request");
        }
        let mut s = self.0.state.lock().await;
        s.prune();
        if s.prefs.disabled || s.http.is_none() {
            return Err("disabled");
        }
        if post && path == "/v1/pair" {
            s.unauth_rate()?;
            if s.pair_until.is_none_or(|t| t <= Instant::now()) {
                return Err("pairing_closed");
            }
            if s.pair.is_some() || s.grants.len() >= 8 {
                return Err("busy");
            }
            let code = format!("{:06}", rand::random_range(0..1000000));
            let credential = id();
            let reply = json!({"code":code,"request_token":credential,"expires_in":120});
            s.pair = Some(Pair {
                id: id(),
                code,
                credential,
                approved: None,
                until: Instant::now() + Duration::from_secs(120),
            });
            drop(s);
            self.notify();
            return Ok(reply);
        }
        if post && path == "/v1/session" {
            s.unauth_rate()?;
            let p = s
                .pair
                .as_ref()
                .filter(|p| p.credential == auth)
                .ok_or("unauthorized")?;
            let mut grant = p.approved.clone().ok_or("pending")?;
            grant.until = Some(Instant::now() + Duration::from_secs(900));
            let token = id();
            let handle = grant.owner[..6].to_string();
            s.grants.insert(token.clone(), grant);
            s.pair = None;
            s.pair_until = None;
            drop(s);
            self.notify();
            return Ok(json!({"access_token":token,"expires_in":900,"client":handle}));
        }
        let g = match s.grants.get(&auth) {
            Some(grant) => {
                let grant = grant.clone();
                s.rate()?;
                grant
            }
            None => {
                s.unauth_rate()?;
                return Err("unauthorized");
            }
        };
        drop(s);
        let tool = match (post, path.as_str()) {
            (false, "/v1/capabilities") => "get_capabilities",
            (false, "/v1/context") | (true, "/v1/context") => "get_context",
            (true, "/v1/inspect") => "inspect_path",
            (true, "/v1/checks") => "run_check",
            (true, "/v1/proposals") => "propose_change",
            (true, p)
                if let Some(job_id) = p
                    .strip_prefix("/v1/proposals/")
                    .and_then(|s| s.strip_suffix("/review")) =>
            {
                args["job_id"] = json!(job_id);
                "request_review"
            }
            (false, p) if let Some(job_id) = p.strip_prefix("/v1/jobs/") => {
                args["job_id"] = json!(job_id);
                "get_result"
            }
            _ => return Err("not_found"),
        };
        self.call(&g, tool, args).await
    }
}
async fn async_reply(
    access: Access,
    host: String,
    req: Request<Incoming>,
) -> std::result::Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let (status, value) = match access.handle(&host, req).await {
        Ok(v) => (200, v),
        Err(code) => (
            match code {
                "unauthorized" => 401,
                "forbidden" | "disabled" | "pairing_closed" | "permission_denied" => 403,
                "method" => 405,
                "too_large" => 413,
                "json_required" => 415,
                "not_found" => 404,
                "rate_limited" | "busy" => 429,
                "pending" => 202,
                "stale" | "request_conflict" => 409,
                _ => 400,
            },
            json!({"error":code}),
        ),
    };
    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .header("content-security-policy", "default-src 'none'")
        .body(Full::new(Bytes::from(
            serde_json::to_vec_pretty(&value).unwrap(),
        )))
        .unwrap())
}
