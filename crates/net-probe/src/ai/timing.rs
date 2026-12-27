//! Only durations and comparison results leave the probe.
//! A proxy tunnel and TLS are opaque to reqwest's public connector API.
use core_model::probe::EndpointTiming;
use hyper_util::client::legacy::connect::HttpInfo;
use std::net::SocketAddr;

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tower_service::Service;

/// Keep the local/peer tuple in this probe only. Never serialize or log it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Connection(SocketAddr, SocketAddr);
pub(super) fn connection(response: &reqwest::Response) -> Option<Connection> {
    response
        .extensions()
        .get::<HttpInfo>()
        .map(|info| Connection(info.local_addr(), info.remote_addr()))
}

#[derive(Default)]
struct Stages {
    first_tunnel: Option<Duration>,
    connect: AtomicU64,
    dns: AtomicU64,
    connections: AtomicU64,
    resolutions: AtomicU64,
    first_redirect: std::sync::OnceLock<u16>,
}

tokio::task_local! { static STAGES: Arc<Stages>; }

pub(super) fn followed(status: reqwest::StatusCode) {
    let _ = STAGES.try_with(|s| {
        let _ = s.first_redirect.set(status.as_u16());
    });
}

pub(crate) fn resolved(start: Instant) {
    let _ = STAGES.try_with(|s| {
        s.resolutions.fetch_add(1, Ordering::Relaxed);
        s.dns
            .fetch_add(start.elapsed().as_micros() as u64, Ordering::Relaxed);
    });
}

#[derive(Clone, Default)]
pub(super) struct Measure {
    pub(super) proxied: bool,
}
#[derive(Clone)]
pub(super) struct Connector<S> {
    inner: S,
    proxied: bool,
}
impl<S> tower_layer::Layer<S> for Measure {
    type Service = Connector<S>;
    fn layer(&self, inner: S) -> Self::Service {
        Connector {
            inner,
            proxied: self.proxied,
        }
    }
}

impl<T, S: Service<T>> Service<T> for Connector<S>
where
    S::Future: Send + 'static,
    S::Error: From<std::io::Error>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }
    fn call(&mut self, req: T) -> Self::Future {
        let start = Instant::now();
        let inner = self.inner.call(req);
        let Ok(stats) = STAGES.try_with(Arc::clone) else {
            return Box::pin(inner);
        };
        let first = stats.connections.fetch_add(1, Ordering::Relaxed) == 0;
        // A pooled first hop can redirect without calling this connector.
        // Never apply the early deadline to the redirect target.
        let budget = stats
            .first_tunnel
            .filter(|_| self.proxied && first && stats.first_redirect.get().is_none());
        Box::pin(async move {
            let result = if let Some(limit) = budget {
                tokio::time::timeout(limit, inner)
                    .await
                    .unwrap_or_else(|_| {
                        Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
                    })
            } else {
                inner.await
            };
            stats
                .connect
                .fetch_add(start.elapsed().as_micros() as u64, Ordering::Relaxed);
            result
        })
    }
}

pub(super) enum SendFailure {
    Initial(reqwest::Error),
    Redirect,
}

pub(super) async fn send(
    req: reqwest::RequestBuilder,
    attempt: usize,
    queued: Instant,
    first_tunnel: Option<Duration>,
) -> Result<(reqwest::Response, EndpointTiming), SendFailure> {
    let stats = Arc::new(Stages {
        first_tunnel,
        ..Stages::default()
    });
    let start = Instant::now();
    let response = STAGES
        .scope(stats.clone(), req.send())
        .await
        .map_err(|err| {
            // Policy rejection is a redirect error. A later hop can instead fail
            // with a plain connect/TLS error after the original host responded.
            if err.is_redirect() || stats.first_redirect.get().is_some() {
                SendFailure::Redirect
            } else {
                SendFailure::Initial(err)
            }
        })?;
    let headers_ms = start.elapsed().as_millis() as u64;
    let read = |n: &AtomicU64| n.load(Ordering::Relaxed);
    // Clamp summed stage durations to wall-clock bounds so concurrent helpers
    // never produce impossible breakdowns (dns_ms <= connection_ms <= headers_ms, I95).
    let connection_ms =
        (read(&stats.connections) > 0).then(|| (read(&stats.connect) / 1000).min(headers_ms));
    let dns_cap = connection_ms.unwrap_or(headers_ms);
    let dns_ms = (read(&stats.resolutions) > 0).then(|| (read(&stats.dns) / 1000).min(dns_cap));
    Ok((
        response,
        EndpointTiming {
            same_trace_connection: None,
            redirected: false,
            first_redirect: stats.first_redirect.get().copied(),
            login_page: false,
            attempts: attempt + 1,
            wait_ms: start.duration_since(queued).as_millis() as u64,
            dns_ms,
            connection_ms,
            headers_ms,
        },
    ))
}
