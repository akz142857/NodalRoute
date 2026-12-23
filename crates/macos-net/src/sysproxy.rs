use core_model::{NetworkServiceProxy, RouteResult};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{MacOsSystemProxyBackend as NativeSystemProxyBackend, *};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{NativeSystemProxyBackend, read_primary_interface_via_sc};

pub const DEFAULT_BYPASS_DOMAINS: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "::1",
    "*.local",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "17.0.0.0/8",
];

pub trait SystemProxyBackend: Send + Sync {
    fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>>;
    /// Independent committed view, when live notifications may lag a write.
    fn committed_services(&self) -> RouteResult<Option<Vec<NetworkServiceProxy>>> {
        Ok(None)
    }

    fn apply_service_proxy(
        &self,
        current: Option<&NetworkServiceProxy>,
        target: &NetworkServiceProxy,
    ) -> RouteResult<()>;
}

impl<B: SystemProxyBackend + ?Sized> SystemProxyBackend for std::sync::Arc<B> {
    fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
        (**self).list_services()
    }

    fn committed_services(&self) -> RouteResult<Option<Vec<NetworkServiceProxy>>> {
        (**self).committed_services()
    }

    fn apply_service_proxy(
        &self,
        current: Option<&NetworkServiceProxy>,
        target: &NetworkServiceProxy,
    ) -> RouteResult<()> {
        (**self).apply_service_proxy(current, target)
    }
}

/// Builds the target proxy state for enabling local mixed-port system proxy on a service.
/// When `custom_bypass` is non-empty, applies those bypass entries (the service's pre-existing
/// `original.bypass_domains` remains preserved in the RecoveryLedger for restoration).
pub fn build_managed_proxy_target(
    original: &NetworkServiceProxy,
    mixed_port: u16,
    custom_bypass: &[String],
) -> NetworkServiceProxy {
    let mut target = original.clone();
    target.http_enabled = true;
    target.http_host = Some("127.0.0.1".to_string());
    target.http_port = Some(mixed_port);
    target.https_enabled = true;
    target.https_host = Some("127.0.0.1".to_string());
    target.https_port = Some(mixed_port);
    target.socks_enabled = true;
    target.socks_host = Some("127.0.0.1".to_string());
    target.socks_port = Some(mixed_port);
    target.pac_enabled = false;
    let sanitize = |items: &[String]| -> Vec<String> {
        items
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| {
                !s.is_empty()
                    && !s.starts_with('-')
                    && !s.eq_ignore_ascii_case("Empty")
            })
            .collect()
    };
    let cleaned = sanitize(custom_bypass);
    if !cleaned.is_empty() {
        target.bypass_domains = cleaned;
    } else {
        target.bypass_domains = sanitize(&target.bypass_domains);
        if target.bypass_domains.is_empty() {
            target.bypass_domains = DEFAULT_BYPASS_DOMAINS
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
    }
    #[cfg(windows)]
    if original.wininet.is_some() {
        windows::manage(&mut target, mixed_port);
    }
    target
}
