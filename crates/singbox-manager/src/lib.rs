pub mod clash_api;
pub mod kernel_registry;
pub mod process_guard;
pub mod telemetry;

pub use clash_api::{ClashApiClient, TrafficConnSample, TrafficConnectionsSample};
pub use kernel_registry::{
    check_latest_singbox_release, download_and_install_singbox, inspect_kernel_binary,
};
pub use process_guard::{
    ManagedKernelProcess, allocate_loopback_port, generate_session_secret, preflight_check_config,
    resolve_adaptive_mixed_port,
};
pub use telemetry::{TelemetryEvent, spawn_ws_telemetry};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_unique_loopback_ports_and_secret() {
        let p1 = allocate_loopback_port().unwrap();
        let p2 = allocate_loopback_port().unwrap();
        assert!(p1 > 0 && p2 > 0);

        let s1 = generate_session_secret();
        let s2 = generate_session_secret();
        assert_eq!(s1.len(), 64);
        assert_ne!(s1, s2);
    }
}
