pub mod clash_api;
pub mod kernel_registry;
pub mod process_guard;
pub mod telemetry;

pub use clash_api::{ClashApiClient, TrafficConnSample, TrafficConnectionsSample};
pub use kernel_registry::{
    check_latest_singbox_release, download_and_install_singbox, inspect_kernel_binary,
};
pub use process_guard::{
    ManagedKernelProcess, allocate_loopback_port, check_mixed_port, generate_session_secret,
    preflight_check_config,
};
pub use telemetry::{TelemetryEvent, spawn_ws_telemetry};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_port_never_falls_back_on_tcp_or_udp_conflict() {
        use std::net::{TcpListener, UdpSocket};
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let err = check_mixed_port(port, false).unwrap_err();
        assert!(err.message.contains(&format!("{port}（TCP）已被占用")));
        drop(tcp);
        let udp = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        let err = check_mixed_port(port, false).unwrap_err();
        assert!(err.message.contains(&format!("{port}（UDP）已被占用")));
        drop(udp);
        check_mixed_port(port, false).unwrap();
        assert!(check_mixed_port(0, false).is_err());
    }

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
