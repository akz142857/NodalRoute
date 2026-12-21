use super::*;
use Indicator::{Idle, Local, Routed};

#[test]
fn waiting_for_port_is_neither_standby_nor_connected() {
    let snap = RuntimeSnapshot {
        kernel: KernelState::WaitingForPort { port: 7890 },
        ..Default::default()
    };
    assert_eq!(Indicator::from_snapshot(&snap), Idle);
    assert_eq!(status_text(&snap, false), "正在等待端口 7890 释放");
    assert_eq!(status_text(&snap, true), "Waiting for port 7890 to be released");
}

#[test]
fn only_routed_traffic_connects_the_two_nodes() {
    let mut snap = RuntimeSnapshot::default();
    assert_eq!(Indicator::from_snapshot(&snap), Idle);
    snap.kernel_ready = true;
    assert_eq!(Indicator::from_snapshot(&snap), Local);
    assert_eq!(status_text(&snap, false), "内核就绪 · 未接管");
    snap.traffic_routed = true;
    snap.routing_mode = RoutingMode::Direct;
    assert_eq!(Indicator::from_snapshot(&snap), Routed);
    assert_eq!(status_text(&snap, true), "System proxy active · Direct");

    snap.kernel_ready = false;
    snap.tun = TunState::Active {
        interface_name: "utun0".into(),
        stack: "system".into(),
        provider: "test".into(),
        pid: None,
        mixed_port: None,
        profile_id: None,
    };
    assert_eq!(Indicator::from_snapshot(&snap), Routed);
    assert_eq!(status_text(&snap, false), "TUN 已接管 · 全局直连");
    snap.traffic_routed = false;
    snap.tun_issue = Some(core_model::TunIssue::Interface);
    snap.tun_proxy_ready = true;
    assert_eq!(Indicator::from_snapshot(&snap), Local);
    assert_eq!(status_text(&snap, false), "TUN 连接异常");
}

#[test]
fn pulse_runs_once_and_cancels_immediately() {
    let mut animation = Animation {
        state: Idle,
        started: None,
    };
    let now = Instant::now();
    let at = |i| now + STEP * i;
    assert_eq!(animation.frame(Local, now, || false), None);
    assert_eq!(animation.frame(Routed, now, || false), Some(0));
    assert_eq!(animation.frame(Routed, at(3), || false), Some(3));
    assert_eq!(animation.frame(Local, at(4), || false), None);
    assert_eq!(animation.frame(Routed, at(5), || false), Some(0));
    assert_eq!(
        animation.frame(Routed, at(5 + FRAMES as u32), || false),
        None
    );
    assert_eq!(animation.frame(Routed, at(40), || false), None);
    assert_eq!(animation.frame(Idle, at(41), || false), None);
    assert_eq!(animation.frame(Routed, at(42), || true), None);
}

#[test]
fn template_shows_hollow_then_filled_nodes_and_a_single_moving_flash() {
    let alpha = |image: &Image<'_>, x: usize, y: usize| {
        assert_eq!((image.width(), image.height()), (44, 44));
        image.rgba()[4 * (y * 44 + x) + 3]
    };
    for (state, expected) in [
        (Idle, [false, false, false]),
        (Local, [true, false, false]),
        (Routed, [true, true, true]),
    ] {
        let image = state.image(None);
        let visible = [(8, 34), (35, 10), (22, 22)].map(|(x, y)| alpha(&image, x, y) > 128);
        assert_eq!(visible, expected);
    }
    let left = Routed.image(Some(3));
    let right = Routed.image(Some(3 + OFFSET));
    assert!(alpha(&left, 12, 34) > alpha(&right, 12, 34));
    assert!(alpha(&right, 31, 10) > alpha(&left, 31, 10));
    assert_eq!(Routed.image(Some(FRAMES)).rgba(), Routed.image(None).rgba());
}
