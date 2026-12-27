"""Synthetic counters and anonymous HTTP fixtures. No live service required."""
import io
import json
import socket
import struct
import sys
import unittest
from unittest.mock import Mock, patch

import benchmark_exit as bench


SS = ('UNCONN 0 0 *:443 *:* users:(("sing-box",pid=42,fd=10)) ino:11 sk:abcd\n'
      '\tskmem:(r3072,rb212992,t0,tb212992,f4096,w0,o0,bl0,d134)')
TRACE = b"h=platform.claude.com\nip=1.1.1.1\n"


def sample(t, rx, drops, key="abcd", capacity=212992):
    return (t, (2, key, capacity, 212992), {"rx": rx, "tx": 0, "backlog": 0},
            {"rx_bytes": rx, "tx_bytes": 0, "listener_drops": drops, "RcvbufErrors": 99})


class ReturnPath(unittest.TestCase):
    def test_same_interface_does_not_hide_a_changed_next_hop(self):
        default = {"dev": "eth0", "gateway": "192.0.2.1"}
        route = dict(default, dst="1.1.1.1", prefsrc="8.8.8.8")

        def identity(defaults, routes):
            with patch.object(bench, "command", side_effect=[json.dumps(defaults), json.dumps(routes)]):
                return bench.route_identity("1.1.1.1 1234 8.8.8.8 22")

        control = identity([default], [route])
        self.assertNotEqual(control, identity([default], [dict(route, gateway="192.0.2.2")]))
        for defaults, routes in [([], [route]), ([default] * 2, [route]), ([default], []),
                                 ([default], [dict(route, dev="eth1")]),
                                 ([default], [dict(route, prefsrc="9.9.9.9")]),
                                 ([default], [dict(route, dst="8.8.8.8")]),
                                 ([default], [dict(route, nexthops=[{}, {}])])]:
            with self.assertRaises(ValueError):
                identity(defaults, routes)

    def test_directional_excess_cancels_clock_offsets_and_remote_work(self):
        for offset in (-9000000, 9000000):
            samples = []
            for i, (up, down, work) in enumerate([(20, 80, 1), (30, 80, 20), (20, 120, 5)]):
                t = i * 1000
                samples.append(tuple(ms * 1000000 for ms in (
                    t, t + offset + up, t + offset + up + work, t + up + work + down)))
            self.assertEqual(bench.path_variation(samples),
                             dict(n=3, rtt_ms=[110, 140, 140], up_excess_ms=[0, 10, 10],
                                  down_excess_ms=[0, 40, 40]))
            with self.assertRaises(ValueError):
                bench.path_variation(samples[::-1])

    def test_echo_requires_final_route_check_and_matching_sequence(self):
        for end in ("", "DONE\n", "STOP\n"):
            channel = Mock(stdin=io.StringIO(), stdout=io.StringIO("READY\n0 20 21\n1 30 31\n" + end))
            channel.wait.return_value = 0
            with patch.object(bench.time, "sleep"), patch.object(bench.time, "monotonic_ns",
                                                                 side_effect=[1, 10, 11, 19]):
                if end == "DONE\n":
                    self.assertEqual(bench.measure_path(channel, 2)["n"], 2)
                    self.assertEqual(channel.stdin.getvalue(), "0\n1\n")
                else:
                    with self.assertRaises(ValueError):
                        bench.measure_path(channel, 2)
        with patch.object(bench, "route_identity", side_effect=[("a",), ("b",)]), \
                patch.dict(bench.os.environ, SSH_CONNECTION="fixture"), \
                patch("sys.stdout", new_callable=io.StringIO) as out:
            with patch("sys.stdin", io.StringIO("0\n1\n")), self.assertRaises(ValueError):
                bench.timing_echo(2)
            self.assertNotIn("DONE", out.getvalue())
            with patch.object(bench, "route_identity", return_value=("a",)), \
                    patch("sys.stdin", io.StringIO("1\n")), self.assertRaises(ValueError):
                bench.timing_echo(2)

    def test_timing_mode_is_bounded_and_never_initiates_console_requests(self):
        with patch.object(bench, "timing_echo") as echo, patch.object(bench, "command") as query, \
                patch.object(bench, "console") as console, patch.object(sys, "argv", ["bench", "--timing-echo", "10"]):
            bench.main()
            echo.assert_called_once_with(10)
            query.assert_not_called()
            console.assert_not_called()
        for count in (1, 121):
            with self.assertRaises(ValueError):
                bench.timing_echo(count)


class ExitWindow(unittest.TestCase):
    def test_flow_query_filters_owner_and_redacts_identifiers(self):
        rows = ('0 0 *:* *:* users:(("sing-box",pid=42,fd=9)) sk:cafe\n'
                '\tbytes_sent:180 bytes_received:3200 retrans:0/2\n'
                '0 0 *:* *:* users:(("other",pid=43,fd=7)) sk:ff\n'
                '\tbytes_sent:90 bytes_received:100')
        with patch.object(bench, "command", return_value=rows) as query:
            flows = bench.console_flows(42, ["192.0.2.1"])
        self.assertIn(":443", query.call_args.args)
        self.assertEqual(flows, {"cafe": (180, 3200, 2)})
        self.assertNotIn("cafe", json.dumps(bench.flow_timing([(0, flows)])))

    def test_three_exchanges_do_not_count_initial_dispatch_as_network_time(self):
        samples = [(150, {}), (300, {"a": (200, 3700, 0)}),
                   (520, {"a": (400, 3700, 0)}), (810, {"a": (400, 4300, 1)}),
                   (1030, {"a": (550, 4800, 1)}), (1080, {})]
        timing = bench.flow_timing(samples)
        self.assertEqual(timing, dict(status="matched", tx_bursts=3, rx_bursts=3, retrans=1,
                                      first_read_bytes=3700,
                                      handshake_return_ms=220, upstream_ms=290,
                                      response_return_ms=220, max_gap_ms=290))
        for extra, status in [((350, {"b": (1, 1, 0)}), "ambiguous"),
                              ((350, {"a": (1, 1, 0)}), "reset"),
                              ((350, {"a": (250, 3700, 0)}), "split_or_coalesced"),
                              ((350, {"a": (200, 3800, 0)}), "reset")]:
            result = bench.flow_timing(sorted(samples + [extra]))
            self.assertEqual(result["status"], status)
            self.assertNotIn("upstream_ms", result)
        self.assertEqual(bench.flow_timing([(0, {})]), {"status": "missing"})
        overlap = [(t, {"c": (t, t, 0)}) for t in [1, 2, 3]]
        self.assertEqual(bench.flow_timing(overlap)["status"], "unordered")

    def test_second_connection_after_close_is_still_ambiguous(self):
        existing = {"old": (1, 2, 0)}
        observed = [dict(existing, a=(2, 3, 0)), existing, dict(existing, b=(3, 4, 0)), existing]
        with patch.object(bench, "console_flows", side_effect=observed), \
                patch.object(bench.time, "sleep"), \
                patch.object(bench.time, "monotonic", side_effect=[0, 0, 0, 1, 1, 2, 2, 3, 3, 4]):
            self.assertEqual(bench.observe_console_flow(42, [], existing), {"status": "ambiguous"})

    def test_listener(self):
        identity, memory, drops = bench.listener(SS, 42)
        self.assertEqual(identity, ("abcd", 212992, 212992))
        self.assertEqual(memory, {"rx": 3072, "tx": 0, "backlog": 0})
        self.assertEqual(drops, 134)
        borrowed = SS.replace("users:(", 'users:(("python3",pid=7,fd=4),')
        for invalid in ("", borrowed, SS + "\n" + SS, SS.replace("pid=42", "pid=420"),
                        SS.replace("sing-box", "other"), SS.replace("sk:", "invalid:"),
                        SS.replace(",d134", "")):
            with self.assertRaises((ValueError, KeyError)):
                bench.listener(invalid, 42)

    def test_udp_headers_and_missing_counters(self):
        snmp = ("Tcp: Other\nTcp: 55\n"
                "Udp: InCsumErrors InErrors SndbufErrors InDatagrams OutDatagrams RcvbufErrors\n"
                "Udp: 0 123 4 55 66 120")
        self.assertEqual(bench.udp_totals(snmp)["RcvbufErrors"], 120)
        with self.assertRaises(ValueError):
            bench.udp_totals(snmp.rsplit(" ", 1)[0])

    def test_window_excludes_historical_loss_and_keeps_gauges(self):
        rows = [sample(0, 0, 134), sample(0.5, 125000, 134), sample(2, 250000, 135)]
        rows[1][2]["rx"] = 58000
        rows[2][2]["rx"] = 0
        result = bench.summarize(rows)
        self.assertEqual(result["delta"]["listener_drops"], 1)
        self.assertEqual(result["delta"]["RcvbufErrors"], 0)
        self.assertEqual(result["mean_mbps"]["rx"], 1)
        self.assertEqual(result["peak_mbps"]["rx"], 2)
        self.assertEqual(result["peak_queue_bytes"]["rx"], 58000)
        self.assertNotIn("abcd", json.dumps(result))

    def test_no_comparison_across_reset_or_replacement(self):
        first = sample(1, 1, 10)
        for changed in (sample(2, 1, 9), sample(2, 0, 10), sample(1, 3, 12),
                        sample(2, 1, 10, "new"), sample(2, 1, 10, capacity=425984)):
            with self.assertRaises(ValueError):
                bench.summarize([first, changed, sample(3, 4, 20)])

    def test_trace_rejects_changed_or_ambiguous_egress(self):
        for invalid in (TRACE + b"ip=1.1.1.1\n", TRACE.replace(b"1.1", b"2.2"),
                        TRACE.replace(b"platform", b"other"), TRACE + bytes(8192)):
            with self.assertRaises(ValueError):
                bench.check_trace(invalid, "1.1.1.1")

    def test_anonymous_first_response_and_socket_continuity(self):
        for fault in ("ok", "challenge", "redirect", "closed"):
            with self.subTest(fault=fault), patch.object(bench.http.client, "HTTPSConnection") as conn:
                client = conn.return_value
                client.sock.getsockname.return_value = ("1.1.1.1", 1234)
                client.sock.getpeername.return_value = ("8.8.8.8", 443)
                client.sock.getsockopt.return_value = struct.pack("=68xI28xI", 1900, 2)
                response = Mock(status=302 if fault == "redirect" else 200)
                response.getheader.return_value = "challenge" if fault == "challenge" else None
                response.read.return_value = TRACE
                if fault == "closed":
                    response.read.side_effect = lambda: setattr(client, "sock", None)
                client.getresponse.return_value = response
                with patch.object(socket, "TCP_INFO", 11, create=True):
                    if fault == "ok":
                        result = bench.console()
                        self.assertEqual((result["srtt_ms"], result["retrans"]), (1.9, 2))
                        self.assertNotIn("1.1.1.1", json.dumps(result))
                    else:
                        with self.assertRaises(ValueError):
                            bench.console()
                self.assertEqual(client.request.call_count, 2 if fault == "ok" else 1)
                self.assertEqual(client.request.call_args_list[0].args, ("HEAD", "/"))
                for request in client.request.call_args_list:
                    self.assertEqual(set(request.kwargs["headers"]), {"User-Agent", "Accept"})
                client.close.assert_called_once()

    @unittest.skipUnless(sys.platform == "linux", "Linux SO_RCVBUF accounting")
    def test_isolated_udp_burst(self):
        def lost(capacity, count):
            with socket.socket(type=socket.SOCK_DGRAM) as sink, socket.socket(type=socket.SOCK_DGRAM) as sender:
                sink.bind(("127.0.0.1", 0))
                sender.connect(sink.getsockname())
                sink.connect(sender.getsockname())
                sink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, capacity // 2)
                if sink.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) != capacity:
                    self.skipTest("host caps socket below candidate")
                for _ in range(count):
                    sender.send(bytes(1200))
                sink.setblocking(False)
                for index in range(count):
                    try:
                        self.assertEqual(len(sink.recv(1201)), 1200)
                    except BlockingIOError:
                        return count - index
                return 0

        self.assertEqual(lost(212992, 32), 0)
        original = lost(212992, 128)
        self.assertGreater(original, 0)
        self.assertLess(lost(425984, 128), original)


if __name__ == "__main__":
    unittest.main()
