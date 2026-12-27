"""Synthetic two-leg fixtures. No DNS, ICMP or external traffic."""
import json
from unittest.mock import patch
import unittest

import benchmark_relay as bench


ADDRESS = "192.0.2.9"


def output(indices, sent=20):
    return "".join(f"64 bytes from {ADDRESS}: icmp_seq={n} ttl=51 time={n + 1}.3 ms\n"
                   for n in indices) + f"{sent} packets transmitted, {len(indices)} received\n"


class RelayMeasurement(unittest.TestCase):
    def test_darwin_zero_based_and_linux_one_based_keep_missing_positions(self):
        for first in (0, 1):
            indices = [i + first for i in reversed(range(20)) if i != 4]
            text = output(indices)
            if first == 0:
                text = text.replace("19 received", "19 packets received")
            data = bench.parse_replies(text, ADDRESS, 20, first)
            self.assertEqual(len(data), 20)
            self.assertIsNone(data[4])
            self.assertEqual(data[5], 6.3 + first)
            self.assertNotIn(ADDRESS, json.dumps(bench.leg_summary(data)))

    def test_wrong_source_duplicate_sequence_and_partial_window_are_not_comparable(self):
        for text in (output([0, 0]), output([20]), output([0], 19),
                     output([0]).replace(ADDRESS, "192.0.2.10"),
                     output([0]).replace("1 received", "2 received"), ""):
            with self.assertRaises(ValueError):
                bench.parse_replies(text, ADDRESS, 20, 0)

    def test_missing_echo_never_shortens_the_tail(self):
        rows = [10] * 18 + [100, 500]
        self.assertEqual(bench.leg_summary(rows)["p95_upper_ms"], 100)
        rows[0] = None
        self.assertEqual(bench.leg_summary(rows)["p95_upper_ms"], 500)
        rows[1] = None
        self.assertIsNone(bench.leg_summary(rows)["p95_upper_ms"])
        self.assertIsNone(bench.screen([10] * 20, rows)["sum_of_medians_ms"])
        self.assertIsNone(bench.leg_summary([None] * 20)["median_received_ms"])

    def test_does_not_add_independent_tail_percentiles(self):
        result = bench.screen([10] * 18 + [500, 700], [900, 800] + [20] * 18)
        self.assertEqual(result["sum_of_medians_ms"], 30)
        self.assertEqual(result["access"]["p95_upper_ms"], 500)
        self.assertEqual(result["exit"]["p95_upper_ms"], 800)
        self.assertEqual(set(result), {"access", "exit", "sum_of_medians_ms"})
        for invalid in ([10] * 19, [10] * 21, [-1] * 20, [float("nan")] * 20):
            with self.assertRaises(ValueError):
                bench.screen([10] * 20, invalid)

    def test_cannot_fall_back_to_tun_or_probe_private_targets(self):
        with patch.object(bench.sys, "platform", "darwin"), patch.object(bench.subprocess, "run") as run:
            for address, iface in (("1.1.1.1", None), ("1.1.1.1", "utun3"),
                                   ("127.0.0.1", "en0"), ("224.0.0.1", "en0")):
                with self.assertRaises(ValueError):
                    bench.sample(address, 20, iface)
            with self.assertRaises(ValueError):
                bench.sample_group(["1.1.1.1"] * 2, 20, "en0")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
