"""Synthetic offline measurements. No device, filesystem or network access."""
import unittest

from stability_report import MIB, analyze, evaluate


class StabilityReportTests(unittest.TestCase):
    @staticmethod
    def series(seconds=150, memory=lambda t: 10 * MIB):
        samples = [f"sample {t} {t*8} {memory(t)} {8*MIB} {12*MIB}" for t in range(0, seconds+1, 5)]
        return ["workload batch=8 delayMS=5", *samples,
                f"soak passed seconds={seconds} packets={seconds*8} replies={seconds*8} samples={len(samples)}"]

    def test_ignores_cold_start_and_single_spike(self):
        result = analyze(self.series(memory=lambda t: (50 if t < 60 or t == 145 else 10) * MIB))
        self.assertEqual(result["memory"]["footprintMaxMiB"], 50)
        self.assertEqual(result["memory"]["trend"]["medianChangeMiB"], 0)
        self.assertEqual(evaluate(result, 0), "withinBudget")

    def test_sustained_growth_and_decline(self):
        result = analyze(self.series(memory=lambda t: (10+t) * MIB))
        trend = result["memory"]["trend"]
        self.assertEqual(trend["medianChangeMiB"], 60)
        self.assertEqual(trend["slope"], 60)
        self.assertEqual(trend["secondHalfSlope"], 60)
        self.assertEqual(evaluate(result, 59), "overBudget")
        result = analyze(self.series(memory=lambda t: (200-t) * MIB))
        self.assertEqual(evaluate(result, 0), "withinBudget")

    def test_short_run_no_trend(self):
        result = analyze(self.series(120))
        self.assertNotIn("trend", result["memory"])
        self.assertEqual(evaluate(result, 1), "insufficientSamples")
        self.assertEqual(evaluate(result, None), "observed")

    def test_invalid_counts_and_missing_samples(self):
        rows = self.series()
        for lines in (rows[:-1], rows[1:3]+rows[4:], rows+rows, rows+["unknown field"],
                      rows[:-1]+[rows[-1].replace("replies=1200", "replies=1192")],
                      rows[:2]+[rows[2].replace("sample 5 40", "sample 5 0")]+rows[3:],
                      rows[:2]+[rows[2].replace("sample 5 40", "sample 6 40")]+rows[3:],
                      rows[:2]+[rows[2].replace(str(12*MIB), str(7*MIB))]+rows[3:]):
            with self.assertRaises(ValueError):
                analyze(lines)

    def test_delayed_samples_and_batch_latency(self):
        rows = self.series()
        batches = "batches maxus=500000 ge100ms=3 ge500ms=1 oversleepus=2300"
        rows.insert(-1, batches)
        self.assertEqual(analyze(rows)["batches"]["ge500ms"], 1)
        rows[2] = rows[2].replace("sample 5 ", "sample 6 ")
        with self.assertRaises(ValueError):
            analyze(rows)
        result = analyze(rows, report_jitter=True)
        self.assertEqual(result["delayedSamples"], 1)
        self.assertEqual(evaluate(result, 10), "delayedSamples")
        for invalid in (rows[:3]+rows[4:], rows[:-1]+[batches, rows[-1]],
                        rows[:-2]+[batches.replace("ge500ms=1", "ge500ms=0"), rows[-1]]):
            with self.assertRaises(ValueError):
                analyze(invalid, report_jitter=True)

    def test_late_final_measurement_is_not_an_on_time_pass(self):
        rows = self.series()
        rows[-2] = rows[-2].replace("sample 150 ", "sample 151 ")
        with self.assertRaises(ValueError):
            analyze(rows)
        self.assertEqual(evaluate(analyze(rows, report_jitter=True), None), "delayedSamples")

    def test_batch_phases_must_balance(self):
        rows = self.series()
        phases = [f"span {k} peak=100001 worst=100000 slow=0 stall=0"
                  for k in ("ready", "input", "submit", "reply", "lock", "write", "resume")]
        phases[3] = "span reply peak=110000 worst=110000 slow=1 stall=1"
        timing = "batches maxus=710003 ge100ms=1 ge500ms=1 oversleepus=20"
        data = rows[:-1]+phases+[timing, rows[-1]]
        self.assertEqual(analyze(data)["batchPhases"]["reply"]["stalled"], 1)
        for bad in (data[:-2]+data[-1:], data[:-3]+data[-2:], data[:-2]+[phases[0]]+data[-2:],
                    data[:-2]+[timing.replace("710003","710007"),rows[-1]],
                    data[:-2]+[timing.replace("100ms=1","100ms=2"),rows[-1]]):
            with self.assertRaises(ValueError):
                analyze(bad)

    def test_release_comparison(self):
        def snapshot(phase, count, forced=2, live=0):
            return f"release {phase} {count} 800 900 123 {live} 0 51 4 60 50 6 7 {78+forced} {forced}"

        rows = [snapshot("warm", 1), "recovery 10 42 800 900 901", snapshot("stopped", 10),
                snapshot("idle", 10), snapshot("collected", 10, 4),
                "recovery passed cycles=10 replies=20 p95us=1500 maxus=2100"]
        self.assertEqual(analyze(rows)["postCollectionDelta"]["heapAlloc"], 0)
        self.assertEqual(analyze(rows)["forcedDuringRecovery"], 0)
        for invalid in [rows[1:], rows[:4]+rows[5:], rows[:4]+[snapshot("collected", 10, 4, 1), rows[-1]],
                        [rows[1], rows[0], *rows[2:]], rows[:4]+[snapshot("collected", 10, 3), rows[-1]],
                        rows[:4]+[snapshot("collected", 10), rows[-1]], [rows[0]]+self.series()]:
            with self.assertRaises(ValueError):
                analyze(invalid)

    def test_restart_counts_and_units(self):
        lines = [f"recovery {n} {n*2} {10*MIB} {12*MIB} {13*MIB}" for n in range(25, 601, 25)]
        final = "recovery passed cycles=600 replies=1200 p95us=2100 maxus=3400"
        result = analyze(lines+[final])
        self.assertEqual(result["memory"]["trend"]["slopeUnits"], "MiB/1000 cycles")
        timing = [f"timing {step} p95us=1000 maxus=2000" for step in ("initialize", "terminate", "restart", "verify")]
        self.assertEqual(analyze(lines+timing+[final])["steps"]["restart"]["maxus"], 2000)
        tails = [v + " p99us=1400 ge100ms=0 ge500ms=0" for v in timing]
        self.assertEqual(analyze(lines+tails+[final])["steps"]["verify"]["p99us"], 1400)
        stop = "close maxus=1600 ge100ms=0 ge500ms=0"
        self.assertEqual(analyze(lines+tails+[stop, final])["engineClosePerCycle"]["maxus"], 1600)
        for invalid in (lines+tails+[stop, stop, final], lines+tails+[stop.replace("1600", "2001"), final]):
            with self.assertRaises(ValueError):
                analyze(invalid)
        fake = [v.replace("ge100ms=0", "ge100ms=1") for v in tails]
        for invalid in (lines+fake+[final], lines+tails[:2]+timing[2:]+[final],
                        lines[1:]+[final], lines+[final.replace("1200", "1199")],
                        lines+timing[1:]+[final], lines+timing+timing+[final]):
            with self.assertRaises(ValueError):
                analyze(invalid)


if __name__ == "__main__":
    unittest.main()
