"""Validate a completed offline soak or recovery log, then emit numeric aggregates only."""
import argparse
import json
import math
from pathlib import Path
import re
from statistics import mean, median

MIB = 1024 * 1024
PHASES = ("warm", "stopped", "idle", "collected")
FIELDS = ("cycle", "footprint", "resident", "mallocInUse", "pumps", "channels", "heapAlloc",
          "heapObjects", "heapInUse", "heapIdleRetained", "stackInUse", "goroutines", "gc", "forcedGC")


def require(condition):
    if not condition:
        raise ValueError("incomplete or inconsistent offline run")


def memory(rows, skip, unit, label):
    footprint = [row[2] / MIB for row in rows]
    result = {
        "samples": len(rows),
        "footprintMedianMiB": round(median(footprint), 3),
        "footprintP95MiB": round(sorted(footprint)[math.ceil(len(rows)*0.95) - 1], 3),
        "footprintMaxMiB": round(max(footprint), 3),
        "peakResidentMiB": round(max(row[4] for row in rows) / MIB, 3),
        "lastResidentMiB": round(rows[-1][3] / MIB, 3),
    }
    # The app uses the same two seven-point windows. Also measure drift
    # across the whole post-warmup series and its second half separately.
    stable = [(row[0], row[2] / MIB) for row in rows if row[0] >= skip]
    if len(stable) >= 14:
        def slope(points):
            center = mean(x for x, _ in points)
            denom = sum((x-center)**2 for x, _ in points)
            return sum((x-center)*y for x, y in points) / denom

        first = median(y for _, y in stable[:7])
        last = median(y for _, y in stable[-7:])
        result["trend"] = {
            "skipBefore": skip, "samples": len(stable),
            "earlyMedianMiB": round(first, 3), "lateMedianMiB": round(last, 3),
            "medianChangeMiB": round(last-first, 3),
            "slopeUnits": label,
            "slope": round(unit * slope(stable), 5),
            "secondHalfSlope": round(unit * slope(stable[len(stable)//2:]), 5)
        }
    return result


def analyze(lines, *, report_jitter=False):
    rows = []
    timings = {}
    release = {}
    batches = None
    spans = {}
    close = None
    summary = None
    mode = delay = None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        require(summary is None)
        if line == "Building macosx arm64-apple-macos13.0" and not rows:
            continue
        workload = re.fullmatch(r"workload batch=8 delayMS=(\d+)", line)
        if workload:
            require(not rows and delay is None)
            delay = int(workload[1])
            require(1 <= delay <= 1000)
            continue
        if line.startswith("release "):
            parts = line.split()
            require(not timings and mode in (None, "recovery") and len(parts) == 2 + len(FIELDS))
            require(len(release) < len(PHASES) and parts[1] == PHASES[len(release)])
            require(all(re.fullmatch(r"[0-9]{1,20}", item) for item in parts[2:]))
            stats = dict(zip(FIELDS, map(int, parts[2:])))
            require(stats["footprint"] and stats["resident"] and stats["gc"] >= stats["forcedGC"])
            if parts[1] == "warm":
                # Recorded before the periodic sample of the same cycle.
                require(stats["cycle"] > 0 and len(rows) == (stats["cycle"] - 1) // 25)
                require(stats["forcedGC"] >= 2)
            else:
                require(rows and stats["cycle"] == rows[-1][0])
                previous = release[PHASES[len(release)-1]]
                require(stats["gc"] >= previous["gc"] and stats["forcedGC"] >= previous["forcedGC"])
                require(stats["gc"] - previous["gc"] >= stats["forcedGC"] - previous["forcedGC"])
            release[parts[1]] = stats
            continue
        row = re.fullmatch(r"(sample|recovery) (\d+) (\d+) (\d+) (\d+) (\d+)", line)
        if row:
            require(not spans and batches is None and not timings and mode in (None, row[1]) and len(rows) < 17281)
            require(not release or (row[1] == "recovery" and len(release) == 1))
            mode = row[1]
            values = tuple(map(int, row.groups()[1:]))
            position, count, footprint, resident, peak = values
            require(footprint > 0 and 0 < resident <= peak)
            if rows:
                require(position > rows[-1][0] and count >= rows[-1][1] and peak >= rows[-1][4])
            if mode == "sample":
                require(count % 8 == 0 and (bool(rows) or (position == count == 0)))
            rows.append(values)
            continue
        require(rows)
        span = re.fullmatch(r"span (ready|input|submit|reply|lock|write|resume) peak=(\d+) worst=(\d+) slow=(\d+) stall=(\d+)", line)
        if span:
            require(mode == "sample" and batches is None and span[1] not in spans)
            peak, worst, slow, stall = map(int, span.groups()[1:])
            require(worst <= peak and stall <= slow)
            spans[span[1]] = dict(peakUS=peak, worstUS=worst, slow=slow, stalled=stall)
            continue
        batch = re.fullmatch(r"batches maxus=(\d+) ge100ms=(\d+) ge500ms=(\d+) oversleepus=(\d+)", line)
        if batch:
            require(mode == "sample" and batches is None)
            maximum, slow, stalled, extra = map(int, batch.groups())
            require(stalled <= slow <= rows[-1][1] // 8)
            require((slow > 0) == (maximum >= 100000) and (stalled > 0) == (maximum >= 500000))
            if spans:
                require(len(spans) == 7 and max(s["peakUS"] for s in spans.values()) <= maximum)
                require(0 <= maximum - sum(s["worstUS"] for s in spans.values()) <= 6)
                require(sum(s["slow"] for s in spans.values()) == slow)
                require(sum(s["stalled"] for s in spans.values()) == stalled)
            batches = dict(maxus=maximum, ge100ms=slow, ge500ms=stalled, maxOversleepUS=extra)
            continue
        timing = re.fullmatch(r"timing (initialize|terminate|restart|verify) p95us=(\d+) maxus=(\d+)"
                              r"(?: p99us=(\d+) ge100ms=(\d+) ge500ms=(\d+))?", line)
        if timing:
            require(mode == "recovery" and timing[1] not in timings and int(timing[2]) <= int(timing[3]))
            entry = {"p95us": int(timing[2]), "maxus": int(timing[3])}
            if timing[4] is not None:
                p99, slow, stalled = map(int, timing.groups()[3:])
                require(entry["p95us"] <= p99 <= entry["maxus"] and stalled <= slow <= rows[-1][0])
                require((slow > 0) == (entry["maxus"] >= 100000) and (stalled > 0) == (entry["maxus"] >= 500000))
                entry.update(p99us=p99, ge100ms=slow, ge500ms=stalled)
            timings[timing[1]] = entry
            continue
        stop = re.fullmatch(r"close maxus=(\d+) ge100ms=(\d+) ge500ms=(\d+)", line)
        if stop:
            require(mode == "recovery" and len(timings) == 4 and close is None)
            maximum, slow, stalled = map(int, stop.groups())
            require(stalled <= slow <= rows[-1][0])
            require(maximum <= max(timings[k]["maxus"] for k in ("terminate", "verify")))
            require((slow > 0) == (maximum >= 100000) and (stalled > 0) == (maximum >= 500000))
            close = dict(maxus=maximum, ge100ms=slow, ge500ms=stalled)
            continue
        final = re.fullmatch(r"soak passed seconds=(\d+) packets=(\d+) replies=(\d+) samples=(\d+)", line)
        if final:
            duration, packets, replies, samples = map(int, final.groups())
            require(mode == "sample" and 1 <= duration <= 86400 and packets == replies > 0)
            require(samples == len(rows) and rows[-1][1] == packets and duration <= rows[-1][0] <= duration+1)
            # Never move a point, invent a missing bucket or treat a delayed
            # observation as an on-time pass. Diagnostic mode retains real time.
            require(samples == len(range(0, duration, 5)) + 1)
            lags = [row[0] - i*5 for i, row in enumerate(rows[:-1])]
            require(all(0 <= lag < 5 for lag in lags))
            lags.append(rows[-1][0] - duration)
            require(report_jitter or not any(lags))
            require(all(b[1] > a[1] for a, b in zip(rows, rows[1:])))
            summary = {"fixture": "offlineDNS", "seconds": duration, "batch": 8,
                       "delayMS": delay, "packets": packets, "replies": replies,
                       "delayedSamples": sum(lag > 0 for lag in lags), "maxLagSeconds": max(lags)}
            require(not spans or batches is not None)
            if spans:
                summary["batchPhases"] = spans
            if batches is not None:
                summary["batches"] = batches
        else:
            final = re.fullmatch(r"recovery passed cycles=(\d+) replies=(\d+) p95us=(\d+) maxus=(\d+)", line)
            require(mode == "recovery" and delay is None and final)
            cycles, replies, p95, maximum = map(int, final.groups())
            require(1 <= cycles <= 50000 and replies == 2 * cycles and 0 < p95 <= maximum)
            require([r[0] for r in rows] == list(range(25, cycles, 25)) + [cycles])
            summary = {"fixture": "offlineRecovery", "cycles": cycles, "replies": replies,
                       "durationMS": rows[-1][1], "cycleP95us": p95, "cycleMaxus": maximum}
            if release:
                require(tuple(release) == PHASES and release["warm"]["cycle"] == max(1, cycles // 10))
                require(all(release[step]["cycle"] == cycles for step in PHASES[1:]))
                end = release["collected"]
                require(end["pumps"] == end["channels"] == 0 and end["forcedGC"] >= release["idle"]["forcedGC"] + 2)
                summary["forcedDuringRecovery"] = release["stopped"]["forcedGC"] - release["warm"]["forcedGC"]
                summary["release"] = release
                summary["postCollectionDelta"] = {key: end[key] - release["warm"][key]
                                                  for key in ("footprint", "mallocInUse", "heapAlloc",
                                                              "heapObjects", "stackInUse", "goroutines")}
            if close is not None:
                summary["engineClosePerCycle"] = close
            if timings:
                require(len(timings) == 4 and all(t["maxus"] <= maximum and t["p95us"] <= p95
                                                   for t in timings.values()))
                require(len({len(t) for t in timings.values()}) == 1)
                summary["steps"] = timings
    require(summary is not None)
    if mode == "sample":
        summary["memory"] = memory(rows, 60, 60, "MiB/min")
    else:
        summary["memory"] = memory(rows, 250, 1000, "MiB/1000 cycles")
    return summary


def evaluate(report, budget):
    if report.get("delayedSamples"):
        return "delayedSamples"
    if budget is None:
        return "observed"
    trend = report["memory"].get("trend")
    if not trend:
        return "insufficientSamples"
    return "withinBudget" if trend["medianChangeMiB"] <= budget else "overBudget"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--max-growth-mib", type=float, help="Optional early-to-late median growth limit")
    parser.add_argument("--report-jitter", action="store_true",
                        help="Inspect delayed samples in their original 5s buckets, still exit nonzero if delayed")
    args = parser.parse_args()
    budget = args.max_growth_mib
    if budget is not None and (not math.isfinite(budget) or budget < 0):
        parser.error("growth limit must be finite and nonnegative")
    try:
        with args.log.open(encoding="utf-8") as lines:
            report = analyze(lines, report_jitter=args.report_jitter)
    except (OSError, ValueError, OverflowError):
        parser.error("cannot verify offline samples, counts or completion")
    status = evaluate(report, budget)
    print(json.dumps(dict(report, growthCheck=status, maxGrowthMiB=budget), indent=2, allow_nan=False))
    if status in ("overBudget", "insufficientSamples", "delayedSamples"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
