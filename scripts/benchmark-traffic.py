"""Measure synthetic traffic accounting. Report timing variance without machine-wide thresholds."""
import argparse
import json
import platform
from pathlib import Path
from statistics import median
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TEST = "traffic_stats::tests::benchmark_traffic"


def output(*cmd):
    return subprocess.check_output(cmd, cwd=ROOT, text=True).strip()


def measure():
    environment = {
        "system": platform.system(), "arch": platform.machine(),
        "rustc": output("rustc", "--version"), "profile": "test",
        "fixture": "traffic-20k-30d-v1",
    }
    transcript = output("cargo", "test", "--locked", "-p", "orchestrator", "--lib",
                        TEST, "--", "--exact", "--ignored", "--nocapture")
    lines = [line.removeprefix("TRAFFIC_BENCH ") for line in transcript.splitlines()
             if line.startswith("TRAFFIC_BENCH ")]
    if len(lines) != 1:
        raise ValueError(f"Expected one benchmark result for {TEST}")
    samples = json.loads(lines[0])
    metrics = {"payload_bytes": samples["payload_bytes"]}
    for key in ("ingest_us", "detail_json_us"):
        values = sorted(samples[key])
        if len(values) != 20 or values[0] <= 0:
            raise ValueError(f"Invalid samples for {key}")
        metrics[key + "_p50"] = median(values)
        metrics[key + "_p95"] = values[18]
    return {"environment": environment, "commit": output("git", "rev-parse", "HEAD"),
            "dirty": bool(output("git", "status", "--porcelain")), "metrics": metrics,
            "samples": samples}


def compare(previous, current):
    if previous["environment"] != current["environment"]:
        raise ValueError("Platform, compiler, profile or fixture differs from baseline")
    return {key: round(100 * (value / previous["metrics"][key] - 1), 2)
            for key, value in current["metrics"].items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="prior JSON from this machine")
    args = parser.parse_args()
    result = measure()
    if args.baseline:
        previous = json.loads(args.baseline.read_text(encoding="utf-8"))
        result["baseline_commit"] = previous["commit"]
        result["change_percent"] = compare(previous, result)
    json.dump(result, sys.stdout, indent=2)
    print()
