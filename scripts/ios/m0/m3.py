"""Serial offline regression and long soak. Never selects or installs on a device."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from stability_report import analyze, evaluate
from verify import HERE, ROOT, OUT


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--seconds", type=int, choices=(120, 7200, 28800), default=7200)
    cli.add_argument("--cycles", type=int, choices=(1000, 10000, 50000), default=10000)
    args = cli.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="m3-run-", dir=OUT))
    print(folder, flush=True)
    summary = {"scope": "offline", "device": "untested"}
    def save():
        pending = folder / "summary.tmp"
        pending.write_text(json.dumps(summary, indent=2, allow_nan=False) + "\n")
        pending.replace(folder / "summary.json")

    def run(key, *args):
        print(key, flush=True)
        summary[key] = "incomplete"
        save()
        path = folder / (key + ".log")
        with path.open("w") as stream:
            subprocess.run(args, cwd=ROOT, check=True, stdout=stream, stderr=subprocess.STDOUT)
        return path

    py = [sys.executable, "-u", "-B", HERE / "verify.py"]
    run("project", "xcodegen", "generate", "--spec", "apps/ios/project.yml")
    summary["project"] = "generated"
    run("regression", *py, "--apps")
    summary["regression"] = "passed"
    # Device-only trial UI is omitted from both the simulator and Release.
    run("deviceDebug", "xcodebuild", "-quiet", "-jobs", "2", "-project", "apps/ios/NodalRoute.xcodeproj",
        "-scheme", "NodalRoute", "-configuration", "Debug", "-sdk", "iphoneos",
        "-destination", "generic/platform=iOS", "-derivedDataPath", OUT / "Derived",
        "CODE_SIGNING_ALLOWED=NO", "ARCHS=arm64", "build")
    summary["deviceDebug"] = "builtUnsigned"
    delayed = False
    for key, task in (("recovery", ["--recovery-cycles", str(args.cycles), "--inspect-release"]),
                      ("soak", ["--soak-seconds", str(args.seconds), "--delay-ms", "5"])):
        path = run(key, *py, *task)
        with path.open() as log:
            result = analyze(log, report_jitter=True)
        if key == "recovery":
            if not result.get("engineClosePerCycle") or result.get("forcedDuringRecovery") != 0 or result.get("cycles") != args.cycles:
                raise ValueError("Incomplete release comparison or unexpected forced GC")
        elif not result.get("batchPhases") or result.get("seconds") != args.seconds:
            raise ValueError("Incomplete batch measurements")
        summary[key] = dict(result, growthCheck=evaluate(result, None))
        delayed |= bool(result.get("delayedSamples"))
        save()
    print("Completed offline observations only", flush=True)
    if delayed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
