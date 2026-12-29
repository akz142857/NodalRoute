"""Build first. Only run on a brand-new local simulator, delete it even on test failure."""
import subprocess
import uuid
import json
from inventory import ROOT
import sys
sys.path.insert(0, str(ROOT/'experiments/ios-kernel'))
from release_check import OUT, candidate
from check import source_digest, save


def run(*args, **kwargs):
    subprocess.run(args, check=True, cwd=ROOT, **kwargs)


def main():
    OUT.mkdir(exist_ok=True, parents=True)
    (OUT/"simulator.json").unlink(missing_ok=True)
    before = source_digest()
    key, _, _, _, issues = candidate()
    if issues:
        raise RuntimeError("Candidate integrity check failed")
    run("xcodegen", "generate", "--spec", "apps/ios/project.yml")
    # Simulator-local ad hoc identity only. Disabling signing altogether also
    # omits the simulated Keychain access groups used by the profile list.
    base = ["xcodebuild", "-quiet", "-jobs", "2", "-project", "apps/ios/NodalRoute.xcodeproj",
            "-scheme", "NodalRouteStore", "-configuration", "Store", "-sdk", "iphonesimulator",
            "-derivedDataPath", OUT/"Derived", "ARCHS=arm64", "DEVELOPMENT_TEAM=", "CODE_SIGN_IDENTITY=-"]
    run(*base, "-destination", "generic/platform=iOS Simulator", "build-for-testing")
    sim = ["xcrun", "simctl"]
    device = str(uuid.UUID(subprocess.check_output([*sim, "create", "NR-Store-" + uuid.uuid4().hex[:8],
            "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro-Max",
            "com.apple.CoreSimulator.SimRuntime.iOS-27-0"], text=True).strip())).upper()
    try:
        run(*sim, "boot", device)
        run(*sim, "bootstatus", device, timeout=180)
        result = OUT/(device+".xcresult")
        print("Local simulator results", result, flush=True)
        run(*base, "-destination", "platform=iOS Simulator,id="+device, "-parallel-testing-enabled", "NO",
            "-resultBundlePath", result, "test-without-building", timeout=420)
        report = json.loads(subprocess.check_output(["xcrun", "xcresulttool", "get", "test-results", "summary",
                                                     "--path", result], text=True))
        if report["passedTests"] < 5 or report["failedTests"] or report["skippedTests"]:
            raise RuntimeError("Missing or failed Store tests")
        if source_digest() != before or candidate()[0] != key:
            raise RuntimeError("Test inputs changed during simulator run")
        save(OUT/"simulator.json", dict(source=before, candidate=key, tests=report["passedTests"], result=result.name))
        print(report["passedTests"], "tests passed")
    finally:
        subprocess.run([*sim, "shutdown", device], check=False)
        run(*sim, "delete", device)


if __name__ == "__main__":
    main()
