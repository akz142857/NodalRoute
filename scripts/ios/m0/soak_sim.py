"""Load the simulator mobile archive into the offline pump harness on a booted iOS simulator."""
import argparse
import json
import tempfile
import uuid

from verify import HERE, OUT, run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device", type=uuid.UUID)
    task = parser.add_mutually_exclusive_group()
    task.add_argument("--seconds", type=int)
    task.add_argument("--recovery-cycles", type=int)
    parser.add_argument("--delay-ms", type=int)
    args = parser.parse_args()
    if args.recovery_cycles is not None:
        if args.delay_ms is not None or not 1 <= args.recovery_cycles <= 50000:
            parser.error("use --recovery-cycles 1..50000 alone")
        arguments = ["recover", str(args.recovery_cycles)]
    else:
        seconds = 120 if args.seconds is None else args.seconds
        delay = 100 if args.delay_ms is None else args.delay_ms
        if not 1 <= seconds <= 86400 or not 1 <= delay <= 1000:
            parser.error("use --seconds 1..86400 and --delay-ms 1..1000")
        arguments = [str(seconds), str(delay)]
    device = str(args.device).upper()
    listing = json.loads(run("xcrun", "simctl", "list", "devices", "booted", "-j", capture=True))
    if not any(entry["udid"] == device for runtime, entries in listing["devices"].items()
               if ".iOS-" in runtime for entry in entries):
        parser.error("supply the UDID of a booted iOS simulator")
    lib = OUT / "iphonesimulator"
    sdk = run("xcrun", "--sdk", "iphonesimulator", "--show-sdk-path", capture=True)
    with tempfile.TemporaryDirectory(dir=OUT, prefix="sim-soak-") as root:
        binary = root + "/NRSoak"
        run("xcrun", "--sdk", "iphonesimulator", "swiftc", "-sdk", sdk, "-target", "arm64-apple-ios17.0-simulator",
            "-swift-version", "6", "-warnings-as-errors", "-application-extension", "-O", "-D", "NR_FLOW_TIMING" if args.recovery_cycles is None else "NR_STOP_TIMING", "-parse-as-library",
            "-module-cache-path", OUT / "swift-cache", "-import-objc-header", lib / "NRMobile.h",
            HERE / "PacketFlow.swift", HERE / "ProbeSupport.swift", HERE / "MemorySample.swift", HERE / "Soak.swift", HERE / "RecoveryStress.swift",
            lib / "libNRMobile.a", "-framework", "Security", "-framework", "CoreFoundation",
            "-framework", "SystemConfiguration", "-lresolv", "-o", binary)
        run("xcrun", "simctl", "spawn", device, binary, *arguments)


if __name__ == "__main__":
    main()
