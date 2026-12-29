"""Send a temporary M0-B ticket to an installed development app, or read its coarse status."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
import uuid

OUT = Path(__file__).resolve().parents[3] / "target/ios-m0"
APP = "com.claycosmos.nodalroute.ios.m0"


def copy(device, direction, source, destination):
    subprocess.run(["xcrun", "devicectl", "device", "copy", direction, "--device", device,
                    "--domain-type", "appDataContainer", "--domain-identifier", APP,
                    "--source", source, "--destination", destination, "--quiet", "--timeout", "20"], check=True)


def status(device, directory):
    result = directory / "result"
    copy(device, "from", "tmp/m0b.result", result)
    record = result.read_bytes()
    if not re.fullmatch(rb"[a-z-]{1,32}(?: [0-9]{1,10} [0-9]{1,10})?", record):
        raise SystemExit("Unexpected status format")
    print(record.decode("ascii"))


def delivery_status(device, directory, run):
    result = directory / "delivery"
    copy(device, "from", "tmp/m1.result", result)
    record = result.read_bytes()
    match = re.fullmatch(rb"([A-F0-9-]{36}) ([a-z-]{1,40})", record)
    if not match or match[1] != str(run).upper().encode("ascii"):
        raise SystemExit("No matching delivery evidence")
    return match[2].decode("ascii")


def launch_delivery(device):
    # The child variable contains a correlation ID only. This mode does not
    # send a ticket, configure an endpoint, or start a tunnel.
    run = uuid.uuid4()
    env = json.dumps({"NR_DELIVERY_CHECK": str(run).upper()})
    subprocess.run(["xcrun", "devicectl", "device", "process", "launch", "--device", device,
                    "--timeout", "20", "--quiet", "--environment-variables", env, APP], check=True)
    print("Check iOS authorization. Read back with --delivery-status", run)


def extension_pid(arm, processes):
    match = re.fullmatch(rb"([1-9][0-9]{0,8}) ([A-F0-9]{8}(?:-[A-F0-9]{4}){3}-[A-F0-9]{12})", arm)
    if not match or int(match[1]) <= 1:
        raise SystemExit("Invalid or stale fault authorization")
    pid = int(match[1])
    # Require the host and embedded extension in the same installed app,
    # not just a process named PacketTunnel.
    host = [p["executable"] for p in processes if p.get("executable", "").endswith("/NodalRoute.app/NodalRoute")]
    if len(host) != 1:
        raise SystemExit("Cannot identify the foreground test app")
    expected = host[0].rsplit("/", 1)[0] + "/PlugIns/PacketTunnel.appex/PacketTunnel"
    found = [p["processIdentifier"] for p in processes if p.get("executable") == expected]
    if found != [pid]:
        raise SystemExit("No unique matching M0-B extension")
    return pid


def terminate_test_extension(device, directory):
    # Explicit operator action only. Never called by --interface or --status.
    def read(name, attempt):
        target = directory / (name + str(attempt))
        copy(device, "from", "tmp/m0b." + name, target)
        return target.read_bytes()

    arm = read("arm", 1)
    if not re.fullmatch(rb"armed [1-9][0-9]* [1-9][0-9]*", read("result", 1)):
        raise SystemExit("The recovery test is not waiting for termination")
    if read("arm", 2) != arm:
        raise SystemExit("Session changed")
    processes = json.loads(subprocess.check_output([
        "xcrun", "devicectl", "device", "info", "processes", "--device", device, "--quiet",
        "--json-output", "-", "--timeout", "10"]))["result"]["runningProcesses"]
    pid = extension_pid(arm, processes)
    subprocess.run(["xcrun", "devicectl", "device", "process", "terminate", "--kill", "--device", device,
                    "--pid", str(pid), "--quiet", "--timeout", "10"], check=True)
    copy(device, "to", directory / "arm2", "tmp/m0b.receipt")
    print("Termination sent. Verify disconnection, a new provider process and the final TCP response.")


def serve(device, interface, directory, scenario):
    ip = ipaddress.IPv4Address(subprocess.check_output(
        ["ipconfig", "getifaddr", interface], text=True).strip())
    if not any(ip in ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise SystemExit("Select an interface with an RFC1918 address")
    ticket = directory / "m0b.ticket"
    modes = ["smoke", "recovery", "protocols", "handoff"]
    peer = subprocess.Popen([OUT / "m0peer", str(ip), ticket] + ([] if scenario == "smoke" else [scenario]))
    try:
        for _ in range(50):
            if ticket.exists() and ticket.stat().st_size == 30:
                break
            if peer.poll() is not None:
                raise SystemExit("Peer could not bind")
            time.sleep(0.1)
        else:
            raise SystemExit("Ticket not ready")
        if scenario != "smoke":
            with ticket.open("ab") as output:
                output.write(bytes([modes.index(scenario)]))
        copy(device, "to", ticket, "tmp/m0b.ticket")
        ticket.unlink(missing_ok=True)
        subprocess.run(["xcrun", "devicectl", "device", "process", "launch", "--device", device,
                        "--timeout", "20", "--quiet", APP], check=True)
        print("On the device, check for the ticket and start the test. Stop with Ctrl-C.", flush=True)
        if peer.wait(timeout=615) != 0:
            raise SystemExit("No authenticated data exchange")
        print("Remote reply sent. Check device status separately after cleanup.")
    finally:
        if peer.poll() is None:
            peer.terminate()
            peer.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", required=True, help="paired device name or identifier")
    mode = parser.add_mutually_exclusive_group(required=True)
    parser.add_argument("--scenario", choices=["smoke", "recovery", "protocols", "handoff"])
    mode.add_argument("--terminate-test-extension", action="store_true",
                      help="kill only the armed development extension during the recovery test")
    mode.add_argument("--delivery", action="store_true", help="launch a freshly installed Debug app for offline extension validation")
    mode.add_argument("--delivery-status", type=uuid.UUID, help="require an exact delivery launch ID")
    mode.add_argument("--status", action="store_true", help="only read the last status from this app")
    mode.add_argument("--interface", help="explicit Mac LAN interface for the temporary peer")
    args = parser.parse_args()
    if args.scenario and not args.interface:
        parser.error("--scenario requires --interface")
    with tempfile.TemporaryDirectory(dir=OUT, prefix="probe-") as temp:
        if args.delivery:
            launch_delivery(args.device)
        elif args.delivery_status:
            stage = delivery_status(args.device, Path(temp), args.delivery_status)
            print(stage)
            if stage != "passed":
                raise SystemExit(1)
        elif args.status:
            status(args.device, Path(temp))
        elif args.terminate_test_extension:
            terminate_test_extension(args.device, Path(temp))
        else:
            serve(args.device, args.interface, Path(temp), args.scenario or "smoke")


if __name__ == "__main__":
    main()
