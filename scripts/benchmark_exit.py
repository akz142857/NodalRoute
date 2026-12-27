"""Linux sing-box UDP window or SSH timing echo. No traffic capture or service changes."""
import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time


HOST = "platform.claude.com"
# Match the macOS 1.2.19 experiment even when running the control from Linux.
BENCH_AGENT = "NodalRoute-Probe/1.2.19 (macOS)"


def require(ok):
    if not ok:
        raise ValueError("incomparable sample")


def command(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True, timeout=4)


def route_identity(connection):
    """Compare kernel routes locally. Never serialize the addresses or gateway."""
    defaults = json.loads(command("ip", "-j", "-4", "route", "show", "default"))
    require(len(defaults) == 1)
    default = defaults[0]
    dev = default["dev"]
    require(not default.get("nexthops"))
    key = (dev, default.get("gateway"), default.get("prefsrc"), default.get("table"))
    if connection is None:
        return key
    peer, _, local, _ = connection.split()
    peer, local = ipaddress.IPv4Address(peer), ipaddress.IPv4Address(local)
    require(peer.is_global and local.is_global and not peer.is_multicast and not local.is_multicast)
    rows = json.loads(command("ip", "-j", "-4", "route", "get", str(peer)))
    require(len(rows) == 1)
    route = rows[0]
    require(route["dev"] == dev and route["dst"] == str(peer)
            and route["prefsrc"] == str(local) and not route.get("nexthops"))
    return (*key, peer, local, route.get("gateway"), route.get("table"), route.get("mtu"))


def path_variation(samples):
    """Four monotonic timestamps per echo, in ns. Clock offsets cancel per direction."""
    require(len(samples) >= 2)
    uplink, downlink, rtt = [], [], []
    for sent, received_remote, sent_remote, received in samples:
        require(sent < received and received_remote <= sent_remote)
        if uplink:
            require(sent > previous_end and received_remote > previous_remote)
        previous_end, previous_remote = received, sent_remote
        uplink.append(received_remote - sent)
        downlink.append(received - sent_remote)
        rtt.append(uplink[-1] + downlink[-1])
        require(rtt[-1] > 0)
    # Minima can occur on different exchanges. Never infer absolute one-way latency.
    def summary(values, floor=0):
        ordered = sorted(values)
        n = len(values)
        return [round((v - floor) / 1e6, 3) for v in
                ((ordered[(n - 1) // 2] + ordered[n // 2]) / 2,
                 ordered[(95 * n - 1) // 100], ordered[-1])]
    return {"n": len(samples), "rtt_ms": summary(rtt),
            "up_excess_ms": summary(uplink, min(uplink)),
            "down_excess_ms": summary(downlink, min(downlink))}


def timing_echo(rounds):
    """Run on the exit over an existing trusted SSH channel with no PTY."""
    require(2 <= rounds <= 120)
    connection = os.environ["SSH_CONNECTION"]
    route = route_identity(connection)
    print("READY", flush=True)
    for index in range(rounds):
        message = sys.stdin.readline(16)
        received = time.monotonic_ns()
        require(message == f"{index}\n")
        print(index, received, time.monotonic_ns(), flush=True)
    require(route_identity(connection) == route)
    print("DONE", flush=True)


def measure_path(channel, rounds):
    """Caller supplies a bounded, authenticated subprocess with text pipes."""
    require(2 <= rounds <= 120 and channel.stdout.readline(16) == "READY\n")
    samples = []
    for index in range(rounds):
        sent = time.monotonic_ns()
        channel.stdin.write(f"{index}\n")
        channel.stdin.flush()
        line = channel.stdout.readline(80)
        received = time.monotonic_ns()
        seq, remote_in, remote_out = map(int, line.split())
        require(seq == index)
        samples.append((sent, remote_in, remote_out, received))
        if index + 1 < rounds:
            time.sleep(max(0, 1 - (received - sent) / 1e9))
    require(channel.stdout.readline(16) == "DONE\n" and channel.wait(timeout=5) == 0)
    return path_variation(samples)


def listener(output, pid):
    # An ss line can wrap before skmem. Require a unique, stable socket cookie.
    rows = re.split(r"\n(?=\S)", output.strip())
    require(len(rows) == 1 and re.findall(r'"([^"]+)",pid=(\d+),', rows[0]) == [("sing-box", str(pid))])
    cookie = re.search(r"\bsk:([0-9a-f]+)\b", rows[0])
    mem = re.search(r"skmem:\(([^)]+)\)", rows[0])
    require(cookie and mem)
    values = {k: int(v) for k, v in re.findall(r"([a-z]+)(\d+)", mem[1])}
    return (cookie[1], values["rb"], values["tb"]), {
        "rx": values["r"], "tx": values["t"], "backlog": values["bl"],
    }, values["d"]


def udp_totals(text):
    rows = [line.split()[1:] for line in text.splitlines() if line.startswith("Udp:")]
    require(len(rows) == 2 and len(rows[0]) == len(rows[1]))
    stats = dict(zip(*rows))
    return {k: int(stats[k]) for k in ("InDatagrams", "OutDatagrams", "InErrors",
                                      "RcvbufErrors", "SndbufErrors", "InCsumErrors")}


def read_sample(dev, port, pid):
    identity, queues, drops = listener(command("ss", "-Hulnmpe", "sport", "=", f":{port}"), pid)
    counters = udp_totals(Path("/proc/net/snmp").read_text())
    counters["listener_drops"] = drops
    base = Path("/sys/class/net") / dev
    for key in ("rx_bytes", "tx_bytes", "rx_dropped", "tx_dropped", "rx_errors", "tx_errors"):
        counters[key] = int((base / "statistics" / key).read_text())
    return time.monotonic(), (int((base / "ifindex").read_text()), *identity), queues, counters


def summarize(samples):
    require(len(samples) >= 2)
    start, identity, queues, initial = samples[0]
    peaks = {"rx_bytes": 0, "tx_bytes": 0}
    for (a, _, _, old), (b, current, _, new) in zip(samples, samples[1:]):
        require(current == identity and b > a and old.keys() == new.keys())
        require(all(new[k] >= old[k] for k in old))
        for k in peaks:
            peaks[k] = max(peaks[k], (new[k] - old[k]) * 8e-6 / (b - a))
    elapsed = samples[-1][0] - start
    delta = {k: samples[-1][3][k] - initial[k] for k in initial}
    return {
        "samples": len(samples), "seconds": round(elapsed, 3),
        "buffer_bytes": {"rx": identity[2], "tx": identity[3]},
        "peak_queue_bytes": {k: max(row[2][k] for row in samples) for k in queues},
        "delta": delta,
        "mean_mbps": {k[:2]: round(delta[k] * 8e-6 / elapsed, 3) for k in peaks},
        "peak_mbps": {k[:2]: round(v, 3) for k, v in peaks.items()},
    }


def check_trace(body, source):
    require(len(body) < 8192)
    fields = [row.split("=", 1) for row in body.decode().splitlines() if "=" in row]
    require([v for k, v in fields if k == "h"] == [HOST])
    require([v for k, v in fields if k == "ip"] == [source])
    require(ipaddress.ip_address(source).is_global)


def console():
    # New verified TLS connection each time. No redirects, proxies, cookies or auth.
    client = http.client.HTTPSConnection(HOST, timeout=8)
    headers = {"User-Agent": BENCH_AGENT, "Accept": "*/*"}
    try:
        start = time.monotonic()
        client.connect()
        connected = time.monotonic()
        sock = client.sock
        source = sock.getsockname()[0]
        require(ipaddress.ip_address(source).is_global and ipaddress.ip_address(sock.getpeername()[0]).is_global)
        client.request("HEAD", "/", headers=headers)
        response = client.getresponse()
        final = time.monotonic()
        require(response.status == 200 and response.getheader("cf-mitigated") is None)
        response.read()
        require(client.sock is sock)
        edge = time.monotonic()
        client.request("GET", "/cdn-cgi/trace", headers=headers)
        response = client.getresponse()
        done = time.monotonic()
        require(response.status == 200 and response.getheader("cf-mitigated") is None)
        require(client.sock is sock)
        check_trace(response.read(8192), source)
        # Linux struct tcp_info through tcpi_total_retrans, in native byte order.
        info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
        return {"total_ms": round((final - start) * 1000, 2),
                "connect_ms": round((connected - start) * 1000, 2),
                "wait_ms": round((final - connected) * 1000, 2),
                "edge_ms": round((done - edge) * 1000, 2),
                "srtt_ms": struct.unpack_from("=I", info, 68)[0] / 1000,
                "retrans": struct.unpack_from("=I", info, 100)[0]}
    finally:
        client.close()


def console_flows(pid, addresses):
    # Restrict the kernel query to the public target. Never return endpoints,
    # command lines, byte contents or identifiers outside the sampler.
    require(len(addresses) >= 1)
    targets = " or ".join(f"dst {addr}" for addr in addresses)
    output = command("ss", "-Hntiep", "state", "established", "(", *targets.split(),
                     ")", "and", "dport", "=", ":443")
    rows = {}
    for row in re.split(r"\n(?=\S)", output.strip()):
        if f'"sing-box",pid={pid},' not in row:
            continue
        cookie = re.search(r"\bsk:([0-9a-f]+)\b", row)
        require(cookie and cookie[1] not in rows)
        counters = dict(re.findall(r"\b(bytes_sent|bytes_received):(\d+)", row))
        retrans = re.search(r"\bretrans:\d+/(\d+)", row)
        rows[cookie[1]] = (int(counters.get("bytes_sent", 0)),
                           int(counters.get("bytes_received", 0)),
                           int(retrans[1]) if retrans else 0)
    return rows


def flow_timing(snapshots):
    # A cold TLS handshake, HEAD and subsequent trace normally give three
    # bursts in each direction. Refuse attribution if timestamps are ambiguous.
    keys = {key for _, rows in snapshots for key in rows}
    if len(keys) != 1:
        return {"status": "ambiguous" if keys else "missing"}
    sent, received = [], []
    first_read = None
    previous = (0, 0, 0)
    for t, rows in snapshots:
        if not rows:
            continue
        current = next(iter(rows.values()))
        if any(new < old for new, old in zip(current, previous)):
            return {"status": "reset"}
        if current[0] > previous[0]:
            sent.append(t)
        if current[1] > previous[1]:
            if not received:
                first_read = current[1]
            received.append(t)
        previous = current
    result = {"tx_bursts": len(sent), "rx_bursts": len(received), "retrans": previous[2],
              "first_read_bytes": first_read}
    if len(sent) != 3 or len(received) != 3:
        return dict(result, status="split_or_coalesced")
    if not sent[0] <= received[0] < sent[1] < received[1] < sent[2] <= received[2]:
        return dict(result, status="unordered")
    return dict(result, status="matched", handshake_return_ms=sent[1] - received[0],
                upstream_ms=received[1] - sent[1], response_return_ms=sent[2] - received[1],
                max_gap_ms=max(b[0] - a[0] for a, b in zip(snapshots, snapshots[1:])))


def observe_console_flow(pid, addresses, initial):
    start = time.monotonic()
    snapshots = []
    # A short unrelated connection can finish before the actual probe arrives.
    # Keep looking for competing connections for the entire observation window.
    while time.monotonic() - start < 4:
        active = console_flows(pid, addresses)
        rows = {key: value for key, value in active.items() if key not in initial}
        snapshots.append((round((time.monotonic() - start) * 1000), rows))
        time.sleep(0.025)
    if snapshots[-1][1]:
        return {"status": "incomplete"}
    return flow_timing(snapshots)


def main():
    from concurrent.futures import ThreadPoolExecutor

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int)
    parser.add_argument("--rounds", type=int, default=1)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--console", action="store_true", help="send one anonymous HEAD and trace per round")
    mode.add_argument("--flow", action="store_true", help="observe TCP timing of a separate client benchmark")
    mode.add_argument("--timing-echo", type=int, metavar="COUNT",
                      help="reply to measure_path over an authenticated SSH pipe (2–120 messages)")
    args = parser.parse_args()
    if args.timing_echo is not None:
        require(args.port is None and args.rounds == 1)
        return timing_echo(args.timing_echo)
    require(args.port is not None and 0 < args.port < 65536 and 1 <= args.rounds <= 12)
    connection = os.environ.get("SSH_CONNECTION")
    route = route_identity(connection)
    dev = route[0]
    pid = int(command("systemctl", "show", "-p", "MainPID", "--value", "sing-box"))
    require(pid > 1)
    if args.flow:
        addresses = {ipaddress.ip_address(entry[4][0]) for entry in
                     socket.getaddrinfo(HOST, 443, socket.AF_INET, socket.SOCK_STREAM)}
        require(1 <= len(addresses) <= 8 and all(ip.is_global for ip in addresses))
    first = read_sample(dev, args.port, pid)
    with ThreadPoolExecutor(max_workers=1) as worker:
        for _ in range(args.rounds):
            rows = [first]
            if args.flow:
                initial = console_flows(pid, addresses)
            print("GO", flush=True)
            job = worker.submit(observe_console_flow, pid, addresses, initial) if args.flow else None
            while rows[-1][0] - first[0] < 7:
                if args.console and job is None and rows[-1][0] - first[0] >= 3.5:
                    job = worker.submit(console)
                time.sleep(0.12)
                rows.append(read_sample(dev, args.port, pid))
            require(route_identity(connection) == route)
            result = summarize(rows)
            if args.console or args.flow:
                require(job and job.done())
                result["console" if args.console else "flow"] = job.result()
            print(json.dumps(result), flush=True)
            first = rows[-1]


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"Stopped, invalid exit window ({type(exc).__name__})")
