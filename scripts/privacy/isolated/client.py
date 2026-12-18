"""Run inside the disposable client network namespace only."""
import concurrent.futures
import itertools
import socket
import subprocess
import threading
import time
import dns.message
import dns.flags
import dns.query

TARGETS = ["198.51.100.20", "2001:db8:42::20"]
sequence = itertools.count()
native = {}
stopped = threading.Event()


def call(*args):
    return subprocess.check_output(args, text=True)


def tcp(ip):
    conn = socket.create_connection((ip, 9443), timeout=0.6)
    conn.settimeout(0.6)
    return conn


def exchange(conn):
    data = str(next(sequence)).encode() + b"\n"
    conn.sendall(data)
    return conn.recv(200) == data


def attempt(ip, mode):
    try:
        if mode == "dns":
            query = dns.message.make_query(f"{next(sequence)}.probe.test.", "AAAA" if ":" in ip else "A")
            reply = dns.query.udp(query, ip, timeout=0.5)
            return bool(reply.flags & dns.flags.AA and reply.answer)
        if mode == "udp":
            with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM) as conn:
                conn.settimeout(0.5)
                conn.connect((ip, 9999))
                data = str(next(sequence)).encode()
                conn.send(data)
                return conn.recv(100) == data
        if mode == "old":
            return exchange(native[ip])
        with tcp(ip) as conn:
            return exchange(conn)
    except (OSError, dns.exception.Timeout):
        return False


def check(label, expect, old=False):
    modes = ["tcp", "udp", "dns"] + (["old"] if old else [])
    pairs = list(itertools.product(TARGETS, modes))
    with concurrent.futures.ThreadPoolExecutor(len(pairs)) as pool:
        results = list(pool.map(lambda p: attempt(*p), pairs))
    assert all(v == expect for v in results), (label, list(zip(pairs, results)))
    print(label, len(results), "delivered" if expect else "blocked", flush=True)


def monitor():
    # Numbered datagrams keep running through device deletion and recreation.
    epochs = []
    while not stopped.is_set():
        epochs.append(time.monotonic())
        for ip in TARGETS:
            with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM) as conn:
                try:
                    conn.sendto(str(next(sequence)).encode(), (ip, 9999))
                except PermissionError:
                    pass
        stopped.wait(.02)
    return epochs


for address in TARGETS:
    native[address] = tcp(address)
check("unlocked control", True, True)
call("nft", "-f", "/tmp/lock.nft")
check("lock before tunnel", False, True)
for conn in native.values():
    conn.close()
print("BEGIN CAPTURE", flush=True)
assert input() == "go"
with concurrent.futures.ThreadPoolExecutor(1) as pool:
    task = pool.submit(monitor)
    try:
        for cycle in range(2):
            call("/bin/sh", "/tmp/tunnel.sh")
            check("tunnel up", True)
            for address in TARGETS:
                native[address] = tcp(address)
                assert exchange(native[address])
            call("ip", "link", "del", "wg0")
            for address in TARGETS:
                assert "dev eth0" in call("ip", "route", "get", address)
            check("kernel route fallback", False, True)
            for conn in native.values():
                conn.close()
    finally:
        stopped.set()
    times = task.result()
    assert len(times) > 20
    gap = max(b-a for a,b in zip(times,times[1:]))
    assert gap < 0.25, "monitor coverage gap"
    print("samples", len(times), "max gap ms", round(1000 * gap), flush=True)
print("END CAPTURE", flush=True)
assert input() == "release"
call("nft", "delete", "table", "inet", "nodalroute")
check("release control", True)
