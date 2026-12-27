"""Rank public test points for a later relay trial. No application traffic or DNS.

The caller verifies the same vendor-published IPv4 endpoints on both hosts.
Use the physical interface on macOS and a verified route on the Linux exit.
The two legs are independent observations, never an end-to-end percentile.
"""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import math
import os
import re
import statistics
import subprocess
import sys


def require(ok):
    if not ok:
        raise ValueError("invalid relay benchmark")


def parse_replies(output, address, count, first):
    """Ignore ICMP errors. Reject ambiguous sequences and incomplete sends."""
    require(20 <= count <= 60 and first in (0, 1))
    stats = re.findall(r"^(\d+) packets transmitted, (\d+) (?:packets )?received\b", output, re.M)
    require(len(stats) == 1 and int(stats[0][0]) == count)
    replies = {}
    for row in output.splitlines():
        match = re.search(r"bytes from ([0-9.]+): icmp_seq=(\d+) .*?time=([0-9.]+) ms", row)
        if not match:
            continue
        index = int(match[2]) - first
        latency = float(match[3])
        require(match[1] == address and 0 <= index < count and index not in replies
                and math.isfinite(latency) and latency >= 0)
        replies[index] = latency
    require(len(replies) == int(stats[0][1]))
    return [replies.get(i) for i in range(count)]


def sample(address, count, interface=None):
    target = ipaddress.IPv4Address(address)
    require(target.is_global and not target.is_multicast and 20 <= count <= 60)
    if sys.platform == "darwin":
        require(interface and re.fullmatch(r"en[0-9]+", interface))
        args = ["/sbin/ping", "-b", interface, "-W", "1000"]
        first = 0
    else:
        require(sys.platform == "linux" and interface is None)
        args = ["ping", "-4", "-W", "1"]
        first = 1
    run = subprocess.run([*args, "-n", "-c", str(count), str(target)], capture_output=True,
                         text=True, timeout=count + 5, env={**os.environ, "LC_ALL": "C"})
    require(run.returncode in (0, 2 if first == 0 else 1))
    return parse_replies(run.stdout, str(target), count, first)


def sample_group(targets, count, interface=None):
    require(1 <= len(targets) <= 4 and len(set(targets)) == len(targets))
    with ThreadPoolExecutor(len(targets)) as pool:
        return list(pool.map(lambda address: sample(address, count, interface), targets))


def leg_summary(rows):
    require(20 <= len(rows) <= 60)
    values = [value for value in rows if value is not None]
    require(all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in values))
    values.sort()
    # A missing reply cannot make a candidate's tail look faster. Use an upper
    # bound on the nearest rank treating missing times as unknown, never zero.
    rank = (95 * len(rows) + 99) // 100
    return {"received": len(values), "sent": len(rows),
            "median_received_ms": round(statistics.median(values), 3) if values else None,
            "p95_upper_ms": values[rank - 1] if len(values) >= rank else None}


def screen(local, exit_leg):
    require(len(local) == len(exit_leg))
    left, right = leg_summary(local), leg_summary(exit_leg)
    complete = left["received"] == right["received"] == len(local)
    return {"access": left, "exit": right,
            "sum_of_medians_ms": round(statistics.median(local) + statistics.median(exit_leg), 3)
            if complete else None}
