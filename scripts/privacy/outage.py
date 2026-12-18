"""Isolated macOS guard drill. All endpoints are local. No TUN or firewall changes."""
import contextlib
import errno
import json
import os
from pathlib import Path
import socket
import socketserver
import select
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
SING = os.environ.get("NODAL_ROUTE_TEST_SING_BOX", "/Applications/NodalRoute.app/Contents/MacOS/sing-box")


def direct(ports, seq):
    blocked = 0
    for addr, tcp, udp in ports:
        family = socket.AF_INET6 if ":" in addr else socket.AF_INET
        for kind, port, payload in [
            (socket.SOCK_STREAM, tcp, b"direct"),
            (socket.SOCK_DGRAM, udp, b"udp"),
            (socket.SOCK_DGRAM, udp, b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x05probe\x07invalid\0\0\x01\0\x01"),
        ]:
            try:
                with socket.socket(family, kind) as conn:
                    conn.settimeout(1)
                    if kind == socket.SOCK_STREAM:
                        conn.connect((addr, port))
                        conn.sendall(payload + seq)
                    else:
                        packet = seq + payload if payload == b"udp" else seq.rjust(2, b"0")[-2:] + payload[2:]
                        conn.sendto(packet, (addr, port))
            except OSError as err:
                if err.errno not in (errno.EPERM, errno.EACCES):
                    raise
                blocked += 1
    return blocked


def tunnel(proxy, addr, target):
    conn = socket.create_connection(("127.0.0.1", proxy), timeout=1)
    host = f"[{addr}]" if ":" in addr else addr
    conn.sendall(f"CONNECT {host}:{target} HTTP/1.1\r\nHost: {host}:{target}\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = conn.recv(1024)
        if not chunk or len(head) > 8192:
            conn.close()
            raise ConnectionError()
        head += chunk
    if b" 200 " not in head:
        conn.close()
        raise ConnectionError()
    return conn


def worker():
    proxy, ports = json.loads(sys.stdin.readline())
    assert os.environ["ALL_PROXY"] == f"socks5h://127.0.0.1:{proxy}"
    old = {}
    # Keep sampling through the exact kill / relaunch windows as well as the
    # synchronized checkpoints. A worker exception or a missing sample fails the run.
    stop = threading.Event()
    times = []
    sampled = threading.Condition()
    def monitor():
        while not stop.is_set():
            assert direct(ports, str(len(times)).encode()) == 6
            with sampled:
                times.append(time.monotonic())
                sampled.notify_all()
            stop.wait(0.025)
    thread = threading.Thread(target=monitor, daemon=True)
    thread.start()
    with sampled:
        assert sampled.wait_for(lambda: len(times) > 0, timeout=2)
    for command in sys.stdin:
        seq = command.strip().encode()
        assert direct(ports, seq) == 6
        status = []
        for addr, tcp, _ in ports:
            for existing in [True, False]:
                conn = old.get(addr) if existing else None
                try:
                    if conn is None:
                        conn = tunnel(proxy, addr, tcp)
                    conn.sendall(b"via" + seq)
                    reply = b""
                    while len(reply) < 3 + len(seq):
                        data = conn.recv(128)
                        if not data:
                            raise ConnectionError("tunnel closed")
                        reply += data
                    assert reply == b"via" + seq
                    status.append(True)
                    if existing:
                        old[addr] = conn
                    else:
                        conn.close()
                except OSError:
                    status.append(False)
                    if conn:
                        conn.close()
                    if existing:
                        old.pop(addr, None)
        assert thread.is_alive()
        print(json.dumps(status), flush=True)
    with sampled:
        count = len(times)
        assert sampled.wait_for(lambda: len(times) > count, timeout=2)
    stop.set()
    thread.join(timeout=2)
    assert not thread.is_alive() and len(times) >= 2
    print(json.dumps(times), flush=True)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(256)
            if not data:
                return
            if not data.startswith(b"via"):
                self.server.direct.append(data)
            self.request.sendall(data)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.direct.append(self.request[0])


def endpoints(stack):
    ports, seen = [], []
    for addr, family in [("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)]:
        row = [addr]
        for base, handler in [(socketserver.ThreadingTCPServer, Echo), (socketserver.UDPServer, UDP)]:
            server = type("Server", (base,), {"address_family": family, "daemon_threads": True})
            svc = stack.enter_context(server((addr, 0), handler))
            svc.direct = seen
            threading.Thread(target=svc.serve_forever, args=(0.05,), daemon=True).start()
            stack.callback(svc.shutdown)
            row.append(svc.server_address[1])
        ports.append(row)
    return ports, seen


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def launch(stack, tmp, listen, node=None):
    outbound = {"type": "socks", "server": "127.0.0.1", "server_port": node, "version": "5"} if node else {"type": "direct"}
    path = Path(tmp) / f"{listen}.json"
    path.write_text(json.dumps({"log": {"level": "error"}, "inbounds": [
        {"type": "mixed", "listen": "127.0.0.1", "listen_port": listen}], "outbounds": [outbound]}))
    p = subprocess.Popen([SING, "run", "-c", path], cwd=tmp, stderr=subprocess.DEVNULL)
    stack.callback(p.wait, timeout=4)
    stack.callback(p.kill)
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline and p.poll() is None:
        try:
            socket.create_connection(("127.0.0.1", listen), 0.2).close()
            return p
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("Disposable sing-box did not start")


def main():
    with contextlib.ExitStack() as stack:
        ports, direct_seen = endpoints(stack)
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        proxy, upstream = port(), port()
        assert proxy != upstream
        node = launch(stack, tmp, upstream)
        kernel = launch(stack, tmp, proxy, upstream)
        child = subprocess.Popen([ROOT / "target/debug/nodalroute", "guard-run", "--proxy-port", str(proxy),
                                  "--", sys.executable, "-B", __file__, "worker"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        stack.callback(child.wait, timeout=4)
        stack.callback(child.kill)
        print(json.dumps([proxy, ports]), file=child.stdin, flush=True)
        total = 0

        def check(name, expected):
            nonlocal total
            for _ in range(4):
                total += 1
                print(total, file=child.stdin, flush=True)
                assert select.select([child.stdout], [], [], 12)[0], name
                response = child.stdout.readline()
                assert response, (name, child.poll())
                got = json.loads(response)
                assert got == [expected] * 4, (name, got)
                assert not direct_seen, name
            print(name, "OK")

        check("connected", True)
        node.kill()
        node.wait(timeout=3)
        check("node down", False)
        launch(stack, tmp, upstream)
        check("node restored", True)
        kernel.kill()
        kernel.wait(timeout=3)
        check("kernel down", False)
        launch(stack, tmp, proxy, upstream)
        check("kernel restored", True)
        child.stdin.close()
        times = json.loads(child.stdout.readline())
        gap = max(b-a for a,b in zip(times, times[1:]))
        assert gap < 0.25, "insufficient monitor coverage"
        print(len(times)*6, "concurrent attempts denied, max sample interval (ms)", round(gap*1000))
        assert child.wait(timeout=3) == 0
        assert not direct_seen
        assert direct(ports, b"control") == 0
        time.sleep(0.2)
        assert len(direct_seen) == 6, "unrestricted control must reach every collector"
        print(total, "epochs,", total * 6, "direct attempts denied, controls reached all collectors")


if __name__ == "__main__":
    worker() if len(sys.argv) > 1 else main()
