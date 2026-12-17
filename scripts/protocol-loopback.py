#!/usr/bin/env python3
"""Exercise CLI outputs with disposable local sing-box peers. No OS proxy, TUN or external DNS."""
import base64
import contextlib
import copy
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid

SB = str(Path(os.environ["NODAL_ROUTE_TEST_SING_BOX"]).resolve())
CLI = str(Path(os.environ.get("NODAL_ROUTE_CLI", "target/debug/nodalroute")).resolve())
IP = "127.0.0.1"
HOST = "test.example.org"
TOKEN = secrets.token_hex(16)
SEEN = []


class Receiver(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        SEEN.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(TOKEN.encode())


def port(udp=False):
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.bind((IP, 0))
        return sock.getsockname()[1]


def pair():
    rows = subprocess.check_output([SB, "generate", "reality-keypair"], text=True).splitlines()
    return [row.split()[-1] for row in rows]


def check(path):
    proc = subprocess.run([SB, "check", "-c", str(path)], capture_output=True)
    if proc.returncode:
        raise RuntimeError(f"kernel check failed for {path.name}")


@contextlib.contextmanager
def run(name, config):
    path = Path(name + ".json")
    path.write_text(json.dumps(config))
    check(path)
    proc = subprocess.Popen([SB, "run", "-c", str(path)], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        time.sleep(.2)
        if proc.poll() is not None:
            raise RuntimeError(name + " exited")
        yield
    finally:
        proc.terminate()
        proc.wait(5)


def compile_node(raw):
    Path("input.txt").write_text(raw)
    proc = subprocess.run([CLI, "compile", "input.txt", "--out", "output.json"], capture_output=True)
    if proc.returncode:
        raise RuntimeError("CLI compilation failed")
    check(Path("output.json"))
    doc = json.loads(Path("output.json").read_text())
    return next(ob for ob in doc["outbounds"] if ob["type"] not in ("direct", "selector"))


def probe(label, node, destination, success=True):
    # Force loopback through the tested outbound. The normal private-IP
    # exception would hit the receiver directly and yield a false positive.
    mixed = port()
    nonce = "/" + secrets.token_hex(8)
    inbound = dict(type="mixed", listen=IP, listen_port=mixed)
    config = dict(inbounds=[inbound], outbounds=[node], route=dict(final=node["tag"]))
    before = len(SEEN)
    with run("client", config):
        result = subprocess.run(["curl", "-q", "--noproxy", "", "--max-time", "4", "-fsS",
                                 "--proxy", f"http://{IP}:{mixed}", f"http://{IP}:{destination}{nonce}"],
                                capture_output=True)
    if success:
        assert result.returncode == 0 and result.stdout == TOKEN.encode(), label + " payload mismatch"
        assert SEEN[before:] == [nonce], label + " missing or duplicate receipt"
    else:
        assert result.returncode != 0 and SEEN[before:] == [], label + " unexpected forward"
    print("PASS", label, "received" if success else "blocked", flush=True)


def observe_trojan_hello(node, destination):
    # A dedicated TLS recorder verifies what the server received. It stops
    # after negotiation and never authenticates or forwards application data.
    observed = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("cert.pem", "key.pem")
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.set_servername_callback(lambda sock, name, context: observed.append(name))
    with socket.socket() as listener:
        listener.bind((IP, 0))
        listener.listen(1)
        listener.settimeout(5)

        def receive():
            conn, _ = listener.accept()
            with ctx.wrap_socket(conn, server_side=True) as tls:
                observed.append(tls.selected_alpn_protocol())
                tls.recv(1)

        thread = threading.Thread(target=receive, daemon=True)
        thread.start()
        probe("Trojan TLS recorder", dict(node, server_port=listener.getsockname()[1]),
              destination, False)
        thread.join(6)
        assert observed == [HOST, "http/1.1"], "Trojan SNI/ALPN mismatch"
        print("PASS Trojan server observed SNI and negotiated ALPN", flush=True)


def main():
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-subj", f"/CN={HOST}", "-days", "1",
                    "-addext", f"subjectAltName=DNS:{HOST}", "-keyout", "key.pem",
                    "-out", "cert.pem"], check=True, capture_output=True)
    receiver = http.server.ThreadingHTTPServer((IP, 0), Receiver)
    fallback = port()
    threading.Thread(target=receiver.serve_forever, daemon=True).start()
    # macOS system Python can ship LibreSSL without TLS 1.3.
    decoy = subprocess.Popen(["openssl", "s_server", "-tls1_3", "-groups", "X25519",
                             "-accept", f"{IP}:{fallback}", "-cert", "cert.pem", "-key", "key.pem",
                             "-alpn", "h2,http/1.1", "-www"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        exercise(receiver, fallback)
    finally:
        decoy.terminate()
        decoy.wait(5)
        receiver.shutdown()


def exercise(receiver, fallback):
    private, public = pair()
    user = str(uuid.uuid4())
    sid = "1020aa"
    password = secrets.token_hex(12)
    v, t, h, a = port(), port(), port(True), port()
    tls = dict(enabled=True, certificate_path="cert.pem", key_path="key.pem")
    reality = dict(enabled=True, server_name=HOST, reality=dict(enabled=True, private_key=private,
                   short_id=[sid], handshake=dict(server=IP, server_port=fallback)))
    flow = "xtls-rprx-vision"
    peers = [dict(type="vless", tag="v", listen=IP, listen_port=v, tls=reality, users=[dict(uuid=user, flow=flow)]),
             dict(type="trojan", tag="t", listen=IP, listen_port=t, tls=dict(tls, alpn=["http/1.1"]), users=[dict(password=password)]),
             dict(type="hysteria2", tag="h", listen=IP, listen_port=h, tls=tls, users=[dict(password=password)]),
             dict(type="anytls", tag="a", listen=IP, listen_port=a, tls=tls, users=[dict(name="user", password=password)])]
    links = [
        f"vless://{user}@{IP}:{v}?security=reality&pbk={public}&sid={sid}&sni={HOST}&flow={flow}#Test",
        f"trojan://{password}@{IP}:{t}?peer={HOST}&alpn=h2%2Chttp%2F1.1#Test",
        f"hy2://{password}@{IP}:{h}?sni={HOST}#Test",
        f"anytls://{password}@{IP}:{a}?sni={HOST}&insecure=1#Test",
    ]
    yaml = [dict(type="vless", uuid=user, flow=flow, sni=HOST, **{"reality-opts": {"public-key": public, "short-id": sid}}),
            dict(type="trojan", password=password, sni=HOST, alpn=["h2", "http/1.1"]),
            dict(type="hysteria2", password=password, sni=HOST),
            dict(type="anytls", password=password, sni=HOST, **{"skip-cert-verify": True})]
    with run("peers", dict(inbounds=peers, outbounds=[dict(type="direct", tag="local")])):
        for i, link in enumerate(links):
            raw = compile_node(link)
            protocol = raw["type"]
            yaml_node = dict(yaml[i], name="Test", server=IP, port=[v, t, h, a][i])
            variants = ["proxies:\n  - " + json.dumps(yaml_node),
                        base64.b64encode(link.encode()).decode(), "shadowrocket://add/" + link]
            if i == 0:
                variants.append(link.replace("security=reality&pbk=", "public-key=").replace("sid=", "short-id=").replace("flow=" + flow, "xtls=2"))
            if i == 2:
                variants.append(link.replace("hy2://", "hysteria2://"))
            for variant in variants:
                assert compile_node(variant) == raw, protocol + " variants differ"
            if i == 0:
                assert raw["tls"]["utls"]["fingerprint"] == "chrome"
            else:
                # Trust only the ephemeral fixture certificate, keeping hostname verification on.
                raw["tls"]["certificate_path"] = "cert.pem"
            if i == 1:
                assert raw["tls"]["alpn"] == ["h2", "http/1.1"]
                observe_trojan_hello(raw, receiver.server_port)
            if i == 2:
                assert compile_node(f"hysteria2://{password}@{IP}?sni={HOST}")["server_port"] == 443
            probe(protocol, raw, receiver.server_port)
            bad = copy.deepcopy(raw)
            if i == 0:
                bad["tls"]["reality"]["public_key"] = pair()[1]
                probe("wrong Reality key", bad, receiver.server_port, False)
            else:
                bad["tls"]["server_name"] = "mismatch.example.org"
                probe(protocol + " wrong certificate", bad, receiver.server_port, False)
                probe(protocol + " bad credentials", dict(raw, password="invalid"), receiver.server_port, False)
            if i == 2:
                probe("unreachable UDP", dict(raw, server_port=port(True)), receiver.server_port, False)
    print("Verified receiver requests:", len(SEEN))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        os.chdir(temp)
        main()
