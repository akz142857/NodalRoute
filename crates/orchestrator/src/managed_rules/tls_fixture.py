"""Ephemeral loopback-only HTTPS server for the Rust managed rules test."""
import http.server
from pathlib import Path
import ssl
import time


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.protocol_version = "HTTP/1.1"
        self.close_connection = False
        fail = self.headers.get("Host") == "profile.example.org" and Path("fail-head").exists()
        self.send_response(503 if fail else 200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/demo.git/info/refs", "/demo.git/HEAD"):
            body = (b"ref: refs/heads/main\n" if path.endswith("/HEAD")
                    else b"1234567890123456789012345678901234567890\trefs/heads/main\n")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path in ("/start", "/nodes", "/other", "/slow"):
            ua = self.headers.get("User-Agent", "")
            with Path("requests").open("a") as stream:
                print(path, ua, file=stream)
            if path == "/slow":
                time.sleep(1)
                return
            if path == "/nodes":
                if Path("delay").exists():
                    Path("inflight").touch()
                    time.sleep(.25)
                body = (Path("nodes").read_bytes() if ua == "Shadowrocket/2070"
                        else b"proxies: [{name: normal, type: socks5, server: localhost, port: 9000}]")
                if ua != "Shadowrocket/2070" and Path("ordinary").exists():
                    body = Path("ordinary").read_bytes()
                self.send_response(200)
                if Path("usage").exists():
                    self.send_header("Subscription-Userinfo", Path("usage").read_text().strip())
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(302)
            self.send_header("Location", "/nodes" if path == "/start" else
                             "https://another.example.org/private?secret")
        elif path == "/redirect.srs":
            self.send_response(302)
            self.send_header("Location", "/unexpected.srs")
        elif path == "/unexpected.srs":
            Path("followed").touch()
            self.send_response(200)
        elif path == "/oversized.srs":
            self.send_response(200)
            self.send_header("Content-Length", str(2**24 + 1))
        elif path == "/chunked.srs":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for _ in range(257):
                    self.wfile.write(b"10000\r\n" + b"x" * 65536 + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            except (BrokenPipeError, ConnectionResetError):
                pass  # Expected after crossing the size limit.
            return
        elif path == "/truncated.srs":
            self.send_response(200)
            self.send_header("Content-Length", "200")
        elif path == "/slow.srs":
            time.sleep(1)
            return
        elif path == "/unrequested-304.srs":
            self.send_response(304)
        else:
            if Path("hold").exists():
                Path("seen").touch()
                for _ in range(200):
                    if not Path("hold").exists():
                        break
                    time.sleep(0.01)
            if self.headers.get("If-None-Match") == '"sample"':
                Path("matched-etag").touch()
                self.send_response(304)
            else:
                self.send_response(200)
                self.send_header("ETag", '"sample"')
                self.send_header("Content-Length", str(Path("test.srs").stat().st_size))
                self.end_headers()
                self.wfile.write(Path("test.srs").read_bytes())
                return
        self.end_headers()


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("cert.pem", "key.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
print(server.server_port, flush=True)
server.serve_forever()
