"""Loopback-only provider fixtures. Never record request parameters or headers."""
import http.server, json, ssl, threading, urllib.parse
from pathlib import Path

traps = Path("traps.log")
lock = threading.Lock()

def log_trap(msg):
    with lock:
        with traps.open("a") as f:
            f.write(msg + "\n")

class TrapHttpHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        log_trap("plain-http")
        body = b"{}"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TrapHttpHandler)
http_port = http_srv.server_port

class TrustedHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def send_json(self, obj, extra_headers=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        if path == "/redirect-trap":
            log_trap("redirect-trap")
            self.send_json({"trapped": True})
            return
        if path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", f"https://127.0.0.1:{trusted_port}/redirect-trap")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path.startswith("/downgrade/"):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{http_port}/leaked")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path.startswith("/ok-ipwhois/"):
            ip = path.split("/ok-ipwhois/", 1)[1]
            self.send_json({
                "success": True, "ip": ip, "country": "United States", "country_code": "US",
                "region": "California", "city": "San Jose",
                "connection": {"asn": 7922, "org": "Comcast Cable", "isp": "Comcast"},
                "timezone": {"id": "America/Los_Angeles"},
            })
            return
        if path.startswith("/ok-ipinfo/") and path.endswith("/json"):
            ip = path[len("/ok-ipinfo/"):-len("/json")]
            self.send_json({
                "ip": ip, "country": "US", "region": "California", "city": "San Jose",
                "org": "AS7922 Comcast Cable", "timezone": "America/Los_Angeles",
            })
            return
        if path.startswith("/wrong-ip/"):
            self.send_json({"success": True, "ip": "8.8.8.8", "country": "US", "country_code": "US"})
            return
        if path.startswith("/bogon-ip/"):
            self.send_json({"success": True, "ip": "10.0.0.1", "country": "US", "country_code": "US"})
            return
        if path.startswith("/cf-mitigated/"):
            ip = path.split("/cf-mitigated/", 1)[1]
            self.send_json({"success": True, "ip": ip, "country_code": "US"}, {"cf-mitigated": "challenge"})
            return
        if path.startswith("/oversized-cl/"):
            body = b'{"success":true,"ip":"1.1.1.1","pad":"' + (b"a" * 70000) + b'"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass
            return
        if path.startswith("/oversized-chunked/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                chunk = b"a" * 4096
                for _ in range(20):
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass
            return
        if path == "/abuse-ok/api/v2/check":
            ip = qs.get("ipAddress", [""])[0]
            self.send_json({"data": {"ipAddress": ip, "abuseConfidenceScore": 42}})
            return
        if path == "/abuse-wrong/api/v2/check":
            self.send_json({"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 99}})
            return
        if path == "/ipapi-ok":
            ip = qs.get("q", [""])[0]
            self.send_json({
                "ip": ip, "is_datacenter": True, "is_vpn": False, "is_proxy": False,
                "is_tor": False, "is_abuser": False, "asn": {"type": "hosting"},
            })
            return
        if path == "/ipapi-wrong":
            self.send_json({"ip": "8.8.8.8", "is_datacenter": True})
            return
        if path.startswith("/rdap-bootstrap/"):
            target = path.split("/rdap-bootstrap/", 1)[1]
            self.send_response(302)
            self.send_header("Location", f"https://127.0.0.1:{trusted_port}/rdap-target/{target}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path.startswith("/rdap-downgrade/"):
            target = path.split("/rdap-downgrade/", 1)[1]
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{http_port}/rdap-leaked/{target}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path.startswith("/rdap-target/"):
            self.send_json({
                "handle": "APNIC-1-1-1-0",
                "name": "APNIC-LABS",
                "country": "AU",
                "cidr0_cidrs": [{"v4prefix": "1.1.1.0", "length": 24}],
                "status": ["active"],
            })
            return
        if path == "/ipify-v4":
            self.send_json({"ip": "1.1.1.1"})
            return
        if path == "/ipify-v6":
            self.send_json({"ip": "2606:4700:4700::1111"})
            return
        if path == "/ipify-v6-fail":
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/ipify-v6-wrong-family":
            self.send_json({"ip": "1.1.1.1"})
            return
        if path == "/rpki-valid/data/rpki-validation/data.json":
            self.send_json({"data": {"resource":"AS13335", "prefix":"1.1.1.0/24", "status": "valid"}})
            return
        if path == "/rpki-invalid/data/rpki-validation/data.json":
            self.send_json({"data": {"resource":"AS13335", "prefix":"1.1.1.0/24", "status": "invalid_asn"}})
            return
        if path == "/rpki-notfound/data/rpki-validation/data.json":
            self.send_json({"data": {"resource":"AS13335", "prefix":"1.1.1.0/24", "status": "unknown"}})
            return
        if path == "/rpki-notfound-dash/data/rpki-validation/data.json":
            self.send_json({"data": {"resource":"AS13335", "prefix":"1.1.1.0/24", "status": "not-found"}})
            return
        if path == "/rpki-error/data/rpki-validation/data.json":
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

trusted_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TrustedHandler)
trusted_port = trusted_srv.server_port
trusted_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
trusted_ctx.load_cert_chain("trusted_cert.pem", "trusted_key.pem")
trusted_srv.socket = trusted_ctx.wrap_socket(trusted_srv.socket, server_side=True)

untrusted_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TrustedHandler)
untrusted_port = untrusted_srv.server_port
untrusted_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
untrusted_ctx.load_cert_chain("untrusted_cert.pem", "untrusted_key.pem")
untrusted_srv.socket = untrusted_ctx.wrap_socket(untrusted_srv.socket, server_side=True)

for srv in (http_srv, trusted_srv, untrusted_srv):
    threading.Thread(target=srv.serve_forever, daemon=True).start()

print(f"{trusted_port} {untrusted_port} {http_port}", flush=True)
threading.Event().wait()
