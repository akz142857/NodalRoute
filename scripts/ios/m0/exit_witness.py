"""Optional operator-side WSGI handler. Never started by the app or offline tests.

Use a dedicated wildcard TLS domain. Only a server that sees the TCP peer
directly can be a witness. Never trust a client-provided forwarding header.
"""
import ipaddress
import re


def witness(domain, allowed):
    domain = domain.lower()
    peers = frozenset(ipaddress.ip_address(item) for item in allowed)
    if not peers or not re.fullmatch(r"[a-z0-9.-]{3,215}", domain):
        raise ValueError("A dedicated domain and explicit egress allowlist are required")

    def handler(env, respond):
        result = b""
        host = env.get("HTTP_HOST", "").lower()
        match = re.fullmatch(r"([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\." + re.escape(domain), host)
        try:
            peer = ipaddress.ip_address(env["REMOTE_ADDR"])
        except (ValueError, KeyError):
            peer = None
        if (match and peer in peers and env.get("wsgi.url_scheme") == "https"
                and env.get("REQUEST_METHOD") == "GET" and not env.get("QUERY_STRING")
                and env.get("PATH_INFO") == "/.well-known/nodalroute"
                and not any(k in env for k in ("HTTP_FORWARDED", "HTTP_X_FORWARDED_FOR", "HTTP_X_REAL_IP"))):
            result = match[1].encode("ascii")
        respond("200 OK" if result else "403 Forbidden",
                [("Cache-Control", "no-store"), ("Content-Type", "text/plain"),
                 ("Content-Length", str(len(result)))])
        return [result]
    return handler
