"""Browser integration. Public probes require the explicit --live argument."""
import ipaddress
import socket
import struct
import sys
import threading
from playwright.sync_api import expect, sync_playwright


def respond(sock):
    while True:
        try:
            req, address = sock.recvfrom(1024)
        except OSError:
            return
        if not req:
            return
        if len(req) < 20 or req[:2] != b"\x00\x01":
            continue
        cookie = int.from_bytes(req[4:8], "big")
        ip = int(ipaddress.ip_address("1.1.1.1"))
        xor = struct.pack("!HHHHI", 32, 8, 1, 12345 ^ (cookie >> 16), ip ^ cookie)
        sock.sendto(b"\x01\x01\x00\x0c" + req[4:20] + xor, address)


link = sys.stdin.readline().strip()
assert link.startswith("http://127.0.0.1:")
if sys.argv[1:] == ["--live"]:
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=False)
        page = browser.new_page(locale="en-US")
        page.goto(link)
        page.get_by_role("button").click()
        expect(page.get_by_role("status")).to_contain_text("Sampling finished", timeout=25000)
        browser.close()
    sys.exit(0)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, sync_playwright() as pw:
    sock.bind(("127.0.0.1", 0))
    responder = threading.Thread(target=respond, args=(sock,), daemon=True)
    responder.start()
    browser = pw.chromium.launch(args=["--no-proxy-server", "--disable-background-networking"])
    page = browser.new_page(locale="en-US")
    failures = []
    page.on("pageerror", lambda e: failures.append(str(e)))
    page.add_init_script("""
      const Original = window.RTCPeerConnection;
      window.RTCPeerConnection = class extends Original {
        constructor() { super({iceServers:[{urls:'stun:127.0.0.1:%s'}]}); }
      };
    """ % sock.getsockname()[1])

    def serve(route):
        if route.request.url.startswith("http://127.0.0.1:"):
            route.continue_()
        elif route.request.url.startswith("https://"):
            route.fulfill(json={"ip": "8.8.8.8"}, headers={"Access-Control-Allow-Origin": "*"})
        else:
            route.abort()

    page.route("**/*", serve)
    page.goto(link)
    assert "#" not in page.url
    page.get_by_role("button").click()
    expect(page.get_by_role("status")).to_contain_text("Sampling finished", timeout=13000)
    assert not failures, failures
    browser.close()
    sock.sendto(b"", sock.getsockname())
    responder.join(timeout=1)
