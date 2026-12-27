"""Opt-in diagnostic. Compare a single normal Chrome navigation with the built-in
anonymous check. No saved browser profile, response logs or challenge interaction.
Requires installed Google Chrome, Python Playwright and NR_BENCH_PROXY_PORT.
Run from the repository root. Only the two built-in Claude URLs are test targets.
"""
import ipaddress
import json
import os
import subprocess
import sys
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

HOME = "https://claude.ai/"
TRACE = HOME + "cdn-cgi/trace"
TEST = "ai::endpoint_tests::compare_browser_exit"


def test_binary():
    build = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "-p", "net-probe", "--lib",
         "--no-run", "--message-format=json"],
        capture_output=True, text=True, check=True,
    )
    return next(row["executable"] for row in map(json.loads, build.stdout.splitlines())
                if row.get("executable") and row["target"]["name"] == "net_probe")


def observe(port):
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=False,
                                     proxy={"server": f"http://127.0.0.1:{port}"})
        try:
            context = browser.new_context(accept_downloads=False)
            page = context.new_page()
            session = context.new_cdp_session(page)
            session.send("Network.enable")
            sockets = {}

            def remember(response):
                if response and response["url"] in (TRACE, HOME):
                    sockets.setdefault(response["url"], response.get("connectionId"))

            def document(event):
                if event["type"] == "Document":
                    remember(event["response"])

            def redirect(event):
                if event["type"] == "Document":
                    remember(event.get("redirectResponse"))

            session.on("Network.responseReceived", document)
            session.on("Network.requestWillBeSent", redirect)
            trace = page.goto(TRACE, wait_until="commit", timeout=15000)
            if not trace or trace.status != 200 or trace.url != TRACE or trace.header_value("cf-mitigated"):
                raise SystemExit("Browser exit check unavailable. Comparison stopped.")
            trace_body = trace.text()
            if len(trace_body) >= 8192:
                raise SystemExit("Unexpected trace size. Comparison stopped.")
            fields = [line.split("=", 1) for line in trace_body.splitlines() if "=" in line]
            hosts = [v for k, v in fields if k == "h"]
            addresses = [v for k, v in fields if k == "ip"]
            if hosts != ["claude.ai"] or len(addresses) != 1:
                raise SystemExit("Ambiguous exit. Comparison stopped.")
            parsed_ip = ipaddress.ip_address(addresses[0])
            if not parsed_ip.is_global or parsed_ip.is_multicast:
                raise SystemExit("Ambiguous exit. Comparison stopped.")
            home = page.goto(HOME, wait_until="commit", timeout=15000)
            if not home:
                raise SystemExit("No browser response.")
            initial = home.request
            while initial.redirected_from is not None:
                initial = initial.redirected_from
            first = initial.response()
            if not first or first.url != HOME:
                raise SystemExit("Could not identify original document response.")
            first_challenge = first.header_value("cf-mitigated") == "challenge"
            final = urlsplit(home.url)
            same_origin = final.scheme == "https" and final.netloc == "claude.ai"
            login = same_origin and final.path.rstrip("/") == "/login"
            challenge = home.header_value("cf-mitigated") == "challenge"
            redirected = home.request.redirected_from is not None or home.url != HOME
            loaded = "not_checked"
            if home.status == 200 and not challenge and not redirected:
                page.wait_for_load_state("domcontentloaded", timeout=15000)
                loaded = page.url == HOME
            same = (sockets[TRACE] == sockets[HOME] if sockets.get(TRACE) and sockets.get(HOME)
                    else "unknown")
            print(f"Chrome {browser.version} first_http={first.status} first_challenge={first_challenge} "
                  f"final_http={home.status} final_challenge={challenge} same_origin={same_origin} login_path={login} "
                  f"same_socket={same} redirected={redirected} dom_ready={loaded}", flush=True)
            if any(r.status == 429 or r.header_value("retry-after") for r in (first, home)):
                raise SystemExit("Server requested a pause. Comparison stopped.")
            return addresses[0]
        finally:
            browser.close()


def main():
    port = int(os.environ["NR_BENCH_PROXY_PORT"])
    if not 0 < port <= 65535:
        raise SystemExit("Invalid loopback port.")
    binary = test_binary()
    address = observe(port)
    result = subprocess.run(
        [binary, TEST, "--exact", "--ignored", "--nocapture"],
        input=address + "\n", text=True, capture_output=True, timeout=60,
    )
    if "exit mismatch" in result.stderr:
        raise SystemExit("Exit changed. Do not compare these responses.")
    if result.returncode:
        raise SystemExit("No valid paired application response.")
    print(next(line for line in result.stdout.splitlines() if line.startswith("PROBE ")))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never print browser errors that may embed page content or URLs.
        sys.exit(f"Comparison failed ({type(exc).__name__}).")
