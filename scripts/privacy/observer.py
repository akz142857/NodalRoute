"""Standalone test-zone authority + HTTPS observation endpoint. Python 3.11+, dnspython."""
import argparse
import asyncio
import ipaddress
import json
import re
import ssl
import struct
import time
from collections import OrderedDict
from contextlib import suppress

import dns.flags
import dns.message
import dns.rrset
import dns.exception


class Observer:
    def __init__(self, zone, ipv4, ipv6):
        self.zone = zone.lower().rstrip(".")
        self.targets = {"A": str(ipaddress.IPv4Address(ipv4)), "AAAA": str(ipaddress.IPv6Address(ipv6))}
        self.host = re.compile(r"v[46]-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\." + re.escape(self.zone))
        self.entries = OrderedDict()

    def expire(self):
        while self.entries and next(iter(self.entries.values()))[0] <= time.monotonic():
            self.entries.popitem(last=False)

    def answer(self, wire, peer):
        if len(wire) > 1232:
            return None
        try:
            query = dns.message.from_wire(wire)
        except (dns.exception.DNSException, ValueError):
            return None
        if query.flags & dns.flags.QR or query.opcode() or len(query.question) != 1:
            return None
        q = query.question[0]
        name = str(q.name).rstrip(".").lower()
        if q.rdclass != 1 or not self.host.fullmatch(name):
            return None
        response = dns.message.make_response(query, recursion_available=False)
        response.flags |= dns.flags.AA
        self.expire()
        kind = dns.rdatatype.to_text(q.rdtype)
        if kind in self.targets:
            if name not in self.entries and len(self.entries) < 4096:
                self.entries[name] = (time.monotonic() + 30, set(), set())
            if name in self.entries:
                _, ips, types = self.entries[name]
                if len(ips) < 16:
                    ips.add(peer)
                types.add(kind)
            if kind == ("A" if name.startswith("v4-") else "AAAA"):
                response.answer.append(dns.rrset.from_text(name + ".", 0, "IN", kind, self.targets[kind]))
        return response.to_wire(max_size=1232)

    def observation(self, host, origin, peer):
        if not self.host.fullmatch(host) or not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", origin):
            return None
        self.expire()
        _, ips, types = self.entries.pop(host, (0, set(), set()))
        return dict(ip=peer, resolvers=sorted(ips), a="A" in types, aaaa="AAAA" in types)

    async def serve_one(self, reader, writer, secure):
        peer = writer.get_extra_info("peername")[0]
        try:
            async with asyncio.timeout(4):
                if secure:
                    lines = (await reader.readuntil(b"\r\n\r\n")).decode("ascii").split("\r\n")
                    if lines[0] != "GET /observe HTTP/1.1":
                        return
                    headers = {}
                    for line in lines[1:-2]:
                        key, value = line.split(":", 1)
                        if key.lower() in headers:
                            return
                        headers[key.lower()] = value.strip()
                    origin = headers.get("origin", "")
                    value = self.observation(headers.get("host", ""), origin, peer)
                    if value is None:
                        return
                    body = json.dumps(value).encode()
                    writer.write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                  "Cache-Control: no-store\r\nConnection: close\r\n"
                                  f"Access-Control-Allow-Origin: {origin}\r\n"
                                  f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
                else:
                    size = int.from_bytes(await reader.readexactly(2), "big")
                    if size > 1232:
                        return
                    answer = self.answer(await reader.readexactly(size), peer)
                    if answer:
                        writer.write(struct.pack("!H", len(answer)) + answer)
                await writer.drain()
        except (OSError, ValueError, EOFError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), 1)


class Authority(asyncio.DatagramProtocol):
    def __init__(self, observer):
        self.observer = observer

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        answer = self.observer.answer(data, addr[0])
        if answer:
            self.transport.sendto(answer, addr)


async def run(args):
    observer = Observer(args.zone, args.ipv4, args.ipv6)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(args.cert, args.key)
    loop = asyncio.get_running_loop()
    for ip in observer.targets.values():
        await loop.create_datagram_endpoint(lambda: Authority(observer), local_addr=(ip, args.dns_port))
    dns_tcp = await asyncio.start_server(lambda r, w: observer.serve_one(r, w, False),
                                         list(observer.targets.values()), args.dns_port)
    https = await asyncio.start_server(lambda r, w: observer.serve_one(r, w, True),
                                       list(observer.targets.values()), args.https_port,
                                       ssl=tls, ssl_handshake_timeout=4, limit=8192)
    async with dns_tcp, https:
        while True:
            await asyncio.sleep(5)
            observer.expire()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for flag in ("zone", "ipv4", "ipv6", "cert", "key"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--dns-port", type=int, default=5353)
    parser.add_argument("--https-port", type=int, default=8443)
    asyncio.run(run(parser.parse_args()))
