"""Exercise delegated names and HTTPS locally with temporary keys."""
import asyncio
import json
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

import dns.asyncquery
import dns.message
from observer import Observer, Authority


class TestObserver(unittest.IsolatedAsyncioTestCase):
    async def test_dns_and_tls(self):
        sampler = Observer("probe.test", "127.0.0.1", "::1")
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "test.pem"
            key = Path(tmp) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                            "-subj", "/CN=*.probe.test", "-addext", "subjectAltName=DNS:*.probe.test",
                            "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            client = ssl.create_default_context(cafile=str(cert))
            for family, ip, kind in [("v4", "127.0.0.1", "A"), ("v6", "::1", "AAAA")]:
                name = f"{family}-{uuid4()}.probe.test"
                q = dns.message.make_query(name, kind)
                udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: Authority(sampler), local_addr=(ip, 0))
                self.addCleanup(udp.close)
                server = await asyncio.start_server(lambda r, w: sampler.serve_one(r, w, True), ip, 0, ssl=tls)
                tcp = await asyncio.start_server(lambda r, w: sampler.serve_one(r, w, False), ip, 0)
                async with server, tcp:
                    for method, port in [(dns.asyncquery.udp, udp.get_extra_info("sockname")[1]),
                                         (dns.asyncquery.tcp, tcp.sockets[0].getsockname()[1])]:
                        reply = await method(q, ip, port=port, timeout=2)
                        self.assertEqual(reply.answer[0][0].address, ip)
                    self.assertIsNone(sampler.observation(name, "https://example.org", ip))
                    r, w = await asyncio.open_connection(ip, server.sockets[0].getsockname()[1],
                                                         ssl=client, server_hostname=name)
                    w.write(f"GET /observe HTTP/1.1\r\nHost: {name}\r\nOrigin: http://127.0.0.1:3000\r\n\r\n".encode())
                    data = json.loads((await r.read()).split(b"\r\n\r\n")[1])
                    w.close()
                    await w.wait_closed()
                    self.assertEqual(data["resolvers"], [ip])
                    self.assertTrue(data[kind.lower()])
                    self.assertNotIn(name, sampler.entries)
        self.assertIsNone(sampler.answer(dns.message.make_query("outside.test", "A").to_wire(), "127.0.0.1"))


if __name__ == "__main__":
    unittest.main()
