"""Test peer. Both physical and tunnel routes terminate on the same collectors."""
import asyncio
import dns.message
import dns.rrset
import dns.flags


class Collector(asyncio.DatagramProtocol):
    def __init__(self, nameserver):
        self.nameserver = nameserver

    def connection_made(self, transport):
        self.sock = transport

    def datagram_received(self, data, addr):
        if self.nameserver:
            query = dns.message.from_wire(data)
            response = dns.message.make_response(query)
            response.flags |= dns.flags.AA
            q = query.question[0]
            rr = "AAAA" if q.rdtype == 28 else "A"
            response.answer.append(dns.rrset.from_text(q.name, 0, "IN", rr, "2001:db8:7::1" if rr == "AAAA" else "198.51.100.1"))
            data = response.to_wire()
        self.sock.sendto(data, addr)


async def echo(reader, writer):
    try:
        while data := await reader.readline():
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def main():
    for host in ["198.51.100.20", "2001:db8:42::20"]:
        await asyncio.start_server(echo, host, 9443)
        for port in (53, 9999):
            await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: Collector(port == 53), local_addr=(host, port))
    print("READY", flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
