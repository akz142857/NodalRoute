package libbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/sing-box/internal/m0peer"
)

// A free TCP port need not be free for UDP. Reserve both before handing
// the address to a test. Only retry port collisions, never transport errors.
func dualLoopback(t *testing.T) (net.Listener, *net.UDPConn) {
	t.Helper()
	for range 16 {
		tcp, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := tcp.Addr().(*net.TCPAddr).Port
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			t.Cleanup(func() { udp.Close(); tcp.Close() })
			return tcp, udp
		}
		tcp.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
	t.Fatal("no available loopback TCP/UDP pair")
	return nil, nil
}

func TestM0RemoteDualStack(t *testing.T) {
	var key [16]byte
	rand.Read(key[:])
	l, u := dualLoopback(t)
	defer l.Close()
	peer := &m0peer.Handler{Scenario: "protocols"}
	done := make(chan error, 1)
	go func() { done <- peer.Serve(l, key[:]) }()
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	udpCtx, stopUDP := context.WithCancel(context.Background())
	udpDone := make(chan error, 1)
	go func() { udpDone <- peer.ServeUDP(udpCtx, u, key[:]) }()
	defer func() { stopUDP(); u.Close(); <-udpDone }()
	c := new(Channel)
	host := netip.MustParseAddr("127.0.0.1")
	profile := compileTestProfile(t, host, port, key[:])
	if _, err := c.StartRemote(host.As4(), port, key[:], true, profile); err == nil {
		t.Fatal("public API accepted loopback")
	}
	bad := key
	bad[0] ^= 1
	if _, err := c.startProbe(host, port, bad[:], true); err == nil {
		t.Fatal("unauthenticated start")
	}
	id, err := c.startCompiled(host, port, key[:], true, profile)
	if err != nil {
		t.Fatal("authenticated start failed", err)
	}

	if err := c.Send(id, frame(M0Fixture(4))); err == nil {
		t.Fatal("probe accepted offline DNS")
	}
	ctx, client := packetClient(t, c, id)
	tcpRoundTrip := func(v tcpip.NetworkProtocolNumber, addr tcpip.Address, code byte) {
		t.Helper()
		conn, err := gonet.DialContextTCP(ctx, client, tcpip.FullAddress{NIC: 1, Addr: addr, Port: 41001}, v)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		var msg, reply [20]byte
		copy(msg[:], "NRB2")
		msg[3] = code
		rand.Read(msg[4:])
		if _, err = conn.Write(msg[:]); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(conn, reply[:]); err != nil {
			t.Fatal(err)
		}
		msg[3]++
		if msg != reply {
			t.Fatal("wrong TCP reply")
		}
	}
	checkDatagrams(t, client, tcpRoundTrip)
	v4 := tcpip.AddrFrom4([4]byte{192, 0, 2, 42})
	tcpRoundTrip(ipv4.ProtocolNumber, v4, '8')
	if err = <-done; err != nil || peer.Ready.Load() != 1 || peer.Verified.Load() != 1 || peer.TCP6.Load() != 1 ||
		peer.UDP4.Load() != 1 || peer.UDP6.Load() != 1 || peer.DNS4.Load() != 1 || peer.DNS6.Load() != 1 {
		t.Fatal("missing peer evidence")
	}
}

func checkDatagrams(t *testing.T, client *stack.Stack, tcpRoundTrip func(tcpip.NetworkProtocolNumber, tcpip.Address, byte)) {
	t.Helper()
	v4 := tcpip.AddrFrom4([4]byte{192, 0, 2, 42})
	v6 := tcpip.AddrFrom16(netip.MustParseAddr("2001:db8::42").As16())
	for _, ip := range []struct {
		v      tcpip.NetworkProtocolNumber
		addr   tcpip.Address
		qtype  uint16
		answer string
	}{
		{ipv4.ProtocolNumber, v4, dns.TypeA, "203.0.113.42"},
		{ipv6.ProtocolNumber, v6, dns.TypeAAAA, "2001:db8:1::42"},
	} {
		if tcpRoundTrip != nil {
			tcpRoundTrip(ip.v, ip.addr, '2')
		}
		for _, dstPort := range []uint16{41001, 53} {
			tcpAddr := tcpip.FullAddress{NIC: 1, Addr: ip.addr, Port: dstPort}
			sock, err := gonet.DialUDP(client, nil, &tcpAddr, ip.v)
			if err != nil {
				t.Fatal(err)
			}
			defer sock.Close()
			sock.SetDeadline(time.Now().Add(3 * time.Second))
			msg := make([]byte, 20)
			copy(msg, "NRU0")
			rand.Read(msg[4:])
			var q dns.Msg
			if dstPort == 53 {
				q.SetQuestion("0123456789abcdef0123456789abcdef.m0b.test.", ip.qtype)
				msg, err = q.Pack()
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err = sock.Write(msg); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 1024)
			n, err := sock.Read(reply)
			if err != nil {
				t.Fatal(ip.v, dstPort, err)
			}
			if dstPort == 53 {
				var resp dns.Msg
				if resp.Unpack(reply[:n]) != nil || !resp.Response || resp.Id != q.Id || len(resp.Answer) != 1 ||
					resp.Answer[0].Header().Rrtype != ip.qtype || !bytes.HasSuffix([]byte(resp.Answer[0].String()), []byte(ip.answer)) {
					t.Fatal("unexpected DNS answer")
				}
			} else {
				msg[3] = '1'
				if !bytes.Equal(msg, reply[:n]) {
					t.Fatal("unexpected datagram")
				}
			}
		}
		t.Log("UDP challenge and DNS verified", ip.answer)
	}
}

func TestM0ProbeScope(t *testing.T) {
	p := make([]byte, 40)
	p[0], p[3], p[9], p[32] = 0x45, 40, 6, 0x50
	copy(p[12:], []byte{192, 0, 2, 1, 192, 0, 2, 42})
	binary.BigEndian.PutUint16(p[20:], 51000)
	binary.BigEndian.PutUint16(p[22:], 41001)
	if !probeFrame(p, false, false) || probeFrame(p, true, false) {
		t.Fatal("probe direction")
	}
	for _, i := range []int{0, 3, 6, 7, 9, 12, 19, 22, 23, 32} {
		bad := bytes.Clone(p)
		bad[i] ^= 1
		if i == 32 {
			bad[i] = 0x40
		}
		if probeFrame(bad, false, false) {
			t.Fatalf("accepted invalid field %d", i)
		}
	}
	for _, ip := range [][4]byte{{0, 0, 0, 0}, {127, 0, 0, 1}, {192, 0, 2, 42}, {169, 254, 1, 1}, {224, 0, 0, 1}} {
		if _, err := new(Channel).StartRemote(ip, 4444, make([]byte, 16), false, compileTestProfile(t, netip.AddrFrom4(ip), 4444, make([]byte, 16))); err == nil {
			t.Fatal("accepted non-private peer")
		}
	}
}

func TestM0IPv6Scope(t *testing.T) {
	p := make([]byte, 68)
	p[0], p[5], p[6] = 0x60, 28, 17
	copy(p[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(p[24:40], netip.MustParseAddr("2001:db8::42").AsSlice())
	binary.BigEndian.PutUint16(p[40:], 51000)
	binary.BigEndian.PutUint16(p[42:], 41001)
	binary.BigEndian.PutUint16(p[44:], 28)
	copy(p[48:], "NRU0")
	if !probeFrame(p, false, true) || probeFrame(p, true, true) || probeFrame(p, false, false) {
		t.Fatal("wrong v6 direction")
	}
	for _, i := range []int{0, 5, 6, 8, 39, 43, 45, 48} {
		bad := bytes.Clone(p)
		bad[i] ^= 1
		if i == 0 {
			bad[i] = 0x40
		}
		if i == 6 {
			bad[i] = 44
		}
		if probeFrame(bad, false, true) {
			t.Fatal("accepted invalid v6 field", i)
		}
	}
	for i := 0; i < len(p); i++ {
		if probeFrame(p[:i], false, true) {
			t.Fatal("accepted truncated v6 packet")
		}
	}
}

func TestM0DNSScope(t *testing.T) {
	for name, valid := range map[string]bool{"example.invalid.": false, "invalid.m0b.test.": false, "0123456789abcdef0123456789abcdef.m0b.test.": true} {
		q := new(dns.Msg).SetQuestion(name, dns.TypeAAAA)
		data, err := q.Pack()
		if err != nil || probeDNS(data, false) != valid || probeDNS(data, true) {
			t.Fatal("DNS scope check failed")
		}
	}
}

func packetClient(t *testing.T, c *Channel, id uint64) (context.Context, *stack.Stack) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)

	// A second TCP/IP stack substitutes for iOS only in this host test.
	client := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})

	link := channel.New(32, 1280, "")
	if e := client.CreateNIC(1, link); e != nil {
		t.Fatal(e)
	}
	local := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	if e := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: local.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	local6 := tcpip.AddrFrom16(netip.MustParseAddr("2001:db8::1").As16())
	if e := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: local6.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	client.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	stop := make(chan struct{})
	go func() {
		defer close(stop)
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			p := pkt.ToView()
			pkt.DecRef()
			// gVisor may also generate link-local multicast control traffic.
			if p.AsSlice()[0]>>4 == 6 && p.AsSlice()[6] == 58 {
				p.Release()
				continue
			}
			err := c.Send(id, frame(p.AsSlice()))
			p.Release()
			if err != nil {
				cancel()
				return
			}
		}
	}()
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for ctx.Err() == nil {
			b, err := c.Receive(id, 15*time.Second)
			if err != nil {
				return
			}
			for len(b) > 0 {
				n := int(binary.BigEndian.Uint16(b))
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(b[2 : 2+n]))})
				proto := header.IPv4ProtocolNumber
				if b[2]>>4 == 6 {
					proto = header.IPv6ProtocolNumber
				}
				link.InjectInbound(proto, pkt)
				pkt.DecRef()
				b = b[n+2:]
			}
		}
	}()
	t.Cleanup(func() { cancel(); c.Stop(id); <-stop; <-readDone; client.Close() })
	return ctx, client
}
