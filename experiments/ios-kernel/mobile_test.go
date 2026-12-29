//go:build xray && mobile

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
)

func wrapped(t *testing.T, data []byte, rules []mobileRule, group ...[]byte) []byte {
	var d map[string]any
	must(t, json.Unmarshal(data, &d))
	d["nr_policy"] = mobilePolicy{Mode: "rule", DNS: "quad9", Rules: rules}
	for _, g := range group {
		d["nr_groups"] = []json.RawMessage{g}
	}
	raw, err := json.Marshal(d)
	must(t, err)
	return raw
}

// Exercise the real framed send/receive path. The client has only a memory
// NIC. All credentials are from the ephemeral peer in the harness.
func virtualClient(t *testing.T, s *session, v6 bool) func(bool, uint16) net.Conn {
	a, err := newStack()
	must(t, err)
	src, dst := "192.0.2.1", "192.0.2.42"
	if v6 {
		src, dst = "2001:db8::1", "2001:db8::42"
	}
	local, proto, err := a.bind(src, 0)
	must(t, err)
	a.workers.Go(func() {
		for {
			pkt := a.link.ReadContext(a.ctx)
			if pkt == nil {
				return
			}
			b := binary.BigEndian.AppendUint16(nil, uint16(pkt.Size()))
			for _, v := range pkt.AsSlices() {
				b = append(b, v...)
			}
			pkt.DecRef()
			if b[2]>>4 == 6 && b[8] == 58 {
				continue
			}
			if status := s.send(b); status != 0 {
				t.Logf("frame send %d", status)
				return
			}
		}
	})
	a.workers.Go(func() {
		b := make([]byte, capacity)
		for a.ctx.Err() == nil {
			n := s.receive(b, 20*time.Millisecond)
			if n == -4 {
				continue
			}
			if n < 0 {
				t.Logf("frame receive %d", n)
				return
			}
			for frame := b[:n]; len(frame) > 0; {
				length := int(binary.BigEndian.Uint16(frame))
				a.inject(frame[2 : length+2])
				frame = frame[2+length:]
			}
		}
	})
	t.Cleanup(func() { a.cancel(); a.workers.Wait(); a.close() })
	return func(udp bool, port uint16) net.Conn {
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		remote := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(netip.MustParseAddr(dst).AsSlice()), Port: port}
		var c net.Conn
		var err error
		if udp {
			c, err = gonet.DialUDP(a.stack, &local, &remote, proto)
		} else {
			c, err = gonet.DialContextTCP(ctx, a.stack, remote, proto)
		}
		must(t, err)
		must(t, c.SetDeadline(time.Now().Add(25*time.Second)))
		t.Cleanup(func() { c.Close() })
		return c
	}
}

func exchangeMany(t *testing.T, c net.Conn, udp bool) {
	t.Helper()
	for range 4 {
		_, err := c.Write([]byte("ping"))
		must(t, err)
		b := make([]byte, 32)
		var n int
		if udp {
			n, err = c.Read(b)
		} else {
			n, err = io.ReadFull(c, b[:4])
		}
		must(t, err)
		if string(b[:n]) != "ping" {
			t.Fatal("stream data")
		}
	}
}

func TestMobileProtocols(t *testing.T) {
	var names []string
	must(t, json.Unmarshal(fixture(t, "cases.json"), &names))
	if len(names) != 17 {
		t.Fatal("matrix")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cert, err := x509.ParseCertificate(fixture(t, name+".der"))
			must(t, err)
			raw := wrapped(t, fixture(t, name+".json"), []mobileRule{})
			for _, v6 := range []bool{false, true} {
				t.Logf("IPv6=%v", v6)
				e, err := loadEngine(raw, true, cert)
				must(t, err)
				s, err := startPlane(e, true, true, false)
				must(t, err)
				t.Cleanup(s.close)
				dial := virtualClient(t, s, v6)
				for _, udp := range []bool{false, true} {
					c := dial(udp, 41001)
					exchangeMany(t, c, udp)
					c.Close()
				}
				c := dial(true, 53)
				for i := range 5 {
					q := bytes.Clone(fixtures[4][28:])
					q[1] = byte(i)
					_, err = c.Write(q)
					must(t, err)
					b := make([]byte, 512)
					n, err := c.Read(b)
					must(t, err)
					if n != 44 || !bytes.Equal(b[:2], q[:2]) || b[2] != 129 || b[7] != 1 || !bytes.Equal(b[40:44], []byte{192, 0, 2, 42}) {
						t.Fatal("DNS reply")
					}
				}
			}
		})
	}
}

func TestMobilePreflight(t *testing.T) {
	raw := fixture(t, "ss-128.json")
	cfg := wrapped(t, raw, []mobileRule{})
	cert, err := x509.ParseCertificate(fixture(t, "ss-128.der"))
	must(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	var r registry
	if activate(&r, raw, true, roots) != 0 || activate(&r, cfg, false, roots) != 0 || activate(&r, cfg, true, x509.NewCertPool()) != 0 {
		t.Fatal("unverified start")
	}
	for i := range 12 {
		vpn := i%2 == 0
		doc := raw
		if vpn {
			doc = cfg
		}
		id := activate(&r, doc, vpn, roots)
		if id == 0 || r.acquire(id-1) != nil || r.start() != 0 {
			t.Fatal("generation")
		}
		if r.stop(id) != 0 || r.stop(id) != -3 {
			t.Fatal("stop")
		}
	}
	a, b := ReserveLatency(), ReserveLatency()
	if a == 0 || b == 0 || ReserveLatency() != 0 {
		t.Fatal("measurement limit")
	}
	CancelLatency(a)
	if _, err := runLatency(a, raw, roots); err == nil {
		t.Fatal("cancelled measurement")
	}
	if ms, err := runLatency(b, raw, roots); err != nil || ms <= 0 {
		t.Fatal("measurement")
	}
}

func TestMobilePolicy(t *testing.T) {
	node := fixture(t, "ss-128.json")
	rule := mobileRule{Action: "route", Outbound: "g0", Port: 41001}
	bad := node
	var doc map[string]any
	must(t, json.Unmarshal(bad, &doc))
	doc["outbounds"].([]any)[0].(map[string]any)["password"] = "AAAAAAAAAAAAAAAAAAAAAA=="
	bad, err := json.Marshal(doc)
	must(t, err)
	for _, raw := range [][]byte{wrapped(t, node, []mobileRule{rule}), wrapped(t, node, []mobileRule{}, node), wrapped(t, node, []mobileRule{{Action: "route", Outbound: "direct", Port: 443}}), bytes.Replace(node, []byte("\"tag\":"), []byte("\"tag\":\"probe\",\"tag\":"), 1)} {
		if e, err := loadEngine(raw, false, nil); err == nil {
			e.close()
			t.Fatal("invalid policy")
		}
	}
	for _, test := range []struct {
		name         string
		base, member []byte
		ok           bool
	}{{"group", bad, node, true}, {"broken", node, bad, false}} {
		t.Run(test.name, func(t *testing.T) {
			e, err := loadEngine(wrapped(t, test.base, []mobileRule{rule}, test.member), true, nil)
			must(t, err)
			s, err := startPlane(e, true, true, false)
			must(t, err)
			t.Cleanup(s.close)
			c := virtualClient(t, s, false)(false, 41001)
			if test.ok {
				exchangeMany(t, c, false)
				return
			}
			c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			c.Write([]byte("ping"))
			if n, _ := c.Read(make([]byte, 4)); n > 0 {
				t.Fatal("fallback")
			}
		})
	}
	p := mobilePolicy{Rules: []mobileRule{{Suffix: []string{"test"}, Action: "reject"}, {CIDR: []string{"192.0.2.0/24"}, Action: "route", Outbound: "direct"}}}
	dst := netip.MustParseAddrPort("192.0.2.42:443")
	if tag, wait := route(p, dst, "tcp", ""); !wait || tag != "" {
		t.Fatal("premature direct")
	}
	if tag, _ := route(p, dst, "tcp", "x.test"); tag != "" {
		t.Fatal("bypass")
	}
	if tag, _ := route(p, dst, "tcp", "xtest"); tag != "direct" {
		t.Fatal("label")
	}
	if tag, _ := route(p, netip.MustParseAddrPort("192.0.2.42:53"), "udp", ""); tag != "probe" {
		t.Fatal("DNS")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { a.Write([]byte("GET / HTTP/1.1\r\nHost: x.")); a.Write([]byte("TEST\r\n\r\n")) }()
	host, prefix := sniff(t.Context(), b, false)
	if host != "x.test" || !bytes.HasSuffix(prefix, []byte("TEST\r\n\r\n")) {
		t.Fatal("prefix")
	}
}

func TestMobileRejectAndShutdown(t *testing.T) {
	node := fixture(t, "ss-128.json")
	raw := wrapped(t, node, []mobileRule{{Action: "reject", Port: 41001}})
	e, err := loadEngine(raw, true, nil)
	must(t, err)
	var r registry
	id := r.create(func() (*session, error) { return startPlane(e, true, true, false) })
	if id == 0 {
		t.Fatal("start")
	}
	t.Cleanup(func() { r.stop(id) })
	s := r.active
	fake := bytes.Clone(fixtures[4])
	fake[15] = 7
	if s.send(append(binary.BigEndian.AppendUint16(nil, uint16(len(fake))), fake...)) != -1 {
		t.Fatal("foreign source")
	}
	dial := virtualClient(t, s, false)
	c := dial(false, 41001)
	c.Write([]byte("ping"))
	if n, err := c.Read(make([]byte, 4)); n != 0 || err == nil {
		t.Fatal("blocked port replied")
	}
	dns := dial(true, 53)
	if _, err = dns.Write(fixtures[4][28:]); err != nil {
		t.Fatal(err)
	}
	if n, err := dns.Read(make([]byte, 512)); err != nil || n != 44 {
		t.Fatal("DNS priority")
	}
	// Cancel a live UDP mapping. No old handle can reattach to a new plane.
	if r.stop(id) != 0 || r.acquire(id) != nil {
		t.Fatal("active stop")
	}
	p := s.forwarding.(*plane)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active != 0 || !p.closing {
		t.Fatal("unfinished flow")
	}
}

func TestProfileInsights(t *testing.T) {
	var hits routeCounters
	policy := mobilePolicy{Rules: []mobileRule{
		{Action: "route", Outbound: "g0", Port: 443},
		{Action: "reject", Port: 80},
	}}
	for _, test := range []struct {
		port  uint16
		want  string
		index int
	}{{443, "g0", 0}, {80, reject, 1}, {53, "probe", 65}, {99, "probe", 64}} {
		dst := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), test.port)
		got, sniff := countedRoute(policy, dst, "tcp", "", &hits)
		if got != test.want || sniff || hits[test.index].Load() != 1 {
			t.Fatal("wrong flow counter")
		}
	}
}
