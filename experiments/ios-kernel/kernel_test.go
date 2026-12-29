package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestBatchAndStop(t *testing.T) {
	var r registry
	var frame []byte
	for _, v := range []int{4, 6} {
		b := fixtures[v]
		frame = append(binary.BigEndian.AppendUint16(frame, uint16(len(b))), b...)
	}
	for range 32 {
		id := r.start()
		if id == 0 || r.start() != 0 || r.acquire(id-1) != nil {
			t.Fatal("ownership")
		}
		s := r.acquire(id)
		if s == nil {
			t.Fatal("acquire")
		}
		bad := bytes.Clone(frame)
		bad[len(bad)-1] ^= 1
		dst := make([]byte, capacity)
		if s.send(bad) != -1 || s.receive(dst, time.Millisecond) != -4 {
			t.Fatal("partial batch")
		}
		if s.send(bytes.Repeat(frame, 4)) != 0 || s.send(frame) != -2 {
			t.Fatal("backpressure")
		}
		total := 0
		for total < 8 {
			n := s.receive(dst, time.Second)
			if n < 1 {
				t.Fatal("response", n)
			}
			for b := dst[:n]; len(b) > 0; total++ {
				size := int(binary.BigEndian.Uint16(b))
				if size < 4 || size+2 > len(b) || !bytes.Equal(b[size-2:size+2], []byte{192, 0, 2, 42}) {
					t.Fatal("frame")
				}
				b = b[2+size:]
			}
		}
		done := make(chan int, 1)
		go func() { defer r.users.Done(); done <- s.receive(dst, 5*time.Second) }()
		if total != 8 || r.stop(id) != 0 || <-done != -3 || r.stop(id) != -3 || r.acquire(id) != nil {
			t.Fatal("stop")
		}
	}
}

// Two userspace IP stacks exchange real packets through their channel NICs.
// The server terminates exactly one synthetic flow and sends it over TLS to
// the isolated reference service. Neither stack can reach a system interface.
func pair(t *testing.T) (*session, *session, func()) {
	t.Helper()
	a, err := newStack()
	must(t, err)
	b, err := newStack()
	must(t, err)
	// No delayed packets can enter a subsequent fixture. Keep TCP shutdown
	// inside this isolated pair instead of accumulating old TIME_WAIT endpoints.
	linger := tcpip.TCPLingerTimeoutOption(50 * time.Millisecond)
	wait := tcpip.TCPTimeWaitTimeoutOption(50 * time.Millisecond)
	for _, s := range []*session{a, b} {
		if err := s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &linger); err != nil {
			t.Fatal(err)
		}
		if err := s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &wait); err != nil {
			t.Fatal(err)
		}
	}
	wire := func(from, to *session) {
		from.workers.Go(func() {
			for {
				pkt := from.link.ReadContext(from.ctx)
				if pkt == nil {
					return
				}
				var frame []byte
				for _, v := range pkt.AsSlices() {
					frame = append(frame, v...)
				}
				pkt.DecRef()
				if frame[0]>>4 == 6 && frame[6] == 58 {
					continue
				}
				to.inject(frame)
			}
		})
	}
	wire(a, b)
	wire(b, a)
	return a, b, func() {
		a.cancel()
		b.cancel()
		a.workers.Wait()
		b.workers.Wait()
		a.close()
		b.close()
	}
}

func flow(t *testing.T, p peer, cert *x509.Certificate, v6, udp bool, port uint16) {
	client, server, shutdown := pair(t)
	defer shutdown()
	src, dst := "192.0.2.1", "192.0.2.42"
	if v6 {
		src, dst = "2001:db8::1", "2001:db8::42"
	}
	local, proto, err := client.bind(src, 0)
	must(t, err)
	remote, _, err := server.bind(dst, port)
	must(t, err)
	target := netip.AddrPortFrom(netip.MustParseAddr(dst), port)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	query := []byte("ping")
	if port == 53 {
		query = fixtures[4][28:]
		if v6 {
			query = fixtures[6][48:]
		}
	}
	var left, right net.Conn
	if udp {
		right, err = gonet.DialUDP(server.stack, &remote, nil, proto)
		must(t, err)
		defer right.Close()
		left, err = gonet.DialUDP(client.stack, &local, &remote, proto)
		must(t, err)
		defer left.Close()
	} else {
		l, err := gonet.ListenTCP(server.stack, remote, proto)
		must(t, err)
		defer l.Close()
		left, err = gonet.DialContextTCP(ctx, client.stack, remote, proto)
		must(t, err)
		defer left.Close()
		stop := context.AfterFunc(ctx, func() { l.Close() })
		right, err = l.Accept()
		stop()
		must(t, err)
		defer right.Close()
	}
	must(t, left.SetDeadline(deadline))
	must(t, right.SetDeadline(deadline))
	_, err = left.Write(query)
	must(t, err)
	var from net.Addr
	var b [1280]byte
	var n int
	if udp {
		n, from, err = right.(net.PacketConn).ReadFrom(b[:])
	} else {
		n, err = io.ReadFull(right, b[:len(query)])
	}
	must(t, err)
	if !bytes.Equal(b[:n], query) {
		t.Fatal("ingress")
	}
	response, err := p.exchange(ctx, cert, target, udp, b[:n])
	must(t, err)
	if udp {
		_, err = right.(net.PacketConn).WriteTo(response, from)
	} else {
		_, err = right.Write(response)
	}
	must(t, err)
	if udp {
		n, err = left.Read(b[:])
	} else {
		n, err = io.ReadFull(left, b[:4])
	}
	must(t, err)
	if port == 53 {
		if n != 44 || !bytes.Equal(b[:2], query[:2]) || b[2] != 129 || b[7] != 1 || !bytes.Equal(b[n-4:n], []byte{192, 0, 2, 42}) {
			t.Fatal("bad DNS answer")
		}
	} else if string(b[:n]) != "ping" {
		t.Fatal("bad echo")
	}
}

func fixture(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join(os.Getenv("LAB_PROFILES"), name))
	must(t, err)
	return b
}
