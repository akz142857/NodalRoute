package libbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/sing-box/internal/m0peer"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
)

// Stand in for the fixed TLS destination inside the authenticated peer.
// No address lookup, Internet socket, or forwarding is performed.
type selectedPeer struct {
	m0peer.Handler
	config    *tls.Config
	count     atomic.Int32
	dropNext  atomic.Bool
	holdNext  atomic.Bool
	waiting   chan struct{}
	release   chan struct{}
	completed chan struct{}
}

func (p *selectedPeer) NewConnection(ctx context.Context, conn net.Conn, meta M.Metadata) error {
	if !(meta.Destination.Fqdn == selectedHost && meta.Destination.Port == 443) &&
		!(meta.Destination.Addr == netip.MustParseAddr("192.0.2.42") && meta.Destination.Port == 8443) {
		return os.ErrPermission
	}
	if p.dropNext.CompareAndSwap(true, false) {
		return io.ErrUnexpectedEOF
	}
	if p.holdNext.CompareAndSwap(true, false) {
		close(p.waiting)
		<-p.release
	}
	secure := tls.Server(conn, p.config)
	if err := secure.HandshakeContext(ctx); err != nil {
		return err
	}
	p.count.Add(1)
	p.completed <- struct{}{}
	_, err := secure.Write([]byte("test"))
	return err
}

func TestM1Selected(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("test key")
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{selectedHost}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal("certificate")
	}
	trusted, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("test root")
	}
	roots := x509.NewCertPool()
	roots.AddCert(trusted)
	peer := &selectedPeer{waiting: make(chan struct{}), release: make(chan struct{}), completed: make(chan struct{}, 8), config: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	listener, socket := dualLoopback(t)
	var secret [16]byte
	rand.Read(secret[:])
	service, err := ss.NewService("2022-blake3-aes-128-gcm", secret[:], 10, peer, time.Now)
	if err != nil {
		t.Fatal("test peer")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			_ = service.NewConnection(context.Background(), conn, M.Metadata{})
			conn.Close()
		}
	}()
	defer func() { listener.Close(); <-done }()
	server := netip.MustParseAddr("127.0.0.1")
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	raw := compileTestProfile(t, server, port, secret[:])
	bad := secret
	bad[0] ^= 1
	wrong := compileTestProfile(t, server, port, bad[:])
	c := new(Channel)
	reject := func(data []byte, trust *x509.CertPool) {
		t.Helper()
		if id, err := c.startSelected(data, trust); err == nil || id != 0 || c.current != nil {
			t.Fatal("failed start published")
		}
	}
	reject(wrong, roots)
	reject(raw, x509.NewCertPool())
	if peer.count.Load() != 0 {
		t.Fatal("unexpected handshake")
	}
	// A TLS 1.3 client may finish before the peer processes its last
	// handshake flight. Synchronize before arming the next fault.
	awaitPeer := func() {
		t.Helper()
		select {
		case <-peer.completed:
		case <-time.After(4 * time.Second):
			t.Fatal("peer did not complete handshake")
		}
	}
	for i, scenario := range []string{"connect", "lost-after-preflight", "reconnect"} {
		t.Run(scenario, func(t *testing.T) {
			id, err := c.startSelected(raw, roots)
			if err != nil {
				t.Fatalf("selected start failed: %T", err)
			}
			if id != uint64(i+1) {
				t.Fatal("generation mismatch")
			}
			if i > 0 && c.Stop(id-1) != os.ErrClosed {
				t.Fatal("stale stop accepted")
			}
			awaitPeer()
			drop := scenario == "lost-after-preflight"
			peer.dropNext.Store(drop)
			ctx, stack := packetClient(t, c, id)
			if _, err = c.StartSelected(raw); err != ErrBusy {
				t.Fatal("overlapping session")
			}
			if err = c.Send(id, frame(M0Fixture(4))); err == nil {
				t.Fatal("unexpected DNS allowed")
			}
			conn, err := gonet.DialContextTCP(ctx, stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 42}), Port: 41001}, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal("test route")
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			client := tls.Client(conn, &tls.Config{ServerName: selectedHost, RootCAs: roots})
			var reply [4]byte
			_, err = io.ReadFull(client, reply[:])
			if drop {
				if err == nil || peer.dropNext.Load() {
					t.Fatal("missing post-preflight rejection")
				}
				return
			}
			awaitPeer()
			if err != nil || string(reply[:]) != "test" {
				t.Fatalf("TLS packet exchange: %T", err)
			}
		})
		if c.current != nil {
			t.Fatal("stale session after stop")
		}
		reject(wrong, roots)
	}
	if ms, err := runLatency(ReserveLatency(), wrong, roots); err == nil || ms != 0 {
		t.Fatal("wrong node measured as reachable")
	}
	if ms, err := runLatency(ReserveLatency(), raw, x509.NewCertPool()); err == nil || ms != 0 {
		t.Fatal("untrusted server measured as reachable")
	}
	if ms, err := runLatency(ReserveLatency(), raw, roots); err != nil || ms < 1 {
		t.Fatal("missing authenticated latency")
	}
	awaitPeer()
	if peer.count.Load() != 6 {
		t.Fatal("expected three preflights, two data handshakes and one latency measurement")
	}

	t.Run("vpn", func(t *testing.T) {
		routed := withPolicy(t, raw, `{"mode":"rule","dns":"quad9","rules":[{"port":8443,"action":"route","outbound":"probe"},{"port":41001,"action":"route","outbound":"probe"},{"ip_cidr":["192.0.2.42/32"],"action":"reject"}]}`)
		if id, err := c.startCheckedSelection(withPolicy(t, wrong, `{"mode":"global","dns":"cloudflare","rules":[]}`), roots, nil, context.Background(), true); err == nil || id != 0 {
			t.Fatal("failed preflight published a VPN")
		}
		id, err := c.startCheckedSelection(routed, roots, nil, context.Background(), true)
		if err != nil {
			t.Fatal("VPN preflight")
		}
		awaitPeer()
		for _, v := range []int{4, 6} {
			data := M0Fixture(v)
			if !c.current.validFrame(data, false) || c.current.validFrame(data, true) {
				t.Fatal("VPN address binding")
			}
			data[len(data)-1] ^= 1
			if c.current.validFrame(data[:len(data)-1], false) {
				t.Fatal("truncated frame")
			}
		}
		udpCtx, cancel := context.WithCancel(context.Background())
		udpDone := make(chan error, 1)
		peer.Ready.Store(1)
		go func() { udpDone <- peer.ServeUDP(udpCtx, socket, secret[:]) }()
		defer func() { cancel(); socket.Close(); <-udpDone }()
		ctx, stack := packetClient(t, c, id)
		checkDatagrams(t, stack, nil)
		conn, err := gonet.DialContextTCP(ctx, stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 42}), Port: 8443}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal("VPN dial")
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		client := tls.Client(conn, &tls.Config{ServerName: selectedHost, RootCAs: roots})
		var reply [4]byte
		if _, err = io.ReadFull(client, reply[:]); err != nil || string(reply[:]) != "test" {
			t.Fatal("VPN destination changed or unavailable")
		}
		awaitPeer()
	})
	first, second := ReserveLatency(), ReserveLatency()
	if first == 0 || second == 0 || ReserveLatency() != 0 {
		t.Fatal("latency capacity")
	}
	CancelLatency(first)
	fresh := ReserveLatency()
	CancelLatency(first)
	if fresh == first || fresh == 0 {
		t.Fatal("stale reservation")
	}
	if _, err := runLatency(first, raw, roots); err != context.Canceled {
		t.Fatal("cancel before worker")
	}
	result := make(chan bool, 2)
	for _, token := range []uint64{second, fresh} {
		go func() {
			ms, err := runLatency(token, raw, roots)
			result <- err == nil && ms > 0
		}()
	}
	for range 2 {
		if !<-result {
			t.Fatal("concurrent latency failed")
		}
		awaitPeer()
	}
	if peer.count.Load() != 10 {
		t.Fatal("unexpected peer count")
	}

	t.Run("rule-sni-block", func(t *testing.T) {
		// Same working port as the VPN case. The IP-only packet must be
		// classified by the TLS name, before the explicit proxy rule.
		policy := withPolicy(t, raw, `{"mode":"rule","dns":"cloudflare","rules":[{"domain_suffix":["apple.com"],"action":"reject"},{"port":8443,"action":"route","outbound":"probe"}]}`)
		id, err := c.startCheckedSelection(policy, roots, nil, context.Background(), true)
		if err != nil {
			t.Fatal("policy preflight")
		}
		awaitPeer()
		before := peer.count.Load()
		ctx, stack := packetClient(t, c, id)
		conn, err := gonet.DialContextTCP(ctx, stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 42}), Port: 8443}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal("failed before classification")
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		// Give the inbound time to enter its sniff wait before the first TLS byte.
		time.Sleep(550 * time.Millisecond)
		err = tls.Client(conn, &tls.Config{ServerName: selectedHost, RootCAs: roots}).Handshake()
		if err == nil || peer.count.Load() != before {
			t.Fatal("TLS suffix block did not win")
		}
		if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal("timeout is not evidence of rejection")
		}
	})

	// Stall the next target handshake at the authenticated peer. A stop
	// must interrupt the client before the peer resumes or the deadline fires.
	defer close(peer.release)
	peer.holdNext.Store(true)
	token := ReserveLatency()
	go func() {
		ms, err := runLatency(token, raw, roots)
		result <- err != nil && ms == 0
	}()
	select {
	case <-peer.waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not reach the peer")
	}
	CancelLatency(token)
	select {
	case stopped := <-result:
		if !stopped {
			t.Fatal("cancelled handshake reported success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not interrupt the handshake")
	}
	latencyJobs.Lock()
	defer latencyJobs.Unlock()
	if len(latencyJobs.active) != 0 {
		t.Fatal("leaked latency operation")
	}
}
