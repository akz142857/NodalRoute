// NodalRoute, 2026-12-22. GPL-3.0-or-later.
package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestNRProof(t *testing.T) {
	live := []byte("utun8 72 " + strings.Repeat("a", 64) + "\n")
	policy := `{"mode":"node","region":null,"members":["test"],"pause_recovery":false}`
	check := func(p string, pid int, pulse []byte, age time.Duration) bool {
		return nrSession("test", pid, []byte(p), live, pulse, age) != ""
	}
	if !check(policy, 72, live, time.Second) {
		t.Fatal("fresh pin rejected")
	}
	if check(policy, 73, live, 0) || check(policy, 72, live, 25*time.Second) || check(policy, 72, live, -1) || check(policy, 72, live[1:], 0) {
		t.Fatal("invalid pulse accepted")
	}
	for _, p := range []string{
		strings.ReplaceAll(policy, "false", "true"), strings.ReplaceAll(policy, "node", "region"),
		strings.ReplaceAll(policy, "test", "other"), strings.ReplaceAll(policy, `"test"`, `"test","other"`),
		strings.ReplaceAll(policy, "pause_recovery", "unknown"), "{}",
	} {
		if check(p, 72, live, 0) {
			t.Fatal(p)
		}
	}
}

type nrFakeNode struct {
	adapter.Outbound
	n atomic.Int32
}

func (*nrFakeNode) Type() string     { return C.TypeHysteria2 }
func (*nrFakeNode) NRMember() string { return "test" }
func (n *nrFakeNode) NRObserveDNS(_ string, _ netip.Addr, _ time.Time, timeout bool) {
	if timeout {
		n.n.Add(1)
	}
}

type nrGroup struct {
	adapter.OutboundGroup
	kind   string
	target adapter.Outbound
}

func (s *nrGroup) Type() string { return s.kind }
func (s *nrGroup) Selected(network string) adapter.Outbound {
	if s.kind != C.TypeSelector || network != "tcp" {
		panic("unexpected selection")
	}
	return s.target
}

func TestNRExplicitChainOnly(t *testing.T) {
	n := new(nrFakeNode)
	g := &nrGroup{kind: C.TypeSelector, target: n}
	if nrSelected(g) != n {
		t.Fatal("missing fixed peer")
	}
	for _, kind := range []string{"urltest", "direct", "block", "unknown"} {
		if nrSelected(&nrGroup{kind: kind, target: g}) != nil {
			t.Fatal(kind)
		}
	}
	g.target = g
	if nrSelected(g) != nil {
		t.Fatal("cycle")
	}
}

type nrStall struct {
	calls atomic.Int32
	done  chan struct{}
}

func (d *nrStall) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	d.calls.Add(1)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.done:
		return nil, net.ErrClosed
	}
}
func (*nrStall) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	panic("unexpected UDP")
}

func TestNRProtectedExchange(t *testing.T) {
	for _, scenario := range []string{"timeout", "caller", "paused", "changed", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &nrStall{done: make(chan struct{})}
				defer close(d.done)
				base := NewHTTPSRaw(dns.NewTransportAdapter(C.DNSTypeHTTPS, "nr-protected-dns-0", nil), nil, d, &url.URL{Scheme: "https", Host: "192.0.2.2"}, map[string][]string{}, M.ParseSocksaddr("192.0.2.2:443"), nil)
				node := new(nrFakeNode)
				start := time.Now()
				guarded := &nrDoH{HTTPSTransport: base, selected: func() nrNode {
					if scenario == "changed" && time.Since(start) > 0 {
						return nil
					}
					return node
				}, verified: func(string) string {
					if scenario == "paused" || scenario == "expired" && time.Since(start) > 0 {
						return ""
					}
					return "session"
				}}
				limit := 10 * time.Second
				if scenario == "caller" {
					limit = time.Second
				}
				ctx, cancel := context.WithTimeout(context.Background(), limit)
				defer cancel()
				old := base.transport
				ch := make(chan error, 2)
				for range 2 {
					guarded.ExchangeAsync(ctx, new(mDNS.Msg).SetQuestion("example.invalid.", mDNS.TypeA), func(_ *mDNS.Msg, e error) { ch <- e })
				}
				for range 2 {
					if e := <-ch; !errors.Is(e, context.DeadlineExceeded) {
						t.Fatal(e)
					}
				}
				expected := nrBudget
				if scenario == "caller" || scenario == "paused" {
					expected = limit
				}
				if time.Since(start) != expected || d.calls.Load() < 1 || d.calls.Load() > 2 {
					t.Fatalf("duration %s, dials %d", time.Since(start), d.calls.Load())
				}
				var want int32
				if scenario == "timeout" {
					want = 1
				}
				if node.n.Load() != want || scenario == "timeout" && old == base.transport {
					t.Fatalf("reports %d, want %d", node.n.Load(), want)
				}
				if (scenario == "changed" || scenario == "expired") && old != base.transport {
					t.Fatal("replaced pool after losing the original pin")
				}
			})
		})
	}
}

type nrTestRouter struct{ adapter.DNSRouter }

func (*nrTestRouter) ClearCache() {}

type nrTestManager struct {
	adapter.OutboundManager
	target adapter.Outbound
}

func (m *nrTestManager) Outbound(tag string) (adapter.Outbound, bool) {
	if tag != "GLOBAL" {
		panic("unexpected detour")
	}
	return m.target, true
}

func TestNRModeChangesDuringQueries(t *testing.T) {
	node := new(nrFakeNode)
	group := &nrGroup{kind: C.TypeSelector, target: node}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	ctx = service.ContextWith[adapter.DNSRouter](ctx, new(nrTestRouter))
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &nrTestManager{target: group})
	logger := log.NewNOPFactory().Logger()
	mode := clashmode.NewManager(ctx, logger, "global", []string{"global", "direct"})
	ctx = service.ContextWithPtr(ctx, mode)
	var opts option.RemoteHTTPSDNSServerOptions
	opts.Detour = "GLOBAL"
	opts.Server = "192.0.2.1"
	d, err := NewHTTPS(ctx, logger, "nr-protected-dns-0", opts)
	if err != nil {
		t.Fatal(err)
	}
	guard, ok := d.(*nrDoH)
	if !ok || guard.selected() != node {
		t.Fatal("missing protected transport")
	}
	ordinary, err := NewHTTPS(ctx, logger, "ordinary", opts)
	if _, ok := ordinary.(*HTTPSTransport); !ok || err != nil {
		t.Fatal("ordinary transport changed", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			mode.SetMode("direct")
			mode.SetMode("global")
		}
		mode.SetMode("direct")
	}()
	for range 100 {
		if n := guard.selected(); n != nil && n != node {
			t.Fatal("unexpected node")
		}
	}
	<-done
	if guard.selected() != nil {
		t.Fatal("recovery allowed outside global mode")
	}
}

// Upstream scope teardown calls Reset, which also advances transportResetAt.
func TestNRLateTimeoutAfterReset(t *testing.T) {
	base := NewHTTPSRaw(dns.NewTransportAdapter(C.DNSTypeHTTPS, "nr-protected-dns-0", nil), nil, nil, &url.URL{Scheme: "https", Host: "192.0.2.2"}, nil, M.ParseSocksaddr("192.0.2.2:443"), nil)
	guard := &nrDoH{HTTPSTransport: base}
	start := time.Now().Add(-time.Second)
	base.Reset()
	pool := base.transport
	if guard.retire(start) || base.transport != pool {
		t.Fatal("late timeout replaced a reset pool")
	}
}
