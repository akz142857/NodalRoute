// NodalRoute, 2026-12-22. GPL-3.0-or-later.
package hysteria2

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic/hysteria2"
	M "github.com/sagernet/sing/common/metadata"
)

func TestNRCorrelatedTimeouts(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	base := time.Now()
	var s nrHealth
	fail := func(session string, ip netip.Addr, sec int) string {
		now := base.Add(time.Duration(sec) * time.Second)
		return s.observe(session, ip, now.Add(-4*time.Second), now, true)
	}
	for _, sec := range []int{4, 5, 6, 7, 8, 12} {
		if fail("one", a, sec) == "renew" {
			t.Fatal("single resolver")
		}
	}
	if fail("one", b, 12) == "renew" || fail("one", b, 13) == "renew" {
		t.Fatal("overlap")
	}
	if s.observe("one", a, base.Add(13*time.Second), base.Add(14*time.Second), false) != "dns_resumed" {
		t.Fatal("success")
	}
	if fail("one", b, 16) != "" {
		t.Fatal("stale timeout")
	}
	for _, sec := range []int{20, 46} {
		if fail("one", a, sec) == "renew" || fail("one", b, sec) == "renew" {
			t.Fatal("expired evidence")
		}
	}
	for _, ip := range []netip.Addr{a, b} {
		if fail("two", ip, 50) == "renew" {
			t.Fatal("cross-session evidence")
		}
	}
	if fail("two", a, 54) == "renew" || fail("two", b, 54) != "renew" {
		t.Fatal("missing second round")
	}
	s.rotated(base.Add(54 * time.Second))
	if s.observe("two", b, base.Add(55*time.Second), base.Add(56*time.Second), false) != "dns_resumed" {
		t.Fatal("missing recovery")
	}
	for _, sec := range []int{61, 65, 110} {
		if fail("two", a, sec) == "renew" || fail("two", b, sec) == "renew" {
			t.Fatal("cooldown")
		}
	}
	if fail("two", a, 114) == "renew" || fail("two", b, 114) != "renew" {
		t.Fatal("cooldown did not expire")
	}
}

func TestNRRotationIsLazyAndPinned(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	cfg, err := tls.NewSTDClient(context.Background(), logger, "example.invalid", option.OutboundTLSOptions{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	options := hysteria2.ClientOptions{Context: context.Background(), TLSConfig: cfg, ServerAddress: M.ParseSocksaddr("192.0.2.10:443")}
	c, err := newNRClient("节点", "", options)
	if err != nil {
		t.Fatal(err)
	}
	h := &Outbound{client: c, logger: logger}
	const member = "b11b1c2a4b6c4ead782c2d83e711b4ef07512494ed932a21d7e3cab0d658dffa"
	if h.NRMember() != member {
		t.Fatal("mismatched PF identity")
	}
	original := c.current()
	build := c.spare
	c.spare = func() (*hysteria2.Client, error) { return nil, context.Canceled }
	for range 2 {
		for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
			h.NRObserveDNS("one", netip.MustParseAddr(ip), time.Now(), true)
		}
	}
	if c.current() != original || !c.health.lastRotation.IsZero() || len(c.health.failures) != 2 || len(c.draining) != 0 {
		t.Fatal("failed renewal committed rotation state")
	}
	c.spare = build
	h.NRObserveDNS("one", netip.MustParseAddr("192.0.2.1"), time.Now(), true)
	if c.current() == original || len(c.draining) != 1 || c.draining[0].Value() != original || h.NRMember() != member {
		t.Fatal("did not drain in place")
	}
	// The original client can still be held by long-running flows. A second
	// outage must not send new requests back to that retired client.
	second := c.current()
	c.health.lastRotation = time.Now().Add(-time.Minute)
	for range 2 {
		for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
			h.NRObserveDNS("one", netip.MustParseAddr(ip), time.Now(), true)
		}
	}
	if c.current() == original || c.current() == second || len(c.draining) != 2 || h.NRMember() != member {
		t.Fatal("reused a retired client or changed the pin")
	}
	c.CloseWithError(context.Canceled)
	if c.draining != nil {
		t.Fatal("leaked session")
	}
	for _, peer := range []string{"192.0.2.10:443", "example.invalid:443", "192.0.2.10:0"} {
		options.ServerAddress = M.ParseSocksaddr(peer)
		detour := ""
		if peer == "192.0.2.10:443" {
			detour = "other"
		}
		other, err := newNRClient("节点", detour, options)
		if err != nil || other.member != "" || other.spare != nil {
			t.Fatal("unsafe peer", peer, err)
		}
	}
}
