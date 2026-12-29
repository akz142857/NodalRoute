package libbox

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	wire "github.com/miekg/dns"
)

func TestM0Bootstrap(t *testing.T) {
	ctx := context.Background()
	for kind, family := range map[uint16]string{wire.TypeA: "ip4", wire.TypeAAAA: "ip6"} {
		msg := new(wire.Msg).SetQuestion("node.example.test.", kind)
		r := &bootstrapResolver{lookup: func(_ context.Context, network, name string) ([]netip.Addr, error) {
			if network != family || name != msg.Question[0].Name {
				return nil, os.ErrInvalid
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("2001:db8::5")}, nil
		}}
		reply, err := r.Exchange(ctx, msg)
		if err != nil || reply.Id != msg.Id || len(reply.Answer) != 1 || reply.Answer[0].Header().Rrtype != kind || reply.Answer[0].Header().Ttl != 0 {
			t.Fatal("wrong bootstrap response", kind, err)
		}
	}
	r := &bootstrapResolver{lookup: func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	cancelled, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	query := new(wire.Msg).SetQuestion("node.example.test.", wire.TypeA)
	r.ExchangeAsync(cancelled, query, func(_ *wire.Msg, err error) { done <- err })
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("ignored cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("bootstrap callback missing")
	}
	r.lookup = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return nil, &net.DNSError{IsNotFound: true}
	}
	reply, err := r.Exchange(ctx, query)
	if err != nil || len(reply.Answer) != 0 || reply.Rcode != wire.RcodeSuccess {
		t.Fatal("negative address-family result must not reject the other family")
	}
	calls := 0
	r.lookup = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		calls++
		return nil, os.ErrPermission
	}
	for _, bad := range []*wire.Msg{nil, {}, new(wire.Msg).SetQuestion("node.example.test.", wire.TypeTXT)} {
		if _, err := r.Exchange(ctx, bad); !errors.Is(err, os.ErrInvalid) {
			t.Fatal("unsupported query reached resolver")
		}
	}
	if _, err := r.Exchange(ctx, query); !errors.Is(err, os.ErrPermission) || calls != 1 {
		t.Fatal("unexpected fallback")
	}
}
