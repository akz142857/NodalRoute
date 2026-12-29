// Node bootstrap only. The TUN's port 53 traffic has its own routing policy.
// Darwin's net resolver uses the system getaddrinfo API. No DNS daemon IPC,
// /etc/resolv.conf watcher, or alternate public resolver is registered.
package libbox

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	wire "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type bootstrapResolver struct {
	dns.TransportAdapter
	lookup func(context.Context, string, string) ([]netip.Addr, error)
}

func registerBootstrap(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.LocalDNSServerOptions](registry, C.DNSTypeLocal,
		func(_ context.Context, _ log.ContextLogger, tag string, options option.LocalDNSServerOptions) (adapter.DNSTransport, error) {
			return &bootstrapResolver{
				TransportAdapter: dns.NewTransportAdapterWithLocalOptions(C.DNSTypeLocal, tag, options),
				lookup:           net.DefaultResolver.LookupNetIP,
			}, nil
		})
}

func (*bootstrapResolver) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (*bootstrapResolver) Reset()                                         {}

func (r *bootstrapResolver) Exchange(ctx context.Context, msg *wire.Msg) (*wire.Msg, error) {
	if msg == nil || msg.Response || msg.Opcode != wire.OpcodeQuery || len(msg.Question) != 1 {
		return nil, os.ErrInvalid
	}
	q := msg.Question[0]
	if q.Qclass != wire.ClassINET || !wire.IsFqdn(q.Name) || q.Name == "." {
		return nil, os.ErrInvalid
	}
	family := "ip4"
	switch q.Qtype {
	case wire.TypeA:
	case wire.TypeAAAA:
		family = "ip6"
	default:
		return nil, os.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	addrs, err := r.lookup(ctx, family, q.Name)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		var failure *net.DNSError
		if errors.As(err, &failure) && failure.IsNotFound {
			// getaddrinfo cannot distinguish an absent family from NXDOMAIN.
			// Don't poison the other family's lookup with a negative name.
			return dns.FixedResponse(msg.Id, q, nil, 0), nil
		}
		return nil, err
	}
	// The system API exposes no TTL. Don't cache a synthetic TTL across paths.
	return dns.FixedResponse(msg.Id, q, addrs, 0), nil
}

func (r *bootstrapResolver) ExchangeAsync(ctx context.Context, msg *wire.Msg, callback func(*wire.Msg, error)) {
	go func() { callback(r.Exchange(ctx, msg)) }()
}
