// This file is staged with the pinned libbox platform stub only.
// Outbound-only registrations, system bootstrap resolver and memory TUN.
package libbox

import (
	"context"
	"net/netip"
	"os"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/trojan"
	tuntype "github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-box/protocol/vless"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
)

func baseContext() context.Context {
	in := inbound.NewRegistry()
	tuntype.RegisterInbound(in)
	resolvers := dns.NewTransportRegistry()
	registerBootstrap(resolvers)
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	shadowsocks.RegisterOutbound(out)
	trojan.RegisterOutbound(out)
	vless.RegisterOutbound(out)
	return box.Context(context.Background(), in, out, endpoint.NewRegistry(),
		resolvers, service.NewRegistry(), certificate.NewRegistry())
}

func parseConfig(ctx context.Context, config string) (option.Options, error) {
	return json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
}
