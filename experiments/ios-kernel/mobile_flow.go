//go:build xray && mobile

package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
	xs "github.com/xtls/xray-core/common/session"
)

// One dispatch per transport tuple, including repeated UDP DNS requests.
// Cancellation wakes both bounded pipes. Join Dispatch before releasing h.
func withStream(parent context.Context, h outbound.Handler, dst xnet.Destination, use func(net.Conn, func() error) error) error {
	if parent.Err() != nil || h == nil {
		return unsupported
	}
	ctx, cancel := context.WithCancel(parent)
	ctx = xs.ContextWithOutbounds(ctx, []*xs.Outbound{{Target: dst, OriginalTarget: dst}})
	ctx = xs.ContextWithContent(ctx, &xs.Content{})
	input, write := pipe.New(pipe.WithSizeLimit(16384))
	read, output := pipe.New(pipe.WithSizeLimit(16384))
	option := cnc.ConnectionOutputMulti(read)
	if dst.Network == xnet.Network_UDP {
		option = cnc.ConnectionOutputMultiUDP(read)
	}
	c := cnc.NewConnection(cnc.ConnectionInputMulti(write), option)
	done := make(chan struct{})
	interrupt := func() { input.Interrupt(); read.Interrupt() }
	stop := context.AfterFunc(ctx, interrupt)
	go func() { defer close(done); h.Dispatch(ctx, &buf.Link{Reader: input, Writer: output}) }()
	defer func() { stop(); cancel(); interrupt(); <-done }()
	return use(c, write.Close)
}

type plane struct {
	hits     routeCounters
	s        *session
	engine   *engine
	selected bool
	mu       sync.Mutex
	active   int
	closing  bool
	flows    sync.WaitGroup
}

func (p *plane) admit(b []byte, reply bool) bool { return p.s.validFrame(b, reply) }
func (p *plane) enter() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing || p.active >= 128 || p.s.ctx.Err() != nil {
		return false
	}
	p.active++
	p.flows.Add(1)
	return true
}
func (p *plane) leave() {
	p.mu.Lock()
	p.active--
	p.mu.Unlock()
	p.flows.Done()
}
func (p *plane) close() {
	p.mu.Lock()
	p.closing = true
	p.mu.Unlock()
	// Abort pending TCP handshakes as well as accepted endpoints.
	p.s.stack.Close()
	p.flows.Wait()
	p.engine.close()
}

func startPlane(e *engine, vpn, dual, selected bool) (*session, error) {
	s, err := stackWithQueue(128)
	if err != nil {
		return nil, err
	}
	if s.stack.SetPromiscuousMode(1, true) != nil || s.stack.SetSpoofing(1, true) != nil {
		s.close()
		return nil, unsupported
	}
	s.vpn, s.dual = vpn, dual
	p := &plane{s: s, engine: e, selected: selected}
	s.forwarding = p
	forward := tcp.NewForwarder(s.stack, 0, 32, func(r *tcp.ForwarderRequest) {
		if !p.enter() {
			r.Complete(false)
			return
		}
		defer p.leave()
		id := r.ID()
		var q waiter.Queue
		ep, err := r.CreateEndpoint(&q)
		r.Complete(err != nil)
		if err == nil {
			p.serve(id, gonet.NewTCPConn(&q, ep), "tcp")
		}
	})
	s.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, forward.HandlePacket)
	// Synchronous CreateEndpoint consumes the first datagram while pkt is
	// borrowed. Later packets reach the connected endpoint directly.
	s.stack.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		if !p.enter() {
			return true
		}
		var q waiter.Queue
		ep, err := udp.NewForwarderRequest(s.stack, id, pkt).CreateEndpoint(&q)
		if err != nil {
			p.leave()
			return true
		}
		go func() { defer p.leave(); p.serve(id, gonet.NewUDPConn(&q, ep), "udp") }()
		return true
	})
	return s, nil
}

func (p *plane) serve(id stack.TransportEndpointID, local net.Conn, network string) {
	ctx, cancel := context.WithCancel(p.s.ctx)
	defer cancel()
	defer local.Close()
	stop := context.AfterFunc(ctx, func() { local.Close() })
	defer stop()
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || !ip.IsGlobalUnicast() || ip.Is4In6() || id.LocalPort == 0 || ctx.Err() != nil {
		return
	}
	dst := netip.AddrPortFrom(ip, id.LocalPort)
	datagram := network == "udp"
	tag, needHost := countedRoute(p.engine.policy, dst, network, "", &p.hits)
	var initial []byte
	if needHost {
		host, data := sniff(ctx, local, datagram)
		if host == "" {
			p.hits[66].Add(1)
			return
		}
		tag, _ = countedRoute(p.engine.policy, dst, network, host, &p.hits)
		initial = data
	}
	if tag == reject {
		return
	}
	if tag == "direct" {
		// Only an explicit, matched CIDR can reach this branch. Use the
		// original numeric destination, never a sniffed hostname or system DNS.
		if !p.s.vpn || dst.Port() == 53 {
			return
		}
		d := net.Dialer{Timeout: 8 * time.Second}
		conn, err := d.DialContext(ctx, network, dst.String())
		if err != nil {
			return
		}
		defer conn.Close()
		end := context.AfterFunc(ctx, func() { conn.Close() })
		defer end()
		finish := func() error { return conn.Close() }
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			finish = tcpConn.CloseWrite
		}
		relay(ctx, cancel, local, conn, initial, datagram, finish)
		return
	}
	target := xnet.TCPDestination(xnet.IPAddress(ip.AsSlice()), xnet.Port(dst.Port()))
	if datagram {
		target.Network = xnet.Network_UDP
	}
	if p.selected {
		target = xnet.TCPDestination(xnet.DomainAddress(selectedHost), 443)
	}
	if datagram && dst.Port() == 53 && p.s.vpn {
		if tag == "probe" && !needHost {
			dispatchDNS(ctx, cancel, p.engine.handlers[tag], target, local)
		}
		return
	}
	_ = withStream(ctx, p.engine.handlers[tag], target, func(remote net.Conn, finish func() error) error {
		return relay(ctx, cancel, local, remote, initial, datagram, finish)
	})
}

func relay(ctx context.Context, cancel context.CancelFunc, local, remote net.Conn, initial []byte, udp bool, finish func() error) error {
	idle := 5 * time.Minute
	if udp {
		idle = 60 * time.Second
	}
	// On timeout both directions must unblock, even with a stalled writer.
	timer := time.AfterFunc(idle, cancel)
	defer timer.Stop()
	pump := func(dst, src net.Conn) error {
		var block [buf.Size + 1]byte
		for ctx.Err() == nil {
			n, err := src.Read(block[:])
			if udp && n > buf.Size {
				return io.ErrShortBuffer
			}
			if n > 0 {
				timer.Reset(idle)
				if m, e := dst.Write(block[:n]); e != nil || m != n {
					return io.ErrShortWrite
				}
			}
			if err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	if len(initial) > 0 {
		if n, err := remote.Write(initial); err != nil || n != len(initial) {
			return io.ErrShortWrite
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := pump(remote, local); !udp && err == io.EOF {
			_ = finish()
			return
		}
		cancel()
	}()
	err := pump(local, remote)
	cancel()
	<-done
	return err
}
