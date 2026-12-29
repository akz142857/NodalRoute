// Independent memory stack. Offline sessions admit only the two M0 fixtures.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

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
	"github.com/sagernet/gvisor/pkg/waiter"
)

const capacity = 8 * 1282

var fixtures = map[int][]byte{
	4: unhex("45000038000100004011f6b0c0000201c0000202c0000035002495b7420401000001000000000000026d3007696e76616c69640000010001"),
	6: unhex("600000000024114020010db800000000000000000000000120010db8000000000000000000000002c00000350024be44420601000001000000000000026d3007696e76616c69640000010001"),
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

type session struct {
	stack      *stack.Stack
	vpn, dual  bool
	forwarding interface {
		close()
		admit([]byte, bool) bool
	}
	link     *channel.Endpoint
	workers  sync.WaitGroup
	ctx      context.Context
	cancel   context.CancelFunc
	sockets  []net.PacketConn
	offline  [7]tcpip.Endpoint
	resolver resolver
	mu       sync.Mutex
	pending  int
	reader   sync.Mutex
	writer   sync.Mutex
}

func newStack() (*session, error) { return stackWithQueue(8) }
func stackWithQueue(size int) (*session, error) {
	s := &session{link: channel.New(size, 1280, "")}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, tcp.NewProtocol},
	})
	if err := s.stack.CreateNIC(1, s.link); err != nil {
		s.close()
		return nil, errors.New(err.String())
	}
	s.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	return s, nil
}

func (s *session) bind(ip string, port uint16) (tcpip.FullAddress, tcpip.NetworkProtocolNumber, error) {
	addr := netip.MustParseAddr(ip)
	proto := ipv4.ProtocolNumber
	if addr.Is6() {
		proto = ipv6.ProtocolNumber
	}
	a := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(addr.AsSlice()), Port: port}
	err := s.stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: a.Addr.WithPrefix()}, stack.AddressProperties{})
	if err != nil {
		return a, proto, errors.New(err.String())
	}
	return a, proto, nil
}

type resolver interface {
	query(context.Context, bool, []byte) ([]byte, error)
	close()
}

func startDNS(resolve resolver) (*session, error) {
	s, err := newStack()
	if err != nil {
		return nil, err
	}
	s.resolver = resolve
	for _, ip := range []string{"192.0.2.2", "2001:db8::2"} {
		a, proto, err := s.bind(ip, 53)
		if err != nil {
			s.close()
			return nil, err
		}
		if resolve == nil {
			ep, e := s.stack.NewEndpoint(udp.ProtocolNumber, proto, new(waiter.Queue))
			if e != nil {
				s.close()
				return nil, unsupported
			}
			if e = ep.Bind(a); e != nil {
				ep.Close()
				s.close()
				return nil, unsupported
			}
			version := 4
			if proto == ipv6.ProtocolNumber {
				version = 6
			}
			s.offline[version] = ep
			continue
		}
		c, err := gonet.DialUDP(s.stack, &a, nil, proto)
		if err != nil {
			s.close()
			return nil, err
		}
		s.sockets = append(s.sockets, c)
		s.workers.Go(func() {
			var b [512]byte
			for {
				n, src, err := c.ReadFrom(b[:])
				if err != nil {
					return
				}
				// The input gate has already checked the complete IP, UDP and DNS bytes.
				if n != 28 {
					s.cancel()
					return
				}
				answer, err := resolve.query(s.ctx, proto == ipv6.ProtocolNumber, b[:n])
				if err != nil || len(answer) != 44 || !bytes.Equal(answer[:2], b[:2]) || answer[2] != 0x81 || answer[3] != 0x80 || answer[7] != 1 || !bytes.Equal(answer[12:28], b[12:28]) || !bytes.Equal(answer[40:], []byte{192, 0, 2, 42}) {
					s.cancel()
					return
				}
				if _, err = c.WriteTo(answer, src); err != nil {
					s.cancel()
					return
				}
			}
		})
	}
	return s, nil
}

// The offline check has only two exact, prevalidated requests. InjectInbound
// delivers UDP synchronously. Drain the same stack endpoint without waking
// two parked goroutines or scheduling a second receive for a dual-stack pair.
func (s *session) answerOffline(ep tcpip.Endpoint) bool {
	var b [44]byte
	w := tcpip.SliceWriter(b[:28])
	r, err := ep.Read(&w, tcpip.ReadOptions{NeedRemoteAddr: true})
	if err != nil || r.Count != 28 {
		return false
	}
	binary.BigEndian.PutUint16(b[2:], 0x8180)
	binary.BigEndian.PutUint16(b[6:], 1)
	copy(b[28:], []byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 42})
	n, err := ep.Write(bytes.NewReader(b[:]), tcpip.WriteOptions{To: &r.RemoteAddr})
	return err == nil && n == 44
}

func (s *session) close() {
	for _, ep := range s.offline {
		if ep != nil {
			ep.Close()
		}
	}
	s.cancel()
	for _, c := range s.sockets {
		c.Close()
	}
	if s.forwarding != nil {
		s.forwarding.close()
	}
	s.workers.Wait()
	if s.resolver != nil {
		s.resolver.close()
	}
	if s.forwarding == nil {
		s.stack.Close()
	}
	s.stack.Wait()
	s.link.Close()
}

func (s *session) inject(frame []byte) {
	proto := header.IPv4ProtocolNumber
	if frame[0]>>4 == 6 {
		proto = header.IPv6ProtocolNumber
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(frame))})
	s.link.InjectInbound(proto, pkt)
	pkt.DecRef()
}

func (s *session) send(data []byte) int {
	var frames [8][]byte
	batch := frames[:0]
	for len(data) > 0 {
		if len(data) < 3 || len(batch) == 8 {
			return -1
		}
		n := int(binary.BigEndian.Uint16(data))
		data = data[2:]
		if n < 1 || n > len(data) || n > 1280 || (s.forwarding == nil && !bytes.Equal(data[:n], fixtures[int(data[0]>>4)])) || (s.forwarding != nil && !s.forwarding.admit(data[:n], false)) {
			return -1
		}
		batch = append(batch, data[:n])
		data = data[n:]
	}
	if len(batch) == 0 {
		return -1
	}
	if !s.writer.TryLock() {
		return -2
	}
	defer s.writer.Unlock()
	if s.forwarding == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	if s.ctx.Err() != nil {
		return -3
	}
	if s.forwarding == nil {
		if s.pending+len(batch) > 8 {
			return -2
		}
		s.pending += len(batch)
	}
	for _, frame := range batch {
		s.inject(frame)
		if ep := s.offline[frame[0]>>4]; ep != nil && !s.answerOffline(ep) {
			s.cancel()
			return -1
		}
	}
	return 0
}

func (s *session) receive(dst []byte, timeout time.Duration) int {
	if !s.reader.TryLock() {
		return -2
	}
	defer s.reader.Unlock()
	pkt := s.link.Read()
	if pkt == nil {
		ctx, cancel := context.WithTimeout(s.ctx, timeout)
		defer cancel()
		pkt = s.link.ReadContext(ctx)
	}
	if pkt == nil {
		if s.ctx.Err() != nil {
			return -3
		}
		return -4
	}
	out := dst[:0]
	count := 0
	for pkt != nil {
		if pkt.Size() > 1280 || pkt.Size() < 1 {
			pkt.DecRef()
			s.cancel()
			return -1
		}
		start := len(out) + 2
		out = binary.BigEndian.AppendUint16(out, uint16(pkt.Size()))
		for _, v := range pkt.AsSlices() {
			out = append(out, v...)
		}
		pkt.DecRef()
		if s.forwarding != nil && !s.forwarding.admit(out[start:], true) {
			return -1
		}
		count++
		if count == 8 {
			break
		}
		pkt = s.link.Read()
	}
	if s.forwarding == nil {
		s.mu.Lock()
		if count > s.pending {
			s.cancel()
			s.mu.Unlock()
			return -1
		}
		s.pending -= count
		s.mu.Unlock()
	}
	if s.ctx.Err() != nil {
		return -3
	}
	return len(out)
}
