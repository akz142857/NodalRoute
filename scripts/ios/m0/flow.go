// Memory TUN. Compiled in a minimal package with the pinned libbox platform stub in a disposable source tree.
// No OS interface, system route, listener, user configuration or remote resolver.
package libbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
)

// Two complete IP/UDP DNS queries for m0.invalid. IDs 0x4204 / 0x4206.
// Allow exactly these frames. The probe must never forward device traffic.
func M0Fixture(version int) []byte {
	var data string
	switch version {
	case 4:
		data = "45000038000100004011f6b0c0000201c0000202c0000035002495b7420401000001000000000000026d3007696e76616c69640000010001"
	case 6:
		data = "600000000024114020010db800000000000000000000000120010db8000000000000000000000002c00000350024be44420601000001000000000000026d3007696e76616c69640000010001"
	}
	packet, _ := hex.DecodeString(data)
	return packet
}

const m0Config = `{
    "log":{"disabled":true},
    "inbounds":[{"type":"tun","tag":"m0","interface_name":"memory0","mtu":1280,
        "address":["192.0.2.1/30","2001:db8::1/126"],"stack":"gvisor","auto_route":false}],
    "dns":{"rules":[{"domain":"m0.invalid","action":"predefined","answer":["m0.invalid. 60 IN A 192.0.2.42"]},{"action":"reject"}]},
    "route":{"rules":[{"port":53,"action":"hijack-dns"},{"action":"reject"}]}
}`

type m0Platform struct {
	platformInterfaceStub // All non-packet services are intentionally unavailable.
	link                  *m0Link
}

func (*m0Platform) UnderNetworkExtension() bool { return true }
func (*m0Platform) UnderAppStore() bool         { return true }
func (*m0Platform) UsePlatformInterface() bool  { return true }
func (*m0Platform) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return nil
}
func (p *m0Platform) OpenInterface(o *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	if o.FileDescriptor != 0 || o.AutoRoute || o.Name != "memory0" || o.MTU != 1280 || p.link != nil {
		return nil, os.ErrInvalid
	}
	p.link = &m0Link{channel.New(QueueSize, o.MTU, "")}
	return p.link, nil
}

type m0Link struct{ ep *channel.Endpoint }

var _ tun.GVisorTun = (*m0Link)(nil)

func (*m0Link) Name() (string, error) { return "memory0", nil }
func (t *m0Link) Start() error {
	if !t.ep.IsAttached() {
		return errors.New("gVisor endpoint not attached")
	}
	return nil
}
func (t *m0Link) Close() error                       { t.ep.Close(); return nil }
func (*m0Link) UpdateRouteOptions(tun.Options) error { return os.ErrInvalid }

// No system/mixed stack fallback. gVisor uses only NewEndpoint and WritePacket.
func (*m0Link) Read([]byte) (int, error)  { return 0, os.ErrInvalid }
func (*m0Link) Write([]byte) (int, error) { return 0, os.ErrInvalid }
func (t *m0Link) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return t.ep, stack.NICOptions{}, nil
}
func (t *m0Link) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	var list stack.PacketBufferList
	list.PushBack(pkt)
	if n, err := t.ep.WritePackets(list); n != 1 || err != nil {
		return 0, io.ErrShortWrite
	}
	return pkt.Size(), nil
}

// The synthetic transport guarantees exactly one reply per accepted request.
// A real remote transport must apply queue limits independently in each direction.
const (
	QueueSize = 8
	MaxFrame  = 1280
	MaxBatch  = QueueSize * (MaxFrame + 2)
)

var ErrBusy = errors.New("M0 queue or reader busy")

type session struct {
	ctx               context.Context
	cancel            context.CancelFunc
	engine            *box.Box
	ep                *channel.Endpoint
	operations        sync.WaitGroup
	send, receive     sync.Mutex
	pending           atomic.Int32
	remote, dual, vpn bool
}

// Only one engine per process. Identity never crosses the ABI as a pointer.
// Stop invalidates the handle before cancelling waits and joining callers.
type Channel struct {
	lifecycle  sync.Mutex
	mu         sync.Mutex
	current    *session
	generation uint64
}

func (c *Channel) Start() (uint64, error) {
	return c.start(m0Config, false, false)
}

func (c *Channel) start(config string, remote, dual bool) (uint64, error) {
	if remote {
		return c.startChecked(config, dual, false, preflight)
	}
	return c.startChecked(config, false, false, nil)
}

// Only publish a remote session once its own outbound has passed preflight.
func (c *Channel) startChecked(config string, dual, vpn bool, check func(context.Context, *box.Box) error) (uint64, error) {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	// lifecycle serializes publishers. Do not hold the data-plane lock
	// during setup or a remote preflight. Late calls can reject the retired
	// handle immediately, even when the next generation is still dialing.
	c.mu.Lock()
	busy := c.current != nil || c.generation == ^uint64(0)
	c.mu.Unlock()
	if busy {
		return 0, ErrBusy
	}
	ctx, cancel := context.WithCancel(baseContext())
	platform := new(m0Platform)
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, platform)
	options, err := parseConfig(ctx, config)
	if err != nil {
		cancel()
		return 0, err
	}
	engine, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		return 0, err
	}
	if err = engine.Start(); err != nil {
		cancel()
		return 0, err
	}
	if platform.link == nil {
		cancel()
		return 0, errors.Join(errors.New("missing memory TUN"), engine.Close())
	}
	if check != nil {
		if err := check(ctx, engine); err != nil {
			cancel()
			return 0, errors.Join(err, engine.Close())
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	c.current = &session{remote: check != nil, dual: dual, vpn: vpn, ctx: ctx, cancel: cancel, engine: engine, ep: platform.link.ep}
	return c.generation, nil
}

func (c *Channel) acquire(id uint64) *session {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil || c.generation != id {
		return nil
	}
	c.current.operations.Add(1)
	return c.current
}

func (c *Channel) Stop(id uint64) error {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	c.mu.Lock()
	s := c.current
	if s == nil || id != c.generation {
		c.mu.Unlock()
		return os.ErrClosed
	}
	c.current = nil
	c.mu.Unlock()
	s.cancel()
	s.operations.Wait()
	return s.engine.Close()
}

// Diagnostic modes retain their exact destination allowlists. The VPN's
// virtual interface may carry arbitrary destinations, but no spoofed sources.

// A batch contains [big endian length, raw IP packet] pairs. Validate the
// complete batch and reserve space before injecting any part of the batch.
func (c *Channel) Send(id uint64, data []byte) error {
	if len(data) == 0 || len(data) > MaxBatch {
		return os.ErrInvalid
	}
	s := c.acquire(id)
	if s == nil {
		return os.ErrClosed
	}
	defer s.operations.Done()
	var frames [QueueSize][]byte
	count := 0
	for len(data) > 0 {
		if count == QueueSize || len(data) < 2 {
			return os.ErrInvalid
		}
		n := int(binary.BigEndian.Uint16(data))
		data = data[2:]
		if n == 0 || n > MaxFrame || n > len(data) {
			return os.ErrInvalid
		}
		if s.remote {
			if !s.validFrame(data[:n], false) {
				return os.ErrInvalid
			}
		} else if !bytes.Equal(data[:n], M0Fixture(int(data[0]>>4))) {
			return os.ErrInvalid
		}
		frames[count] = data[:n:n]
		count++
		data = data[n:]
	}
	if !s.send.TryLock() {
		return ErrBusy
	}
	defer s.send.Unlock()
	if !s.remote {
		if int(s.pending.Load())+count > QueueSize {
			return ErrBusy
		}
		s.pending.Add(int32(count))
	}
	for _, frame := range frames[:count] {
		if s.ctx.Err() != nil {
			return os.ErrClosed
		}
		protocol := header.IPv4ProtocolNumber
		if frame[0]>>4 == 6 {
			protocol = header.IPv6ProtocolNumber
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(frame))})
		s.ep.InjectInbound(protocol, pkt)
		pkt.DecRef()
	}
	return nil
}

// Wait for one response then drain whatever is ready. Stop interrupts the wait.
func (c *Channel) Receive(id uint64, timeout time.Duration) ([]byte, error) {
	s := c.acquire(id)
	if s == nil {
		return nil, os.ErrClosed
	}
	defer s.operations.Done()
	if !s.receive.TryLock() {
		return nil, ErrBusy
	}
	defer s.receive.Unlock()
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	pkt := s.ep.ReadContext(ctx)
	if pkt == nil {
		if s.ctx.Err() != nil {
			return nil, os.ErrClosed
		}
		return nil, context.DeadlineExceeded
	}
	result := make([]byte, 0, MaxBatch)
	for count := 1; ; count++ {
		size := pkt.Size()
		if size <= 0 || size > MaxFrame {
			pkt.DecRef()
			return nil, os.ErrInvalid
		}
		result = binary.BigEndian.AppendUint16(result, uint16(size))
		for _, part := range pkt.AsSlices() {
			result = append(result, part...)
		}
		pkt.DecRef()
		if s.remote {
			if !s.validFrame(result[len(result)-size:], true) {
				return nil, os.ErrInvalid
			}
		} else {
			s.pending.Add(-1)
		}
		if count == QueueSize {
			break
		}
		pkt = s.ep.Read()
		if pkt == nil {
			break
		}
	}
	if s.ctx.Err() != nil {
		return nil, os.ErrClosed
	}
	return result, nil
}
