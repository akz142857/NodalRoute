package libbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

func validChecksum(data []byte) bool {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return sum == 65535
}

func frame(data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
}

func opened(t *testing.T) (*Channel, uint64) {
	t.Helper()
	c := new(Channel)
	id, err := c.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if c.current != nil {
			if err := c.Stop(c.generation); err != nil {
				t.Error(err)
			}
		}
	})
	return c, id
}

func TestM0RoundTrip(t *testing.T) {
	c, id := opened(t)
	for _, version := range []int{4, 6, 4, 6} {
		request := M0Fixture(version)
		if err := c.Send(id, frame(request)); err != nil {
			t.Fatal(err)
		}
		batch, err := c.Receive(id, 2*time.Second)
		if len(batch) < 2 || int(binary.BigEndian.Uint16(batch)) != len(batch)-2 {
			t.Fatal("invalid response batch", err)
		}
		response := batch[2:]
		if err != nil {
			t.Fatal(err)
		}
		off, src, dst := 20, 12, 16
		if version == 6 {
			off, src, dst = 40, 8, 24
		}
		if len(response) < off+8 || response[0]>>4 != byte(version) ||
			!bytes.Equal(response[src:dst], request[dst:off]) || !bytes.Equal(response[dst:off], request[src:dst]) ||
			!bytes.Equal(response[off:off+4], []byte{0, 53, 192, 0}) || int(binary.BigEndian.Uint16(response[off+4:])) != len(response)-off {
			t.Fatal("unexpected IP or UDP envelope")
		}
		for _, frame := range [][]byte{request, response} {
			if version == 4 && (frame[9] != 17 || !validChecksum(frame[:off])) {
				t.Fatal("invalid IPv4 header")
			}
			if version == 6 && frame[6] != 17 {
				t.Fatal("unexpected IPv6 protocol")
			}
			// The extra zero words of the IPv6 pseudo-header sum to zero.
			pseudo := bytes.Clone(frame[src:off])
			pseudo = append(pseudo, 0, 17, frame[off+4], frame[off+5])
			if !validChecksum(append(pseudo, frame[off:]...)) {
				t.Fatalf("IPv%d: wrong UDP checksum", version)
			}
		}
		var msg dns.Msg
		if err := msg.Unpack(response[off+8:]); err != nil {
			t.Fatal(err)
		}
		if !msg.Response || msg.Id != uint16(0x4200+version) || msg.Rcode != dns.RcodeSuccess || len(msg.Answer) != 1 {
			t.Fatal("unexpected DNS response")
		}
		a, ok := msg.Answer[0].(*dns.A)
		if !ok || a.Header().Name != "m0.invalid." || a.A.String() != "192.0.2.42" {
			t.Fatal("wrong answer")
		}
		t.Logf("IPv%d: %d -> %d bytes, local DNS answer verified", version, len(request), len(response))
	}
}

func TestM0RejectUnexpected(t *testing.T) {
	c, id := opened(t)
	changed := M0Fixture(4)
	changed[19] ^= 1
	for _, bad := range [][]byte{nil, frame(changed), {0}, {0, 0}, frame(M0Fixture(4)[:20]), frame(make([]byte, 1281)), append(frame(M0Fixture(4)), 0), bytes.Repeat(frame(M0Fixture(4)), 9)} {
		if err := c.Send(id, bad); err == nil {
			t.Fatal("accepted non-fixture")
		}
	}
}

func TestM0BoundedLink(t *testing.T) {
	link := &m0Link{channel.New(1, 1280, "")}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(M0Fixture(4))})
	defer pkt.DecRef()
	if _, err := link.WritePacket(pkt); err != nil {
		t.Fatal(err)
	}
	if _, err := link.WritePacket(pkt); err == nil {
		t.Fatal("full queue accepted packet")
	}
	link.Close()
	if _, err := link.WritePacket(pkt); err == nil {
		t.Fatal("closed queue accepted packet")
	}
}

func TestM0LongSession(t *testing.T) {
	c, id := opened(t)
	if _, err := c.Start(); !errors.Is(err, ErrBusy) {
		t.Fatal("duplicate start", err)
	}
	pair := append(frame(M0Fixture(4)), frame(M0Fixture(6))...)
	for i := 0; i < 128; i++ {
		if err := c.Send(id, bytes.Repeat(pair, 4)); err != nil {
			t.Fatal(i, err)
		}
		if err := c.Send(id, pair); !errors.Is(err, ErrBusy) {
			t.Fatal("no backpressure", err)
		}
		counts := [2]int{}
		for counts[0]+counts[1] < 8 {
			batch, err := c.Receive(id, 2*time.Second)
			if err != nil {
				t.Fatal(i, err)
			}
			for len(batch) > 0 {
				n := int(binary.BigEndian.Uint16(batch))
				packet := batch[2 : n+2]
				batch = batch[n+2:]
				switch packet[0] >> 4 {
				case 4:
					counts[0]++
				case 6:
					counts[1]++
				default:
					t.Fatal("unknown family")
				}
				if !bytes.HasSuffix(packet, []byte{192, 0, 2, 42}) {
					t.Fatal("wrong answer")
				}
			}
		}
		if counts != [2]int{4, 4} {
			t.Fatal("lost or duplicated response", counts)
		}
	}
	if _, err := c.Receive(id, time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

// Observe Receive creating its timeout context after it owns the reader lock.
// Polling that lock with TryLock can make the first Receive reject itself as busy.
type readerStartContext struct {
	context.Context
	once    sync.Once
	started chan struct{}
}

func (ctx *readerStartContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.started) })
	return ctx.Context.Done()
}

func TestM0StopAndRestart(t *testing.T) {
	c, old := opened(t)
	ctx := &readerStartContext{Context: c.current.ctx, started: make(chan struct{})}
	c.current.ctx = ctx
	done := make(chan error, 1)
	go func() { _, err := c.Receive(old, time.Minute); done <- err }()
	select {
	case <-ctx.started:
	case err := <-done:
		t.Fatal("first read returned early", err)
	case <-time.After(time.Second):
		t.Fatal("read did not start")
	}
	if _, err := c.Receive(old, time.Millisecond); !errors.Is(err, ErrBusy) {
		t.Fatal("second reader", err)
	}
	if err := c.Stop(old); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, os.ErrClosed) {
		t.Fatal("read not cancelled", err)
	}
	id, err := c.Start()
	if err != nil || id == old {
		t.Fatal("bad restart", err)
	}
	if !errors.Is(c.Stop(old), os.ErrClosed) || !errors.Is(c.Send(old, frame(M0Fixture(4))), os.ErrClosed) {
		t.Fatal("stale handle")
	}
	if _, err := c.Receive(old, time.Second); !errors.Is(err, os.ErrClosed) {
		t.Fatal("stale read", err)
	}
	if err := c.Send(id, frame(M0Fixture(6))); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(id); err != nil {
		t.Fatal(err)
	}
	next, err := c.Start()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Receive(next, 5*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("cross-session reply", err)
	}
}
