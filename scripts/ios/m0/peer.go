// Test-only peer. Never linked into either iOS target. No arbitrary forwarding.
package m0peer

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
)

type Handler struct {
	// Empty preserves the original single-exchange test.
	Scenario                                              string
	Ready, Verified, TCP6, Interrupted, Refused, Finished atomic.Int32
	UDP4, UDP6, DNS4, DNS6                                atomic.Int32
	offlineUntil                                          atomic.Int64
}

func (h *Handler) offline() bool { return time.Now().UnixNano() < h.offlineUntil.Load() }

func (h *Handler) NewConnection(_ context.Context, c net.Conn, m M.Metadata) error {
	ipv6 := m.Destination.String() == "[2001:db8::42]:41001"
	if !ipv6 && m.Destination.String() != "192.0.2.42:41001" {
		return os.ErrPermission
	}
	var msg [20]byte
	if _, err := io.ReadFull(c, msg[:]); err != nil {
		return err
	}
	var counter *atomic.Int32
	switch {
	case !ipv6 && string(msg[:4]) == "NRB0":
		counter = &h.Ready
	case h.Ready.Load() == 0:
		return os.ErrPermission
	case string(msg[:4]) == "NRB2":
		counter = &h.Verified
		if ipv6 {
			counter = &h.TCP6
		}
	case !ipv6 && string(msg[:4]) == "NRB4" && h.Scenario == "recovery" && h.Interrupted.Load() == 0:
		// Acknowledge the fault, then close this connection. Reject subsequent
		// connections without data throughout the outage, even valid preflights.
		h.offlineUntil.Store(time.Now().Add(3 * time.Second).UnixNano())
		counter = &h.Interrupted
	case !ipv6 && string(msg[:4]) == "NRB8" && h.Scenario != "":
		counter = &h.Finished
	default:
		return os.ErrPermission
	}
	msg[3]++
	if n, err := c.Write(msg[:]); err != nil || n != len(msg) {
		return io.ErrShortWrite
	}
	counter.Add(1)
	return nil
}

func (*Handler) NewError(context.Context, error) {}

func (h *Handler) Serve(l net.Listener, key []byte) error {
	service, err := ss.NewService("2022-blake3-aes-128-gcm", key, 10, h, time.Now)
	if err != nil {
		return err
	}
	for h.Finished.Load() == 0 && (h.Scenario != "" || h.Verified.Load() == 0) {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.offline() {
			h.Refused.Add(1)
		} else if c.SetDeadline(time.Now().Add(6*time.Second)) == nil {
			_ = service.NewConnection(context.Background(), c, M.Metadata{})
		}
		c.Close()
	}
	return nil
}
