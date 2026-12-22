// NodalRoute, 2026-12-22. GPL-3.0-or-later.
package hysteria2

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
	"weak"

	"github.com/sagernet/sing-quic/hysteria2"
	M "github.com/sagernet/sing/common/metadata"
)

// A retired client must never be selected again. In the pinned sing-quic,
// pending offers hold the client and live QUIC connections retain &c.closeIdle.
// Weak references allow shutdown to reach those clients without keeping
// completed sessions alive or wrapping every TCP and UDP connection.
type nrClient struct {
	mu       sync.Mutex
	active   *hysteria2.Client
	draining []weak.Pointer[hysteria2.Client]
	keep     bool
	member   string
	spare    func() (*hysteria2.Client, error)
	health   nrHealth
}

func newNRClient(tag, detour string, options hysteria2.ClientOptions) (*nrClient, error) {
	client, err := hysteria2.NewClient(options)
	if err != nil {
		return nil, err
	}
	c := &nrClient{active: client, keep: true}
	peer := options.ServerAddress
	if tag != "" && peer.IsIP() && peer.Port != 0 && detour == "" && len(options.ServerPorts) == 0 && options.RealmOptions == nil {
		// Must match orchestrator::protection::identity, including the UTF-8 byte count.
		addr := netip.AddrPortFrom(peer.Addr.Unmap(), peer.Port)
		c.member = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s:true:%d:%s", addr, len(tag), tag))))
		c.spare = func() (*hysteria2.Client, error) { return hysteria2.NewClient(options) }
	}
	return c, nil
}

func (h *Outbound) NRMember() string { return h.client.member }

func (c *nrClient) current() *hysteria2.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

func (c *nrClient) DialConn(ctx context.Context, dst M.Socksaddr) (net.Conn, error) {
	return c.current().DialConn(ctx, dst)
}

func (c *nrClient) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return c.current().ListenPacket(ctx)
}

func (c *nrClient) SetKeepIdleConnections(keep bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keep = keep
	c.active.SetKeepIdleConnections(keep)
}

func (c *nrClient) CloseIdleConnections() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active.CloseIdleConnections()
	c.closeRetiredIdle()
}

func (c *nrClient) closeRetiredIdle() {
	c.draining = slices.DeleteFunc(c.draining, func(ref weak.Pointer[hysteria2.Client]) bool {
		client := ref.Value()
		if client == nil {
			return true
		}
		client.CloseIdleConnections()
		return false
	})
}

func (c *nrClient) CloseWithError(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.health = nrHealth{barrier: time.Now()}
	for _, ref := range c.draining {
		if client := ref.Value(); client != nil {
			client.CloseWithError(err)
		}
	}
	c.draining = nil
	return c.active.CloseWithError(err)
}

type nrHealth struct {
	session               string
	barrier, lastRotation time.Time
	degraded              bool
	// First and second non-overlapping timeouts per resolver IP.
	failures map[netip.Addr]nrFailure
}

type nrFailure struct {
	first, last time.Time
	repeated    bool
}

func (s *nrHealth) observe(session string, ip netip.Addr, start, now time.Time, timeout bool) string {
	if start.Before(s.barrier) {
		return ""
	}
	if s.session != session {
		s.failures = nil
		s.degraded = false
		s.session = session
	}
	if !timeout {
		s.barrier = now
		if !s.degraded {
			return ""
		}
		s.degraded = false
		s.failures = nil
		return "dns_resumed"
	}
	if s.failures == nil {
		s.failures = make(map[netip.Addr]nrFailure)
	}
	const window = 20 * time.Second
	for address, f := range s.failures {
		if now.Sub(f.first) > window {
			delete(s.failures, address)
		}
	}
	prev, exists := s.failures[ip]
	if start.Before(prev.last) {
		return ""
	}
	if !exists {
		prev.first = now
	}
	prev.last = now
	prev.repeated = exists
	s.degraded = true
	s.failures[ip] = prev
	if exists && now.Sub(s.lastRotation) >= time.Minute {
		for other, f := range s.failures {
			if other != ip && f.repeated {
				return "renew"
			}
		}
	}
	if !exists {
		return "doh_timeout"
	}
	return ""
}

func (s *nrHealth) rotated(now time.Time) {
	s.lastRotation = now
	s.barrier = now
	s.failures = nil
}

// No network reset, selector operation, or dial here. Only subsequent calls
// on this exact outbound can use the replacement, with the original options.
func (h *Outbound) NRObserveDNS(session string, ip netip.Addr, start time.Time, timeout bool) {
	c := h.client
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.member == "" || session == "" {
		return
	}
	event := c.health.observe(session, ip, start, time.Now(), timeout)
	if event == "" {
		return
	}
	if event == "renew" {
		next, err := c.spare()
		if err != nil {
			h.logger.Warn("nr-recovery event=renew_failed pf=verified node=pinned")
			return
		}
		c.closeRetiredIdle()
		next.SetKeepIdleConnections(c.keep)
		c.active.SetKeepIdleConnections(false)
		c.draining = append(c.draining, weak.Make(c.active))
		c.active = next
		c.health.rotated(time.Now())
		event = "same_node_session_rotated"
	}
	h.logger.Warn("nr-recovery event=", event, " pf=verified node=pinned")
}
