//go:build xray && mobile

package main

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	httpinfo "github.com/xtls/xray-core/common/protocol/http"
	quicinfo "github.com/xtls/xray-core/common/protocol/quic"
	tlsinfo "github.com/xtls/xray-core/common/protocol/tls"
)

const reject = ""

// First match wins. A missing hostname pauses evaluation before later CIDR
// or direct rules. DNS always uses the primary handler, including TCP retry.
func route(policy mobilePolicy, dst netip.AddrPort, network, host string) (string, bool) {
	return countedRoute(policy, dst, network, host, nil)
}

// Slots 0...63 are compiled rule indices, 64 default, 65 DNS, 66 no hostname.
type routeCounters [67]atomic.Uint64

func countedRoute(policy mobilePolicy, dst netip.AddrPort, network, host string, hits *routeCounters) (string, bool) {
	record := func(i int) {
		if hits != nil {
			hits[i].Add(1)
		}
	}

	if dst.Port() == 53 {
		record(65)
		return "probe", false
	}
	for i, r := range policy.Rules {
		if r.Network != "" && r.Network != network || r.Port != 0 && r.Port != dst.Port() {
			continue
		}
		if len(r.CIDR) > 0 {
			prefix, err := netip.ParsePrefix(r.CIDR[0])
			if err != nil {
				return reject, false
			}
			if !prefix.Contains(dst.Addr()) {
				continue
			}
		}
		if len(r.Domain)+len(r.Suffix) > 0 {
			if host == "" {
				return reject, true
			}
			if len(r.Domain) > 0 && host != r.Domain[0] {
				continue
			}
			if len(r.Suffix) > 0 && host != r.Suffix[0] && !strings.HasSuffix(host, "."+r.Suffix[0]) {
				continue
			}
		}
		record(i)
		if r.Action != "route" {
			return reject, false
		}
		return r.Outbound, false
	}
	record(64)
	return "probe", false
}

// Inspect a bounded prefix without altering the bytes later replayed to
// the chosen outbound. In particular, QUIC parsing may mutate its input.
func sniff(ctx context.Context, c net.Conn, udp bool) (string, []byte) {
	if c.SetReadDeadline(time.Now().Add(2*time.Second)) != nil {
		return "", nil
	}
	defer c.SetReadDeadline(time.Time{})
	b := make([]byte, 8192)
	n := 0
	for n < len(b) {
		size, err := c.Read(b[n:])
		if err != nil || size == 0 {
			return "", nil
		}
		n += size
		var host string
		switch {
		case udp:
			if h, err := quicinfo.SniffQUIC(bytes.Clone(b[:n])); err == nil && h != nil {
				host = h.Domain()
			}
		case b[0] == 22:
			if n < 5 || n < 5+int(b[3])*256+int(b[4]) {
				continue
			}
			if h, err := tlsinfo.SniffTLS(b[:n]); err == nil && h != nil {
				host = h.Domain()
			}
		default:
			if !bytes.Contains(b[:n], []byte("\r\n\r\n")) {
				continue
			}
			if h, err := httpinfo.SniffHTTP(b[:n], ctx); err == nil && h != nil {
				host = h.Domain()
			}
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if !validHost(host) {
			return "", nil
		}
		return host, b[:n]
	}
	return "", nil
}
