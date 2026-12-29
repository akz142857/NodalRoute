//go:build xray && mobile

package main

import "C"
import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"io"
	"net"
	"net/netip"
	"time"
	"unsafe"

	xnet "github.com/xtls/xray-core/common/net"
)

func configBytes(b *C.uchar, n C.int) []byte {
	if b == nil || n <= 0 || n > MaxConfig {
		return nil
	}
	return bufferAt(b, int(n))
}

//export NRCheckNode
func NRCheckNode(data *C.uchar, n C.int) C.int {
	e, err := loadEngine(configBytes(data, n), false, nil)
	if err != nil {
		return -1
	}
	e.close()
	return 0
}

//export NRReserveLatency
func NRReserveLatency() C.ulonglong { return C.ulonglong(ReserveLatency()) }

//export NRCancelLatency
func NRCancelLatency(id C.ulonglong) { CancelLatency(uint64(id)) }

//export NRMeasureSelected
func NRMeasureSelected(id C.ulonglong, data *C.uchar, n C.int) C.int {
	ms, err := MeasureSelected(uint64(id), configBytes(data, n))
	if err != nil {
		return -1
	}
	return C.int(ms)
}

func activate(reg *registry, data []byte, vpn bool, roots *x509.CertPool) uint64 {
	return reg.create(func() (*session, error) {
		e, err := loadEngine(data, vpn, nil)
		if err != nil {
			return nil, err
		}
		// A selected probe cannot accept a VPN wrapper or its resolved groups.
		if !vpn && e.policy.Mode != "" {
			e.close()
			return nil, unsupported
		}
		if err := checkTLS(context.Background(), e.handlers["probe"], roots); err != nil {
			e.close()
			return nil, unsupported
		}
		s, err := startPlane(e, vpn, vpn, !vpn)
		if err != nil {
			e.close()
		}
		return s, err
	})
}

//export NRStartVPN
func NRStartVPN(data *C.uchar, n C.int) C.ulonglong {
	return C.ulonglong(activate(&lab, configBytes(data, n), true, nil))
}

//export NRStartSelected
func NRStartSelected(data *C.uchar, n C.int) C.ulonglong {
	return C.ulonglong(activate(&lab, configBytes(data, n), false, nil))
}

//export NRM0StartRemote
func NRM0StartRemote(data *C.uchar, n C.int, config *C.uchar, size C.int) C.ulonglong {
	if data == nil || (n != 22 && n != 23) {
		return 0
	}
	ticket := bufferAt(data, int(n))
	addr := netip.AddrFrom4([4]byte(ticket[:4]))
	port := uint16(ticket[4])<<8 | uint16(ticket[5])
	if !addr.IsPrivate() || port < 1024 || n == 23 && ticket[22] != 2 {
		return 0
	}
	expected := peerEndpoint(addr, port, ticket[6:22])
	raw := configBytes(config, size)
	if _, err := checkedProfile(raw, &expected); err != nil {
		return 0
	}
	return C.ulonglong(lab.create(func() (*session, error) {
		e, err := loadEngine(raw, false, nil)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		dst := xnet.TCPDestination(xnet.IPAddress([]byte{192, 0, 2, 42}), 41001)
		err = withStream(ctx, e.handlers["probe"], dst, func(c net.Conn, _ func() error) error {
			var q, a [20]byte
			copy(q[:], "NRB0")
			rand.Read(q[4:])
			if _, err := c.Write(q[:]); err != nil {
				return err
			}
			q[3] = '1'
			if _, err := io.ReadFull(c, a[:]); err != nil || q != a {
				return unsupported
			}
			return nil
		})
		if err != nil {
			e.close()
			return nil, err
		}
		s, err := startPlane(e, false, n == 23, false)
		if err != nil {
			e.close()
		}
		return s, err
	}))
}

//export NRRouteHits
func NRRouteHits(id C.ulonglong, out *C.ulonglong, count C.int) C.int {
	if out == nil || int(count) != len(routeCounters{}) {
		return -1
	}
	s := lab.acquire(uint64(id))
	if s == nil {
		return -1
	}
	defer lab.users.Done()
	p, ok := s.forwarding.(*plane)
	if !ok || !s.vpn {
		return -1
	}
	dst := unsafe.Slice(out, int(count))
	for i := range p.hits {
		dst[i] = C.ulonglong(p.hits[i].Load())
	}
	return 0
}
