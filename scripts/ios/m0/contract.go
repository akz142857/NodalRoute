// Shared packet admission, measurement ownership and probe contract.
package libbox

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// The system sees only the same TEST-NET /32 as the lab probe. Only
// this single TCP tuple may reach the desktop connectivity check host.
const selectedHost = "www.apple.com"

// Reserve a cancellable operation before dispatch to a Swift worker. IDs are
// never recycled. Late cancellation cannot stop a subsequent measurement.
type latencyJob struct {
	ctx     context.Context
	cancel  context.CancelFunc
	started bool
}

var latencyJobs = struct {
	sync.Mutex
	next   uint64
	active map[uint64]*latencyJob
}{active: make(map[uint64]*latencyJob)}

func ReserveLatency() uint64 {
	latencyJobs.Lock()
	defer latencyJobs.Unlock()
	if len(latencyJobs.active) >= 2 || latencyJobs.next == ^uint64(0) {
		return 0
	}
	latencyJobs.next++
	ctx, cancel := context.WithCancel(context.Background())
	latencyJobs.active[latencyJobs.next] = &latencyJob{ctx: ctx, cancel: cancel}
	return latencyJobs.next
}

func CancelLatency(id uint64) {
	latencyJobs.Lock()
	defer latencyJobs.Unlock()
	if job := latencyJobs.active[id]; job != nil {
		job.cancel()
		if !job.started {
			delete(latencyJobs.active, id)
		}
	}
}

func MeasureSelected(id uint64, data []byte) (int, error) {
	return runLatency(id, data, nil)
}

func runLatency(id uint64, data []byte, roots *x509.CertPool) (int, error) {
	latencyJobs.Lock()
	job := latencyJobs.active[id]
	if job == nil || job.started {
		latencyJobs.Unlock()
		return 0, context.Canceled
	}
	job.started = true
	latencyJobs.Unlock()
	defer func() {
		job.cancel()
		latencyJobs.Lock()
		delete(latencyJobs.active, id)
		latencyJobs.Unlock()
	}()
	return measureSelected(job.ctx, data, roots)
}

// Enforce the tuple in both directions, before injection and before writing
// to iOS. No fragments, IPv4 options, IPv6 extensions, or other destinations.
func probeFrame(p []byte, reply, dual bool) bool {
	if len(p) < 20 {
		return false
	}
	var local, remote, src, dst netip.Addr
	var proto byte
	switch p[0] >> 4 {
	case 4:
		if p[0] != 0x45 || int(binary.BigEndian.Uint16(p[2:])) != len(p) || binary.BigEndian.Uint16(p[6:])&0xbfff != 0 {
			return false
		}
		src, dst = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
		local, remote = netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.42")
		proto, p = p[9], p[20:]
	case 6:
		if !dual || len(p) < 40 || int(binary.BigEndian.Uint16(p[4:])) != len(p)-40 {
			return false
		}
		src, dst = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
		local, remote = netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::42")
		proto, p = p[6], p[40:]
	default:
		return false
	}
	if len(p) < 8 {
		return false
	}
	sp, dp := binary.BigEndian.Uint16(p), binary.BigEndian.Uint16(p[2:])
	if reply {
		src, dst, sp, dp = dst, src, dp, sp
	}
	if src != local || dst != remote || sp == 0 {
		return false
	}
	switch proto {
	case 6:
		return dp == 41001 && len(p) >= 20 && p[12]>>4 >= 5 && int(p[12]>>4)*4 <= len(p)
	case 17:
		if !dual || int(binary.BigEndian.Uint16(p[4:])) != len(p) {
			return false
		}
		payload := p[8:]
		if dp == 41001 {
			return len(payload) == 20 && ((!reply && string(payload[:4]) == "NRU0") || (reply && string(payload[:4]) == "NRU1"))
		}
		return dp == 53 && probeDNS(payload, reply)
	}
	return false
}

// Accept only the dedicated, random single-label A / AAAA challenges.
// Never forward a system query for a user domain to the development peer.
func probeDNS(data []byte, reply bool) bool {
	var msg dns.Msg
	if len(data) > 1024 || msg.Unpack(data) != nil || msg.Response != reply || msg.Opcode != dns.OpcodeQuery ||
		len(msg.Question) != 1 || len(msg.Ns) > 0 || (!reply && len(msg.Answer) > 0) {
		return false
	}
	q := msg.Question[0]
	name := strings.ToLower(q.Name)
	if q.Qclass != dns.ClassINET || (q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA) ||
		len(name) != 32+len(".m0b.test.") || !strings.HasSuffix(name, ".m0b.test.") {
		return false
	}
	_, err := hex.DecodeString(name[:32])
	return err == nil
}

func (s *session) validFrame(p []byte, reply bool) bool {
	if !s.vpn {
		return probeFrame(p, reply, s.dual)
	}
	if len(p) < 20 {
		return false
	}
	switch p[0] >> 4 {
	case 4:
		offset := 12
		if reply {
			offset = 16
		}
		ihl := int(p[0]&15) * 4
		return ihl >= 20 && ihl <= len(p) && int(binary.BigEndian.Uint16(p[2:])) == len(p) &&
			bytes.Equal(p[offset:offset+4], []byte{192, 0, 2, 1})
	case 6:
		offset := 8
		if reply {
			offset = 24
		}
		return len(p) >= 40 && int(binary.BigEndian.Uint16(p[4:]))+40 == len(p) &&
			bytes.Equal(p[offset:offset+16], []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	}
	return false
}
