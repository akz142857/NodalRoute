// NodalRoute, 2026-12-22. GPL-3.0-or-later.
package transport

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing/service"
)

const nrDir = "/private/var/run/com.claycosmos.nodalroute.pf"
const nrBudget = 4 * time.Second

type nrNode interface {
	adapter.Outbound
	NRMember() string
	NRObserveDNS(session string, ip netip.Addr, start time.Time, timeout bool)
}

type nrDoH struct {
	*HTTPSTransport
	selected func() nrNode
	verified func(string) string
}

func nrHTTPS(ctx context.Context, detour string, t *HTTPSTransport) adapter.DNSTransport {
	suffix, ok := strings.CutPrefix(t.Tag(), "nr-protected-dns-")
	if !ok || detour == "" || !t.serverAddr.IsIP() {
		return t
	}
	if _, err := strconv.ParseUint(suffix, 10, 32); err != nil {
		return t
	}
	manager := service.FromContext[adapter.OutboundManager](ctx)
	mode := service.PtrFromContext[clashmode.Manager](ctx)
	if manager == nil || mode == nil {
		return t
	}
	return &nrDoH{HTTPSTransport: t, verified: nrVerified, selected: func() nrNode {
		if !strings.EqualFold(mode.Mode(), "global") {
			return nil
		}
		out, _ := manager.Outbound(detour)
		return nrSelected(out)
	}}
}

// Follow explicit selectors only. Never ask a URLTest group for a candidate,
// use the default outbound, change modes, or perform a separate probe.
func nrSelected(out adapter.Outbound) nrNode {
	for depth := 0; depth < 12 && out != nil; depth++ {
		if out.Type() == C.TypeHysteria2 {
			if node, ok := out.(nrNode); ok && node.NRMember() != "" {
				return node
			}
			return nil
		}
		group, ok := out.(adapter.OutboundGroup)
		if !ok || out.Type() != C.TypeSelector {
			return nil
		}
		out = group.Selected("tcp")
	}
	return nil
}

func (t *nrDoH) ExchangeAsync(ctx context.Context, msg *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() { callback(t.Exchange(ctx, msg)) }()
}

func (t *nrDoH) Exchange(ctx context.Context, msg *mDNS.Msg) (*mDNS.Msg, error) {
	node := t.selected()
	if node == nil {
		return t.HTTPSTransport.Exchange(ctx, msg)
	}
	session := t.verified(node.NRMember())
	if session == "" {
		return t.HTTPSTransport.Exchange(ctx, msg)
	}
	start := time.Now()
	limited, cancel := context.WithTimeout(ctx, nrBudget)
	defer cancel()
	// Do not replay the request through a potentially changed selector.
	reply, err := t.exchange(limited, msg)
	if !t.keepIdle.Load() {
		t.CloseIdleConnections()
	}
	timeout := errors.Is(err, context.DeadlineExceeded) && limited.Err() == context.DeadlineExceeded && ctx.Err() == nil
	if err != nil && !timeout {
		return reply, err
	}
	if t.selected() != node || (timeout && (t.verified(node.NRMember()) != session || !t.retire(start))) {
		return reply, err
	}
	node.NRObserveDNS(session, t.serverAddr.Addr.Unmap(), start, timeout)
	return reply, err
}

// One replacement per failed pool. Give other multiplexed queries their
// remaining budget instead of force-closing every stream on the first timeout.
func (t *nrDoH) retire(start time.Time) bool {
	t.transportAccess.Lock()
	defer t.transportAccess.Unlock()
	if t.transportResetAt.After(start) {
		return false
	}
	old := t.transport
	t.transport = NewHTTPSTransportWrapper(t.dialer, t.serverAddr, t.fallback)
	t.transportResetAt = time.Now()
	old.CloseIdleConnections()
	time.AfterFunc(nrBudget, old.Close)
	return true
}

// Read only the helper's published proof. Refuse symlinks, missing markers,
// stale pulses, a different TUN process or any policy except one pinned node.
func nrTrusted(path string, dir bool) os.FileInfo {
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil
	}
	if dir && info.IsDir() || !dir && info.Mode().IsRegular() && info.Size() <= 16384 {
		return info
	}
	return nil
}

func nrVerified(member string) string {
	if nrTrusted(nrDir, true) == nil {
		return ""
	}
	for _, name := range []string{"paused", "blocked"} {
		if _, err := os.Lstat(nrDir + "/" + name); !os.IsNotExist(err) {
			return ""
		}
	}
	var data [3][]byte
	var pulse os.FileInfo
	var policyID uint64
	for i, name := range []string{"policy", "live", "verified"} {
		path := nrDir + "/" + name
		pulse = nrTrusted(path, false)
		if pulse == nil {
			return ""
		}
		if i == 0 {
			policyID = pulse.Sys().(*syscall.Stat_t).Ino
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return ""
		}
		data[i] = b
	}
	session := nrSession(member, os.Getpid(), data[0], data[1], data[2], time.Since(pulse.ModTime()))
	if session == "" {
		return ""
	}
	return session + strconv.FormatUint(policyID, 10)
}

func nrSession(member string, pid int, policy, live, verified []byte, age time.Duration) string {
	if age < 0 || age >= 25*time.Second || !bytes.Equal(live, verified) {
		return ""
	}
	fields := strings.Fields(string(live))
	if len(fields) != 3 || fields[1] != strconv.Itoa(pid) || !strings.HasPrefix(fields[0], "utun") {
		return ""
	}
	if _, err := strconv.ParseUint(fields[0][4:], 10, 32); err != nil {
		return ""
	}
	if hash, err := hex.DecodeString(fields[2]); err != nil || len(hash) != 32 {
		return ""
	}
	var p struct {
		Mode    string
		Region  *string
		Members []string
		Pause   *bool `json:"pause_recovery"`
	}
	if json.Unmarshal(policy, &p) != nil || p.Mode != "node" || p.Region != nil || p.Pause == nil || *p.Pause || len(p.Members) != 1 || member == "" || p.Members[0] != member {
		return ""
	}
	return string(live)
}
