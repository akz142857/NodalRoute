// Start only on an explicitly selected local RFC1918 interface.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/sagernet/sing-box/internal/m0peer"
)

func run() bool {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		return false
	}
	mode := ""
	if len(os.Args) == 4 {
		mode = os.Args[3]
	}
	if mode != "" && mode != "recovery" && mode != "protocols" && mode != "handoff" {
		return false
	}
	ip, err := netip.ParseAddr(os.Args[1])
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return false
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip.AsSlice()})
	if err != nil {
		return false
	}
	defer l.Close()
	expiry := time.Now().Add(10 * time.Minute)
	if l.SetDeadline(expiry) != nil {
		return false
	}
	var ticket [30]byte
	copy(ticket[:4], ip.AsSlice())
	binary.BigEndian.PutUint16(ticket[4:], uint16(l.Addr().(*net.TCPAddr).Port))
	rand.Read(ticket[6:22])
	binary.BigEndian.PutUint64(ticket[22:], uint64(expiry.Unix()))
	h := &m0peer.Handler{Scenario: mode}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if mode == "protocols" {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice(), Port: l.Addr().(*net.TCPAddr).Port})
		if err != nil {
			return false
		}
		defer u.Close()
		if u.SetDeadline(expiry) != nil {
			return false
		}
		go func() {
			if h.ServeUDP(ctx, u, ticket[6:22]) != nil {
				l.Close()
			}
		}()
	}
	f, err := os.OpenFile(os.Args[2], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false
	}
	defer os.Remove(os.Args[2])
	_, err = f.Write(ticket[:])
	if f.Close() != nil || err != nil {
		return false
	}
	fmt.Println("M0-B peer ready (10 minute limit)")

	err = h.Serve(l, ticket[6:22])
	fmt.Printf("authenticated preflight=%d data=%d\n", h.Ready.Load(), h.Verified.Load())
	fmt.Printf("interrupt=%d refused=%d tcp6=%d udp4=%d udp6=%d dns4=%d dns6=%d finished=%d\n",
		h.Interrupted.Load(), h.Refused.Load(), h.TCP6.Load(), h.UDP4.Load(), h.UDP6.Load(), h.DNS4.Load(), h.DNS6.Load(), h.Finished.Load())
	if err != nil || h.Verified.Load() < 1 {
		return false
	}
	if mode != "" && h.Finished.Load() != 1 {
		return false
	}
	switch mode {
	case "recovery":
		return h.Interrupted.Load() == 1 && h.Refused.Load() > 0 && h.Ready.Load() >= 3 && h.Verified.Load() >= 3
	case "protocols":
		return h.TCP6.Load() > 0 && h.UDP4.Load() > 0 && h.UDP6.Load() > 0 && h.DNS4.Load() > 0 && h.DNS6.Load() > 0
	case "handoff":
		return h.Ready.Load() >= 2 && h.Verified.Load() >= 2
	}
	return true
}

func main() {
	if !run() {
		fmt.Fprintln(os.Stderr, "M0-B peer stopped without a completed probe")
		os.Exit(1)
	}
}
