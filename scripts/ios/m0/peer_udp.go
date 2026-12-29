package m0peer

import (
	"context"
	"encoding/hex"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Never recurse or forward. Only synthetic one-label challenges in m0b.test.
func answerDNS(request []byte) ([]byte, error) {
	var q dns.Msg
	if len(request) > 1024 || q.Unpack(request) != nil || q.Response || q.Opcode != dns.OpcodeQuery ||
		len(q.Question) != 1 || q.Question[0].Qclass != dns.ClassINET || len(q.Answer)+len(q.Ns) != 0 {
		return nil, os.ErrPermission
	}
	item := q.Question[0]
	name := strings.ToLower(item.Name)
	if len(name) != 32+len(".m0b.test.") || !strings.HasSuffix(name, ".m0b.test.") {
		return nil, os.ErrPermission
	}
	if _, err := hex.DecodeString(name[:32]); err != nil {
		return nil, os.ErrPermission
	}
	var r dns.Msg
	r.SetReply(&q)
	r.Authoritative = true
	h := dns.RR_Header{Name: item.Name, Rrtype: item.Qtype, Class: dns.ClassINET}
	switch item.Qtype {
	case dns.TypeA:
		r.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(203, 0, 113, 42)}}
	case dns.TypeAAAA:
		r.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8:1::42")}}
	default:
		return nil, os.ErrPermission
	}
	return r.Pack()
}

func (h *Handler) datagram(dst M.Socksaddr, data []byte) ([]byte, *atomic.Int32) {
	if h.offline() || h.Ready.Load() == 0 || dst.Fqdn != "" {
		return nil, nil
	}
	v6 := dst.Addr.String() == "2001:db8::42"
	if !v6 && dst.Addr.String() != "192.0.2.42" {
		return nil, nil
	}
	if dst.Port == 41001 && len(data) == 20 && string(data[:4]) == "NRU0" {
		resp := append([]byte("NRU1"), data[4:]...)
		if v6 {
			return resp, &h.UDP6
		}
		return resp, &h.UDP4
	}
	if dst.Port == 53 {
		resp, err := answerDNS(data)
		if err == nil {
			if v6 {
				return resp, &h.DNS6
			}
			return resp, &h.DNS4
		}
	}
	return nil, nil
}

func (h *Handler) NewPacketConnection(_ context.Context, c N.PacketConn, _ M.Metadata) error {
	in := buf.NewSize(2048)
	defer in.Release()
	for {
		in.Reset()
		if err := c.SetReadDeadline(time.Now().Add(6 * time.Second)); err != nil {
			return err
		}
		dst, err := c.ReadPacket(in)
		if err != nil {
			return err
		}
		data, count := h.datagram(dst, in.Bytes())
		if count == nil {
			continue
		}
		out := buf.NewSize(4096)
		out.Resize(2048, 0) // SS2022 headers and random DNS padding
		copy(out.Extend(len(data)), data)
		if err = c.WritePacket(out, dst); err != nil {
			return err
		}
		count.Add(1)
	}
}

func (h *Handler) ServeUDP(ctx context.Context, socket *net.UDPConn, key []byte) error {
	service, err := ss.NewService("2022-blake3-aes-128-gcm", key, 10, h, time.Now)
	if err != nil {
		return err
	}
	conn := bufio.NewPacketConn(socket)
	for {
		p := buf.NewSize(4096)
		source, err := conn.ReadPacket(p)
		if err != nil {
			p.Release()
			return err
		}
		if h.Ready.Load() == 0 || service.NewPacket(ctx, conn, p, M.Metadata{Source: source}) != nil {
			p.Release()
		}
	}
}
