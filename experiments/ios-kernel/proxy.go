//go:build !xray

// One transaction on a private TLS loopback peer. No system DNS, proxies,
// user nodes, traffic fallback, or persistent credentials.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

type peer struct {
	Port   uint16
	WS     bool
	Trojan bool
	Auth   []byte
}

func parseProfile(data []byte) (peer, error) {
	var p peer
	node, port, err := labNode(data)
	if err != nil {
		return p, err
	}
	p.Port = uint16(port)
	security, ok := node["tls"].(map[string]any)
	if !ok || len(security) != 2 || security["enabled"] != true || security["server_name"] != "peer.test" {
		return p, unsupported
	}
	if t, exists := node["transport"]; exists {
		ws, ok := t.(map[string]any)
		if !ok || len(ws) != 2 || ws["type"] != "ws" || ws["path"] != "/lab" {
			return p, unsupported
		}
		p.WS = true
		delete(node, "transport")
	}
	if len(node) != 6 {
		return p, unsupported
	}
	switch node["type"] {
	case "trojan":
		pass, ok := node["password"].(string)
		if !ok || pass == "" || len(pass) > 256 {
			return p, unsupported
		}
		digest := sha256.Sum224([]byte(pass))
		p.Trojan = true
		p.Auth = []byte(hex.EncodeToString(digest[:]))
	case "vless":
		id, ok := node["uuid"].(string)
		if !ok || len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
			return p, unsupported
		}
		p.Auth, err = hex.DecodeString(strings.ReplaceAll(id, "-", ""))
		if err != nil || len(p.Auth) != 16 {
			return peer{}, unsupported
		}
	default:
		return p, unsupported
	}
	return p, nil
}

func address(target netip.AddrPort, trojan bool) []byte {
	kind := byte(1)
	if target.Addr().Is6() {
		kind = 3
		if trojan {
			kind = 4
		}
	}
	b := append([]byte{kind}, target.Addr().AsSlice()...)
	if trojan {
		return binary.BigEndian.AppendUint16(b, target.Port())
	}
	return append(binary.BigEndian.AppendUint16(nil, target.Port()), b...)
}

func (p peer) request(target netip.AddrPort, udp bool, payload []byte) []byte {
	addr := address(target, p.Trojan)
	var b []byte
	if p.Trojan {
		cmd := byte(1)
		if udp {
			cmd = 3
		}
		b = append(b, p.Auth...)
		b = append(b, 13, 10, cmd)
		b = append(b, addr...)
		b = append(b, 13, 10)
		if udp {
			b = append(b, addr...)
		}
	} else {
		cmd := byte(1)
		if udp {
			cmd = 2
		}
		b = append([]byte{0}, p.Auth...)
		b = append(b, 0, cmd)
		b = append(b, addr...)
	}
	if udp {
		b = binary.BigEndian.AppendUint16(b, uint16(len(payload)))
		if p.Trojan {
			b = append(b, 13, 10)
		}
	}
	return append(b, payload...)
}

func expect(r io.Reader, expected []byte) error {
	buf := make([]byte, len(expected))
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	if !bytes.Equal(buf, expected) {
		return unsupported
	}
	return nil
}

// The lab contract is one fixed-size echo, or one bounded UDP reply.
func (p peer) reply(r io.Reader, target netip.AddrPort, udp bool, n int) ([]byte, error) {
	if !p.Trojan {
		if err := expect(r, []byte{0, 0}); err != nil {
			return nil, err
		}
	}
	if udp {
		if p.Trojan {
			if err := expect(r, address(target, true)); err != nil {
				return nil, err
			}
		}
		var size [2]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return nil, err
		}
		n = int(binary.BigEndian.Uint16(size[:]))
		if n < 1 || n > 1200 {
			return nil, unsupported
		}
		if p.Trojan {
			if err := expect(r, []byte{13, 10}); err != nil {
				return nil, err
			}
		}
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

type binaryReader struct {
	socket  *websocket.Conn
	current io.Reader
}

func (r *binaryReader) Read(dst []byte) (int, error) {
	for {
		if r.current == nil {
			kind, reader, err := r.socket.NextReader()
			if err != nil {
				return 0, err
			}
			if kind != websocket.BinaryMessage {
				return 0, unsupported
			}
			r.current = reader
		}
		n, err := r.current.Read(dst)
		if err != io.EOF {
			return n, err
		}
		r.current = nil
		if n > 0 {
			return n, nil
		}
	}
}

func (p peer) exchange(parent context.Context, cert *x509.Certificate, target netip.AddrPort, udp bool, payload []byte) ([]byte, error) {
	if cert == nil || len(payload) == 0 || len(payload) > 1200 ||
		(target.Addr() != netip.MustParseAddr("192.0.2.42") && target.Addr() != netip.MustParseAddr("2001:db8::42")) ||
		(target.Port() != 41001 && !(udp && target.Port() == 53)) {
		return nil, unsupported
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "peer.test"}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(p.Port)))
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	wire := p.request(target, udp, payload)
	if p.WS {
		ws := websocket.Dialer{TLSClientConfig: cfg, NetDialContext: func(context.Context, string, string) (net.Conn, error) { return raw, nil }}
		conn, _, err := ws.DialContext(ctx, "wss://peer.test/lab", nil)
		if err != nil {
			return nil, err
		}
		conn.SetReadLimit(4096)
		if err = raw.SetDeadline(deadline); err != nil {
			return nil, err
		}
		if err = conn.WriteMessage(websocket.BinaryMessage, wire); err != nil {
			return nil, err
		}
		return p.reply(&binaryReader{socket: conn}, target, udp, len(payload))
	}
	conn := tls.Client(raw, cfg)
	if err = conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if _, err = conn.Write(wire); err != nil {
		return nil, err
	}
	return p.reply(conn, target, udp, len(payload))
}
