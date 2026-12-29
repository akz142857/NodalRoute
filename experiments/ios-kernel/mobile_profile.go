//go:build xray && mobile

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy"
	hy "github.com/xtls/xray-core/proxy/hysteria"
	ss "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vl "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/vmess"
	vm "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/transport/internet"
	hyt "github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/reality"
)

// Reject duplicate keys (including escaped spellings) before the typed
// contract sees a last-wins map. The Rust and Swift encoders use different
// property orders, so byte equality against re-encoded JSON isn't sufficient.
func uniqueDocument(data []byte) bool {
	if len(data) == 0 || len(data) > MaxConfig {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	var visit func(int) bool
	visit = func(depth int) bool {
		if depth > 16 {
			return false
		}
		tok, err := d.Token()
		if err != nil {
			return false
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return true
		}
		keys := map[string]bool{}
		for d.More() {
			if delim == '{' {
				key, err := d.Token()
				k, ok := key.(string)
				if err != nil || !ok || keys[k] {
					return false
				}
				keys[k] = true
			}
			if !visit(depth + 1) {
				return false
			}
		}
		_, err = d.Token()
		return err == nil
	}
	if !visit(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func init() {
	internet.Transports["hysteria"] = internet.Transport{NewConfig: hyt.NewConfig, NewDialer: hyt.NewDialer}
}

// Only reached with a validated, closed profileEndpoint.
func mobilePeer(n profileEndpoint) (peer, error) {
	addr := xnet.NewIPOrDomain(xnet.ParseAddress(n.Server))
	if n.Type == "shadowsocks" {
		if cipher := classicCipher(n.Method); cipher != 0 {
			return peer{outbound: classicConfig(addr, n.Port, cipher, n.Password)}, nil
		}
		size := map[string]int{"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32, "2022-blake3-chacha20-poly1305": 32}[n.Method]
		key, err := base64.StdEncoding.Strict().DecodeString(n.Password)
		if err != nil || size == 0 || len(key) != size || base64.StdEncoding.EncodeToString(key) != n.Password {
			return peer{}, unsupported
		}
		return peer{outbound: &ss.ClientConfig{Address: addr, Port: uint32(n.Port), Method: n.Method, Key: n.Password}}, nil
	}
	p := peer{sni: n.TLS.ServerName}
	if p.sni == "" {
		p.sni = n.Server
	}
	if w := n.Transport; w != nil {
		p.websocket = true
		p.wsPath = w.Path
		p.wsHost = p.sni
		if p.wsPath == "" {
			p.wsPath = "/"
		}
		if w.Headers != nil {
			p.wsHost = w.Headers.Host
		}
	}
	if r := n.TLS.Reality; r != nil {
		key, err := base64.RawURLEncoding.Strict().DecodeString(r.PublicKey)
		if err != nil || len(key) != 32 {
			return peer{}, unsupported
		}
		sid := make([]byte, 8)
		if r.ShortID != nil {
			if _, err = hex.Decode(sid, []byte(*r.ShortID)); err != nil {
				return peer{}, unsupported
			}
		}
		p.reality = &reality.Config{ServerName: p.sni, Fingerprint: n.TLS.UTLS.Name, PublicKey: key, ShortId: sid, SpiderX: "/", SpiderY: make([]int64, 10)}
	}
	endpoint := &protocol.ServerEndpoint{Address: addr, Port: uint32(n.Port), User: &protocol.User{}}
	switch n.Type {
	case "hysteria2":
		if n.Transport != nil || n.Flow != "" || n.TLS.Reality != nil {
			return peer{}, unsupported
		}
		cfg := &hy.ClientConfig{Server: &protocol.ServerEndpoint{Address: addr, Port: uint32(n.Port)}}
		p.outbound = cfg
		p.specialTransport = &internet.TransportConfig{ProtocolName: "hysteria", Settings: serial.ToTypedMessage(&hyt.Config{Auth: n.Password, UdpIdleTimeout: 60})}
		p.specialClient = func(ctx context.Context) (proxy.Outbound, error) { return hy.NewClient(ctx, cfg) }
	case "vmess":
		endpoint.User.Account = serial.ToTypedMessage(&vmess.Account{Id: n.UUID, SecuritySettings: &protocol.SecurityConfig{Type: protocol.SecurityType_AUTO}})
		p.outbound = &vm.Config{Receiver: endpoint}
	case "vless":
		endpoint.User.Account = serial.ToTypedMessage(&vless.Account{Id: n.UUID, Encryption: "none", Flow: n.Flow})
		p.outbound = &vl.Config{Vnext: endpoint}
	case "trojan":
		endpoint.User.Account = serial.ToTypedMessage(&trojan.Account{Password: n.Password})
		p.outbound = &trojan.ClientConfig{Server: endpoint}
	default:
		return peer{}, unsupported
	}
	return p, nil
}

type engine struct {
	policy   mobilePolicy
	handlers map[string]outbound.Handler
}

func loadEngine(data []byte, vpn bool, cert *x509.Certificate) (*engine, error) {
	if !uniqueDocument(data) {
		return nil, unsupported
	}
	plan, err := parsePlan(data, vpn)
	if err != nil {
		return nil, unsupported
	}
	e := &engine{policy: plan.Policy, handlers: map[string]outbound.Handler{}}
	for _, n := range plan.Nodes {
		p, err := mobilePeer(n)
		if err != nil {
			e.close()
			return nil, unsupported
		}
		h, err := p.build(context.Background(), cert)
		if err != nil {
			e.close()
			return nil, unsupported
		}
		e.handlers[n.Tag] = h
		if h.Start() != nil {
			e.close()
			return nil, unsupported
		}
	}
	return e, nil
}
func (e *engine) close() {
	for _, h := range e.handlers {
		h.Close()
	}
}

func checkTLS(parent context.Context, h outbound.Handler, roots *x509.CertPool) error {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	return withStream(ctx, h, xnet.TCPDestination(xnet.DomainAddress(selectedHost), 443), func(c net.Conn, _ func() error) error {
		secure := tls.Client(c, &tls.Config{ServerName: selectedHost, MinVersion: tls.VersionTLS12, RootCAs: roots})
		return secure.HandshakeContext(ctx)
	})
}

func measureSelected(ctx context.Context, data []byte, roots *x509.CertPool) (int, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	e, err := loadEngine(data, false, nil)
	if err != nil {
		return 0, err
	}
	defer e.close()
	if e.policy.Mode != "" {
		return 0, unsupported
	}
	start := time.Now()
	if err = checkTLS(ctx, e.handlers["probe"], roots); err != nil {
		return 0, err
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	return max(1, int(time.Since(start).Milliseconds())), nil
}
