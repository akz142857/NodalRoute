//go:build xray

// Outbound adapter. No JSON config loader, dynamic handlers, local proxy,
// system tunnel descriptor, geodata, control API or direct fallback.
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/netip"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	handler "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	xlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	xs "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/configpb"
	xr "github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	classic "github.com/xtls/xray-core/proxy/shadowsocks"
	ss "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vl "github.com/xtls/xray-core/proxy/vless/outbound"
	vm "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
	"github.com/xtls/xray-core/transport/internet/reality"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
	ws "github.com/xtls/xray-core/transport/internet/websocket"
	"google.golang.org/protobuf/proto"
)

// Xray defaults to a stdout logger. No endpoint or transport details may
// leave the engine, including errors from a rejected handshake.
type discardLog struct{}

func (discardLog) Handle(xlog.Message)     {}
func (discardLog) Severity() xlog.Severity { return xlog.Severity_Unknown }

func init() {
	xlog.RegisterHandler(discardLog{})
	internet.Transports["raw"] = internet.Transport{NewConfig: func() any { return new(raw.Config) }, NewDialer: internet.DialerFromFunc(raw.Dial)}
	internet.Transports["websocket"] = internet.Transport{NewConfig: func() any { return new(ws.Config) }, NewDialer: internet.DialerFromFunc(ws.Dial)}
}

type peer struct {
	specialTransport    *internet.TransportConfig
	specialClient       func(context.Context) (proxy.Outbound, error)
	outbound            proto.Message
	reality             *reality.Config
	websocket           bool
	sni, wsHost, wsPath string
}

func parseProfile(data []byte) (peer, error) {
	node, port, err := labNode(data)
	if err != nil {
		return peer{}, err
	}
	addr := xnet.NewIPOrDomain(xnet.ParseAddress("127.0.0.1"))
	if node["type"] == "shadowsocks" {
		method, _ := node["method"].(string)
		if cipher := classicCipher(method); cipher != 0 {
			pass, _ := node["password"].(string)
			if pass == "" || len(node) != 6 {
				return peer{}, unsupported
			}
			return peer{outbound: classicConfig(addr, port, cipher, pass)}, nil
		}
		size := map[string]int{"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32, "2022-blake3-chacha20-poly1305": 32}[method]
		password, _ := node["password"].(string)
		key, err := base64.StdEncoding.Strict().DecodeString(password)
		if len(node) != 6 || err != nil || size == 0 || len(key) != size || base64.StdEncoding.EncodeToString(key) != password {
			return peer{}, unsupported
		}
		return peer{outbound: &ss.ClientConfig{Address: addr, Port: uint32(port), Method: method, Key: password}}, nil
	}
	p := peer{sni: "peer.test", wsHost: "peer.test", wsPath: "/lab"}
	security, ok := node["tls"].(map[string]any)
	if !ok || security["enabled"] != true || security["server_name"] != "peer.test" {
		return p, unsupported
	}
	if trans, exists := node["transport"]; exists {
		w, ok := trans.(map[string]any)
		if !ok || len(w) != 2 || w["type"] != "ws" || w["path"] != "/lab" {
			return p, unsupported
		}
		p.websocket = true
		delete(node, "transport")
	}
	if r, exists := security["reality"]; exists {
		rc, ok := r.(map[string]any)
		u, _ := security["utls"].(map[string]any)
		fp, _ := u["fingerprint"].(string)
		if !ok || len(security) != 4 || len(rc) != 3 || rc["enabled"] != true || len(u) != 2 || u["enabled"] != true ||
			node["type"] != "vless" || p.websocket {
			return peer{}, unsupported
		}
		switch fp {
		case "chrome", "firefox", "safari", "edge", "ios":
		default:
			return peer{}, unsupported
		}
		pub, _ := rc["public_key"].(string)
		sid, _ := rc["short_id"].(string)
		key, err := base64.RawURLEncoding.Strict().DecodeString(pub)
		if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
			return peer{}, unsupported
		}
		short, err := hex.DecodeString(sid)
		if err != nil || len(short) == 0 || len(short) > 8 {
			return peer{}, unsupported
		}
		padded := make([]byte, 8)
		copy(padded, short)
		p.reality = &reality.Config{ServerName: "peer.test", Fingerprint: fp, PublicKey: key, ShortId: padded, SpiderX: "/", SpiderY: make([]int64, 10)}
	} else if len(security) != 2 {
		return peer{}, unsupported
	}
	endpoint := &protocol.ServerEndpoint{Address: addr, Port: uint32(port), User: &protocol.User{}}
	switch node["type"] {
	case "trojan":
		if len(node) != 6 || node["password"] != "lab-fixture" {
			return peer{}, unsupported
		}
		endpoint.User.Account = serial.ToTypedMessage(&trojan.Account{Password: "lab-fixture"})
		p.outbound = &trojan.ClientConfig{Server: endpoint}
	case "vless":
		flow := ""
		if f, ok := node["flow"]; ok {
			if f != "xtls-rprx-vision" || p.websocket {
				return peer{}, unsupported
			}
			flow = "xtls-rprx-vision"
			delete(node, "flow")
		}
		const uuid = "12345678-1234-4234-8234-123456789abc"
		if len(node) != 6 || node["uuid"] != uuid {
			return peer{}, unsupported
		}
		endpoint.User.Account = serial.ToTypedMessage(&vless.Account{Id: uuid, Encryption: "none", Flow: flow})
		p.outbound = &vl.Config{Vnext: endpoint}
	default:
		return peer{}, unsupported
	}
	return p, nil
}

func (p peer) build(ctx context.Context, cert *x509.Certificate) (outbound.Handler, error) {
	stream := &internet.StreamConfig{ProtocolName: "raw"}
	if p.specialTransport != nil {
		stream.ProtocolName = p.specialTransport.ProtocolName
		stream.TransportSettings = []*internet.TransportConfig{p.specialTransport}
	} else if p.websocket {
		stream.ProtocolName = "websocket"
		stream.TransportSettings = []*internet.TransportConfig{{ProtocolName: "websocket", Settings: serial.ToTypedMessage(&ws.Config{Host: p.wsHost, Path: p.wsPath})}}
	}
	if p.sni != "" {
		var security *serial.TypedMessage
		if p.reality != nil {
			security = serial.ToTypedMessage(p.reality)
		} else if cert == nil {
			security = serial.ToTypedMessage(&xtls.Config{ServerName: p.sni, MinVersion: "1.2", UseSystemCa: true})
		} else {
			root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
			security = serial.ToTypedMessage(&xtls.Config{ServerName: p.sni, MinVersion: "1.2", DisableSystemRoot: true,
				Certificate: []*xtls.Certificate{{Certificate: root, Usage: xtls.Certificate_AUTHORITY_VERIFY}}})
		}
		stream.SecurityType = security.Type
		stream.SecuritySettings = []*serial.TypedMessage{security}
	}
	inst := &xr.Instance{Policy: new(policy.Instance)}
	inst.Ctx = xr.ContextWithInstance(ctx, inst)
	cfg := &configpb.OutboundHandlerConfig{Tag: "probe", SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream})}
	return handler.NewHandler(inst.Ctx, cfg, inst.Policy, nil, func(c context.Context, _ *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
		var h proxy.Outbound
		var err error
		if p.specialClient != nil {
			h, err = p.specialClient(c)
			return h, p.outbound, err
		}
		switch cfg := p.outbound.(type) {
		case *classic.ClientConfig:
			h, err = classic.NewClient(c, cfg)
		case *ss.ClientConfig:
			h, err = ss.NewClient(c, cfg)
		case *vm.Config:
			h, err = vm.New(c, cfg)
		case *vl.Config:
			h, err = vl.New(c, cfg)
		case *trojan.ClientConfig:
			h, err = trojan.NewClient(c, cfg)
		default:
			return nil, nil, unsupported
		}
		return h, p.outbound, err
	})
}

// Both ends have bounded queues. Cancellation interrupts reads and writes
// before joining the single dispatch goroutine, including a failed handshake.
func (p peer) exchange(parent context.Context, cert *x509.Certificate, target netip.AddrPort, udp bool, payload []byte) ([]byte, error) {
	h, err := p.build(parent, cert)
	if err != nil {
		return nil, unsupported
	}
	defer h.Close()
	if err = h.Start(); err != nil {
		return nil, unsupported
	}
	return dispatch(parent, h, target, udp, payload)
}

func dispatch(parent context.Context, h outbound.Handler, target netip.AddrPort, udp bool, payload []byte) ([]byte, error) {
	if parent.Err() != nil || len(payload) < 1 || len(payload) > 1200 ||
		(target.Addr() != netip.MustParseAddr("192.0.2.42") && target.Addr() != netip.MustParseAddr("2001:db8::42")) ||
		(target.Port() != 41001 && !(udp && target.Port() == 53)) {
		return nil, unsupported
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	dest := xnet.Destination{Address: xnet.IPAddress(target.Addr().AsSlice()), Port: xnet.Port(target.Port()), Network: xnet.Network_TCP}
	if udp {
		dest.Network = xnet.Network_UDP
	}
	ctx = xs.ContextWithOutbounds(ctx, []*xs.Outbound{{Target: dest, OriginalTarget: dest}})
	ctx = xs.ContextWithContent(ctx, &xs.Content{})
	input, write := pipe.New(pipe.WithSizeLimit(8192))
	read, output := pipe.New(pipe.WithSizeLimit(8192))
	done := make(chan struct{})
	interrupt := func() { input.Interrupt(); read.Interrupt() }
	stop := context.AfterFunc(ctx, interrupt)
	defer func() { stop(); cancel(); interrupt(); <-done }()
	go func() { defer close(done); h.Dispatch(ctx, &buf.Link{Reader: input, Writer: output}) }()
	if err := write.WriteMultiBuffer(buf.MergeBytes(nil, payload)); err != nil {
		return nil, unsupported
	}
	var answer []byte
	for {
		mb, err := read.ReadMultiBuffer()
		n := int(mb.Len())
		if n == 0 || len(answer)+n > 1200 || ctx.Err() != nil {
			buf.ReleaseMulti(mb)
			return nil, unsupported
		}
		b := make([]byte, n)
		mb.Copy(b)
		buf.ReleaseMulti(mb)
		answer = append(answer, b...)
		if udp || len(answer) == len(payload) {
			return answer, nil
		}
		if err != nil || len(answer) > len(payload) {
			return nil, unsupported
		}
	}
}

// Reuse a single authenticated profile's handler across all DNS queries in
// the current generation. No goroutine may outlive the shutdown join.
type xrayDNS struct{ h outbound.Handler }

func (d *xrayDNS) query(ctx context.Context, v6 bool, q []byte) ([]byte, error) {
	dst := "192.0.2.42:53"
	if v6 {
		dst = "[2001:db8::42]:53"
	}
	return dispatch(ctx, d.h, netip.MustParseAddrPort(dst), true, q)
}
func (d *xrayDNS) close() { d.h.Close() }
func startResolver(r *registry, p peer, cert *x509.Certificate) uint64 {
	h, err := p.build(context.Background(), cert)
	if err != nil {
		return 0
	}
	if h.Start() != nil {
		h.Close()
		return 0
	}
	id := r.open(&xrayDNS{h})
	if id == 0 {
		h.Close()
	}
	return id
}

func classicCipher(method string) classic.CipherType {
	switch method {
	case "aes-128-gcm":
		return classic.CipherType_AES_128_GCM
	case "aes-256-gcm":
		return classic.CipherType_AES_256_GCM
	case "chacha20-ietf-poly1305":
		return classic.CipherType_CHACHA20_POLY1305
	}
	return 0
}
func classicConfig(addr *xnet.IPOrDomain, port uint16, cipher classic.CipherType, password string) *classic.ClientConfig {
	account := &classic.Account{CipherType: cipher, Password: password, IvCheck: true}
	return &classic.ClientConfig{Server: &protocol.ServerEndpoint{Address: addr, Port: uint32(port), User: &protocol.User{Account: serial.ToTypedMessage(account)}}}
}
