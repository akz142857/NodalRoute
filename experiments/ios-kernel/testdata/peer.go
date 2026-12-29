// Built only in the disposable sing-box reference tree, never in the lab
// module. No dialing: the sole operations are bounded echo and synthetic DNS.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	utls "github.com/metacubex/utls"
	classic "github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	sbuf "github.com/sagernet/sing/common/bufio"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sagernet/sing-box/transport/trojan"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/websocket"
)

type echo struct{}

var inner *tls.Config

func allowed(dst M.Socksaddr) bool {
	return dst.Addr.String() == "192.0.2.42" || dst.Addr.String() == "2001:db8::42"
}

func (echo) NewConnectionEx(_ context.Context, c net.Conn, _, dst M.Socksaddr, _ N.CloseHandlerFunc) {
	if dst.Fqdn == "www.apple.com" && dst.Port == 443 {
		_ = tls.Server(c, inner).Handshake()
		return
	}
	if !allowed(dst) || dst.Port != 41001 {
		return
	}
	var b [4]byte
	for {
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "ping" {
			return
		}
		if _, err := c.Write(b[:]); err != nil {
			return
		}
	}
}

func (echo) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _, dst M.Socksaddr, _ N.CloseHandlerFunc) {
	for {
		b := buf.NewSize(2048)
		b.Resize(1024, 0)
		to, err := c.ReadPacket(b)
		if err != nil || !allowed(dst) || to != dst {
			b.Release()
			return
		}
		switch {
		case dst.Port == 41001 && string(b.Bytes()) == "ping":
		case dst.Port == 53 && b.Len() == 28:
			b.Bytes()[2] = 0x81
			b.Bytes()[3] = 0x80
			b.Bytes()[7] = 1
			b.Write([]byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 42})
		default:
			b.Release()
			return
		}
		if c.WritePacket(b, to) != nil {
			return
		}
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"peer.test", "www.apple.com"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	check(err)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	inner = cfg.Clone()
	if os.Args[1] == "ss" {
		serveSS(os.Args[2], der)
		return
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	var reality *utls.RealityConfig
	extra := ""
	if strings.HasPrefix(os.Args[2], "reality") {
		var pub string
		reality, pub = localReality(cfg)
		extra = " " + pub
	} else {
		l = tls.NewListener(l, cfg)
	}
	flow := ""
	if strings.HasSuffix(os.Args[2], "vision") {
		flow = "xtls-rprx-vision"
	}
	t := trojan.NewService[int](echo{}, nil, logger.NOP())
	check(t.UpdateUsers([]int{1}, []string{"lab-fixture"}))
	v := vless.NewService[int](logger.NOP(), echo{})
	v.UpdateUsers([]int{1}, []string{"12345678-1234-4234-8234-123456789abc"}, []string{flow})
	handle := func(c net.Conn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		if reality != nil {
			secure, err := utls.RealityServer(context.Background(), c, reality)
			if err != nil {
				return
			}
			c = secure
		}
		if os.Args[1] == "trojan" {
			t.NewConnection(context.Background(), c, M.Socksaddr{}, nil)
		} else {
			v.NewConnection(context.Background(), c, M.Socksaddr{}, nil)
		}
	}
	fmt.Println(l.Addr().(*net.TCPAddr).Port, base64.StdEncoding.EncodeToString(der)+extra)
	if os.Args[2] == "ws" {
		mux := http.NewServeMux()
		mux.Handle("/lab", websocket.Server{Handler: func(c *websocket.Conn) { c.PayloadType = websocket.BinaryFrame; handle(c) }})
		srv := http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: mux, ReadHeaderTimeout: 3 * time.Second}
		check(srv.Serve(l))
	}
	for {
		c, err := l.Accept()
		check(err)
		go handle(c)
	}
}

// The fallback TLS server is isolated too. No resolver or external dial.
func localReality(cfg *tls.Config) (*utls.RealityConfig, string) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	cfg.NextProtos = []string{"h2", "http/1.1"}
	cfg.MinVersion = tls.VersionTLS13
	target, err := tls.Listen("tcp4", "127.0.0.1:0", cfg)
	check(err)
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second))
				c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	return &utls.RealityConfig{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", target.Addr().String())
		},
		Type: "tcp", Dest: target.Addr().String(), ServerNames: map[string]bool{"peer.test": true},
		PrivateKey: key.Bytes(), ShortIds: map[[8]byte]bool{{0xab, 0x12}: true},
		Config: utls.Config{SessionTicketsDisabled: true},
	}, base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

type ssEcho struct{ echo }

func (e ssEcho) NewConnection(ctx context.Context, c net.Conn, m M.Metadata) error {
	e.NewConnectionEx(ctx, c, m.Source, m.Destination, nil)
	return nil
}
func (e ssEcho) NewPacketConnection(ctx context.Context, c N.PacketConn, m M.Metadata) error {
	defer c.Close()
	b := buf.NewSize(4096)
	defer b.Release()
	b.Resize(2048, 0)
	for {
		c.SetReadDeadline(time.Now().Add(30 * time.Second))
		dst, err := c.ReadPacket(b)
		if err != nil || !allowed(dst) {
			return errors.New("bad datagram")
		}
		out := buf.NewSize(4096)
		out.Resize(2048, 0)
		out.Write(b.Bytes())
		switch {
		case dst.Port == 41001 && string(out.Bytes()) == "ping":
		case dst.Port == 53 && out.Len() == 28:
			out.Bytes()[2] = 129
			out.Bytes()[3] = 128
			out.Bytes()[7] = 1
			out.Write([]byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 42})
		default:
			out.Release()
			return errors.New("bad destination")
		}
		if err := c.WritePacket(out, dst); err != nil {
			return err
		}
		b.Resize(2048, 0)
	}
}
func (ssEcho) NewError(context.Context, error) {}
func serveSS(method string, der []byte) {
	size := 32
	if method == "2022-blake3-aes-128-gcm" {
		size = 16
	}
	key := make([]byte, size)
	_, err := rand.Read(key)
	check(err)
	var service interface {
		NewConnection(context.Context, net.Conn, M.Metadata) error
		NewPacket(context.Context, N.PacketConn, *buf.Buffer, M.Metadata) error
	}
	if strings.HasPrefix(method, "2022-") {
		service, err = ss.NewService(method, key, 10, ssEcho{}, time.Now)
	} else {
		service, err = classic.NewService(method, nil, base64.StdEncoding.EncodeToString(key), 10, ssEcho{})
	}
	check(err)
	var l net.Listener
	var u *net.UDPConn
	for range 16 {
		l, err = net.Listen("tcp4", "127.0.0.1:0")
		check(err)
		u, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: l.Addr().(*net.TCPAddr).Port})
		if err == nil {
			break
		}
		l.Close()
	}
	check(err)
	go func() {
		c := sbuf.NewPacketConn(u)
		for {
			b := buf.NewSize(4096)
			src, err := c.ReadPacket(b)
			if err != nil {
				b.Release()
				return
			}
			if service.NewPacket(context.Background(), c, b, M.Metadata{Source: src}) != nil {
				b.Release()
			}
		}
	}()
	fmt.Println(l.Addr().(*net.TCPAddr).Port, base64.StdEncoding.EncodeToString(der), base64.StdEncoding.EncodeToString(key))
	for {
		c, err := l.Accept()
		check(err)
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			service.NewConnection(context.Background(), c, M.Metadata{})
		}(c)
	}
}
