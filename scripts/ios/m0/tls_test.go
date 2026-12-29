package libbox

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/sagernet/sing-box/internal/m0peer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/trojan"
	"github.com/sagernet/sing-box/transport/v2raywebsocket"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/ws"
)

// Host-only. The peer answers the fixed NRB0 challenge and never forwards.
type tlsPeer struct{ m0peer.Handler }

func (p *tlsPeer) NewConnectionEx(ctx context.Context, c net.Conn, _, dest M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = p.NewConnection(ctx, c, M.Metadata{Destination: dest})
}
func (*tlsPeer) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	c.Close()
}

// The handshake target is always our own loopback TLS listener.
func localReality(t *testing.T, config *tls.Config) (*utls.RealityConfig, string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("ephemeral key")
	}
	server := config.Clone()
	server.NextProtos = []string{"h2", "http/1.1"}
	server.MinVersion = tls.VersionTLS13
	target, err := tls.Listen("tcp4", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal("loopback TLS")
	}
	t.Cleanup(func() { target.Close() })
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		_ = c.(*tls.Conn).Handshake()
	}()
	return &utls.RealityConfig{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", target.Addr().String())
		},
		Type: "tcp", Dest: target.Addr().String(),
		ServerNames: map[string]bool{"peer.test": true},
		PrivateKey:  key.Bytes(), ShortIds: map[[8]byte]bool{{0xab, 0x12}: true},
		Config: utls.Config{SessionTicketsDisabled: true},
	}, base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

func TestM1TLSLocal(t *testing.T) {
	compiler := os.Getenv("NR_SWIFT_COMPILER")
	if compiler == "" {
		t.Skip("requires the Swift host")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("test key")
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"peer.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal("test certificate")
	}
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	for _, protocol := range []string{"trojan", "vless"} {
		modes := []string{"accepted", "wrong-name", "wrong-user", "ws"}
		if protocol == "vless" {
			modes = append(modes, "vision", "reality", "reality-vision",
				"reality/firefox", "reality/safari", "reality/ios", "reality/edge")
		}
		for _, mode := range modes {
			t.Run(protocol+"/"+mode, func(t *testing.T) {
				listener, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal("loopback listen")
				}
				defer listener.Close()
				var token [16]byte
				rand.Read(token[:])
				secret := hex.EncodeToString(token[:])
				if protocol == "vless" {
					secret = secret[:8] + "-" + secret[8:12] + "-" + secret[12:16] + "-" + secret[16:20] + "-" + secret[20:]
				}
				sni := "peer.test"
				if mode == "wrong-name" {
					sni = "mismatch.test"
				}
				uri := protocol + "://" + secret + "@" + listener.Addr().String() + "?security=tls&type=tcp&sni=" + sni
				var reality *utls.RealityConfig
				if strings.HasPrefix(mode, "reality") {
					var public string
					reality, public = localReality(t, config)
					fp := "chrome"
					if _, name, ok := strings.Cut(mode, "/"); ok {
						fp = name
					}
					uri = strings.Replace(uri, "security=tls", "security=reality&pbk="+public+"&sid=ab12&fp="+fp, 1)
				} else {
					listener = tls.NewListener(listener, config)
				}
				flow := ""
				if strings.HasSuffix(mode, "vision") {
					flow = "xtls-rprx-vision"
					uri += "&flow=" + flow
				}
				if mode == "ws" {
					uri = strings.Replace(uri, "type=tcp", "type=ws&path=%2Fsocket&host=peer.test", 1)
				}
				cmd := exec.Command(compiler, "--compile-tls")
				cmd.Stdin = strings.NewReader(uri)
				data, err := cmd.Output()
				if err != nil {
					t.Fatal("host failed to compile and load TLS profile")
				}
				normalized, err := checkedProfile(data, nil)
				if err != nil {
					t.Fatal("compiled profile rejected")
				}
				var doc struct {
					Outbounds []profileEndpoint `json:"outbounds"`
				}
				if json.Unmarshal([]byte(normalized), &doc) != nil || doc.Outbounds[0].Server != "127.0.0.1" ||
					int(doc.Outbounds[0].Port) != listener.Addr().(*net.TCPAddr).Port || doc.Outbounds[0].Type != protocol ||
					doc.Outbounds[0].TLS.ServerName != sni {
					t.Fatal("unexpected destination")
				}
				// Trust only the ephemeral test certificate, after the production
				// guard. The application accepts neither custom roots nor insecure TLS.
				var root map[string]any
				if json.Unmarshal([]byte(normalized), &root) != nil {
					t.Fatal("test config")
				}
				fields := root["outbounds"].([]any)[0].(map[string]any)["tls"].(map[string]any)
				fields["certificate"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
				local, _ := json.Marshal(root)
				if _, err := checkedProfile(local, nil); err == nil {
					t.Fatal("custom root accepted")
				}
				if reality != nil {
					local = []byte(normalized)
				}
				if mode == "wrong-user" {
					if secret[0] == 'a' {
						secret = "b" + secret[1:]
					} else {
						secret = "a" + secret[1:]
					}
				}
				peer := new(tlsPeer)
				done := make(chan struct{})
				go func() {
					defer close(done)
					c, err := listener.Accept()
					if err != nil {
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(6 * time.Second))
					if reality != nil {
						c, err = utls.RealityServer(context.Background(), c, reality)
						if err != nil {
							return
						}
					}
					if mode == "ws" {
						var host, path string
						upgrade := ws.Upgrader{
							OnRequest: func(b []byte) error { path = string(b); return nil },
							OnHost:    func(b []byte) error { host = string(b); return nil },
						}
						if _, err = upgrade.Upgrade(c); err != nil || path != "/socket" || host != "peer.test" {
							t.Logf("upgrade=%T path=%t host=%t", err, path == "/socket", host == "peer.test")
							return
						}
						c = v2raywebsocket.NewConn(c, c.RemoteAddr(), ws.StateServerSide)
					}
					if protocol == "trojan" {
						svc := trojan.NewService[int](peer, nil, nil)
						if svc.UpdateUsers([]int{1}, []string{secret}) != nil {
							return
						}
						_ = svc.NewConnection(context.Background(), c, M.Socksaddr{}, nil)
					} else {
						svc := vless.NewService[int](log.NewNOPFactory().Logger(), peer)
						svc.UpdateUsers([]int{1}, []string{secret}, []string{flow})
						_ = svc.NewConnection(context.Background(), c, M.Socksaddr{}, nil)
					}
				}()
				channel := new(Channel)
				id, err := channel.start(string(local), true, false)
				if err == nil {
					defer channel.Stop(id)
				}
				listener.Close()
				<-done
				positive := mode != "wrong-user" && mode != "wrong-name"
				if (err == nil) != positive || (peer.Ready.Load() == 1) != positive {
					t.Fatalf("unexpected TLS or protocol authentication outcome: %T ready=%d", err, peer.Ready.Load())
				}
			})
		}
	}
}
