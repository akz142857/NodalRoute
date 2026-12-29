// M0-B is an isolated dual-stack probe. Never accept a general-purpose proxy profile.
package libbox

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/transport/v2raywebsocket"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
)

func (c *Channel) StartRemote(ip [4]byte, port uint16, key []byte, dual bool, data []byte) (uint64, error) {
	addr := netip.AddrFrom4(ip)
	if !addr.IsPrivate() {
		return 0, os.ErrInvalid
	}
	return c.startCompiled(addr, port, key, dual, data)
}

func (c *Channel) startCompiled(addr netip.Addr, port uint16, key []byte, dual bool, data []byte) (uint64, error) {
	if !addr.Is4() || !(addr.IsPrivate() || addr.IsLoopback()) || port < 1024 || len(key) != 16 {
		return 0, os.ErrInvalid
	}
	expected := peerEndpoint(addr, port, key)
	config, err := checkedProfile(data, &expected)
	if err != nil {
		return 0, err
	}
	return c.start(config, true, dual)
}

// Require an authenticated exchange on the selected outbound before any
// system route is installed. This is NOT evidence of a packetFlow round trip.
func preflight(ctx context.Context, engine *box.Box) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := probeStream(ctx, engine, "192.0.2.42:41001")
	if err != nil {
		return err
	}
	defer conn.Close()
	var challenge, reply [20]byte
	copy(challenge[:], "NRB0")
	rand.Read(challenge[4:])
	if n, err := conn.Write(challenge[:]); err != nil || n != len(challenge) {
		return io.ErrShortWrite
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	challenge[3] = '1'
	if reply != challenge {
		return os.ErrInvalid
	}
	return nil
}

func probeStream(ctx context.Context, engine *box.Box, destination string) (net.Conn, error) {
	out, ok := engine.Outbound().Outbound("probe")
	if !ok {
		return nil, os.ErrInvalid
	}
	conn, err := out.DialContext(ctx, "tcp", M.ParseSocksaddr(destination))
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err := deadlineStream(conn).SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func deadlineStream(conn net.Conn) net.Conn {
	// The WebSocket wrapper rejects SetDeadline. Bound its underlying TLS
	// stream instead, without bypassing frame handling for reads or writes.
	stream := conn
	if ws, ok := common.Cast[*v2raywebsocket.WebsocketConn](conn); ok {
		stream = ws.Conn
	}
	return stream
}

func (c *Channel) StartSelected(data []byte) (uint64, error) {
	return c.startSelected(data, nil)
}

func (c *Channel) startSelected(data []byte, testRoots *x509.CertPool) (uint64, error) {
	return c.startCheckedSelection(data, testRoots, nil, context.Background(), false)
}

func measureSelected(parent context.Context, data []byte, roots *x509.CertPool) (int, error) {
	c := new(Channel)
	var elapsed time.Duration
	id, err := c.startCheckedSelection(data, roots, &elapsed, parent, false)
	if err != nil {
		return 0, err
	}
	if err = c.Stop(id); err != nil {
		return 0, err
	}
	if err := parent.Err(); err != nil {
		return 0, err
	}
	return max(1, int(elapsed.Milliseconds())), nil
}

// This entry point is only used after the provider authenticates a VPN
// delivery. Never take routes, DNS rules or fallback outbounds from a feed.
func (c *Channel) StartVPN(data []byte) (uint64, error) {
	return c.startCheckedSelection(data, nil, nil, context.Background(), true)
}

func (c *Channel) startCheckedSelection(data []byte, testRoots *x509.CertPool, elapsed *time.Duration, parent context.Context, vpn bool) (uint64, error) {
	var config []byte
	if vpn {
		profile, err := policyProfile(data, true)
		if err != nil {
			return 0, err
		}
		config = []byte(profile)
	} else {
		canonical, err := checkedProfile(data, nil)
		if err != nil {
			return 0, err
		}
		var doc map[string]any
		if err = json.Unmarshal([]byte(canonical), &doc); err != nil {
			return 0, err
		}
		doc["route"] = map[string]any{"final": "probe", "rules": []any{
			map[string]any{"ip_cidr": []string{"192.0.2.42/32"}, "port": 41001, "network": "tcp",
				"action": "route", "outbound": "probe", "override_address": selectedHost, "override_port": 443},
			map[string]any{"action": "reject"},
		}}
		config, err = json.Marshal(doc)
		if err != nil {
			return 0, err
		}
	}
	return c.startChecked(string(config), vpn, vpn, func(ctx context.Context, engine *box.Box) error {
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		stop := context.AfterFunc(parent, cancel)
		defer stop()
		if err := parent.Err(); err != nil {
			return err
		}
		started := time.Now()
		conn, err := probeStream(ctx, engine, selectedHost+":443")
		if err != nil {
			return err
		}
		defer conn.Close()
		secure := tls.Client(conn, &tls.Config{ServerName: selectedHost, MinVersion: tls.VersionTLS12, RootCAs: testRoots})
		// HandshakeContext closes the transport from another goroutine on
		// cancellation. SS2022 lazily initializes its writer on the first
		// Write, so Close must stay on this goroutine after handshake I/O.
		stream := deadlineStream(conn)
		interrupted := make(chan struct{})
		interrupt := context.AfterFunc(ctx, func() {
			_ = stream.SetDeadline(time.Now())
			close(interrupted)
		})
		err = secure.Handshake()
		if !interrupt() {
			<-interrupted
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if elapsed != nil {
			*elapsed = time.Since(started)
		}
		return nil
	})
}

// A local channel is never published to the packet ABI. No outbound dial,
// resolver query, system settings or packet injection is needed to load a node.
func CheckNode(data []byte) error {
	profile, err := policyProfile(data, false)
	if err != nil {
		return err
	}
	c := new(Channel)
	id, err := c.start(profile, false, false)
	if err != nil {
		return err
	}
	_, ok := c.current.engine.Outbound().Outbound("probe")
	if err := c.Stop(id); err != nil {
		return err
	}
	if !ok {
		return os.ErrInvalid
	}
	return nil
}
