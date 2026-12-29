// Host reference only, staged beside the existing M0 mobilecore package.
package libbox

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"time"

	box "github.com/sagernet/sing-box"
)

// Echo starts the same guarded memory channel as our other local checks.
func Echo(data, der []byte) error {
	canonical, err := checkedProfile(data, nil)
	if err != nil {
		return os.ErrInvalid
	}
	var doc map[string]any
	if json.Unmarshal([]byte(canonical), &doc) != nil {
		return os.ErrInvalid
	}
	node := doc["outbounds"].([]any)[0].(map[string]any)
	if node["server"] != "127.0.0.1" {
		return os.ErrInvalid
	}
	if tls, ok := node["tls"].(map[string]any); ok && tls["reality"] == nil {
		tls["certificate"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	cfg, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	c := new(Channel)
	id, err := c.startChecked(string(cfg), true, false, func(parent context.Context, b *box.Box) error {
		ctx, cancel := context.WithTimeout(parent, 3*time.Second)
		defer cancel()
		conn, err := probeStream(ctx, b, "192.0.2.42:41001")
		if err != nil {
			return err
		}
		defer conn.Close()
		if _, err = conn.Write([]byte("ping")); err != nil {
			return err
		}
		var msg [4]byte
		if _, err = io.ReadFull(conn, msg[:]); err != nil || string(msg[:]) != "ping" {
			return os.ErrInvalid
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.Stop(id)
}

// macOS-only performance harness. The proxy is a generated loopback peer.
func (c *Channel) BenchDNS(data []byte) uint64 {
	cfg, err := checkedProfile(data, nil)
	if err != nil {
		return 0
	}
	var node struct{ Outbounds []profileEndpoint }
	if json.Unmarshal(data, &node) != nil || node.Outbounds[0].Server != "127.0.0.1" {
		return 0
	}
	id, err := c.startChecked(cfg, true, true, func(context.Context, *box.Box) error { return nil })
	if err != nil {
		return 0
	}
	return id
}
