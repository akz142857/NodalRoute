//go:build xray

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"github.com/xtls/xray-core/transport/internet"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestXray(t *testing.T) {
	if os.Getenv("LAB_PROFILES") == "" {
		t.Fatal("use run_xray.py with isolated peers")
	}
	if len(internet.Transports) != 2 {
		t.Fatal("unexpected transport")
	}
	var names []string
	must(t, json.Unmarshal(fixture(t, "cases.json"), &names))
	if len(names) != 17 {
		t.Fatal("protocol matrix")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			data := fixture(t, name+".json")
			p, err := parseProfile(data)
			must(t, err)
			cert, err := x509.ParseCertificate(fixture(t, name+".der"))
			must(t, err)
			if (p.reality != nil) != strings.Contains(name, "reality") {
				t.Fatal("security mismatch")
			}
			for _, v6 := range []bool{false, true} {
				flow(t, p, cert, v6, false, 41001)
				flow(t, p, cert, v6, true, 41001)
				flow(t, p, cert, v6, true, 53)
			}
			dst := netip.MustParseAddrPort("192.0.2.42:41001")
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			msg := []byte("ping")
			if _, err := p.exchange(ctx, cert, dst, false, msg); err == nil {
				t.Fatal("canceled flow")
			}
			if _, err := p.exchange(t.Context(), cert, netip.MustParseAddrPort("192.0.2.43:41001"), false, msg); err == nil {
				t.Fatal("scope")
			}
			for _, pair := range [][2]string{{"127.0.0.1", "192.0.2.1"}, {"\"reject\"", "\"route\""}, {"\"outbounds\":", "\"outbounds\":[],\"outbounds\":"}, {"\"tag\":\"probe\"", "\"extra\":true,\"tag\":\"probe\""}} {
				bad := bytes.Replace(data, []byte(pair[0]), []byte(pair[1]), 1)
				if _, err := parseProfile(bad); err == nil {
					t.Fatal("unsupported config")
				}
			}
		})
	}
}

func TestXrayFailClosed(t *testing.T) {
	dst := netip.MustParseAddrPort("192.0.2.42:41001")
	cert, err := x509.ParseCertificate(fixture(t, "trojan-ws.der"))
	must(t, err)
	for _, name := range []string{"vless-tcp", "trojan-tcp", "vless-ws", "vless-vision", "vless-reality-chrome", "ss-128"} {
		t.Run(name, func(t *testing.T) {
			raw := fixture(t, name+".json")
			if strings.Contains(name, "reality") {
				raw = bytes.Replace(raw, []byte("ab12\""), []byte("cd34\""), 1)
			}
			if name == "ss-128" {
				var doc map[string]any
				must(t, json.Unmarshal(raw, &doc))
				doc["outbounds"].([]any)[0].(map[string]any)["password"] = "AAAAAAAAAAAAAAAAAAAAAA=="
				raw, err = json.Marshal(doc)
				must(t, err)
			}
			p, err := parseProfile(raw)
			must(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if _, err = p.exchange(ctx, cert, dst, false, []byte("ping")); err == nil {
				t.Fatal("unauthenticated reply")
			}
		})
	}
	for _, pair := range [][2]string{{"chrome", "unknown"}, {"xtls-rprx-vision", "unsupported"}, {"peer.test", "other.test"}, {"ab12\"", "zz12\""}, {"\"enabled\":true", "\"enabled\":false"}} {
		data := fixture(t, "vless-reality-vision.json")
		if _, err = parseProfile(bytes.Replace(data, []byte(pair[0]), []byte(pair[1]), 1)); err == nil {
			t.Fatal("invalid reality/vision accepted")
		}
	}
}

func TestXrayDNSLifecycle(t *testing.T) {
	var r registry
	for _, name := range []string{"ss-128", "vless-reality-vision"} {
		p, err := parseProfile(fixture(t, name+".json"))
		must(t, err)
		cert, err := x509.ParseCertificate(fixture(t, name+".der"))
		must(t, err)
		id := startResolver(&r, p, cert)
		if id == 0 || r.start() != 0 {
			t.Fatal("DNS ownership")
		}
		var frame []byte
		for _, v := range []int{4, 6} {
			packet := fixtures[v]
			frame = append(binary.BigEndian.AppendUint16(frame, uint16(len(packet))), packet...)
		}
		s := r.acquire(id)
		if s == nil {
			t.Fatal("acquire")
		}
		r.users.Done()
		for range 2 {
			if s.send(frame) != 0 {
				t.Fatal("send")
			}
			var seen byte
			for seen != 3 {
				data := make([]byte, capacity)
				n := s.receive(data, 5*time.Second)
				if n < 1 {
					t.Fatal("DNS response", n)
				}
				for b := data[:n]; len(b) > 0; {
					size := int(binary.BigEndian.Uint16(b))
					family := b[2] >> 4
					mask := map[byte]byte{4: 1, 6: 2}[family]
					if size+2 > len(b) || mask == 0 || seen&mask != 0 {
						t.Fatal("DNS family")
					}
					seen |= mask
					b = b[size+2:]
				}
			}
		}
		if s.send(frame) != 0 || r.stop(id) != 0 || r.acquire(id) != nil {
			t.Fatal("stop with active DNS")
		}
	}
}
