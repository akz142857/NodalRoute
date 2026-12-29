//go:build !xray

package main

import (
	"bytes"
	"crypto/x509"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestMalformedReplies(t *testing.T) {
	target := netip.MustParseAddrPort("192.0.2.42:53")
	for _, b := range [][]byte{{1, 0}, {0, 1}, {0, 0, 0, 0}, {0, 0, 255, 255}, {0, 0, 0, 2, 1}} {
		if _, err := (peer{}).reply(bytes.NewReader(b), target, true, 4); err == nil {
			t.Fatal("VLESS accepted invalid response")
		}
	}
	for _, idx := range []int{0, 4, 6, 10} {
		b := []byte{1, 192, 0, 2, 42, 0, 53, 0, 1, 13, 10, 1}
		b[idx] ^= 1
		if _, err := (peer{Trojan: true}).reply(bytes.NewReader(b), target, true, 4); err == nil {
			t.Fatal("Trojan accepted invalid response")
		}
	}
}

func TestReference(t *testing.T) {
	if os.Getenv("LAB_PROFILES") == "" {
		t.Skip("run run.py for the separate reference process")
	}
	for _, name := range []string{"trojan-tcp", "vless-tcp", "trojan-ws", "vless-ws"} {
		t.Run(name, func(t *testing.T) {
			raw := fixture(t, name+".json")
			p, err := parseProfile(raw)
			must(t, err)
			if p.WS != strings.HasSuffix(name, "-ws") || p.Trojan != strings.HasPrefix(name, "trojan") {
				t.Fatal("transport")
			}
			cert, err := x509.ParseCertificate(fixture(t, name+".der"))
			must(t, err)
			for _, v6 := range []bool{false, true} {
				flow(t, p, cert, v6, false, 41001)
				flow(t, p, cert, v6, true, 41001)
				flow(t, p, cert, v6, true, 53)
			}
			target := netip.MustParseAddrPort("192.0.2.42:41001")
			alternate, err := x509.ParseCertificate(fixture(t, map[bool]string{true: "vless-tcp", false: "trojan-tcp"}[p.Trojan]+".der"))
			must(t, err)
			if _, err = p.exchange(t.Context(), alternate, target, false, []byte("ping")); err == nil {
				t.Fatal("wrong trust root")
			}
			p.Auth[0] ^= 1
			if _, err = p.exchange(t.Context(), cert, target, false, []byte("ping")); err == nil {
				t.Fatal("bad credentials")
			}
			for old, changed := range map[string]string{
				"127.0.0.1": "192.0.2.1", "peer.test": "other.test", "\"enabled\":true": "\"enabled\":false",
				"\"tag\":\"probe\"": "\"flow\":\"xtls-rprx-vision\",\"tag\":\"probe\"",
				"\"server_name\"":   "\"reality\":{},\"server_name\"",
				"\"reject\"":        "\"route\"", "\"outbounds\":": "\"outbounds\":[],\"outbounds\":",
				"\"log\":": "\"nr_policy\":{},\"log\":",
			} {
				bad := bytes.Replace(raw, []byte(old), []byte(changed), 1)
				if bytes.Equal(raw, bad) {
					t.Fatal("invalid mutation")
				}
				if _, err := parseProfile(bad); err == nil {
					t.Fatal("unsupported config")
				}
			}
		})
	}
}
