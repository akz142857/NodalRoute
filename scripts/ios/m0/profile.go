package libbox

import (
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"strings"
)

//go:embed ios_profile.json
var template []byte

const MaxConfig = 16384

type fingerprint struct {
	Enabled bool   `json:"enabled"`
	Name    string `json:"fingerprint"`
}
type realityOptions struct {
	Enabled   bool    `json:"enabled"`
	PublicKey string  `json:"public_key"`
	ShortID   *string `json:"short_id,omitempty"`
}
type wsHeaders struct {
	Host string `json:"Host"`
}
type wsOptions struct {
	Type    string     `json:"type"`
	Path    string     `json:"path,omitempty"`
	Headers *wsHeaders `json:"headers,omitempty"`
}

type profileTLS struct {
	UTLS       *fingerprint    `json:"utls,omitempty"`
	Reality    *realityOptions `json:"reality,omitempty"`
	Enabled    bool            `json:"enabled"`
	ServerName string          `json:"server_name,omitempty"`
}

type profileEndpoint struct {
	Flow      string      `json:"flow,omitempty"`
	Transport *wsOptions  `json:"transport,omitempty"`
	Type      string      `json:"type"`
	Tag       string      `json:"tag"`
	Server    string      `json:"server"`
	Port      uint16      `json:"server_port"`
	Method    string      `json:"method,omitempty"`
	Password  string      `json:"password,omitempty"`
	UUID      string      `json:"uuid,omitempty"`
	TLS       *profileTLS `json:"tls,omitempty"`
}

func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return !addr.IsUnspecified() && !addr.IsMulticast() && addr.Zone() == ""
	}
	if len(host) > 253 {
		return false
	}
	letter := false
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
				letter = true
				continue
			}
			if r != '-' && (r < '0' || r > '9') {
				return false
			}
		}
	}
	return letter
}

func (node profileEndpoint) validTransport() bool {
	if node.Flow != "" && (node.Type != "vless" || node.Flow != "xtls-rprx-vision" || node.Transport != nil) {
		return false
	}
	if ws := node.Transport; ws != nil {
		if node.Type == "shadowsocks" || ws.Type != "ws" || (ws.Headers != nil && !validHost(ws.Headers.Host)) {
			return false
		}
		if path := ws.Path; path != "" && (len(path) > 1024 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") ||
			strings.ContainsAny(path, "#?\\") || strings.ContainsFunc(path, func(r rune) bool { return r <= 32 || r == 127 })) {
			return false
		}
	}
	tls := node.TLS
	if tls == nil {
		return node.Type == "shadowsocks"
	}
	if tls.ServerName != "" && !validHost(tls.ServerName) {
		return false
	}
	if tls.Reality == nil {
		return tls.UTLS == nil
	}
	r := tls.Reality
	if node.Type != "vless" || node.Transport != nil || !r.Enabled || tls.UTLS == nil || !tls.UTLS.Enabled || tls.ServerName == "" {
		return false
	}
	if _, err := netip.ParseAddr(tls.ServerName); err == nil {
		return false
	}
	switch tls.UTLS.Name {
	case "chrome", "firefox", "edge", "ios", "safari":
	default:
		return false
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(r.PublicKey)
	if err != nil || len(r.PublicKey) != 43 || len(key) != 32 || [32]byte(key) == [32]byte{} {
		return false
	}
	if r.ShortID != nil {
		if len(*r.ShortID) > 16 {
			return false
		}
		if _, err := hex.DecodeString(*r.ShortID); err != nil {
			return false
		}
	}
	return true
}

func peerEndpoint(ip netip.Addr, port uint16, key []byte) profileEndpoint {
	return profileEndpoint{Type: "shadowsocks", Tag: "probe", Server: ip.String(), Port: port, Method: "2022-blake3-aes-128-gcm", Password: base64.StdEncoding.EncodeToString(key)}
}

func (node profileEndpoint) profile() ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(template, &doc); err != nil {
		return nil, err
	}
	doc["outbounds"] = []profileEndpoint{node}
	return json.Marshal(doc)
}

// Re-encode the exact permitted shape before building an outbound. Never
// forward untrusted JSON to a second parser with different key semantics.
func checkedProfile(data []byte, expected *profileEndpoint) (string, error) {
	var decoded struct {
		Outbounds []profileEndpoint `json:"outbounds"`
	}
	if len(data) == 0 || len(data) > MaxConfig || json.Unmarshal(data, &decoded) != nil || len(decoded.Outbounds) != 1 {
		return "", os.ErrInvalid
	}
	node := decoded.Outbounds[0]
	if node.Tag != "probe" || !validHost(node.Server) || !node.validTransport() || node.Port == 0 || (expected != nil && *expected != node) {
		return "", os.ErrInvalid
	}
	switch node.Type {
	case "shadowsocks":
		if node.TLS != nil || node.UUID != "" || node.Password == "" {
			return "", os.ErrInvalid
		}
		switch node.Method {
		case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
			"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		default:
			return "", os.ErrInvalid
		}
	case "trojan", "vless", "vmess", "hysteria2":
		if node.Type == "hysteria2" && node.Transport != nil {
			return "", os.ErrInvalid
		}
		if node.TLS == nil || !node.TLS.Enabled || node.Method != "" {
			return "", os.ErrInvalid
		}
		if node.Type == "trojan" || node.Type == "hysteria2" {
			if node.Password == "" || node.UUID != "" {
				return "", os.ErrInvalid
			}
		} else {
			id := node.UUID
			if node.Password != "" || len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
				return "", os.ErrInvalid
			}
			if raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", "")); err != nil || len(raw) != 16 || [16]byte(raw) == [16]byte{} {
				return "", os.ErrInvalid
			}
		}
	default:
		return "", os.ErrInvalid
	}
	normalized, err := node.profile()
	var actual, allowed any
	if err != nil || json.Unmarshal(data, &actual) != nil || json.Unmarshal(normalized, &allowed) != nil ||
		!reflect.DeepEqual(actual, allowed) {
		return "", os.ErrInvalid
	}
	return string(normalized), nil
}
