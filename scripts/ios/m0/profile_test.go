package libbox

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func (c *Channel) startProbe(addr netip.Addr, port uint16, key []byte, dual bool) (uint64, error) {
	data, err := peerEndpoint(addr, port, key).profile()
	if err != nil {
		return 0, err
	}
	return c.startCompiled(addr, port, key, dual, data)
}

func compileTestProfile(t *testing.T, host netip.Addr, port uint16, key []byte) []byte {
	t.Helper()
	if binary := os.Getenv("NR_SWIFT_COMPILER"); binary != "" && host.IsLoopback() {
		// Only anonymous pipes carry the fresh test credential.
		cmd := exec.Command(binary, "--compile-loopback")
		cmd.Stdin = bytes.NewReader(append([]byte{byte(port >> 8), byte(port)}, key...))
		data, err := cmd.Output()
		if err != nil {
			t.Fatal("Swift/Rust compilation failed")
		}
		t.Log("Using Rust-compiled loopback profile")
		return data
	}
	data, err := peerEndpoint(host, port, key).profile()
	if err != nil {
		t.Fatal("test profile unavailable")
	}
	return data
}

func TestM0ProfileBoundary(t *testing.T) {
	peer := peerEndpoint(netip.MustParseAddr("10.0.0.1"), 4444, make([]byte, 16))
	config, _ := peer.profile()
	if _, err := checkedProfile(config, &peer); err != nil {
		t.Fatal("matching profile rejected")
	}
	for _, edit := range [][2]string{
		{"false", "true"}, {"memory0", "utun0"}, {"reject", "route"},
		{"192.0.2.42/32", "0.0.0.0/0"}, {"shadowsocks", "direct"},
		{`"tag":"probe"`, `"tag":"probe","detour":"other"`},
		{`"disabled":true`, `"disabled":false`},
	} {
		if CheckNode(bytes.Replace(config, []byte(edit[0]), []byte(edit[1]), 1)) == nil {
			t.Fatal("unsafe profile accepted")
		}
	}
	for _, field := range []string{"host", "port", "key", "method"} {
		other := peer
		switch field {
		case "host":
			other.Server = "10.0.0.2"
		case "port":
			other.Port++
		case "key":
			other.Password += "x"
		case "method":
			other.Method = "aes-128-gcm"
		}
		if _, err := checkedProfile(config, &other); err == nil {
			t.Fatal("ticket mismatch accepted", field)
		}
	}
}

func TestM0TransportBoundary(t *testing.T) {
	node := profileEndpoint{Type: "vless", Tag: "probe", Server: "peer.test", Port: 443, UUID: "727ff9c2-60fc-41be-ab31-d8cb08595425",
		TLS: &profileTLS{Enabled: true, ServerName: "peer.test"}, Transport: &wsOptions{Type: "ws", Path: "/socket", Headers: &wsHeaders{Host: "edge.test"}}}
	check := func(allowed bool) {
		t.Helper()
		config, err := node.profile()
		if err != nil {
			t.Fatal("transport encoding")
		}
		if _, err = checkedProfile(config, nil); (err == nil) != allowed {
			t.Fatal("transport boundary mismatch")
		}
	}
	check(true)
	node.Transport.Headers.Host = "edge.test\r\nExtra: header"
	check(false)
	node.Transport.Headers.Host = "edge.test"
	node.Transport.Path = "/socket?ed=123"
	check(false)
	node.Transport.Path = "/socket"
	node.Flow = "xtls-rprx-vision"
	check(false)
	node.Transport = nil
	check(true)
	sid := "ab12"
	node.TLS.Reality = &realityOptions{Enabled: true, PublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE", ShortID: &sid}
	check(false)
	node.TLS.UTLS = &fingerprint{Enabled: true, Name: "chrome"}
	check(true)
	node.TLS.UTLS.Name = "android"
	check(false)
	node.TLS.UTLS.Name = "chrome"
	sid = "abc"
	check(false)
	sid = "ab12"
	node.TLS.Reality.PublicKey = "invalid"
	check(false)
}

func withPolicy(t *testing.T, config []byte, policy string) []byte {
	t.Helper()
	var doc map[string]json.RawMessage
	if json.Unmarshal(config, &doc) != nil {
		t.Fatal("bad node")
	}
	doc["nr_policy"] = json.RawMessage(policy)
	result, err := json.Marshal(doc)
	if err != nil {
		t.Fatal("bad fixture")
	}
	return result
}

func TestM0PolicyBoundary(t *testing.T) {
	config, _ := peerEndpoint(netip.MustParseAddr("10.0.0.1"), 4444, make([]byte, 16)).profile()
	good := `{"mode":"rule","dns":"quad9","rules":[{"domain_suffix":["example.test"],"action":"reject"},{"port":443,"network":"udp","action":"route","outbound":"probe"},{"ip_cidr":["192.0.2.0/24"],"action":"route","outbound":"direct"}]}`
	if _, err := policyProfile(config, true); err == nil {
		t.Fatal("VPN accepted missing policy")
	}
	data := withPolicy(t, config, good)
	if err := CheckNode(data); err != nil {
		t.Fatal("policy failed offline load", err)
	}
	profile, err := policyProfile(data, true)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Route struct {
			Final string
			Rules []map[string]any
		}
	}
	if json.Unmarshal([]byte(profile), &doc) != nil || doc.Route.Final != "probe" || len(doc.Route.Rules) != 5 ||
		doc.Route.Rules[0]["port"] != float64(53) || doc.Route.Rules[0]["outbound"] != "probe" || doc.Route.Rules[1]["action"] != "sniff" {
		t.Fatal("lost DNS, sniff or default protection")
	}
	if _, err := checkedProfile(data, nil); err == nil {
		t.Fatal("diagnostic path accepted routing policy")
	}
	for _, edit := range [][2]string{
		{"quad9", "external"}, {"rule", "global"}, {"udp", "http"}, {"192.0.2.0/24", "0.0.0.0/0"}, {"probe", "direct"},
		{"443", "53"}, {"reject", "hijack-dns"}, {"domain_suffix", "process_name"}, {"example.test", "*.test"},
	} {
		if CheckNode(withPolicy(t, config, strings.Replace(good, edit[0], edit[1], 1))) == nil {
			t.Fatal("unsupported policy accepted", edit)
		}
	}
}

func TestM0PolicyGroups(t *testing.T) {
	raw, _ := peerEndpoint(netip.MustParseAddr("127.0.0.1"), 4444, make([]byte, 16)).profile()
	route := withPolicy(t, raw, `{"mode":"rule","dns":"google","rules":[{"port":443,"action":"route","outbound":"g0"}]}`)
	if CheckNode(route) == nil {
		t.Fatal("absent group accepted")
	}
	withGroup := func(node []byte) []byte {
		return []byte(strings.TrimSuffix(string(route), "}") + `,"nr_groups":[` + string(node) + `]}`)
	}
	if CheckNode(withGroup(route)) == nil || CheckNode(withGroup([]byte(`{"type":"direct"}`))) == nil {
		t.Fatal("nested or untrusted group accepted")
	}
	good := withGroup(raw)
	if CheckNode(good) != nil || CheckNode(bytes.Replace(good, []byte(`"g0"`), []byte(`"probe"`), 1)) == nil {
		t.Fatal("group load or unused check")
	}
}

// Exercise the real router without binding a system tunnel. Both possible
// destinations are ephemeral listeners on loopback, including the fake node.
func TestM0PolicySwitch(t *testing.T) {
	listen := func() *net.TCPListener {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	node, endpoint, alternate := listen(), listen(), listen()
	addr := endpoint.Addr().(*net.TCPAddr).AddrPort()
	raw, err := peerEndpoint(addr.Addr(), node.Addr().(*net.TCPAddr).AddrPort().Port(), make([]byte, 16)).profile()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode, rules string
		want        *net.TCPListener
	}{
		{"rule", `[{"ip_cidr":["127.0.0.1/32"],"network":"tcp","action":"route","outbound":"direct"}]`, endpoint},
		{"global", "[]", node},
		{"rule", `[{"ip_cidr":["127.0.0.1/32"],"action":"route","outbound":"g0"}]`, alternate},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			data := withPolicy(t, raw, `{"mode":"`+tc.mode+`","dns":"google","rules":`+tc.rules+`}`)
			if tc.want == alternate {
				member, _ := peerEndpoint(addr.Addr(), alternate.Addr().(*net.TCPAddr).AddrPort().Port(), make([]byte, 16)).profile()
				data = []byte(strings.TrimSuffix(string(data), "}") + `,"nr_groups":[` + string(member) + `]}`)
			}
			profile, err := policyProfile(data, true)
			if err != nil {
				t.Fatal(err)
			}
			c := new(Channel)
			id, err := c.start(profile, false, false)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Stop(id)
			router := c.current.engine.Router()
			client, inbound := net.Pipe()
			defer inbound.Close()
			defer client.Close()
			deadline := time.Now().Add(3 * time.Second)
			client.SetDeadline(deadline)
			tc.want.SetDeadline(deadline)
			go router.RouteConnection(context.Background(), inbound, adapter.InboundContext{
				Network: "tcp", Destination: M.SocksaddrFromNetIP(addr),
			})
			if _, err = client.Write([]byte("local")); err != nil {
				t.Fatal(err)
			}
			received, err := tc.want.AcceptTCP()
			if err != nil {
				t.Fatal("expected outbound not reached")
			}
			received.Close()
		})
	}
}
