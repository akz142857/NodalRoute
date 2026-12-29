package m0peer

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
)

func TestSwiftDNSWire(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("NR_DNS_WIRE"))
	if err != nil {
		t.Fatal(err)
	}
	var cases [][][]byte
	if json.Unmarshal(data, &cases) != nil || len(cases) != 2 {
		t.Fatal("expected two Swift queries")
	}
	for _, pair := range cases {
		if len(pair) != 2 {
			t.Fatal("missing expected answer")
		}
		reply, err := answerDNS(pair[0])
		if err != nil || !bytes.Equal(reply, pair[1]) {
			t.Fatal("Go and Swift answer mismatch")
		}
		if _, err = answerDNS(reply); err == nil {
			t.Fatal("accepted a response as a query")
		}
	}
}

func TestRestrictedDatagrams(t *testing.T) {
	h := new(Handler)
	dest := M.ParseSocksaddr("192.0.2.42:41001")
	msg := append([]byte("NRU0"), make([]byte, 16)...)
	if _, n := h.datagram(dest, msg); n != nil {
		t.Fatal("accepted before preflight")
	}
	h.Ready.Store(1)
	for _, bad := range []string{"192.0.2.43:41001", "[2001:db8::43]:41001", "192.0.2.42:53", "192.0.2.42:80"} {
		if _, n := h.datagram(M.ParseSocksaddr(bad), msg); n != nil {
			t.Fatal("wrong destination")
		}
	}
	for _, name := range []string{"example.invalid.", "x.m0b.test.", "0123456789abcdef0123456789abcdef.m0b.test.example."} {
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		b, _ := q.Pack()
		if _, err := answerDNS(b); err == nil {
			t.Fatal("unscoped DNS")
		}
	}
}
