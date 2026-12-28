package rule

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

type nrTestCache struct {
	adapter.CacheFile
	current, previous *adapter.SavedBinary
	rotated           *bool
}

func (c nrTestCache) LoadRuleSet(string) *adapter.SavedBinary    { return c.current }
func (c nrTestCache) NRLoadPrevious(string) *adapter.SavedBinary { return c.previous }
func (c nrTestCache) NRSave(_ string, _ *adapter.SavedBinary, rotate bool) error {
	if c.rotated != nil {
		*c.rotated = rotate
	}
	return nil
}

type nrTimeoutErr struct{}

func (nrTimeoutErr) Error() string   { return "i/o timeout" }
func (nrTimeoutErr) Timeout() bool   { return true }
func (nrTimeoutErr) Temporary() bool { return true }

func TestNRRestore(t *testing.T) {
	url := "https://example.invalid/path?token=synthetic"
	hash := sha256.Sum256([]byte(url))
	good := &adapter.SavedBinary{URLHash: hash[:], LastUpdated: time.Now().Add(-time.Hour), Content: []byte(`{"version":1,"rules":[{"domain":["a.invalid"]}]}`)}
	bad := &adapter.SavedBinary{URLHash: hash[:], LastUpdated: time.Now(), Content: []byte("broken")}
	s := &RemoteRuleSet{ctx: context.Background(), tag: "fixture", url: url, urlHash: hash, cacheFile: nrTestCache{current: bad, previous: good}, options: option.RuleSet{Format: C.RuleSetFormatSource}}
	s.nrRestore()
	if s.nrSource != "previous" || s.nrNext().After(time.Now()) {
		t.Fatal("no fallback")
	}
	s.nrPublish(s.nrNext(), "certificate")
	raw, _ := json.Marshal(s.NRState())
	if strings.Contains(string(raw), "synthetic") || strings.Contains(string(raw), "fixture") {
		t.Fatal("leaked identity")
	}
	other := &RemoteRuleSet{urlHash: sha256.Sum256([]byte("other")), cacheFile: s.cacheFile, options: s.options}
	other.nrRestore()
	if other.nrSource != "" {
		t.Fatal("wrong source restored")
	}
}

func TestNRDelays(t *testing.T) {
	if d := nrDelay(24*time.Hour, -1); d != 24*time.Hour {
		t.Fatalf("negative step: %s", d)
	}
	for count, want := range []int{1440, 5, 15, 30, 60, 60, 60} {
		if d := nrDelay(24*time.Hour, count); d != time.Duration(want)*time.Minute {
			t.Fatalf("step %d: %s", count, d)
		}
	}
	if nrDelay(10*time.Minute, 4) != 10*time.Minute {
		t.Fatal("custom interval delayed")
	}
}

func TestNRSaveRotateGuard(t *testing.T) {
	cases := []struct {
		source      string
		writeFailed bool
		wantRotate  bool
	}{
		{"cache", false, true},
		{"remote", false, true},
		{"cache", true, false},
		{"remote", true, false},
		{"previous", false, false},
		{"initial", false, false},
		{"", false, false},
	}
	for _, tc := range cases {
		var rotated bool
		s := &RemoteRuleSet{
			tag:           "fixture",
			nrSource:      tc.source,
			nrWriteFailed: tc.writeFailed,
			cacheFile:     nrTestCache{rotated: &rotated},
		}
		if err := s.nrSave(&adapter.SavedBinary{}); err != nil {
			t.Fatal(err)
		}
		if rotated != tc.wantRotate {
			t.Fatalf("source=%q writeFailed=%v: got rotate=%v want %v", tc.source, tc.writeFailed, rotated, tc.wantRotate)
		}
	}
}

func TestNRReason(t *testing.T) {
	if got := nrReason(x509.UnknownAuthorityError{}); got != "certificate" {
		t.Fatalf("x509 error: %q", got)
	}
	if got := nrReason(nrTimeoutErr{}); got != "timeout" {
		t.Fatalf("net timeout: %q", got)
	}
	if got := nrReason(nrHTTPError(503)); got != "http_503" {
		t.Fatalf("http error: %q", got)
	}
	if got := nrReason(errors.New("eof")); got != "network" {
		t.Fatalf("generic error: %q", got)
	}
}
