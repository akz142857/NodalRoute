package rule

import (
	"context"
	"crypto/sha256"
	"encoding/json"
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
}

func (c nrTestCache) LoadRuleSet(string) *adapter.SavedBinary         { return c.current }
func (c nrTestCache) NRLoadPrevious(string) *adapter.SavedBinary      { return c.previous }
func (c nrTestCache) NRSave(string, *adapter.SavedBinary, bool) error { return nil }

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
	for count, want := range []int{1440, 5, 15, 30, 60, 60, 60} {
		if d := nrDelay(24*time.Hour, count); d != time.Duration(want)*time.Minute {
			t.Fatalf("step %d: %s", count, d)
		}
	}
	if nrDelay(10*time.Minute, 4) != 10*time.Minute {
		t.Fatal("custom interval delayed")
	}
}
