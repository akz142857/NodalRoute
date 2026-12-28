package cachefile

import (
	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"path/filepath"
	"testing"
	"time"
)

func TestNRRuleHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.db")
	open := func(id string) *CacheFile {
		db, err := bbolt.Open(path, 0600, nil)
		if err != nil {
			t.Fatal(err)
		}
		return &CacheFile{DB: db, cacheID: []byte(id)}
	}
	c := open("a")
	save := func(value, source string, rotate bool) {
		t.Helper()
		if err := c.NRSave("r", &adapter.SavedBinary{Content: []byte(value), LastUpdated: time.Now(), URLHash: []byte(source)}, rotate); err != nil {
			t.Fatal(err)
		}
	}
	save("first", "a", false)
	save("second", "a", true)
	save("second", "a", true)
	if err := c.DB.Close(); err != nil {
		t.Fatal(err)
	}
	c = open("a")
	defer c.DB.Close()
	if string(c.LoadRuleSet("r").Content) != "second" || string(c.NRLoadPrevious("r").Content) != "first" {
		t.Fatal("history after restart")
	}
	c.cacheID = []byte("b")
	if c.LoadRuleSet("r") != nil || c.NRLoadPrevious("r") != nil {
		t.Fatal("cross-profile cache reuse")
	}
	c.cacheID = []byte("a")
	save("unrelated", "b", true)
	if string(c.NRLoadPrevious("r").Content) != "first" {
		t.Fatal("cross-source rotation")
	}
}
