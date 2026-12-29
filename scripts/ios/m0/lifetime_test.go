package libbox

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

// The router's post-start collection is only for external rule sets. Our
// mobile policies are inline. Catch an upstream change without a time limit
// that would fail on a busy runner. Never run this test in parallel.
func TestM0NoForcedStartupGC(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	c, id := opened(t)
	runtime.ReadMemStats(&after)
	if after.NumForcedGC != before.NumForcedGC {
		t.Fatal("inline mobile startup forced a full GC")
	}
	if err := c.Stop(id); err != nil {
		t.Fatal(err)
	}
}

type releasedGeneration struct {
	session  weak.Pointer[session]
	engine   weak.Pointer[box.Box]
	ep       weak.Pointer[channel.Endpoint]
	platform weak.Pointer[m0Platform]
}

func observeEngine(ctx context.Context, b *box.Box) releasedGeneration {
	p := service.FromContext[adapter.PlatformInterface](ctx).(*m0Platform)
	return releasedGeneration{engine: weak.Make(b), ep: weak.Make(p.link.ep), platform: weak.Make(p)}
}

func exerciseGeneration(t *testing.T, c *Channel, i int) releasedGeneration {
	t.Helper()
	var refs releasedGeneration
	if i%3 == 0 {
		// Fail after the stack is up but before the handle is published.
		rejected := errors.New("synthetic preflight failure")
		id, err := c.startChecked(m0Config, false, false, func(ctx context.Context, b *box.Box) error {
			refs = observeEngine(ctx, b)
			return rejected
		})
		if id != 0 || !errors.Is(err, rejected) || c.current != nil {
			t.Fatal("failed start published a generation")
		}
		return refs
	}
	id, err := c.Start()
	if err != nil {
		t.Fatal(err)
	}
	s := c.current
	refs = observeEngine(s.ctx, s.engine)
	refs.session = weak.Make(s)
	if err = c.Send(id, frame(M0Fixture(4))); err != nil {
		t.Fatal(err)
	}
	if i%3 == 1 {
		if _, err = c.Receive(id, 2*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if err = c.Stop(id); err != nil {
		t.Fatal(err)
	}
	if c.current != nil || s.ctx.Err() == nil || s.ep.IsAttached() || s.ep.NumQueued() != 0 {
		t.Fatal("stopped stack retained live state")
	}
	return refs
}

func TestM0GenerationRelease(t *testing.T) {
	c := new(Channel)
	var refs [60]releasedGeneration
	for i := range refs {
		refs[i] = exerciseGeneration(t, c, i)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		// Test-only. Give asynchronous workers and runtime pools time to drain.
		runtime.GC()
		var sessions, engines, links, platforms int
		for _, ref := range refs {
			if ref.session.Value() != nil {
				sessions++
			}
			if ref.engine.Value() != nil {
				engines++
			}
			if ref.ep.Value() != nil {
				links++
			}
			if ref.platform.Value() != nil {
				platforms++
			}
		}
		if sessions+engines+links+platforms == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("live after stop: sessions=%d boxes=%d links=%d platforms=%d", sessions, engines, links, platforms)
		}
		time.Sleep(25 * time.Millisecond)
	}
	runtime.KeepAlive(c)
}

// A retired output worker must be able to leave while a replacement is
// waiting for its remote preflight. It cannot see the unpublished session.
func TestM0RetiredReadDuringPreflight(t *testing.T) {
	c, old := opened(t)
	if err := c.Stop(old); err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("preflight declined")
	_, err := c.startChecked(m0Config, false, false, func(context.Context, *box.Box) error {
		done := make(chan error, 1)
		go func() {
			_, err := c.Receive(old, time.Minute)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, os.ErrClosed) {
				t.Error("unexpected retired read", err)
			}
		case <-time.After(time.Second):
			t.Error("retired reader blocked behind next preflight")
		}
		return rejected
	})
	if !errors.Is(err, rejected) || c.current != nil {
		t.Fatal("failed preflight published a session")
	}
}
