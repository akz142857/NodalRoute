package libbox

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/internal/m0peer"
	M "github.com/sagernet/sing/common/metadata"
)

// Test-only subprocess, using an anonymous stdin pipe. The caller kills only
// the child it created after the authenticated exchange, without running Stop.
func TestChildSession(t *testing.T) {
	if os.Getenv("NR_M0_TEST_CHILD") != "1" {
		t.Skip("child process only")
	}
	var config [18]byte
	if _, err := io.ReadFull(os.Stdin, config[:]); err != nil {
		t.Fatal("no config")
	}
	c := new(Channel)
	_, err := c.startProbe(netip.MustParseAddr("127.0.0.1"), binary.BigEndian.Uint16(config[:]), config[2:], false)
	if err != nil {
		t.Fatal("child preflight failed")
	}
	if _, err = os.Stdout.Write([]byte{1}); err != nil {
		t.Fatal("readiness failed")
	}
	<-time.After(20 * time.Second)
	t.Fatal("child was not terminated")
}

func TestM0Recovery(t *testing.T) {
	var key [16]byte
	rand.Read(key[:])
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	peer := &m0peer.Handler{Scenario: "recovery"}
	done := make(chan error, 1)
	go func() { done <- peer.Serve(l, key[:]) }()
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	c := new(Channel)
	start := func() (uint64, error) { return c.startProbe(netip.MustParseAddr("127.0.0.1"), port, key[:], false) }
	old, err := start()
	if err != nil {
		t.Fatal(err)
	}
	out, ok := c.current.engine.Outbound().Outbound("probe")
	if !ok {
		t.Fatal("no probe")
	}
	conn, err := out.DialContext(context.Background(), "tcp", M.ParseSocksaddr("192.0.2.42:41001"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	var msg, ack [20]byte
	copy(msg[:], "NRB4")
	rand.Read(msg[4:])
	if _, err = conn.Write(msg[:]); err != nil {
		t.Fatal(err)
	}
	msg[3] = '5'
	if _, err = io.ReadFull(conn, ack[:]); err != nil || ack != msg {
		t.Fatal("fault not armed")
	}
	if n, err := conn.Read(ack[:]); n != 0 || err != io.EOF {
		t.Fatal("missing peer EOF", err)
	}
	if err = c.Stop(old); err != nil {
		t.Fatal(err)
	}
	if id, err := start(); err == nil || id != 0 || c.current != nil || peer.Refused.Load() == 0 {
		t.Fatal("outage must not install a working session")
	}
	time.Sleep(3100 * time.Millisecond)
	id, err := start()
	if err != nil || id == old || c.Stop(old) == nil {
		t.Fatal("stale generation accepted")
	}
	if err = c.Stop(id); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChildSession$")
	child.Env = append(os.Environ(), "NR_M0_TEST_CHILD=1")
	w, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	r, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	before := peer.Ready.Load()
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(append(binary.BigEndian.AppendUint16(nil, port), key[:]...)); err != nil {
		cancel()
		_ = child.Wait()
		t.Fatal(err)
	}
	w.Close()
	var ackReady [1]byte
	_, readyErr := io.ReadFull(r, ackReady[:])
	killErr := child.Process.Kill()
	waitErr := child.Wait()
	if readyErr != nil || ackReady[0] != 1 || ctx.Err() != nil || killErr != nil || waitErr == nil || child.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("child kill not verified")
	}
	fresh := new(Channel)
	again, err := fresh.startProbe(netip.MustParseAddr("127.0.0.1"), port, key[:], false)
	if err != nil || again == 0 || peer.Ready.Load() != before+2 {
		t.Fatal("cold recovery failed")
	}
	if err = fresh.Stop(again); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	t.Log("peer EOF, outage rejection, generation isolation, child termination and cold reauthentication verified")
}
