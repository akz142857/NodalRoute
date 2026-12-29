//go:build xray && mobile

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func TestMobileDNSDatagrams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	b.SetDeadline(time.Now().Add(3 * time.Second))
	d := dnsLink{local: a, cancel: cancel, idle: time.AfterFunc(time.Minute, cancel)}
	defer d.idle.Stop()
	if _, err := d.ReadMultiBufferTimeout(time.Millisecond); err != buf.ErrReadTimeout {
		t.Fatal("timeout", err)
	}
	q := bytes.Repeat([]byte{42}, buf.Size)
	go func() { b.Write(q); b.Write(append(q, 1)) }()
	mb, err := d.ReadMultiBuffer()
	if err != nil || len(mb) != 1 || !bytes.Equal(mb[0].Bytes(), q) {
		t.Fatal("payload", err)
	}
	buf.ReleaseMulti(mb)
	if _, err := d.ReadMultiBufferTimeout(time.Second); err != io.ErrShortBuffer {
		t.Fatal("truncated query", err)
	}
	done := make(chan error, 1)
	go func() {
		first, second := buf.New(), buf.New()
		first.Write([]byte{1, 2})
		second.Write([]byte{3, 4})
		done <- d.WriteMultiBuffer(buf.MultiBuffer{first, second})
	}()
	for i := byte(1); i <= 3; i += 2 {
		var reply [8]byte
		n, e := b.Read(reply[:])
		if e != nil || n != 2 || reply[0] != i || reply[1] != i+1 {
			t.Fatal("datagram boundary", e)
		}
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	d.Interrupt()
	if ctx.Err() == nil {
		t.Fatal("missing cancellation")
	}
}
