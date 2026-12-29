//go:build xray && mobile

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	xs "github.com/xtls/xray-core/common/session"
)

// The endpoint is already connected to a single client tuple. Give Xray's
// own request and response tasks access to that endpoint, without another
// pair of copy loops, pipe queues or a response cache. A buffer is one UDP
// datagram. The reader transfers ownership. The writer consumes the batch.
type dnsLink struct {
	local  net.Conn
	cancel context.CancelFunc
	idle   *time.Timer
}

func (d *dnsLink) Interrupt()   { d.cancel() }
func (d *dnsLink) Close() error { d.Interrupt(); return nil }

func (d *dnsLink) ReadMultiBuffer() (buf.MultiBuffer, error) {
	// Reserve one extra byte to detect truncation on a datagram socket.
	b := buf.NewWithSize(buf.Size + 1)
	n, err := b.ReadFrom(d.local)
	if err != nil || n == 0 || n > buf.Size {
		b.Release()
		if err == nil {
			err = io.ErrShortBuffer
		}
		return nil, err
	}
	d.idle.Reset(time.Minute)
	return buf.MultiBuffer{b}, nil
}

// Trojan and VLESS may request an initial payload before flushing headers.
func (d *dnsLink) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if err := d.local.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	defer d.local.SetReadDeadline(time.Time{})
	mb, err := d.ReadMultiBuffer()
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil, buf.ErrReadTimeout
	}
	var e net.Error
	if errors.As(err, &e) && e.Timeout() {
		return nil, buf.ErrReadTimeout
	}
	return mb, err
}

func (d *dnsLink) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		if b == nil || b.IsEmpty() || b.Len() > buf.Size {
			return io.ErrShortBuffer
		}
		n, err := d.local.Write(b.Bytes())
		if err != nil {
			return err
		}
		if n != int(b.Len()) {
			return io.ErrShortWrite
		}
		d.idle.Reset(time.Minute)
	}
	return nil
}

func dispatchDNS(ctx context.Context, cancel context.CancelFunc, h outbound.Handler, dst xnet.Destination, local net.Conn) {
	if h == nil || ctx.Err() != nil {
		return
	}
	d := &dnsLink{local: local, cancel: cancel, idle: time.AfterFunc(time.Minute, cancel)}
	defer d.idle.Stop()
	ctx = xs.ContextWithOutbounds(ctx, []*xs.Outbound{{Target: dst, OriginalTarget: dst}})
	ctx = xs.ContextWithContent(ctx, &xs.Content{})
	h.Dispatch(ctx, &buf.Link{Reader: d, Writer: d})
}
