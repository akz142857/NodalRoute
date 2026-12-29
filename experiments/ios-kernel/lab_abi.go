//go:build !mobile

package main

import "C"
import (
	"bytes"
	"context"
	"crypto/x509"
	"net/netip"
)

// No path from the app's normal start methods to the lab transport.

//export NRStartSelected
func NRStartSelected(data *C.uchar, size C.int) C.ulonglong { return 0 }

//export NRStartVPN
func NRStartVPN(data *C.uchar, size C.int) C.ulonglong { return 0 }

//export NRM0StartRemote
func NRM0StartRemote(data *C.uchar, size C.int, config *C.uchar, length C.int) C.ulonglong { return 0 }

//export NRLabEcho
func NRLabEcho(data *C.uchar, size C.int, der *C.uchar, length C.int) C.int {
	if data == nil || size < 1 || size > 16384 || der == nil || length < 1 || length > 4096 {
		return -1
	}
	p, err := parseProfile(bufferAt(data, int(size)))
	if err != nil {
		return -1
	}
	cert, err := x509.ParseCertificate(bytes.Clone(bufferAt(der, int(length))))
	if err != nil {
		return -1
	}
	msg := []byte("ping")
	reply, err := p.exchange(context.Background(), cert, netip.MustParseAddrPort("192.0.2.42:41001"), false, msg)
	if err != nil || !bytes.Equal(reply, msg) {
		return -1
	}
	return 0
}
