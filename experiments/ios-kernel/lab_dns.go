//go:build xray && !mobile

package main

import "C"
import (
	"bytes"
	"crypto/x509"
)

// NRLabDNSStart binds only the M0 fixture addresses to the synthetic resolver
// behind the chosen proxy. The production VPN and remote start methods reject.
//
//export NRLabDNSStart
func NRLabDNSStart(data *C.uchar, size C.int, der *C.uchar, length C.int) C.ulonglong {
	if data == nil || size < 1 || size > 16384 || der == nil || length < 1 || length > 4096 {
		return 0
	}
	p, err := parseProfile(bufferAt(data, int(size)))
	if err != nil {
		return 0
	}
	cert, err := x509.ParseCertificate(bytes.Clone(bufferAt(der, int(length))))
	if err != nil {
		return 0
	}
	return C.ulonglong(startResolver(&lab, p, cert))
}
