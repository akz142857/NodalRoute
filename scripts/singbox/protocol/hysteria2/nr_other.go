//go:build !darwin

// NodalRoute, 2026-12-22. GPL-3.0-or-later.
package hysteria2

import "github.com/sagernet/sing-quic/hysteria2"

type nrClient = hysteria2.Client

func newNRClient(_, _ string, options hysteria2.ClientOptions) (*nrClient, error) {
	return hysteria2.NewClient(options)
}
