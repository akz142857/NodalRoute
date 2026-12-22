//go:build !darwin

// NodalRoute, 2026-12-22. GPL-3.0-or-later.
package transport

import "context"

func nrHTTPS(_ context.Context, _ string, t *HTTPSTransport) *HTTPSTransport { return t }
