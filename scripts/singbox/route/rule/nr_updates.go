// NodalRoute, 2026-12-28: retain native transports, validation and cache namespaces.
package rule

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

type nrState struct {
	ID      string `json:"id"`
	Source  string `json:"source"`
	Updated int64  `json:"updated"`
	Next    int64  `json:"next"`
	Failure string `json:"failure"`
	Size    int    `json:"size"`
}

// Publish only immutable, sanitized snapshots to the authenticated controller.
// Only StartContext and the single remote updater access the writer fields.
func (s *RemoteRuleSet) NRState() any { return s.nrState.Load() }

func (s *RemoteRuleSet) nrPublish(next time.Time, failure string) {
	state := &nrState{ID: fmt.Sprintf("%x", sha256.Sum256([]byte(s.tag+"\x00"+s.url))), Source: s.nrSource,
		Next: next.Unix(), Failure: failure, Size: s.nrSize}
	if !s.lastUpdated.IsZero() {
		state.Updated = s.lastUpdated.Unix()
	}
	s.nrState.Store(state)
}

type nrCache interface {
	NRLoadPrevious(string) *adapter.SavedBinary
	NRSave(string, *adapter.SavedBinary, bool) error
}

func (s *RemoteRuleSet) nrRestore() {
	if s.cacheFile == nil {
		return
	}
	restore := func(saved *adapter.SavedBinary, source string) bool {
		if saved == nil || !bytes.Equal(saved.URLHash, s.urlHash[:]) || saved.LastUpdated.IsZero() || s.loadBytes(saved.Content) != nil {
			return false
		}
		s.nrSource = source
		s.nrSize = len(saved.Content)
		s.lastUpdated = saved.LastUpdated
		if source == "cache" {
			s.lastEtag = saved.LastEtag
		}
		return true
	}
	if restore(s.cacheFile.LoadRuleSet(s.tag), "cache") {
		return
	}
	if c, ok := s.cacheFile.(nrCache); ok {
		restore(c.NRLoadPrevious(s.tag), "previous")
	}
}

func (s *RemoteRuleSet) nrSave(saved *adapter.SavedBinary) error {
	if c, ok := s.cacheFile.(nrCache); ok {
		// Never rotate a corrupt, failed-write, or unrelated current entry over a usable backup.
		return c.NRSave(s.tag, saved, (s.nrSource == "cache" || s.nrSource == "remote") && !s.nrWriteFailed)
	}
	return s.cacheFile.SaveRuleSet(s.tag, saved)
}

func (s *RemoteRuleSet) nrNext() time.Time {
	if s.lastUpdated.IsZero() || s.nrSource == "previous" {
		return time.Now()
	}
	return s.lastUpdated.Add(s.updateInterval)
}

func nrDelay(interval time.Duration, failures int) time.Duration {
	if failures <= 0 {
		return interval
	}
	delays := [...]time.Duration{5, 15, 30, 60}
	return min(interval, delays[min(failures, len(delays))-1]*time.Minute)
}

type nrHTTPError int

func (e nrHTTPError) Error() string { return fmt.Sprintf("HTTP %d", e) }
func nrReason(err error) string {
	var cert *tls.CertificateVerificationError
	var invalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var authErr x509.UnknownAuthorityError
	var status nrHTTPError
	var netErr net.Error
	switch {
	case errors.As(err, &cert), errors.As(err, &invalid), errors.As(err, &hostErr), errors.As(err, &authErr):
		return "certificate"
	case errors.As(err, &status):
		return fmt.Sprintf("http_%d", status)
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "timeout"
	default:
		return "network"
	}
}

func (s *RemoteRuleSet) nrUpdate() time.Time {
	ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
	defer cancel()
	s.nrFailure = ""
	err := s.fetch(ctx, false)
	if err != nil {
		s.nrFailures = min(s.nrFailures+1, 4)
		if s.nrFailure == "" {
			s.nrFailure = nrReason(err)
		}
		s.logger.Error("fetch rule-set ", s.tag, ": ", s.nrFailure)
	} else {
		s.nrFailures = 0
		if s.nrWriteFailed {
			s.nrFailure = "storage"
		}
		s.Cleanup()
	}
	next := time.Now().Add(nrDelay(s.updateInterval, s.nrFailures))
	s.nrPublish(next, s.nrFailure)
	return next
}
