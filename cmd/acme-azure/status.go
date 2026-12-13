package main

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

// cycleStatus tracks the outcome of the last renewal cycle and serves it as
// JSON, so a failing renewal is observable without digging through logs.
type cycleStatus struct {
	mu          sync.Mutex
	lastCheck   time.Time
	lastSuccess time.Time
	lastError   string
	failures    int
	nextCheck   time.Time
	certExpires time.Time
}

// record stores the outcome of a cycle: its error, if any, the expiry of the
// certificate now in Key Vault when the cycle learned it, and how long until
// the next cycle.
func (s *cycleStatus) record(err error, certExpires *time.Time, wait time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCheck = time.Now().UTC()
	s.nextCheck = s.lastCheck.Add(wait)
	if certExpires != nil {
		s.certExpires = certExpires.UTC()
	}
	if err != nil {
		s.lastError = err.Error()
		s.failures++
		return
	}
	s.lastSuccess = s.lastCheck
	s.lastError = ""
	s.failures = 0
}

func (s *cycleStatus) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resp := struct {
		Healthy             bool       `json:"healthy"`
		LastCheck           *time.Time `json:"last_check,omitempty"`
		LastSuccess         *time.Time `json:"last_success,omitempty"`
		LastError           string     `json:"last_error,omitempty"`
		ConsecutiveFailures int        `json:"consecutive_failures"`
		NextCheck           *time.Time `json:"next_check,omitempty"`
		CertificateExpires  *time.Time `json:"certificate_expires,omitempty"`
	}{Healthy: s.lastError == "", LastError: s.lastError, ConsecutiveFailures: s.failures}
	for _, f := range []struct {
		src time.Time
		dst **time.Time
	}{
		{s.lastCheck, &resp.LastCheck},
		{s.lastSuccess, &resp.LastSuccess},
		{s.nextCheck, &resp.NextCheck},
		{s.certExpires, &resp.CertificateExpires},
	} {
		if !f.src.IsZero() {
			*f.dst = &f.src
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
