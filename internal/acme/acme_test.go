package acme

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/registration"

	"github.com/emilgruzalski/acme-az-aca/internal/config"
)

func TestChallengeProvider_PresentAndCleanUp(t *testing.T) {
	p := &ChallengeProvider{tokens: make(map[string]string)}

	if err := p.Present("example.com", "token1", "keyauth1"); err != nil {
		t.Fatalf("Present: %v", err)
	}

	p.mu.RLock()
	got, ok := p.tokens["token1"]
	p.mu.RUnlock()
	if !ok || got != "keyauth1" {
		t.Errorf("after Present: got %q (ok=%v), want keyauth1", got, ok)
	}

	if err := p.CleanUp("example.com", "token1", "keyauth1"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}

	p.mu.RLock()
	_, ok = p.tokens["token1"]
	p.mu.RUnlock()
	if ok {
		t.Error("token should be removed after CleanUp")
	}
}

func TestChallengeProvider_ServeHTTP(t *testing.T) {
	p := &ChallengeProvider{tokens: make(map[string]string)}
	_ = p.Present("example.com", "mytoken", "mykeyauth")

	tests := []struct {
		path     string
		wantCode int
		wantBody string
	}{
		{"/.well-known/acme-challenge/mytoken", http.StatusOK, "mykeyauth"},
		{"/.well-known/acme-challenge/unknown", http.StatusNotFound, ""},
		{"/.well-known/acme-challenge/", http.StatusNotFound, ""},
	}

	for _, tc := range tests {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)

		if w.Code != tc.wantCode {
			t.Errorf("path %s: got status %d, want %d", tc.path, w.Code, tc.wantCode)
		}
		if tc.wantBody != "" && w.Body.String() != tc.wantBody {
			t.Errorf("path %s: got body %q, want %q", tc.path, w.Body.String(), tc.wantBody)
		}
	}
}

func TestAcmeUser(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	reg := &registration.Resource{URI: "https://example.com/acme/reg/1"}
	u := &acmeUser{Email: "test@example.com", Registration: reg, key: key}

	if got := u.GetEmail(); got != "test@example.com" {
		t.Errorf("GetEmail: got %q", got)
	}
	if got := u.GetRegistration(); got != reg {
		t.Error("GetRegistration: mismatch")
	}
	if got := u.GetPrivateKey(); got != key {
		t.Error("GetPrivateKey: mismatch")
	}
}

func TestWindowRenewAt(t *testing.T) {
	start := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	w := Window{Start: start, End: start.Add(48 * time.Hour)}

	seen := map[time.Time]bool{}
	for serial := int64(1); serial <= 200; serial++ {
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial)}
		at := w.RenewAt(leaf)
		if at.Before(w.Start) || !at.Before(w.End) {
			t.Fatalf("serial %d: %s outside [%s, %s)", serial, at, w.Start, w.End)
		}
		if again := w.RenewAt(leaf); !again.Equal(at) {
			t.Fatalf("serial %d: not stable: %s then %s", serial, at, again)
		}
		seen[at] = true
	}
	if len(seen) < 190 {
		t.Errorf("only %d distinct renewal times for 200 certificates", len(seen))
	}

	empty := Window{Start: start, End: start}
	if at := empty.RenewAt(&x509.Certificate{SerialNumber: big.NewInt(7)}); !at.Equal(start) {
		t.Errorf("empty window: got %s, want its start", at)
	}
}

func TestWindowDue(t *testing.T) {
	start := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	w := Window{Start: start, End: start.Add(48 * time.Hour)}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(42)}
	at := w.RenewAt(leaf)
	day := 24 * time.Hour

	if w.Due(leaf, at.Add(-3*day), day) {
		t.Error("due three days early with a daily check")
	}
	if !w.Due(leaf, at.Add(-12*time.Hour), day) {
		t.Error("not due although the renewal time falls before the next check")
	}
	if !w.Due(leaf, at.Add(time.Hour), day) {
		t.Error("not due after the renewal time")
	}
	// A window entirely in the past (the CA wants it replaced now).
	past := Window{Start: start.Add(-30 * day), End: start.Add(-29 * day)}
	if !past.Due(leaf, start, day) {
		t.Error("not due for a window in the past")
	}
}

func TestOrderRejected(t *testing.T) {
	malformed := &legoacme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed"}
	if !orderRejected(malformed) {
		t.Error("a bare problem document is a rejected order")
	}
	if orderRejected(&legoacme.ProblemDetails{Type: legoacme.RateLimitedErr}) {
		t.Error("rate limiting must not be retried")
	}
	if orderRejected(fmt.Errorf("[example.com] validation: %w", malformed)) {
		t.Error("a wrapped (per-domain validation) error is not a rejected order")
	}
	if orderRejected(errors.New("network down")) {
		t.Error("a plain error is not a rejected order")
	}
}

func TestKeyTypesMatchConfig(t *testing.T) {
	if len(KeyTypes) != len(config.KeyTypes) {
		t.Fatalf("acme knows %d key types, config accepts %d", len(KeyTypes), len(config.KeyTypes))
	}
	for _, name := range config.KeyTypes {
		if _, ok := KeyTypes[name]; !ok {
			t.Errorf("config accepts KEY_TYPE=%s, acme does not map it", name)
		}
	}
}

func TestWindowUsable(t *testing.T) {
	start := time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		w    Window
		want bool
	}{
		{"two days", Window{Start: start, End: start.Add(48 * time.Hour)}, true},
		{"empty, as from a CA that does not know the certificate", Window{}, false},
		{"no start", Window{End: start}, false},
		{"end before start", Window{Start: start, End: start.Add(-time.Hour)}, false},
		{"zero length", Window{Start: start, End: start}, false},
	}
	for _, tc := range tests {
		if got := tc.w.usable(); got != tc.want {
			t.Errorf("%s: usable = %v, want %v", tc.name, got, tc.want)
		}
	}
}
