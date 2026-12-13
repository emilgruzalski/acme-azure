package main

import (
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/emilgruzalski/acme-az-aca/internal/acme"
	"github.com/emilgruzalski/acme-az-aca/internal/keyvault"
)

func TestDueReason(t *testing.T) {
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	day := func(n float64) time.Time { return issued.Add(time.Duration(n * 24 * float64(time.Hour))) }
	// A 90-day certificate: the default expiry rule starts on day 60.
	expires := day(90)
	e := &keyvault.Existing{
		Leaf:    &x509.Certificate{SerialNumber: big.NewInt(42), NotBefore: issued, NotAfter: expires},
		Expires: &expires,
	}
	window := func(from, to float64) *acme.Window { return &acme.Window{Start: day(from), End: day(to)} }

	tests := []struct {
		name   string
		window *acme.Window
		days   int
		now    float64
		want   string // substring of the reason; "" for no renewal
	}{
		{"no ARI, before the expiry rule", nil, 0, 50, ""},
		{"no ARI, expiry rule", nil, 0, 61, "within the renewal window"},
		{"window far off", window(58, 60), 0, 40, ""},
		{"slot in the window falls due", window(58, 60), 0, 59.5, "the CA suggests renewing"},
		{"CA pulls the window forward", window(10, 12), 0, 11.5, "the CA suggests renewing"},
		{"default expiry rule waits for a later window", window(70, 72), 0, 61, ""},
		{"and renews once that window is due", window(70, 72), 0, 71.5, "the CA suggests renewing"},
		{"explicit RENEW_BEFORE_DAYS does not wait", window(70, 72), 30, 61, "within the renewal window"},
		{"a window too close to expiry is not waited for", window(80, 82), 0, 61, "not waiting for it"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := dueReason(e, tc.window, tc.days, day(tc.now), 24*time.Hour)
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Errorf("dueReason = %q, want it to contain %q", got, tc.want)
			}
		})
	}
}
