package keyvault

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestRenewalReason(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{DNSNames: []string{"a.example.com", "*.wild.example.com"}}
	in60d := now.AddDate(0, 0, 60)
	in10d := now.AddDate(0, 0, 10)
	const ca = "https://acme-v02.api.letsencrypt.org/directory"
	domains := []string{"a.example.com", "*.wild.example.com"}

	tests := []struct {
		name    string
		e       *Existing
		domains []string
		want    string // substring; "" means no renewal
	}{
		{"valid", &Existing{Leaf: leaf, Expires: &in60d, CA: ca}, domains, ""},
		{"valid, legacy cert without CA tag", &Existing{Leaf: leaf, Expires: &in60d}, domains, ""},
		{"valid, domains differ only in case", &Existing{Leaf: leaf, Expires: &in60d, CA: ca}, []string{"A.example.com", "*.WILD.example.com"}, ""},
		{"unparseable CER falls through to expiry", &Existing{Expires: &in60d, CA: ca}, []string{"x.example.com"}, ""},
		{"missing", nil, domains, "no certificate"},
		{"other CA", &Existing{Leaf: leaf, Expires: &in60d, CA: "https://acme-staging-v02.api.letsencrypt.org/directory"}, domains, "issued by"},
		{"domain added", &Existing{Leaf: leaf, Expires: &in60d, CA: ca}, append(domains, "b.example.com"), "missing [b.example.com]"},
		{"domain removed", &Existing{Leaf: leaf, Expires: &in60d, CA: ca}, []string{"a.example.com"}, "no longer configured [*.wild.example.com]"},
		{"wildcard is not its subdomain", &Existing{Leaf: leaf, Expires: &in60d, CA: ca}, []string{"a.example.com", "sub.wild.example.com"}, "missing [sub.wild.example.com]"},
		{"no expiry", &Existing{Leaf: leaf, CA: ca}, domains, "no expiry"},
		{"inside renewal window", &Existing{Leaf: leaf, Expires: &in10d, CA: ca}, domains, "within the renewal window of 720h"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := RenewalReason(tc.e, tc.domains, ca, 30, now)
			if tc.want == "" && got != "" {
				t.Fatalf("got %q, want no renewal", got)
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("got %q, want it to contain %q", got, tc.want)
			}
		})
	}
}

func TestRenewBeforeFollowsLifetime(t *testing.T) {
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cert := func(days int) *x509.Certificate {
		return &x509.Certificate{NotBefore: issued, NotAfter: issued.AddDate(0, 0, days)}
	}
	day := 24 * time.Hour
	tests := []struct {
		name string
		leaf *x509.Certificate
		days int
		want time.Duration
	}{
		{"90-day certificate", cert(90), 0, 30 * day},
		{"45-day certificate", cert(45), 0, 15 * day},
		{"6-day certificate", cert(6), 0, 2 * day},
		{"explicit setting wins", cert(90), 10, 10 * day},
		{"unknown lifetime", nil, 0, 30 * day},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := renewBefore(tc.leaf, tc.days); got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}

	// A 45-day certificate with 20 days left is fine by default, but due
	// with the old fixed 30 days.
	leaf := cert(45)
	leaf.DNSNames = []string{"a.example.com"}
	expires := leaf.NotAfter
	now := expires.AddDate(0, 0, -20)
	e := &Existing{Leaf: leaf, Expires: &expires}
	if got := RenewalReason(e, leaf.DNSNames, "", 0, now); got != "" {
		t.Errorf("default threshold: got %q, want no renewal", got)
	}
	if got := RenewalReason(e, leaf.DNSNames, "", 30, now); got == "" {
		t.Error("RENEW_BEFORE_DAYS=30: want renewal")
	}
}

func TestAccountKeyPEMRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := marshalAccountKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseAccountKeyPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *rsa.PrivateKey, got %T", parsed)
	}
	if !rsaKey.Equal(key) {
		t.Error("round-tripped key does not match original")
	}

	t.Run("invalid PEM", func(t *testing.T) {
		if _, err := parseAccountKeyPEM([]byte("not pem")); err == nil {
			t.Error("expected error for invalid PEM")
		}
	})
}
