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
		{"inside renewal window", &Existing{Leaf: leaf, Expires: &in10d, CA: ca}, domains, "within 30 days"},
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
