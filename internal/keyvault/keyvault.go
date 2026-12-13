// Package keyvault reads and writes the certificate and the ACME account key
// in Azure Key Vault.
package keyvault

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azcertificates"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/emilgruzalski/acme-az-aca/internal/pfx"
)

func hasStatus(err error, status int) bool {
	var respErr *azcore.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == status
}

func isNotFound(err error) bool  { return hasStatus(err, http.StatusNotFound) }
func isForbidden(err error) bool { return hasStatus(err, http.StatusForbidden) }

// TagCA is the certificate tag recording the ACME directory a certificate
// was issued from, so switching ACME_CA_URL (staging → production) reissues
// instead of keeping a still-valid certificate from the old CA.
const TagCA = "acme-ca"

// Existing is what the renewal decision needs to know about the certificate
// currently in Key Vault.
type Existing struct {
	Leaf    *x509.Certificate // nil when Key Vault returned no parseable CER
	Expires *time.Time
	CA      string // TagCA value; "" for certificates imported before 2.0.0
}

// Get returns the current certificate, or nil when there is none yet (404,
// the normal first-run path). Any other Key Vault error is returned, so a
// transient outage aborts the cycle instead of triggering a needless reissue
// against Let's Encrypt rate limits.
func Get(ctx context.Context, client *azcertificates.Client, certName string) (*Existing, error) {
	cert, err := client.GetCertificate(ctx, certName, "", nil)
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("getting certificate: %w", err)
	}
	e := &Existing{}
	if len(cert.CER) > 0 {
		leaf, err := x509.ParseCertificate(cert.CER)
		if err != nil {
			slog.Warn("parsing key vault certificate failed, skipping domain check", "cert", certName, "error", err)
		} else {
			e.Leaf = leaf
		}
	}
	if cert.Attributes != nil {
		e.Expires = cert.Attributes.Expires
	}
	if ca := cert.Tags[TagCA]; ca != nil {
		e.CA = *ca
	}
	return e, nil
}

// RenewalReason says why a new certificate must be obtained, or "" when the
// existing one is fine: ReissueReason, then ExpiryReason.
func RenewalReason(e *Existing, domains []string, caURL string, renewBeforeDays int, now time.Time) string {
	if reason := ReissueReason(e, domains, caURL); reason != "" {
		return reason
	}
	return ExpiryReason(e, renewBeforeDays, now)
}

// ReissueReason says why the existing certificate cannot be kept whatever
// its age, or "": it must exist, come from caURL, carry exactly the
// configured domains (a removed domain counts too) and have an expiry.
func ReissueReason(e *Existing, domains []string, caURL string) string {
	if e == nil {
		return "no certificate in key vault yet"
	}
	if e.CA != "" && e.CA != caURL {
		return fmt.Sprintf("issued by %s, ACME_CA_URL is now %s", e.CA, caURL)
	}
	if e.Leaf != nil {
		if missing, extra := domainDiff(e.Leaf.DNSNames, domains); len(missing)+len(extra) > 0 {
			return fmt.Sprintf("domains changed: missing %v, no longer configured %v", missing, extra)
		}
	}
	if e.Expires == nil {
		return "certificate has no expiry attribute"
	}
	return ""
}

// ExpiryReason says whether a certificate that passed ReissueReason is
// close enough to its expiry to renew (see RenewBefore), or "".
func ExpiryReason(e *Existing, renewBeforeDays int, now time.Time) string {
	window := RenewBefore(e.Leaf, renewBeforeDays)
	if !now.Before(e.Expires.Add(-window)) {
		return fmt.Sprintf("expires %s, within the renewal window of %s",
			e.Expires.UTC().Format(time.RFC3339), window.Round(time.Hour))
	}
	return ""
}

// defaultRenewBefore applies when the lifetime is unknown (no parseable leaf).
const defaultRenewBefore = 30 * 24 * time.Hour

// RenewBefore is how long before expiry to renew. An explicit
// RENEW_BEFORE_DAYS wins; otherwise it is a third of the certificate's
// lifetime, which is what Let's Encrypt recommends and stays right as
// lifetimes shrink: 30 days of a 90-day certificate, 15 of 45, 2 of 6.
func RenewBefore(leaf *x509.Certificate, renewBeforeDays int) time.Duration {
	if renewBeforeDays > 0 {
		return time.Duration(renewBeforeDays) * 24 * time.Hour
	}
	if leaf == nil || !leaf.NotAfter.After(leaf.NotBefore) {
		return defaultRenewBefore
	}
	return leaf.NotAfter.Sub(leaf.NotBefore) / 3
}

// domainDiff compares the certificate's SANs with the configured domains,
// case-insensitively and as exact names: a wildcard SAN only matches the
// same wildcard in DOMAINS.
func domainDiff(sans, domains []string) (missing, extra []string) {
	have := map[string]bool{}
	for _, s := range sans {
		have[strings.ToLower(s)] = true
	}
	want := map[string]bool{}
	for _, d := range domains {
		d = strings.ToLower(d)
		want[d] = true
		if !have[d] {
			missing = append(missing, d)
		}
	}
	for _, s := range sans {
		if !want[strings.ToLower(s)] {
			extra = append(extra, s)
		}
	}
	return missing, extra
}

// AccountKey returns the ACME account key persisted in Key Vault,
// creating and storing one on first run so restarts reuse the same LE
// account instead of registering a new one (LE limits new registrations).
// Missing secret permissions (403 on read, any failure on write) fall back
// to an ephemeral key, so they never block certificate renewal. Any other
// read failure is returned: an outage must not silently switch accounts.
func AccountKey(ctx context.Context, secrets *azsecrets.Client, secretName string) (crypto.PrivateKey, error) {
	if secretName == "" {
		slog.Info("acme account key persistence disabled, using ephemeral account")
		return rsa.GenerateKey(rand.Reader, 2048)
	}

	resp, err := secrets.GetSecret(ctx, secretName, "", nil)
	switch {
	case err == nil:
		if resp.Value == nil {
			return nil, fmt.Errorf("acme account key secret %q has no value", secretName)
		}
		key, err := parseAccountKeyPEM([]byte(*resp.Value))
		if err != nil {
			return nil, fmt.Errorf("parsing acme account key from secret %q (delete the secret to re-register): %w", secretName, err)
		}
		slog.Info("acme account key loaded from key vault", "secret", secretName)
		return key, nil
	case isNotFound(err):
		// First run: generate below and persist.
	case isForbidden(err):
		// The identity may not read secrets: renewal still works, with a
		// new ACME account per process.
		slog.Warn("no permission to read the acme account key, using ephemeral account", "secret", secretName, "error", err)
		return rsa.GenerateKey(rand.Reader, 2048)
	default:
		// An outage or throttling: fail the cycle and try again, rather
		// than silently switching to another ACME account.
		return nil, fmt.Errorf("reading acme account key from secret %q: %w", secretName, err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generating acme account key: %w", err)
	}
	pemBytes, err := marshalAccountKeyPEM(key)
	if err == nil {
		value := string(pemBytes)
		_, err = secrets.SetSecret(ctx, secretName, azsecrets.SetSecretParameters{Value: &value}, nil)
	}
	if err != nil {
		slog.Warn("persisting acme account key failed, account will be re-registered on restart",
			"secret", secretName, "error", err)
	} else {
		slog.Info("acme account key persisted to key vault", "secret", secretName)
	}
	return key, nil
}

func marshalAccountKeyPEM(key *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshaling acme account key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func parseAccountKeyPEM(pemBytes []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	return pfx.ParsePrivateKey(block.Bytes)
}

// ImportCertificate imports a PFX into Key Vault as a new version of certName.
// It is tagged with the ACME directory it came from (TagCA).
func ImportCertificate(ctx context.Context, client *azcertificates.Client, certName string, pfxData []byte, password, caURL string) error {
	certString := base64.StdEncoding.EncodeToString(pfxData)
	_, err := client.ImportCertificate(ctx, certName, azcertificates.ImportCertificateParameters{
		Base64EncodedCertificate: &certString,
		Password:                 &password,
		Tags:                     map[string]*string{TagCA: &caURL},
	}, nil)
	if err != nil {
		return fmt.Errorf("importing certificate: %w", err)
	}
	return nil
}
