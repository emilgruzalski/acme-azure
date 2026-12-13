// Command acme-az-aca issues and renews Let's Encrypt certificates for Azure
// Container Apps and imports them into Azure Key Vault.
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azcertificates"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/emilgruzalski/acme-az-aca/internal/acme"
	"github.com/emilgruzalski/acme-az-aca/internal/config"
	"github.com/emilgruzalski/acme-az-aca/internal/keyvault"
	"github.com/emilgruzalski/acme-az-aca/internal/notify"
	"github.com/emilgruzalski/acme-az-aca/internal/pfx"
)

func main() {
	if err := run(); err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return fmt.Errorf("azure credential: %w", err)
	}

	vaultURL := cfg.VaultURL()
	kvClient, err := azcertificates.NewClient(vaultURL, cred, nil)
	if err != nil {
		return fmt.Errorf("key vault certificates client: %w", err)
	}
	secretsClient, err := azsecrets.NewClient(vaultURL, cred, nil)
	if err != nil {
		return fmt.Errorf("key vault secrets client: %w", err)
	}

	accountKey, err := keyvault.AccountKey(ctx, secretsClient, cfg.AccountSecretName)
	if err != nil {
		return fmt.Errorf("acme account key: %w", err)
	}
	acmeClient, httpChallenge, err := acme.NewClient(acme.Options{
		Email:              cfg.Email,
		CAURL:              cfg.ACMECAURL,
		AccountKey:         accountKey,
		KeyType:            cfg.KeyType,
		Profile:            cfg.ACMEProfile,
		Challenge:          cfg.Challenge,
		DNSProvider:        cfg.DNSProvider,
		DNSResolvers:       cfg.DNSResolvers,
		DNSPropagationWait: cfg.DNSPropagationWait,
	})
	if err != nil {
		return err
	}

	// HTTP-01 tokens are served on the ingress target port; health and
	// status on a separate port the ingress does not expose, so /status error
	// details (vault names, CA responses) stay inside the environment. A
	// single run (RUN_ONCE) has no use for the admin endpoints, and DNS-01
	// needs no public listener at all.
	var servers []*http.Server
	if httpChallenge != nil {
		public := http.NewServeMux()
		public.Handle("/.well-known/acme-challenge/", httpChallenge)
		servers = append(servers, &http.Server{Addr: cfg.HTTPAddr, Handler: public, ReadHeaderTimeout: 10 * time.Second})
	}
	status := &cycleStatus{}
	if !cfg.RunOnce {
		admin := http.NewServeMux()
		admin.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		})
		admin.Handle("/status", status)
		servers = append(servers, &http.Server{Addr: cfg.AdminAddr, Handler: admin, ReadHeaderTimeout: 10 * time.Second})
	}
	serverErr := make(chan error, len(servers))
	for _, srv := range servers {
		ln, err := net.Listen("tcp", srv.Addr)
		if err != nil {
			return fmt.Errorf("http server: %w", err)
		}
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				serverErr <- fmt.Errorf("%s: %w", srv.Addr, err)
			}
		}()
		slog.Info("http server listening", "addr", srv.Addr)
	}
	shutdown := func() error {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		var errs []error
		for _, srv := range servers {
			errs = append(errs, srv.Shutdown(shutdownCtx))
		}
		return errors.Join(errs...)
	}

	slog.Info("certificate manager started",
		"domains", cfg.Domains,
		"challenge", cfg.Challenge,
		"run_once", cfg.RunOnce,
		"interval", cfg.CheckInterval,
		"retry_interval", cfg.RetryInterval,
		"renew_before_days", cfg.RenewBeforeDays,
		"ari", cfg.ARIEnabled,
		"key_type", cfg.KeyType,
	)

	notifier := notify.New(cfg)

	if cfg.RunOnce {
		_, err := processCertificates(ctx, acmeClient, kvClient, cfg)
		notifier.Cycle(cfg.Domains, err)
		if shutdownErr := shutdown(); shutdownErr != nil {
			slog.Warn("http server shutdown", "error", shutdownErr)
		}
		if err != nil {
			return fmt.Errorf("certificate cycle failed: %w", err)
		}
		slog.Info("single run finished")
		return nil
	}

	// A failed cycle retries with exponential backoff from RetryInterval up
	// to CheckInterval. Every wait is jittered so that renewals happen at
	// randomized times.
	failures := 0
	runCheck := func() time.Duration {
		expires, err := processCertificates(ctx, acmeClient, kvClient, cfg)
		notifier.Cycle(cfg.Domains, err)
		if err != nil {
			failures++
			slog.Error("certificate cycle failed", "domains", cfg.Domains, "error", err, "consecutive_failures", failures)
		} else {
			failures = 0
		}
		wait := jitter(nextWait(cfg.CheckInterval, cfg.RetryInterval, failures))
		status.record(err, expires, wait)
		slog.Info("next certificate check scheduled", "in", wait.Round(time.Second))
		return wait
	}

	timer := time.NewTimer(runCheck())
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			slog.Info("shutting down")
			return shutdown()
		case err := <-serverErr:
			return fmt.Errorf("http server: %w", err)
		case <-timer.C:
			timer.Reset(runCheck())
		}
	}
}

// processCertificates runs one cycle: renew the certificate if it is due.
// It returns the expiry of the certificate in Key Vault after the cycle,
// when known.
func processCertificates(ctx context.Context, acmeClient *acme.Client, kvClient *azcertificates.Client, cfg config.Config) (*time.Time, error) {
	existing, err := keyvault.Get(ctx, kvClient, cfg.CertName)
	if err != nil {
		return nil, fmt.Errorf("checking renewal: %w", err)
	}
	now := time.Now()
	reason := keyvault.RenewalReason(existing, cfg.Domains, cfg.ACMECAURL, cfg.RenewBeforeDays, now)

	// ARI and the replaces hint only make sense towards the CA that issued
	// the certificate, which the acme-ca tag records.
	var sameCA *x509.Certificate
	if existing != nil && existing.Leaf != nil && existing.CA == cfg.ACMECAURL {
		sameCA = existing.Leaf
	}
	if reason == "" && cfg.ARIEnabled && sameCA != nil {
		reason = ariReason(acmeClient, sameCA, now, cfg.CheckInterval)
	}
	if reason == "" {
		slog.Info("certificate still valid, skipping", "expires", existing.Expires)
		return existing.Expires, nil
	}
	slog.Info("certificate renewal needed", "reason", reason)
	var current *time.Time
	if existing != nil {
		current = existing.Expires
	}

	certPEM, keyPEM, err := acmeClient.Obtain(cfg.Domains, sameCA)
	if err != nil {
		return current, err
	}

	pfxData, err := pfx.Encode(certPEM, keyPEM, cfg.PFXPassword)
	if err != nil {
		return current, fmt.Errorf("converting to PFX: %w", err)
	}

	if err := keyvault.ImportCertificate(ctx, kvClient, cfg.CertName, pfxData, cfg.PFXPassword, cfg.ACMECAURL); err != nil {
		return current, fmt.Errorf("uploading to key vault: %w", err)
	}

	expires := leafExpiry(certPEM)
	slog.Info("certificate renewed", "domains", cfg.Domains, "expires", expires)
	return expires, nil
}

// ariReason asks the CA whether it wants the certificate renewed earlier
// than its expiry alone would require (ACME Renewal Information), e.g. ahead
// of a revocation. ARI is advisory: when the CA has none or the request
// fails, the expiry-based decision stands.
func ariReason(acmeClient *acme.Client, leaf *x509.Certificate, now time.Time, nextCheck time.Duration) string {
	window, ok, err := acmeClient.RenewalWindow(leaf)
	if err != nil {
		slog.Warn("renewal info unavailable, deciding on expiry alone", "error", err)
		return ""
	}
	if !ok {
		return ""
	}
	renewAt := window.RenewAt(leaf)
	slog.Info("renewal info", "window_start", window.Start, "window_end", window.End, "renew_at", renewAt)
	if !window.Due(leaf, now, nextCheck) {
		return ""
	}
	reason := fmt.Sprintf("the CA suggests renewing at %s (ARI window %s to %s)",
		renewAt.UTC().Format(time.RFC3339), window.Start.UTC().Format(time.RFC3339), window.End.UTC().Format(time.RFC3339))
	if window.ExplanationURL != "" {
		reason += ", see " + window.ExplanationURL
	}
	return reason
}

// leafExpiry reads NotAfter from the first certificate of a PEM bundle.
func leafExpiry(certPEM []byte) *time.Time {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return &leaf.NotAfter
}
