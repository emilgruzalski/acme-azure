package config

import (
	"slices"
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	// envconfig validates required fields via env presence; setting required
	// vars upfront keeps each subcase focused on what it's actually exercising.
	setRequired := func(t *testing.T) {
		t.Helper()
		t.Setenv("DOMAINS", "example.com")
		t.Setenv("EMAIL", "test@example.com")
		t.Setenv("AZURE_KEYVAULT_NAME", "myvault")
	}

	t.Run("missing DOMAINS", func(t *testing.T) {
		t.Setenv("DOMAINS", "")
		t.Setenv("EMAIL", "test@example.com")
		t.Setenv("AZURE_KEYVAULT_NAME", "myvault")
		if _, err := Load(); err == nil {
			t.Error("expected error")
		}
	})

	t.Run("EMAIL is optional", func(t *testing.T) {
		setRequired(t)
		t.Setenv("EMAIL", "")
		if _, err := Load(); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("missing key vault", func(t *testing.T) {
		setRequired(t)
		t.Setenv("AZURE_KEYVAULT_NAME", "")
		if _, err := Load(); err == nil {
			t.Error("expected error")
		}
	})

	t.Run("key vault URL", func(t *testing.T) {
		setRequired(t)
		t.Setenv("AZURE_KEYVAULT_NAME", "")
		t.Setenv("AZURE_KEYVAULT_URL", "https://myvault.vault.azure.cn/")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.VaultURL(); got != "https://myvault.vault.azure.cn/" {
			t.Errorf("VaultURL: got %q", got)
		}
		t.Setenv("AZURE_KEYVAULT_URL", "myvault.vault.azure.cn")
		if _, err := Load(); err == nil {
			t.Error("expected error for a URL without https://")
		}
	})

	t.Run("key vault name builds the public cloud URL", func(t *testing.T) {
		setRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.VaultURL(); got != "https://myvault.vault.azure.net/" {
			t.Errorf("VaultURL: got %q", got)
		}
	})

	t.Run("domains are normalized", func(t *testing.T) {
		setRequired(t)
		t.Setenv("DOMAINS", " Example.com, www.example.com,example.com,, ")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.Domains, []string{"example.com", "www.example.com"}) {
			t.Errorf("Domains: %q", cfg.Domains)
		}
		t.Setenv("DOMAINS", " , ")
		if _, err := Load(); err == nil {
			t.Error("expected error for a blank domain list")
		}
	})

	t.Run("listeners", func(t *testing.T) {
		setRequired(t)
		t.Setenv("ADMIN_ADDR", ":8080")
		if _, err := Load(); err == nil {
			t.Error("expected error when HTTP_ADDR and ADMIN_ADDR collide")
		}
	})

	t.Run("notifications need SMTP settings", func(t *testing.T) {
		setRequired(t)
		t.Setenv("NOTIFY_EMAIL_ENABLED", "true")
		t.Setenv("SMTP_HOST", "smtp.example.com")
		t.Setenv("SMTP_USERNAME", "u")
		if _, err := Load(); err == nil {
			t.Error("expected error without SMTP_PASSWORD")
		}
		t.Setenv("SMTP_PASSWORD", "p")
		if _, err := Load(); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		t.Setenv("EMAIL", "")
		if _, err := Load(); err == nil {
			t.Error("expected error without a sender or recipient")
		}
	})

	t.Run("challenge", func(t *testing.T) {
		setRequired(t)
		t.Setenv("DOMAINS", "*.example.com,example.com")
		if _, err := Load(); err == nil {
			t.Error("expected error: wildcard with http-01")
		}
		t.Setenv("CHALLENGE", "DNS-01")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Challenge != ChallengeDNS01 || cfg.DNSProvider != DNSProviderAzure {
			t.Errorf("got challenge %q provider %q", cfg.Challenge, cfg.DNSProvider)
		}
		t.Setenv("DNS_PROVIDER", "cloudflare")
		if _, err := Load(); err == nil {
			t.Error("expected error: unsupported DNS provider")
		}
		t.Setenv("DNS_PROVIDER", "httpreq")
		t.Setenv("DNS_RESOLVERS", "10.0.0.53:53,1.1.1.1")
		t.Setenv("DNS_PROPAGATION_WAIT", "30s")
		cfg, err = Load()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.DNSResolvers, []string{"10.0.0.53:53", "1.1.1.1"}) || cfg.DNSPropagationWait != 30*time.Second {
			t.Errorf("resolvers %q wait %s", cfg.DNSResolvers, cfg.DNSPropagationWait)
		}
		t.Setenv("CHALLENGE", "tls-alpn-01")
		if _, err := Load(); err == nil {
			t.Error("expected error: unsupported challenge")
		}
	})

	t.Run("key type", func(t *testing.T) {
		setRequired(t)
		t.Setenv("KEY_TYPE", " EC256 ")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.KeyType != "ec256" {
			t.Errorf("KeyType: got %q", cfg.KeyType)
		}
		t.Setenv("KEY_TYPE", "ed25519")
		if _, err := Load(); err == nil {
			t.Error("expected error: unsupported key type")
		}
	})

	t.Run("invalid intervals", func(t *testing.T) {
		cases := []struct{ key, value string }{
			{"CHECK_INTERVAL", "0s"},
			{"CHECK_INTERVAL", "-1h"},
			{"RETRY_INTERVAL", "0s"},
			{"RENEW_BEFORE_DAYS", "-1"},
		}
		for _, tc := range cases {
			t.Run(tc.key+"="+tc.value, func(t *testing.T) {
				setRequired(t)
				t.Setenv(tc.key, tc.value)
				if _, err := Load(); err == nil {
					t.Errorf("expected error for %s=%s", tc.key, tc.value)
				}
			})
		}
	})

	t.Run("defaults", func(t *testing.T) {
		setRequired(t)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.CertName != "acme-cert" {
			t.Errorf("CertName default: got %q", cfg.CertName)
		}
		if cfg.CheckInterval != 24*time.Hour {
			t.Errorf("CheckInterval default: got %v", cfg.CheckInterval)
		}
		if cfg.RetryInterval != time.Hour {
			t.Errorf("RetryInterval default: got %v", cfg.RetryInterval)
		}
		if cfg.AccountSecretName != "acme-account-key" {
			t.Errorf("AccountSecretName default: got %q", cfg.AccountSecretName)
		}
		if cfg.RenewBeforeDays != 0 {
			t.Errorf("RenewBeforeDays default: got %d, want 0 (a third of the lifetime)", cfg.RenewBeforeDays)
		}
		if !cfg.ARIEnabled || cfg.KeyType != "rsa2048" || cfg.ACMEProfile != "" {
			t.Errorf("ARI/key type/profile defaults: got %v / %q / %q", cfg.ARIEnabled, cfg.KeyType, cfg.ACMEProfile)
		}
		if cfg.ACMECAURL != "https://acme-v02.api.letsencrypt.org/directory" {
			t.Errorf("ACMECAURL default: got %q", cfg.ACMECAURL)
		}
		if cfg.SMTPPort != "587" {
			t.Errorf("SMTPPort default: got %q", cfg.SMTPPort)
		}
		if cfg.HTTPAddr != ":8080" || cfg.AdminAddr != ":8081" {
			t.Errorf("listener defaults: got %q / %q", cfg.HTTPAddr, cfg.AdminAddr)
		}
		if cfg.Challenge != ChallengeHTTP01 || cfg.RunOnce {
			t.Errorf("challenge/run-once defaults: got %q / %v", cfg.Challenge, cfg.RunOnce)
		}
		if cfg.NotifyEnabled {
			t.Error("NotifyEnabled should default to false")
		}
		if cfg.SMTPFrom != cfg.Email || cfg.SMTPTo != cfg.Email {
			t.Errorf("SMTP From/To should fall back to Email; got %q / %q", cfg.SMTPFrom, cfg.SMTPTo)
		}
	})

	t.Run("overrides", func(t *testing.T) {
		setRequired(t)
		t.Setenv("DOMAINS", "example.com,www.example.com")
		t.Setenv("AZURE_CERT_NAME", "mycert")
		t.Setenv("PFX_PASSWORD", "secret")
		t.Setenv("CHECK_INTERVAL", "12h")
		t.Setenv("RETRY_INTERVAL", "30m")
		t.Setenv("RENEW_BEFORE_DAYS", "14")
		t.Setenv("ACME_ACCOUNT_SECRET_NAME", "my-account-key")
		t.Setenv("ACME_CA_URL", "https://acme-staging-v02.api.letsencrypt.org/directory")
		t.Setenv("SMTP_FROM", "noreply@example.com")
		t.Setenv("SMTP_TO", "ops@example.com")

		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Domains) != 2 || cfg.Domains[0] != "example.com" || cfg.Domains[1] != "www.example.com" {
			t.Errorf("Domains: %v", cfg.Domains)
		}
		if cfg.CertName != "mycert" {
			t.Errorf("CertName: %q", cfg.CertName)
		}
		if cfg.PFXPassword != "secret" {
			t.Errorf("PFXPassword: %q", cfg.PFXPassword)
		}
		if cfg.CheckInterval != 12*time.Hour {
			t.Errorf("CheckInterval: %v", cfg.CheckInterval)
		}
		if cfg.RetryInterval != 30*time.Minute {
			t.Errorf("RetryInterval: %v", cfg.RetryInterval)
		}
		if cfg.RenewBeforeDays != 14 {
			t.Errorf("RenewBeforeDays: %d", cfg.RenewBeforeDays)
		}
		if cfg.AccountSecretName != "my-account-key" {
			t.Errorf("AccountSecretName: %q", cfg.AccountSecretName)
		}
		if cfg.ACMECAURL != "https://acme-staging-v02.api.letsencrypt.org/directory" {
			t.Errorf("ACMECAURL: %q", cfg.ACMECAURL)
		}
		if cfg.SMTPFrom != "noreply@example.com" || cfg.SMTPTo != "ops@example.com" {
			t.Errorf("SMTP From/To overrides not applied: %q / %q", cfg.SMTPFrom, cfg.SMTPTo)
		}
	})
}
