// Package config loads and validates the environment configuration.
package config

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kelseyhightower/envconfig"
)

// Config is the runtime configuration, read from environment variables.
type Config struct {
	// Required
	Domains []string `envconfig:"DOMAINS" required:"true"`

	// Key Vault: AZURE_KEYVAULT_URL wins over AZURE_KEYVAULT_NAME, which
	// assumes the public cloud (https://<name>.vault.azure.net/).
	KeyVaultName string `envconfig:"AZURE_KEYVAULT_NAME"`
	KeyVaultURL  string `envconfig:"AZURE_KEYVAULT_URL"`

	// Contact address for the ACME account; optional, Let's Encrypt no
	// longer sends expiry mail.
	Email string `envconfig:"EMAIL"`

	// Certificate handling
	CertName        string        `envconfig:"AZURE_CERT_NAME" default:"acme-cert"`
	PFXPassword     string        `envconfig:"PFX_PASSWORD"`
	CheckInterval   time.Duration `envconfig:"CHECK_INTERVAL" default:"24h"`
	RetryInterval   time.Duration `envconfig:"RETRY_INTERVAL" default:"1h"`
	RenewBeforeDays int           `envconfig:"RENEW_BEFORE_DAYS" default:"30"`
	ACMECAURL       string        `envconfig:"ACME_CA_URL" default:"https://acme-v02.api.letsencrypt.org/directory"`

	// ACME account key persistence; set to "" to disable and register a fresh
	// account on every start.
	AccountSecretName string `envconfig:"ACME_ACCOUNT_SECRET_NAME" default:"acme-account-key"`

	// Listeners: HTTP-01 challenges on HTTPAddr (the ingress target port),
	// /healthz and /status on AdminAddr, which is not exposed by the ingress.
	HTTPAddr  string `envconfig:"HTTP_ADDR" default:":8080"`
	AdminAddr string `envconfig:"ADMIN_ADDR" default:":8081"`

	// SMTP error notifications (optional)
	NotifyEnabled bool   `envconfig:"NOTIFY_EMAIL_ENABLED" default:"false"`
	SMTPHost      string `envconfig:"SMTP_HOST"`
	SMTPPort      string `envconfig:"SMTP_PORT" default:"587"`
	SMTPUsername  string `envconfig:"SMTP_USERNAME"`
	SMTPPassword  string `envconfig:"SMTP_PASSWORD"`
	SMTPFrom      string `envconfig:"SMTP_FROM"`
	SMTPTo        string `envconfig:"SMTP_TO"`
}

// VaultURL is the Key Vault endpoint the clients talk to.
func (c Config) VaultURL() string {
	if c.KeyVaultURL != "" {
		return c.KeyVaultURL
	}
	return fmt.Sprintf("https://%s.vault.azure.net/", c.KeyVaultName)
}

// Load reads the configuration from the environment and validates it.
func Load() (Config, error) {
	var cfg Config
	if err := envconfig.Process("", &cfg); err != nil {
		return cfg, err
	}
	cfg.Domains = normalizeDomains(cfg.Domains)
	if cfg.SMTPFrom == "" {
		cfg.SMTPFrom = cfg.Email
	}
	if cfg.SMTPTo == "" {
		cfg.SMTPTo = cfg.Email
	}
	return cfg, cfg.validate()
}

// validate fails fast on misconfiguration. envconfig's `required` tag
// accepts an env var set to "" as present; in Container Apps that's a common
// misconfig, so emptiness is checked here.
func (c Config) validate() error {
	switch {
	case len(c.Domains) == 0:
		return fmt.Errorf("DOMAINS is required")
	case c.KeyVaultName == "" && c.KeyVaultURL == "":
		return fmt.Errorf("AZURE_KEYVAULT_NAME or AZURE_KEYVAULT_URL is required")
	case c.KeyVaultURL != "" && !strings.HasPrefix(c.KeyVaultURL, "https://"):
		return fmt.Errorf("AZURE_KEYVAULT_URL must start with https://, got %q", c.KeyVaultURL)
	case c.CheckInterval <= 0:
		return fmt.Errorf("CHECK_INTERVAL must be positive, got %s", c.CheckInterval)
	case c.RetryInterval <= 0:
		return fmt.Errorf("RETRY_INTERVAL must be positive, got %s", c.RetryInterval)
	case c.RenewBeforeDays < 0:
		return fmt.Errorf("RENEW_BEFORE_DAYS must not be negative, got %d", c.RenewBeforeDays)
	case c.HTTPAddr == "" || c.AdminAddr == "":
		return fmt.Errorf("HTTP_ADDR and ADMIN_ADDR must not be empty")
	case c.HTTPAddr == c.AdminAddr:
		return fmt.Errorf("HTTP_ADDR and ADMIN_ADDR must differ: /status must not be reachable through the ingress")
	}
	if c.NotifyEnabled {
		switch {
		case c.SMTPHost == "" || c.SMTPUsername == "" || c.SMTPPassword == "":
			return fmt.Errorf("NOTIFY_EMAIL_ENABLED needs SMTP_HOST, SMTP_USERNAME and SMTP_PASSWORD")
		case c.SMTPFrom == "" || c.SMTPTo == "":
			return fmt.Errorf("NOTIFY_EMAIL_ENABLED needs SMTP_FROM and SMTP_TO (or EMAIL)")
		}
	}
	return nil
}

// normalizeDomains trims, lowercases and de-duplicates the domain list,
// keeping its order: "a.com, B.com,a.com" is ["a.com" "b.com"].
func normalizeDomains(in []string) []string {
	var out []string
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}
