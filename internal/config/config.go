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
	CertName      string        `envconfig:"AZURE_CERT_NAME" default:"acme-cert"`
	PFXPassword   string        `envconfig:"PFX_PASSWORD"`
	CheckInterval time.Duration `envconfig:"CHECK_INTERVAL" default:"24h"`
	RetryInterval time.Duration `envconfig:"RETRY_INTERVAL" default:"1h"`
	// RenewBeforeDays 0 means a third of the certificate's lifetime: 30
	// days for a 90-day certificate, 15 for a 45-day one.
	RenewBeforeDays int `envconfig:"RENEW_BEFORE_DAYS" default:"0"`
	// ARIEnabled lets the CA move the renewal earlier (RFC 9773), e.g.
	// ahead of a mass revocation.
	ARIEnabled bool `envconfig:"ARI_ENABLED" default:"true"`
	// KeyType of issued certificates, one of KeyTypes.
	KeyType string `envconfig:"KEY_TYPE" default:"rsa2048"`
	// ACMEProfile requests a CA profile (Let's Encrypt: classic, tlsserver,
	// shortlived); empty leaves the choice to the CA.
	ACMEProfile string `envconfig:"ACME_PROFILE"`
	ACMECAURL   string `envconfig:"ACME_CA_URL" default:"https://acme-v02.api.letsencrypt.org/directory"`

	// ACME account key persistence; set to "" to disable and register a fresh
	// account on every start.
	AccountSecretName string `envconfig:"ACME_ACCOUNT_SECRET_NAME" default:"acme-account-key"`

	// Challenge type: http-01 (default) serves tokens on HTTPAddr; dns-01
	// writes TXT records through DNSProvider and needs no ingress, so it
	// works for wildcard domains and internal-only environments.
	Challenge   string `envconfig:"CHALLENGE" default:"http-01"`
	DNSProvider string `envconfig:"DNS_PROVIDER" default:"azure"`
	// DNSResolvers overrides the resolvers used to check propagation
	// (host or host:port); DNSPropagationWait skips the check and waits.
	DNSResolvers       []string      `envconfig:"DNS_RESOLVERS"`
	DNSPropagationWait time.Duration `envconfig:"DNS_PROPAGATION_WAIT"`

	// RunOnce runs a single cycle and exits: 0 when the certificate is
	// valid or renewed, 1 when the cycle failed. For Container Apps jobs.
	RunOnce bool `envconfig:"RUN_ONCE" default:"false"`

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

// Challenge types and DNS providers.
const (
	ChallengeHTTP01 = "http-01"
	ChallengeDNS01  = "dns-01"

	// DNSProviderAzure is Azure DNS, configured by lego's AZURE_* variables
	// (AZURE_SUBSCRIPTION_ID, AZURE_RESOURCE_GROUP, AZURE_ZONE_NAME, ...).
	DNSProviderAzure = "azure"
	// DNSProviderHTTPReq posts records to a webhook (HTTPREQ_ENDPOINT), for
	// DNS hosted elsewhere.
	DNSProviderHTTPReq = "httpreq"
)

// KeyTypes are the accepted KEY_TYPE values.
var KeyTypes = []string{"rsa2048", "rsa3072", "rsa4096", "ec256", "ec384"}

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
	cfg.KeyType = strings.ToLower(strings.TrimSpace(cfg.KeyType))
	cfg.Challenge = strings.ToLower(strings.TrimSpace(cfg.Challenge))
	cfg.DNSProvider = strings.ToLower(strings.TrimSpace(cfg.DNSProvider))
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
	switch c.Challenge {
	case ChallengeHTTP01:
		for _, d := range c.Domains {
			if strings.HasPrefix(d, "*.") {
				return fmt.Errorf("wildcard domain %q needs CHALLENGE=dns-01", d)
			}
		}
	case ChallengeDNS01:
		if c.DNSProvider != DNSProviderAzure && c.DNSProvider != DNSProviderHTTPReq {
			return fmt.Errorf("DNS_PROVIDER must be %q or %q, got %q", DNSProviderAzure, DNSProviderHTTPReq, c.DNSProvider)
		}
	default:
		return fmt.Errorf("CHALLENGE must be %q or %q, got %q", ChallengeHTTP01, ChallengeDNS01, c.Challenge)
	}
	if !slices.Contains(KeyTypes, c.KeyType) {
		return fmt.Errorf("KEY_TYPE must be one of %v, got %q", KeyTypes, c.KeyType)
	}
	if c.DNSPropagationWait < 0 {
		return fmt.Errorf("DNS_PROPAGATION_WAIT must not be negative, got %s", c.DNSPropagationWait)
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
