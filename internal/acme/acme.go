// Package acme wraps the lego ACME client: HTTP-01 challenges served by this
// process, or DNS-01 records written to Azure DNS or a webhook.
package acme

import (
	"crypto"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/azuredns"
	"github.com/go-acme/lego/v4/providers/dns/httpreq"
	"github.com/go-acme/lego/v4/registration"

	"github.com/emilgruzalski/acme-az-aca/internal/config"
)

type acmeUser struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.Email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.Registration }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// ChallengeProvider implements lego's challenge.Provider interface
// and http.Handler to serve ACME HTTP-01 tokens via the built-in HTTP server.
type ChallengeProvider struct {
	mu     sync.RWMutex
	tokens map[string]string
}

func (p *ChallengeProvider) Present(domain, token, keyAuth string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens[token] = keyAuth
	return nil
}

func (p *ChallengeProvider) CleanUp(domain, token, keyAuth string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.tokens, token)
	return nil
}

func (p *ChallengeProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if token == "" {
		http.NotFound(w, r)
		return
	}
	p.mu.RLock()
	keyAuth, ok := p.tokens[token]
	p.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write([]byte(keyAuth))
}

// Client issues certificates from an ACME CA. The account is registered on
// first use rather than at startup, so a CA outage when the container starts
// fails one cycle (and is retried) instead of crash-looping the process.
type Client struct {
	lego  *lego.Client
	user  *acmeUser
	caURL string
}

// Options selects the CA and how domain control is proven.
type Options struct {
	Email      string
	CAURL      string
	AccountKey crypto.PrivateKey

	Challenge   string // config.ChallengeHTTP01 or config.ChallengeDNS01
	DNSProvider string // config.DNSProviderAzure or config.DNSProviderHTTPReq
	// DNSResolvers, when set, replace the system resolvers for the
	// propagation check; DNSPropagationWait > 0 skips the check and waits.
	DNSResolvers       []string
	DNSPropagationWait time.Duration
}

// NewClient prepares an ACME client. For HTTP-01 it also returns the
// challenge handler, which the caller must serve on the port the ingress
// routes /.well-known/acme-challenge/ to; for DNS-01 the handler is nil. It
// makes no network calls beyond fetching the CA's directory.
func NewClient(opts Options) (*Client, *ChallengeProvider, error) {
	user := &acmeUser{Email: opts.Email, key: opts.AccountKey}
	legoCfg := lego.NewConfig(user)
	legoCfg.CADirURL = opts.CAURL

	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("acme client: %w", err)
	}

	var httpChallenge *ChallengeProvider
	switch opts.Challenge {
	case config.ChallengeDNS01:
		provider, err := newDNSProvider(opts.DNSProvider)
		if err != nil {
			return nil, nil, err
		}
		dnsOpts := []dns01.ChallengeOption{
			dns01.CondOption(len(opts.DNSResolvers) > 0,
				dns01.AddRecursiveNameservers(dns01.ParseNameservers(opts.DNSResolvers))),
			dns01.CondOption(opts.DNSPropagationWait > 0,
				dns01.PropagationWait(opts.DNSPropagationWait, true)),
		}
		if err := client.Challenge.SetDNS01Provider(provider, dnsOpts...); err != nil {
			return nil, nil, fmt.Errorf("acme dns-01 provider: %w", err)
		}
	default:
		httpChallenge = &ChallengeProvider{tokens: make(map[string]string)}
		if err := client.Challenge.SetHTTP01Provider(httpChallenge); err != nil {
			return nil, nil, fmt.Errorf("acme http-01 provider: %w", err)
		}
	}
	return &Client{lego: client, user: user, caURL: opts.CAURL}, httpChallenge, nil
}

// newDNSProvider builds the lego DNS provider from its environment variables.
func newDNSProvider(name string) (challenge.Provider, error) {
	switch name {
	case config.DNSProviderAzure:
		p, err := azuredns.NewDNSProvider()
		if err != nil {
			return nil, fmt.Errorf("azure dns provider: %w", err)
		}
		return p, nil
	case config.DNSProviderHTTPReq:
		p, err := httpreq.NewDNSProvider()
		if err != nil {
			return nil, fmt.Errorf("httpreq dns provider: %w", err)
		}
		return p, nil
	default:
		return nil, fmt.Errorf("unknown DNS provider %q", name)
	}
}

// register makes sure the ACME account exists. Registration is idempotent
// per key, so re-registering a persisted key resolves to the existing account.
func (c *Client) register() error {
	if c.user.Registration != nil {
		return nil
	}
	reg, err := c.lego.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return fmt.Errorf("acme registration: %w", err)
	}
	c.user.Registration = reg
	slog.Info("acme account registered", "email", c.user.Email, "ca", c.caURL)
	return nil
}

// Obtain issues a certificate covering domains and returns the PEM bundle
// (leaf first) and the PEM private key.
func (c *Client) Obtain(domains []string) (certPEM, keyPEM []byte, err error) {
	if err := c.register(); err != nil {
		return nil, nil, err
	}
	res, err := c.lego.Certificate.Obtain(certificate.ObtainRequest{Domains: domains, Bundle: true})
	if err != nil {
		return nil, nil, fmt.Errorf("obtaining certificate: %w", err)
	}
	return res.Certificate, res.PrivateKey, nil
}
