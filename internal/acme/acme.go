// Package acme wraps the lego ACME client: HTTP-01 challenges served by this
// process, or DNS-01 records written to Azure DNS or a webhook.
package acme

import (
	"context"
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

// KeyFunc loads the ACME account key. It is called from a renewal cycle,
// not at startup, and again on the next cycle if it fails.
type KeyFunc func(ctx context.Context) (crypto.PrivateKey, error)

// Options selects the CA, the account and how domain control is proven.
type Options struct {
	Email      string
	CAURL      string
	AccountKey KeyFunc

	Challenge   string // config.ChallengeHTTP01 or config.ChallengeDNS01
	DNSProvider string // config.DNSProviderAzure or config.DNSProviderHTTPReq
	// DNSResolvers, when set, replace the system resolvers for the
	// propagation check; DNSPropagationWait > 0 skips the check and waits.
	DNSResolvers       []string
	DNSPropagationWait time.Duration
}

// Client issues certificates from an ACME CA. Nothing is contacted until the
// first cycle needs it: the account key, the CA's directory, the DNS provider
// and the account registration are all set up on first use, and whatever
// failed is tried again on the next cycle. A Key Vault, CA or Azure outage
// while the container starts therefore fails one cycle instead of
// crash-looping the process.
type Client struct {
	opts      Options
	challenge *ChallengeProvider // nil with DNS-01

	user *acmeUser    // set once the account key is loaded
	lego *lego.Client // set once the CA's directory is fetched
}

// New returns a client and, for HTTP-01, the challenge handler, which the
// caller must serve on the port the ingress routes
// /.well-known/acme-challenge/ to; for DNS-01 the handler is nil. It makes no
// network calls.
func New(opts Options) (*Client, *ChallengeProvider) {
	var challenge *ChallengeProvider
	if opts.Challenge != config.ChallengeDNS01 {
		challenge = &ChallengeProvider{tokens: make(map[string]string)}
	}
	return &Client{opts: opts, challenge: challenge}, challenge
}

// connect loads the account key, fetches the CA's directory and sets up the
// challenge provider, once each.
func (c *Client) connect(ctx context.Context) error {
	if c.user == nil {
		key, err := c.opts.AccountKey(ctx)
		if err != nil {
			return fmt.Errorf("acme account key: %w", err)
		}
		c.user = &acmeUser{Email: c.opts.Email, key: key}
	}
	if c.lego != nil {
		return nil
	}

	legoCfg := lego.NewConfig(c.user)
	legoCfg.CADirURL = c.opts.CAURL
	client, err := lego.NewClient(legoCfg) // fetches the directory
	if err != nil {
		return fmt.Errorf("acme client: %w", err)
	}

	if c.challenge != nil {
		if err := client.Challenge.SetHTTP01Provider(c.challenge); err != nil {
			return fmt.Errorf("acme http-01 provider: %w", err)
		}
	} else {
		provider, err := newDNSProvider(c.opts.DNSProvider)
		if err != nil {
			return err
		}
		dnsOpts := []dns01.ChallengeOption{
			dns01.CondOption(len(c.opts.DNSResolvers) > 0,
				dns01.AddRecursiveNameservers(dns01.ParseNameservers(c.opts.DNSResolvers))),
			dns01.CondOption(c.opts.DNSPropagationWait > 0,
				dns01.PropagationWait(c.opts.DNSPropagationWait, true)),
		}
		if err := client.Challenge.SetDNS01Provider(provider, dnsOpts...); err != nil {
			return fmt.Errorf("acme dns-01 provider: %w", err)
		}
	}
	c.lego = client
	return nil
}

// newDNSProvider builds the lego DNS provider from its environment
// variables. The Azure provider looks the DNS zones up in Azure Resource
// Graph right here, which is why this runs in a cycle and not at startup.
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
	slog.Info("acme account registered", "email", c.user.Email, "ca", c.opts.CAURL)
	return nil
}

// Obtain issues a certificate covering domains and returns the PEM bundle
// (leaf first) and the PEM private key.
func (c *Client) Obtain(ctx context.Context, domains []string) (certPEM, keyPEM []byte, err error) {
	if err := c.connect(ctx); err != nil {
		return nil, nil, err
	}
	if err := c.register(); err != nil {
		return nil, nil, err
	}
	res, err := c.lego.Certificate.Obtain(certificate.ObtainRequest{Domains: domains, Bundle: true})
	if err != nil {
		return nil, nil, fmt.Errorf("obtaining certificate: %w", err)
	}
	return res.Certificate, res.PrivateKey, nil
}
