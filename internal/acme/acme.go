// Package acme wraps the lego ACME client: HTTP-01 challenges served by this
// process, or DNS-01 records written to Azure DNS or a webhook.
package acme

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/certcrypto"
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

// KeyTypes maps the KEY_TYPE setting to lego's key types. Container Apps
// does not accept P-384 certificates, so ec384 is only for other consumers
// of the Key Vault certificate.
var KeyTypes = map[string]certcrypto.KeyType{
	"rsa2048": certcrypto.RSA2048,
	"rsa3072": certcrypto.RSA3072,
	"rsa4096": certcrypto.RSA4096,
	"ec256":   certcrypto.EC256,
	"ec384":   certcrypto.EC384,
}

// Options selects the CA, the account and how domain control is proven.
type Options struct {
	Email      string
	CAURL      string
	AccountKey KeyFunc

	Challenge   string // config.ChallengeHTTP01 or config.ChallengeDNS01
	DNSProvider string // config.DNSProviderAzure or config.DNSProviderHTTPReq
	// KeyType of issued certificates (see KeyTypes); "" means RSA 2048.
	KeyType string
	// Profile is the ACME profile to request (Let's Encrypt: classic,
	// tlsserver, shortlived); "" leaves the choice to the CA.
	Profile string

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
	if c.opts.KeyType != "" {
		kt, ok := KeyTypes[c.opts.KeyType]
		if !ok {
			return fmt.Errorf("unknown key type %q", c.opts.KeyType)
		}
		legoCfg.Certificate.KeyType = kt
	}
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
// (leaf first) and the PEM private key. replaces, when not nil, is the
// certificate this one supersedes: the order then tells the CA so (RFC 9773
// section 5). Let's Encrypt exempts such an order from its rate limits when
// it comes from the account that holds the certificate, inside the window
// the CA suggested for it.
func (c *Client) Obtain(ctx context.Context, domains []string, replaces *x509.Certificate) (certPEM, keyPEM []byte, err error) {
	if err := c.connect(ctx); err != nil {
		return nil, nil, err
	}
	if err := c.register(); err != nil {
		return nil, nil, err
	}
	req := certificate.ObtainRequest{Domains: domains, Bundle: true, Profile: c.opts.Profile}
	if replaces != nil {
		if id, err := certificate.MakeARICertID(replaces); err == nil {
			req.ReplacesCertID = id
		}
	}
	res, err := c.lego.Certificate.Obtain(req)
	if err != nil && req.ReplacesCertID != "" && orderRejected(err) {
		// The CA refused the order itself, before any validation: most
		// likely it does not accept this account replacing that certificate
		// (issued by another account, e.g. before the account key was
		// persisted). Renewing matters more than the replaces hint.
		slog.Warn("order with replaces rejected, retrying without it", "error", err)
		req.ReplacesCertID = ""
		res, err = c.lego.Certificate.Obtain(req)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("obtaining certificate: %w", err)
	}
	return res.Certificate, res.PrivateKey, nil
}

// orderRejected reports whether err is the CA's answer to the new-order
// request (a bare problem document) rather than a failed validation, which
// lego reports per domain. Rate limiting is left alone: retrying won't help.
func orderRejected(err error) bool {
	pd, ok := err.(*legoacme.ProblemDetails) //nolint:errorlint // only the unwrapped new-order error qualifies
	return ok && pd.Type != legoacme.RateLimitedErr
}

// Window is the period in which the CA would like a certificate renewed.
type Window struct {
	Start, End     time.Time
	ExplanationURL string
}

// RenewalWindow asks the CA when it wants leaf renewed (ACME Renewal
// Information, RFC 9773). ok is false when the CA does not offer ARI.
func (c *Client) RenewalWindow(ctx context.Context, leaf *x509.Certificate) (w Window, ok bool, err error) {
	if err := c.connect(ctx); err != nil {
		return Window{}, false, err
	}
	info, err := c.lego.Certificate.GetRenewalInfo(certificate.RenewalInfoRequest{Cert: leaf})
	if errors.Is(err, api.ErrNoARI) {
		return Window{}, false, nil
	}
	if err != nil {
		return Window{}, false, fmt.Errorf("renewal info: %w", err)
	}
	w = Window{
		Start:          info.SuggestedWindow.Start,
		End:            info.SuggestedWindow.End,
		ExplanationURL: info.ExplanationURL,
	}
	if !w.usable() {
		// Acting on it would mean "renew now", on every cycle.
		return Window{}, false, fmt.Errorf("renewal info: the CA returned an unusable window (%s to %s)",
			w.Start.UTC().Format(time.RFC3339), w.End.UTC().Format(time.RFC3339))
	}
	return w, true, nil
}

// usable reports whether the window is one RFC 9773 allows: both ends set,
// the end after the start. A CA that does not know the certificate may
// answer with an empty one.
func (w Window) usable() bool {
	return !w.Start.IsZero() && w.End.After(w.Start)
}

// RenewAt picks the moment inside the window at which leaf should be
// renewed. RFC 9773 asks for a uniformly random time; deriving it from the
// certificate's serial number keeps the choice stable from one cycle to the
// next (re-rolling every cycle would skew renewals towards the window's
// start) while still spreading different certificates across the window.
func (w Window) RenewAt(leaf *x509.Certificate) time.Time {
	span := w.End.Sub(w.Start)
	if span <= 0 {
		return w.Start
	}
	h := fnv.New64a()
	_, _ = h.Write(leaf.SerialNumber.Bytes())
	return w.Start.Add(time.Duration(h.Sum64() % uint64(span)))
}

// Due reports whether leaf should be renewed in this cycle: its renewal
// time has passed, or will pass before the next cycle, nextCheck from now.
func (w Window) Due(leaf *x509.Certificate, now time.Time, nextCheck time.Duration) bool {
	return !w.RenewAt(leaf).After(now.Add(nextCheck))
}
