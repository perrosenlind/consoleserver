// Package acme obtains and renews the public HTTPS certificate with ACME (requirements §34),
// using the pure-Go golang.org/x/crypto/acme client. It implements the app's TLSProvider interface
// (GetCertificate) and serves a fallback provider (normally the self-signed one) until a certificate
// has been obtained, and again if renewal keeps failing until the certificate expires.
//
// Offline-first: a Manager is only created when acme is explicitly configured; nothing contacts the
// CA otherwise. Challenges:
//   - http-01: answered on HTTPAddr (e.g. "192.0.2.10:80"), a listener that is opened only while a
//     validation is in progress, or through HTTPHandler mounted on an existing port-80 listener;
//   - dns-01: a hook script (`<hook> present|cleanup <domain> <record-name> <value>`), or manual mode
//     without a hook: the TXT records are shown in Status and the operator calls ConfirmDNS.
//
// State lives in StateDir: account.key (0600), cert.pem (chain), key.pem (0600).
// Renewal starts at RenewFraction (default 2/3) of the lifetime, retries with exponential backoff,
// and is skipped while the clock is not synchronised (ADR-017).
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	xacme "golang.org/x/crypto/acme"
)

// Well-known directory URLs.
const (
	LetsEncryptURL        = xacme.LetsEncryptURL
	LetsEncryptStagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Challenge types.
const (
	ChallengeHTTP01 = "http-01"
	ChallengeDNS01  = "dns-01"
)

// Config is the `acme:` section of the app configuration.
type Config struct {
	DirectoryURL   string        `yaml:"directory_url"` // default Let's Encrypt
	Staging        bool          `yaml:"staging"`       // use the Let's Encrypt staging directory
	Email          string        `yaml:"email"`
	AcceptTOS      bool          `yaml:"accept_tos"` // must be true: the operator agrees to the CA's terms
	Domains        []string      `yaml:"domains"`
	Challenge      string        `yaml:"challenge"`       // http-01 (default) | dns-01
	HTTPAddr       string        `yaml:"http_addr"`       // http-01: temporary listener, e.g. 192.0.2.10:80
	DNSHook        string        `yaml:"dns_hook"`        // dns-01: absolute path of the hook; empty = manual
	DNSPropagation time.Duration `yaml:"dns_propagation"` // wait after `present` (default 60s)
	ManualDNSWait  time.Duration `yaml:"manual_dns_wait"` // max wait for ConfirmDNS (default 1h)
	RenewFraction  float64       `yaml:"renew_fraction"`  // default 2/3 of the lifetime
	FallbackAfter  int           `yaml:"fallback_after"`  // consecutive failures before the health event (default 3)
	StateDir       string        `yaml:"-"`               // <state>/acme
	MaxBackoff     time.Duration `yaml:"-"`               // default 6h
	MinBackoff     time.Duration `yaml:"-"`               // default 1m
	HookTimeout    time.Duration `yaml:"-"`               // default 2m
	TimeSynced     func() bool   `yaml:"-"`               // nil = assume synced
	OnEvent        func(Event)   `yaml:"-"`               // health/notification hook
	HTTPClient     *http.Client  `yaml:"-"`               // to the CA
	Logger         *slog.Logger  `yaml:"-"`
	Fallback       Provider      `yaml:"-"` // served while no valid ACME certificate exists
	now            func() time.Time
	listen         func(network, addr string) (net.Listener, error)
	runHook        func(ctx context.Context, path string, args ...string) error
	sleep          func(ctx context.Context, d time.Duration) error
}

// Provider matches server.TLSProvider.
type Provider interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Event is emitted on noteworthy state changes.
type Event struct {
	Type     string // acme.renewed, acme.renewal_failed, acme.fallback, acme.recovered
	Severity string // info, warning, error
	Message  string
}

// DNSRecord is a TXT record the operator must create in manual dns-01 mode.
type DNSRecord struct {
	Domain string `json:"domain"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

// Status is the externally visible state.
type Status struct {
	Domains       []string    `json:"domains"`
	Challenge     string      `json:"challenge"`
	DirectoryURL  string      `json:"directory_url"`
	NotBefore     *time.Time  `json:"not_before,omitempty"`
	NotAfter      *time.Time  `json:"not_after,omitempty"`
	Issuer        string      `json:"issuer,omitempty"`
	NextRenewal   *time.Time  `json:"next_renewal,omitempty"`
	Failures      int         `json:"failures"`
	LastError     string      `json:"last_error,omitempty"`
	UsingFallback bool        `json:"using_fallback"`
	PendingDNS    []DNSRecord `json:"pending_dns,omitempty"`
}

var domainRE = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// Validate checks the configuration.
func (c *Config) Validate() error {
	if len(c.Domains) == 0 || len(c.Domains) > 50 {
		return errors.New("acme: 1..50 domains required")
	}
	for _, d := range c.Domains {
		if !domainRE.MatchString(d) {
			return fmt.Errorf("acme: invalid domain %q", d)
		}
	}
	if !c.AcceptTOS {
		return errors.New("acme: accept_tos must be set to agree to the CA's terms of service")
	}
	switch c.Challenge {
	case "", ChallengeHTTP01:
		for _, d := range c.Domains {
			if strings.HasPrefix(d, "*.") {
				return errors.New("acme: wildcard domains need dns-01")
			}
		}
	case ChallengeDNS01:
		if c.DNSHook != "" && !filepath.IsAbs(c.DNSHook) {
			return errors.New("acme: dns_hook must be an absolute path")
		}
	default:
		return fmt.Errorf("acme: unknown challenge %q", c.Challenge)
	}
	if c.HTTPAddr != "" {
		if _, _, err := net.SplitHostPort(c.HTTPAddr); err != nil {
			return fmt.Errorf("acme: http_addr: %w", err)
		}
	}
	if c.RenewFraction < 0 || c.RenewFraction >= 1 {
		return errors.New("acme: renew_fraction must be in (0,1)")
	}
	if c.StateDir == "" {
		return errors.New("acme: state dir required")
	}
	if c.Fallback == nil {
		return errors.New("acme: fallback certificate provider required")
	}
	return nil
}

func (c *Config) defaults() {
	if c.DirectoryURL == "" {
		c.DirectoryURL = LetsEncryptURL
		if c.Staging {
			c.DirectoryURL = LetsEncryptStagingURL
		}
	}
	if c.Challenge == "" {
		c.Challenge = ChallengeHTTP01
	}
	if c.DNSPropagation <= 0 {
		c.DNSPropagation = 60 * time.Second
	}
	if c.ManualDNSWait <= 0 {
		c.ManualDNSWait = time.Hour
	}
	if c.RenewFraction == 0 {
		c.RenewFraction = 2.0 / 3.0
	}
	if c.FallbackAfter <= 0 {
		c.FallbackAfter = 3
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = 6 * time.Hour
	}
	if c.MinBackoff <= 0 {
		c.MinBackoff = time.Minute
	}
	if c.HookTimeout <= 0 {
		c.HookTimeout = 2 * time.Minute
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.listen == nil {
		c.listen = net.Listen
	}
	if c.runHook == nil {
		c.runHook = execHook
	}
	if c.sleep == nil {
		c.sleep = sleepCtx
	}
}

func execHook(ctx context.Context, path string, args ...string) error {
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		if len(out) > 512 {
			out = out[len(out)-512:]
		}
		return fmt.Errorf("dns hook %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Manager obtains and renews the certificate.
type Manager struct {
	cfg Config
	log *slog.Logger

	mu          sync.Mutex
	cert        *tls.Certificate
	leaf        *x509.Certificate
	failures    int
	lastErr     string
	nextRenewal time.Time
	fallback    bool // event state: fallback announced
	tokens      map[string]string
	pendingDNS  []DNSRecord
	dnsConfirm  chan struct{}
	kick        chan struct{}
}

// New validates cfg and loads any persisted certificate.
func New(cfg Config) (*Manager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.defaults()
	cfg.Domains = slices.Clone(cfg.Domains)
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{cfg: cfg, log: cfg.Logger.With("svc", "acme"), tokens: map[string]string{},
		dnsConfirm: make(chan struct{}, 1), kick: make(chan struct{}, 1)}
	if c, err := tls.LoadX509KeyPair(m.certPath(), m.keyPath()); err == nil {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && m.covers(leaf) {
			m.cert, m.leaf = &c, leaf
		}
	}
	return m, nil
}

func (m *Manager) certPath() string    { return filepath.Join(m.cfg.StateDir, "cert.pem") }
func (m *Manager) keyPath() string     { return filepath.Join(m.cfg.StateDir, "key.pem") }
func (m *Manager) accountPath() string { return filepath.Join(m.cfg.StateDir, "account.key") }

func (m *Manager) covers(leaf *x509.Certificate) bool {
	for _, d := range m.cfg.Domains {
		if leaf.VerifyHostname(strings.Replace(d, "*.", "x.", 1)) != nil {
			return false
		}
	}
	return true
}

// GetCertificate implements the TLSProvider interface.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.Lock()
	c, leaf := m.cert, m.leaf
	m.mu.Unlock()
	if c != nil && m.cfg.now().Before(leaf.NotAfter) {
		return c, nil
	}
	return m.cfg.Fallback.GetCertificate(hello)
}

// HTTPHandler answers http-01 challenges (mount it at "/.well-known/acme-challenge/" on an existing
// port-80 listener if HTTPAddr is not used). Unknown tokens get 404.
func (m *Manager) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		m.mu.Lock()
		v, found := m.tokens[tok]
		m.mu.Unlock()
		if !ok || !found || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(v))
	})
}

// ConfirmDNS signals that the manual dns-01 TXT records are in place.
func (m *Manager) ConfirmDNS() error {
	m.mu.Lock()
	pending := len(m.pendingDNS) > 0
	m.mu.Unlock()
	if !pending {
		return errors.New("acme: no DNS records are pending")
	}
	select {
	case m.dnsConfirm <- struct{}{}:
	default:
	}
	return nil
}

// RenewNow asks Run to renew immediately.
func (m *Manager) RenewNow() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Status returns the current state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Domains: slices.Clone(m.cfg.Domains), Challenge: m.cfg.Challenge, DirectoryURL: m.cfg.DirectoryURL,
		Failures: m.failures, LastError: m.lastErr, PendingDNS: slices.Clone(m.pendingDNS)}
	if m.leaf != nil {
		nb, na := m.leaf.NotBefore, m.leaf.NotAfter
		st.NotBefore, st.NotAfter, st.Issuer = &nb, &na, m.leaf.Issuer.CommonName
	}
	st.UsingFallback = m.leaf == nil || !m.cfg.now().Before(m.leaf.NotAfter)
	if !m.nextRenewal.IsZero() {
		n := m.nextRenewal
		st.NextRenewal = &n
	}
	return st
}

// Check is an obs.CheckFunc: nil when healthy, an error when on the fallback or failing.
func (m *Manager) Check(context.Context) error {
	st := m.Status()
	switch {
	case st.UsingFallback && st.Failures > 0:
		return fmt.Errorf("acme: serving the fallback certificate after %d failed attempts: %s", st.Failures, st.LastError)
	case st.UsingFallback:
		return errors.New("acme: no certificate obtained yet")
	case st.Failures >= m.cfg.FallbackAfter:
		return fmt.Errorf("acme: renewal failing (%d attempts): %s", st.Failures, st.LastError)
	}
	return nil
}

// renewAt returns when the current certificate is due (zero = now).
func (m *Manager) renewAt() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.leaf == nil {
		return time.Time{}
	}
	life := m.leaf.NotAfter.Sub(m.leaf.NotBefore)
	return m.leaf.NotBefore.Add(time.Duration(float64(life) * m.cfg.RenewFraction))
}

func (m *Manager) backoff(failures int) time.Duration {
	d := m.cfg.MinBackoff
	for i := 1; i < failures && d < m.cfg.MaxBackoff; i++ {
		d *= 2
	}
	return min(d, m.cfg.MaxBackoff)
}

func (m *Manager) emit(ev Event) {
	m.log.Info("acme event", "type", ev.Type, "msg", ev.Message)
	if m.cfg.OnEvent != nil {
		m.cfg.OnEvent(ev)
	}
}

// nextWait returns how long to wait before the next attempt.
func (m *Manager) nextWait() time.Duration {
	m.mu.Lock()
	failures := m.failures
	m.mu.Unlock()
	if failures > 0 {
		return m.backoff(failures)
	}
	return max(m.renewAt().Sub(m.cfg.now()), 0)
}

// Run renews the certificate until ctx ends.
func (m *Manager) Run(ctx context.Context) error {
	for {
		wait := m.nextWait()
		m.mu.Lock()
		m.nextRenewal = m.cfg.now().Add(wait)
		m.mu.Unlock()
		if wait > 0 {
			// Re-evaluate at least hourly so a clock step (no RTC) is noticed.
			t := time.NewTimer(min(wait, time.Hour))
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-m.kick:
				t.Stop()
			case <-t.C:
				if wait > time.Hour {
					continue
				}
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if m.cfg.TimeSynced != nil && !m.cfg.TimeSynced() {
			m.log.Info("acme: clock not synchronised; postponing renewal")
			if err := m.cfg.sleep(ctx, m.cfg.MinBackoff); err != nil {
				return err
			}
			continue
		}
		m.attempt(ctx)
	}
}

// attempt runs one obtain and updates failure state and events.
func (m *Manager) attempt(ctx context.Context) {
	err := m.Obtain(ctx)
	m.mu.Lock()
	if err == nil {
		recovered := m.failures > 0 || m.fallback
		m.failures, m.lastErr, m.fallback = 0, "", false
		m.mu.Unlock()
		if recovered {
			m.emit(Event{Type: "acme.recovered", Severity: "info", Message: "ACME certificate obtained after earlier failures"})
		}
		m.emit(Event{Type: "acme.renewed", Severity: "info", Message: "ACME certificate obtained for " + strings.Join(m.cfg.Domains, ", ")})
		return
	}
	if ctx.Err() != nil {
		m.mu.Unlock()
		return
	}
	m.failures++
	m.lastErr = err.Error()
	failures := m.failures
	onFallback := m.leaf == nil || !m.cfg.now().Before(m.leaf.NotAfter)
	expiry := ""
	if m.leaf != nil {
		expiry = m.leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	announce := failures >= m.cfg.FallbackAfter && !m.fallback
	if announce {
		m.fallback = true
	}
	m.mu.Unlock()
	m.log.Warn("acme: obtaining certificate failed", "failures", failures, "err", err)
	m.emit(Event{Type: "acme.renewal_failed", Severity: "warning", Message: err.Error()})
	if announce {
		msg := fmt.Sprintf("ACME renewal failed %d times; ", failures)
		if onFallback {
			msg += "serving the self-signed fallback certificate"
		} else {
			msg += "the current certificate expires " + expiry + ", then the self-signed fallback is used"
		}
		m.emit(Event{Type: "acme.fallback", Severity: "error", Message: msg})
	}
}

// accountKey loads or creates the account key (0600).
func (m *Manager) accountKey() (crypto.Signer, error) {
	if b, err := os.ReadFile(m.accountPath()); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("acme: account.key is not PEM")
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("acme: account.key: %w", err)
		}
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(m.accountPath(), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// Obtain runs one complete ACME order and installs the new certificate.
func (m *Manager) Obtain(ctx context.Context) error {
	key, err := m.accountKey()
	if err != nil {
		return err
	}
	cl := &xacme.Client{Key: key, DirectoryURL: m.cfg.DirectoryURL, HTTPClient: m.cfg.HTTPClient, UserAgent: "csd"}
	acct := &xacme.Account{}
	if m.cfg.Email != "" {
		acct.Contact = []string{"mailto:" + m.cfg.Email}
	}
	if _, err := cl.Register(ctx, acct, xacme.AcceptTOS); err != nil && !errors.Is(err, xacme.ErrAccountAlreadyExists) {
		return fmt.Errorf("acme: register: %w", err)
	}
	order, err := cl.AuthorizeOrder(ctx, xacme.DomainIDs(m.cfg.Domains...))
	if err != nil {
		return fmt.Errorf("acme: new order: %w", err)
	}
	if err := m.authorize(ctx, cl, order.AuthzURLs); err != nil {
		return err
	}
	if order, err = cl.WaitOrder(ctx, order.URI); err != nil {
		return fmt.Errorf("acme: order: %w", err)
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: m.cfg.Domains[0]}, DNSNames: m.cfg.Domains}, certKey)
	if err != nil {
		return err
	}
	chain, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return fmt.Errorf("acme: finalize: %w", err)
	}
	return m.install(chain, certKey)
}

func (m *Manager) install(chain [][]byte, key *ecdsa.PrivateKey) error {
	if len(chain) == 0 {
		return errors.New("acme: empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return fmt.Errorf("acme: issued certificate: %w", err)
	}
	if !m.covers(leaf) {
		return errors.New("acme: issued certificate does not cover the configured domains")
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return errors.New("acme: issued certificate does not match the key")
	}
	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if err := writeAtomic(m.keyPath(), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeAtomic(m.certPath(), certPEM, 0o644); err != nil {
		return err
	}
	m.mu.Lock()
	m.cert, m.leaf = &c, leaf
	m.mu.Unlock()
	return nil
}

func (m *Manager) authorize(ctx context.Context, cl *xacme.Client, urls []string) error {
	if m.cfg.Challenge == ChallengeHTTP01 && m.cfg.HTTPAddr != "" {
		ln, err := m.cfg.listen("tcp", m.cfg.HTTPAddr)
		if err != nil {
			return fmt.Errorf("acme: http-01 listener: %w", err)
		}
		srv := &http.Server{Handler: m.HTTPHandler(), ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
	}
	defer func() {
		m.mu.Lock()
		clear(m.tokens)
		m.pendingDNS = nil
		m.mu.Unlock()
	}()
	type pending struct {
		authz *xacme.Authorization
		chal  *xacme.Challenge
		rec   DNSRecord
	}
	var todo []pending
	for _, u := range urls {
		a, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return fmt.Errorf("acme: authorization: %w", err)
		}
		if a.Status == xacme.StatusValid {
			continue
		}
		var ch *xacme.Challenge
		for _, c := range a.Challenges {
			if c.Type == m.cfg.Challenge {
				ch = c
			}
		}
		if ch == nil {
			return fmt.Errorf("acme: CA offers no %s challenge for %s", m.cfg.Challenge, a.Identifier.Value)
		}
		p := pending{authz: a, chal: ch}
		switch m.cfg.Challenge {
		case ChallengeHTTP01:
			resp, err := cl.HTTP01ChallengeResponse(ch.Token)
			if err != nil {
				return err
			}
			m.mu.Lock()
			m.tokens[ch.Token] = resp
			m.mu.Unlock()
		case ChallengeDNS01:
			v, err := cl.DNS01ChallengeRecord(ch.Token)
			if err != nil {
				return err
			}
			p.rec = DNSRecord{Domain: a.Identifier.Value, Name: "_acme-challenge." + strings.TrimPrefix(a.Identifier.Value, "*."), Value: v}
		}
		todo = append(todo, p)
	}
	if m.cfg.Challenge == ChallengeDNS01 && len(todo) > 0 {
		var recs []DNSRecord
		for _, p := range todo {
			recs = append(recs, p.rec)
		}
		if err := m.presentDNS(ctx, recs); err != nil {
			return err
		}
		if m.cfg.DNSHook != "" {
			defer func() {
				for _, r := range recs {
					hctx, cancel := context.WithTimeout(context.Background(), m.cfg.HookTimeout)
					if err := m.cfg.runHook(hctx, m.cfg.DNSHook, "cleanup", r.Domain, r.Name, r.Value); err != nil {
						m.log.Warn("acme: dns cleanup hook failed", "err", err)
					}
					cancel()
				}
			}()
		}
	}
	for _, p := range todo {
		if _, err := cl.Accept(ctx, p.chal); err != nil {
			return fmt.Errorf("acme: accept %s: %w", p.authz.Identifier.Value, err)
		}
		if _, err := cl.WaitAuthorization(ctx, p.authz.URI); err != nil {
			return fmt.Errorf("acme: validate %s: %w", p.authz.Identifier.Value, err)
		}
	}
	return nil
}

// presentDNS publishes the TXT records via the hook, or waits for the operator in manual mode.
func (m *Manager) presentDNS(ctx context.Context, recs []DNSRecord) error {
	if m.cfg.DNSHook == "" {
		m.mu.Lock()
		m.pendingDNS = recs
		m.mu.Unlock()
		select {
		case <-m.dnsConfirm:
		default:
		}
		m.emit(Event{Type: "acme.dns_pending", Severity: "warning", Message: fmt.Sprintf("create %d TXT record(s) for ACME dns-01, then confirm", len(recs))})
		wctx, cancel := context.WithTimeout(ctx, m.cfg.ManualDNSWait)
		defer cancel()
		select {
		case <-m.dnsConfirm:
			return nil
		case <-wctx.Done():
			return errors.New("acme: manual dns-01 records were not confirmed in time")
		}
	}
	for _, r := range recs {
		hctx, cancel := context.WithTimeout(ctx, m.cfg.HookTimeout)
		err := m.cfg.runHook(hctx, m.cfg.DNSHook, "present", r.Domain, r.Name, r.Value)
		cancel()
		if err != nil {
			return err
		}
	}
	return m.cfg.sleep(ctx, m.cfg.DNSPropagation)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path))
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
