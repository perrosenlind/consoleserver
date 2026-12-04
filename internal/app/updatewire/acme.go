package updatewire

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/acme"
	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/app/settingsapi"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ChallengePrefix is the http-01 challenge path.
const ChallengePrefix = "/.well-known/acme-challenge/"

// settingsTimeout bounds the startup read of the ACME settings.
const settingsTimeout = 10 * time.Second

// SettingsGetter reads one JSON setting (*db.SettingsRepo: d.Settings()). A missing key returns an
// error with contracts.ErrNotFound (db.IsNotFound).
type SettingsGetter interface {
	Get(ctx context.Context, key string, out any) error
}

// ACMEDeps are the inputs of NewACME.
type ACMEDeps struct {
	StateDir string         // csd state dir; ACME state lives in <StateDir>/acme (0700)
	Settings SettingsGetter // stored "app.acme" settings (settingsapi.ACME)

	// Fallback is served until a certificate is obtained (normally the listeners' self-signed
	// provider). nil = a dedicated self-signed certificate in <StateDir>/acme/fallback for
	// FallbackHosts (never <StateDir>/app/tls: two SelfSigned instances with different hosts
	// would keep regenerating each other's certificate).
	Fallback      server.TLSProvider
	FallbackHosts []string

	// HTTPAddr opens a temporary http-01 listener during validation (e.g. "192.0.2.10:80"). Leave
	// empty when a plain port-80 listener exists and ChallengeMiddleware wraps its handler.
	HTTPAddr string
	// DNSHook is the absolute path of the dns-01 hook; empty = manual dns-01 (records in Status,
	// operator confirms with Manager.ConfirmDNS).
	DNSHook string

	HTTPClient *http.Client     // to the CA (default 60 s timeout)
	TimeSynced func() bool      // nil = assume the clock is synchronised
	OnEvent    func(acme.Event) // health/notification hook
	Logger     *slog.Logger
}

// NewACME builds the ACME manager from the stored settings. When ACME is not configured or
// disabled it returns a nil manager and a factory that always returns nil, without error. The
// factory returns the provider to put into server.Config.Providers[address] for listeners with
// tls=acme (one certificate for all of them). The caller runs m.Run(ctx) in the background.
//
// The settings carry no accept_tos flag: enabling ACME in the settings is taken as the operator's
// acceptance of the CA's terms of service.
func NewACME(d ACMEDeps) (*acme.Manager, func(address string) server.TLSProvider, error) {
	none := func(string) server.TLSProvider { return nil }
	if d.Settings == nil {
		return nil, none, nil
	}
	if d.StateDir == "" {
		return nil, none, errors.New("updatewire: StateDir required")
	}
	var s settingsapi.ACME
	ctx, cancel := context.WithTimeout(context.Background(), settingsTimeout)
	defer cancel()
	if err := d.Settings.Get(ctx, settingsapi.KeyACME, &s); err != nil {
		if isNotFound(err) {
			return nil, none, nil
		}
		return nil, none, fmt.Errorf("acme settings: %w", err)
	}
	if !s.Enabled {
		return nil, none, nil
	}
	cfg, err := ACMEConfig(s, d)
	if err != nil {
		return nil, none, err
	}
	if cfg.Fallback == nil {
		ss := &server.SelfSigned{Dir: filepath.Join(cfg.StateDir, "fallback"), Hosts: d.FallbackHosts}
		if len(ss.Hosts) == 0 {
			ss.Hosts = cfg.Domains
		}
		if _, err := ss.Load(); err != nil {
			return nil, none, fmt.Errorf("acme fallback certificate: %w", err)
		}
		cfg.Fallback = ss
	}
	m, err := acme.New(cfg)
	if err != nil {
		return nil, none, err
	}
	return m, func(string) server.TLSProvider { return m }, nil
}

// caHTTPClient returns an HTTP client to the ACME server that trusts the
// system roots plus the PEM certificates in caPEM (a private ACME CA).
func caHTTPClient(caPEM string) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, &contracts.Error{Code: contracts.ErrInvalid, Message: "acme: ca_pem contains no certificates"}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	return &http.Client{Timeout: 60 * time.Second, Transport: tr}, nil
}

// ACMEConfig maps the stored settings onto acme.Config (Fallback may still be nil).
func ACMEConfig(s settingsapi.ACME, d ACMEDeps) (acme.Config, error) {
	cfg := acme.Config{DirectoryURL: s.DirectoryURL, Email: s.Email, AcceptTOS: s.Enabled,
		HTTPAddr: d.HTTPAddr, StateDir: filepath.Join(d.StateDir, "acme"), HTTPClient: d.HTTPClient,
		TimeSynced: d.TimeSynced, OnEvent: d.OnEvent, Logger: d.Logger}
	if d.Fallback != nil {
		cfg.Fallback = d.Fallback
	}
	if s.CAPEM != "" && cfg.HTTPClient == nil {
		c, err := caHTTPClient(s.CAPEM)
		if err != nil {
			return acme.Config{}, err
		}
		cfg.HTTPClient = c
	}
	for _, dom := range s.Domains {
		cfg.Domains = append(cfg.Domains, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), ".")))
	}
	switch s.Challenge {
	case "", settingsapi.ChallengeHTTP01:
		cfg.Challenge = acme.ChallengeHTTP01
	case settingsapi.ChallengeDNS01Hook:
		cfg.Challenge = acme.ChallengeDNS01
		cfg.DNSHook = d.DNSHook
	default:
		return acme.Config{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "acme: unknown challenge " + s.Challenge}
	}
	// Validate without a fallback requirement (that is filled in by NewACME).
	probe := cfg
	if probe.Fallback == nil {
		probe.Fallback = nopProvider{}
	}
	if err := probe.Validate(); err != nil {
		return acme.Config{}, err
	}
	return cfg, nil
}

type nopProvider struct{}

func (nopProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return nil, errors.New("no certificate")
}

// ChallengeMiddleware answers GET /.well-known/acme-challenge/* from m and passes everything else
// to next. m nil returns next unchanged. Wrap the outermost handler (app.Handler) of the listener
// the CA reaches on port 80, so the request never meets the API's authz chain.
func ChallengeMiddleware(m *acme.Manager, next http.Handler) http.Handler {
	if m == nil {
		return next
	}
	ch := m.HTTPHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, ChallengePrefix) {
			ch.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
