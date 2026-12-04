package settingsapi

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
)

// ACME challenge types.
const (
	ChallengeHTTP01     = "http-01"
	ChallengeDNS01Hook  = "dns-01-hook"
	MaxACMEDomains      = 50
	maxACMEURLLen       = 2048
	MinScrollback       = 100
	MaxScrollback       = 200000 // matches the web UI bound
	DefaultScrollback   = 10000
	maxTimezoneNameSize = 64
)

// ACME is the persisted ACME configuration (behaviour wired elsewhere).
type ACME struct {
	DirectoryURL string   `json:"directory_url"`
	Email        string   `json:"email"`
	Domains      []string `json:"domains"`
	Challenge    string   `json:"challenge"`
	Enabled      bool     `json:"enabled"`
	// CAPEM optionally holds PEM root certificate(s) to trust for the ACME
	// server's own HTTPS endpoint, in addition to the system roots: needed
	// for a private ACME CA such as step-ca. It is public data.
	CAPEM string `json:"ca_pem,omitempty"`
}

// MaxACMECAPEMSize bounds ACME.CAPEM.
const MaxACMECAPEMSize = 64 << 10

// Validate checks an ACME configuration. When enabled, directory_url
// (https) and at least one domain are required.
func (a ACME) Validate() error {
	if a.DirectoryURL != "" || a.Enabled {
		u, err := url.Parse(a.DirectoryURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || len(a.DirectoryURL) > maxACMEURLLen {
			return restx.InvalidField("directory_url", "must be an https URL")
		}
	}
	if a.CAPEM != "" {
		if len(a.CAPEM) > MaxACMECAPEMSize {
			return restx.InvalidField("ca_pem", fmt.Sprintf("at most %d bytes", MaxACMECAPEMSize))
		}
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(a.CAPEM)) {
			return restx.InvalidField("ca_pem", "must contain PEM certificates")
		}
	}
	if a.Email != "" {
		if m, err := mail.ParseAddress(a.Email); err != nil || m.Address != a.Email {
			return restx.InvalidField("email", "must be a plain e-mail address")
		}
	}
	switch a.Challenge {
	case ChallengeHTTP01, ChallengeDNS01Hook:
	default:
		return restx.InvalidField("challenge", "must be http-01 or dns-01-hook")
	}
	if len(a.Domains) > MaxACMEDomains {
		return restx.InvalidField("domains", fmt.Sprintf("at most %d", MaxACMEDomains))
	}
	if a.Enabled && len(a.Domains) == 0 {
		return restx.InvalidField("domains", "at least one domain is required when enabled")
	}
	seen := map[string]bool{}
	for i, d := range a.Domains {
		f := fmt.Sprintf("domains[%d]", i)
		name := d
		if rest, ok := strings.CutPrefix(d, "*."); ok {
			if a.Challenge != ChallengeDNS01Hook {
				return restx.InvalidField(f, "wildcard domains need dns-01-hook")
			}
			name = rest
		}
		if !validHost(name) || !strings.Contains(name, ".") || isIPLiteral(name) {
			return restx.InvalidField(f, "must be a DNS name")
		}
		k := strings.ToLower(d)
		if seen[k] {
			return restx.InvalidField(f, "duplicate domain")
		}
		seen[k] = true
	}
	return nil
}

func (h *Handler) getACME(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "acme.read", "acme") {
		return
	}
	a := ACME{Challenge: ChallengeHTTP01}
	if _, err := h.getSetting(r.Context(), KeyACME, &a); err != nil {
		restx.WriteError(w, err)
		return
	}
	if a.Domains == nil {
		a.Domains = []string{}
	}
	restx.WriteJSON(w, http.StatusOK, a)
}

func (h *Handler) putACME(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "acme.update", "acme") {
		return
	}
	var a ACME
	if !restx.Decode(w, r, &a, false) {
		return
	}
	if a.Domains == nil {
		a.Domains = []string{}
	}
	if err := a.Validate(); err != nil {
		restx.WriteError(w, err)
		return
	}
	if err := h.d.DB.Settings().Set(r.Context(), KeyACME, a); err != nil {
		restx.WriteError(w, err)
		return
	}
	h.log.Info("acme settings updated", "enabled", a.Enabled, "domains", len(a.Domains))
	restx.WriteJSON(w, http.StatusOK, a)
}

// General holds the general display settings.
type General struct {
	Timezone          string `json:"timezone"`
	DisplayMS         bool   `json:"display_ms"`
	ScrollbackDefault int    `json:"scrollback_default"`
	// CriticalConfirmation is how an interactive user confirms a held
	// critical risk rule: risk.ConfirmClick, ConfirmPhraseRun (default) or
	// ConfirmPhraseDevice. Enforced by riskapi (approve) and shown by the UI.
	CriticalConfirmation string `json:"critical_confirmation"`
}

// Validate checks a General value.
func (g General) Validate() error {
	if g.Timezone == "" || len(g.Timezone) > maxTimezoneNameSize {
		return restx.InvalidField("timezone", "must be an IANA timezone name")
	}
	if _, err := time.LoadLocation(g.Timezone); err != nil || strings.EqualFold(g.Timezone, "local") {
		return restx.InvalidField("timezone", "unknown IANA timezone")
	}
	if g.ScrollbackDefault < MinScrollback || g.ScrollbackDefault > MaxScrollback {
		return restx.InvalidField("scrollback_default", fmt.Sprintf("must be %d..%d", MinScrollback, MaxScrollback))
	}
	if g.CriticalConfirmation != "" && !risk.ValidConfirmMode(g.CriticalConfirmation) {
		return restx.InvalidField("critical_confirmation", "must be click, phrase_run or phrase_device")
	}
	return nil
}

// General returns the persisted general settings or the defaults.
func (h *Handler) General(ctx context.Context) (General, error) {
	g := General{Timezone: h.d.DefaultTimezone, ScrollbackDefault: DefaultScrollback, CriticalConfirmation: risk.ConfirmPhraseRun}
	_, err := h.getSetting(ctx, KeyGeneral, &g)
	g.CriticalConfirmation = risk.NormalizeConfirmMode(g.CriticalConfirmation)
	return g, err
}

func (h *Handler) getGeneral(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "settings.read", "settings") {
		return
	}
	g, err := h.General(r.Context())
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, g)
}

func (h *Handler) putGeneral(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "settings.update", "settings") {
		return
	}
	var g General
	if !restx.Decode(w, r, &g, false) {
		return
	}
	if err := g.Validate(); err != nil {
		restx.WriteError(w, err)
		return
	}
	g.CriticalConfirmation = risk.NormalizeConfirmMode(g.CriticalConfirmation)
	if err := h.d.DB.Settings().Set(r.Context(), KeyGeneral, g); err != nil {
		restx.WriteError(w, err)
		return
	}
	h.log.Info("general settings updated", "timezone", g.Timezone)
	restx.WriteJSON(w, http.StatusOK, g)
}
