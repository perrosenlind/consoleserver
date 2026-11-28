// Package vendorapi is the csd-app REST/MCP surface of the vendor profile
// service (§22–§25): profile listing, highlight rules, offline CLI library
// search, autocomplete and on-demand fingerprinting, plus adapters that feed
// vendor data to configmgmt (procedures) and the risk service (rules).
package vendorapi

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Defaults.
const (
	DefaultMinConfidence = 0.5
	DefaultProbeWait     = 2 * time.Second
	DefaultMaxOutput     = 64 << 10
	maxProbeWait         = 30 * time.Second
	maxLine              = 4096
	maxSearchLimit       = 100
)

// DeviceStore reads devices and persists fingerprinted inventory (the
// integrator adapts the device repository).
type DeviceStore interface {
	GetDevice(ctx context.Context, id string) (contracts.Device, error)
	// SaveInventory stores inv and, when profileID is non-empty, the device's
	// vendor profile (unless locked by the user).
	SaveInventory(ctx context.Context, id string, inv contracts.DeviceInventory, profileID string) error
}

// OutputReader returns the most recent equipment output of a session (at most
// maxBytes, oldest bytes dropped).
type OutputReader interface {
	RecentOutput(ctx context.Context, sessionID string, maxBytes int) ([]byte, error)
}

// Deps configures a Service.
type Deps struct {
	Vendors *vendor.Store // required
	Devices DeviceStore   // required for fingerprinting and device_id lookups
	Output  OutputReader  // optional: recent session output for fingerprinting
	// Broker is used to send fingerprint probes (optional; nil = no probes).
	Broker contracts.Broker
	// DeviceSession finds the session of a device when none is given
	// (optional).
	DeviceSession func(ctx context.Context, deviceID string) (string, error)
	// SessionDevice maps a session to its device (optional; used by
	// autocomplete/fingerprint given only a session_id).
	SessionDevice func(ctx context.Context, sessionID string) (string, error)
	Authz         authz.Authorizer
	MinConfidence float64       // default DefaultMinConfidence
	ProbeWait     time.Duration // RX collection after probes; default 2s
	MaxOutput     int           // bytes of output fingerprinted; default 64 KiB
	// ProfileAliases also mounts /api/v1/vendor-profiles[/{id}].
	ProfileAliases bool
	Logger         *slog.Logger
}

// Service serves vendor data.
type Service struct {
	d   Deps
	log *slog.Logger
}

// New returns a service.
func New(d Deps) (*Service, error) {
	if d.Vendors == nil {
		return nil, fmt.Errorf("vendorapi: Vendors required")
	}
	if d.MinConfidence <= 0 {
		d.MinConfidence = DefaultMinConfidence
	}
	if d.ProbeWait <= 0 {
		d.ProbeWait = DefaultProbeWait
	}
	d.ProbeWait = min(d.ProbeWait, maxProbeWait)
	if d.MaxOutput <= 0 {
		d.MaxOutput = DefaultMaxOutput
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	return &Service{d: d, log: d.Logger}, nil
}

func (s *Service) reg() *vendor.Registry { return s.d.Vendors.Registry() }

// ResolveVendor maps a vendor id or alias (case-insensitive) to a profile id.
func ResolveVendor(r *vendor.Registry, v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return "", false
	}
	if _, ok := r.Get(v); ok {
		return v, true
	}
	for _, pi := range r.Profiles() {
		p, _ := r.Get(pi.ID)
		if strings.EqualFold(p.Name, v) {
			return p.ID, true
		}
		for _, a := range p.Aliases {
			if strings.EqualFold(a, v) {
				return p.ID, true
			}
		}
	}
	return "", false
}

func notFound(what, id string) error {
	return contracts.Errf(contracts.ErrNotFound, what+" "+id+" not found")
}

func invalid(field, msg string) error {
	e := contracts.Errf(contracts.ErrInvalid, field+": "+msg)
	e.Details = map[string]any{"field": field}
	return e
}

// Profile returns a full profile by id or alias.
func (s *Service) Profile(id string) (*vendor.Profile, error) {
	vid, ok := ResolveVendor(s.reg(), id)
	if !ok {
		return nil, notFound("vendor profile", id)
	}
	p, _ := s.reg().Get(vid)
	return p, nil
}

// deviceTarget returns vendor/platform from a device's inventory.
func (s *Service) deviceTarget(ctx context.Context, deviceID string) (vendorID, platform string, err error) {
	if s.d.Devices == nil {
		return "", "", contracts.Errf(contracts.ErrUnavailable, "device store not configured")
	}
	dv, err := s.d.Devices.GetDevice(ctx, deviceID)
	if err != nil {
		return "", "", err
	}
	return dv.Inventory.Vendor.Value, dv.Inventory.Platform.Value, nil
}

// sessionDevice maps a session to its device.
func (s *Service) sessionDevice(ctx context.Context, sessionID string) (string, error) {
	if s.d.SessionDevice == nil {
		return "", contracts.Errf(contracts.ErrUnavailable, "session to device mapping not configured")
	}
	id, err := s.d.SessionDevice(ctx, sessionID)
	if err == nil && id == "" {
		err = contracts.Errf(contracts.ErrNotFound, "session "+sessionID+" has no device")
	}
	return id, err
}

// target resolves vendor/platform for search/complete.
func (s *Service) target(ctx context.Context, vendorID, platform, deviceID, sessionID string) (string, string, error) {
	if vendorID == "" && deviceID == "" && sessionID != "" {
		id, err := s.sessionDevice(ctx, sessionID)
		if err != nil {
			return "", "", err
		}
		deviceID = id
	}
	if vendorID == "" && deviceID != "" {
		v, p, err := s.deviceTarget(ctx, deviceID)
		if err != nil {
			return "", "", err
		}
		vendorID = v
		if platform == "" {
			platform = p
		}
	}
	if vendorID != "" {
		vid, ok := ResolveVendor(s.reg(), vendorID)
		if !ok {
			return "", "", invalid("vendor", "unknown vendor "+vendorID)
		}
		vendorID = vid
	}
	return vendorID, platform, nil
}

// SearchRequest is GET /cli/search.
type SearchRequest struct {
	Query, Vendor, Platform, DeviceID string
	Limit                             int
}

// Search runs the offline CLI library search.
func (s *Service) Search(ctx context.Context, q SearchRequest) ([]vendor.SearchResult, error) {
	if strings.TrimSpace(q.Query) == "" {
		return nil, invalid("q", "required")
	}
	if len(q.Query) > 1024 {
		return nil, invalid("q", "too long")
	}
	v, p, err := s.target(ctx, q.Vendor, q.Platform, q.DeviceID, "")
	if err != nil {
		return nil, err
	}
	if q.Limit <= 0 {
		q.Limit = 20
	}
	out := s.reg().SearchCLI(q.Query, v, p, min(q.Limit, maxSearchLimit))
	if out == nil {
		out = []vendor.SearchResult{}
	}
	return out, nil
}

// CompleteRequest is POST /cli/complete (alias /autocomplete). One of
// vendor, device_id or session_id selects the library.
type CompleteRequest struct {
	Vendor    string `json:"vendor,omitempty"`
	Platform  string `json:"platform,omitempty"`
	DeviceID  string `json:"device_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Line      string `json:"line"`
	Cursor    *int   `json:"cursor,omitempty"` // byte offset; default end of line
}

// Complete returns suggestions for the token before the cursor.
func (s *Service) Complete(ctx context.Context, req CompleteRequest) ([]vendor.Suggestion, error) {
	if len(req.Line) > maxLine {
		return nil, invalid("line", "too long")
	}
	line := req.Line
	if req.Cursor != nil {
		c := *req.Cursor
		if c < 0 || c > len(line) {
			return nil, invalid("cursor", "out of range")
		}
		line = line[:c]
	}
	v, p, err := s.target(ctx, req.Vendor, req.Platform, req.DeviceID, req.SessionID)
	if err != nil {
		return nil, err
	}
	if v == "" {
		return nil, invalid("vendor", "one of vendor, device_id or session_id with a known vendor is required")
	}
	out := s.reg().Complete(v, p, line)
	if out == nil {
		out = []vendor.Suggestion{}
	}
	return out, nil
}
