// Package ntp manages the host's chrony configuration on behalf of the
// host agent (§53): upstream servers, optional NTP serving on explicitly
// selected service interfaces, sync state and (on explicit request only) the
// system timezone. Time is always stored in UTC; the timezone only affects
// display on the host.
//
// Layout (Debian 13 chrony.conf ships `confdir /etc/chrony/conf.d` and
// `sourcedir /etc/chrony/sources.d`):
//
//   - upstream servers -> /etc/chrony/sources.d/csd.sources, applied with
//     `chronyc reload sources` (no daemon restart).
//   - serving -> /etc/chrony/conf.d/csd.conf with one `allow <subnet>` per
//     subnet of each selected interface (and `binddevice` when exactly one
//     interface is selected). `allow` is only read at daemon start, so a
//     change of this file triggers `systemctl restart chrony`; an unchanged
//     file never restarts chrony.
package ntp

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Default paths and limits.
const (
	SourcesPath = "/etc/chrony/sources.d/csd.sources"
	ConfPath    = "/etc/chrony/conf.d/csd.conf"
	ZoneinfoDir = "/usr/share/zoneinfo"
	Kind        = "ntp"
	specID      = "chrony"
	MaxServers  = 16
	MaxServe    = 16
)

// Server is one upstream time source.
type Server struct {
	Host   string `json:"host"`             // IP address or DNS name
	Pool   bool   `json:"pool,omitempty"`   // "pool" instead of "server"
	IBurst bool   `json:"iburst,omitempty"` // fast initial sync
	Prefer bool   `json:"prefer,omitempty"`
}

// Config is the agent-managed part of the chrony configuration.
type Config struct {
	Servers []Server `json:"servers"`
	// ServeInterfaces lists interfaces whose subnets may query this host.
	// Empty = do not serve NTP.
	ServeInterfaces []string `json:"serve_interfaces,omitempty"`
	Persistent      bool     `json:"persistent"`
}

var hostLabelRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ValidHost reports whether h is an IP address or an RFC 1123 host name.
func ValidHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !hostLabelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// Validate checks a Config.
func (c Config) Validate() error {
	if len(c.Servers) > MaxServers {
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("at most %d servers", MaxServers))
	}
	if len(c.ServeInterfaces) > MaxServe {
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("at most %d serve interfaces", MaxServe))
	}
	for _, s := range c.Servers {
		if !ValidHost(s.Host) {
			return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid server %q", s.Host))
		}
	}
	for _, i := range c.ServeInterfaces {
		if !sys.ValidIfaceName(i) {
			return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid interface %q", i))
		}
	}
	return nil
}

// RenderSources renders the sources.d file.
func RenderSources(servers []Server) []byte {
	var b bytes.Buffer
	b.WriteString("# Managed by csd-agent. Do not edit.\n")
	for _, s := range servers {
		kw := "server"
		if s.Pool {
			kw = "pool"
		}
		b.WriteString(kw + " " + s.Host)
		if s.IBurst {
			b.WriteString(" iburst")
		}
		if s.Prefer {
			b.WriteString(" prefer")
		}
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// RenderServe renders the conf.d drop-in for serving. subnets must be
// masked prefixes; ifaces are the selected interfaces.
func RenderServe(ifaces []string, subnets []netip.Prefix) []byte {
	var b bytes.Buffer
	b.WriteString("# Managed by csd-agent. Do not edit.\n")
	b.WriteString("# NTP serving on: " + strings.Join(ifaces, ", ") + "\n")
	if len(ifaces) == 1 {
		b.WriteString("binddevice " + ifaces[0] + "\n")
	}
	for _, p := range subnets {
		b.WriteString("allow " + p.String() + "\n")
	}
	return b.Bytes()
}

// Manager applies NTP configuration through injected seams.
type Manager struct {
	FS      sys.FS
	Runner  sys.Runner
	Netlink sys.Netlink
	Store   *persist.Store // optional
	Log     *slog.Logger

	mu  sync.Mutex
	cfg Config
}

// NewManager returns a Manager.
func NewManager(fs sys.FS, r sys.Runner, nl sys.Netlink, store *persist.Store, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{FS: fs, Runner: r, Netlink: nl, Store: store, Log: log}
}

// Config returns the last applied config.
func (m *Manager) Config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cfg
	c.Servers = slices.Clone(c.Servers)
	c.ServeInterfaces = slices.Clone(c.ServeInterfaces)
	return c
}

// subnets collects the masked subnets of ifaces, sorted and de-duplicated.
func (m *Manager) subnets(ifaces []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, name := range ifaces {
		l, err := m.Netlink.LinkByName(name)
		if err != nil {
			return nil, contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("interface %q: %v", name, err))
		}
		n := 0
		for _, a := range l.Addrs {
			if a.Addr().IsLinkLocalUnicast() || a.Addr().IsLoopback() {
				continue
			}
			out = append(out, a.Masked())
			n++
		}
		if n == 0 {
			return nil, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("interface %q has no usable address to serve NTP on", name))
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out), nil
}

// writeIfChanged writes data (or removes the file when data is nil) and
// reports whether anything changed.
func (m *Manager) writeIfChanged(path string, data []byte) (bool, error) {
	old, err := m.FS.ReadFile(path)
	exists := err == nil
	if err != nil && !sys.IsNotExist(err) {
		return false, err
	}
	if data == nil {
		if !exists {
			return false, nil
		}
		return true, m.FS.Remove(path)
	}
	if exists && bytes.Equal(old, data) {
		return false, nil
	}
	return true, m.FS.WriteFile(path, data, 0o644)
}

// Apply writes the chrony drop-ins and reloads/restarts chrony as needed.
func (m *Manager) Apply(ctx context.Context, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	var serve []byte
	if len(cfg.ServeInterfaces) > 0 {
		subs, err := m.subnets(cfg.ServeInterfaces)
		if err != nil {
			return err
		}
		serve = RenderServe(cfg.ServeInterfaces, subs)
	}
	var sources []byte
	if len(cfg.Servers) > 0 {
		sources = RenderSources(cfg.Servers)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	srcChanged, err := m.writeIfChanged(SourcesPath, sources)
	if err != nil {
		return fmt.Errorf("write %s: %w", SourcesPath, err)
	}
	confChanged, err := m.writeIfChanged(ConfPath, serve)
	if err != nil {
		return fmt.Errorf("write %s: %w", ConfPath, err)
	}
	switch {
	case confChanged:
		// allow/binddevice are only read at start; restart also rereads sources.
		if _, err := m.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"restart", "chrony"}}); err != nil {
			return contracts.Errf(contracts.ErrUnavailable, "restart chrony: "+err.Error())
		}
	case srcChanged:
		if _, err := m.Runner.Run(ctx, sys.Cmd{Name: "chronyc", Args: []string{"reload", "sources"}}); err != nil {
			return contracts.Errf(contracts.ErrUnavailable, "chronyc reload sources: "+err.Error())
		}
	}
	m.cfg = cfg
	if m.Store != nil {
		if cfg.Persistent || len(cfg.Servers) > 0 || len(cfg.ServeInterfaces) > 0 {
			if err := m.Store.Put(Kind, specID, cfg.Persistent, cfg); err != nil {
				return err
			}
		} else if err := m.Store.Delete(Kind, specID); err != nil {
			return err
		}
	}
	m.Log.Info("ntp config applied", "servers", len(cfg.Servers), "serve", cfg.ServeInterfaces, "restarted", confChanged, "reloaded", srcChanged && !confChanged)
	return nil
}

// Status is the combined NTP status.
type Status struct {
	Config   Config    `json:"config"`
	Tracking *Tracking `json:"tracking,omitempty"`
	Sources  []Source  `json:"sources"`
	Timezone string    `json:"timezone,omitempty"`
	Errors   []string  `json:"errors,omitempty"`
}

// Status queries chronyc and timedatectl. Partial failures are reported in
// Status.Errors rather than failing the whole call.
func (m *Manager) Status(ctx context.Context) Status {
	st := Status{Config: m.Config(), Sources: []Source{}}
	if res, err := m.Runner.Run(ctx, sys.Cmd{Name: "chronyc", Args: []string{"-c", "tracking"}}); err != nil {
		st.Errors = append(st.Errors, "tracking: "+err.Error())
	} else if t, err := ParseTracking(res.Stdout); err != nil {
		st.Errors = append(st.Errors, "tracking: "+err.Error())
	} else {
		st.Tracking = &t
	}
	if res, err := m.Runner.Run(ctx, sys.Cmd{Name: "chronyc", Args: []string{"-c", "sources"}}); err != nil {
		st.Errors = append(st.Errors, "sources: "+err.Error())
	} else if s, err := ParseSources(res.Stdout); err != nil {
		st.Errors = append(st.Errors, "sources: "+err.Error())
	} else {
		st.Sources = s
	}
	if res, err := m.Runner.Run(ctx, sys.Cmd{Name: "timedatectl", Args: []string{"show", "-p", "Timezone", "--value"}}); err == nil {
		st.Timezone = strings.TrimSpace(string(res.Stdout))
	}
	return st
}

var tzRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]{0,31}(/[A-Za-z0-9][A-Za-z0-9_+-]{0,31}){0,2}$`)

// ValidTimezone checks the IANA name syntactically and that it exists in
// the zoneinfo database (as a file, not a directory).
func ValidTimezone(fs sys.FS, tz string) error {
	if !tzRE.MatchString(tz) {
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid timezone %q", tz))
	}
	fi, err := fs.Stat(ZoneinfoDir + "/" + tz)
	if err != nil || fi.IsDir {
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("unknown timezone %q", tz))
	}
	return nil
}

// SetTimezone sets the host timezone (display only; storage stays UTC).
func (m *Manager) SetTimezone(ctx context.Context, tz string) error {
	if err := ValidTimezone(m.FS, tz); err != nil {
		return err
	}
	if _, err := m.Runner.Run(ctx, sys.Cmd{Name: "timedatectl", Args: []string{"set-timezone", tz}}); err != nil {
		return contracts.Errf(contracts.ErrUnavailable, "timedatectl: "+err.Error())
	}
	return nil
}

// Restorer returns the persist.Restorer for the NTP spec.
func (m *Manager) Restorer() persist.Restorer {
	return persist.RestorerFuncs{
		RestoreFn: func(ctx context.Context, sp persist.Spec) error {
			var c Config
			if err := jsonUnmarshal(sp.Config, &c); err != nil {
				return err
			}
			return m.Apply(ctx, c)
		},
		CleanupFn: func(ctx context.Context, _ persist.Spec) error {
			// A temporary NTP config must not survive a restart: drop our drop-ins.
			srcChanged, err := m.writeIfChanged(SourcesPath, nil)
			if err != nil {
				return err
			}
			confChanged, err := m.writeIfChanged(ConfPath, nil)
			if err != nil {
				return err
			}
			if confChanged {
				_, err = m.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"restart", "chrony"}})
			} else if srcChanged {
				_, err = m.Runner.Run(ctx, sys.Cmd{Name: "chronyc", Args: []string{"reload", "sources"}})
			}
			return err
		},
	}
}
