// Package netsvc composes the host agent's network features (§46–55):
// interface configuration with the management guard, network tools,
// dnsmasq DHCP/DNS instances, nftables NAT, hostapd Wi-Fi AP and service AP,
// chrony NTP, the syslog receiver and packet capture. It wires the
// sub-packages to shared OS seams, restores persistent services at start
// (§79) and mounts every HTTP endpoint (see API.md).
//
// All OS mutation goes through sys.Runner, sys.FS and sys.Netlink; tests use
// the fakes in sys/systest.
package netsvc

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/dnsmasq"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/iface"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/nat"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/ntp"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/pcap"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/syslogd"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/tools"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/wifiap"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/wificlient"
)

// Authorizer is the authorization hook used by Register (re-exported from
// httpx so callers need only this package).
type Authorizer = httpx.Authorizer

// Config configures the network services.
type Config struct {
	// StateDir is the csd state root (default /var/lib/csd).
	StateDir string
	// RunDir is the runtime root (default /run/csd); must be tmpfs.
	RunDir string
	// ManagementInterfaces are always treated as management.
	ManagementInterfaces []string
	// ListenAddrs are the public listener IPs of csd-app; the interfaces
	// holding them (and the default-route interface) are management too.
	ListenAddrs []netip.Addr
	// SecretSource optionally supplies Wi-Fi passphrases when restoring
	// persistent APs (e.g. from the vault via the app). Without it a
	// restored AP waits in state "needs_secret".
	SecretSource wifiap.SecretSource
	PCAPLimits   pcap.Limits // zero = pcap.DefaultLimits()
	Log          *slog.Logger
}

// Deps are the OS seams. Nil fields get the real implementations.
type Deps struct {
	Runner  sys.Runner
	FS      sys.FS
	Netlink sys.Netlink
	Clock   sys.Clock
	// DHCP overrides the DHCP client (tests); nil = platform default.
	DHCP iface.DHCPClient
	// SyslogListener overrides the syslog socket seam (tests).
	SyslogListener syslogd.Listener
	// PCAPFiles overrides streaming file access for pcap (tests).
	PCAPFiles pcap.Files
}

// RestoreOrder is the dependency order used by the reconciler.
var RestoreOrder = []string{
	iface.PersistKindVLAN, iface.PersistKindIface,
	nat.Kind, dnsmasq.Kind, wifiap.Kind, wifiap.ServiceAPKind,
	ntp.Kind, syslogd.Kind, pcap.KindCapture, pcap.KindRing,
}

// Service owns every network-service manager.
type Service struct {
	cfg   Config
	deps  Deps
	log   *slog.Logger
	Mgmt  *sys.ManagementSet
	Store *persist.Store

	Iface     *iface.Manager
	Tools     *tools.Toolkit
	DNSMasq   *dnsmasq.Manager
	NAT       *nat.Manager
	WiFi      *wifiap.Manager
	ServiceAP *wifiap.ServiceAPs
	// WiFiClient manages Wi-Fi client (station) profiles via NetworkManager.
	WiFiClient *wificlient.Manager
	NTP        *ntp.Manager
	Syslog     *syslogd.Manager
	PCAP       *pcap.Manager
}

// New builds all managers. It does not change the system; call Start.
func New(cfg Config, d Deps) (*Service, error) {
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/csd"
	}
	if cfg.RunDir == "" {
		cfg.RunDir = "/run/csd"
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if d.Runner == nil {
		d.Runner = sys.ExecRunner{}
	}
	if d.FS == nil {
		d.FS = sys.OSFS{}
	}
	if d.Netlink == nil {
		d.Netlink = sys.NewNetlink()
	}
	if d.Clock == nil {
		d.Clock = sys.RealClock{}
	}
	if d.DHCP == nil {
		d.DHCP = iface.NewDHCPClient()
	}
	if cfg.PCAPLimits == (pcap.Limits{}) {
		cfg.PCAPLimits = pcap.DefaultLimits()
	}
	for _, n := range cfg.ManagementInterfaces {
		if !sys.ValidIfaceName(n) {
			return nil, errors.New("netsvc: invalid management interface name " + n)
		}
	}
	netDir := filepath.Join(cfg.StateDir, "netsvc")
	store, err := persist.Open(d.FS, filepath.Join(netDir, "services.json"), d.Clock)
	if err != nil {
		return nil, err
	}
	s := &Service{cfg: cfg, deps: d, log: cfg.Log, Store: store, Mgmt: sys.NewManagementSet(cfg.ManagementInterfaces...)}
	log := func(c string) *slog.Logger { return cfg.Log.With("component", "netsvc."+c) }

	s.Iface = iface.New(iface.Config{
		Netlink: d.Netlink, FS: d.FS, Runner: d.Runner, Clock: d.Clock, Management: s.Mgmt,
		StateDir: netDir, DHCP: d.DHCP, Store: store, Log: log("iface"), RunDir: cfg.RunDir,
	})
	s.Tools = tools.New(d.Runner, d.Netlink, d.FS)
	s.DNSMasq = dnsmasq.New(dnsmasq.Config{
		Runner: d.Runner, FS: d.FS, Netlink: d.Netlink, Mgmt: s.Mgmt, Clock: d.Clock, Store: store, Log: log("dnsmasq"),
		RunDir: filepath.Join(cfg.RunDir, "dnsmasq"), LeaseDir: filepath.Join(cfg.StateDir, "dnsmasq"),
	})
	s.NAT, err = nat.New(nat.Config{Runner: d.Runner, FS: d.FS, Store: store, Log: log("nat"),
		StatePath: filepath.Join(netDir, "nat-state.json")})
	if err != nil {
		return nil, err
	}
	s.WiFi = wifiap.New(wifiap.Config{
		Runner: d.Runner, FS: d.FS, Mgmt: s.Mgmt, Clock: d.Clock, Store: store, Log: log("wifiap"),
		SecretSource: cfg.SecretSource, RunDir: filepath.Join(cfg.RunDir, "hostapd"),
		ProfilesPath: filepath.Join(netDir, "wifiap-profiles.json"),
	})
	s.ServiceAP = wifiap.NewServiceAPs(wifiap.ServiceAPConfig{
		AP: s.WiFi, DNSMasq: s.DNSMasq, NAT: s.NAT, Netlink: d.Netlink, Store: store,
		SecretSource: cfg.SecretSource, Log: log("serviceap"),
	})
	apf := wificlient.NewWifiAPFallback(s.WiFi, s.ServiceAP)
	s.WiFiClient = wificlient.New(wificlient.Config{
		Runner: d.Runner, FS: d.FS, Clock: d.Clock, Mgmt: s.Mgmt, Log: log("wificlient"), StateDir: netDir,
		IfacePending: func() string {
			if t := s.Iface.Pending(); t != nil {
				return t.ID
			}
			return ""
		},
		APs: apf, Fallback: apf, SecretSource: cfg.SecretSource,
		RefreshManagement: func() { _, _ = s.RefreshManagement() },
	})
	s.NTP = ntp.NewManager(d.FS, d.Runner, d.Netlink, store, log("ntp"))
	s.Syslog = syslogd.NewManager(syslogd.Options{Netlink: d.Netlink, Store: store, Clock: d.Clock,
		Listener: d.SyslogListener, Log: log("syslog")})
	s.PCAP = pcap.New(pcap.Config{Runner: d.Runner, FS: d.FS, Files: d.PCAPFiles, Clock: d.Clock, Store: store,
		Log: log("pcap"), FilesDir: filepath.Join(cfg.StateDir, "files", "pcap"),
		RingDir: filepath.Join(cfg.StateDir, "pcap-ring"), Limits: cfg.PCAPLimits})
	return s, nil
}

// RefreshManagement recomputes the management interface set from the
// configured names, the listener addresses and the default route.
func (s *Service) RefreshManagement() ([]string, error) {
	links, err := s.deps.Netlink.Links()
	if err != nil {
		return nil, err
	}
	routes, err := s.deps.Netlink.Routes()
	if err != nil {
		return nil, err
	}
	names := append(append([]string{}, s.cfg.ManagementInterfaces...), iface.ResolveManagement(links, routes, s.cfg.ListenAddrs)...)
	s.Mgmt.Set(names...)
	return s.Mgmt.Interfaces(), nil
}

// Restorers maps every persisted kind to its restorer.
func (s *Service) Restorers() map[string]persist.Restorer {
	m := map[string]persist.Restorer{}
	for k, r := range s.Iface.Restorers() {
		m[k] = r
	}
	m[nat.Kind] = s.NAT.Restorer()
	m[dnsmasq.Kind] = s.DNSMasq.Restorer()
	m[wifiap.Kind] = s.WiFi.Restorer()
	m[wifiap.ServiceAPKind] = s.ServiceAP.Restorer()
	m[ntp.Kind] = s.NTP.Restorer()
	m[syslogd.Kind] = s.Syslog.Restorer()
	for _, k := range pcap.Kinds {
		m[k] = s.PCAP.Restorer()
	}
	return m
}

// StartReport summarizes Start.
type StartReport struct {
	Management []string `json:"management"`
	Reverted   string   `json:"reverted_transaction,omitempty"`
	// RevertedWiFi is a Wi-Fi client transaction reverted at start.
	RevertedWiFi string         `json:"reverted_wifi_transaction,omitempty"`
	Reconcile    persist.Result `json:"reconcile"`
}

// Start runs the crash-safety and restore sequence: revert any management
// transaction left pending by a crash, compute management interfaces,
// restore persistent services / drop temporary ones, then settle NAT
// (remove stale tables, restore ip_forward). Errors of individual services
// are reported in the result, not returned.
func (s *Service) Start(ctx context.Context) (StartReport, error) {
	var rep StartReport
	// Revert first: the management set must be computed from the restored
	// (known-good) state, not from an unconfirmed change left by a crash.
	tx, err := s.Iface.RecoverPending(ctx)
	if err != nil {
		s.log.Error("reverting pending management transaction failed", "err", err)
	}
	if tx != nil {
		rep.Reverted = tx.ID
	}
	wtx, err := s.WiFiClient.RecoverPending(ctx)
	if err != nil {
		s.log.Error("reverting pending wifi transaction failed", "err", err)
	}
	if wtx != nil {
		rep.RevertedWiFi = wtx.ID
	}
	mg, err := s.RefreshManagement()
	if err != nil {
		s.log.Warn("cannot resolve management interfaces; using configured names only", "err", err)
		mg = s.Mgmt.Interfaces()
	}
	rep.Management = mg
	rec := persist.Reconciler{Store: s.Store, Restorers: s.Restorers(), Order: RestoreOrder, Log: s.log}
	res, err := rec.Reconcile(ctx)
	rep.Reconcile = res
	if err != nil {
		return rep, err
	}
	if err := s.NAT.Settle(ctx); err != nil {
		s.log.Error("nat settle failed", "err", err)
	}
	s.WiFiClient.Start(ctx)
	return rep, nil
}

// Register mounts every endpoint under /agent/v1/network/*,
// /agent/v1/services/* and /agent/v1/pcap/* (see API.md).
func (s *Service) Register(mux *http.ServeMux, az Authorizer) {
	s.Iface.Register(mux, az)
	s.Tools.Register(mux, az)
	s.DNSMasq.Register(mux, az)
	s.NAT.Register(mux, az)
	s.WiFi.Register(mux, az)
	s.ServiceAP.Register(mux, az)
	s.WiFiClient.Register(mux, az)
	s.NTP.Register(mux, az)
	s.Syslog.Register(mux, az)
	s.PCAP.Register(mux, az)
	mux.HandleFunc("GET /agent/v1/services", httpx.Guard(az, "services.read", func(w http.ResponseWriter, _ *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": s.Store.List("")})
	}))
}

// Close stops every managed process and removes runtime state in reverse
// dependency order. The spec store is untouched, so persistent services are
// restored at the next Start and temporary ones discarded.
func (s *Service) Close(ctx context.Context) {
	s.PCAP.Close()
	s.Syslog.Close()
	s.WiFiClient.Close(ctx)
	s.ServiceAP.Close(ctx)
	s.WiFi.Close()
	s.DNSMasq.Close()
	if err := s.NAT.Close(ctx); err != nil {
		s.log.Error("nat close failed", "err", err)
	}
	s.Iface.Close()
}
