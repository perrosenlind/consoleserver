// Package agentd assembles the privileged host agent (csd-agent): it reads
// /etc/csd/csd.yaml (internal/config) with command-line overrides, wires the
// serial/USB/PTY/health/event services, network services (netsvc), the
// internal PKI (CA hosting, certificate rotation, renew/CRL endpoints) and
// mTLS authorization, and integrates with systemd (sd_notify, watchdog).
//
// cmd/csd-agent is a thin wrapper around Main.
package agentd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/ptyhost"
	"github.com/perrosenlind/consoleserver/internal/config"
)

// Ext holds agent configuration keys beyond config.Agent, read from the
// same "agent:" section of csd.yaml.
type Ext struct {
	AllowRootShell       *bool           `yaml:"allow_root_shell"`
	SysfsRoot            string          `yaml:"sysfs_root"`
	DevRoot              string          `yaml:"dev_root"`
	ProcRoot             string          `yaml:"proc_root"`
	RunDir               string          `yaml:"run_dir"`
	IncludePlatform      []string        `yaml:"include_platform"`
	StoragePaths         []string        `yaml:"storage_paths"`
	Rescan               config.Duration `yaml:"rescan"`
	HealthInterval       config.Duration `yaml:"health_interval"`
	MaxStreams           int             `yaml:"max_streams"`
	NetworkServices      *bool           `yaml:"network_services"`
	ManagementInterfaces []string        `yaml:"management_interfaces"`
	// TLS is a manual certificate override (compatibility); normally the
	// agent uses <state>/pki/agent and the CA in <state>/pki/ca.
	TLS struct {
		Cert     string `yaml:"cert"`
		Key      string `yaml:"key"`
		ClientCA string `yaml:"client_ca"`
	} `yaml:"tls"`
}

// Settings is the resolved agent configuration (config file, environment,
// then explicitly set flags).
type Settings struct {
	Config *config.Config

	StateDir, RunDir, Listen      string
	RingSize                      int
	ShellUser                     string
	AllowRootShell                bool
	SysfsRoot, DevRoot, ProcRoot  string
	IncludePlatform, StoragePaths []string
	Rescan, HealthEvery           time.Duration
	MaxStreams                    int
	LogLevel                      string
	InsecureDev                   bool
	TLSCert, TLSKey, ClientCA     string
	NetworkServices               bool
	ManagementInterfaces          []string
	ListenAddrs                   []netip.Addr // csd-app public listener IPs (management detection)

	ShowVersion, Healthcheck bool
}

// Parse parses args and loads the configuration. Flags override the
// configuration only when explicitly set.
func Parse(args []string, stderr io.Writer) (*Settings, error) {
	fs := flag.NewFlagSet("csd-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := config.AddFlag(fs)
	var (
		listen, ringSize, sysfs, dev, proc, shellUser, includePlatform, storage, logLevel string
		tlsCert, tlsKey, clientCA, stateDir                                               string
		insecure, rootShell, noNet, showVersion, healthcheck                              bool
		rescan, healthEvery                                                               time.Duration
		maxStreams                                                                        int
	)
	fs.StringVar(&listen, "listen", "", "listen address (internal mTLS API; default agent.listen)")
	fs.StringVar(&ringSize, "ring-size", "", "per-port ring size (e.g. 1MiB; default agent.ring_size)")
	fs.StringVar(&stateDir, "state-dir", "", "state directory (default state_dir / $CSD_STATE_DIR)")
	fs.StringVar(&sysfs, "sysfs-root", "", "sysfs root (tests/containers)")
	fs.StringVar(&dev, "dev-root", "", "device node root")
	fs.StringVar(&proc, "proc-root", "", "procfs root")
	fs.BoolVar(&insecure, "insecure-dev", false, "DEV ONLY: plain HTTP without authentication, loopback only")
	fs.StringVar(&tlsCert, "tls-cert", "", "manual server certificate (PEM); default <state>/pki/agent")
	fs.StringVar(&tlsKey, "tls-key", "", "manual server key (PEM)")
	fs.StringVar(&clientCA, "client-ca", "", "manual CA bundle for client certificates (PEM)")
	fs.StringVar(&shellUser, "shell-user", "", "account for local shell sessions (default agent.shell_user)")
	fs.BoolVar(&rootShell, "allow-root-shell", false, "permit root local shells")
	fs.StringVar(&includePlatform, "include-platform", "", "comma-separated platform ttys to expose (e.g. ttyAMA0)")
	fs.StringVar(&storage, "storage-paths", "", "comma-separated paths for storage health")
	fs.StringVar(&logLevel, "log-level", "", "debug|info|warn|error (default log.level)")
	fs.DurationVar(&rescan, "rescan", 0, "USB periodic rescan interval")
	fs.DurationVar(&healthEvery, "health-interval", 0, "health sampling interval")
	fs.IntVar(&maxStreams, "max-streams", 0, "max concurrent port streams")
	fs.BoolVar(&noNet, "no-network-services", false, "do not start network services (netsvc)")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	fs.BoolVar(&healthcheck, "healthcheck", false, "query the running agent's health and exit 0 (ok/degraded) or 1")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if showVersion {
		return &Settings{ShowVersion: true}, nil
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return nil, err
	}
	var ext Ext
	if _, err := cfg.Section("agent", &ext); err != nil {
		return nil, err
	}
	s := &Settings{
		Config: cfg, StateDir: cfg.StateDir, Listen: cfg.Agent.Listen, RingSize: cfg.Agent.RingSize.Bytes(),
		ShellUser: cfg.Agent.ShellUser, LogLevel: cfg.Log.Level,
		SysfsRoot: or(ext.SysfsRoot, "/sys"), DevRoot: or(ext.DevRoot, "/dev"), ProcRoot: or(ext.ProcRoot, "/proc"),
		RunDir: or(ext.RunDir, filepath.Join(config.RunDir, "agent")), IncludePlatform: ext.IncludePlatform,
		StoragePaths: ext.StoragePaths, Rescan: ext.Rescan.D(), HealthEvery: ext.HealthInterval.D(),
		MaxStreams: ext.MaxStreams, NetworkServices: ext.NetworkServices == nil || *ext.NetworkServices,
		ManagementInterfaces: ext.ManagementInterfaces,
		TLSCert:              ext.TLS.Cert, TLSKey: ext.TLS.Key, ClientCA: ext.TLS.ClientCA,
		Healthcheck: healthcheck,
	}
	if ext.AllowRootShell != nil {
		s.AllowRootShell = *ext.AllowRootShell
	}
	for _, l := range cfg.App.Listeners {
		if host, _, err := net.SplitHostPort(l.Address); err == nil {
			if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && !a.IsUnspecified() {
				s.ListenAddrs = append(s.ListenAddrs, a)
			}
		}
	}

	// Explicit flags win.
	if set["listen"] {
		s.Listen = listen
	}
	if set["ring-size"] {
		sz, err := config.ParseSize(ringSize)
		if err != nil || sz <= 0 {
			return nil, fmt.Errorf("--ring-size: invalid size %q", ringSize)
		}
		s.RingSize = sz.Bytes()
	}
	if set["state-dir"] {
		s.StateDir = stateDir
	}
	strFlags := map[string]*string{"sysfs-root": &s.SysfsRoot, "dev-root": &s.DevRoot, "proc-root": &s.ProcRoot,
		"shell-user": &s.ShellUser, "log-level": &s.LogLevel, "tls-cert": &s.TLSCert, "tls-key": &s.TLSKey, "client-ca": &s.ClientCA}
	vals := map[string]string{"sysfs-root": sysfs, "dev-root": dev, "proc-root": proc, "shell-user": shellUser,
		"log-level": logLevel, "tls-cert": tlsCert, "tls-key": tlsKey, "client-ca": clientCA}
	for name, p := range strFlags {
		if set[name] {
			*p = vals[name]
		}
	}
	if set["include-platform"] {
		s.IncludePlatform = splitList(includePlatform)
	}
	if set["storage-paths"] {
		s.StoragePaths = splitList(storage)
	}
	if set["allow-root-shell"] {
		s.AllowRootShell = rootShell
	}
	if set["rescan"] {
		s.Rescan = rescan
	}
	if set["health-interval"] {
		s.HealthEvery = healthEvery
	}
	if set["max-streams"] {
		s.MaxStreams = maxStreams
	}
	if noNet {
		s.NetworkServices = false
	}
	s.InsecureDev = insecure

	// Defaults for keys without a config default.
	if s.Rescan <= 0 {
		s.Rescan = 10 * time.Second
	}
	if s.HealthEvery <= 0 {
		s.HealthEvery = 10 * time.Second
	}
	if s.MaxStreams <= 0 {
		s.MaxStreams = 32
	}
	if s.ShellUser == "" {
		s.ShellUser = ptyhost.DefaultUser
	}
	if len(s.StoragePaths) == 0 {
		s.StoragePaths = []string{"/", s.StateDir}
	}
	return s, s.validate()
}

func (s *Settings) validate() error {
	if !filepath.IsAbs(s.StateDir) {
		return fmt.Errorf("state dir must be absolute, got %q", s.StateDir)
	}
	if _, _, err := net.SplitHostPort(s.Listen); err != nil {
		return fmt.Errorf("listen %q: %v", s.Listen, err)
	}
	if s.InsecureDev && !isLoopback(s.Listen) {
		return fmt.Errorf("--insecure-dev refuses non-loopback listen address %q", s.Listen)
	}
	manual := s.TLSCert != "" || s.TLSKey != "" || s.ClientCA != ""
	if manual && (s.TLSCert == "" || s.TLSKey == "" || s.ClientCA == "") {
		return errors.New("--tls-cert, --tls-key and --client-ca must be given together")
	}
	return nil
}

// ManualTLS reports whether the manual certificate override is configured.
func (s *Settings) ManualTLS() bool { return s.TLSCert != "" }

func or(v, d string) string {
	if v != "" {
		return v
	}
	return d
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// isLoopback reports whether addr (host:port) binds only to loopback.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
