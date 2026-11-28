package recovery

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Defaults and well-known paths (relative to Options.Root).
const (
	DefaultListen      = "127.0.0.1:8080"
	DefaultConfig      = "/etc/csd/csd.yaml"
	DefaultStateDir    = "/var/lib/csd"
	DefaultInstallCmd  = "/usr/local/sbin/csd-install"
	DefaultEscalateCmd = "/usr/local/sbin/csd-escalate"
	DefaultRevertAfter = 120 * time.Second
	RecoveryPort       = "8080"
)

// Units the recovery UI shows and may restart.
var Units = []string{"csd-agent.service", "csd-broker.service", "csd-app.service", "csd-recovery.service"}

// RestartableUnits is the allowlist for "restart service".
var RestartableUnits = []string{"csd-agent.service", "csd-broker.service", "csd-app.service", "csd.target"}

// Options configures the recovery server.
type Options struct {
	Listen       string // CSD_RECOVERY_LISTEN
	Mode         bool   // CSD_RECOVERY_MODE=1
	ConfigPath   string // csd.yaml, read leniently for the management address
	StateDir     string // /var/lib/csd
	ConfDir      string // /etc/csd
	LibDir       string // /usr/lib/csd
	Root         string // filesystem prefix (tests); "" in production
	InstallCmd   string
	EscalateCmd  string
	RevertAfter  time.Duration
	AllowedHosts []string // extra Host names (CSD_RECOVERY_ALLOWED_HOSTS)
	AgentAddr    string   // agent mTLS port, only probed for reachability (default 127.0.0.1:7443)
	Runner       Runner
	Logger       *slog.Logger
	Now          func() time.Time
	// After schedules f after d (power and clear actions run after the response is sent).
	After func(d time.Duration, f func())
}

func (o *Options) defaults() {
	if o.Listen == "" {
		o.Listen = DefaultListen
	}
	if o.ConfigPath == "" {
		o.ConfigPath = DefaultConfig
	}
	if o.StateDir == "" {
		o.StateDir = DefaultStateDir
	}
	if o.ConfDir == "" {
		o.ConfDir = "/etc/csd"
	}
	if o.LibDir == "" {
		o.LibDir = "/usr/lib/csd"
	}
	if o.InstallCmd == "" {
		o.InstallCmd = DefaultInstallCmd
	}
	if o.EscalateCmd == "" {
		o.EscalateCmd = DefaultEscalateCmd
	}
	if o.RevertAfter <= 0 {
		o.RevertAfter = DefaultRevertAfter
	}
	if o.AgentAddr == "" {
		o.AgentAddr = "127.0.0.1:7443"
	}
	if o.Runner == nil {
		o.Runner = ExecRunner{}
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.After == nil {
		o.After = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
	}
}

// path maps an absolute system path below Root.
func (o *Options) path(p string) string {
	if o.Root == "" {
		return p
	}
	return filepath.Join(o.Root, p)
}

func (o *Options) watchdogDir() string { return o.path(filepath.Join(o.StateDir, "watchdog")) }
func (o *Options) backupsDir() string  { return o.path(filepath.Join(o.StateDir, "backups")) }
func (o *Options) recoveryDir() string { return o.path(filepath.Join(o.StateDir, "recovery")) }

// FromEnv fills Listen, Mode and AllowedHosts from the environment.
func (o *Options) FromEnv(getenv func(string) string) {
	if v := getenv("CSD_RECOVERY_LISTEN"); v != "" {
		o.Listen = v
	}
	o.Mode = getenv("CSD_RECOVERY_MODE") == "1"
	if v := getenv("CSD_RECOVERY_ALLOWED_HOSTS"); v != "" {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				o.AllowedHosts = append(o.AllowedHosts, h)
			}
		}
	}
}

// MgmtHost reads the host of the first non-loopback, non-wildcard app listener from csd.yaml.
// The file is parsed leniently (only app.listeners[].address), so a config that the main stack
// rejects still yields the management address.
func MgmtHost(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return "", err
	}
	var doc struct {
		App struct {
			Listeners []struct {
				Address string `yaml:"address"`
			} `yaml:"listeners"`
		} `yaml:"app"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return "", err
	}
	for _, l := range doc.App.Listeners {
		h, _, err := net.SplitHostPort(l.Address)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(h); err == nil && !a.IsLoopback() && !a.IsUnspecified() {
			return a.String(), nil
		}
	}
	return "", errors.New("no management listener address in config")
}

// Listener is one address the recovery UI binds.
type Listener struct {
	Addr string
	TLS  bool // every non-loopback address is served over TLS
}

// ListenAddrs computes the listeners: Listen always; in recovery mode additionally the
// management host on port 8080 and loopback 127.0.0.1:8080. Duplicates are removed.
func ListenAddrs(listen string, mode bool, mgmtHost string) []Listener {
	addrs := []string{listen}
	if mode {
		if mgmtHost != "" {
			addrs = append(addrs, net.JoinHostPort(mgmtHost, RecoveryPort))
		}
		addrs = append(addrs, net.JoinHostPort("127.0.0.1", RecoveryPort))
	}
	var out []Listener
	seen := map[string]bool{}
	for _, a := range addrs {
		h, p, err := net.SplitHostPort(a)
		if err != nil {
			continue
		}
		if _, err := strconv.Atoi(p); err != nil {
			continue
		}
		key := net.JoinHostPort(h, p)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Listener{Addr: key, TLS: !isLoopback(h)})
	}
	return out
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}
