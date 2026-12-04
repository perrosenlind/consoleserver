// Package config loads and validates the shared csd.yaml configuration
// (docs/02-interfaces.md §2).
//
// Resolution order for the file path: --config flag, CSD_CONFIG, DefaultPath.
// A missing file at DefaultPath yields the built-in defaults; a missing file
// that was named explicitly is an error. After the file is decoded the
// environment overrides CSD_STATE_DIR and CSD_LOG_LEVEL are applied, then the
// result is validated.
package config

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/perrosenlind/consoleserver/internal/obs"
)

// Well-known paths and environment variables.
const (
	DefaultPath     = "/etc/csd/csd.yaml"
	DefaultStateDir = "/var/lib/csd"
	RunDir          = "/run/csd"

	EnvConfig   = "CSD_CONFIG"
	EnvStateDir = "CSD_STATE_DIR"
	EnvLogLevel = "CSD_LOG_LEVEL"
)

// Database drivers.
const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "postgres"
)

// Listener TLS modes.
const (
	TLSSelfSigned = "self-signed" // generated certificate
	TLSFile       = "file"        // uploaded certificate + key (cert_file, key_file)
	TLSACME       = "acme"        // ACME with automatic renewal
	TLSNone       = "none"        // plain HTTP; only sensible on loopback
)

// maxFileSize bounds the config file read.
const maxFileSize = 1 << 20

// Config is the whole csd.yaml document.
type Config struct {
	StateDir string   `yaml:"state_dir"`
	Timezone string   `yaml:"timezone"`
	Database Database `yaml:"database"`
	Agent    Agent    `yaml:"agent"`
	Broker   Broker   `yaml:"broker"`
	App      App      `yaml:"app"`
	Log      Log      `yaml:"log"`

	path string    // file the config was loaded from ("" = defaults only)
	raw  yaml.Node // full document for Section
}

type Database struct {
	Driver string `yaml:"driver"`
	DSN    string `yaml:"dsn"`
}

type Agent struct {
	Listen    string `yaml:"listen"`
	RingSize  Size   `yaml:"ring_size"`
	ShellUser string `yaml:"shell_user"`
}

type Broker struct {
	Listen      string   `yaml:"listen"`
	AgentURL    string   `yaml:"agent_url"`
	SessionRing Size     `yaml:"session_ring"`
	LockTTL     Duration `yaml:"lock_ttl"`
}

type App struct {
	BrokerURL string     `yaml:"broker_url"`
	AgentURL  string     `yaml:"agent_url"`
	Listeners []Listener `yaml:"listeners"`
	Auth      Auth       `yaml:"auth"`
}

// Auth configures login sessions (ADR-028 §10). Passkey and second-factor
// settings live in the database so admins can change them in the UI.
type Auth struct {
	// SessionIdleTimeout ends a web session after this much inactivity.
	SessionIdleTimeout Duration `yaml:"session_idle_timeout"`
	// SessionMaxLifetime ends a web session this long after login.
	SessionMaxLifetime Duration `yaml:"session_max_lifetime"`
	// Disabled turns authentication off entirely (emergency/lab use only;
	// every request is treated as an admin and a warning is logged at start).
	Disabled bool `yaml:"disabled,omitempty"`
}

// Listener is a public listener. Binding to an unspecified address
// (0.0.0.0, ::, or an empty host) requires AllowAny.
type Listener struct {
	Service  string `yaml:"service"` // web, api, mcp, ...
	Address  string `yaml:"address"` // host:port
	TLS      string `yaml:"tls"`     // self-signed | file | acme | none
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`
	AllowAny bool   `yaml:"allow_any,omitempty"`
}

type Log struct {
	Level string `yaml:"level"`
}

// Default returns the built-in configuration.
func Default() *Config {
	return &Config{
		StateDir: DefaultStateDir,
		Timezone: "UTC",
		Database: Database{Driver: DriverSQLite},
		Agent:    Agent{Listen: "127.0.0.1:7443", RingSize: 1 * MiB, ShellUser: "csd-shell"},
		Broker: Broker{
			Listen:      "127.0.0.1:7444",
			AgentURL:    "https://127.0.0.1:7443",
			SessionRing: 256 * KiB,
			LockTTL:     Duration(30 * time.Second),
		},
		App: App{
			BrokerURL: "https://127.0.0.1:7444",
			AgentURL:  "https://127.0.0.1:7443",
			Auth: Auth{
				SessionIdleTimeout: Duration(8 * time.Hour),
				SessionMaxLifetime: Duration(7 * 24 * time.Hour),
			},
		},
		Log: Log{Level: "info"},
	}
}

// AddFlag registers the standard --config flag on fs and returns its value
// pointer, to be passed to Load after fs.Parse.
func AddFlag(fs *flag.FlagSet) *string {
	return fs.String("config", "", "path to csd.yaml (default $"+EnvConfig+" or "+DefaultPath+")")
}

// ResolvePath returns the config path to use and whether it was named
// explicitly (flag or env).
func ResolvePath(flagValue string) (path string, explicit bool) {
	if flagValue != "" {
		return flagValue, true
	}
	if p := os.Getenv(EnvConfig); p != "" {
		return p, true
	}
	return DefaultPath, false
}

// Load reads, overrides from env and validates the configuration. flagValue
// is the --config flag value ("" when unset).
func Load(flagValue string) (*Config, error) {
	path, explicit := ResolvePath(flagValue)
	data, err := readLimited(path)
	switch {
	case err == nil:
	case !explicit && errors.Is(err, fs.ErrNotExist):
		path, data = "", nil
	default:
		return nil, fmt.Errorf("config: %w", err)
	}
	c, err := Parse(data)
	if err != nil {
		if path != "" {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return nil, err
	}
	c.path = path
	c.ApplyEnv()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("%s: file larger than %d bytes", path, maxFileSize)
	}
	return data, nil
}

// Parse decodes YAML over the defaults without applying env or validating.
// Unknown top-level sections are kept and are reachable through Section, so
// components can own additional sections.
func Parse(data []byte) (*Config, error) {
	c := Default()
	if len(bytes.TrimSpace(data)) == 0 {
		return c, nil
	}
	if err := yaml.Unmarshal(data, &c.raw); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.raw.Decode(c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

// ApplyEnv applies CSD_STATE_DIR and CSD_LOG_LEVEL overrides.
func (c *Config) ApplyEnv() {
	if v := os.Getenv(EnvStateDir); v != "" {
		c.StateDir = v
	}
	if v := os.Getenv(EnvLogLevel); v != "" {
		c.Log.Level = v
	}
}

// Path returns the file the configuration was loaded from, or "" if only
// defaults were used.
func (c *Config) Path() string { return c.path }

// Section decodes the named top-level section into out. It returns false
// when the section is absent.
func (c *Config) Section(name string, out any) (bool, error) {
	doc := &c.raw
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		doc = doc.Content[0]
	}
	if doc.Kind != yaml.MappingNode {
		return false, nil
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value == name {
			if err := doc.Content[i+1].Decode(out); err != nil {
				return true, fmt.Errorf("config: section %s: %w", name, err)
			}
			return true, nil
		}
	}
	return false, nil
}

// Derived state paths (docs/02-interfaces.md §1).
func (c *Config) DBPath() string   { return filepath.Join(c.StateDir, "db", "csd.db") }
func (c *Config) PKIDir() string   { return filepath.Join(c.StateDir, "pki") }
func (c *Config) LogsDir() string  { return filepath.Join(c.StateDir, "logs") }
func (c *Config) FilesDir() string { return filepath.Join(c.StateDir, "files") }
func (c *Config) VaultDir() string { return filepath.Join(c.StateDir, "vault") }

// Location returns the configured display time zone.
func (c *Config) Location() (*time.Location, error) { return time.LoadLocation(c.Timezone) }

// Validate checks the configuration and returns all problems found joined
// into one error.
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf("config: "+format, a...)) }

	if c.StateDir == "" || !filepath.IsAbs(c.StateDir) {
		bad("state_dir must be an absolute path, got %q", c.StateDir)
	}
	if c.Timezone == "" {
		bad("timezone must not be empty")
	} else if _, err := time.LoadLocation(c.Timezone); err != nil {
		bad("timezone %q: %v", c.Timezone, err)
	}
	switch c.Database.Driver {
	case DriverSQLite:
	case DriverPostgres:
		if c.Database.DSN == "" {
			bad("database.dsn is required for driver postgres")
		}
	default:
		bad("database.driver must be sqlite or postgres, got %q", c.Database.Driver)
	}

	if err := checkHostPort(c.Agent.Listen); err != nil {
		bad("agent.listen: %v", err)
	}
	if c.Agent.RingSize < 4*KiB || c.Agent.RingSize > 64*MiB {
		bad("agent.ring_size must be between 4KiB and 64MiB, got %s", c.Agent.RingSize)
	}
	if c.Agent.ShellUser == "" {
		bad("agent.shell_user must not be empty")
	} else if c.Agent.ShellUser == "root" {
		bad("agent.shell_user must not be root")
	}

	if err := checkHostPort(c.Broker.Listen); err != nil {
		bad("broker.listen: %v", err)
	}
	if err := checkHTTPS(c.Broker.AgentURL); err != nil {
		bad("broker.agent_url: %v", err)
	}
	if c.Broker.SessionRing < 4*KiB || c.Broker.SessionRing > 64*MiB {
		bad("broker.session_ring must be between 4KiB and 64MiB, got %s", c.Broker.SessionRing)
	}
	if c.Broker.LockTTL.D() < time.Second || c.Broker.LockTTL.D() > time.Hour {
		bad("broker.lock_ttl must be between 1s and 1h, got %s", c.Broker.LockTTL)
	}

	if err := checkHTTPS(c.App.BrokerURL); err != nil {
		bad("app.broker_url: %v", err)
	}
	if err := checkHTTPS(c.App.AgentURL); err != nil {
		bad("app.agent_url: %v", err)
	}
	idle, life := c.App.Auth.SessionIdleTimeout.D(), c.App.Auth.SessionMaxLifetime.D()
	if idle < time.Minute || idle > 30*24*time.Hour {
		bad("app.auth.session_idle_timeout must be between 1m and 720h, got %s", c.App.Auth.SessionIdleTimeout)
	}
	if life < time.Minute || life > 365*24*time.Hour {
		bad("app.auth.session_max_lifetime must be between 1m and 8760h, got %s", c.App.Auth.SessionMaxLifetime)
	} else if idle > life {
		bad("app.auth.session_idle_timeout (%s) must not exceed app.auth.session_max_lifetime (%s)", c.App.Auth.SessionIdleTimeout, c.App.Auth.SessionMaxLifetime)
	}
	seen := map[string]bool{}
	for i, l := range c.App.Listeners {
		if err := l.Validate(); err != nil {
			bad("app.listeners[%d]: %v", i, err)
		}
		if seen[l.Address] {
			bad("app.listeners[%d]: duplicate address %q", i, l.Address)
		}
		seen[l.Address] = true
	}

	if _, err := obs.ParseLevel(c.Log.Level); err != nil {
		bad("log.level: %v", err)
	}
	return errors.Join(errs...)
}

// Validate checks one public listener.
func (l Listener) Validate() error {
	if strings.TrimSpace(l.Service) == "" {
		return errors.New("service must not be empty")
	}
	host, err := splitHostPort(l.Address)
	if err != nil {
		return err
	}
	if IsAnyAddress(host) && !l.AllowAny {
		return fmt.Errorf("address %q binds all interfaces; set allow_any: true to permit this", l.Address)
	}
	switch l.TLS {
	case TLSSelfSigned, TLSACME, TLSNone:
	case TLSFile:
		if l.CertFile == "" || l.KeyFile == "" {
			return errors.New("tls: file requires cert_file and key_file")
		}
	default:
		return fmt.Errorf("tls must be one of self-signed, file, acme, none; got %q", l.TLS)
	}
	return nil
}

// IsAnyAddress reports whether host denotes "all interfaces": empty,
// 0.0.0.0, :: or [::].
func IsAnyAddress(host string) bool {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsUnspecified()
}

func splitHostPort(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("address %q: %v", addr, err)
	}
	if p, err := netip.ParseAddrPort("127.0.0.1:" + port); err != nil || p.Port() == 0 {
		return "", fmt.Errorf("address %q: invalid port", addr)
	}
	return host, nil
}

func checkHostPort(addr string) error {
	_, err := splitHostPort(addr)
	return err
}

func checkHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%q must be an https:// URL", raw)
	}
	return nil
}
