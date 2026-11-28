// Package brokerd assembles the session broker (csd-broker): configuration
// (internal/config + flags), the shared database (DB-backed store, adapter
// sync and resolution, persisted session restore), mTLS via the internal
// PKI, the TX policy chain and log redaction, SSH/Telnet dialing with
// ephemeral credentials, Serial-over-IP listeners and systemd integration.
//
// cmd/csd-broker is a thin wrapper around Main.
package brokerd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/sol"
	"github.com/perrosenlind/consoleserver/internal/config"
)

// SOLSpec configures one Serial-over-IP listener (config file key
// broker.serial_over_ip, or DB setting "broker.serial_over_ip").
type SOLSpec struct {
	Adapter    string `yaml:"adapter" json:"adapter"`   // adapter id, identity key or name
	Protocol   string `yaml:"protocol" json:"protocol"` // raw | rfc2217
	Address    string `yaml:"address" json:"address"`   // host:port (explicit bind)
	MaxClients int    `yaml:"max_clients" json:"max_clients,omitempty"`
	Enabled    *bool  `yaml:"enabled" json:"enabled,omitempty"` // default true
	AllowAny   bool   `yaml:"allow_any" json:"allow_any,omitempty"`
}

// On reports whether the listener is enabled (default true).
func (s SOLSpec) On() bool { return s.Enabled == nil || *s.Enabled }

// Validate checks a spec.
func (s SOLSpec) Validate() error {
	if strings.TrimSpace(s.Adapter) == "" {
		return errors.New("adapter required")
	}
	switch sol.Protocol(s.Protocol) {
	case sol.ProtoRaw, sol.ProtoRFC2217:
	default:
		return fmt.Errorf("protocol must be raw or rfc2217, got %q", s.Protocol)
	}
	host, port, err := net.SplitHostPort(s.Address)
	if err != nil {
		return fmt.Errorf("address %q: %v", s.Address, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("address %q: invalid port", s.Address)
	}
	if config.IsAnyAddress(host) && !s.AllowAny {
		return fmt.Errorf("address %q binds all interfaces; set allow_any: true to permit this", s.Address)
	}
	if s.MaxClients < 0 {
		return errors.New("max_clients must not be negative")
	}
	return nil
}

// Ext holds broker configuration keys beyond config.Broker (same section).
type Ext struct {
	KnownHosts   string    `yaml:"known_hosts"`
	MaxSessions  int       `yaml:"max_sessions"`
	SerialOverIP []SOLSpec `yaml:"serial_over_ip"`
	// LogSyncInterval is how often session logs are fsynced while being
	// written ("5s" default; "off" = only on segment close). Shorter loses
	// less on power failure but wears the SD card more.
	LogSyncInterval string `yaml:"log_sync_interval"`
	TLS             struct {
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
		CA   string `yaml:"ca"`
	} `yaml:"tls"`
}

// Settings is the resolved broker configuration.
type Settings struct {
	Config *config.Config

	StateDir, Listen, AgentURL, LogLevel, KnownHosts string
	RingBytes, MaxSessions                           int
	LockTTL                                          time.Duration
	LogSync                                          time.Duration // 0 default, <0 only on close
	SOL                                              []SOLSpec
	InsecureDev                                      bool
	TLSCert, TLSKey, TLSCA                           string

	ShowVersion, Healthcheck bool
}

type solFlag []SOLSpec

func (s *solFlag) String() string { return fmt.Sprint(len(*s), " listeners") }

// Set parses "adapter=ID,proto=raw|rfc2217,addr=HOST:PORT[,max=N]".
func (s *solFlag) Set(v string) error {
	spec := SOLSpec{Protocol: string(sol.ProtoRaw)}
	for _, kv := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("bad --sol element %q", kv)
		}
		switch k {
		case "adapter":
			spec.Adapter = val
		case "proto":
			spec.Protocol = val
		case "addr":
			spec.Address = val
		case "max":
			n, err := strconv.Atoi(val)
			if err != nil || n <= 0 {
				return fmt.Errorf("bad --sol max %q", val)
			}
			spec.MaxClients = n
		default:
			return fmt.Errorf("unknown --sol key %q", k)
		}
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("--sol: %w", err)
	}
	*s = append(*s, spec)
	return nil
}

// Parse parses args and loads the configuration; flags override the file
// only when explicitly set.
func Parse(args []string, stderr io.Writer) (*Settings, error) {
	fs := flag.NewFlagSet("csd-broker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := config.AddFlag(fs)
	var (
		listen, agentURL, stateDir, logLevel, knownHosts, ringSize, tlsCert, tlsKey, tlsCA string
		insecure, showVersion, healthcheck                                                 bool
		lockTTL                                                                            time.Duration
		maxSessions                                                                        int
		sols                                                                               solFlag
	)
	fs.StringVar(&listen, "listen", "", "internal API listen address (default broker.listen)")
	fs.StringVar(&agentURL, "agent-url", "", "host agent base URL (default broker.agent_url)")
	fs.StringVar(&stateDir, "state-dir", "", "state directory (default state_dir / $CSD_STATE_DIR)")
	fs.StringVar(&logLevel, "log-level", "", "debug|info|warn|error (default log.level)")
	fs.StringVar(&knownHosts, "known-hosts", "", "SSH known_hosts (default <state>/db/known_hosts)")
	fs.StringVar(&ringSize, "session-ring", "", "per-session ring size (e.g. 256KiB; default broker.session_ring)")
	fs.DurationVar(&lockTTL, "lock-ttl", 0, "default configuration lock TTL (default broker.lock_ttl)")
	fs.IntVar(&maxSessions, "max-sessions", 0, "maximum concurrent sessions (default 64)")
	fs.BoolVar(&insecure, "insecure-dev", false, "plain HTTP without mTLS; only allowed on loopback (development)")
	fs.StringVar(&tlsCert, "tls-cert", "", "manual certificate (PEM); default <state>/pki/broker")
	fs.StringVar(&tlsKey, "tls-key", "", "manual key (PEM)")
	fs.StringVar(&tlsCA, "tls-ca", "", "manual CA bundle (PEM)")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	fs.BoolVar(&healthcheck, "healthcheck", false, "query the running broker's health and exit 0 (ok/degraded) or 1")
	fs.Var(&sols, "sol", "Serial-over-IP listener adapter=ID,proto=raw|rfc2217,addr=HOST:PORT[,max=N] (repeatable)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if showVersion {
		return &Settings{ShowVersion: true}, nil
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return nil, err
	}
	var ext Ext
	if _, err := cfg.Section("broker", &ext); err != nil {
		return nil, err
	}
	s := &Settings{Config: cfg, StateDir: cfg.StateDir, Listen: cfg.Broker.Listen, AgentURL: cfg.Broker.AgentURL,
		LogLevel: cfg.Log.Level, KnownHosts: ext.KnownHosts, RingBytes: cfg.Broker.SessionRing.Bytes(),
		MaxSessions: ext.MaxSessions, LockTTL: cfg.Broker.LockTTL.D(), SOL: ext.SerialOverIP,
		TLSCert: ext.TLS.Cert, TLSKey: ext.TLS.Key, TLSCA: ext.TLS.CA, Healthcheck: healthcheck, InsecureDev: insecure}
	for name, dst := range map[string]*string{"listen": &s.Listen, "agent-url": &s.AgentURL, "state-dir": &s.StateDir,
		"log-level": &s.LogLevel, "known-hosts": &s.KnownHosts, "tls-cert": &s.TLSCert, "tls-key": &s.TLSKey, "tls-ca": &s.TLSCA} {
		if set[name] {
			*dst = map[string]string{"listen": listen, "agent-url": agentURL, "state-dir": stateDir, "log-level": logLevel,
				"known-hosts": knownHosts, "tls-cert": tlsCert, "tls-key": tlsKey, "tls-ca": tlsCA}[name]
		}
	}
	if set["session-ring"] {
		sz, err := config.ParseSize(ringSize)
		if err != nil || sz <= 0 {
			return nil, fmt.Errorf("--session-ring: invalid size %q", ringSize)
		}
		s.RingBytes = sz.Bytes()
	}
	if set["lock-ttl"] {
		s.LockTTL = lockTTL
	}
	if set["max-sessions"] {
		s.MaxSessions = maxSessions
	}
	s.SOL = append(s.SOL, sols...)
	switch v := strings.TrimSpace(ext.LogSyncInterval); v {
	case "":
	case "off":
		s.LogSync = -1
	default:
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("broker.log_sync_interval: invalid duration %q", v)
		}
		s.LogSync = d
	}
	if s.KnownHosts == "" {
		// <state>/db is writable by the broker user (the state root is not).
		s.KnownHosts = filepath.Join(s.StateDir, "db", "known_hosts")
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
	u, err := url.Parse(s.AgentURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("agent url %q must be https://host:port", s.AgentURL)
	}
	if s.InsecureDev {
		if !isLoopback(s.Listen) {
			return fmt.Errorf("--insecure-dev requires a loopback --listen address (got %s)", s.Listen)
		}
		if u.Scheme == "http" && !isLoopback(u.Host) {
			return fmt.Errorf("--insecure-dev requires a loopback agent URL (got %s)", s.AgentURL)
		}
	} else if u.Scheme != "https" {
		return fmt.Errorf("agent url %q must use https (or run with --insecure-dev)", s.AgentURL)
	}
	manual := s.TLSCert != "" || s.TLSKey != "" || s.TLSCA != ""
	if manual && (s.TLSCert == "" || s.TLSKey == "" || s.TLSCA == "") {
		return errors.New("--tls-cert, --tls-key and --tls-ca must be given together")
	}
	if s.LockTTL <= 0 {
		return errors.New("lock TTL must be positive")
	}
	for i, sp := range s.SOL {
		if err := sp.Validate(); err != nil {
			return fmt.Errorf("serial_over_ip[%d]: %w", i, err)
		}
	}
	return nil
}

// ManualTLS reports whether the manual certificate override is configured.
func (s *Settings) ManualTLS() bool { return s.TLSCert != "" }

func isLoopback(hostport string) bool {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		h = hostport
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
