package config

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample = `
state_dir: /var/lib/csd
timezone: UTC
database:
  driver: sqlite
  dsn: ""
agent:
  listen: 127.0.0.1:7443
  ring_size: 2MiB
  shell_user: csd-shell
broker:
  listen: 127.0.0.1:7444
  agent_url: https://127.0.0.1:7443
  session_ring: 131072
  lock_ttl: 45s
app:
  broker_url: https://127.0.0.1:7444
  agent_url: https://127.0.0.1:7443
  listeners:
    - { service: web, address: "192.0.2.10:443", tls: self-signed }
log:
  level: debug
workflow:
  max_concurrent: 4
`

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "csd.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func clearEnv(t *testing.T) {
	t.Setenv(EnvConfig, "")
	t.Setenv(EnvStateDir, "")
	t.Setenv(EnvLogLevel, "")
}

func TestLoadSample(t *testing.T) {
	clearEnv(t)
	c, err := Load(writeFile(t, sample))
	if err != nil {
		t.Fatal(err)
	}
	if c.Agent.RingSize != 2*MiB || c.Broker.SessionRing != 128*KiB || c.Broker.LockTTL.D() != 45*time.Second {
		t.Fatalf("decoded %+v %+v", c.Agent, c.Broker)
	}
	if c.Log.Level != "debug" || len(c.App.Listeners) != 1 || c.App.Listeners[0].Address != "192.0.2.10:443" {
		t.Fatalf("decoded %+v", c)
	}
	if c.DBPath() != "/var/lib/csd/db/csd.db" || c.PKIDir() != "/var/lib/csd/pki" {
		t.Fatal(c.DBPath(), c.PKIDir())
	}
	var wf struct {
		MaxConcurrent int `yaml:"max_concurrent"`
	}
	ok, err := c.Section("workflow", &wf)
	if !ok || err != nil || wf.MaxConcurrent != 4 {
		t.Fatalf("section: %v %v %+v", ok, err, wf)
	}
	if ok, _ := c.Section("nope", &wf); ok {
		t.Fatal("absent section reported present")
	}
}

func TestDefaultsWhenDefaultPathMissing(t *testing.T) {
	clearEnv(t)
	if _, err := os.Stat(DefaultPath); err == nil {
		t.Skip("default config exists on this machine")
	}
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Path() != "" || c.Agent.RingSize != MiB || c.Broker.LockTTL.D() != 30*time.Second {
		t.Fatalf("%+v", c)
	}
}

func TestExplicitMissingFails(t *testing.T) {
	clearEnv(t)
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected error")
	}
	t.Setenv(EnvConfig, filepath.Join(t.TempDir(), "missing.yaml"))
	if _, err := Load(""); err == nil {
		t.Fatal("expected error via env")
	}
}

func TestEnvOverrides(t *testing.T) {
	clearEnv(t)
	p := writeFile(t, sample)
	dir := t.TempDir()
	t.Setenv(EnvConfig, p)
	t.Setenv(EnvStateDir, dir)
	t.Setenv(EnvLogLevel, "warn")
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Path() != p || c.StateDir != dir || c.Log.Level != "warn" {
		t.Fatalf("%q %q %q", c.Path(), c.StateDir, c.Log.Level)
	}
	t.Setenv(EnvLogLevel, "chatty")
	if _, err := Load(""); err == nil {
		t.Fatal("bad env level must fail validation")
	}
}

func TestFlag(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	p := AddFlag(fs)
	if err := fs.Parse([]string{"--config", "/tmp/x.yaml"}); err != nil {
		t.Fatal(err)
	}
	if path, explicit := ResolvePath(*p); path != "/tmp/x.yaml" || !explicit {
		t.Fatal(path, explicit)
	}
}

func TestValidation(t *testing.T) {
	cases := map[string]string{
		"any4":        `app: {listeners: [{service: web, address: "0.0.0.0:443", tls: self-signed}]}`,
		"any6":        `app: {listeners: [{service: web, address: "[::]:443", tls: self-signed}]}`,
		"emptyhost":   `app: {listeners: [{service: web, address: ":443", tls: self-signed}]}`,
		"badtls":      `app: {listeners: [{service: web, address: "192.0.2.10:443", tls: magic}]}`,
		"filetls":     `app: {listeners: [{service: web, address: "192.0.2.10:443", tls: file}]}`,
		"noservice":   `app: {listeners: [{address: "192.0.2.10:443", tls: none}]}`,
		"dup":         `app: {listeners: [{service: web, address: "192.0.2.10:443", tls: none}, {service: mcp, address: "192.0.2.10:443", tls: none}]}`,
		"badport":     `app: {listeners: [{service: web, address: "192.0.2.10:99999", tls: none}]}`,
		"driver":      `database: {driver: mysql}`,
		"pgdsn":       `database: {driver: postgres}`,
		"relstate":    `state_dir: var/lib/csd`,
		"ring":        `agent: {ring_size: 1KiB}`,
		"badsize":     `agent: {ring_size: 1MB}`,
		"ttl":         `broker: {lock_ttl: 10ms}`,
		"badduration": `broker: {lock_ttl: soon}`,
		"url":         `broker: {agent_url: "http://127.0.0.1:7443"}`,
		"root":        `agent: {shell_user: root}`,
		"tz":          `timezone: Mars/Olympus`,
		"level":       `log: {level: loud}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := Parse([]byte(doc))
			if err == nil {
				err = c.Validate()
			}
			if err == nil {
				t.Fatalf("expected error for %s", doc)
			}
		})
	}
	ok := `app: {listeners: [{service: web, address: "0.0.0.0:443", tls: self-signed, allow_any: true}, {service: api, address: "192.0.2.10:8443", tls: file, cert_file: /a, key_file: /b}]}`
	c, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateReportsAll(t *testing.T) {
	c, _ := Parse([]byte("database: {driver: x}\nlog: {level: y}\n"))
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "database.driver") || !strings.Contains(err.Error(), "log.level") {
		t.Fatalf("%v", err)
	}
}

func TestParseSize(t *testing.T) {
	good := map[string]Size{"0": 0, "4096": 4096, "1KiB": KiB, "256KiB": 256 * KiB, "1 MiB": MiB, "2GiB": 2 * GiB, "10B": 10}
	for s, want := range good {
		got, err := ParseSize(s)
		if err != nil || got != want {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "1MB", "-1KiB", "1.5MiB", "abc", "99999999999999GiB"} {
		if _, err := ParseSize(s); err == nil {
			t.Errorf("%q: expected error", s)
		}
	}
	if (256*KiB).String() != "256KiB" || Size(1000).String() != "1000" || (3*GiB).String() != "3GiB" {
		t.Fatal("String")
	}
	var s Size
	if err := s.UnmarshalText([]byte("8MiB")); err != nil || s != 8*MiB {
		t.Fatal(s, err)
	}
}

func TestParseDuration(t *testing.T) {
	if d, err := ParseDuration("1m30s"); err != nil || d != 90*time.Second {
		t.Fatal(d, err)
	}
	for _, s := range []string{"", "-1s", "5"} {
		if _, err := ParseDuration(s); err == nil {
			t.Errorf("%q: expected error", s)
		}
	}
}

func TestIsAnyAddress(t *testing.T) {
	for _, h := range []string{"", "0.0.0.0", "::", "[::]"} {
		if !IsAnyAddress(h) {
			t.Errorf("%q should be any", h)
		}
	}
	for _, h := range []string{"127.0.0.1", "192.0.2.10", "::1", "example.invalid"} {
		if IsAnyAddress(h) {
			t.Errorf("%q should not be any", h)
		}
	}
}
