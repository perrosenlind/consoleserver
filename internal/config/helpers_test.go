package config

import (
	"strings"
	"testing"
	"time"
)

func TestPathsAndLocation(t *testing.T) {
	c := Default()
	c.StateDir = "/srv/csd"
	if c.LogsDir() != "/srv/csd/logs" || c.FilesDir() != "/srv/csd/files" || c.VaultDir() != "/srv/csd/vault" {
		t.Fatal(c.LogsDir(), c.FilesDir(), c.VaultDir())
	}
	if loc, err := c.Location(); err != nil || loc.String() != "UTC" {
		t.Fatal(loc, err)
	}
}

func TestParseErrors(t *testing.T) {
	for _, doc := range []string{"state_dir: [", "agent: {ring_size: [1]}", "broker: {lock_ttl: {a: b}}", "- a\n- b"} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%q: expected error", doc)
		}
	}
	c, err := Parse([]byte("   \n"))
	if err != nil || c.Agent.RingSize != MiB {
		t.Fatal(c, err)
	}
	if ok, err := c.Section("agent", &struct{}{}); ok || err != nil {
		t.Fatal("empty doc has no sections")
	}
	c, _ = Parse([]byte("agent: {listen: \"127.0.0.1:1\"}\n"))
	var bad int
	if ok, err := c.Section("agent", &bad); !ok || err == nil {
		t.Fatal("expected decode error")
	}
}

func TestLoadErrors(t *testing.T) {
	clearEnv(t)
	p := writeFile(t, "state_dir: [")
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("%v", err)
	}
	big := writeFile(t, strings.Repeat("#", maxFileSize+10))
	if _, err := Load(big); err == nil {
		t.Fatal("expected size error")
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("reading a directory must fail")
	}
	invalid := writeFile(t, "log: {level: loud}")
	if _, err := Load(invalid); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestTextMarshalling(t *testing.T) {
	b, _ := (2 * MiB).MarshalText()
	if string(b) != "2MiB" || (2 * MiB).Bytes() != 2<<20 {
		t.Fatal(string(b))
	}
	var s Size
	if s.UnmarshalText([]byte("x")) == nil {
		t.Fatal("expected error")
	}
	d := Duration(90 * time.Second)
	b, _ = d.MarshalText()
	if string(b) != "1m30s" {
		t.Fatal(string(b))
	}
	if err := d.UnmarshalText([]byte("5m")); err != nil || d.D() != 5*time.Minute {
		t.Fatal(d, err)
	}
	if d.UnmarshalText([]byte("bad")) == nil {
		t.Fatal("expected error")
	}
}

func TestURLAndAddressErrors(t *testing.T) {
	cases := []struct {
		url string
		ok  bool
	}{{"https://h:1", true}, {"http://h", false}, {"https://", false}, {"::bad", false}}
	for _, c := range cases {
		if err := checkHTTPS(c.url); (err == nil) != c.ok {
			t.Errorf("%q: %v", c.url, err)
		}
	}
	for _, a := range []string{"127.0.0.1", "h:0", "h:x"} {
		if checkHostPort(a) == nil {
			t.Errorf("%q: expected error", a)
		}
	}
}
