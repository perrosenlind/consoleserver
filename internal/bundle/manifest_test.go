package bundle

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func validManifest() Manifest {
	return Manifest{FormatVersion: 1, Product: "csd", Version: "1.2.3", CreatedAt: time.Now(),
		Targets: []Target{{Kind: KindCore, Arch: "linux/arm64", Path: "payload/core.tar.gz", SHA256: strings.Repeat("a", 64), Size: 1}}}
}

func TestManifestValidate(t *testing.T) {
	m := validManifest()
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(m *Manifest){
		"format":      func(m *Manifest) { m.FormatVersion = 2 },
		"product":     func(m *Manifest) { m.Product = "x" },
		"version":     func(m *Manifest) { m.Version = "dev" },
		"minfrom":     func(m *Manifest) { m.MinFromVersion = "1" },
		"created":     func(m *Manifest) { m.CreatedAt = time.Time{} },
		"freebytes":   func(m *Manifest) { m.MinFreeBytes = -1 },
		"notes":       func(m *Manifest) { m.ReleaseNotes = strings.Repeat("x", maxNotesLen+1) },
		"gate":        func(m *Manifest) { m.HealthGate = &HealthGate{Timeout: "forever"} },
		"gatebig":     func(m *Manifest) { m.HealthGate = &HealthGate{StableFor: "2h"} },
		"notargets":   func(m *Manifest) { m.Targets = nil },
		"many":        func(m *Manifest) { m.Targets = make([]Target, MaxTargets+1) },
		"kind":        func(m *Manifest) { m.Targets[0].Kind = "os" },
		"path":        func(m *Manifest) { m.Targets[0].Path = "core.tar" },
		"pathdot":     func(m *Manifest) { m.Targets[0].Path = "payload/../x" },
		"pathunclean": func(m *Manifest) { m.Targets[0].Path = "payload//x" },
		"pathbs":      func(m *Manifest) { m.Targets[0].Path = "payload/a\\b" },
		"pathroot":    func(m *Manifest) { m.Targets[0].Path = "payload/" },
		"dup":         func(m *Manifest) { m.Targets = append(m.Targets, m.Targets[0]) },
		"sha":         func(m *Manifest) { m.Targets[0].SHA256 = strings.Repeat("A", 64) },
		"size":        func(m *Manifest) { m.Targets[0].Size = -1 },
		"tversion":    func(m *Manifest) { m.Targets[0].Version = "x" },
		"arch":        func(m *Manifest) { m.Targets[0].Arch = "windows/amd64" },
		"pluginid":    func(m *Manifest) { m.Targets[0].Kind = KindPlugins },
		"badid":       func(m *Manifest) { m.Targets[0].ID = "Bad ID" },
		"dataversion": func(m *Manifest) { m.Targets[0].Kind = KindVendorProfiles; m.Targets[0].Version = "../x" },
	}
	for name, f := range mut {
		m := validManifest()
		f(&m)
		if err := m.Validate(); !errors.Is(err, ErrInvalidManifest) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	m.MinFromVersion = "1.0.0"
	m.HealthGate = &HealthGate{Timeout: "180s", StableFor: "30s"}
	m.Targets[0].Arch = "any"
	m.Targets[0].ID = "core"
	m.Targets[0].Version = "1.2.3"
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestTargetHelpers(t *testing.T) {
	m := validManifest()
	tg := m.Targets[0]
	if tg.EffectiveVersion(&m) != "1.2.3" {
		t.Fatal("effective version default")
	}
	tg.Version = "2.0.0"
	if tg.EffectiveVersion(&m) != "2.0.0" {
		t.Fatal("effective version")
	}
	if !tg.AppliesTo("linux/arm64") || tg.AppliesTo("linux/amd64") {
		t.Fatal("AppliesTo")
	}
	tg.Arch = ""
	if !tg.AppliesTo("linux/amd64") {
		t.Fatal("any arch")
	}
}

func TestPlatform(t *testing.T) {
	cases := []struct{ os, arch, arm, want string }{
		{"linux", "arm64", "", "linux/arm64"},
		{"linux", "arm", "", "linux/arm/v7"},
		{"linux", "arm", "6", "linux/arm/v6"},
		{"linux", "arm", "7,hardfloat", "linux/arm/v7"},
		{"linux", "amd64", "", "linux/amd64"},
	}
	for _, c := range cases {
		if got := platform(c.os, c.arch, c.arm); got != c.want {
			t.Errorf("platform(%s,%s,%s) = %s", c.os, c.arch, c.arm, got)
		}
	}
	if HostArch() == "" {
		t.Fatal("HostArch empty")
	}
	_ = goarm()
}

func TestVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"v1.2.3", "1.2.3+abc", 0},
		{"1.2.3", "1.2.4", -1},
		{"1.10.0", "1.9.9", 1},
		{"2.0.0", "1.99.99", 1},
		{"1.0.0-rc1", "1.0.0", -1},
		{"1.0.0", "1.0.0-rc1", 1},
		{"1.0.0-rc1", "1.0.0-rc2", -1},
		{"1.0.0-rc2", "1.0.0-rc1", 1},
		{"dev", "1.0.0", -1},
		{"1.0.0", "dev", 1},
		{"dev", "dev", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s,%s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	for _, bad := range []string{"", "1", "1.2", "1.2.x", "01.2.3", "1.2.3-", "-1.2.3"} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("ParseVersion(%q) succeeded", bad)
		}
	}
	if !validID("a.b-c_d") || validID("") || validID(strings.Repeat("a", 65)) || validID("-a") {
		t.Fatal("validID")
	}
}
