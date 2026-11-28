package storage

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func baseConfig(fs FS, mnt Mounter, ev EventSink) Config {
	return Config{
		Targets: []Target{
			{ID: "sd", Kind: KindLocal, MountPoint: "/var/lib/csd/data"},
			{ID: "usb", Kind: KindUSB, Source: "LABEL=CSD", MountPoint: "/mnt/usb", Options: []string{"noatime"}},
		},
		Routes: []Route{
			{Category: CatLogs, TargetID: "usb"},
			{Category: CatPCAP, TargetID: "usb", Subdir: "captures/pcap"},
			{Category: CatFirmware, TargetID: "sd"},
		},
		Mounter: mnt, FS: fs, Events: ev, Clock: fixedClock(t0),
	}
}

func TestRouteValidate(t *testing.T) {
	tests := []struct {
		r  Route
		ok bool
	}{
		{Route{Category: CatLogs, TargetID: "sd"}, true},
		{Route{Category: CatLogs, TargetID: "sd", Subdir: "a/b"}, true},
		{Route{Category: "x", TargetID: "sd"}, false},
		{Route{Category: CatLogs}, false},
		{Route{Category: CatLogs, TargetID: "sd", Subdir: "/abs"}, false},
		{Route{Category: CatLogs, TargetID: "sd", Subdir: "../up"}, false},
		{Route{Category: CatLogs, TargetID: "sd", Subdir: ".."}, false},
		{Route{Category: CatLogs, TargetID: "sd", Subdir: "."}, false},
		{Route{Category: CatLogs, TargetID: "sd", Subdir: "a/../b"}, false},
	}
	for _, tc := range tests {
		if err := tc.r.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: err=%v ok=%v", tc.r, err, tc.ok)
		}
	}
}

func TestNewManagerValidation(t *testing.T) {
	mnt := &fakeMounter{}
	tests := []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"ok", func(*Config) {}, ""},
		{"bad target", func(c *Config) { c.Targets[0].ID = "" }, "target id"},
		{"dup target", func(c *Config) { c.Targets[1].ID = "sd" }, "duplicate target"},
		{"dup mount", func(c *Config) { c.Targets[1].MountPoint = c.Targets[0].MountPoint }, "share a mount point"},
		{"no mounter", func(c *Config) { c.Mounter = nil }, "needs a Mounter"},
		{"bad route", func(c *Config) { c.Routes[0].Category = "zz" }, "unknown category"},
		{"route unknown target", func(c *Config) { c.Routes[0].TargetID = "nas" }, "unknown target"},
		{"dup route", func(c *Config) { c.Routes[1].Category = CatLogs }, "duplicate route"},
		{"bad policy", func(c *Config) { c.Policies = []Policy{{Category: CatLogs, QuotaBytes: -1}} }, "negative"},
		{"thresholds", func(c *Config) { c.DegradedPercent, c.FailingPercent = 90, 80 }, "thresholds"},
		{"threshold over", func(c *Config) { c.DegradedPercent, c.FailingPercent = 90, 101 }, "thresholds"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseConfig(newFakeFS(1, 0), mnt, nil)
			tc.mod(&cfg)
			_, err := NewManager(cfg)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v want %q", err, tc.want)
			}
		})
	}
}

func TestNewManagerDefaults(t *testing.T) {
	m, err := NewManager(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.fs.(OSFS); !ok || m.clock == nil || m.degraded != 85 || m.failing != 95 {
		t.Fatalf("bad defaults %+v", m)
	}
	if len(m.Targets()) != 0 || len(m.Routes()) != 0 || len(m.Policies()) != len(Categories()) {
		t.Fatal("unexpected contents")
	}
}

func TestManagerAccessors(t *testing.T) {
	m, err := NewManager(baseConfig(newFakeFS(1, 0), &fakeMounter{}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if ts := m.Targets(); len(ts) != 2 || ts[0].ID != "sd" || ts[1].ID != "usb" {
		t.Fatalf("targets %+v", ts)
	}
	if rs := m.Routes(); len(rs) != 3 || rs[0].Category != CatLogs || rs[1].Category != CatPCAP || rs[2].Category != CatFirmware {
		t.Fatalf("routes %+v", rs)
	}
	tests := []struct {
		c    Category
		want string
		code contracts.ErrorCode
	}{
		{CatLogs, "/mnt/usb/logs", ""},
		{CatPCAP, "/mnt/usb/captures/pcap", ""},
		{CatFirmware, "/var/lib/csd/data/firmware", ""},
		{CatExports, "", contracts.ErrNotFound},
		{"bogus", "", contracts.ErrInvalid},
	}
	for _, tc := range tests {
		got, err := m.Resolve(tc.c)
		if tc.code != "" {
			var ce *contracts.Error
			if !errors.As(err, &ce) || ce.Code != tc.code {
				t.Errorf("%s: err=%v want %s", tc.c, err, tc.code)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q,%v want %q", tc.c, got, err, tc.want)
		}
	}
}

func TestManagerPolicies(t *testing.T) {
	m, _ := NewManager(baseConfig(newFakeFS(1, 0), &fakeMounter{}, nil))
	if err := m.SetPolicies([]Policy{
		{Category: CatFirmware, Protected: false, MaxAge: days(1)},
		{Category: CatLogs, MaxAge: days(7)},
	}); err != nil {
		t.Fatal(err)
	}
	fw, ok := m.Policy(CatFirmware)
	if !ok || !fw.Protected {
		t.Fatal("firmware must stay protected")
	}
	lg, _ := m.Policy(CatLogs)
	if lg.MaxAge != days(7) {
		t.Fatalf("logs policy not updated: %+v", lg)
	}
	pc, _ := m.Policy(CatPCAP)
	if pc != DefaultPolicies()[CatPCAP] {
		t.Fatal("untouched policy changed")
	}
	if err := m.SetPolicies([]Policy{{Category: CatLogs}, {Category: CatLogs}}); err == nil {
		t.Fatal("duplicate must fail")
	}
	if err := m.SetPolicies([]Policy{{Category: "x"}}); err == nil {
		t.Fatal("invalid must fail")
	}
	ps := m.Policies()
	if len(ps) != len(Categories()) || ps[0].Category != CatLogs {
		t.Fatalf("policies order %+v", ps)
	}
	if _, ok := m.Policy("nope"); ok {
		t.Fatal("unknown policy found")
	}
}

func TestMountAll(t *testing.T) {
	mnt := &fakeMounter{}
	cfg := baseConfig(newFakeFS(1, 0), mnt, nil)
	cfg.Targets = append(cfg.Targets, Target{ID: "nas", Kind: KindNFS, Source: "192.0.2.30:/export", MountPoint: "/mnt/nas"})
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.MountAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mnt.mounts, []string{"usb", "nas"}) {
		t.Fatalf("mounted %v", mnt.mounts)
	}
	if err := m.MountAll(context.Background()); err != nil || len(mnt.mounts) != 2 {
		t.Fatal("already-mounted targets must not be remounted")
	}
	_ = mnt.Unmount(context.Background(), "/mnt/usb")
	mnt.mountErr = errors.New("busy")
	if err := m.MountAll(context.Background()); err == nil || !strings.Contains(err.Error(), "usb") {
		t.Fatalf("want mount error, got %v", err)
	}
	mnt.checkErr = errors.New("agent down")
	if err := m.MountAll(context.Background()); err == nil {
		t.Fatal("want check error")
	}
}

func TestHealthAndEvents(t *testing.T) {
	fs := newFakeFS(1000, 100) // 10% used
	mnt := &fakeMounter{mounted: map[string]bool{"/mnt/usb": true}}
	rec := &eventRec{}
	m, err := NewManager(baseConfig(fs, mnt, rec))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	hs := m.Health(ctx)
	if len(hs) != 2 || hs[0].Status != HealthOK || hs[1].Status != HealthOK || hs[0].UsedPercent != 10 || !hs[1].Mounted || !hs[0].CheckedAt.Equal(t0) {
		t.Fatalf("bad health %+v", hs)
	}
	if len(rec.types()) != 0 {
		t.Fatal("ok on first check must not emit")
	}

	steps := []struct {
		name    string
		mod     func()
		status  [2]HealthStatus
		events  []string
		message string
	}{
		{"degraded", func() { fs.base = 870 }, [2]HealthStatus{HealthDegraded, HealthDegraded}, []string{EvStorageLowSpace, EvStorageLowSpace}, "degraded threshold"},
		{"steady", func() {}, [2]HealthStatus{HealthDegraded, HealthDegraded}, nil, ""},
		{"failing", func() { fs.base = 990 }, [2]HealthStatus{HealthFailing, HealthFailing}, []string{EvStorageLowSpace, EvStorageLowSpace}, "failing threshold"},
		{"unmounted", func() { fs.base = 100; delete(mnt.mounted, "/mnt/usb") }, [2]HealthStatus{HealthOK, HealthFailing}, []string{EvStorageRecovered, EvStorageUnhealthy}, ""},
		{"check err", func() { mnt.checkErr = errors.New("x") }, [2]HealthStatus{HealthOK, HealthFailing}, nil, ""},
		{"statfs err", func() { mnt.checkErr = nil; mnt.mounted["/mnt/usb"] = true; fs.usageErr = errors.New("eio") }, [2]HealthStatus{HealthFailing, HealthFailing}, []string{EvStorageUnhealthy}, ""},
		{"zero cap", func() { fs.usageErr = nil; fs.total = 0 }, [2]HealthStatus{HealthFailing, HealthFailing}, nil, ""},
	}
	for _, st := range steps {
		rec.reset()
		st.mod()
		hs := m.Health(ctx)
		if hs[0].Status != st.status[0] || hs[1].Status != st.status[1] {
			t.Fatalf("%s: statuses %s/%s (%s / %s)", st.name, hs[0].Status, hs[1].Status, hs[0].Message, hs[1].Message)
		}
		if got := rec.types(); !reflect.DeepEqual(got, st.events) {
			t.Fatalf("%s: events %v want %v", st.name, got, st.events)
		}
		if st.message != "" && !strings.Contains(hs[0].Message, st.message) {
			t.Fatalf("%s: message %q", st.name, hs[0].Message)
		}
	}
	// severities
	rec.reset()
	fs.total = 1000
	fs.base = 100
	m.Health(ctx)
	fs.base = 990
	m.Health(ctx)
	for _, ev := range rec.evs {
		if ev.Type == EvStorageLowSpace && ev.Severity != "critical" {
			t.Fatalf("failing low space should be critical: %+v", ev)
		}
	}
}

func TestScopesAndRunRetention(t *testing.T) {
	fs := newFakeFS(1<<40, 0)
	fs.add("/mnt/usb/logs/old.csl", 10, t0.Add(-365*day))
	fs.add("/mnt/usb/logs/new.csl", 10, t0.Add(-time.Hour))
	fs.add("/mnt/usb/logs/active.csl", 10, t0.Add(-365*day))
	fs.add("/var/lib/csd/data/firmware/fw.out", 10, t0.Add(-3650*day))
	rec := &eventRec{}
	cfg := baseConfig(fs, &fakeMounter{}, rec)
	cfg.InUse = func(p string) bool { return strings.HasSuffix(p, "active.csl") }
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sc := m.Scopes()
	if len(sc) != 3 || sc[0].TargetID != "sd" || sc[0].Category != CatFirmware || sc[1].Dir != "/mnt/usb/logs" {
		t.Fatalf("scopes %+v", sc)
	}
	rep, err := m.RunRetention(context.Background(), true)
	if err != nil || !rep.DryRun || len(rep.Actions) != 1 || rep.Actions[0].Path != "/mnt/usb/logs/old.csl" || rep.SkippedProtected != 1 || rep.SkippedInUse != 1 {
		t.Fatalf("dry run %v %+v", err, rep)
	}
	if len(fs.removed) != 0 || len(rec.evs) != 0 {
		t.Fatal("dry run must not delete or emit")
	}
	rep, err = m.RunRetention(context.Background(), false)
	if err != nil || rep.DryRun || rep.FreedBytes != 10 {
		t.Fatalf("apply %v %+v", err, rep)
	}
	if fs.has("/mnt/usb/logs/old.csl") || !fs.has("/var/lib/csd/data/firmware/fw.out") || !fs.has("/mnt/usb/logs/active.csl") {
		t.Fatal("wrong files deleted")
	}
	if got := rec.types(); !reflect.DeepEqual(got, []string{EvRetentionPurged, EvRetentionSummary}) {
		t.Fatalf("events %v", got)
	}

	m.runMu.Lock()
	_, err = m.RunRetention(context.Background(), true)
	m.runMu.Unlock()
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrConflict {
		t.Fatalf("concurrent run: %v", err)
	}
}

func TestScopesSkipsMissingPolicy(t *testing.T) {
	m, _ := NewManager(baseConfig(newFakeFS(1, 0), &fakeMounter{}, nil))
	m.mu.Lock()
	delete(m.policies, CatLogs)
	m.mu.Unlock()
	for _, s := range m.Scopes() {
		if s.Category == CatLogs {
			t.Fatal("scope without policy")
		}
	}
}
