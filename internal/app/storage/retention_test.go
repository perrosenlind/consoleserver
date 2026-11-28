package storage

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func paths(r Report) []string {
	out := []string{}
	for _, a := range r.Actions {
		out = append(out, a.Path)
	}
	return out
}

func reasons(r Report) map[string]Reason {
	out := map[string]Reason{}
	for _, a := range r.Actions {
		out[a.Path] = a.Reason
	}
	return out
}

func days(n int) contracts.Duration { return contracts.Duration(time.Duration(n) * day) }

func TestPlanMaxAge(t *testing.T) {
	fs := newFakeFS(1<<40, 0)
	fs.add("/d/logs/old1", 10, t0.Add(-40*day))
	fs.add("/d/logs/old2", 20, t0.Add(-31*day))
	fs.add("/d/logs/new", 30, t0.Add(-29*day))
	fs.add("/d/logs/edge", 5, t0.Add(-30*day)) // exactly at cutoff: kept
	e := &Engine{FS: fs, Clock: fixedClock(t0)}
	rep, err := e.Plan(context.Background(), []Scope{{Category: CatLogs, TargetID: "sd", Dir: "/d/logs", Policy: Policy{Category: CatLogs, MaxAge: days(30)}}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := paths(rep), []string{"/d/logs/old1", "/d/logs/old2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if rep.FreedBytes != 30 || !rep.DryRun || !rep.GeneratedAt.Equal(t0) {
		t.Fatalf("bad report %+v", rep)
	}
	for _, a := range rep.Actions {
		if a.Reason != ReasonMaxAge || a.Category != CatLogs || a.TargetID != "sd" {
			t.Fatalf("bad action %+v", a)
		}
	}
	if len(fs.removed) != 0 {
		t.Fatal("Plan must not delete")
	}
}

func TestPlanQuota(t *testing.T) {
	fs := newFakeFS(1<<40, 0)
	fs.add("/d/pcap/a", 100, t0.Add(-3*time.Hour))
	fs.add("/d/pcap/b", 100, t0.Add(-2*time.Hour))
	fs.add("/d/pcap/c", 100, t0.Add(-1*time.Hour))
	e := &Engine{FS: fs, Clock: fixedClock(t0)}
	rep, err := e.Plan(context.Background(), []Scope{{Category: CatPCAP, TargetID: "sd", Dir: "/d/pcap", Policy: Policy{Category: CatPCAP, QuotaBytes: 150}}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := paths(rep), []string{"/d/pcap/a", "/d/pcap/b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if reasons(rep)["/d/pcap/a"] != ReasonQuota {
		t.Fatal("reason should be quota")
	}
}

func TestPlanMaxAgeThenQuota(t *testing.T) {
	fs := newFakeFS(1<<40, 0)
	fs.add("/d/x/old", 100, t0.Add(-10*day))
	fs.add("/d/x/mid", 100, t0.Add(-2*time.Hour))
	fs.add("/d/x/new", 100, t0.Add(-1*time.Hour))
	e := &Engine{FS: fs, Clock: fixedClock(t0)}
	rep, _ := e.Plan(context.Background(), []Scope{{Category: CatExports, TargetID: "sd", Dir: "/d/x", Policy: Policy{Category: CatExports, MaxAge: days(1), QuotaBytes: 100}}})
	want := map[string]Reason{"/d/x/old": ReasonMaxAge, "/d/x/mid": ReasonQuota}
	if got := reasons(rep); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestPlanDiskPressureAcrossCategories(t *testing.T) {
	// total 1000, base 500 + files 400 => 90% used
	fs := newFakeFS(1000, 500)
	fs.add("/d/logs/l1", 100, t0.Add(-5*time.Hour))
	fs.add("/d/pcap/p1", 100, t0.Add(-4*time.Hour))
	fs.add("/d/logs/l2", 100, t0.Add(-3*time.Hour))
	fs.add("/d/pcap/p2", 100, t0.Add(-2*time.Hour))
	e := &Engine{FS: fs, Clock: fixedClock(t0)}
	scopes := []Scope{
		{Category: CatLogs, TargetID: "sd", Dir: "/d/logs", Policy: Policy{Category: CatLogs, PurgeAboveDiskPercent: 75}},
		{Category: CatPCAP, TargetID: "sd", Dir: "/d/pcap", Policy: Policy{Category: CatPCAP, PurgeAboveDiskPercent: 75}},
	}
	rep, err := e.Plan(context.Background(), scopes)
	if err != nil {
		t.Fatal(err)
	}
	// 90% -> purge l1 (80%) -> purge p1 (70%) -> stop
	if got, want := paths(rep), []string{"/d/logs/l1", "/d/pcap/p1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, a := range rep.Actions {
		if a.Reason != ReasonDiskPressure {
			t.Fatal("reason should be disk_pressure")
		}
	}
}

func TestPlanDiskPressurePerCategoryThreshold(t *testing.T) {
	fs := newFakeFS(1000, 500)
	fs.add("/d/logs/l1", 100, t0.Add(-5*time.Hour)) // logs only purge above 95%
	fs.add("/d/pcap/p1", 100, t0.Add(-4*time.Hour))
	fs.add("/d/pcap/p2", 100, t0.Add(-3*time.Hour))
	fs.add("/d/pcap/p3", 100, t0.Add(-2*time.Hour))
	e := &Engine{FS: fs, Clock: fixedClock(t0)}
	scopes := []Scope{
		{Category: CatLogs, TargetID: "sd", Dir: "/d/logs", Policy: Policy{Category: CatLogs, PurgeAboveDiskPercent: 95}},
		{Category: CatPCAP, TargetID: "sd", Dir: "/d/pcap", Policy: Policy{Category: CatPCAP, PurgeAboveDiskPercent: 70}},
	}
	rep, _ := e.Plan(context.Background(), scopes)
	if got, want := paths(rep), []string{"/d/pcap/p1", "/d/pcap/p2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestPlanDiskPressureAccountsForEarlierActions(t *testing.T) {
	fs := newFakeFS(1000, 500)
	fs.add("/d/logs/ancient", 300, t0.Add(-100*day)) // removed by max age first -> 70%
	fs.add("/d/logs/new", 100, t0.Add(-time.Hour))
	e := &Engine{FS: fs, Clock: fixedClock(t0)}
	rep, _ := e.Plan(context.Background(), []Scope{{Category: CatLogs, TargetID: "sd", Dir: "/d/logs", Policy: Policy{Category: CatLogs, MaxAge: days(30), PurgeAboveDiskPercent: 80}}})
	if got, want := paths(rep), []string{"/d/logs/ancient"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestPlanProtectedNeverPurged(t *testing.T) {
	fs := newFakeFS(1000, 900) // 100% full with files
	fs.add("/d/firmware/fw.bin", 50, t0.Add(-1000*day))
	fs.add("/d/uploads/u", 50, t0.Add(-1000*day))
	fs.add("/d/backups/b", 10, t0.Add(-1000*day))
	aggressive := func(c Category, protected bool) Policy {
		return Policy{Category: c, MaxAge: days(1), QuotaBytes: 1, PurgeAboveDiskPercent: 1, Protected: protected}
	}
	scopes := []Scope{
		// firmware/uploads configured as NOT protected: forced protection wins
		{Category: CatFirmware, TargetID: "sd", Dir: "/d/firmware", Policy: aggressive(CatFirmware, false)},
		{Category: CatUploads, TargetID: "sd", Dir: "/d/uploads", Policy: aggressive(CatUploads, false)},
		{Category: CatBackups, TargetID: "sd", Dir: "/d/backups", Policy: aggressive(CatBackups, true)},
	}
	e := &Engine{FS: fs, Clock: fixedClock(t0)}
	rep, err := e.Plan(context.Background(), scopes)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Actions) != 0 {
		t.Fatalf("protected files planned for deletion: %v", paths(rep))
	}
	if rep.SkippedProtected != 3 || rep.SkippedProtectedBytes != 110 {
		t.Fatalf("skipped=%d bytes=%d", rep.SkippedProtected, rep.SkippedProtectedBytes)
	}
}

func TestPlanInUseAndDedupeAndDeterminism(t *testing.T) {
	fs := newFakeFS(1<<40, 0)
	same := t0.Add(-10 * day)
	fs.add("/d/logs/c", 1, same)
	fs.add("/d/logs/a", 1, same)
	fs.add("/d/logs/b", 1, same)
	fs.add("/d/logs/active", 1, same)
	e := &Engine{FS: fs, Clock: fixedClock(t0), InUse: func(p string) bool { return p == "/d/logs/active" }}
	sc := Scope{Category: CatLogs, TargetID: "sd", Dir: "/d/logs", Policy: Policy{Category: CatLogs, MaxAge: days(1)}}
	var first []string
	for i := 0; i < 5; i++ {
		// the same dir listed twice must not produce duplicate actions
		rep, err := e.Plan(context.Background(), []Scope{sc, sc})
		if err != nil {
			t.Fatal(err)
		}
		got := paths(rep)
		if want := []string{"/d/logs/a", "/d/logs/b", "/d/logs/c"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v want %v", got, want)
		}
		if rep.SkippedInUse != 1 {
			t.Fatalf("skipped in use %d", rep.SkippedInUse)
		}
		if i == 0 {
			first = got
		} else if !reflect.DeepEqual(first, got) {
			t.Fatal("non-deterministic plan")
		}
	}
}

func TestPlanErrorsAndTruncation(t *testing.T) {
	fs := newFakeFS(1000, 0)
	fs.listErr["/d/bad"] = errors.New("io error")
	fs.add("/d/logs/1", 1, t0.Add(-10*day))
	fs.add("/d/logs/2", 1, t0.Add(-10*day))
	fs.add("/d/logs/3", 1, t0.Add(-10*day))
	e := &Engine{FS: fs, Clock: fixedClock(t0), MaxFiles: 2}
	rep, err := e.Plan(context.Background(), []Scope{
		{Category: CatPCAP, TargetID: "sd", Dir: "/d/bad", Policy: Policy{Category: CatPCAP, MaxAge: days(1)}},
		{Category: CatLogs, TargetID: "sd", Dir: "/d/logs", Policy: Policy{Category: CatLogs, MaxAge: days(1)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Errors) != 1 || len(rep.Truncated) != 1 || rep.Truncated[0] != "/d/logs" || len(rep.Actions) != 2 {
		t.Fatalf("bad report %+v", rep)
	}

	fs.usageErr = errors.New("statfs")
	rep, _ = e.Plan(context.Background(), []Scope{{Category: CatLogs, TargetID: "sd", Dir: "/d/logs", Policy: Policy{Category: CatLogs, PurgeAboveDiskPercent: 1}}})
	if len(rep.Errors) != 1 || len(rep.Actions) != 0 {
		t.Fatalf("usage error not reported: %+v", rep)
	}

	fs.usageErr = nil
	fs.total = 0 // unknown capacity: disk pressure skipped
	rep, _ = e.Plan(context.Background(), []Scope{{Category: CatLogs, TargetID: "sd", Dir: "/d/logs", Policy: Policy{Category: CatLogs, PurgeAboveDiskPercent: 1}}})
	if len(rep.Errors) != 0 || len(rep.Actions) != 0 {
		t.Fatalf("zero total: %+v", rep)
	}
}

func TestPlanCanceledAndNoFS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := &Engine{FS: newFakeFS(1, 0)}
	if _, err := e.Plan(ctx, []Scope{{Category: CatLogs, Dir: "/x"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("want canceled, got %v", err)
	}
	if _, err := (&Engine{}).Plan(context.Background(), nil); err == nil {
		t.Fatal("nil FS must error")
	}
	if _, err := (&Engine{}).Apply(context.Background(), Report{}); err == nil {
		t.Fatal("nil FS must error")
	}
}

func TestEngineDefaultClock(t *testing.T) {
	e := &Engine{FS: newFakeFS(1, 0)}
	before := time.Now().Add(-time.Second)
	rep, _ := e.Plan(context.Background(), nil)
	if rep.GeneratedAt.Before(before) || rep.Actions == nil {
		t.Fatalf("bad default clock / actions: %+v", rep)
	}
}

func TestApply(t *testing.T) {
	fs := newFakeFS(1<<40, 0)
	for _, p := range []string{"/d/logs/a", "/d/logs/b", "/d/logs/c", "/d/logs/d"} {
		fs.add(p, 10, t0.Add(-10*day))
	}
	fs.removeErr["/d/logs/c"] = errors.New("permission denied")
	rec := &eventRec{}
	inUse := map[string]bool{}
	e := &Engine{FS: fs, Clock: fixedClock(t0), Events: rec, InUse: func(p string) bool { return inUse[p] }, MaxPurgeEvents: 1}
	plan, err := e.Plan(context.Background(), []Scope{{Category: CatLogs, TargetID: "sd", Dir: "/d/logs", Policy: Policy{Category: CatLogs, MaxAge: days(1)}}})
	if err != nil || len(plan.Actions) != 4 {
		t.Fatalf("plan %v %+v", err, plan)
	}
	// Firmware action smuggled into a report must still be refused.
	plan.Actions = append(plan.Actions, Action{Path: "/d/firmware/fw", Category: CatFirmware, Size: 1})
	fs.add("/d/firmware/fw", 1, t0)
	inUse["/d/logs/d"] = true // became active after planning
	rep, err := e.Apply(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DryRun || rep.FreedBytes != 20 {
		t.Fatalf("bad applied report %+v", rep)
	}
	if !fs.has("/d/logs/c") || !fs.has("/d/logs/d") || fs.has("/d/logs/a") || fs.has("/d/logs/b") || !fs.has("/d/firmware/fw") {
		t.Fatalf("wrong files removed: %v", fs.removed)
	}
	byPath := map[string]Action{}
	for _, a := range rep.Actions {
		byPath[a.Path] = a
	}
	if !byPath["/d/logs/a"].Done || byPath["/d/logs/c"].Error == "" || byPath["/d/logs/d"].Error != "in use" || byPath["/d/firmware/fw"].Error != "protected category" {
		t.Fatalf("bad action states %+v", rep.Actions)
	}
	if len(rep.Errors) != 1 || rep.SkippedInUse != 1 {
		t.Fatalf("errors=%v skippedInUse=%d", rep.Errors, rep.SkippedInUse)
	}
	// MaxPurgeEvents=1: one purged event + summary
	if got, want := rec.types(), []string{EvRetentionPurged, EvRetentionSummary}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events %v want %v", got, want)
	}
	sum := rec.evs[1]
	if sum.Category != EventCategory || sum.Severity != "warning" || sum.Data["purged"] != 2 || sum.Source != contracts.SourceSystem || sum.ID == "" {
		t.Fatalf("bad summary %+v", sum)
	}
	if plan.Actions[0].Done {
		t.Fatal("Apply must not mutate the plan")
	}
}

func TestApplyCanceled(t *testing.T) {
	fs := newFakeFS(1<<40, 0)
	fs.add("/d/a", 1, t0)
	e := &Engine{FS: fs, Clock: fixedClock(t0), Events: EventSinkFunc(func(contracts.Event) {})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := e.Apply(ctx, Report{Actions: []Action{{Path: "/d/a", Category: CatLogs}}})
	if !errors.Is(err, context.Canceled) || rep.Actions[0].Error != "canceled" || !fs.has("/d/a") {
		t.Fatalf("err=%v rep=%+v", err, rep)
	}
}

func TestApplyDefaultEventCapAndSink(t *testing.T) {
	fs := newFakeFS(1<<40, 0)
	var plan Report
	for i := 0; i < DefaultMaxPurgeEvents+5; i++ {
		p := "/d/f" + string(rune('A'+i%26)) + string(rune('a'+i/26))
		fs.add(p, 1, t0)
		plan.Actions = append(plan.Actions, Action{Path: p, Category: CatLogs, Size: 1})
	}
	n := 0
	e := &Engine{FS: fs, Events: EventSinkFunc(func(ev contracts.Event) {
		if ev.Type == EvRetentionPurged {
			n++
		}
	})}
	rep, err := e.Apply(context.Background(), plan)
	if err != nil || rep.FreedBytes != int64(DefaultMaxPurgeEvents+5) {
		t.Fatalf("err=%v freed=%d", err, rep.FreedBytes)
	}
	if n != DefaultMaxPurgeEvents {
		t.Fatalf("purged events %d want cap %d", n, DefaultMaxPurgeEvents)
	}
}

func TestSortFiles(t *testing.T) {
	fs := []FileInfo{{Path: "b", ModTime: t0}, {Path: "a", ModTime: t0}, {Path: "z", ModTime: t0.Add(-time.Second)}}
	sortFiles(fs)
	if fs[0].Path != "z" || fs[1].Path != "a" || fs[2].Path != "b" {
		t.Fatalf("bad order %+v", fs)
	}
}

func TestNewEventUniqueIDs(t *testing.T) {
	a := newEvent(t0, "info", "x", "m", nil)
	b := newEvent(t0, "info", "x", "m", nil)
	if a.ID == b.ID {
		t.Fatal("event ids must be unique")
	}
}
