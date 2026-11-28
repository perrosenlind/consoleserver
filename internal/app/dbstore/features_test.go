package dbstore

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/notify"
	"github.com/perrosenlind/consoleserver/internal/app/script"
	"github.com/perrosenlind/consoleserver/internal/app/storage"
	"github.com/perrosenlind/consoleserver/internal/app/transfer"
	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestTriggerStore(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	s := NewTriggerStore(d)
	if l, err := s.LoadTriggers(ctx); err != nil || len(l) != 0 {
		t.Fatalf("empty load: %v %v", l, err)
	}
	tr := trigger.Trigger{ID: "trg_0001", Name: "panic", Enabled: true, Severity: "critical",
		Condition: trigger.Condition{Type: "regex", Pattern: "Kernel panic"}, CreatedAt: t0, UpdatedAt: t0}
	if err := s.SaveTrigger(ctx, tr); err != nil {
		t.Fatal(err)
	}
	tr.Enabled, tr.Description = false, "edited"
	if err := s.SaveTrigger(ctx, tr); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveTrigger(ctx, trigger.Trigger{ID: "trg_0002", Name: "link"}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, s.SaveTrigger(ctx, trigger.Trigger{Name: "no id"}), contracts.ErrInvalid)
	// Deleting an unsaved (built-in) trigger is fine.
	if err := s.DeleteTrigger(ctx, "trg_builtin"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTrigger(ctx, "trg_0002"); err != nil {
		t.Fatal(err)
	}

	d.Close()
	s = NewTriggerStore(reopen(t, path))
	l, err := s.LoadTriggers(ctx)
	if err != nil || len(l) != 1 {
		t.Fatalf("after restart: %+v %v", l, err)
	}
	got := l[0]
	if got.ID != "trg_0001" || got.Enabled || got.Description != "edited" || got.Condition.Pattern != "Kernel panic" || !got.CreatedAt.Equal(t0) {
		t.Fatalf("round trip: %+v", got)
	}
	s.t.d.Close()
	if _, err := s.LoadTriggers(ctx); err == nil {
		t.Fatal("closed: want error")
	}
}

func TestNotifyStore(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	s := NewNotifyStore(d)
	ts, rs, err := s.Load(ctx)
	if err != nil || len(ts) != 0 || len(rs) != 0 {
		t.Fatalf("empty: %v %v %v", ts, rs, err)
	}
	wh := notify.Target{ID: "ntg_a", Name: "hook", Type: notify.TypeWebhook, Enabled: true,
		Webhook: &notify.Webhook{URL: "https://hooks.example.org/x", TokenRef: "vault:hook-token",
			Headers: map[string]string{"X-Env": "lab"}}, CreatedAt: t0}
	if err := s.SaveTarget(ctx, wh); err != nil {
		t.Fatal(err)
	}
	nt := notify.Target{ID: "ntg_b", Name: "ntfy", Type: notify.TypeNtfy, Ntfy: &notify.Ntfy{Server: "https://ntfy.example.org", Topic: "csd"}}
	if err := s.SaveTarget(ctx, nt); err != nil {
		t.Fatal(err)
	}
	// Secret-looking keys with values are rejected by the table (a header
	// named "Token" carries a secret value).
	bad := wh
	bad.ID, bad.Webhook = "ntg_bad", &notify.Webhook{URL: "https://hooks.example.org/y", Headers: map[string]string{"Token": "s3cret"}}
	wantCode(t, s.SaveTarget(ctx, bad), contracts.ErrInvalid)
	// ...also on replace of an existing target.
	bad.ID = "ntg_a"
	wantCode(t, s.SaveTarget(ctx, bad), contracts.ErrInvalid)

	for i, r := range []notify.Route{
		{ID: "nrt_2", Name: "health", Enabled: true, Targets: []string{"ntg_b"}},
		{ID: "nrt_1", Name: "all", Targets: []string{"ntg_a"}},
		{ID: "nrt_2", Name: "health2", Enabled: true, Targets: []string{"ntg_a", "ntg_b"}},
	} {
		if err := s.SaveRoute(ctx, r); err != nil {
			t.Fatalf("route %d: %v", i, err)
		}
	}
	wantCode(t, s.SaveRoute(ctx, notify.Route{}), contracts.ErrInvalid)
	if err := s.DeleteRoute(ctx, "nrt_missing"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTarget(ctx, "ntg_missing"); err != nil {
		t.Fatal(err)
	}

	d.Close()
	d = reopen(t, path)
	s = NewNotifyStore(d)
	ts, rs, err = s.Load(ctx)
	if err != nil || len(ts) != 2 || len(rs) != 2 {
		t.Fatalf("restart: %d %d %v", len(ts), len(rs), err)
	}
	if ts[0].Webhook.TokenRef != "vault:hook-token" || ts[0].Webhook.Headers["X-Env"] != "lab" || ts[1].Ntfy.Topic != "csd" {
		t.Fatalf("targets: %+v", ts)
	}
	if rs[0].ID != "nrt_1" || rs[1].Name != "health2" || len(rs[1].Targets) != 2 {
		t.Fatalf("routes: %+v", rs)
	}
	if err := s.DeleteRoute(ctx, "nrt_1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTarget(ctx, "ntg_a"); err != nil {
		t.Fatal(err)
	}
	ts, rs, _ = s.Load(ctx)
	if len(ts) != 1 || len(rs) != 1 {
		t.Fatalf("after delete: %d %d", len(ts), len(rs))
	}

	// Route cap.
	for i := len(rs); i < notify.MaxRoutes; i++ {
		if err := s.SaveRoute(ctx, notify.Route{ID: fmt.Sprintf("nrt_x%03d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	wantCode(t, s.SaveRoute(ctx, notify.Route{ID: "nrt_over"}), contracts.ErrResourceLimit)
	if err := s.SaveRoute(ctx, notify.Route{ID: "nrt_2", Name: "replace at cap"}); err != nil {
		t.Fatal(err)
	}

	// Corrupt routes blob and closed db surface errors.
	if err := d.Settings().Set(ctx, KeyNotifyRoutes, "not a list"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Load(ctx); err == nil {
		t.Fatal("corrupt routes: want error")
	}
	if err := s.SaveRoute(ctx, notify.Route{ID: "nrt_y"}); err == nil {
		t.Fatal("corrupt routes: want error")
	}
	if err := s.DeleteRoute(ctx, "nrt_y"); err == nil {
		t.Fatal("corrupt routes: want error")
	}
	d.Close()
	if _, _, err := s.Load(ctx); err == nil {
		t.Fatal("closed: want error")
	}
}

func TestScriptStore(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	s := NewScriptStore(d)
	for _, sc := range []script.Script{
		{ID: "scr_2", Name: "beta", Language: script.LangShell, Body: "echo b", CreatedAt: t0},
		{ID: "scr_1", Name: "alpha", Language: script.LangPython, Body: "print(1)", Tags: []string{"x"}},
		{ID: "scr_3", Name: "alpha", Language: script.LangShell, Body: "echo a"},
	} {
		if err := s.Put(ctx, sc); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Put(ctx, script.Script{ID: "scr_2", Name: "beta", Language: script.LangShell, Body: "echo B"}); err != nil {
		t.Fatal(err)
	}
	l, err := s.List(ctx)
	if err != nil || !eq(ids(l, func(x script.Script) string { return x.ID }), []string{"scr_1", "scr_3", "scr_2"}) {
		t.Fatalf("list order: %v %v", l, err)
	}
	g, err := s.Get(ctx, "scr_2")
	if err != nil || g.Body != "echo B" {
		t.Fatalf("get: %+v %v", g, err)
	}
	_, err = s.Get(ctx, "nope")
	wantCode(t, err, contracts.ErrNotFound)
	wantCode(t, s.Delete(ctx, "nope"), contracts.ErrNotFound)
	if err := s.Delete(ctx, "scr_3"); err != nil {
		t.Fatal(err)
	}

	d.Close()
	d = reopen(t, path)
	s = NewScriptStore(d)
	l, _ = s.List(ctx)
	if len(l) != 2 || l[0].Tags[0] != "x" {
		t.Fatalf("restart: %+v", l)
	}
	// Library cap mirrors script.MemStore.
	for i := len(l); i < script.MaxScripts; i++ {
		if err := s.Put(ctx, script.Script{ID: fmt.Sprintf("scr_n%04d", i), Name: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	wantCode(t, s.Put(ctx, script.Script{ID: "scr_over", Name: "n"}), contracts.ErrResourceLimit)
	if err := s.Put(ctx, script.Script{ID: "scr_1", Name: "replace at cap"}); err != nil {
		t.Fatal(err)
	}
	// Corrupt row.
	if _, err := d.ExecContext(ctx, "UPDATE scripts SET body = '{\"name\": 5}' WHERE id = 'scr_1'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "scr_1"); err == nil {
		t.Fatal("corrupt: want error")
	}
	d.Close()
	if _, err := s.List(ctx); err == nil {
		t.Fatal("closed: want error")
	}
}

func TestTransferStore(t *testing.T) {
	d, path := openDB(t)
	s := NewTransferStore(d)
	if l, err := s.LoadServers(); err != nil || l != nil {
		t.Fatalf("empty: %v %v", l, err)
	}
	cfgs := []transfer.ServerConfig{{Name: "tftp-lab", Protocol: "tftp", Port: 69, Persistent: true,
		Users: []transfer.ServerUser{{Username: "ops", PasswordRef: "vault:ops"}}, Duration: contracts.Duration(time.Hour)}}
	if err := s.SaveServers(cfgs); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d = reopen(t, path)
	s = NewTransferStore(d)
	l, err := s.LoadServers()
	if err != nil || len(l) != 1 || l[0].Name != "tftp-lab" || l[0].Users[0].PasswordRef != "vault:ops" || l[0].Duration != contracts.Duration(time.Hour) {
		t.Fatalf("restart: %+v %v", l, err)
	}
	if err := s.SaveServers(nil); err != nil {
		t.Fatal(err)
	}
	if l, err := s.LoadServers(); err != nil || l == nil || len(l) != 0 {
		t.Fatalf("cleared: %v %v", l, err)
	}
	wantCode(t, s.SaveServers(make([]transfer.ServerConfig, MaxTransferServices+1)), contracts.ErrResourceLimit)
	d.Close()
	if _, err := s.LoadServers(); err == nil {
		t.Fatal("closed: want error")
	}
}

func TestStorageStore(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	s := NewStorageStore(d)
	cfg := storage.Config{Targets: []storage.Target{{ID: "default", Kind: "local", MountPoint: "/var/lib/csd"}}}
	if err := s.LoadInto(ctx, &cfg); err != nil || len(cfg.Targets) != 1 || cfg.Routes != nil {
		t.Fatalf("unset keys must not touch cfg: %+v %v", cfg, err)
	}
	if err := s.SaveTargets(ctx, []storage.Target{{ID: "usb1", Kind: "usb", MountPoint: "/mnt/usb1", Source: "LABEL=CSD"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRoutes(ctx, []storage.Route{{Category: storage.CatPCAP, TargetID: "usb1"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePolicies(ctx, []storage.Policy{{Category: storage.CatLogs, MaxAge: contracts.Duration(24 * time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d = reopen(t, path)
	s = NewStorageStore(d)
	var got storage.Config
	if err := s.LoadInto(ctx, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Targets) != 1 || got.Targets[0].ID != "usb1" || got.Routes[0].TargetID != "usb1" || got.Policies[0].MaxAge != contracts.Duration(24*time.Hour) {
		t.Fatalf("restart: %+v", got)
	}
	if err := s.SaveRoutes(ctx, nil); err != nil {
		t.Fatal(err)
	}
	_ = s.LoadInto(ctx, &got)
	if got.Routes == nil || len(got.Routes) != 0 {
		t.Fatalf("cleared routes: %+v", got.Routes)
	}
	wantCode(t, s.SaveTargets(ctx, make([]storage.Target, MaxStorageItems+1)), contracts.ErrResourceLimit)
	for _, key := range []string{KeyStorageTargets, KeyStorageRoutes, KeyStoragePolicies} {
		if err := d.Settings().Set(ctx, key, 7); err != nil {
			t.Fatal(err)
		}
		if err := s.LoadInto(ctx, &got); err == nil {
			t.Fatalf("corrupt %s: want error", key)
		}
		_ = d.Settings().Delete(ctx, key)
	}
}

func TestEventPruneErrors(t *testing.T) {
	s, _ := newEventStore(t)
	s.d.Close()
	if _, err := s.Prune(context.Background(), t0); err == nil {
		t.Fatal("closed: want error")
	}
}

func TestEventOpenBadMark(t *testing.T) {
	ctx := context.Background()
	d, _ := openDB(t)
	if err := d.Settings().Set(ctx, KeyEventSeq, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEventStore(ctx, d, Options{}); err == nil {
		t.Fatal("bad mark: want error")
	}
}
