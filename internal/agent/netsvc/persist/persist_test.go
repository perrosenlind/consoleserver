package persist_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const path = "/var/lib/csd/netsvc/services.json"

func open(t *testing.T, fs *systest.FS) *persist.Store {
	t.Helper()
	s, err := persist.Open(fs, path, systest.NewClock())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStoreCRUDAndReload(t *testing.T) {
	fs := systest.NewFS()
	s := open(t, fs)
	if err := s.Put("nat", "n1", true, map[string]string{"from": "eth1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("dnsmasq", "d1", false, map[string]int{"x": 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("nat", "n1", false, map[string]string{"from": "eth2"}); err != nil {
		t.Fatal(err)
	}
	sp, ok := s.Get("nat", "n1")
	if !ok || sp.Persistent || !strings.Contains(string(sp.Config), "eth2") || sp.UpdatedAt.IsZero() {
		t.Fatalf("get %+v", sp)
	}
	if _, ok := s.Get("nat", "nope"); ok {
		t.Fatal("unexpected")
	}
	if got := s.List(""); len(got) != 2 || got[0].Key() != "dnsmasq/d1" {
		t.Fatalf("list %+v", got)
	}
	if got := s.List("nat"); len(got) != 1 {
		t.Fatalf("list nat %+v", got)
	}
	if fs.Mode(path) != 0o600 {
		t.Fatal("mode")
	}
	s2 := open(t, fs)
	if len(s2.List("")) != 2 {
		t.Fatal("reload")
	}
	if err := s2.Delete("nat", "n1"); err != nil {
		t.Fatal(err)
	}
	if err := s2.Delete("nat", "n1"); err != nil {
		t.Fatal("delete missing")
	}
	if len(open(t, fs).List("")) != 1 {
		t.Fatal("delete not saved")
	}
}

func TestStoreErrors(t *testing.T) {
	fs := systest.NewFS()
	fs.Set(path, "{not json")
	if _, err := persist.Open(fs, path, nil); err == nil {
		t.Fatal("want decode error")
	}
	fs = systest.NewFS()
	s, err := persist.Open(fs, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put("k", "a", true, make(chan int)); err == nil {
		t.Fatal("want marshal error")
	}
	_ = s.Put("k", "keep", true, 1)
	fs.FailWrite[path] = errors.New("disk full")
	if err := s.Put("k", "new", true, 1); err == nil {
		t.Fatal("want write error")
	}
	if _, ok := s.Get("k", "new"); ok {
		t.Fatal("failed put must roll back")
	}
	if err := s.Put("k", "keep", false, 2); err == nil {
		t.Fatal("want write error")
	}
	if sp, _ := s.Get("k", "keep"); !sp.Persistent {
		t.Fatal("failed replace must roll back")
	}
	if err := s.Delete("k", "keep"); err == nil {
		t.Fatal("want delete write error")
	}
	if _, ok := s.Get("k", "keep"); !ok {
		t.Fatal("failed delete must roll back")
	}
}

func TestStoreLimit(t *testing.T) {
	s := open(t, systest.NewFS())
	for i := 0; i < persist.MaxSpecs; i++ {
		if err := s.Put("k", fmt.Sprint(i), false, i); err != nil {
			t.Fatal(err)
		}
	}
	err := s.Put("k", "overflow", false, 1)
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrResourceLimit {
		t.Fatalf("want resource limit, got %v", err)
	}
	if err := s.Put("k", "0", true, 1); err != nil {
		t.Fatalf("replace at limit: %v", err)
	}
}

type rec struct {
	calls *[]string
	fail  bool
}

func (r rec) Restore(_ context.Context, s persist.Spec) error {
	*r.calls = append(*r.calls, "restore "+s.Key())
	if r.fail {
		return errors.New("boom")
	}
	return nil
}

func (r rec) Cleanup(_ context.Context, s persist.Spec) error {
	*r.calls = append(*r.calls, "cleanup "+s.Key())
	if r.fail {
		return errors.New("boom")
	}
	return nil
}

func TestReconcile(t *testing.T) {
	fs := systest.NewFS()
	s := open(t, fs)
	_ = s.Put("dnsmasq", "lab", true, 1)
	_ = s.Put("nat", "up", true, 1)
	_ = s.Put("pcap", "tmp", false, 1)
	_ = s.Put("wifiap", "ap", true, 1)
	_ = s.Put("unknown", "u", true, 1)
	_ = s.Put("orphan", "o", false, 1)
	var calls []string
	r := persist.Reconciler{
		Store: s,
		Order: []string{"nat", "dnsmasq"},
		Restorers: map[string]persist.Restorer{
			"dnsmasq": rec{calls: &calls},
			"nat":     rec{calls: &calls},
			"pcap":    rec{calls: &calls, fail: true},
			"wifiap":  rec{calls: &calls, fail: true},
		},
	}
	res, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"restore nat/up", "restore dnsmasq/lab", "cleanup pcap/tmp", "restore wifiap/ap"}
	if strings.Join(calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls %v", calls)
	}
	if strings.Join(res.Restored, ",") != "nat/up,dnsmasq/lab" {
		t.Fatalf("restored %v", res.Restored)
	}
	if strings.Join(res.Removed, ",") != "orphan/o,pcap/tmp" {
		t.Fatalf("removed %v", res.Removed)
	}
	if res.Failed["wifiap/ap"] != "boom" || !strings.Contains(res.Failed["unknown/u"], "no restorer") {
		t.Fatalf("failed %v", res.Failed)
	}
	// Temporary specs are gone from disk; persistent remain.
	if _, ok := open(t, fs).Get("pcap", "tmp"); ok {
		t.Fatal("temporary spec survived")
	}
	if _, ok := open(t, fs).Get("nat", "up"); !ok {
		t.Fatal("persistent spec removed")
	}
	b, _ := json.Marshal(res)
	if !strings.Contains(string(b), `"restored"`) {
		t.Fatal(string(b))
	}
}

func TestReconcileEdgeCases(t *testing.T) {
	if _, err := (&persist.Reconciler{}).Reconcile(context.Background()); err == nil {
		t.Fatal("want no-store error")
	}
	fs := systest.NewFS()
	s := open(t, fs)
	_ = s.Put("nat", "a", true, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&persist.Reconciler{Store: s}).Reconcile(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("want canceled, got %v", err)
	}
	res, err := (&persist.Reconciler{Store: open(t, systest.NewFS())}).Reconcile(context.Background())
	if err != nil || res.Failed != nil {
		t.Fatalf("empty: %+v %v", res, err)
	}
	// Delete failure of a temporary spec is reported.
	_ = s.Put("tmp", "t", false, 1)
	fs.FailWrite[path] = errors.New("ro")
	res, _ = (&persist.Reconciler{Store: s, Restorers: map[string]persist.Restorer{"nat": persist.RestorerFuncs{}}}).Reconcile(context.Background())
	if res.Failed["tmp/t"] == "" {
		t.Fatalf("want delete failure: %+v", res)
	}
}

func TestRestorerFuncs(t *testing.T) {
	var f persist.RestorerFuncs
	if f.Restore(context.Background(), persist.Spec{}) != nil || f.Cleanup(context.Background(), persist.Spec{}) != nil {
		t.Fatal("nil funcs must be no-ops")
	}
	n := 0
	f = persist.RestorerFuncs{
		RestoreFn: func(context.Context, persist.Spec) error { n++; return nil },
		CleanupFn: func(context.Context, persist.Spec) error { n += 10; return nil },
	}
	_ = f.Restore(context.Background(), persist.Spec{})
	_ = f.Cleanup(context.Background(), persist.Spec{})
	if n != 11 {
		t.Fatal(n)
	}
}
