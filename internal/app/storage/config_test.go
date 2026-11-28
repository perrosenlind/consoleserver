package storage

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type fakePersist struct {
	mu       sync.Mutex
	targets  []Target
	routes   []Route
	policies []Policy
	err      error
	calls    int
}

func (p *fakePersist) SaveTargets(_ context.Context, ts []Target) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.err != nil {
		return p.err
	}
	p.targets = append([]Target(nil), ts...)
	return nil
}

func (p *fakePersist) SaveRoutes(_ context.Context, rs []Route) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.err != nil {
		return p.err
	}
	p.routes = append([]Route(nil), rs...)
	return nil
}

func (p *fakePersist) SavePolicies(_ context.Context, ps []Policy) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.err != nil {
		return p.err
	}
	p.policies = append([]Policy(nil), ps...)
	return nil
}

func errCodeOf(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func newCfgManager(t *testing.T, p Persister) (*Manager, *fakeFS, *fakeMounter) {
	t.Helper()
	fs := newFakeFS(1000, 0)
	mnt := &fakeMounter{mounted: map[string]bool{"/mnt/usb": true}}
	cfg := baseConfig(fs, mnt, nil)
	cfg.Persist = p
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m, fs, mnt
}

func TestRouteAllowed(t *testing.T) {
	if RouteAllowed(CatPCAP, KindSMB) == nil || RouteAllowed(CatPCAP, KindNFS) == nil {
		t.Fatal("pcap on network storage allowed")
	}
	for _, k := range []Kind{KindLocal, KindUSB, KindSSD} {
		if err := RouteAllowed(CatPCAP, k); err != nil {
			t.Fatal(k, err)
		}
	}
	if err := RouteAllowed(CatLogs, KindNFS); err != nil {
		t.Fatal(err)
	}
}

func TestCreateUpdateTarget(t *testing.T) {
	p := &fakePersist{}
	m, _, _ := newCfgManager(t, p)
	ctx := context.Background()
	nas := Target{ID: "nas", Kind: KindNFS, Source: "192.0.2.21:/export", MountPoint: "/mnt/nas"}
	if _, err := m.CreateTarget(ctx, nas); err != nil {
		t.Fatal(err)
	}
	if len(m.Targets()) != 3 || len(p.targets) != 3 || p.targets[2].ID != "nas" {
		t.Fatalf("targets %v persisted %v", m.Targets(), p.targets)
	}
	tests := []struct {
		name string
		t    Target
		code contracts.ErrorCode
	}{
		{"duplicate", nas, contracts.ErrConflict},
		{"mount taken", Target{ID: "x", Kind: KindLocal, MountPoint: "/mnt/nas"}, contracts.ErrConflict},
		{"invalid", Target{ID: "BAD", Kind: KindLocal, MountPoint: "/x"}, contracts.ErrInvalid},
	}
	for _, tc := range tests {
		if _, err := m.CreateTarget(ctx, tc.t); errCodeOf(err) != tc.code {
			t.Errorf("%s: %v", tc.name, err)
		}
	}

	// update: rename ok; usb -> nfs refused because pcap is routed to usb.
	u := m.Targets()[1]
	u.Name = "Stick"
	if _, err := m.UpdateTarget(ctx, u); err != nil || m.Targets()[1].Name != "Stick" || p.targets[1].Name != "Stick" {
		t.Fatal(err, m.Targets())
	}
	u2 := Target{ID: "usb", Kind: KindNFS, Source: "192.0.2.21:/x", MountPoint: "/mnt/usb"}
	if _, err := m.UpdateTarget(ctx, u2); errCodeOf(err) != contracts.ErrInvalid {
		t.Fatalf("pcap on nfs: %v", err)
	}
	if _, err := m.UpdateTarget(ctx, Target{ID: "ghost", Kind: KindLocal, MountPoint: "/g"}); errCodeOf(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := m.UpdateTarget(ctx, Target{ID: "usb", Kind: KindLocal, MountPoint: "/mnt/nas"}); errCodeOf(err) != contracts.ErrConflict {
		t.Fatal(err)
	}

	// persistence failure leaves memory unchanged and hides the cause.
	p.err = errors.New("disk on fire")
	if _, err := m.CreateTarget(ctx, Target{ID: "y", Kind: KindLocal, MountPoint: "/y"}); errCodeOf(err) != contracts.ErrInternal || strings.Contains(err.Error(), "fire") {
		t.Fatal(err)
	}
	u.Name = "Other"
	if _, err := m.UpdateTarget(ctx, u); errCodeOf(err) != contracts.ErrInternal || m.Targets()[1].Name != "Stick" {
		t.Fatal(err)
	}
	if len(m.Targets()) != 3 {
		t.Fatal("failed create applied")
	}
}

func TestCreateTargetLimitsAndMounter(t *testing.T) {
	m, err := NewManager(Config{FS: newFakeFS(1, 0)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := m.CreateTarget(ctx, Target{ID: "usb", Kind: KindUSB, Source: "LABEL=X", MountPoint: "/mnt/u"}); errCodeOf(err) != contracts.ErrInvalid {
		t.Fatalf("no mounter: %v", err)
	}
	for i := 0; i < MaxTargets; i++ {
		id := "t" + strings.Repeat("a", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		if _, err := m.CreateTarget(ctx, Target{ID: id, Kind: KindLocal, MountPoint: "/d/" + id}); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := m.CreateTarget(ctx, Target{ID: "over", Kind: KindLocal, MountPoint: "/over"}); errCodeOf(err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
}

func TestDeleteTarget(t *testing.T) {
	ctx := context.Background()
	t.Run("in use needs a choice", func(t *testing.T) {
		m, _, _ := newCfgManager(t, nil)
		err := m.DeleteTarget(ctx, "usb", DeleteOptions{})
		var ce *contracts.Error
		if !errors.As(err, &ce) || ce.Code != contracts.ErrConflict || ce.Details["reason"] != "target_in_use" {
			t.Fatal(err)
		}
		if m.DeleteTarget(ctx, "ghost", DeleteOptions{Orphan: true}) == nil {
			t.Fatal("ghost deleted")
		}
		if errCodeOf(m.DeleteTarget(ctx, "usb", DeleteOptions{Orphan: true, MigrateTo: "sd"})) != contracts.ErrInvalid {
			t.Fatal("both options accepted")
		}
		if errCodeOf(m.DeleteTarget(ctx, "usb", DeleteOptions{MigrateTo: "usb"})) != contracts.ErrInvalid {
			t.Fatal("migrate to self")
		}
		if errCodeOf(m.DeleteTarget(ctx, "usb", DeleteOptions{MigrateTo: "nope"})) != contracts.ErrNotFound {
			t.Fatal("migrate to unknown")
		}
		if errCodeOf(m.DeleteTarget(ctx, "sd", DeleteOptions{Orphan: true})) != contracts.ErrConflict {
			t.Fatal("last local removed")
		}
	})
	t.Run("migrate", func(t *testing.T) {
		p := &fakePersist{}
		m, _, mnt := newCfgManager(t, p)
		if err := m.DeleteTarget(ctx, "usb", DeleteOptions{MigrateTo: "sd"}); err != nil {
			t.Fatal(err)
		}
		for _, r := range m.Routes() {
			if r.TargetID != "sd" {
				t.Fatalf("route %v", r)
			}
		}
		if len(m.Targets()) != 1 || len(p.targets) != 1 || len(p.routes) != 3 {
			t.Fatalf("targets %v persisted %v %v", m.Targets(), p.targets, p.routes)
		}
		if ok, _ := mnt.IsMounted(ctx, "/mnt/usb"); ok {
			t.Fatal("removed target still mounted")
		}
	})
	t.Run("migrate refuses pcap to network", func(t *testing.T) {
		m, _, _ := newCfgManager(t, nil)
		if _, err := m.CreateTarget(ctx, Target{ID: "nas", Kind: KindSMB, Source: "//192.0.2.20/s", MountPoint: "/mnt/nas"}); err != nil {
			t.Fatal(err)
		}
		if errCodeOf(m.DeleteTarget(ctx, "usb", DeleteOptions{MigrateTo: "nas"})) != contracts.ErrInvalid {
			t.Fatal("pcap migrated to smb")
		}
		if len(m.Targets()) != 3 {
			t.Fatal("partial delete")
		}
	})
	t.Run("orphan falls back to local", func(t *testing.T) {
		m, _, _ := newCfgManager(t, nil)
		if err := m.DeleteTarget(ctx, "usb", DeleteOptions{Orphan: true}); err != nil {
			t.Fatal(err)
		}
		if len(m.Routes()) != 3 || m.Routes()[0].TargetID != "sd" {
			t.Fatal(m.Routes())
		}
	})
	t.Run("orphan without local drops routes", func(t *testing.T) {
		mnt := &fakeMounter{mounted: map[string]bool{}}
		m, err := NewManager(Config{FS: newFakeFS(1, 0), Mounter: mnt,
			Targets: []Target{{ID: "a", Kind: KindUSB, Source: "LABEL=A", MountPoint: "/a"}, {ID: "b", Kind: KindUSB, Source: "LABEL=B", MountPoint: "/b"}},
			Routes:  []Route{{Category: CatLogs, TargetID: "a"}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.DeleteTarget(ctx, "a", DeleteOptions{Orphan: true}); err != nil {
			t.Fatal(err)
		}
		if len(m.Routes()) != 0 || len(m.Targets()) != 1 {
			t.Fatal(m.Routes(), m.Targets())
		}
	})
	t.Run("unrouted with data needs a choice; empty does not", func(t *testing.T) {
		m, fs, _ := newCfgManager(t, nil)
		if _, err := m.CreateTarget(ctx, Target{ID: "spare", Kind: KindLocal, MountPoint: "/spare"}); err != nil {
			t.Fatal(err)
		}
		fs.add("/spare/old/file", 1, t0)
		if errCodeOf(m.DeleteTarget(ctx, "spare", DeleteOptions{})) != contracts.ErrConflict {
			t.Fatal("data ignored")
		}
		if err := m.DeleteTarget(ctx, "spare", DeleteOptions{Orphan: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.CreateTarget(ctx, Target{ID: "empty", Kind: KindLocal, MountPoint: "/empty"}); err != nil {
			t.Fatal(err)
		}
		if err := m.DeleteTarget(ctx, "empty", DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("persist failure", func(t *testing.T) {
		p := &fakePersist{err: errors.New("x")}
		m, _, _ := newCfgManager(t, p)
		if errCodeOf(m.DeleteTarget(ctx, "usb", DeleteOptions{MigrateTo: "sd"})) != contracts.ErrInternal || len(m.Targets()) != 2 {
			t.Fatal("persist failure applied")
		}
		m2, fs, _ := newCfgManager(t, nil)
		_, _ = m2.CreateTarget(ctx, Target{ID: "e", Kind: KindLocal, MountPoint: "/e"})
		_ = fs
		m2.persist = p
		if errCodeOf(m2.DeleteTarget(ctx, "e", DeleteOptions{})) != contracts.ErrInternal {
			t.Fatal("target save failure ignored")
		}
	})
}

func TestSetRoutesAndUpdatePolicies(t *testing.T) {
	ctx := context.Background()
	p := &fakePersist{}
	m, _, _ := newCfgManager(t, p)
	out, err := m.SetRoutes(ctx, []Route{{Category: CatPCAP, TargetID: "sd"}, {Category: CatLogs, TargetID: "usb", Subdir: "l"}})
	if err != nil || len(out) != 2 || out[0].Category != CatLogs || len(p.routes) != 2 {
		t.Fatal(out, err)
	}
	if _, err := m.Resolve(CatFirmware); errCodeOf(err) != contracts.ErrNotFound {
		t.Fatal("old route kept", err)
	}
	_, _ = m.CreateTarget(ctx, Target{ID: "nas", Kind: KindNFS, Source: "192.0.2.21:/e", MountPoint: "/mnt/nas"})
	bad := [][]Route{
		{{Category: "nope", TargetID: "sd"}},
		{{Category: CatLogs, TargetID: "ghost"}},
		{{Category: CatPCAP, TargetID: "nas"}},
		{{Category: CatLogs, TargetID: "sd"}, {Category: CatLogs, TargetID: "usb"}},
		make([]Route, len(Categories())+1),
	}
	for i, rs := range bad {
		if _, err := m.SetRoutes(ctx, rs); errCodeOf(err) != contracts.ErrInvalid {
			t.Errorf("%d: %v", i, err)
		}
	}
	p.err = errors.New("x")
	if _, err := m.SetRoutes(ctx, nil); errCodeOf(err) != contracts.ErrInternal || len(m.Routes()) != 2 {
		t.Fatal(err)
	}
	if _, err := m.UpdatePolicies(ctx, []Policy{{Category: CatLogs, QuotaBytes: 5}}); errCodeOf(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	if pol, _ := m.Policy(CatLogs); pol.QuotaBytes == 5 {
		t.Fatal("failed update applied")
	}
	p.err = nil
	ps, err := m.UpdatePolicies(ctx, []Policy{{Category: CatLogs, QuotaBytes: 5}, {Category: CatFirmware}})
	if err != nil || len(ps) != len(p.policies) {
		t.Fatal(err)
	}
	if pol, _ := m.Policy(CatFirmware); !pol.Protected {
		t.Fatal("forced protection lost")
	}
	if _, err := m.UpdatePolicies(ctx, []Policy{{Category: CatLogs}, {Category: CatLogs}}); errCodeOf(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
}

type denyAll struct{}

func (denyAll) Allow(contracts.Principal, string, string) error {
	return contracts.Errf(contracts.ErrForbidden, "denied")
}

var _ authz.Authorizer = denyAll{}

func TestHTTPConfigEndpoints(t *testing.T) {
	p := &fakePersist{}
	m, _, _ := newCfgManager(t, p)
	mux := http.NewServeMux()
	m.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	u := srv.URL + "/api/v1/storage"
	tests := []struct {
		name, method, path, body string
		status                   int
	}{
		{"create", "POST", "/targets", `{"id":"nas","kind":"nfs","source":"192.0.2.21:/e","mount_point":"/mnt/nas"}`, 201},
		{"create dup", "POST", "/targets", `{"id":"nas","kind":"nfs","source":"192.0.2.21:/e","mount_point":"/mnt/nas2"}`, 409},
		{"create bad json", "POST", "/targets", `{"id":`, 400},
		{"create unknown field", "POST", "/targets", `{"id":"q","kind":"local","mount_point":"/q","x":1}`, 400},
		{"update", "PUT", "/targets/nas", `{"kind":"nfs","name":"NAS","source":"192.0.2.21:/e","mount_point":"/mnt/nas"}`, 200},
		{"update id mismatch", "PUT", "/targets/nas", `{"id":"usb","kind":"nfs","source":"192.0.2.21:/e","mount_point":"/mnt/nas"}`, 400},
		{"update bad json", "PUT", "/targets/nas", `[`, 400},
		{"update missing", "PUT", "/targets/ghost", `{"kind":"local","mount_point":"/g"}`, 404},
		{"routes put", "PUT", "/routes", `{"items":[{"category":"logs","target_id":"nas"},{"category":"pcap","target_id":"usb"}]}`, 200},
		{"routes pcap nas", "PUT", "/routes", `{"items":[{"category":"pcap","target_id":"nas"}]}`, 400},
		{"routes bad json", "PUT", "/routes", `{`, 400},
		{"delete in use", "DELETE", "/targets/nas", "", 409},
		{"delete bad orphan", "DELETE", "/targets/nas?orphan=maybe", "", 400},
		{"delete migrate", "DELETE", "/targets/nas?migrate_to=sd", "", 204},
		{"delete orphan", "DELETE", "/targets/usb?orphan=1", "", 204},
		{"delete missing", "DELETE", "/targets/usb?orphan=1", "", 404},
	}
	for _, tc := range tests {
		req, _ := http.NewRequest(tc.method, u+tc.path, strings.NewReader(tc.body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("%s: status %d want %d: %v", tc.name, resp.StatusCode, tc.status, out)
		}
	}
	if len(p.targets) != 1 || p.targets[0].ID != "sd" || len(p.routes) != 2 {
		t.Fatalf("persisted %v %v", p.targets, p.routes)
	}
	// PUT retention persists the effective policies.
	status, _ := do(t, "PUT", u+"/retention", `{"items":[{"category":"logs","max_age":"24h"}]}`)
	if status != 200 || len(p.policies) == 0 {
		t.Fatal(status, p.policies)
	}
}

func TestHTTPAuthz(t *testing.T) {
	fs := newFakeFS(1, 0)
	cfg := baseConfig(fs, &fakeMounter{}, nil)
	cfg.Authz = denyAll{}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	m.Register(mux)
	for _, rt := range []struct{ method, path string }{
		{"GET", "/targets"}, {"POST", "/targets"}, {"PUT", "/targets/usb"}, {"DELETE", "/targets/usb"},
		{"GET", "/routes"}, {"PUT", "/routes"}, {"GET", "/health"}, {"GET", "/retention"},
		{"PUT", "/retention"}, {"POST", "/retention/run"},
	} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(rt.method, "/api/v1/storage"+rt.path, strings.NewReader("{}")))
		if rr.Code != http.StatusForbidden {
			t.Errorf("%s %s: %d", rt.method, rt.path, rr.Code)
		}
	}
}
