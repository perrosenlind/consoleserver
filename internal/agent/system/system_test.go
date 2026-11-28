package system

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
)

func TestNewDefaultsAndValidation(t *testing.T) {
	s, err := New(Config{}, Deps{FS: systest.NewFS()})
	if err != nil {
		t.Fatal(err)
	}
	c := s.cfg
	if c.StateDir != "/var/lib/csd" || c.LibDir != "/usr/lib/csd" || c.Installer != "/usr/local/sbin/csd-install" ||
		c.CredDir != "/run/csd/agent/mnt" || c.UploadDir != "/var/lib/csd/updates/uploads" || c.TrustDir != "/etc/csd/trusted-keys" || c.Arch == "" || c.JobPoll == 0 || c.ConfirmTTL == 0 {
		t.Fatalf("%+v", c)
	}
	if _, ok := s.deps.Runner.(sys.ExecRunner); !ok {
		t.Fatal("default runner")
	}
	if s.mntRoot() != "/var/lib/csd/mnt" || s.stagedDir() != "/var/lib/csd/system/staged" || s.bundlesDir() != "/var/lib/csd/system/bundles" || s.watchdogDir() != "/var/lib/csd/watchdog" {
		t.Fatal("paths")
	}
	for _, cfg := range []Config{{StateDir: "rel"}, {LibDir: "/a/../b"}, {CredDir: "/"}, {UploadDir: "x"}, {TrustDir: "/t/../x"}, {Owner: "Bad User"}} {
		if _, err := New(cfg, Deps{FS: systest.NewFS()}); err == nil {
			t.Errorf("%+v: want error", cfg)
		}
	}
	fs := systest.NewFS()
	fs.Set("/var/lib/csd/system/mounts.json", "{")
	if _, err := New(Config{}, Deps{FS: fs}); err == nil {
		t.Fatal("corrupt store")
	}
}

func TestNewIDFallback(t *testing.T) {
	e, _ := newEnv(t)
	e.svc.deps.Rand = failRand{}
	if id := e.svc.newID(4); len(id) != 8 {
		t.Fatal(id)
	}
}

func TestIdentityAuthorizer(t *testing.T) {
	az := IdentityAuthorizer(func(r *http.Request) string { return r.Header.Get("X-Id") })
	tests := []struct {
		id, action string
		ok         bool
	}{
		{"app", ActionStorageWrite, true},
		{"app", ActionPower, true},
		{"recovery", ActionPower, true},
		{"recovery", ActionRollback, true},
		{"recovery", ActionSystemRead, true},
		{"recovery", ActionUpdate, false},
		{"recovery", ActionStorageRead, false},
		{"recovery", ActionPackages, false},
		{"broker", ActionSystemRead, false},
		{"", ActionSystemRead, false},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Id", tt.id)
		if err := az.Allow(r, tt.action); (err == nil) != tt.ok {
			t.Errorf("%s %s: %v", tt.id, tt.action, err)
		}
	}
	if IdentityAuthorizer(nil).Allow(httptest.NewRequest("GET", "/", nil), ActionSystemRead) == nil {
		t.Fatal("nil identity func must deny")
	}
}

// Every route is guarded by the documented action.
func TestRoutesGuarded(t *testing.T) {
	e, _ := newEnv(t)
	var seen []string
	az := httpx.AuthorizerFunc(func(_ *http.Request, a string) error { seen = append(seen, a); return os.ErrPermission })
	mux := http.NewServeMux()
	e.svc.Register(mux, az)
	routes := map[string]string{
		"GET /agent/v1/storage/devices":                          ActionStorageRead,
		"GET /agent/v1/storage/mounts":                           ActionStorageRead,
		"GET /agent/v1/storage/mounts/x":                         ActionStorageRead,
		"PUT /agent/v1/storage/mounts/x":                         ActionStorageWrite,
		"DELETE /agent/v1/storage/mounts/x":                      ActionStorageWrite,
		"POST /agent/v1/storage/mounts/x/trim":                   ActionStorageWrite,
		"POST /agent/v1/system/update/stage":                     ActionUpdate,
		"POST /agent/v1/system/update/activate":                  ActionUpdate,
		"POST /agent/v1/system/update/rollback":                  ActionRollback,
		"GET /agent/v1/system/versions":                          ActionSystemRead,
		"GET /agent/v1/system/update/versions":                   ActionSystemRead,
		"GET /agent/v1/system/update/jobs/x":                     ActionSystemRead,
		"GET /agent/v1/system/update/state":                      ActionSystemRead,
		"POST /agent/v1/system/update/commit":                    ActionUpdate,
		"POST /agent/v1/system/update/trust":                     ActionUpdate,
		"POST /agent/v1/system/images/load":                      ActionUpdate,
		"GET /agent/v1/system/packages/updates":                  ActionSystemRead,
		"GET /agent/v1/system/jobs":                              ActionSystemRead,
		"GET /agent/v1/system/jobs/x":                            ActionSystemRead,
		"GET /agent/v1/system/packages/upgradable":               ActionSystemRead,
		"POST /agent/v1/system/packages/upgrade":                 ActionPackages,
		"POST /agent/v1/system/reboot":                           ActionPower,
		"POST /agent/v1/system/shutdown":                         ActionPower,
		"GET /agent/v1/system/power":                             ActionSystemRead,
		"DELETE /agent/v1/system/power":                          ActionPower,
		"GET /agent/v1/system/time":                              ActionSystemRead,
		"GET /agent/v1/system/timezone":                          ActionSystemRead,
		"PUT /agent/v1/system/timezone":                          ActionSystemWrite,
		"GET /agent/v1/system/services":                          ActionSystemRead,
		"POST /agent/v1/system/services/csd-app.service/restart": ActionSystemWrite,
	}
	for route, action := range routes {
		seen = nil
		m, p, _ := strings.Cut(route, " ")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(m, p, nil))
		if rec.Code != http.StatusForbidden || len(seen) != 1 || seen[0] != action {
			t.Errorf("%s: code %d actions %v (want %s)", route, rec.Code, seen, action)
		}
	}
}

func TestStartRestoresAndResumes(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("findmnt", systest.Fail(1, ""))
	_ = e.svc.mounts.store.Put(mountKind, "nas", true, MountSpec{ID: "nas", Kind: MountNFS, Source: "198.51.100.30:/export/csd", Persist: true})
	_ = e.svc.mounts.store.Put(mountKind, "tmp", false, MountSpec{ID: "tmp", Kind: MountNFS, Source: "198.51.100.30:/x"})
	if err := os.MkdirAll(filepath.Join(e.root, "/var/lib/csd/system/staged/.tmp-1.0-x"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A slow NAS must not block Start: systemd-mount blocks until released.
	release := make(chan struct{})
	ch.on("systemd-mount", func(sys.Cmd) (sys.Result, error) { <-release; return sys.Result{}, nil })
	_ = e.svc.mounts.store.Put(mountKind, "bad", true, MountSpec{ID: "bad", Kind: "weird", Source: "x"})
	rep, err := e.svc.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.RestoringMounts, ",") != "bad,nas" {
		t.Fatalf("%+v", rep)
	}
	if st, _ := e.svc.mounts.Status(context.Background(), "nas"); st.State != "restoring" {
		t.Fatalf("state %s", st.State)
	}
	close(release)
	e.svc.waitRestore()
	e.requireLine("systemd-mount --no-ask-password --fsck=no --collect --description=csd storage nas -t nfs4 -o nodev,nosuid,noexec,soft,timeo=50,retrans=2 --property=TimeoutSec=30 198.51.100.30:/export/csd /var/lib/csd/mnt/nas")
	if st, _ := e.svc.mounts.Status(context.Background(), "nas"); st.State != "unmounted" {
		t.Fatalf("state after restore %s", st.State)
	}
	if st, _ := e.svc.mounts.Status(context.Background(), "bad"); st.State != "error" || st.LastError == "" {
		t.Fatalf("%+v", st)
	}
	if _, ok := e.svc.mounts.store.Get(mountKind, "tmp"); ok {
		t.Fatal("temporary spec kept")
	}
	if _, err := os.Stat(filepath.Join(e.root, "/var/lib/csd/system/staged/.tmp-1.0-x")); !os.IsNotExist(err) {
		t.Fatal("stale staging dir not removed")
	}
	// Second Start is a no-op.
	if rep2, _ := e.svc.Start(context.Background()); len(rep2.RestoringMounts) != 0 {
		t.Fatal("start twice")
	}
	_ = io.Discard
}
