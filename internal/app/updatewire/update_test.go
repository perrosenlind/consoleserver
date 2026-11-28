package updatewire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/plugin"
	"github.com/perrosenlind/consoleserver/internal/app/update"
	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type fakeExporter struct {
	opt  backup.ExportOptions
	err  error
	gate chan struct{} // non-nil: Export waits for it
}

func (f *fakeExporter) Export(_ context.Context, w io.Writer, opt backup.ExportOptions) (backup.Manifest, error) {
	if f.gate != nil {
		<-f.gate
	}
	f.opt = opt
	_, _ = w.Write([]byte("PK"))
	return backup.Manifest{}, f.err
}

func TestNewUpdateValidation(t *testing.T) {
	if _, _, err := NewUpdate(UpdateDeps{}); err == nil {
		t.Fatal("StateDir required")
	}
	if _, _, err := NewUpdate(UpdateDeps{StateDir: t.TempDir(), AgentURL: "ftp://x"}); err == nil {
		t.Fatal("bad agent url")
	}
	// A file where the state dir should be.
	f := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(f, nil, 0o600)
	if _, _, err := NewUpdate(UpdateDeps{StateDir: f}); err == nil {
		t.Fatal("update.New error must surface")
	}
}

func TestNewUpdateNoAgent(t *testing.T) {
	for _, u := range []string{"", "none"} {
		dir := t.TempDir()
		svc, routes, err := NewUpdate(UpdateDeps{StateDir: dir, AgentURL: u, Version: func() string { return "1.0.0" }})
		if err != nil || routes == nil {
			t.Fatal(err)
		}
		st := svc.Status(context.Background())
		if st.Install != nil || st.OSPackages || st.Version != "1.0.0" {
			t.Fatal(st)
		}
		if _, err := os.Stat(filepath.Join(dir, "updates", "uploads")); err != nil {
			t.Fatal("state dir <state>/updates", err)
		}
		if _, err := svc.OSUpgradable(context.Background()); code(err) != contracts.ErrUnavailable {
			t.Fatal(err)
		}
	}
}

const pathUpdateState = "/agent/v1/system/update/state"

func TestNewUpdateWithAgent(t *testing.T) {
	f := newFakeAgent(t)
	f.on("GET "+pathUpdateState, 200, `{"current":"1.0.0","previous":"0.9.0"}`)
	f.on("GET "+PathPackages, 200, `[{"name":"openssl"}]`)
	svc, _, err := NewUpdate(UpdateDeps{StateDir: t.TempDir(), AgentURL: f.srv.URL, AgentHTTP: f.srv.Client(),
		Backup: &fakeExporter{}, Plugins: &fakePM{}, VendorDir: t.TempDir(),
		ReloadVendors: func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	st := svc.Status(context.Background())
	if st.Install == nil || st.Install.Current != "1.0.0" || !st.OSPackages {
		t.Fatal(st)
	}
	if ps, err := svc.OSUpgradable(context.Background()); err != nil || len(ps) != 1 {
		t.Fatal(ps, err)
	}

	svc, _, err = NewUpdate(UpdateDeps{StateDir: t.TempDir(), AgentURL: f.srv.URL, Agent: f.agent, DisableOSPackages: true})
	if err != nil {
		t.Fatal(err)
	}
	if st := svc.Status(context.Background()); st.OSPackages || st.Install == nil {
		t.Fatal(st)
	}
	// Plain-HTTP dev agent without a client.
	if svc, _, err = NewUpdate(UpdateDeps{StateDir: t.TempDir(), AgentURL: f.srv.URL}); err != nil || svc.Status(context.Background()).Install == nil {
		t.Fatal(err)
	}
}

// TestApplyThroughAgent drives a wired apply against a fake agent speaking the job-based contract
// (internal/agent/system/API.md): mandatory zip backup first, images/load and stage with the
// uploaded bundle path and the target member path, then activate with a commit timer.
func TestApplyThroughAgent(t *testing.T) {
	f := newFakeAgent(t)
	f.on("POST /agent/v1/system/images/load", 202, `{"operation_id":"i1","job":{"id":"i1","state":"running"}}`)
	f.on("GET /agent/v1/system/jobs/i1", 200, `{"id":"i1","state":"succeeded","result":{"component":"csd-app"}}`)
	f.on("POST /agent/v1/system/update/stage", 202, `{"operation_id":"s1","job":{"id":"s1","state":"succeeded","result":{"path":"/var/lib/csd/system/staged/1.1.0","version":"1.1.0"}}}`)
	f.on("POST /agent/v1/system/update/activate", 202, `{"operation_id":"a1","job":{"id":"a1","state":"running"}}`)
	sk, err := bundle.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := t.TempDir()
	_ = os.WriteFile(filepath.Join(trust, "test.pub"), sk.Public().MarshalText(), 0o644)
	state := t.TempDir()
	exp := &fakeExporter{}
	svc, _, err := NewUpdate(UpdateDeps{StateDir: state, TrustDir: trust, AgentURL: f.srv.URL, AgentHTTP: f.srv.Client(),
		DisableOSPackages: true, Backup: exp, Version: func() string { return "1.0.0" }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); svc.Wait() }()
	svc.Start(ctx)

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "payload"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "payload", "core.tar.gz"), []byte("core"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "payload", "app.oci.tar"), []byte("image"), 0o644)
	var buf bytes.Buffer
	m := bundle.Manifest{Version: "1.1.0", Targets: []bundle.Target{
		{Kind: bundle.KindCore, Path: "payload/core.tar.gz"},
		{Kind: bundle.KindImages, ID: "csd-app", Path: "payload/app.oci.tar"}}}
	if _, err := bundle.Build(&buf, m, dir, sk); err != nil {
		t.Fatal(err)
	}
	u, err := svc.Upload(ctx, &buf, int64(buf.Len()), "upload", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Apply(ctx, u.ID, update.ApplyOptions{Confirm: true}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if st := svc.Status(ctx); st.Job != nil && (st.Job.Step == "health_gate" || st.Job.Done()) {
			if st.Job.State == update.StateFailed {
				t.Fatalf("job = %+v", st.Job)
			}
			if st.Job.Targets[1].Status != "installed" || !strings.Contains(st.Job.Targets[1].Note, "host agent") {
				t.Fatalf("image target = %+v", st.Job.Targets[1])
			}
			if filepath.Dir(st.Job.BackupRef) != filepath.Join(state, "updates", "backups") || !strings.HasSuffix(st.Job.BackupRef, ".zip") {
				t.Fatalf("backup ref %q", st.Job.BackupRef)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job did not reach the gate: %+v", svc.Status(ctx).Job)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if exp.opt.IncludeSecrets {
		t.Fatal("pre-update backup must not include secrets")
	}
	wantBundle := filepath.Join(state, "updates", "uploads", u.ID+".csdb")
	var order []string
	f.mu.Lock()
	reqs := slices.Clone(f.reqs)
	f.mu.Unlock()
	for _, r := range reqs {
		if r.Method != "POST" {
			continue
		}
		order = append(order, r.Path)
		switch r.Path {
		case "/agent/v1/system/update/stage":
			if r.Body["bundle_path"] != wantBundle || r.Body["target_id"] != "payload/core.tar.gz" || r.Body["version"] != "1.1.0" {
				t.Fatalf("stage body %v", r.Body)
			}
		case "/agent/v1/system/images/load":
			if r.Body["bundle_path"] != wantBundle || r.Body["target_id"] != "payload/app.oci.tar" || r.Body["component"] != nil || r.Body["path"] != nil {
				t.Fatalf("images body %v", r.Body)
			}
		case "/agent/v1/system/update/activate":
			if r.Body["version"] != "1.1.0" || r.Body["commit_timeout"] == nil {
				t.Fatalf("activate body %v", r.Body)
			}
		}
	}
	if !slices.Equal(order, []string{"/agent/v1/system/images/load", "/agent/v1/system/update/stage", "/agent/v1/system/update/activate"}) {
		t.Fatalf("agent calls %v", order)
	}
}

func TestConfigExport(t *testing.T) {
	e := &fakeExporter{}
	var buf bytes.Buffer
	if err := ConfigExport(e)(context.Background(), &buf); err != nil || buf.String() != "PK" {
		t.Fatal(err)
	}
	if e.opt.IncludeSecrets || e.opt.Passphrase != nil || e.opt.Principal.Source != contracts.SourceSystem || len(e.opt.Sections) != 0 {
		t.Fatal(e.opt)
	}
	e.err = errors.New("x")
	if err := ConfigExport(e)(context.Background(), &buf); err == nil {
		t.Fatal("want error")
	}
	// Through ExportBackup as NewUpdate wires it: a .zip in <state>/updates/backups.
	dir := t.TempDir()
	bc := update.ExportBackup(filepath.Join(dir, "updates", "backups"), "zip", ConfigExport(&fakeExporter{}))
	p, err := bc.CreatePreUpdate(context.Background(), "pre-update-1.5.0")
	if err != nil || !strings.HasSuffix(p, ".zip") {
		t.Fatal(p, err)
	}
}

type fakePM struct {
	exists  bool
	getErr  error
	info    plugin.Info
	err     error
	calls   []string
	payload string
}

func (f *fakePM) Get(id string) (plugin.Info, error) {
	if f.getErr != nil {
		return plugin.Info{}, f.getErr
	}
	if !f.exists {
		return plugin.Info{}, &contracts.Error{Code: contracts.ErrNotFound, Message: "plugin " + id + " not found"}
	}
	return plugin.Info{ID: id}, nil
}

func (f *fakePM) Install(_ context.Context, r io.Reader) (plugin.Info, error) {
	b, _ := io.ReadAll(r)
	f.payload = string(b)
	f.calls = append(f.calls, "install")
	return f.info, f.err
}

func (f *fakePM) Update(_ context.Context, id string, r io.Reader) (plugin.Info, error) {
	b, _ := io.ReadAll(r)
	f.payload = string(b)
	f.calls = append(f.calls, "update:"+id)
	return f.info, f.err
}

func TestPluginAdapter(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		pm      fakePM
		call    string
		note    string
		wantErr bool
	}{
		{"install approved", fakePM{info: plugin.Info{ID: "demo", Approved: true, Enabled: true}}, "install", "", false},
		{"install pending approval", fakePM{info: plugin.Info{ID: "demo"}}, "install", "installed; awaiting approval", false},
		{"install disabled", fakePM{info: plugin.Info{ID: "demo", Approved: true}}, "install", "installed (disabled)", false},
		{"install id mismatch", fakePM{info: plugin.Info{ID: "other", Approved: true}}, "install", "", true},
		{"install error", fakePM{err: errors.New("bad sig")}, "install", "", true},
		{"update", fakePM{exists: true, info: plugin.Info{ID: "demo", Approved: true, Enabled: true}}, "update:demo", "", false},
		{"update escalation", fakePM{exists: true, info: plugin.Info{ID: "demo", Approved: true, Enabled: true,
			PendingUpdate: &plugin.PendingUpdate{}}}, "update:demo", "awaiting capability approval", false},
		{"update error", fakePM{exists: true, err: errors.New("x")}, "update:demo", "", true},
		{"get error", fakePM{getErr: errors.New("db")}, "", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pm := c.pm
			note, err := PluginAdapter{M: &pm}.InstallPackage(ctx, "demo", strings.NewReader("pkg"))
			if (err != nil) != c.wantErr || note != c.note {
				t.Fatalf("note=%q err=%v", note, err)
			}
			if c.call == "" {
				if len(pm.calls) != 0 {
					t.Fatal(pm.calls)
				}
				return
			}
			if len(pm.calls) != 1 || pm.calls[0] != c.call || pm.payload != "pkg" {
				t.Fatal(pm.calls, pm.payload)
			}
		})
	}
}

// ---- routes ----

// appRoutes are existing app routes near the update tree that must not collide.
// (opsapi.Register and api's /system/info).
var appRoutes = []string{"GET /api/v1/system/info", "GET /api/v1/system/services", "POST /api/v1/system/reboot",
	"POST /api/v1/system/shutdown", "POST /api/v1/system/services/{name}/restart"}

func TestStreamingPrefixesCoverUploads(t *testing.T) {
	for _, p := range []string{APIPrefix + "/uploads", APIPrefix + "/upload", APIPrefix + "/inspect"} {
		if !slices.Contains(StreamingPrefixes, p) {
			t.Fatal(p)
		}
	}
}

func TestPruneBackups(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-time.Hour)
	for i, n := range []string{"a.zip", "b.zip", "c.zip", "d.zip"} {
		p := filepath.Join(dir, n)
		_ = os.WriteFile(p, nil, 0o600)
		_ = os.Chtimes(p, old.Add(time.Duration(i)*time.Minute), old.Add(time.Duration(i)*time.Minute))
	}
	_ = os.WriteFile(filepath.Join(dir, ".backup-tmp"), nil, 0o600)
	_ = os.Mkdir(filepath.Join(dir, "sub"), 0o700)
	newest := filepath.Join(dir, "new.zip")
	bc := PruneBackups(update.BackupFunc(func(context.Context, string) (string, error) {
		_ = os.WriteFile(newest, nil, 0o600)
		_ = os.Chtimes(newest, old, old) // oldest mtime: must still be kept as the new ref
		return newest, nil
	}), 1) // raised to 2
	if ref, err := bc.CreatePreUpdate(context.Background(), "x"); err != nil || ref != newest {
		t.Fatal(ref, err)
	}
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{".backup-tmp", "d.zip", "new.zip", "sub"}) {
		t.Fatal(names)
	}
	failing := PruneBackups(update.BackupFunc(func(context.Context, string) (string, error) {
		return "", errors.New("disk full")
	}), 5)
	if _, err := failing.CreatePreUpdate(context.Background(), "x"); err == nil {
		t.Fatal("want error")
	}
	pruneDir(filepath.Join(dir, "missing"), "", 2) // no panic
}

type routeEnv struct {
	t   *testing.T
	sk  *bundle.SecretKey
	svc *update.Service
	mux *http.ServeMux
	exp *fakeExporter
}

func newRouteEnv(t *testing.T) *routeEnv {
	t.Helper()
	sk, err := bundle.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := t.TempDir()
	if err := os.WriteFile(filepath.Join(trust, "test.pub"), sk.Public().MarshalText(), 0o644); err != nil {
		t.Fatal(err)
	}
	exp := &fakeExporter{gate: make(chan struct{})}
	svc, routes, err := NewUpdate(UpdateDeps{StateDir: t.TempDir(), TrustDir: trust, Version: func() string { return "1.0.0" },
		Backup: exp, Plugins: &fakePM{info: plugin.Info{ID: "demo", Approved: true, Enabled: true}}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, p := range appRoutes {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })
	}
	routes.Register(mux) // panics on an ambiguous pattern
	return &routeEnv{t: t, sk: sk, svc: svc, mux: mux, exp: exp}
}

func (e *routeEnv) bundle() []byte {
	e.t.Helper()
	dir := e.t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "payload"), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "payload", "demo.cspkg"), []byte("plugin"), 0o644); err != nil {
		e.t.Fatal(err)
	}
	var buf bytes.Buffer
	m := bundle.Manifest{Version: "1.1.0", Targets: []bundle.Target{{Kind: bundle.KindPlugins, ID: "demo", Path: "payload/demo.cspkg"}}}
	if _, err := bundle.Build(&buf, m, dir, e.sk); err != nil {
		e.t.Fatal(err)
	}
	return buf.Bytes()
}

func (e *routeEnv) do(method, path, ct string, body io.Reader) (*httptest.ResponseRecorder, map[string]any) {
	e.t.Helper()
	r := httptest.NewRequest(method, path, body)
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func multipartBody(t *testing.T, field string, data []byte, extra bool) (string, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if extra {
		_ = mw.WriteField("note", "x")
	}
	fw, _ := mw.CreateFormFile(field, "b.csdb")
	_, _ = fw.Write(data)
	_ = mw.Close()
	return mw.FormDataContentType(), &buf
}

func TestRoutesUIAliases(t *testing.T) {
	e := newRouteEnv(t)
	// Existing app routes still reach their handlers.
	if w, _ := e.do("GET", "/api/v1/system/info", "", nil); w.Code != 299 {
		t.Fatal(w.Code)
	}
	ct, body := multipartBody(t, "file", e.bundle(), true)
	w, up := e.do("POST", APIPrefix+"/upload", ct, body)
	if w.Code != 201 || up["bundle_id"] == nil || up["bundle_id"] != up["id"] {
		t.Fatal(w.Code, w.Body.String())
	}
	id := up["bundle_id"].(string)

	w, ins := e.do("POST", APIPrefix+"/"+id+"/inspect", "application/json", strings.NewReader("{}"))
	if w.Code != 200 || ins["bundle_id"] != id || ins["current_version"] != "1.0.0" || ins["manifest"] == nil {
		t.Fatal(w.Code, w.Body.String())
	}
	if sig := ins["signature"].(map[string]any); sig["status"] != "trusted" || sig["key_id"] == "" {
		t.Fatal(sig)
	}
	// The API.md routes see the same upload.
	if w, _ := e.do("GET", APIPrefix+"/uploads/"+id, "", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w, _ := e.do("GET", APIPrefix+"/status", "", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w, _ := e.do("GET", APIPrefix, "", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}

	// Apply without confirmation is refused; bad JSON is 400.
	if w, _ := e.do("POST", APIPrefix+"/"+id+"/apply", "application/json", strings.NewReader(`{}`)); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w, _ := e.do("POST", APIPrefix+"/"+id+"/apply", "application/json", strings.NewReader(`{`)); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w, _ := e.do("POST", APIPrefix+"/"+id+"/apply", "application/json", strings.NewReader(`{"confirm":true}`)); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	// The job is held in the backup step until the 202 has been encoded: update.Service.Apply
	// returns a Job whose Targets slice is shared with the running job.
	close(e.exp.gate)
	e.svc.Wait()
	if h := e.svc.History(); len(h) != 1 || h[0].State != update.StateSucceeded {
		t.Fatal(h)
	}

	if w, _ := e.do("DELETE", APIPrefix+"/"+id, "", nil); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w, _ := e.do("DELETE", APIPrefix+"/"+id, "", nil); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if w, _ := e.do("POST", APIPrefix+"/"+id+"/inspect", "", nil); w.Code != 404 {
		t.Fatal(w.Code)
	}
}

func TestUploadAliasErrors(t *testing.T) {
	e := newRouteEnv(t)
	ct, body := multipartBody(t, "other", []byte("x"), false)
	if w, _ := e.do("POST", APIPrefix+"/upload", ct, body); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w, _ := e.do("POST", APIPrefix+"/upload", "multipart/form-data", strings.NewReader("x")); w.Code != 400 {
		t.Fatal("missing boundary", w.Code)
	}
	// Raw body that is not a bundle.
	if w, out := e.do("POST", APIPrefix+"/upload", "application/octet-stream", strings.NewReader("not a bundle")); w.Code < 400 || out["error"] == nil {
		t.Fatal(w.Code, w.Body.String())
	}
	// Raw body with a valid bundle.
	if w, out := e.do("POST", APIPrefix+"/upload", "application/octet-stream", bytes.NewReader(e.bundle())); w.Code != 201 || out["bundle_id"] == nil {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestWriteErr(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{&http.MaxBytesError{Limit: 1}, 413},
		{&contracts.Error{Code: contracts.ErrResourceLimit, Message: "x"}, 413},
		{&contracts.Error{Code: contracts.ErrConflict, Message: "x"}, 409},
		{errors.New("boom"), 500},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		writeErr(w, c.err)
		if w.Code != c.want || !strings.Contains(w.Body.String(), `"error"`) {
			t.Errorf("%v: %d %s", c.err, w.Code, w.Body.String())
		}
	}
}

func TestWithFields(t *testing.T) {
	got := withFields(struct {
		A int `json:"a"`
	}{1}, map[string]any{"b": 2, "a": 3})
	if got["a"] != 3 || got["b"] != 2 {
		t.Fatal(got)
	}
	if got := withFields(func() {}, map[string]any{"x": 1}); got["x"] != 1 || len(got) != 1 {
		t.Fatal(got)
	}
}
