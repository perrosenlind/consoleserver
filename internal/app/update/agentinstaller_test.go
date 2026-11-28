package update

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeAgent records requests and answers from a route table.
type fakeAgent struct {
	mu     sync.Mutex
	bodies map[string]string
	polls  int
	routes map[string]func(w http.ResponseWriter, r *http.Request)
}

func (f *fakeAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.bodies[r.Method+" "+r.URL.Path] = string(b)
	h := f.routes[r.Method+" "+r.URL.Path]
	f.mu.Unlock()
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h(w, r)
}

// set installs a route; tests change routes while the server goroutine may
// still be serving an earlier (e.g. timed-out) request, so lock like ServeHTTP.
func (f *fakeAgent) set(route string, h func(w http.ResponseWriter, r *http.Request)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[route] = h
}

func (f *fakeAgent) body(route string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var m map[string]any
	_ = json.Unmarshal([]byte(f.bodies[route]), &m)
	return m
}

func reply(code int, v any) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
}

func newFakeAgent(t *testing.T) (*fakeAgent, *AgentInstaller) {
	t.Helper()
	f := &fakeAgent{bodies: map[string]string{}, routes: map[string]func(http.ResponseWriter, *http.Request){}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	a, err := NewAgentInstaller(srv.URL+"/", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	a.Poll = time.Millisecond
	return f, a
}

func TestNewAgentInstaller(t *testing.T) {
	for _, u := range []string{"", "ftp://x", "http://", "::"} {
		if _, err := NewAgentInstaller(u, http.DefaultClient); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if _, err := NewAgentInstaller("https://127.0.0.1:7443", nil); err == nil {
		t.Fatal("nil client accepted")
	}
}

func TestAgentInstallerStage(t *testing.T) {
	f, a := newFakeAgent(t)
	f.set("POST /agent/v1/system/update/stage", reply(202, map[string]any{"operation_id": "j1", "job": map[string]any{"id": "j1", "state": "running"}}))
	f.set("GET /agent/v1/system/jobs/j1", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.polls++
		n := f.polls
		f.mu.Unlock()
		switch n {
		case 1:
			w.WriteHeader(502) // transient
		case 2:
			reply(200, map[string]any{"id": "j1", "state": "running"})(w, r)
		default:
			reply(200, map[string]any{"id": "j1", "state": "succeeded", "result": map[string]any{"path": "/var/lib/csd/system/staged/1.5.0", "version": "1.5.0"}})(w, r)
		}
	})
	res, err := a.Stage(context.Background(), StageRequest{BundlePath: "/var/lib/csd/updates/uploads/u1.csdb",
		Target: bundle.Target{Kind: "core", Path: "payload/core/c.tar.gz", SHA256: "ignored"}, Version: "1.5.0", BundleID: "B1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Path != "/var/lib/csd/system/staged/1.5.0" || res.Version != "1.5.0" {
		t.Fatalf("%+v", res)
	}
	b := f.body("POST /agent/v1/system/update/stage")
	if b["bundle_path"] != "/var/lib/csd/updates/uploads/u1.csdb" || b["target_id"] != "payload/core/c.tar.gz" || b["version"] != "1.5.0" || b["bundle_id"] != "B1" || b["sha256"] != nil {
		t.Fatalf("%v", b)
	}
}

func TestAgentInstallerStageFailures(t *testing.T) {
	f, a := newFakeAgent(t)
	// Refused synchronously, with the agent's error envelope.
	f.set("POST /agent/v1/system/update/stage", reply(400, map[string]any{"error": map[string]any{"code": "invalid_argument", "message": "bad path"}}))
	_, err := a.Stage(context.Background(), StageRequest{})
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrInvalid || ce.Message != "bad path" {
		t.Fatalf("%v", err)
	}
	// Job fails.
	f.set("POST /agent/v1/system/update/stage", reply(202, map[string]any{"job": map[string]any{"id": "j2", "state": "failed", "error": map[string]any{"code": "forbidden", "message": "untrusted"}}}))
	if _, err := a.Stage(context.Background(), StageRequest{}); !errors.As(err, &ce) || ce.Code != contracts.ErrForbidden {
		t.Fatalf("%v", err)
	}
	f.set("POST /agent/v1/system/update/stage", reply(202, map[string]any{"job": map[string]any{"id": "j3", "state": "canceled"}}))
	if _, err := a.Stage(context.Background(), StageRequest{}); err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("%v", err)
	}
	// Undecodable result.
	f.set("POST /agent/v1/system/update/stage", reply(202, map[string]any{"job": map[string]any{"id": "j4", "state": "succeeded", "result": "x"}}))
	if _, err := a.Stage(context.Background(), StageRequest{}); err == nil {
		t.Fatal("want decode error")
	}
	// Job never finishes: bounded by StageTimeout.
	f.set("POST /agent/v1/system/update/stage", reply(202, map[string]any{"operation_id": "j5", "job": map[string]any{"state": "running"}}))
	f.set("GET /agent/v1/system/jobs/j5", reply(200, map[string]any{"state": "running"}))
	a.StageTimeout = 30 * time.Millisecond
	if _, err := a.Stage(context.Background(), StageRequest{}); !errors.As(err, &ce) || ce.Code != contracts.ErrUnavailable {
		t.Fatalf("%v", err)
	}
	// Non-envelope error statuses map to codes.
	for code, want := range map[int]contracts.ErrorCode{400: contracts.ErrInvalid, 403: contracts.ErrForbidden, 404: contracts.ErrNotFound,
		409: contracts.ErrConflict, 501: contracts.ErrUnavailable, 500: contracts.ErrInternal} {
		f.set("GET /agent/v1/system/update/state", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		if _, err := a.State(context.Background()); !errors.As(err, &ce) || ce.Code != want {
			t.Errorf("%d: %v", code, err)
		}
	}
	// Unreachable agent and canceled context.
	b, _ := NewAgentInstaller("http://127.0.0.1:1", http.DefaultClient)
	if _, err := b.State(context.Background()); !errors.As(err, &ce) || ce.Code != contracts.ErrUnavailable {
		t.Fatalf("%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.State(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	// Bad JSON in a 200.
	f.set("GET /agent/v1/system/update/state", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{")) })
	if _, err := a.State(context.Background()); err == nil {
		t.Fatal("want decode error")
	}
}

func TestAgentInstallerActivateCommitRollbackStateTrust(t *testing.T) {
	f, a := newFakeAgent(t)
	f.set("POST /agent/v1/system/update/activate", reply(202, map[string]any{"operation_id": "j"}))
	f.set("POST /agent/v1/system/update/commit", reply(200, map[string]any{"committed": "1.5.0"}))
	f.set("POST /agent/v1/system/update/rollback", reply(202, map[string]any{"operation_id": "r"}))
	f.set("POST /agent/v1/system/update/trust", reply(200, map[string]any{"version": "1.5.0"}))
	f.set("GET /agent/v1/system/update/state", reply(200, map[string]any{"current": "1.5.0", "previous": "1.4.0", "pending": "", "state": "idle", "staged": []string{}}))
	ctx := context.Background()
	if err := a.Activate(ctx, ActivateRequest{Version: "1.5.0", HealthTimeout: 2 * time.Hour, BreakingSchema: true, BackupRef: "/b.zip"}); err != nil {
		t.Fatal(err)
	}
	b := f.body("POST /agent/v1/system/update/activate")
	if b["version"] != "1.5.0" || b["health_timeout"] != "30m0s" || b["commit_timeout"] != "31m0s" || b["breaking_schema"] != true || b["backup_ref"] != "/b.zip" {
		t.Fatalf("%v", b)
	}
	if err := a.Activate(ctx, ActivateRequest{Version: "1.5.0", HealthTimeoutS: "90s"}); err != nil {
		t.Fatal(err)
	}
	if b := f.body("POST /agent/v1/system/update/activate"); b["health_timeout"] != "1m30s" || b["commit_timeout"] != "2m30s" || b["breaking_schema"] != nil {
		t.Fatalf("%v", b)
	}
	if err := a.Commit(ctx, "1.5.0"); err != nil {
		t.Fatal(err)
	}
	if f.body("POST /agent/v1/system/update/commit")["version"] != "1.5.0" {
		t.Fatal("commit body")
	}
	if err := a.Rollback(ctx, RollbackRequest{To: "1.4.0", Reason: "gate"}); err != nil {
		t.Fatal(err)
	}
	if b := f.body("POST /agent/v1/system/update/rollback"); b["to"] != "1.4.0" || b["reason"] != "gate" {
		t.Fatalf("%v", b)
	}
	st, err := a.State(ctx)
	if err != nil || st.Current != "1.5.0" || st.Previous != "1.4.0" || st.State != "idle" {
		t.Fatalf("%+v %v", st, err)
	}
	if err := a.UpdateTrust(ctx, TrustRequest{AddKeys: []string{"RWQ"}, RevokeKeys: []string{"AA"}}); err != nil {
		t.Fatal(err)
	}
	if b := f.body("POST /agent/v1/system/update/trust"); b["add_keys"] == nil || b["revoke_keys"] == nil {
		t.Fatalf("%v", b)
	}
}

func TestActivateTimeouts(t *testing.T) {
	for in, want := range map[time.Duration][2]time.Duration{
		0:                {180 * time.Second, 240 * time.Second},
		time.Second:      {30 * time.Second, 90 * time.Second},
		10 * time.Minute: {10 * time.Minute, 11 * time.Minute},
		3 * time.Hour:    {30 * time.Minute, 31 * time.Minute},
	} {
		h, c := activateTimeouts(in)
		if h != want[0] || c != want[1] {
			t.Errorf("%v: %v %v", in, h, c)
		}
	}
}

func TestAgentInstallerLoadImage(t *testing.T) {
	f, a := newFakeAgent(t)
	f.set("POST /agent/v1/system/images/load", reply(202, map[string]any{"operation_id": "i", "job": map[string]any{"id": "i", "state": "succeeded"}}))
	if err := a.LoadImageFromBundle(context.Background(), "/var/lib/csd/updates/uploads/u.csdb", "payload/images/a.oci.tar"); err != nil {
		t.Fatal(err)
	}
	if b := f.body("POST /agent/v1/system/images/load"); b["target_id"] != "payload/images/a.oci.tar" {
		t.Fatalf("%v", b)
	}
	f.set("POST /agent/v1/system/images/load", reply(501, map[string]any{"error": map[string]any{"code": "unavailable", "message": "no container runtime"}}))
	var ce *contracts.Error
	if err := a.LoadImageFromBundle(context.Background(), "x", "y"); !errors.As(err, &ce) || ce.Code != contracts.ErrUnavailable || !errors.Is(err, ErrNoImageRuntime) {
		t.Fatalf("%v", err)
	}
	// Other errors are not mistaken for a missing runtime.
	f.set("POST /agent/v1/system/images/load", reply(403, map[string]any{"error": map[string]any{"code": "forbidden", "message": "untrusted"}}))
	if err := a.LoadImageFromBundle(context.Background(), "x", "y"); err == nil || errors.Is(err, ErrNoImageRuntime) {
		t.Fatalf("%v", err)
	}
	// A failed load job surfaces the job error.
	f.set("POST /agent/v1/system/images/load", reply(202, map[string]any{"operation_id": "i", "job": map[string]any{"id": "i", "state": "failed",
		"error": map[string]any{"code": "invalid_argument", "message": "not an images target"}}}))
	if err := a.LoadImageFromBundle(context.Background(), "x", "y"); err == nil || !strings.Contains(err.Error(), "not an images target") {
		t.Fatalf("%v", err)
	}
}
