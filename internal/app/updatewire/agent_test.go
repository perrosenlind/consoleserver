package updatewire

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

	"github.com/perrosenlind/consoleserver/internal/app/update"
	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type agentReq struct {
	Method, Path string
	Body         map[string]any
}

// fakeAgent is an httptest host agent: responses per "METHOD path", requests are recorded.
type fakeAgent struct {
	mu    sync.Mutex
	reqs  []agentReq
	resp  map[string]func(w http.ResponseWriter)
	srv   *httptest.Server
	agent *HTTPAgent
}

func newFakeAgent(t *testing.T) *fakeAgent {
	t.Helper()
	f := &fakeAgent{resp: map[string]func(w http.ResponseWriter){}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		f.mu.Lock()
		f.reqs = append(f.reqs, agentReq{r.Method, r.URL.Path, body})
		h := f.resp[r.Method+" "+r.URL.Path]
		f.mu.Unlock()
		if h == nil {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
			return
		}
		h(w)
	}))
	t.Cleanup(f.srv.Close)
	a, err := NewHTTPAgent(f.srv.URL+"/", f.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	f.agent = a
	return f
}

func (f *fakeAgent) on(key string, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resp[key] = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func (f *fakeAgent) last() agentReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[len(f.reqs)-1]
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestNewHTTPAgent(t *testing.T) {
	for _, u := range []string{"ftp://x", "http://", "://bad", "unix:/x"} {
		if _, err := NewHTTPAgent(u, nil); err == nil {
			t.Errorf("%q: want error", u)
		}
	}
	hc := &http.Client{Timeout: time.Second}
	a, err := NewHTTPAgent("https://127.0.0.1:7443", hc)
	if err != nil {
		t.Fatal(err)
	}
	if a.hc == hc || a.hc.Timeout != 0 || hc.Timeout != time.Second {
		t.Fatal("client must be copied with Timeout 0")
	}
	if a, err = NewHTTPAgent("http://192.0.2.10", nil); err != nil || a.hc == nil {
		t.Fatal(err)
	}
}

func TestAgentInstaller(t *testing.T) {
	f := newFakeAgent(t)
	in := AgentInstaller{Agent: f.agent}
	ctx := context.Background()

	f.on("POST "+PathUpdateStage, 200, `{"path":"/usr/lib/csd/1.5.0"}`)
	res, err := in.Stage(ctx, update.StageRequest{BundlePath: "/var/lib/csd/updates/uploads/x.csdb", Version: "1.5.0",
		Target: bundle.Target{Kind: "core", Path: "payload/core/x.tar.gz"}})
	if err != nil || res.Path != "/usr/lib/csd/1.5.0" || res.Version != "1.5.0" {
		t.Fatal(res, err)
	}
	if r := f.last(); r.Body["bundle_path"] != "/var/lib/csd/updates/uploads/x.csdb" || r.Body["target"].(map[string]any)["kind"] != "core" {
		t.Fatal(r)
	}

	f.on("POST "+PathUpdateActivate, 202, `{}`)
	if err := in.Activate(ctx, update.ActivateRequest{Version: "1.5.0", HealthTimeout: 3 * time.Minute, BackupRef: "/b"}); err != nil {
		t.Fatal(err)
	}
	if r := f.last(); r.Body["health_timeout"] != "3m0s" || r.Body["version"] != "1.5.0" || r.Body["backup_ref"] != "/b" {
		t.Fatal(r)
	}
	if err := in.Activate(ctx, update.ActivateRequest{Version: "1.5.0", HealthTimeoutS: "180s"}); err != nil || f.last().Body["health_timeout"] != "180s" {
		t.Fatal(err, f.last())
	}

	if err := in.Commit(ctx, "1.5.0"); err != nil || f.last().Path != PathUpdateCommit || f.last().Body["version"] != "1.5.0" {
		t.Fatal(err, f.last())
	}
	if err := in.Rollback(ctx, update.RollbackRequest{To: "1.4.2", Reason: "r"}); err != nil || f.last().Body["to"] != "1.4.2" {
		t.Fatal(err, f.last())
	}
	f.on("GET "+PathUpdateState, 200, `{"current":"1.5.0","previous":"1.4.2","state":"idle"}`)
	st, err := in.State(ctx)
	if err != nil || st.Current != "1.5.0" || st.Previous != "1.4.2" || f.last().Method != "GET" {
		t.Fatal(st, err)
	}
	if err := in.UpdateTrust(ctx, update.TrustRequest{RevokeKeys: []string{"8A1B2C3D4E5F6071"}}); err != nil || f.last().Path != PathUpdateTrust {
		t.Fatal(err, f.last())
	}

	f.on("POST "+PathUpdateRollback, 409, `{"error":{"code":"conflict","message":"not previous"}}`)
	if err := in.Rollback(ctx, update.RollbackRequest{To: "0.1.0"}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	f.on("POST "+PathUpdateCommit, 404, `nope`)
	if err := in.Commit(ctx, "1"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
}

func TestHTTPAgentCallErrors(t *testing.T) {
	f := newFakeAgent(t)
	ctx := context.Background()
	big := `"` + strings.Repeat("x", MaxAgentBody) + `"`
	f.on("GET /big", 200, big)
	var s string
	if err := f.agent.Call(ctx, "GET", "/big", nil, &s); code(err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
	f.on("GET /bad", 200, `{`)
	var m map[string]any
	if err := f.agent.Call(ctx, "GET", "/bad", nil, &m); code(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	f.on("GET /empty", 204, ``)
	if err := f.agent.Call(ctx, "GET", "/empty", nil, &m); err != nil {
		t.Fatal(err)
	}
	if err := f.agent.Call(ctx, "POST", "/x", func() {}, nil); code(err) != contracts.ErrInternal {
		t.Fatal("unencodable body", err)
	}
	if err := f.agent.Call(ctx, "BAD METHOD", "/x", nil, nil); code(err) != contracts.ErrInternal {
		t.Fatal("bad method", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := f.agent.Call(cctx, "GET", "/x", nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	f.srv.Close()
	if err := f.agent.Call(ctx, "GET", "/x", nil, nil); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
}

// errBody fails mid-read.
type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("reset") }
func (errBody) Close() error             { return nil }

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPAgentReadError(t *testing.T) {
	hc := &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: errBody{}, Header: http.Header{}}, nil
	})}
	a, _ := NewHTTPAgent("http://192.0.2.10", hc)
	if err := a.Call(context.Background(), "GET", "/x", nil, nil); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
}

func TestAgentPackages(t *testing.T) {
	f := newFakeAgent(t)
	p := AgentPackages{Agent: f.agent}
	ctx := context.Background()
	f.on("GET "+PathPackages, 200, `[{"name":"openssl","current":"3.0.15-1","candidate":"3.0.16-1","security":true}]`)
	ps, err := p.Upgradable(ctx)
	if err != nil || len(ps) != 1 || ps[0].Name != "openssl" || !ps[0].Security {
		t.Fatal(ps, err)
	}
	f.on("GET "+PathPackages, 200, `{"items":[{"name":"a"},{"name":"b"}]}`)
	if ps, err = p.Upgradable(ctx); err != nil || len(ps) != 2 {
		t.Fatal(ps, err)
	}
	f.on("GET "+PathPackages, 200, `{"items":null}`)
	if ps, err = p.Upgradable(ctx); err != nil || ps == nil || len(ps) != 0 {
		t.Fatal(ps, err)
	}
	f.on("GET "+PathPackages, 200, `null`)
	if ps, err = p.Upgradable(ctx); err != nil || ps == nil || len(ps) != 0 {
		t.Fatal(ps, err)
	}
	f.on("GET "+PathPackages, 200, `[1]`)
	if _, err = p.Upgradable(ctx); code(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	f.on("GET "+PathPackages, 200, `{"items":1}`)
	if _, err = p.Upgradable(ctx); code(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	many := make([]update.Package, MaxPackages+5)
	for i := range many {
		many[i].Name = "p"
	}
	b, _ := json.Marshal(many)
	f.on("GET "+PathPackages, 200, string(b))
	if ps, err = p.Upgradable(ctx); err != nil || len(ps) != MaxPackages {
		t.Fatal(len(ps), err)
	}
	f.on("GET "+PathPackages, 503, `{"error":{"code":"unavailable","message":"no network"}}`)
	if _, err = p.Upgradable(ctx); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}

	f.on("POST "+PathPackageUpgrade, 200, `{"upgraded":["openssl"],"reboot_required":true,"log":"`+strings.Repeat("y", MaxUpgradeLog+10)+`"}`)
	res, err := p.Upgrade(ctx, nil)
	if err != nil || !res.RebootRequired || len(res.Log) != MaxUpgradeLog || res.Upgraded[0] != "openssl" {
		t.Fatal(res.RebootRequired, len(res.Log), err)
	}
	if pk, ok := f.last().Body["packages"].([]any); !ok || len(pk) != 0 {
		t.Fatal("empty package list must be sent as []", f.last().Body)
	}
	up := make([]string, MaxPackages+1)
	ub, _ := json.Marshal(map[string]any{"upgraded": up})
	f.on("POST "+PathPackageUpgrade, 200, string(ub))
	if res, err = p.Upgrade(ctx, []string{"openssl"}); err != nil || len(res.Upgraded) != MaxPackages {
		t.Fatal(len(res.Upgraded), err)
	}
	f.on("POST "+PathPackageUpgrade, 500, `boom`)
	if _, err = p.Upgrade(ctx, []string{"openssl"}); err == nil {
		t.Fatal("want error")
	}
}

func TestAgentImages(t *testing.T) {
	f := newFakeAgent(t)
	im := AgentImages{Agent: f.agent}
	if err := im.LoadImage(context.Background(), "csd-app", "/var/lib/csd/updates/images/a.oci.tar"); err != nil {
		t.Fatal(err)
	}
	if r := f.last(); r.Path != PathImageLoad || r.Body["component"] != "csd-app" {
		t.Fatal(r)
	}
	if err := im.LoadImage(context.Background(), "", "x"); err == nil {
		t.Fatal("want error")
	}
}
