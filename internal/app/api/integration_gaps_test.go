package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestWorkspacesREST(t *testing.T) {
	e := newEnv(t)
	e.expect(e.do("GET", "/api/v1/workspaces/w1", nil), 404, "not_found")
	r := e.do("PUT", "/api/v1/workspaces/w1", map[string]any{"name": "Lab", "layout": map[string]any{"panes": []int{1, 2}}})
	e.expect(r, 200, "")
	if r.m["id"] != "w1" || r.m["name"] != "Lab" || r.m["updated_at"] == nil {
		t.Fatalf("%s", r.raw)
	}
	// default name and layout
	e.expect(e.do("PUT", "/api/v1/workspaces/w2", map[string]any{}), 200, "")
	r = e.do("GET", "/api/v1/workspaces/w2", nil)
	if r.m["name"] != "w2" {
		t.Fatalf("%s", r.raw)
	}
	r = e.do("GET", "/api/v1/workspaces?limit=1", nil)
	if len(r.m["items"].([]any)) != 1 || r.m["next_cursor"] == nil {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("PUT", "/api/v1/workspaces/bad%20id", map[string]any{}), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/workspaces/w3", map[string]any{"name": " x"}), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/workspaces/w3", map[string]any{"bogus": 1}), 400, "invalid_argument")
	big := map[string]any{"layout": strings.Repeat("x", MaxWorkspaceLayout)}
	e.expect(e.do("PUT", "/api/v1/workspaces/w3", big), 429, "resource_limit")
	e.expect(e.do("GET", "/api/v1/workspaces?limit=0", nil), 400, "invalid_argument")
	r = e.do("DELETE", "/api/v1/workspaces/w1", nil)
	if r.status != 204 {
		t.Fatal(r.status)
	}
	e.expect(e.do("DELETE", "/api/v1/workspaces/w1", nil), 404, "not_found")
}

func TestSessionLinesExposed(t *testing.T) {
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindSerial, "a1")
	r := e.do("GET", "/api/v1/sessions/"+sid, nil)
	lines, ok := r.m["lines"].(map[string]any)
	if !ok || lines["dtr"] != false {
		t.Fatalf("lines missing: %s", r.raw)
	}
	p := contracts.Principal{Name: "anonymous", Source: contracts.SourceREST, ClientID: "c1"}
	if _, err := e.fb.AcquireConfigLock(context.Background(), sid, p, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.fb.SetLines(context.Background(), sid, contracts.ModemLines{DTR: true}, p); err != nil {
		t.Fatal(err)
	}
	r = e.do("GET", "/api/v1/sessions/"+sid, nil)
	if r.m["lines"].(map[string]any)["dtr"] != true {
		t.Fatalf("%s", r.raw)
	}
	// non-serial sessions have no lines
	ssh := e.fb.AddSession(contracts.KindSSH, "p1")
	if r := e.do("GET", "/api/v1/sessions/"+ssh, nil); r.m["lines"] != nil {
		t.Fatalf("%s", r.raw)
	}
	// broker failure leaves lines unset
	e.fb.Fail = func(m string) error {
		if m == "PortState" {
			return contracts.Errf(contracts.ErrUnavailable, "x")
		}
		return nil
	}
	sid2 := e.fb.AddSession(contracts.KindSerial, "a2")
	if r := e.do("GET", "/api/v1/sessions/"+sid2, nil); r.status != 200 || r.m["lines"] != nil {
		t.Fatalf("%s", r.raw)
	}
}

func TestLogDownloadAttribution(t *testing.T) {
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindSerial, "a1")
	r := e.do("GET", "/api/v1/sessions/"+sid+"/log?client=web&client_id=tab-9", nil)
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	evs, _ := e.api.Deps().Events.ListEvents(context.Background(), EventQuery{Limit: 10})
	found := false
	for _, ev := range evs {
		if ev.Type == "session.log_downloaded" && ev.Source == contracts.SourceWeb && ev.Data["client_id"] == "tab-9" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no attributed audit event: %+v", evs)
	}
	e.expect(e.do("GET", "/api/v1/sessions/"+sid+"/log?client_id=bad%20id", nil), 400, "invalid_argument")
}

type routeFeature struct{}

func (routeFeature) Register(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/feature", func(w http.ResponseWriter, r *http.Request) {
		restx.WriteJSON(w, 200, map[string]any{"source": restx.Principal(r).Source})
	})
	m.HandleFunc("POST /api/v1/files/upload", func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			restx.WriteError(w, err)
			return
		}
		restx.WriteJSON(w, 200, map[string]any{"n": n})
	})
	m.HandleFunc("GET /api/v1/events", func(w http.ResponseWriter, _ *http.Request) {
		restx.WriteJSON(w, 200, map[string]any{"external": true})
	})
}

func TestFeatureRoutesAndStreaming(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.Routes = []restx.Routes{routeFeature{}}
		d.ExternalEvents = true
	})
	r := e.do("GET", "/api/v1/feature", nil, "X-CSD-Client", "web")
	if r.m["source"] != "WEB" {
		t.Fatalf("principal not resolved: %s", r.raw)
	}
	if r := e.do("GET", "/api/v1/events", nil); r.m["external"] != true {
		t.Fatalf("%s", r.raw)
	}
	// uploads bypass the 1 MiB body limit and idempotency buffering
	body := bytes.Repeat([]byte("x"), 3<<20)
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/files/upload", bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "k1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(raw), `"n":3145728`) || res.Header.Get("Idempotent-Replayed") != "" {
		t.Fatalf("%d %s", res.StatusCode, raw)
	}
	// other routes are still limited
	r = e.do("POST", "/api/v1/devices", strings.Repeat(" ", 2<<20))
	if r.status != 413 && r.status != 400 {
		t.Fatalf("not limited: %d", r.status)
	}
}

func TestMemWorkspaceRepo(t *testing.T) {
	r := NewMemWorkspaceRepo()
	ctx := context.Background()
	if _, err := r.PutWorkspace(ctx, Workspace{ID: "a", Name: "A"}); err != nil {
		t.Fatal(err)
	}
	ws, err := r.GetWorkspace(ctx, "a")
	if err != nil || ws.UpdatedAt.IsZero() {
		t.Fatal(ws, err)
	}
	l, _ := r.ListWorkspaces(ctx, ListQuery{Limit: 10})
	if len(l) != 1 {
		t.Fatal(l)
	}
	if err := r.DeleteWorkspace(ctx, "a"); err != nil {
		t.Fatal(err)
	}
}

type rangeLogs struct {
	LogExporter
	from, to string
}

func (r *rangeLogs) ResolveRange(_ context.Context, _ string, from, to time.Time, fb, tb string) (time.Time, time.Time, error) {
	r.from, r.to = fb, tb
	if fb == "missing" {
		return from, to, contracts.Errf(contracts.ErrNotFound, "bookmark")
	}
	return time.Unix(1, 0), time.Unix(2, 0), nil
}

func TestLogBookmarkRange(t *testing.T) {
	var rl *rangeLogs
	e := newEnv(t, func(d *Deps) {
		rl = &rangeLogs{LogExporter: d.Broker.(LogExporter)}
		d.Logs = rl
	})
	sid := e.fb.AddSession(contracts.KindSerial, "a1")
	if r := e.do("GET", "/api/v1/sessions/"+sid+"/log?format=asciicast&bookmark_from=b1&to_bookmark=b2", nil); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if rl.from != "b1" || rl.to != "b2" {
		t.Fatal(rl.from, rl.to)
	}
	e.expect(e.do("GET", "/api/v1/sessions/"+sid+"/log?bookmark_from=missing", nil), 404, "not_found")
	plain := newEnv(t)
	sid2 := plain.fb.AddSession(contracts.KindSerial, "a1")
	plain.expect(plain.do("GET", "/api/v1/sessions/"+sid2+"/log?bookmark_from=b1", nil), 503, "unavailable")
}

func TestSessionLiveSettings(t *testing.T) {
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindSerial, "a1")
	r := e.do("GET", "/api/v1/sessions/"+sid, nil)
	if st, ok := r.m["settings"].(map[string]any); !ok || st["baud"] != float64(9600) {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/config-lock", map[string]any{}, "X-CSD-Client-Id", "c1"), 200, "")
	s := contracts.DefaultSerialSettings()
	s.Baud = 115200
	r = e.do("PUT", "/api/v1/sessions/"+sid+"/settings", s, "X-CSD-Client-Id", "c1")
	if r.status != 200 || r.m["settings"].(map[string]any)["baud"] != float64(115200) {
		t.Fatalf("%d %s", r.status, r.raw)
	}
}
