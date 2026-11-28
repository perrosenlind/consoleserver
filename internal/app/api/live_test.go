package api

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var baud115200 = map[string]any{"baud": 115200, "data_bits": 8, "parity": "none", "stop_bits": 1, "flow": "none"}

func liveOf(r resp) map[string]any {
	l, _ := r.m["live"].(map[string]any)
	return l
}

func countCalls(e *env, name string) int {
	n := 0
	for _, c := range e.fb.Calls() {
		if c == name {
			n++
		}
	}
	return n
}

func TestPatchAdapterAppliesLive(t *testing.T) {
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindSerial, "a1")
	r := e.do("PATCH", "/api/v1/adapters/a1", map[string]any{"settings": baud115200}, "X-CSD-Client-Id", "web-1")
	e.expect(r, 200, "")
	l := liveOf(r)
	if l["applied"] != true || l["session_id"] != sid {
		t.Fatalf("live=%v raw=%s", l, r.raw)
	}
	if r.m["name"] != "CONSOLE-01" {
		t.Fatalf("adapter fields missing: %s", r.raw)
	}
	st, _, err := e.fb.PortState(context.Background(), sid)
	if err != nil || st.Baud != 115200 {
		t.Fatalf("port state %v %v", st, err)
	}
	s, _ := e.fb.GetSession(context.Background(), sid)
	if s.ConfigLock != nil {
		t.Fatalf("lock not released: %+v", s.ConfigLock)
	}
	ad, _ := e.ads.GetAdapter(context.Background(), "a1")
	if ad.Settings.Baud != 115200 {
		t.Fatalf("default not stored: %+v", ad.Settings)
	}
}

func TestPatchAdapterLiveVariants(t *testing.T) {
	e := newEnv(t)
	r := e.do("PATCH", "/api/v1/adapters/a1", map[string]any{"settings": baud115200})
	if l := liveOf(r); l["applied"] != false || l["reason"] != "no open session" {
		t.Fatalf("%s", r.raw)
	}
	r = e.do("PATCH", "/api/v1/adapters/a1", map[string]any{"name": "CONSOLE-10"})
	if _, ok := r.m["live"]; ok {
		t.Fatalf("unexpected live: %s", r.raw)
	}
	sid := e.fb.AddSession(contracts.KindSerial, "a1")
	r = e.do("PATCH", "/api/v1/adapters/a1", map[string]any{"settings": baud115200, "apply_live": false})
	e.expect(r, 200, "")
	if _, ok := r.m["live"]; ok || slices.Contains(e.fb.Calls(), "ApplySettings") {
		t.Fatalf("apply_live=false applied: %s %v", r.raw, e.fb.Calls())
	}
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/config-lock", nil, "X-CSD-Client-Id", "pane-9"), 200, "")
	r = e.do("PATCH", "/api/v1/adapters/a1", map[string]any{"settings": baud115200}, "X-CSD-Client-Id", "web-1")
	l := liveOf(r)
	if l["applied"] != false || l["session_id"] != sid || l["reason"] != "config lock held by pane-9" {
		t.Fatalf("%s", r.raw)
	}
	if slices.Contains(e.fb.Calls(), "ApplySettings") {
		t.Fatal("applied despite foreign lock")
	}
	r = e.do("PATCH", "/api/v1/adapters/a1", map[string]any{"settings": baud115200}, "X-CSD-Client-Id", "pane-9")
	if l := liveOf(r); l["applied"] != true {
		t.Fatalf("%s", r.raw)
	}
	if s, _ := e.fb.GetSession(context.Background(), sid); s.ConfigLock == nil {
		t.Fatal("holder's own lock was released")
	}
}

func TestPatchAdapterLiveErrors(t *testing.T) {
	for _, tc := range []struct{ fail, want string }{
		{"ListSessions", "cannot list sessions: boom"},
		{"AcquireConfigLock", "boom"},
		{"ApplySettings", "boom"},
	} {
		e := newEnv(t)
		e.fb.AddSession(contracts.KindSerial, "a1")
		e.fb.Fail = func(m string) error {
			if m == tc.fail {
				return errors.New("boom")
			}
			return nil
		}
		r := e.do("PATCH", "/api/v1/adapters/a1", map[string]any{"settings": baud115200})
		e.expect(r, 200, "")
		if l := liveOf(r); l["applied"] != false || l["reason"] != tc.want {
			t.Fatalf("%s: %s", tc.fail, r.raw)
		}
	}
	e := newEnv(t)
	e.fb.AddSession(contracts.KindSerial, "a1")
	e.fb.Fail = func(m string) error {
		if m == "ReleaseConfigLock" {
			return errors.New("boom")
		}
		return nil
	}
	if l := liveOf(e.do("PATCH", "/api/v1/adapters/a1", map[string]any{"settings": baud115200})); l["applied"] != true {
		t.Fatal("release failure must not fail apply")
	}
}

func TestErrReason(t *testing.T) {
	if errReason(contracts.Errf(contracts.ErrLocked, "x")) != "x" || errReason(errors.New("y")) != "y" {
		t.Fatal("errReason")
	}
}

func TestSessionsListFillsLiveSettings(t *testing.T) {
	e := newEnv(t)
	s1 := e.fb.AddSession(contracts.KindSerial, "a1")
	e.fb.AddSession(contracts.KindSerial, "a3")
	e.expect(e.do("POST", "/api/v1/sessions/"+s1+"/config-lock", nil, "X-CSD-Client-Id", "c"), 200, "")
	e.expect(e.do("PUT", "/api/v1/sessions/"+s1+"/settings", baud115200, "X-CSD-Client-Id", "c"), 200, "")
	r := e.do("GET", "/api/v1/sessions", nil)
	items, _ := r.m["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("%s", r.raw)
	}
	found := false
	for _, it := range items {
		m := it.(map[string]any)
		st, _ := m["settings"].(map[string]any)
		if st == nil || m["lines"] == nil {
			t.Fatalf("settings/lines missing: %s", r.raw)
		}
		if m["id"] == s1 {
			found = st["baud"] == float64(115200)
		}
	}
	if !found {
		t.Fatalf("live baud not reported: %s", r.raw)
	}
	n := countCalls(e, "PortState")
	e.do("GET", "/api/v1/sessions", nil)
	if m := countCalls(e, "PortState"); m != n {
		t.Fatalf("PortState not cached: %d -> %d", n, m)
	}
}

func TestSessionsListPortStateFailureAndNoPortStater(t *testing.T) {
	e := newEnv(t)
	e.fb.AddSession(contracts.KindSerial, "a1")
	e.fb.Fail = func(m string) error {
		if m == "PortState" {
			return errors.New("down")
		}
		return nil
	}
	r := e.do("GET", "/api/v1/sessions", nil)
	e.expect(r, 200, "")
	if it := r.m["items"].([]any)[0].(map[string]any); it["settings"] != nil {
		t.Fatalf("settings should be unset: %s", r.raw)
	}
	e2 := newEnv(t, func(d *Deps) { d.Broker = struct{ contracts.Broker }{d.Broker} })
	e2.fb.AddSession(contracts.KindSerial, "a1")
	e2.expect(e2.do("GET", "/api/v1/sessions", nil), 200, "")
}

func TestPortCacheBounds(t *testing.T) {
	var c portCache
	c.put("a", portEntry{at: time.Now()})
	if _, ok := c.get("a"); !ok {
		t.Fatal("miss")
	}
	c.put("old", portEntry{at: time.Now().Add(-time.Minute)})
	if _, ok := c.get("old"); ok {
		t.Fatal("stale hit")
	}
	c.forget("a")
	if _, ok := c.get("a"); ok {
		t.Fatal("forget")
	}
	for i := range portCacheMax + 5 {
		c.put(time.Duration(i).String(), portEntry{at: time.Now()})
	}
	if len(c.m) > portCacheMax {
		t.Fatalf("unbounded: %d", len(c.m))
	}
}
