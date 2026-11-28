package events

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestEmitSinceAndEviction(t *testing.T) {
	l := New(3)
	if l.Head() != 0 {
		t.Fatal("head")
	}
	if evs, _ := l.Since(0, 0); len(evs) != 0 {
		t.Fatal("empty")
	}
	for i := 0; i < 5; i++ {
		l.Emit("adapter.added", "k", map[string]any{"i": i})
	}
	if l.Head() != 5 {
		t.Fatal("head")
	}
	cases := []struct {
		since    uint64
		limit    int
		wantSeqs []uint64
		gapLost  uint64
	}{
		{0, 0, []uint64{0, 3, 4, 5}, 2},
		{1, 0, []uint64{0, 3, 4, 5}, 1},
		{2, 0, []uint64{3, 4, 5}, 0},
		{3, 0, []uint64{4, 5}, 0},
		{3, 1, []uint64{4}, 0},
		{5, 0, nil, 0},
		{99, 0, []uint64{0, 3, 4, 5}, 2}, // cursor from a previous agent run: restart
	}
	for _, c := range cases {
		evs, _ := l.Since(c.since, c.limit)
		if len(evs) != len(c.wantSeqs) {
			t.Fatalf("since %d: %d events", c.since, len(evs))
		}
		for i, e := range evs {
			if e.Seq != c.wantSeqs[i] {
				t.Fatalf("since %d: seq %d", c.since, e.Seq)
			}
		}
		if c.gapLost > 0 {
			if evs[0].Type != GapType || evs[0].Data["lost"] != c.gapLost {
				t.Fatalf("since %d: gap %+v", c.since, evs[0])
			}
		}
	}
}

func TestWait(t *testing.T) {
	l := New(10)
	ctx := context.Background()
	start := time.Now()
	evs, err := l.Wait(ctx, 0, 0, 30*time.Millisecond)
	if err != nil || len(evs) != 0 || time.Since(start) < 25*time.Millisecond {
		t.Fatalf("timeout path: %v %v", evs, err)
	}
	go func() { time.Sleep(20 * time.Millisecond); l.Emit("health.undervoltage", "", nil) }()
	evs, err = l.Wait(ctx, 0, 0, 5*time.Second)
	if err != nil || len(evs) != 1 || evs[0].Type != "health.undervoltage" {
		t.Fatalf("%v %v", evs, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.Wait(cctx, 1, 0, time.Second); err == nil {
		t.Fatal("expected ctx error")
	}
}

func TestHandler(t *testing.T) {
	l := New(10)
	l.Emit("a", "k1", nil)
	l.Emit("b", "k2", nil)
	srv := httptest.NewServer(l.Handler())
	defer srv.Close()
	get := func(q string) (int, []contracts.HostEvent, http.Header) {
		resp, err := http.Get(srv.URL + "?" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var evs []contracts.HostEvent
		if resp.StatusCode == 200 {
			if err := json.NewDecoder(resp.Body).Decode(&evs); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode, evs, resp.Header
	}
	code, evs, h := get("since=1")
	if code != 200 || len(evs) != 1 || evs[0].Type != "b" || h.Get("X-CSD-Events-Head") != "2" {
		t.Fatalf("%d %+v", code, evs)
	}
	code, evs, _ = get("since=0&limit=1")
	if code != 200 || len(evs) != 1 || evs[0].Seq != 1 {
		t.Fatalf("%d %+v", code, evs)
	}
	code, evs, _ = get("since=2&wait=10ms")
	if code != 200 || evs == nil || len(evs) != 0 {
		t.Fatalf("timeout: %d %+v", code, evs)
	}
	for _, bad := range []string{"since=x", "wait=nope", "wait=-1s", "limit=-2", "limit=z"} {
		if code, _, _ := get(bad); code != 400 {
			t.Fatalf("%s: %d", bad, code)
		}
	}
}
