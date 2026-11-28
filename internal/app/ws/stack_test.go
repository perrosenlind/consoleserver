package ws

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/brokerclient"
	bapi "github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

// stack is the real path a browser pane uses: session manager → broker API
// → app brokerclient → this bridge.
type stack struct {
	m   *session.Manager
	app *httptest.Server
}

func newStack(t *testing.T, fb *fake.Backend, st store.Store, ringDir string) *stack {
	t.Helper()
	m := session.New(session.Config{Backend: fb, Store: st, RingDir: ringDir, SweepInterval: time.Hour,
		RingBytes: 12 << 10}) // ~180 tiny frames: full ring, replay fits the 256-deep queues
	bs := bapi.New(m, bapi.Options{Version: "t", Authorizer: func(*http.Request) error { return nil }})
	bsrv := httptest.NewServer(bs.Handler())
	bc, err := brokerclient.New(bsrv.URL, nil, brokerclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/sessions/{id}/stream", New(bc, Options{}))
	app := httptest.NewServer(mux)
	t.Cleanup(func() {
		app.Close()
		bsrv.Close()
		bs.Close()
		m.Shutdown(context.Background())
	})
	return &stack{m: m, app: app}
}

// paneView reads a fresh pane's stream until quiet and returns the RX text
// and every gap event, checking each gap the way the web client relies on.
func paneView(t *testing.T, srv *httptest.Server, id string) (rx string, gaps []ServerMsg) {
	t.Helper()
	c := dial(t, srv, "/api/v1/sessions/"+id+"/stream")
	if m := read(t, c); m.T != "hello" {
		t.Fatalf("first message %+v", m)
	}
	var b strings.Builder
	deadline := time.Now().Add(testutil.Timeout(t))
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		_, raw, err := c.Read(ctx)
		cancel()
		if err != nil {
			break
		}
		var m ServerMsg
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		switch {
		case m.T == "rx":
			b.Write(m.D)
		case m.T == "ev" && m.Ev != nil && m.Ev.Type == contracts.EvGap:
			gaps = append(gaps, m)
		}
	}
	return b.String(), gaps
}

func TestPaneAttachExistingSessionShowsHistory(t *testing.T) {
	fb := fake.New()
	fb.AddPort("FT000001")
	st := store.NewMemory()
	dir := t.TempDir()
	s1 := newStack(t, fb, st, dir)
	sess, err := s1.m.OpenSession(context.Background(), contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: "FT000001"})
	if err != nil {
		t.Fatal(err)
	}
	// Enough output to fill the ring (many tiny frames), ending in a prompt.
	for i := 0; i < 600; i++ {
		_ = fb.InjectRX("FT000001", []byte("x"))
	}
	_ = fb.InjectRX("FT000001", []byte("\r\nswitch login: "))
	live, _ := s1.m.Session(sess.ID)
	testutil.Eventually(t, "prompt in ring", func() bool {
		fs := live.Ring().Snapshot()
		return len(fs) > 0 && strings.HasSuffix(string(fs[len(fs)-1].Data), "login: ")
	})

	rx, gaps := paneView(t, s1.app, sess.ID)
	if !strings.HasSuffix(rx, "switch login: ") {
		t.Fatalf("pane did not get the history (%d bytes)", len(rx))
	}
	if len(gaps) != 0 {
		t.Fatalf("spurious gaps on first attach: %+v", gaps)
	}

	// Server upgrade: broker and agent restart; the session is restored.
	if err := s1.m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	fb.Restart()
	s2 := newStack(t, fb, st, dir)
	if ids, err := s2.m.Restore(context.Background()); err != nil || len(ids) != 1 {
		t.Fatal(ids, err)
	}
	rx, gaps = paneView(t, s2.app, sess.ID)
	if !strings.HasSuffix(rx, "switch login: ") {
		t.Fatalf("restored pane is blank (%d bytes)", len(rx))
	}
	for _, g := range gaps {
		// The only count-less gap is the agent restart marker (count
		// unknown); everything else must carry a valid range.
		if g.Ev.Count == 0 && g.Ev.Data["reason"] != "agent_restarted" {
			t.Fatalf("empty gap %+v", g.Ev)
		}
	}
}
