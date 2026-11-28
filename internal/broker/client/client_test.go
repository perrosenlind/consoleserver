package client

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

const adapter = "FT000001"

var pr = contracts.Principal{Name: "anonymous", Source: contracts.SourceMCP, ClientID: "mcp-1"}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func setup(t *testing.T) (*Client, *fake.Backend, *session.Manager) {
	t.Helper()
	fb := fake.New()
	fb.AddPort(adapter)
	dir := t.TempDir()
	m := session.New(session.Config{Backend: fb, Logs: func(sid, key string, over func(uint64)) (session.LogSink, error) {
		return logwriter.New(logwriter.Options{Dir: dir, LogKey: key, SessionID: sid, OnOverflow: over})
	}})
	t.Cleanup(func() { m.Shutdown(context.Background()) })
	srv := httptest.NewTLSServer(api.New(m, api.Options{Logs: &api.LogExporter{Dir: dir, Lookup: m.SessionRecord}}).Handler())
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, srv.Client().Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	return c, fb, m
}

func TestNew(t *testing.T) {
	if _, err := New("ftp://x", nil); err == nil {
		t.Fatal("scheme")
	}
	if _, err := New("http://[::1", nil); err == nil {
		t.Fatal("parse")
	}
}

func TestAllMethods(t *testing.T) {
	c, fb, _ := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if h, err := c.Health(ctx); err != nil || h.Component != "broker" {
		t.Fatal(h, err)
	}
	s, err := c.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter, Principal: pr})
	if err != nil {
		t.Fatal(err)
	}
	if ss, err := c.ListSessions(ctx); err != nil || len(ss) != 1 {
		t.Fatal(ss, err)
	}
	if g, err := c.GetSession(ctx, s.ID); err != nil || g.ID != s.ID {
		t.Fatal(err)
	}
	if _, err := c.GetSession(ctx, "nope"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	st, err := c.Stream(ctx, s.ID, pr, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	waitFor := func(pred func(contracts.Frame) bool) contracts.Frame {
		t.Helper()
		for {
			select {
			case f, ok := <-st.Frames():
				if !ok {
					t.Fatal("stream closed")
				}
				if pred(f) {
					return f
				}
			case <-ctx.Done():
				t.Fatal("timeout")
			}
		}
	}
	waitFor(func(f contracts.Frame) bool { return f.Event != nil && f.Event.Type == contracts.EvAttach })
	fb.InjectRX(adapter, []byte("hello"))
	waitFor(func(f contracts.Frame) bool { return f.Dir == contracts.DirRX && string(f.Data) == "hello" })
	if err := c.Send(ctx, s.ID, contracts.TXRequest{Data: []byte("a"), Principal: pr}); err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, []byte("b")); err != nil {
		t.Fatal(err)
	}
	waitFor(func(f contracts.Frame) bool { return f.Dir == contracts.DirTX && string(f.Data) == "b" })
	if string(fb.TX(adapter)) != "ab" {
		t.Fatal("tx")
	}
	if err := c.Resize(ctx, s.ID, 80, 24); err != nil {
		t.Fatal(err)
	}
	if err := c.SetTXMode(ctx, s.ID, contracts.TXExclusive, "other", pr); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(ctx, s.ID, contracts.TXRequest{Data: []byte("x"), Principal: pr}); code(err) != contracts.ErrTXDenied {
		t.Fatal(err)
	}
	st.Write(ctx, []byte("y"))
	waitFor(func(f contracts.Frame) bool { return f.Event != nil && f.Event.Type == wire.EvTXRejected })
	c.SetTXMode(ctx, s.ID, contracts.TXShared, "", pr)
	if _, err := c.AcquireConfigLock(ctx, s.ID, pr, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if l, err := c.HeartbeatConfigLock(ctx, s.ID, pr); err != nil || l.Holder != "mcp-1" || time.Duration(l.TTL) != 10*time.Second {
		t.Fatal(l, err)
	}
	set := contracts.SerialSettings{Baud: 38400, DataBits: 8, Parity: contracts.ParityEven, StopBits: 1, Flow: contracts.FlowNone}
	if err := c.ApplySettings(ctx, s.ID, set, pr); err != nil {
		t.Fatal(err)
	}
	if err := c.SetLines(ctx, s.ID, contracts.ModemLines{RTS: true}, pr); err != nil {
		t.Fatal(err)
	}
	if gs, gl, err := c.PortState(ctx, s.ID); err != nil || gs.Baud != 38400 || !gl.RTS {
		t.Fatal(gs, gl, err)
	}
	if err := c.ReleaseConfigLock(ctx, s.ID, pr); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ForceTakeoverConfigLock(ctx, s.ID, pr, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := c.ForceReleaseConfigLock(ctx, s.ID, pr); err != nil {
		t.Fatal(err)
	}
	if err := c.SendBreak(ctx, s.ID, 200*time.Millisecond, pr); err != nil {
		t.Fatal(err)
	}
	if b := fb.Breaks(adapter); len(b) != 1 || b[0] != 200*time.Millisecond {
		t.Fatal(b)
	}
	if err := c.SetLogging(ctx, s.ID, true, pr); err != nil {
		t.Fatal(err)
	}
	if bm, err := c.AddBookmark(ctx, s.ID, "mark", pr); err != nil || bm.Comment != "mark" {
		t.Fatal(bm, err)
	}
	if bms, err := c.ListBookmarks(ctx, s.ID); err != nil || len(bms) != 1 {
		t.Fatal(bms, err)
	}
	st.Close()
	st.Close() // idempotent
	if err := c.CloseSession(ctx, s.ID, pr); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := c.ExportLog(ctx, s.ID, url.Values{"format": {"raw"}}, &buf); err != nil || buf.String() != "hello" {
		t.Fatalf("export %q %v", buf.String(), err)
	}
	if err := c.ExportLog(ctx, "nope", url.Values{}, &buf); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := c.Attach(ctx, "nope", pr, 0, false); code(err) != contracts.ErrNotFound {
		t.Fatalf("attach missing: %v", err)
	}
}

func TestStreamEndsWithSession(t *testing.T) {
	c, _, _ := setup(t)
	ctx := context.Background()
	s, _ := c.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	sub, err := c.Attach(ctx, s.ID, contracts.Principal{Name: "x", Source: contracts.SourceREST, Remote: "192.0.2.1"}, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	c.CloseSession(ctx, s.ID, pr)
	timeout := time.After(testutil.Timeout(t))
	for {
		select {
		case _, ok := <-sub.Frames():
			if !ok {
				sub.Close()
				return
			}
		case <-timeout:
			t.Fatal("stream did not end")
		}
	}
}

func TestTransportErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/broker/v1/sessions":
			w.WriteHeader(502)
		case "/broker/v1/health":
			w.Write([]byte("{bad"))
		case "/broker/v1/sessions/x/input":
			w.WriteHeader(202) // approval without envelope → treated as success
		default:
			w.WriteHeader(418)
		}
	}))
	c, _ := New(srv.URL+"/", nil)
	ctx := context.Background()
	if _, err := c.ListSessions(ctx); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if _, err := c.Health(ctx); code(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	if err := c.Send(ctx, "x", contracts.TXRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Attach(ctx, "y", pr, 0, false); code(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	if err := c.ExportLog(ctx, "y", nil, &bytes.Buffer{}); code(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	srv.Close()
	if _, err := c.ListSessions(ctx); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if _, err := c.Attach(ctx, "y", pr, 0, false); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if err := c.ExportLog(ctx, "y", nil, &bytes.Buffer{}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if err := c.do(ctx, "GET", "/x", make(chan int), nil); err == nil {
		t.Fatal("marshal error")
	}
}
