package agentclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const key = "usb-path:0403:6001:1-1.4/x" // contains a slash: must be escaped

func setup(t *testing.T) (*Client, *fake.Backend) {
	t.Helper()
	fb := fake.New()
	fb.AddPort(key)
	srv := httptest.NewTLSServer(fake.NewAgentHandler(fb))
	t.Cleanup(srv.Close)
	tc := srv.Client().Transport.(*http.Transport).TLSClientConfig
	c, err := New(srv.URL+"/", tc)
	if err != nil {
		t.Fatal(err)
	}
	return c, fb
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestNewValidation(t *testing.T) {
	if _, err := New("ftp://x", nil); err == nil {
		t.Fatal("want scheme error")
	}
	if _, err := New("http://[::1", nil); err == nil {
		t.Fatal("want parse error")
	}
}

func TestControlCalls(t *testing.T) {
	c, fb := setup(t)
	ctx := context.Background()
	h, err := c.Health(ctx)
	if err != nil || h.Status != "ok" {
		t.Fatal(h, err)
	}
	if evs, err := c.Events(ctx, 0, -1); err != nil || evs == nil {
		t.Fatal(evs, err)
	}
	if evs, err := c.Events(ctx, 0, time.Millisecond); err != nil || evs == nil {
		t.Fatal(evs, err)
	}
	if evs, err := c.Events(ctx, 0, 0); err != nil || evs == nil {
		t.Fatal(evs, err)
	}
	ps, err := c.ListPorts(ctx)
	if err != nil || len(ps) != 1 || ps[0].Key != key {
		t.Fatal(ps, err)
	}
	s := contracts.SerialSettings{Baud: 115200, DataBits: 8, Parity: contracts.ParityNone, StopBits: 1, Flow: contracts.FlowNone}
	info, err := c.OpenPort(ctx, key, contracts.PortOpenRequest{Settings: s})
	if err != nil || !info.Open || info.Settings.Baud != 115200 {
		t.Fatal(info, err)
	}
	if err := c.ApplySettings(ctx, key, contracts.SerialSettings{}); code(err) != contracts.ErrInvalid {
		t.Fatalf("want invalid got %v", err)
	}
	if err := c.ApplySettings(ctx, key, s); err != nil {
		t.Fatal(err)
	}
	if err := c.SetLines(ctx, key, contracts.ModemLines{DTR: true, RTS: true}); err != nil {
		t.Fatal(err)
	}
	if err := c.SendBreak(ctx, key, 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if b := fb.Breaks(key); len(b) != 1 || b[0] != 300*time.Millisecond {
		t.Fatal("break", b)
	}
	if i, _ := fb.Info(key); !i.Lines.DTR || !i.Lines.RTS {
		t.Fatal("lines")
	}
	pty, err := c.OpenPTY(ctx, contracts.PTYOpenRequest{Cols: 80, Rows: 24})
	if err != nil || pty.Key == "" {
		t.Fatal(pty, err)
	}
	if err := c.ResizePTY(ctx, pty.Key, 120, 50); err != nil {
		t.Fatal(err)
	}
	if cc, rr := fb.PTYSize(pty.Key); cc != 120 || rr != 50 {
		t.Fatal("resize")
	}
	if err := c.ClosePort(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := c.OpenPort(ctx, "missing", contracts.PortOpenRequest{}); code(err) != contracts.ErrNotFound {
		t.Fatalf("want not found got %v", err)
	}
	fb.SetDown(true)
	if _, err := c.ListPorts(ctx); code(err) != contracts.ErrUnavailable {
		t.Fatalf("want unavailable got %v", err)
	}
}

func TestStream(t *testing.T) {
	c, fb := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Stream(ctx, key, 0); code(err) != contracts.ErrNotFound {
		t.Fatalf("stream on closed port: %v", err)
	}
	c.OpenPort(ctx, key, contracts.PortOpenRequest{})
	fb.InjectRX(key, []byte("one"))
	fb.InjectRX(key, []byte("two"))
	st, err := c.Stream(ctx, key, 1)
	if err != nil {
		t.Fatal(err)
	}
	f, err := st.Recv(ctx)
	if err != nil || string(f.Data) != "two" || f.Seq != 2 {
		t.Fatalf("got %+v %v", f, err)
	}
	if err := st.Send(ctx, []byte("tx\xff")); err != nil {
		t.Fatal(err)
	}
	f, err = st.Recv(ctx) // tx echo
	if err != nil || f.Type != contracts.AgentFrameTXEcho {
		t.Fatalf("echo %+v %v", f, err)
	}
	if string(fb.TX(key)) != "tx\xff" {
		t.Fatal("tx")
	}
	fb.DropStreams()
	if _, err := st.Recv(ctx); err == nil {
		t.Fatal("want error after drop")
	}
	st.Close()
	srvDown := httptest.NewServer(http.NotFoundHandler())
	srvDown.Close()
	c2, _ := New(srvDown.URL, nil)
	if _, err := c2.Stream(ctx, key, 0); code(err) != contracts.ErrUnavailable {
		t.Fatalf("want unavailable, got %v", err)
	}
	if _, err := c2.ListPorts(ctx); code(err) != contracts.ErrUnavailable {
		t.Fatalf("want unavailable, got %v", err)
	}
}

func TestNonEnvelopeErrors(t *testing.T) {
	cases := map[int]contracts.ErrorCode{
		404: contracts.ErrNotFound, 400: contracts.ErrInvalid, 409: contracts.ErrConflict,
		403: contracts.ErrForbidden, 401: contracts.ErrForbidden, 429: contracts.ErrResourceLimit,
		503: contracts.ErrUnavailable, 502: contracts.ErrUnavailable, 504: contracts.ErrUnavailable, 500: contracts.ErrInternal,
	}
	for st, want := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(st)
			w.Write([]byte("plain"))
		}))
		c, _ := New(srv.URL, nil)
		if _, err := c.ListPorts(context.Background()); code(err) != want {
			t.Errorf("status %d: got %v want %s", st, err, want)
		}
		srv.Close()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{bad")) }))
	defer srv.Close()
	c, _ := New(srv.URL, nil)
	if _, err := c.ListPorts(context.Background()); code(err) != contracts.ErrInternal {
		t.Fatalf("bad json: %v", err)
	}
}
