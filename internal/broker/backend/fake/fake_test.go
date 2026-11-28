package fake

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestFakeDirect(t *testing.T) {
	ctx := context.Background()
	b := New()
	b.AddPort("k")
	if err := b.InjectRX("nope", nil); err == nil {
		t.Fatal("inject on missing port")
	}
	if _, err := b.Stream(ctx, "k", 0); err == nil {
		t.Fatal("stream on closed port")
	}
	if _, err := b.Stream(ctx, "x", 0); err == nil {
		t.Fatal("stream on missing port")
	}
	b.OpenPort(ctx, "k", contracts.PortOpenRequest{Settings: contracts.SerialSettings{Baud: 19200, DataBits: 8}})
	if i, _ := b.Info("k"); i.Settings.Baud != 19200 {
		t.Fatal("open settings")
	}
	for i := 0; i < MaxFrames+10; i++ {
		b.InjectRX("k", []byte{'x'})
	}
	info, _ := b.Info("k")
	if info.TailSeq != 11 || info.HeadSeq != MaxFrames+10 {
		t.Fatalf("ring bounds %d %d", info.TailSeq, info.HeadSeq)
	}
	st, err := b.Stream(ctx, "k", 2)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := st.Recv(ctx)
	if f.Type != contracts.AgentFrameGap || f.Lost != 8 {
		t.Fatalf("want gap 8, got %+v", f)
	}
	f, _ = st.Recv(ctx)
	if f.Seq != 11 {
		t.Fatalf("after gap seq %d", f.Seq)
	}
	st.Close()
	if err := st.Send(ctx, []byte("x")); err == nil {
		t.Fatal("send on closed")
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	st2, _ := b.Stream(ctx, "k", info.HeadSeq)
	if _, err := st2.Recv(c); err == nil {
		t.Fatal("recv should time out")
	}
	// Slow live consumer gets disconnected rather than blocking the producer.
	for i := 0; i < StreamBuffer+MaxFrames+1; i++ {
		b.InjectRX("k", []byte{'y'})
	}
	if b.StreamCount("k") != 0 {
		t.Fatal("slow stream not dropped")
	}
	// Missing-port helpers return zero values.
	if b.TX("x") != nil || b.Breaks("x") != nil {
		t.Fatal("expected nil")
	}
	if c, r := b.PTYSize("x"); c != 0 || r != 0 {
		t.Fatal("pty size")
	}
	if _, err := b.Info("x"); err == nil {
		t.Fatal("info missing")
	}
	if b.StreamCount("x") != 0 {
		t.Fatal("count")
	}
	for _, err := range []error{
		b.ClosePort(ctx, "x"), b.ApplySettings(ctx, "x", contracts.DefaultSerialSettings()),
		b.SetLines(ctx, "x", contracts.ModemLines{}), b.SendBreak(ctx, "x", 0), b.ResizePTY(ctx, "x", 1, 1),
	} {
		if err == nil {
			t.Fatal("expected not found")
		}
	}
	b.SetDown(true)
	for _, err := range []error{
		b.ClosePort(ctx, "k"), b.ApplySettings(ctx, "k", contracts.DefaultSerialSettings()),
		b.SetLines(ctx, "k", contracts.ModemLines{}), b.SendBreak(ctx, "k", 0),
	} {
		if err == nil {
			t.Fatal("expected unavailable")
		}
	}
	if _, err := b.OpenPTY(ctx, contracts.PTYOpenRequest{}); err == nil {
		t.Fatal("pty while down")
	}
	if _, err := b.OpenPort(ctx, "k", contracts.PortOpenRequest{}); err == nil {
		t.Fatal("open while down")
	}
	if _, err := b.Stream(ctx, "k", 0); err == nil {
		t.Fatal("stream while down")
	}
	b.SetDown(false)
	if _, err := b.OpenPort(ctx, "x", contracts.PortOpenRequest{}); err == nil {
		t.Fatal("open missing")
	}
	if b.Opens() != 1 {
		t.Fatalf("opens %d", b.Opens())
	}
	// Restart clears pty ports.
	p, _ := b.OpenPTY(ctx, contracts.PTYOpenRequest{})
	b.Restart()
	if _, err := b.Info(p.Key); err == nil {
		t.Fatal("pty survived restart")
	}
	b.InjectGap("x", 1)
	b.Unplug("x")
	b.Replug("x")
}

func TestAgentHandler(t *testing.T) {
	b := New()
	b.AddPort("k")
	srv := httptest.NewServer(NewAgentHandler(b))
	defer srv.Close()
	do := func(method, path, body string) int {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := do("POST", "/agent/v1/serial/ports/k/open", "{bad"); s != 400 {
		t.Fatalf("bad json: %d", s)
	}
	if s := do("POST", "/agent/v1/serial/ports/k/open", ""); s != 200 {
		t.Fatalf("open: %d", s)
	}
	for _, p := range []string{"/agent/v1/serial/ports/k/settings", "/agent/v1/serial/ports/k/lines"} {
		if s := do("PUT", p, "{bad"); s != 400 {
			t.Fatalf("%s bad json: %d", p, s)
		}
	}
	if s := do("POST", "/agent/v1/pty/x/resize", "{bad"); s != 400 {
		t.Fatalf("resize bad json %d", s)
	}
	if s := do("POST", "/agent/v1/serial/ports/k/break", "{bad"); s != 400 {
		t.Fatalf("break bad json %d", s)
	}
	if s := do("POST", "/agent/v1/pty", "{bad"); s != 400 {
		t.Fatalf("pty bad json %d", s)
	}
	if s := do("GET", "/agent/v1/serial/ports/zz/stream", ""); s != 404 {
		t.Fatalf("stream missing %d", s)
	}
	reply(httptest.NewRecorder(), nil, errPlain("x")) // non-contracts error → 500

	// WebSocket stream round trip.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	b.InjectRX("k", []byte("hello"))
	c, _, err := websocket.Dial(ctx, srv.URL+"/agent/v1/serial/ports/k/stream?from_seq=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	_, msg, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := wire.DecodeAgentFrame(msg)
	if string(f.Data) != "hello" {
		t.Fatalf("%+v", f)
	}
	c.Write(ctx, websocket.MessageBinary, []byte("in"))
	_, msg, _ = c.Read(ctx)
	f, _ = wire.DecodeAgentFrame(msg)
	if f.Type != contracts.AgentFrameTXEcho || !bytes.Equal(b.TX("k"), []byte("in")) {
		t.Fatalf("tx %+v", f)
	}
	b.DropStreams()
	if _, _, err := c.Read(ctx); err == nil {
		t.Fatal("want close")
	}
	var env map[string]any
	rec := httptest.NewRecorder()
	reply(rec, nil, contracts.Errf(contracts.ErrUnavailable, "x"))
	json.Unmarshal(rec.Body.Bytes(), &env)
	if rec.Code != 503 || env["error"] == nil {
		t.Fatal("envelope")
	}
}

type errPlain string

func (e errPlain) Error() string { return string(e) }
