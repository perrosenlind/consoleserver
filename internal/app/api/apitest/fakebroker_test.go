package apitest

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestFakeBrokerSessionsAndStream(t *testing.T) {
	ctx := context.Background()
	b := NewFakeBroker()
	p := contracts.Principal{Name: "anonymous", Source: contracts.SourceREST, ClientID: "c1"}
	id := b.AddSession(contracts.KindSerial, "a1")
	if id2 := b.AddSession(contracts.KindSerial, "a1"); id2 != id {
		t.Fatal("serial session not reused")
	}
	sub, err := b.Attach(ctx, id, p, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := b.GetSession(ctx, id); len(s.Clients) != 1 || b.Subscribers(id) != 1 {
		t.Fatalf("attachment: %+v", s.Clients)
	}
	got := make(chan []byte, 4)
	b.OnSend = func(sid string, d []byte) { got <- d }
	if err := b.Send(ctx, id, contracts.TXRequest{Data: []byte("x"), Principal: p}); err != nil {
		t.Fatal(err)
	}
	if string(<-got) != "x" {
		t.Fatal("OnSend")
	}
	if f := <-sub.Frames(); f.Dir != contracts.DirTX || f.Client != "c1" || f.Seq != 1 {
		t.Fatalf("%+v", f)
	}
	_ = b.EmitRX(id, "y")
	if f := <-sub.Frames(); f.Dir != contracts.DirRX || string(f.Data) != "y" {
		t.Fatalf("%+v", f)
	}
	_ = sub.Close()
	if s, _ := b.GetSession(ctx, id); len(s.Clients) != 0 || b.Subscribers(id) != 0 || s.HeadSeq != 2 {
		t.Fatalf("detach: %+v", s)
	}
	if rc, ct, err := b.ExportLog(ctx, id, time.Time{}, time.Time{}, "text"); err != nil || ct == "" {
		t.Fatal(err)
	} else if d, _ := io.ReadAll(rc); string(d) != "xy" {
		t.Fatalf("log %q", d)
	}
	ss, _ := b.ListSessions(ctx)
	if len(ss) != 1 {
		t.Fatal("list")
	}
	_ = b.Resize(ctx, id, 100, 30)
	_ = b.SetLogging(ctx, id, true, p)
	if s, _ := b.GetSession(ctx, id); s.Cols != 100 || !s.Logging {
		t.Fatal("resize/logging")
	}
	if err := b.CloseSession(ctx, id, p); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		b.CloseSession(ctx, id, p), b.Send(ctx, id, contracts.TXRequest{}), b.Resize(ctx, id, 1, 1),
		b.SetTXMode(ctx, id, contracts.TXShared, "", p), b.SendBreak(ctx, id, time.Second, p),
		b.SetLogging(ctx, id, true, p), b.Emit(id, contracts.Frame{}),
		b.ApplySettings(ctx, id, contracts.SerialSettings{}, p),
	} {
		if code(err) != contracts.ErrNotFound {
			t.Fatalf("closed session: %v", err)
		}
	}
	if _, err := b.Attach(ctx, id, p, 0, false); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := b.AddBookmark(ctx, id, "", p); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := b.GetSession(ctx, id); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, _, err := b.ExportLog(ctx, "nope", time.Time{}, time.Time{}, ""); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if len(b.Calls()) == 0 || b.Subscribers("nope") != 0 {
		t.Fatal("calls")
	}
}

func TestFakeBrokerSlowSubscriberGap(t *testing.T) {
	b := NewFakeBroker()
	b.SubBuffer = 2
	id := b.AddSession(contracts.KindShell, "local")
	sub, _ := b.Attach(context.Background(), id, contracts.Principal{}, 0, false)
	for i := 0; i < 10; i++ {
		_ = b.EmitRX(id, "x") // never blocks
	}
	<-sub.Frames()
	<-sub.Frames()
	_ = b.EmitRX(id, "z")
	if f := <-sub.Frames(); f.Event == nil || f.Event.Type != contracts.EvGap || f.Event.Count != 8 {
		t.Fatalf("%+v", f)
	}
	// replay with gap from ring
	b.RingSize = 3
	_ = b.EmitRX(id, "w")
	sub2, _ := b.Attach(context.Background(), id, contracts.Principal{}, 1, false)
	if f := <-sub2.Frames(); f.Event == nil || f.Event.Type != contracts.EvGap {
		t.Fatalf("%+v", f)
	}
	// context cancel closes subscription
	ctx, cancel := context.WithCancel(context.Background())
	sub3, _ := b.Attach(ctx, id, contracts.Principal{}, 0, false)
	cancel()
	select {
	case _, ok := <-sub3.Frames():
		if ok {
			t.Fatal("frame after cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("not closed")
	}
}

func TestFakeBrokerTXAndLocks(t *testing.T) {
	ctx := context.Background()
	b := NewFakeBroker()
	id := b.AddSession(contracts.KindSerial, "a1")
	a := contracts.Principal{ClientID: "a"}
	o := contracts.Principal{ClientID: "o"}
	_ = b.SetTXMode(ctx, id, contracts.TXExclusive, "a", a)
	if b.Send(ctx, id, contracts.TXRequest{Data: []byte("1"), Principal: a}) != nil {
		t.Fatal("owner denied")
	}
	if code(b.Send(ctx, id, contracts.TXRequest{Principal: o})) != contracts.ErrTXDenied {
		t.Fatal("other allowed")
	}
	_ = b.SetTXMode(ctx, id, contracts.TXReadOnly, "", a)
	if code(b.Send(ctx, id, contracts.TXRequest{Principal: a})) != contracts.ErrTXDenied {
		t.Fatal("readonly")
	}

	if code(b.SetLines(ctx, id, contracts.ModemLines{}, a)) != contracts.ErrLocked {
		t.Fatal("lines without lock")
	}
	if _, err := b.HeartbeatConfigLock(ctx, id, a); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	if code(b.ReleaseConfigLock(ctx, id, a)) != contracts.ErrConflict {
		t.Fatal("release none")
	}
	l, err := b.AcquireConfigLock(ctx, id, a, 50*time.Millisecond)
	if err != nil || l.Holder != "a" {
		t.Fatal(err)
	}
	if _, err := b.AcquireConfigLock(ctx, id, o, 0); code(err) != contracts.ErrLocked {
		t.Fatal(err)
	}
	if _, err := b.HeartbeatConfigLock(ctx, id, o); code(err) != contracts.ErrLocked {
		t.Fatal(err)
	}
	if code(b.ReleaseConfigLock(ctx, id, o)) != contracts.ErrLocked {
		t.Fatal("release other")
	}
	if code(b.ApplySettings(ctx, id, contracts.SerialSettings{}, o)) != contracts.ErrLocked {
		t.Fatal("settings other")
	}
	if b.SetLines(ctx, id, contracts.ModemLines{}, a) != nil || b.ApplySettings(ctx, id, contracts.SerialSettings{}, a) != nil {
		t.Fatal("holder denied")
	}
	if _, err := b.HeartbeatConfigLock(ctx, id, a); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond) // lease expires (crash recovery)
	if s, _ := b.GetSession(ctx, id); s.ConfigLock != nil {
		t.Fatal("lease not expired")
	}
	if _, err := b.AcquireConfigLock(ctx, id, o, 0); err != nil {
		t.Fatal(err)
	}
	if s, _ := b.GetSession(ctx, id); s.ConfigLock == nil || s.ConfigLock.Holder != "o" {
		t.Fatal("snapshot lease")
	}
	if _, err := b.ForceTakeoverConfigLock(ctx, id, a, 0); err != nil {
		t.Fatal(err)
	}
	if b.ForceReleaseConfigLock(ctx, id, o) != nil {
		t.Fatal("force release")
	}
	_ = b.SendBreak(ctx, id, time.Second, a)
	if bm, err := b.AddBookmark(ctx, id, "c", a); err != nil || bm.SessionID != id {
		t.Fatal(err)
	}
	if _, err := b.AcquireConfigLock(ctx, "nope", a, 0); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	b.Fail = func(m string) error { return errors.New(m) }
	if _, err := b.ListSessions(ctx); err == nil {
		t.Fatal("Fail ignored")
	}
	for _, err := range []error{
		b.CloseSession(ctx, id, a), b.Send(ctx, id, contracts.TXRequest{}), b.Resize(ctx, id, 1, 1),
		b.SetTXMode(ctx, id, "", "", a), b.SendBreak(ctx, id, 0, a), b.SetLogging(ctx, id, true, a),
		b.SetLines(ctx, id, contracts.ModemLines{}, a), b.ReleaseConfigLock(ctx, id, a),
	} {
		if err == nil {
			t.Fatal("Fail ignored")
		}
	}
	if _, err := b.GetSession(ctx, id); err == nil {
		t.Fatal("Fail ignored")
	}
	if _, err := b.OpenSession(ctx, contracts.OpenSessionRequest{}); err == nil {
		t.Fatal("Fail ignored")
	}
	if _, err := b.Attach(ctx, id, a, 0, false); err == nil {
		t.Fatal("Fail ignored")
	}
	if _, err := b.AddBookmark(ctx, id, "", a); err == nil {
		t.Fatal("Fail ignored")
	}
	if _, _, err := b.ExportLog(ctx, id, time.Time{}, time.Time{}, ""); err == nil {
		t.Fatal("Fail ignored")
	}
}
