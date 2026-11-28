package macrotest

import (
	"context"
	"errors"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestBroker(t *testing.T) {
	ctx := context.Background()
	b := New()
	b.On("s", Rule{Match: "once", Reply: []string{"r1"}, Once: true})
	b.On("s", Rule{Match: "err", Err: errors.New("e")})
	b.On("s", Rule{Reply: []string{"any"}})
	p := contracts.Principal{Name: "n", Source: contracts.SourceMacro, ClientID: "c"}
	sub, err := b.Attach(ctx, "s", p, 0, false)
	if err != nil || b.Subscribers("s") != 1 || len(b.Attaches()) != 1 {
		t.Fatal(err)
	}
	if err := b.Send(ctx, "s", contracts.TXRequest{Data: []byte("once"), Principal: p}); err != nil {
		t.Fatal(err)
	}
	if f := <-sub.Frames(); string(f.Data) != "r1" || f.Seq == 0 {
		t.Fatal(f)
	}
	_ = b.Send(ctx, "s", contracts.TXRequest{Data: []byte("once")})
	if f := <-sub.Frames(); string(f.Data) != "any" {
		t.Fatal("once rule should be removed", string(f.Data))
	}
	if err := b.Send(ctx, "s", contracts.TXRequest{Data: []byte("err")}); err == nil {
		t.Fatal("want err")
	}
	b.OnSend = func(string, string) error { return errors.New("hook") }
	if err := b.Send(ctx, "s", contracts.TXRequest{Data: []byte("x")}); err == nil {
		t.Fatal("hook err")
	}
	b.OnSend = nil
	if err := b.Send(ctx, "other", contracts.TXRequest{Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if len(b.Sent()) != 5 || len(b.SentData("s")) != 4 {
		t.Fatal(b.Sent())
	}
	b.EmitEvent("s", contracts.SessionEvent{Type: contracts.EvBookmark})
	if f := <-sub.Frames(); f.Event == nil || f.Event.Type != contracts.EvBookmark {
		t.Fatal(f)
	}
	// overflow -> gap
	for i := 0; i < 300; i++ {
		b.Emit("s", "x")
	}
	for len(sub.Frames()) > 0 {
		<-sub.Frames()
	}
	b.Emit("s", "after")
	f := <-sub.Frames()
	if f.Event == nil || f.Event.Type != contracts.EvGap || f.Event.Count == 0 {
		t.Fatalf("want gap, got %+v", f)
	}
	if f := <-sub.Frames(); string(f.Data) != "after" {
		t.Fatal(f)
	}
	// overflow while a gap is pending and the channel is still full
	for i := 0; i < 260; i++ {
		b.Emit("s", "y")
	}
	b.Emit("s", "z")
	for len(sub.Frames()) > 0 {
		<-sub.Frames()
	}
	b.CloseSubs("s")
	if _, ok := <-sub.Frames(); ok {
		t.Fatal("closed")
	}
	_ = sub.Close()
	b.Emit("s", "ignored")
	b.AttachErr = errors.New("no")
	if _, err := b.Attach(ctx, "s", p, 0, false); err == nil {
		t.Fatal("attach err")
	}
}

func TestBrokerStubs(t *testing.T) {
	ctx := context.Background()
	b := New()
	p := contracts.Principal{ClientID: "c", Source: contracts.SourceWorkflow}
	if l, _ := b.ListSessions(ctx); l != nil {
		t.Fatal()
	}
	if s, _ := b.GetSession(ctx, "x"); s.ID != "x" {
		t.Fatal()
	}
	if s, _ := b.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "t"}); s.Target != "t" {
		t.Fatal()
	}
	_ = b.CloseSession(ctx, "x", p)
	_ = b.Resize(ctx, "x", 1, 1)
	_ = b.SetTXMode(ctx, "x", contracts.TXShared, "", p)
	for _, f := range []func() (contracts.Lease, error){
		func() (contracts.Lease, error) { return b.AcquireConfigLock(ctx, "x", p, 0) },
		func() (contracts.Lease, error) { return b.HeartbeatConfigLock(ctx, "x", p) },
		func() (contracts.Lease, error) { return b.ForceTakeoverConfigLock(ctx, "x", p, 0) },
	} {
		if l, _ := f(); l.Holder != "c" {
			t.Fatal(l)
		}
	}
	_ = b.ReleaseConfigLock(ctx, "x", p)
	_ = b.ForceReleaseConfigLock(ctx, "x", p)
	_ = b.ApplySettings(ctx, "x", contracts.DefaultSerialSettings(), p)
	_ = b.SetLines(ctx, "x", contracts.ModemLines{}, p)
	_ = b.SendBreak(ctx, "x", 0, p)
	_ = b.SetLogging(ctx, "x", true, p)
	if bm, _ := b.AddBookmark(ctx, "x", "c", p); bm.Comment != "c" {
		t.Fatal()
	}
}
