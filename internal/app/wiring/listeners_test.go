package wiring

import (
	"context"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/app/settingsapi"
)

func TestLiveListeners(t *testing.T) {
	ctx := context.Background()
	ll := &liveListeners{added: map[string]bool{}, base: map[string]bool{}, log: quiet()}
	if err := ll.ApplyListeners(ctx, nil); err == nil {
		t.Fatal("not attached")
	}
	ctl := &fakeCtl{active: map[string]server.Listener{}}
	a := &App{listeners: ll, Services: &Services{}, log: quiet()}
	a.AttachServer(ctx, ctl, []server.Listener{{Address: "127.0.0.1:8443"}})
	set := []settingsapi.Listener{
		{Service: "web", Address: "127.0.0.1:8443", TLS: "self-signed"}, // base: never touched
		{Service: "api", Address: "192.0.2.10:443", TLS: "uploaded"},
	}
	if err := ll.ApplyListeners(ctx, set); err != nil {
		t.Fatal(err)
	}
	snap := ctl.snapshot()
	if len(snap) != 1 || snap["192.0.2.10:443"].TLS != server.TLSSelfSigned || snap["192.0.2.10:443"].Service != "api" {
		t.Fatal(snap)
	}
	// re-apply is idempotent; dropping it removes only the added listener
	_ = ll.ApplyListeners(ctx, set)
	if ctl.adds != 1 {
		t.Fatal(ctl.adds)
	}
	if err := ll.ApplyListeners(ctx, set[:1]); err != nil || len(ctl.snapshot()) != 0 {
		t.Fatal(ctl.snapshot(), err)
	}
	ctl.fail = true
	if err := ll.ApplyListeners(ctx, set); err == nil {
		t.Fatal("bind error not reported")
	}
	(&App{Services: &Services{}}).AttachServer(ctx, ctl, nil) // no listeners helper: no-op
}
