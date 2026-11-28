package ws

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

// restartBroker hands out subscriptions the test ends without an EvClosed
// frame, as happens when the broker restarts.
type restartBroker struct {
	*apitest.FakeBroker
	sub chanSub
}

func (b *restartBroker) Attach(context.Context, string, contracts.Principal, uint64, bool) (contracts.Subscription, error) {
	return b.sub, nil
}

func TestStreamInterruptedAsksReconnect(t *testing.T) {
	fb := apitest.NewFakeBroker()
	sid := fb.AddSession(contracts.KindShell, "local")
	rb := &restartBroker{FakeBroker: fb, sub: chanSub{ch: make(chan contracts.Frame)}}
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/sessions/{id}/stream", New(rb, Options{}))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := dial(t, srv, "/api/v1/sessions/"+sid+"/stream")
	read(t, c) // hello
	close(rb.sub.ch)
	ctx, cancel := context.WithTimeout(context.Background(), testutil.Timeout(t))
	defer cancel()
	_, _, err := c.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusTryAgainLater || !strings.Contains(err.Error(), "reconnect") {
		t.Fatalf("close: %v", err)
	}
}
