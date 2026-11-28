package agentclient

import (
	"context"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// The agent's X-CSD-Ring-Epoch response header reaches the stream.
func TestStreamCarriesRingEpoch(t *testing.T) {
	c, fb := setup(t)
	ctx := context.Background()
	if _, err := c.OpenPort(ctx, key, contracts.PortOpenRequest{}); err != nil {
		t.Fatal(err)
	}
	st, err := c.Stream(ctx, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := backend.StreamEpoch(st); got == "" || got != fb.Epoch() {
		t.Fatalf("epoch %q want %q", got, fb.Epoch())
	}
	st.Close()
	fb.Restart()
	if _, err := c.OpenPort(ctx, key, contracts.PortOpenRequest{}); err != nil {
		t.Fatal(err)
	}
	st2, err := c.Stream(ctx, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if backend.StreamEpoch(st2) != fb.Epoch() || fb.Epoch() == "" {
		t.Fatal("epoch after restart")
	}
}
