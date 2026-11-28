package agentclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestClient(t *testing.T) {
	var identifyBody map[string]any
	var sinceQ string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/v1/usb/topology":
			_ = json.NewEncoder(w).Encode(contracts.USBNode{Kind: "root", Children: []contracts.USBNode{{Kind: "device", Path: "1-1.4", AdapterKey: "usb-serial:0403:6001:FT000001"}}})
		case "/agent/v1/usb/identify":
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &identifyBody)
			w.WriteHeader(204)
		case "/agent/v1/health":
			_ = json.NewEncoder(w).Encode(contracts.Health{Component: "agent", Status: "ok"})
		case "/agent/v1/events":
			sinceQ = r.URL.Query().Get("since")
			_ = json.NewEncoder(w).Encode([]contracts.HostEvent{{Seq: 8, Type: "adapter.added"}})
		default:
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": contracts.Errf(contracts.ErrForbidden, "nope")})
		}
	}))
	defer srv.Close()
	c, err := New(srv.URL, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	n, err := c.USBTopology(ctx)
	if err != nil || len(n.Children) != 1 || n.Children[0].Path != "1-1.4" {
		t.Fatalf("topology %v %v", n, err)
	}
	if err := c.Identify(ctx, "1-1.4", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if identifyBody["path"] != "1-1.4" || identifyBody["duration"] != "10s" {
		t.Fatalf("identify body %v", identifyBody)
	}
	if h, err := c.Health(ctx); err != nil || h.Status != "ok" {
		t.Fatalf("health %v %v", h, err)
	}
	evs, err := c.Events(ctx, 7, time.Second)
	if err != nil || len(evs) != 1 || sinceQ != "7" {
		t.Fatalf("events %v %v %q", evs, err, sinceQ)
	}
	err = c.do(ctx, c.hc, "GET", "/agent/v1/other", nil, nil, nil)
	if ce, ok := err.(*contracts.Error); !ok || ce.Code != contracts.ErrForbidden {
		t.Fatalf("error mapping: %v", err)
	}
}
