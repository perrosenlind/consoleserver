package ws

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// TestViewerStreamReadOnly: a viewer attachment receives output but its
// input and resize are rejected with tx_denied (ADR-028 §8).
func TestViewerStreamReadOnly(t *testing.T) {
	fb := apitest.NewFakeBroker()
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/sessions/{id}/stream", New(fb, Options{}))
	viewer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := authz.Resolve(r)
		p.Name, p.UserID, p.Role = "v", "u1", contracts.RoleViewer
		mux.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), p)))
	})
	srv := httptest.NewServer(viewer)
	t.Cleanup(srv.Close)
	sid := fb.AddSession(contracts.KindSerial, "a1")
	c := dial(t, srv, "/api/v1/sessions/"+sid+"/stream")
	if m := read(t, c); m.T != "hello" {
		t.Fatal(m)
	}
	_ = fb.EmitRX(sid, "out")
	if m := read(t, c); m.T != "rx" || string(m.D) != "out" {
		t.Fatal(m)
	}
	send(t, c, ClientMsg{T: "in", D: base64.StdEncoding.EncodeToString([]byte("reload\r"))})
	m := readUntil(t, c, "error")
	if m.Error == nil || m.Error.Code != contracts.ErrTXDenied {
		t.Fatalf("%+v", m)
	}
	send(t, c, ClientMsg{T: "resize", Cols: 100, Rows: 30})
	if m := readUntil(t, c, "error"); m.Error.Code != contracts.ErrTXDenied {
		t.Fatalf("%+v", m)
	}
	send(t, c, ClientMsg{T: "ping"})
	if m := readUntil(t, c, "pong"); m.T != "pong" {
		t.Fatal(m)
	}
	if len(fb.TXRequests()) != 0 {
		t.Fatal("viewer input reached the broker")
	}
}

func TestReadOnlyRoles(t *testing.T) {
	cases := []struct {
		p    contracts.Principal
		want bool
	}{
		{contracts.Principal{}, false},
		{contracts.Principal{UserID: "u", Role: contracts.RoleViewer}, true},
		{contracts.Principal{UserID: "u", Role: contracts.RoleOperator}, false},
		{contracts.Principal{UserID: "u", Role: contracts.RoleAdmin}, false},
		{contracts.Principal{UserID: "u"}, true},
	}
	for _, c := range cases {
		if got := (&bridge{p: c.p}).readOnly(); got != c.want {
			t.Errorf("%+v: %v", c.p, got)
		}
	}
}
