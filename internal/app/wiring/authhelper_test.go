package wiring

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/auth"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// testAdmin is the account the wiring test helpers authenticate as.
const testAdmin = "tester"

// adminToken returns an API token of the test admin (created on first use).
func adminToken(t *testing.T, a *App) string {
	t.Helper()
	ctx := context.Background()
	svc := a.Services.Auth
	u, err := svc.Store().GetUserByName(ctx, testAdmin)
	if err != nil {
		if u, _, err = svc.CreateUser(ctx, testAdmin, "", contracts.RoleAdmin, "tester-password-1"); err != nil {
			t.Fatal(err)
		}
	}
	it, err := svc.CreateToken(ctx, &auth.Identity{User: u, Role: u.Role}, "wiring-test", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	return it.Token
}

// authenticate wraps a.Handler so requests without credentials carry the
// test admin's bearer token; a.Services.Auth still authenticates every
// request (unauthenticated behaviour is tested on rawHandler).
func authenticate(t *testing.T, a *App) {
	t.Helper()
	tok := adminToken(t, a)
	raw := a.Handler
	rawHandlers.Store(a, raw)
	a.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == "" {
			r = r.Clone(r.Context())
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		raw.ServeHTTP(w, r)
	})
}

// rawHandlers keeps the unwrapped handler per app.
var rawHandlers sync.Map

// rawHandler returns a's handler without the test credentials.
func rawHandler(a *App) http.Handler {
	h, _ := rawHandlers.Load(a)
	return h.(http.Handler)
}
