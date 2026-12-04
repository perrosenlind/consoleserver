package wiring

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/auth"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var pathParam = regexp.MustCompile(`\{[^}]+\}`)

// TestHandlerAuthzMatchesRoutePolicy calls every API route with a token of
// exactly the route's minimum role. The handler-level Authorizer must never
// deny what the route policy allows (its denials carry details.action).
func TestHandlerAuthzMatchesRoutePolicy(t *testing.T) {
	a, _, _ := build(t)
	h := rawHandler(a)
	ctx := context.Background()
	tokens := map[contracts.Role]string{}
	for _, r := range []contracts.Role{contracts.RoleViewer, contracts.RoleOperator, contracts.RoleAdmin} {
		u, _, err := a.Services.Auth.CreateUser(ctx, "sweep-"+string(r), "", r, "sweep-password-1")
		if err != nil {
			t.Fatal(err)
		}
		it, err := a.Services.Auth.CreateToken(ctx, &auth.Identity{User: u, Role: r}, "sweep", "", 0)
		if err != nil {
			t.Fatal(err)
		}
		tokens[r] = it.Token
	}
	n := 0
	for _, p := range muxPatterns(a.API.Mux()) {
		method, path, ok := strings.Cut(p, " ")
		if !ok || strings.Contains(path, "/system/reboot") || strings.Contains(path, "/system/shutdown") {
			continue
		}
		acc, _ := auth.Classify(method, path)
		if acc.Public {
			continue
		}
		role := acc.Min
		if role == "" {
			role = contracts.RoleViewer
		}
		var body *strings.Reader
		if method == "GET" || method == "HEAD" || method == "DELETE" {
			body = strings.NewReader("")
		} else {
			body = strings.NewReader("{}")
		}
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		r := httptest.NewRequest(method, pathParam.ReplaceAllString(path, "zz"), body).WithContext(rctx)
		r.Header.Set("Authorization", "Bearer "+tokens[role])
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		cancel()
		n++
		if w.Code != 403 {
			continue
		}
		var env struct {
			Error contracts.Error `json:"error"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &env)
		if env.Error.Details["action"] != nil || env.Error.Details["required_role"] != nil {
			t.Errorf("%s as %s: handler denied %v (route policy allows %s)", p, role, env.Error.Details, role)
		}
	}
	if n < 300 {
		t.Fatalf("only %d routes exercised", n)
	}
}
