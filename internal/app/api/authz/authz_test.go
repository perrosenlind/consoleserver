package authz

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestResolve(t *testing.T) {
	cases := []struct {
		name     string
		hdr      map[string]string
		src      contracts.Source
		clientID string // "" = generated
	}{
		{"rest default", nil, contracts.SourceREST, ""},
		{"web", map[string]string{HeaderClient: "web"}, contracts.SourceWeb, ""},
		{"web case", map[string]string{HeaderClient: " Web "}, contracts.SourceWeb, ""},
		{"other client", map[string]string{HeaderClient: "cli"}, contracts.SourceREST, ""},
		{"client id", map[string]string{HeaderClientID: "tab-1"}, contracts.SourceREST, "tab-1"},
		{"bad client id", map[string]string{HeaderClientID: "bad id!"}, contracts.SourceREST, ""},
		{"long client id", map[string]string{HeaderClientID: strings.Repeat("a", 200)}, contracts.SourceREST, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			for k, v := range tc.hdr {
				r.Header.Set(k, v)
			}
			p := Resolve(r)
			if p.Name != "anonymous" || p.Source != tc.src || p.Remote == "" {
				t.Fatalf("%+v", p)
			}
			if tc.clientID != "" && p.ClientID != tc.clientID {
				t.Fatalf("client id %q", p.ClientID)
			}
			if tc.clientID == "" && !strings.HasPrefix(p.ClientID, "c-") {
				t.Fatalf("generated id %q", p.ClientID)
			}
		})
	}
}

func TestMiddlewareKeepsExisting(t *testing.T) {
	var got contracts.Principal
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got, _ = FromContext(r.Context()) }))
	r := httptest.NewRequest("GET", "/", nil)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got.Source != contracts.SourceREST {
		t.Fatalf("%+v", got)
	}
	pre := contracts.Principal{Name: "anonymous", Source: contracts.SourceMCP, ClientID: "m"}
	h.ServeHTTP(httptest.NewRecorder(), r.WithContext(WithPrincipal(r.Context(), pre)))
	if got != pre {
		t.Fatalf("overwrote: %+v", got)
	}
}

func TestPrincipalOfAndAllow(t *testing.T) {
	if p := PrincipalOf(httptest.NewRequest("GET", "/", nil).Context()); p.Source != contracts.SourceSystem {
		t.Fatalf("%+v", p)
	}
	p := contracts.Principal{Name: "anonymous"}
	if Allow(nil, p, "x", "y") != nil || Allow(AllowAll{}, p, "x", "y") != nil {
		t.Fatal("v1 must allow")
	}
	deny := Func(func(contracts.Principal, string, string) error { return errors.New("no") })
	if Allow(deny, p, "x", "y") == nil {
		t.Fatal("func authorizer ignored")
	}
	if ValidClientID("") || !ValidClientID("a.b_c:d-1") || ValidClientID("ä") {
		t.Fatal("ValidClientID")
	}
	if NewClientID() == NewClientID() {
		t.Fatal("ids not random")
	}
}

func TestUnauthenticatedMarker(t *testing.T) {
	ctx := httptest.NewRequest("GET", "/", nil).Context()
	if IsUnauthenticated(ctx) {
		t.Fatal("unmarked")
	}
	if !IsUnauthenticated(WithUnauthenticated(ctx)) {
		t.Fatal("marked")
	}
}
