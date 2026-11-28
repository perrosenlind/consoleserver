package trigger

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func doJSON(t *testing.T, mux *http.ServeMux, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestHTTPTriggers(t *testing.T) {
	e, err := New(context.Background(), Config{NoDefaults: true, Actions: []Action{EventAction{}}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	e.Register(mux)

	code, body := doJSON(t, mux, "POST", "/api/v1/triggers",
		`{"name":"panic","enabled":true,"condition":{"type":"regex","pattern":"panic (\\w+)"},"limits":{"cooldown":"30s"},"actions":[{"type":"create_event"}]}`)
	if code != 201 {
		t.Fatalf("create %d %v", code, body)
	}
	id := body["id"].(string)
	if lim := body["limits"].(map[string]any); lim["cooldown"] != "30s" {
		t.Fatalf("duration encoding %v", lim)
	}

	tests := []struct {
		method, path, body string
		code               int
	}{
		{"GET", "/api/v1/triggers", "", 200},
		{"GET", "/api/v1/triggers/" + id, "", 200},
		{"GET", "/api/v1/triggers/nope", "", 404},
		{"GET", "/api/v1/triggers/actions", "", 200},
		{"POST", "/api/v1/triggers", `{"name":""}`, 400},
		{"POST", "/api/v1/triggers", `{"bogus":1}`, 400},
		{"PUT", "/api/v1/triggers/" + id, `{"name":"p2","condition":{"pattern":"x"}}`, 200},
		{"PUT", "/api/v1/triggers/" + id, `{`, 400},
		{"PUT", "/api/v1/triggers/nope", `{"name":"p2","condition":{"pattern":"x"}}`, 404},
		{"POST", "/api/v1/triggers/" + id + "/enable", "", 200},
		{"POST", "/api/v1/triggers/" + id + "/disable", "", 200},
		{"POST", "/api/v1/triggers/nope/enable", "", 404},
		{"POST", "/api/v1/triggers/" + id + "/test", `{"text":"a x b\n"}`, 200},
		{"POST", "/api/v1/triggers/" + id + "/test", `{`, 400},
		{"POST", "/api/v1/triggers/nope/test", `{"text":""}`, 404},
		{"POST", "/api/v1/triggers/test", `{"text":"link down","trigger":{"condition":{"pattern":"down"}}}`, 200},
		{"POST", "/api/v1/triggers/test", `{"text":"x"}`, 400},
		{"POST", "/api/v1/triggers/test", `{"text":"x","trigger":{"condition":{"type":"regex","pattern":"("}}}`, 400},
		{"POST", "/api/v1/triggers/test", `nope`, 400},
		{"DELETE", "/api/v1/triggers/" + id, "", 204},
		{"DELETE", "/api/v1/triggers/" + id, "", 404},
	}
	for _, tc := range tests {
		if code, b := doJSON(t, mux, tc.method, tc.path, tc.body); code != tc.code {
			t.Errorf("%s %s: %d %v, want %d", tc.method, tc.path, code, b, tc.code)
		}
	}

	_, b := doJSON(t, mux, "POST", "/api/v1/triggers/test", `{"text":"no match","trigger":{"condition":{"pattern":"zzz"}}}`)
	if m, ok := b["matches"].([]any); !ok || len(m) != 0 {
		t.Fatalf("empty matches must be [] not null: %v", b)
	}
	_, b = doJSON(t, mux, "POST", "/api/v1/triggers/test", `{"text":"port 3 down\n","trigger":{"condition":{"type":"regex","pattern":"port (\\d) down"}}}`)
	m := b["matches"].([]any)[0].(map[string]any)
	if m["match"] != "port 3 down" || m["groups"].([]any)[0] != "3" {
		t.Fatalf("test result %v", m)
	}
}
