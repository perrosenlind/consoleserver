package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestRegisterAndMiddleware(t *testing.T) {
	var wrapped int
	_, hs := newTestServer(t, Options{
		Register: func(mux *http.ServeMux) {
			mux.HandleFunc("GET /agent/v1/extra", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(299) })
		},
		Middleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wrapped++
				if r.Header.Get("X-Deny") != "" {
					writeError(w, contracts.Errf(contracts.ErrForbidden, "denied"))
					return
				}
				next.ServeHTTP(w, r)
			})
		},
	})
	if code, _ := do(t, "GET", hs.URL+"/agent/v1/extra", ""); code != 299 {
		t.Fatal(code)
	}
	req, _ := http.NewRequest("GET", hs.URL+"/agent/v1/health", nil)
	req.Header.Set("X-Deny", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || wrapped != 2 {
		t.Fatal(resp.StatusCode, wrapped)
	}
}

func TestPTYSizeAliasAndEscapedKeys(t *testing.T) {
	_, hs := newTestServer(t, Options{})
	if code, _ := do(t, "PUT", hs.URL+"/agent/v1/pty/pty:nope/size", `{"cols":1,"rows":1}`); code != 404 {
		t.Fatal("size alias", code)
	}
	// Path-escaped keys are one segment and are decoded before lookup.
	code, b := do(t, "GET", hs.URL+"/agent/v1/serial/ports/usb-serial%3A0403%3A6001%3AFT000001", "")
	if code != 404 || !strings.Contains(string(b), "usb-serial:0403:6001:FT000001") {
		t.Fatalf("%d %s", code, b)
	}
	code, b = do(t, "POST", hs.URL+"/agent/v1/serial/ports/a%2Fb/close", "")
	if code != 404 || errCode(t, b) != contracts.ErrNotFound {
		t.Fatalf("escaped slash: %d %s", code, b)
	}
}
