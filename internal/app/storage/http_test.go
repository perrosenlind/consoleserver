package storage

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func newTestServer(t *testing.T) (*httptest.Server, *fakeFS) {
	t.Helper()
	fs := newFakeFS(1000, 100)
	fs.add("/mnt/usb/logs/old", 5, t0.Add(-365*day))
	m, err := NewManager(baseConfig(fs, &fakeMounter{mounted: map[string]bool{"/mnt/usb": true}}, nil))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	m.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, fs
}

func do(t *testing.T, method, url, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type %q", ct)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func TestHTTPEndpoints(t *testing.T) {
	srv, fs := newTestServer(t)
	u := srv.URL + "/api/v1/storage"
	tests := []struct {
		name, method, path, body string
		status                   int
		check                    func(map[string]any) bool
	}{
		{"targets", "GET", "/targets", "", 200, func(m map[string]any) bool { return len(m["items"].([]any)) == 2 }},
		{"routes", "GET", "/routes", "", 200, func(m map[string]any) bool { return len(m["items"].([]any)) == 3 }},
		{"health", "GET", "/health", "", 200, func(m map[string]any) bool {
			return m["items"].([]any)[0].(map[string]any)["status"] == "ok"
		}},
		{"retention get", "GET", "/retention", "", 200, func(m map[string]any) bool { return len(m["items"].([]any)) == 8 }},
		{"retention put", "PUT", "/retention", `{"items":[{"category":"logs","max_age":"720h"},{"category":"firmware","protected":false}]}`, 200, func(m map[string]any) bool {
			for _, it := range m["items"].([]any) {
				p := it.(map[string]any)
				if p["category"] == "firmware" && p["protected"] != true {
					return false
				}
				if p["category"] == "logs" && p["max_age"] != "720h0m0s" {
					return false
				}
			}
			return true
		}},
		{"retention put bad json", "PUT", "/retention", `{`, 400, nil},
		{"retention put unknown field", "PUT", "/retention", `{"bogus":1}`, 400, nil},
		{"retention put invalid", "PUT", "/retention", `{"items":[{"category":"nope"}]}`, 400, func(m map[string]any) bool {
			return m["error"].(map[string]any)["code"] == "invalid_argument"
		}},
		{"run bad flag", "POST", "/retention/run?dry_run=maybe", "", 400, nil},
		{"run default dry", "POST", "/retention/run", "", 200, func(m map[string]any) bool {
			return m["dry_run"] == true && len(m["actions"].([]any)) == 1
		}},
		{"run explicit dry", "POST", "/retention/run?dry_run=1", "", 200, func(m map[string]any) bool { return m["dry_run"] == true }},
		{"run apply", "POST", "/retention/run?dry_run=0", "", 200, func(m map[string]any) bool {
			return m["dry_run"] == false && m["freed_bytes"].(float64) == 5
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, body := do(t, tc.method, u+tc.path, tc.body)
			if status != tc.status {
				t.Fatalf("status %d want %d: %v", status, tc.status, body)
			}
			if tc.check != nil && !tc.check(body) {
				t.Fatalf("unexpected body %v", body)
			}
		})
	}
	if fs.has("/mnt/usb/logs/old") {
		t.Fatal("apply did not delete")
	}
}

func TestHTTPRunError(t *testing.T) {
	m, _ := NewManager(Config{FS: newFakeFS(1, 0), Clock: fixedClock(t0)})
	mux := http.NewServeMux()
	m.Register(mux)
	m.runMu.Lock()
	defer m.runMu.Unlock()
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/v1/storage/retention/run", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("status %d", rr.Code)
	}
	// empty lists encode as [] not null
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/v1/storage/targets", nil))
	if !strings.Contains(rr.Body.String(), `"items":[]`) {
		t.Fatalf("body %s", rr.Body.String())
	}
}

func TestStatusFor(t *testing.T) {
	tests := map[contracts.ErrorCode]int{
		contracts.ErrNotFound:         404,
		contracts.ErrInvalid:          400,
		contracts.ErrConflict:         409,
		contracts.ErrLocked:           409,
		contracts.ErrTXDenied:         409,
		contracts.ErrRiskBlocked:      403,
		contracts.ErrForbidden:        403,
		contracts.ErrApprovalRequired: 202,
		contracts.ErrResourceLimit:    429,
		contracts.ErrUnavailable:      503,
		contracts.ErrInternal:         500,
		"weird":                       500,
	}
	for code, want := range tests {
		if got := statusFor(code); got != want {
			t.Errorf("%s: %d want %d", code, got, want)
		}
	}
}

func TestWriteErrorPlain(t *testing.T) {
	rr := httptest.NewRecorder()
	writeError(rr, errors.New("boom"))
	var body struct {
		Error contracts.Error `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rr.Code != 500 || body.Error.Code != contracts.ErrInternal || body.Error.Message != "boom" {
		t.Fatalf("got %d %+v", rr.Code, body)
	}
}

func TestNonNil(t *testing.T) {
	if got := nonNil[int](nil); got == nil || len(got) != 0 {
		t.Fatal("nil not converted")
	}
	if got := nonNil([]int{1}); len(got) != 1 {
		t.Fatal("non-nil changed")
	}
	_ = time.Second
}
