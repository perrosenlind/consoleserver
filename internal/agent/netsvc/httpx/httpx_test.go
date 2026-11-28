package httpx_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestStatusFor(t *testing.T) {
	tests := map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409, contracts.ErrLocked: 409,
		contracts.ErrTXDenied: 409, contracts.ErrRiskBlocked: 403, contracts.ErrForbidden: 403,
		contracts.ErrApprovalRequired: 202, contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503,
		contracts.ErrInternal: 500, "weird": 500,
	}
	for code, want := range tests {
		if got := httpx.StatusFor(code); got != want {
			t.Errorf("%s: %d want %d", code, got, want)
		}
	}
}

func TestAsError(t *testing.T) {
	tests := []struct {
		err  error
		code contracts.ErrorCode
	}{
		{contracts.Errf(contracts.ErrNotFound, "x"), contracts.ErrNotFound},
		{errors.Join(errors.New("wrap"), contracts.Errf(contracts.ErrConflict, "y")), contracts.ErrConflict},
		{context.DeadlineExceeded, contracts.ErrUnavailable},
		{context.Canceled, contracts.ErrUnavailable},
		{errors.New("plain"), contracts.ErrInternal},
	}
	for _, tt := range tests {
		if got := httpx.AsError(tt.err).Code; got != tt.code {
			t.Errorf("%v: %s", tt.err, got)
		}
	}
}

func decodeErr(t *testing.T, rec *httptest.ResponseRecorder) contracts.Error {
	t.Helper()
	var env struct {
		Error contracts.Error `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	return env.Error
}

func TestReplyAndWrite(t *testing.T) {
	rec := httptest.NewRecorder()
	httpx.Reply(rec, map[string]int{"a": 1}, nil)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" || !strings.Contains(rec.Body.String(), `"a":1`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	httpx.Reply(rec, nil, nil)
	if rec.Code != 204 {
		t.Fatal(rec.Code)
	}
	rec = httptest.NewRecorder()
	httpx.Reply(rec, nil, contracts.Errf(contracts.ErrResourceLimit, "too many"))
	if rec.Code != 429 || decodeErr(t, rec).Message != "too many" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestDecode(t *testing.T) {
	type body struct {
		A int `json:"a"`
	}
	tests := []struct {
		name string
		in   string
		ok   bool
		want int
	}{
		{"ok", `{"a":2}`, true, 2},
		{"empty", ``, true, 0},
		{"unknown field", `{"b":1}`, false, 0},
		{"bad json", `{`, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", strings.NewReader(tt.in))
			var b body
			err := httpx.Decode(r, &b)
			if (err == nil) != tt.ok || b.A != tt.want {
				t.Fatalf("err=%v b=%+v", err, b)
			}
			if err != nil && httpx.AsError(err).Code != contracts.ErrInvalid {
				t.Fatal("want invalid_argument")
			}
		})
	}
	r := &http.Request{}
	if err := httpx.Decode(r, &struct{}{}); err != nil {
		t.Fatal("nil body")
	}
}

func TestGuard(t *testing.T) {
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(299) }
	tests := []struct {
		name string
		az   httpx.Authorizer
		want int
	}{
		{"allow", httpx.AllowAll, 299},
		{"nil authorizer denies", nil, 403},
		{"plain error", httpx.AuthorizerFunc(func(*http.Request, string) error { return errors.New("nope") }), 403},
		{"typed error", httpx.AuthorizerFunc(func(*http.Request, string) error {
			return contracts.Errf(contracts.ErrUnavailable, "later")
		}), 503},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			httpx.Guard(tt.az, "network.read", ok)(rec, httptest.NewRequest("GET", "/", nil))
			if rec.Code != tt.want {
				t.Fatalf("code %d", rec.Code)
			}
		})
	}
	var got string
	az := httpx.AuthorizerFunc(func(_ *http.Request, a string) error { got = a; return nil })
	httpx.Guard(az, "pcap.write", ok)(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if got != "pcap.write" {
		t.Fatal("action not passed")
	}
}

func TestStream(t *testing.T) {
	rec := httptest.NewRecorder()
	s := httpx.NewStream(rec)
	if s.Started() {
		t.Fatal()
	}
	_ = s.Send(map[string]int{"n": 1})
	_ = s.Send(map[string]int{"n": 2})
	s.Fail(errors.New("late"))
	if !s.Started() || rec.Header().Get("Content-Type") != "application/x-ndjson" || !rec.Flushed {
		t.Fatal("headers/flush")
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[2], `"internal"`) {
		t.Fatalf("lines %q", lines)
	}
	rec = httptest.NewRecorder()
	httpx.NewStream(rec).Fail(contracts.Errf(contracts.ErrInvalid, "bad"))
	if rec.Code != 400 {
		t.Fatal(rec.Code)
	}
	if err := httpx.NewStream(rec).Send(make(chan int)); err == nil {
		t.Fatal("want encode error")
	}
}

func TestWantsStream(t *testing.T) {
	tests := []struct {
		url, accept string
		want        bool
	}{
		{"/x?stream=1", "", true},
		{"/x?stream=true", "", true},
		{"/x", "application/x-ndjson", true},
		{"/x", "application/json", false},
		{"/x?stream=0", "", false},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", tt.url, nil)
		r.Header.Set("Accept", tt.accept)
		if httpx.WantsStream(r) != tt.want {
			t.Errorf("%s %s", tt.url, tt.accept)
		}
	}
}
