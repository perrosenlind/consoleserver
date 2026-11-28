package restutil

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

func TestStatusFor(t *testing.T) {
	cases := []struct {
		code contracts.ErrorCode
		want int
	}{
		{contracts.ErrNotFound, 404},
		{contracts.ErrInvalid, 400},
		{contracts.ErrConflict, 409},
		{contracts.ErrLocked, 409},
		{contracts.ErrTXDenied, 409},
		{contracts.ErrRiskBlocked, 403},
		{contracts.ErrForbidden, 403},
		{contracts.ErrApprovalRequired, 202},
		{contracts.ErrResourceLimit, 429},
		{contracts.ErrUnavailable, 503},
		{contracts.ErrInternal, 500},
		{"weird", 500},
	}
	for _, c := range cases {
		if got := StatusFor(c.code); got != c.want {
			t.Errorf("StatusFor(%s)=%d want %d", c.code, got, c.want)
		}
	}
}

func decodeErr(t *testing.T, rec *httptest.ResponseRecorder) contracts.Error {
	t.Helper()
	var body struct {
		Error contracts.Error `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	return body.Error
}

func TestWriteError(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteError(rec, contracts.Errf(contracts.ErrNotFound, "nope"))
	if rec.Code != 404 || decodeErr(t, rec).Code != contracts.ErrNotFound {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	WriteError(rec, errors.New("boom"))
	e := decodeErr(t, rec)
	if rec.Code != 500 || e.Code != contracts.ErrInternal || e.Message != "boom" {
		t.Fatalf("got %d %+v", rec.Code, e)
	}
	// wrapped contract errors are unwrapped
	rec = httptest.NewRecorder()
	WriteError(rec, errors.Join(errors.New("ctx"), contracts.Errf(contracts.ErrInvalid, "bad")))
	if rec.Code != 400 {
		t.Fatalf("wrapped: %d", rec.Code)
	}
}

func TestWriteJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteJSON(rec, 201, map[string]int{"a": 1})
	if rec.Code != 201 || rec.Header().Get("Content-Type") != "application/json" || !strings.Contains(rec.Body.String(), `"a":1`) {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	WriteJSON(rec, 204, nil)
	if rec.Body.Len() != 0 {
		t.Fatal("nil body should be empty")
	}
}

func TestDecodeJSON(t *testing.T) {
	type T struct {
		A int `json:"a"`
	}
	cases := []struct {
		body string
		ok   bool
	}{
		{`{"a":1}`, true},
		{`{"a":1,"b":2}`, false},
		{`{`, false},
		{``, false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "/", strings.NewReader(c.body))
		var v T
		err := DecodeJSON(r, &v)
		if (err == nil) != c.ok {
			t.Errorf("%q: err=%v", c.body, err)
		}
		if err != nil {
			var ce *contracts.Error
			if !errors.As(err, &ce) || ce.Code != contracts.ErrInvalid {
				t.Errorf("%q: want invalid_argument, got %v", c.body, err)
			}
		}
	}
}

func TestPrincipalFrom(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	p := PrincipalFrom(r)
	if p.Name != "anonymous" || p.Source != contracts.SourceREST || p.Remote != "192.0.2.1:1234" {
		t.Fatalf("%+v", p)
	}
	r.Header.Set("X-CSD-Client", "Web")
	r.Header.Set("X-CSD-Client-Id", "c1")
	p = PrincipalFrom(r)
	if p.Source != contracts.SourceWeb || p.ClientID != "c1" {
		t.Fatalf("%+v", p)
	}
}

func TestQueryTime(t *testing.T) {
	cases := []struct {
		q    string
		want time.Time
		ok   bool
	}{
		{"", time.Time{}, true},
		{"t=2026-01-02T03:04:05Z", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), true},
		{"t=2026-01-02T05:04:05.5%2B02:00", time.Date(2026, 1, 2, 3, 4, 5, 5e8, time.UTC), true},
		{"t=yesterday", time.Time{}, false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/?"+c.q, nil)
		got, err := QueryTime(r, "t")
		if (err == nil) != c.ok || !got.Equal(c.want) {
			t.Errorf("%q: got %v %v", c.q, got, err)
		}
		if err == nil && got.Location() != time.UTC {
			t.Errorf("%q: not UTC", c.q)
		}
	}
}

func TestQueryInt(t *testing.T) {
	cases := []struct {
		q    string
		want int
		ok   bool
	}{
		{"", 10, true},
		{"n=5", 5, true},
		{"n=5000", 100, true},
		{"n=0", 0, false},
		{"n=-1", 0, false},
		{"n=x", 0, false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/?"+c.q, nil)
		got, err := QueryInt(r, "n", 10, 100)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%q: got %d %v", c.q, got, err)
		}
	}
}

func TestQueryList(t *testing.T) {
	r := httptest.NewRequest("GET", "/?k=a,b&k=+c+&k=,,", nil)
	got := QueryList(r, "k")
	if strings.Join(got, "|") != "a|b|c" {
		t.Fatalf("%v", got)
	}
	if QueryList(r, "missing") != nil {
		t.Fatal("expected nil")
	}
	_ = http.MethodGet
}
