package restx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestStatusFor(t *testing.T) {
	cases := map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409,
		contracts.ErrLocked: 409, contracts.ErrTXDenied: 409, contracts.ErrRiskBlocked: 403,
		contracts.ErrForbidden: 403, contracts.ErrApprovalRequired: 202, contracts.ErrResourceLimit: 429,
		contracts.ErrUnavailable: 503, contracts.ErrInternal: 500, "weird": 500, contracts.ErrUnauthenticated: 401,
	}
	for c, want := range cases {
		if got := StatusFor(c); got != want {
			t.Errorf("%s: got %d want %d", c, got, want)
		}
	}
}

func TestAsError(t *testing.T) {
	if AsError(nil) != nil {
		t.Fatal("nil")
	}
	if AsError(context.DeadlineExceeded).Code != contracts.ErrUnavailable {
		t.Fatal("deadline")
	}
	if AsError(context.Canceled).Code != contracts.ErrUnavailable {
		t.Fatal("canceled")
	}
	if e := AsError(errors.New("secret detail")); e.Code != contracts.ErrInternal || strings.Contains(e.Message, "secret") {
		t.Fatal("internal leaks", e)
	}
	ce := contracts.Errf(contracts.ErrConflict, "x")
	if AsError(ce) != ce {
		t.Fatal("passthrough")
	}
}

func TestWriteError(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, NotFound("thing", "1"))
	if w.Code != 404 || !strings.Contains(w.Body.String(), `"resource":"thing"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	WriteError(w, errors.New("boom"))
	if w.Code != 500 {
		t.Fatal(w.Code)
	}
	w = httptest.NewRecorder()
	WriteError(w, InvalidField("f", "bad"))
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"field":"f"`) {
		t.Fatal(w.Body.String())
	}
}

func TestDecode(t *testing.T) {
	type body struct {
		A int `json:"a"`
	}
	run := func(s, ct string, optional bool) (bool, int, body) {
		r := httptest.NewRequest("POST", "/", strings.NewReader(s))
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		w := httptest.NewRecorder()
		var b body
		ok := Decode(w, r, &b, optional)
		return ok, w.Code, b
	}
	if ok, _, b := run(`{"a":1}`, "application/json", false); !ok || b.A != 1 {
		t.Fatal("happy")
	}
	if ok, _, _ := run(`{"a":1}`, "application/merge-patch+json", false); !ok {
		t.Fatal("merge-patch")
	}
	if ok, code, _ := run(`{"b":1}`, "", false); ok || code != 400 {
		t.Fatal("unknown field")
	}
	if ok, code, _ := run(`{"a":1}{}`, "", false); ok || code != 400 {
		t.Fatal("trailing")
	}
	if ok, code, _ := run(``, "", false); ok || code != 400 {
		t.Fatal("empty required")
	}
	if ok, _, _ := run(` `, "", true); !ok {
		t.Fatal("empty optional")
	}
	if ok, code, _ := run(`{}`, "text/plain", false); ok || code != 400 {
		t.Fatal("content type")
	}
	if ok, code, _ := run(`{"a":"`+strings.Repeat("x", DefaultMaxBody)+`"}`, "", false); ok || code != 413 {
		t.Fatal("too large", code)
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.Body = nil
	var b body
	if !Decode(httptest.NewRecorder(), r, &b, true) {
		t.Fatal("nil body optional")
	}
	r = httptest.NewRequest("POST", "/", strings.NewReader(`{"a":1}`))
	w := httptest.NewRecorder()
	r.Body = http.MaxBytesReader(w, r.Body, 2)
	if Decode(w, r, &b, false) || w.Code != 413 {
		t.Fatal("max bytes", w.Code)
	}
}

func TestAllow(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(authz.WithPrincipal(r.Context(), contracts.Principal{Name: "anonymous", Source: contracts.SourceREST}))
	if p, ok := Allow(nil, httptest.NewRecorder(), r, "x.read", "x"); !ok || p.Source != contracts.SourceREST {
		t.Fatal("allow nil")
	}
	deny := authz.Func(func(contracts.Principal, string, string) error { return errors.New("no") })
	w := httptest.NewRecorder()
	if _, ok := Allow(deny, w, r, "x.write", "x"); ok || w.Code != 403 {
		t.Fatal("deny", w.Code)
	}
	deny2 := authz.Func(func(contracts.Principal, string, string) error {
		return contracts.Errf(contracts.ErrNotFound, "hidden")
	})
	w = httptest.NewRecorder()
	if _, ok := Allow(deny2, w, r, "x.write", "x"); ok || w.Code != 404 {
		t.Fatal("deny2", w.Code)
	}
}

func TestPaging(t *testing.T) {
	items := []string{"a", "b", "c", "d", "e"}
	id := func(s string) string { return s }
	p := Paginate(items, id, PageQuery{Limit: 2})
	if len(p.Items) != 2 || p.NextCursor == "" {
		t.Fatal(p)
	}
	after, err := DecodeCursor(p.NextCursor)
	if err != nil || after != "b" {
		t.Fatal(after, err)
	}
	p = Paginate(items, id, PageQuery{Limit: 10, After: after})
	if len(p.Items) != 3 || p.NextCursor != "" {
		t.Fatal(p)
	}
	if _, err := DecodeCursor("!!"); err == nil {
		t.Fatal("bad cursor")
	}
	if _, err := DecodeCursor(EncodeCursor("x")[1:]); err == nil {
		t.Fatal("bad prefix")
	}
	if b, _ := json.Marshal(Paginate([]string{}, id, PageQuery{Limit: 1})); string(b) != `{"items":[]}` {
		t.Fatal(string(b))
	}

	parse := func(q string) (PageQuery, bool, int) {
		w := httptest.NewRecorder()
		pq, ok := ParsePage(w, httptest.NewRequest("GET", "/?"+q, nil))
		return pq, ok, w.Code
	}
	if pq, ok, _ := parse(""); !ok || pq.Limit != DefaultPageSize {
		t.Fatal(pq)
	}
	if pq, ok, _ := parse("limit=5&cursor=" + EncodeCursor("k")); !ok || pq.Limit != 5 || pq.After != "k" {
		t.Fatal(pq)
	}
	if _, ok, code := parse("limit=0"); ok || code != 400 {
		t.Fatal("limit")
	}
	if _, ok, code := parse("cursor=zz"); ok || code != 400 {
		t.Fatal("cursor")
	}
}

func TestRoutesFunc(t *testing.T) {
	mux := http.NewServeMux()
	var rt Routes = RoutesFunc(func(m *http.ServeMux) {
		m.HandleFunc("GET /x", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	})
	rt.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/x", nil))
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
	if Principal(httptest.NewRequest("GET", "/", nil)).Source != contracts.SourceSystem {
		t.Fatal("default principal")
	}
}
