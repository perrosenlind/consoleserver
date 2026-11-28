package replay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek/csltest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var m struct {
		Error contracts.Error `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("not an error envelope: %q", rec.Body.String())
	}
	return string(m.Error.Code)
}

func TestHTTP(t *testing.T) {
	s := fixture(t)
	h := NewHandler(s)
	mux := http.NewServeMux()
	h.Register(mux)
	base := "/api/v1/replay/" + sid

	rec := get(t, mux, base+"/meta")
	var md Metadata
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &md) != nil || md.DurationMS != 10000 || len(md.Bookmarks) != 2 {
		t.Fatalf("meta = %d %s", rec.Code, rec.Body)
	}
	rec = get(t, mux, base+"/frames?from_ms=3000&max_bytes=8&tx=true&events=1")
	var page FramesPage
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Frames) != 2 || page.EOF || page.NextCursor == "" {
		t.Fatalf("frames = %d %s", rec.Code, rec.Body)
	}
	rec = get(t, mux, base+"/frames?cursor="+page.NextCursor+"&max_bytes=65536&events=true")
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &page) != nil || !page.EOF || len(page.Frames) != 4 {
		t.Fatalf("frames 2 = %d %s", rec.Code, rec.Body)
	}
	for path, code := range map[string]string{
		base + "/frames?from_ms=x":               "invalid_argument",
		base + "/frames?tx=maybe":                "invalid_argument",
		base + "/frames?max_bytes=-1":            "invalid_argument",
		"/api/v1/replay/missing/frames":          "not_found",
		"/api/v1/replay/missing/meta":            "not_found",
		base + "?from=yesterday":                 "invalid_argument",
		base + "?seek=-5":                        "invalid_argument",
		base + "?cols=-1":                        "invalid_argument",
		"/api/v1/replay/missing?seek=10":         "not_found",
		"/api/v1/replay/missing":                 "not_found",
		base + "/export?format=pdf":              "invalid_argument",
		base + "/export?timestamps=Mars/Olympus": "invalid_argument",
		base + "/export?tx=2":                    "invalid_argument",
		base + "/export?from_bookmark=zzz":       "not_found",
		"/api/v1/replay/missing/export":          "not_found",
	} {
		rec := get(t, mux, path)
		if rec.Code < 400 || errCode(t, rec) != code {
			t.Errorf("%s = %d %s", path, rec.Code, rec.Body)
		}
	}

	// asciicast with seek: starts at 6 s.
	rec = get(t, mux, base+"?seek=6000&to_ms=9000&cols=100&rows=30&tx=1&markers=1")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/x-asciicast" {
		t.Fatalf("cast = %d %s", rec.Code, rec.Body)
	}
	hdr, evs := parseCast(t, rec.Body.String())
	if hdr.Width != 100 || hdr.Height != 30 || hdr.Timestamp != csltest.Base.Add(sec(6)).Unix() || len(evs) != 1 || evs[0].data != "router# " {
		t.Fatalf("cast = %+v %+v", hdr, evs)
	}
	rec = get(t, mux, base+"?from_ms=1")
	if rec.Code != 200 {
		t.Fatalf("from_ms = %d", rec.Code)
	}

	// Exports.
	rec = get(t, mux, base+"/export?from_bookmark=bm1&to_bookmark=bm2&timestamps=utc&tx=1&events=1")
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), "session-"+sid+".txt") ||
		!strings.Contains(rec.Body.String(), "[2026-11-28 10:00:01.000] > [WEB] admin") {
		t.Fatalf("text export = %d %v %q", rec.Code, rec.Header(), rec.Body)
	}
	for _, q := range []string{"format=raw", "format=csl", "format=asciicast&cols=90", "timestamps=local", "timestamps=Europe/Stockholm", "timestamps=none&keep_ansi=1"} {
		if rec := get(t, mux, base+"/export?"+q); rec.Code != 200 || rec.Body.Len() == 0 {
			t.Errorf("%s = %d", q, rec.Code)
		}
	}
	// An empty (but valid) range is a 200 with an empty body.
	rec = get(t, mux, base+"/export?format=raw&from=2030-01-01T00:00:00Z")
	if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("empty export = %d %q", rec.Code, rec.Body)
	}

	// Authorization.
	var actions []string
	h.Authorize = func(r *http.Request, action, id string) error {
		actions = append(actions, action+":"+id)
		return contracts.Errf(contracts.ErrForbidden, "no")
	}
	for _, p := range []string{"/meta", "/frames", "", "/export"} {
		if rec := get(t, mux, base+p); rec.Code != 403 {
			t.Errorf("%s = %d", p, rec.Code)
		}
	}
	if strings.Join(actions, ",") != "replay.read:"+sid+",replay.read:"+sid+",replay.read:"+sid+",replay.export:"+sid {
		t.Fatalf("actions = %v", actions)
	}
}

func TestWriteErrorStatuses(t *testing.T) {
	for code, want := range map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrForbidden: 403, contracts.ErrRiskBlocked: 403,
		contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503, contracts.ErrConflict: 409, contracts.ErrInternal: 500,
	} {
		rec := httptest.NewRecorder()
		WriteError(rec, contracts.Errf(code, "x"))
		if rec.Code != want {
			t.Errorf("%s = %d", code, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	WriteError(rec, errPlain("leak"))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "leak") {
		t.Fatalf("plain = %d %s", rec.Code, rec.Body)
	}
	if got := safeName("a/b c-1_Z"); got != "a_b_c-1_Z" {
		t.Fatalf("safeName = %q", got)
	}
}

type errPlain string

func (e errPlain) Error() string { return string(e) }
