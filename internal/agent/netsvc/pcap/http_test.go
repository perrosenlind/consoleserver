package pcap

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
)

func do(t *testing.T, h http.Handler, method, url, body string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, url, rd)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHTTP(t *testing.T) {
	e := newEnv(t, nil)
	mux := http.NewServeMux()
	e.m.Register(mux, httpx.AllowAll)
	const p = "/agent/v1/pcap"

	cases := []struct {
		method, url, body string
		status            int
		contains          string
	}{
		{"GET", p + "/limits", "", 200, `"max_concurrent":2`},
		{"POST", p + "/validate-filter", `{"filter":"tcp"}`, 200, `"valid":true`},
		{"POST", p + "/validate-filter", `{"filter":"a\nb"}`, 400, `invalid_argument`},
		{"POST", p + "/validate-filter", `{"bogus":1}`, 400, `invalid_argument`},
		{"POST", p + "/captures", `{"id":"c1","interface":"eth0","count":3}`, 200, `"state":"running"`},
		{"POST", p + "/captures", `{"interface":"eth0","count":3`, 400, `invalid_argument`},
		{"POST", p + "/captures", `{"id":"c1","interface":"eth0"}`, 409, `conflict`},
		{"GET", p + "/captures", "", 200, `"id":"c1"`},
		{"GET", p + "/captures/c1", "", 200, `"file":"c1.pcap"`},
		{"GET", p + "/captures/nope", "", 404, `not_found`},
		{"GET", p + "/captures/nope/file", "", 404, `not_found`},
		{"GET", p + "/captures/c1/file", "", 200, `pcapdata`},
		{"POST", p + "/captures/c1/stop", "", 200, `"state":"stopped"`},
		{"POST", p + "/rings", `{"id":"r1","interface":"eth0","pre_window":"30s"}`, 200, `"state":"armed"`},
		{"POST", p + "/rings", `[`, 400, `invalid_argument`},
		{"POST", p + "/rings", `{"id":"r2","interface":"eth0","pre_window":"30s","file_mb":64,"file_count":32}`, 429, `resource_limit`},
		{"GET", p + "/rings", "", 200, `"id":"r1"`},
		{"GET", p + "/rings/r1", "", 200, `"quota_bytes":64000000`},
		{"POST", p + "/rings/r1/trigger", "", 200, `"state":"triggered"`},
		{"POST", p + "/rings/r1/stop", "", 200, `"state":"stopped"`},
		{"DELETE", p + "/rings/r1", "", 204, ``},
		{"GET", p + "/files", "", 200, `"name":"c1.pcap"`},
		{"GET", p + "/files/c1.pcap", "", 200, `pcapdata`},
		{"GET", p + "/files/..%2Fx.pcap", "", 400, `invalid_argument`},
		{"DELETE", p + "/captures/c1?keep_file=1", "", 204, ``},
		{"DELETE", p + "/files/c1.pcap", "", 204, ``},
		{"DELETE", p + "/files/c1.pcap", "", 404, ``},
	}
	for _, tc := range cases {
		if tc.url == p+"/captures/c1/file" {
			e.fs.Set("/files/pcap/c1.pcap", "pcapdata")
		}
		rec := do(t, mux, tc.method, tc.url, tc.body)
		if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.contains) {
			t.Fatalf("%s %s: %d %s", tc.method, tc.url, rec.Code, rec.Body.String())
		}
		if strings.HasSuffix(tc.url, "/file") && rec.Code == 200 {
			if rec.Header().Get("Content-Type") != "application/vnd.tcpdump.pcap" || !strings.Contains(rec.Header().Get("Content-Disposition"), "c1.pcap") {
				t.Fatalf("headers %v", rec.Header())
			}
		}
	}

	var page struct {
		Items []Capture `json:"items"`
	}
	rec := do(t, mux, "GET", p+"/captures", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || len(page.Items) != 0 {
		t.Fatalf("page %s %v", rec.Body.String(), err)
	}
}

func TestHTTPFilesListError(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.FS = errFS{systest.NewFS()} })
	mux := http.NewServeMux()
	e.m.Register(mux, httpx.AllowAll)
	if rec := do(t, mux, "GET", "/agent/v1/pcap/files", ""); rec.Code != 500 {
		t.Fatalf("%d", rec.Code)
	}
}

func TestHTTPAuthz(t *testing.T) {
	e := newEnv(t, nil)
	mux := http.NewServeMux()
	var actions []string
	e.m.Register(mux, httpx.AuthorizerFunc(func(r *http.Request, a string) error {
		actions = append(actions, a)
		if a == ActionWrite {
			return errors.New("identity broker may not write pcap")
		}
		return nil
	}))
	if rec := do(t, mux, "POST", "/agent/v1/pcap/captures", `{"interface":"eth0"}`); rec.Code != 403 {
		t.Fatalf("write allowed: %d", rec.Code)
	}
	if rec := do(t, mux, "GET", "/agent/v1/pcap/captures", ""); rec.Code != 200 {
		t.Fatalf("read denied: %d", rec.Code)
	}
	if strings.Join(actions, ",") != ActionWrite+","+ActionRead {
		t.Fatalf("actions %v", actions)
	}
}
