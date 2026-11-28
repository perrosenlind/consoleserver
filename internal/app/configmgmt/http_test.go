package configmgmt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func do(t *testing.T, mux http.Handler, method, path string, body any, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

func decodeBody[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return v
}

func errOf(t *testing.T, w *httptest.ResponseRecorder) contracts.ErrorCode {
	t.Helper()
	v := decodeBody[struct {
		Error contracts.Error `json:"error"`
	}](t, w)
	return v.Error.Code
}

func waitJobHTTP(t *testing.T, mux http.Handler, id string) Job {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		w := do(t, mux, "GET", "/api/v1/configs/jobs/"+id, nil)
		j := decodeBody[Job](t, w)
		if j.State == JobSucceeded || j.State == JobFailed {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("job did not finish")
	return Job{}
}

func TestHTTPEndToEnd(t *testing.T) {
	h := newHarness(t)
	mux := http.NewServeMux()
	h.svc.Register(mux)

	// Capture (async job).
	w := do(t, mux, "POST", "/api/v1/configs/capture", map[string]any{"device_id": "r1", "session_id": "cisco-ser", "vendor": "cisco"}, "X-CSD-Client", "web", "X-CSD-Client-Id", "tab-1")
	if w.Code != http.StatusAccepted {
		t.Fatalf("capture %d %s", w.Code, w.Body)
	}
	j := waitJobHTTP(t, mux, decodeBody[Job](t, w).ID)
	if j.State != JobSucceeded || j.ConfigID == "" || j.Kind != "capture" {
		t.Fatalf("job %+v", j)
	}

	// Captured list/get/content.
	w = do(t, mux, "GET", "/api/v1/configs/captured?device_id=r1&limit=10", nil)
	page := decodeBody[contracts.Page[ConfigMeta]](t, w)
	if w.Code != 200 || len(page.Items) != 1 || page.Items[0].ID != j.ConfigID || page.Items[0].CapturedBy != "anonymous" {
		t.Fatalf("list %d %+v", w.Code, page)
	}
	w = do(t, mux, "GET", "/api/v1/configs/captured/"+j.ConfigID, nil)
	if w.Code != 200 || decodeBody[ConfigMeta](t, w).SHA256 == "" {
		t.Fatalf("get %d", w.Code)
	}
	w = do(t, mux, "GET", "/api/v1/configs/captured/"+j.ConfigID+"/content", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "hostname R1") || w.Header().Get("X-Config-SHA256") == "" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("content %d %q", w.Code, w.Body.String())
	}

	// Preview → change.
	w = do(t, mux, "POST", "/api/v1/configs/preview", map[string]any{
		"device_id": "r1", "session_id": "cisco-ser", "vendor": "cisco", "content": "ntp server 192.0.2.123\n",
		"verification": []map[string]any{{"type": "expect", "command": "show running-config | include ntp", "expect": "192\\.0\\.2\\.123", "timeout": "2s"}},
		"pacing":       map[string]any{"line_delay": "5ms"},
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("preview %d %s", w.Code, w.Body)
	}
	ch := decodeBody[Change](t, w)
	if ch.State != StatePreviewed || ch.Preview.Diff.Unified == "" || ch.Principal.Source != contracts.SourceREST {
		t.Fatalf("preview %+v", ch)
	}

	// Deploy (async).
	w = do(t, mux, "POST", "/api/v1/configs/deploy", map[string]any{"change_id": ch.ID})
	if w.Code != http.StatusAccepted {
		t.Fatalf("deploy %d %s", w.Code, w.Body)
	}
	dj := waitJobHTTP(t, mux, decodeBody[Job](t, w).ID)
	if dj.State != JobSucceeded || dj.ChangeID != ch.ID {
		t.Fatalf("deploy job %+v", dj)
	}
	w = do(t, mux, "GET", "/api/v1/configs/changes/"+ch.ID, nil)
	if got := decodeBody[Change](t, w); w.Code != 200 || got.State != StateSucceeded || got.Backup.ConfigID == "" {
		t.Fatalf("change %d %+v", w.Code, got.State)
	}
	w = do(t, mux, "GET", "/api/v1/configs/changes?device_id=r1", nil)
	if cp := decodeBody[contracts.Page[Change]](t, w); len(cp.Items) != 1 {
		t.Fatalf("changes %d", len(cp.Items))
	}
	w = do(t, mux, "GET", "/api/v1/configs/jobs", nil)
	if jp := decodeBody[contracts.Page[Job]](t, w); len(jp.Items) != 2 {
		t.Fatalf("jobs %d", len(jp.Items))
	}
	// The pre-change backup now shows up among captured configs.
	w = do(t, mux, "GET", "/api/v1/configs/captured?device_id=r1", nil)
	if p := decodeBody[contracts.Page[ConfigMeta]](t, w); len(p.Items) != 3 {
		t.Fatalf("captured after deploy %d (manual + candidate + pre-change)", len(p.Items))
	}
}

func TestHTTPErrors(t *testing.T) {
	h := newHarness(t)
	mux := http.NewServeMux()
	h.svc.Register(mux)
	cases := []struct {
		name, method, path string
		body               any
		status             int
		code               contracts.ErrorCode
	}{
		{"get missing config", "GET", "/api/v1/configs/captured/r1~nope", nil, 404, contracts.ErrNotFound},
		{"content missing config", "GET", "/api/v1/configs/captured/r1~nope/content", nil, 404, contracts.ErrNotFound},
		{"list bad device", "GET", "/api/v1/configs/captured?device_id=../x", nil, 400, contracts.ErrInvalid},
		{"get missing change", "GET", "/api/v1/configs/changes/chg_x", nil, 404, contracts.ErrNotFound},
		{"get missing job", "GET", "/api/v1/configs/jobs/job_x", nil, 404, contracts.ErrNotFound},
		{"bad json", "POST", "/api/v1/configs/capture", "{", 400, contracts.ErrInvalid},
		{"unknown field", "POST", "/api/v1/configs/capture", `{"device":"r1"}`, 400, contracts.ErrInvalid},
		{"capture bad device", "POST", "/api/v1/configs/capture", map[string]any{"device_id": "../x"}, 400, contracts.ErrInvalid},
		{"capture bad reason", "POST", "/api/v1/configs/capture", map[string]any{"device_id": "r1", "reason": "candidate"}, 400, contracts.ErrInvalid},
		{"preview invalid", "POST", "/api/v1/configs/preview", map[string]any{"device_id": "r1"}, 400, contracts.ErrInvalid},
		{"deploy missing change", "POST", "/api/v1/configs/deploy", map[string]any{"change_id": "chg_x"}, 404, contracts.ErrNotFound},
		{"body too large", "POST", "/api/v1/configs/preview", `{"content":"` + strings.Repeat("x", maxBodyBytes) + `"}`, 429, contracts.ErrResourceLimit},
		{"bad preview json", "POST", "/api/v1/configs/preview", "[", 400, contracts.ErrInvalid},
		{"bad deploy json", "POST", "/api/v1/configs/deploy", "[", 400, contracts.ErrInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := do(t, mux, tc.method, tc.path, tc.body)
			if w.Code != tc.status || errOf(t, w) != tc.code {
				t.Errorf("%d %s", w.Code, w.Body)
			}
		})
	}
	// Approval-required maps to 202 with the error envelope.
	ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "reload\n"})
	w := do(t, mux, "POST", "/api/v1/configs/deploy", map[string]any{"change_id": ch.ID})
	if w.Code != http.StatusAccepted || errOf(t, w) != contracts.ErrApprovalRequired {
		t.Errorf("approval %d %s", w.Code, w.Body)
	}
}

func TestHTTPStatusMapping(t *testing.T) {
	m := map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409, contracts.ErrLocked: 409,
		contracts.ErrTXDenied: 409, contracts.ErrRiskBlocked: 403, contracts.ErrForbidden: 403, contracts.ErrApprovalRequired: 202,
		contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503, contracts.ErrInternal: 500,
	}
	for c, s := range m {
		if httpStatus(c) != s {
			t.Errorf("%s → %d", c, httpStatus(c))
		}
	}
	w := httptest.NewRecorder()
	writeErr(w, errors.New("plain"))
	if w.Code != 500 || !strings.Contains(w.Body.String(), `"internal"`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestPrincipalFrom(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if p := principalFrom(r); p.Source != contracts.SourceREST || p.Name != "anonymous" {
		t.Errorf("%+v", p)
	}
	r.Header.Set("X-CSD-Client", "web")
	r.Header.Set("X-CSD-Client-Id", "tab-9")
	if p := principalFrom(r); p.Source != contracts.SourceWeb || p.ClientID != "tab-9" {
		t.Errorf("%+v", p)
	}
}

func TestJobManager(t *testing.T) {
	m := newJobManager(1, 3, contracts.Now)
	release := make(chan struct{})
	j1, err := m.start("capture", "d1", "", func(ctx context.Context) (string, error) {
		<-release
		return "cfg-1", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.start("deploy", "d1", "", func(context.Context) (string, error) { return "", nil }); errCode(err) != contracts.ErrConflict {
		t.Errorf("same device: %v", err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; {
		if j, _ := m.get(j1.ID); j.State == JobRunning {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("j1 never started")
		}
		time.Sleep(time.Millisecond)
	}
	// Concurrency 1: second device queues.
	j2, _ := m.start("deploy", "d2", "chg", func(context.Context) (string, error) { return "", errors.New("plain failure") })
	j3, _ := m.start("capture", "d3", "", func(context.Context) (string, error) {
		return "", contracts.Errf(contracts.ErrUnavailable, "x")
	})
	if _, err := m.start("capture", "d4", "", nil); errCode(err) != contracts.ErrResourceLimit {
		t.Errorf("table full of running jobs: %v", err)
	}
	if got, _ := m.get(j2.ID); got.State != JobQueued {
		t.Errorf("j2 state %s", got.State)
	}
	close(release)
	ctx := context.Background()
	r1, _ := m.wait(ctx, j1.ID)
	r2, _ := m.wait(ctx, j2.ID)
	r3, _ := m.wait(ctx, j3.ID)
	if r1.State != JobSucceeded || r1.ConfigID != "cfg-1" || r1.StartedAt == nil || r1.FinishedAt == nil {
		t.Errorf("r1 %+v", r1)
	}
	if r2.State != JobFailed || r2.Error.Code != contracts.ErrInternal || r2.ChangeID != "chg" || r2.ConfigID != "" {
		t.Errorf("r2 %+v", r2)
	}
	if r3.Error.Code != contracts.ErrUnavailable {
		t.Errorf("r3 %+v", r3)
	}
	// Finished jobs are evicted to make room.
	j5, err := m.start("capture", "d5", "", func(context.Context) (string, error) { return "", nil })
	if err != nil {
		t.Fatalf("evict: %v", err)
	}
	if _, err := m.get(j1.ID); errCode(err) != contracts.ErrNotFound {
		t.Error("oldest finished job should be evicted")
	}
	_, _ = m.wait(ctx, j5.ID)
	if len(m.list()) != 3 {
		t.Errorf("list %d", len(m.list()))
	}
	if _, err := m.wait(ctx, "nope"); errCode(err) != contracts.ErrNotFound {
		t.Error(err)
	}
	// Wait with cancelled context.
	block := make(chan struct{})
	j6, _ := m.start("capture", "d6", "", func(ctx context.Context) (string, error) {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return "", ctx.Err()
	})
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := m.wait(cctx, j6.ID); err == nil {
		t.Error("cancelled wait")
	}
	// Close cancels running jobs and refuses new ones.
	m.close()
	if r6, _ := m.get(j6.ID); r6.State != JobFailed {
		t.Errorf("j6 %s", r6.State)
	}
	if _, err := m.start("capture", "d7", "", nil); errCode(err) != contracts.ErrUnavailable {
		t.Errorf("after close: %v", err)
	}
}

func TestJobManagerQueuedCancelledOnClose(t *testing.T) {
	m := newJobManager(1, 10, contracts.Now)
	var wg sync.WaitGroup
	wg.Add(1)
	_, _ = m.start("capture", "a", "", func(ctx context.Context) (string, error) {
		wg.Done()
		<-ctx.Done()
		return "", ctx.Err()
	})
	wg.Wait()
	q, _ := m.start("capture", "b", "", func(context.Context) (string, error) { return "", nil })
	m.close()
	if r, _ := m.get(q.ID); r.State != JobFailed || r.Error.Code != contracts.ErrUnavailable {
		t.Errorf("queued job %+v", r)
	}
}

func TestNewRequiresDeps(t *testing.T) {
	if _, err := New(Deps{}, Config{}); errCode(err) != contracts.ErrInvalid {
		t.Error(err)
	}
	h := newHarness(t, func(h *harness) { h.deps.Procedures = stubProvider{err: contracts.Errf(contracts.ErrNotFound, "x")} })
	// Custom provider falls back to builtins.
	if _, err := h.svc.Preview(ctxT(t), PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "hostname R2\n"}); err != nil {
		t.Error(err)
	}
	c := Config{}.withDefaults()
	if c.MaxCaptureBytes != DefaultMaxCapture || c.MaxConcurrentJobs != 2 || c.DefaultSerialBaud != 9600 {
		t.Errorf("%+v", c)
	}
}

func TestStartCaptureConflictAndDeviceLookup(t *testing.T) {
	h := newHarness(t, func(h *harness) {
		h.deps.Devices = fakeDevices{m: map[string]contracts.Device{}}
	})
	if _, err := h.svc.Capture(ctxT(t), CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser"}); errCode(err) != contracts.ErrNotFound {
		t.Errorf("unknown device: %v", err)
	}
	j, err := h.svc.StartCapture(ctxT(t), CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.StartCapture(ctxT(t), CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"}); errCode(err) != contracts.ErrConflict {
		t.Errorf("busy device: %v", err)
	}
	if done, _ := h.svc.WaitJob(ctxT(t), j.ID); done.State != JobSucceeded {
		t.Errorf("%+v", done.Error)
	}
	if got, _ := h.svc.Job(j.ID); got.ID != j.ID {
		t.Error("Job()")
	}
}
