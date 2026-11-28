package bauddetect

import (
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

// simOpener opens simPorts and records lock usage.
type simOpener struct {
	mu       sync.Mutex
	trueBaud int
	text     string
	err      error
	opened   int
	released int
	last     *simPort
	block    chan struct{} // when set, Open waits on it
	failAll  bool
	p        contracts.Principal
}

func (o *simOpener) Open(ctx context.Context, target string, p contracts.Principal) (Port, contracts.SerialSettings, func(), error) {
	if o.block != nil {
		<-o.block
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return nil, orig, nil, o.err
	}
	o.opened++
	o.p = p
	o.last = &simPort{trueBaud: o.trueBaud, text: o.text, cur: orig, failAll: o.failAll}
	return o.last, orig, func() {
		o.mu.Lock()
		o.released++
		o.mu.Unlock()
	}, nil
}

type fakeAccepter struct {
	got []contracts.SerialSettings
	err error
}

func (a *fakeAccepter) Accept(ctx context.Context, target string, s contracts.SerialSettings, p contracts.Principal) error {
	a.got = append(a.got, s)
	return a.err
}

func post(t *testing.T, h http.Handler, path, body string, hdr map[string]string) (*httptest.ResponseRecorder, Response) {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var r Response
	_ = json.Unmarshal(rec.Body.Bytes(), &r)
	return rec, r
}

func TestHTTPDetect(t *testing.T) {
	op := &simOpener{trueBaud: 57600, text: bootText}
	h := NewHandler(op)
	mux := http.NewServeMux()
	h.Register(mux)
	path := "/api/v1/adapters/a1/baud-detect"

	rec, r := post(t, mux, path, `{"dwell":"100ms"}`, map[string]string{"X-CSD-Client": "web", "X-CSD-Client-Id": "w1"})
	if rec.Code != 200 || r.Recommended == nil || r.Recommended.Baud != 57600 || !r.Restored || r.Accepted {
		t.Fatalf("detect = %d %s", rec.Code, rec.Body)
	}
	if op.opened != 1 || op.released != 1 || op.p.Source != contracts.SourceWeb || op.p.ClientID != "w1" {
		t.Fatalf("opener = %+v", op)
	}
	// Accept without an Accepter leaves the port applied but not persisted.
	_, r = post(t, mux, path, `{"dwell":"100ms","accept":true}`, nil)
	if !r.Applied || r.Accepted || op.last.cur.Baud != 57600 {
		t.Fatalf("accept no store = %+v", r)
	}
	acc := &fakeAccepter{}
	h.Accepter = acc
	_, r = post(t, mux, path, `{"dwell":"100ms","accept":true,"candidates":[9600,57600]}`, nil)
	if !r.Accepted || len(acc.got) != 1 || acc.got[0].Baud != 57600 || len(r.Candidates) != 2 {
		t.Fatalf("accept = %+v %+v", r, acc.got)
	}
	acc.err = errors.New("db locked")
	_, r = post(t, mux, path, `{"dwell":"100ms","accept":true}`, nil)
	if r.Accepted || r.AcceptError != "db locked" {
		t.Fatalf("accept error = %+v", r)
	}

	for body, status := range map[string]int{
		`{"candidates":[1234]}`: 400,
		`{"dwell":"1ms"}`:       400,
		`{"unknown":1}`:         400,
		`not json`:              400,
		`{"candidates":[2400,4800,9600,19200,38400,57600,115200,230400],"dwell":"10s","allow_probe":true}`: 400, // > MaxRun
	} {
		if rec, _ := post(t, mux, path, body, nil); rec.Code != status {
			t.Errorf("%s = %d %s", body, rec.Code, rec.Body)
		}
	}
	op.err = contracts.Errf(contracts.ErrLocked, "lock held by another client")
	if rec, _ := post(t, mux, path, `{"dwell":"100ms"}`, nil); rec.Code != 409 {
		t.Fatalf("locked = %d", rec.Code)
	}
	op.err = nil
	op.failAll = true
	if rec, _ := post(t, mux, path, `{"dwell":"100ms"}`, nil); rec.Code != 500 {
		t.Fatalf("restore failure = %d %s", rec.Code, rec.Body)
	}
	op.failAll = false

	// Authorization and custom principal.
	h.Authorize = func(r *http.Request, action, target string) error {
		if action != "serial.baud_detect" || target != "a1" {
			t.Errorf("authz %s %s", action, target)
		}
		return contracts.Errf(contracts.ErrForbidden, "no")
	}
	if rec, _ := post(t, mux, path, `{}`, nil); rec.Code != 403 {
		t.Fatalf("forbidden = %d", rec.Code)
	}
	h.Authorize = nil
	h.Principal = func(*http.Request) contracts.Principal { return contracts.Principal{Name: "custom", ClientID: "x"} }
	post(t, mux, path, `{"dwell":"100ms"}`, nil)
	if op.p.Name != "custom" {
		t.Fatalf("principal = %+v", op.p)
	}

	// Custom mount point.
	mux2 := http.NewServeMux()
	h.RegisterAt(mux2, "POST /broker/v1/sessions/{id}/baud-detect")
	if rec, _ := post(t, mux2, "/broker/v1/sessions/a1/baud-detect", `{"dwell":"100ms"}`, nil); rec.Code != 200 {
		t.Fatalf("custom mount = %d", rec.Code)
	}
}

func TestHTTPConcurrency(t *testing.T) {
	op := &simOpener{trueBaud: 9600, text: bootText, block: make(chan struct{})}
	h := NewHandler(op)
	h.MaxConcurrent = 2
	mux := http.NewServeMux()
	h.Register(mux)
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for _, id := range []string{"a1", "a2"} {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			rec, _ := post(t, mux, "/api/v1/adapters/"+id+"/baud-detect", `{"dwell":"100ms"}`, nil)
			codes <- rec.Code
		}(id)
	}
	// Wait until both hold a slot.
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		n := len(h.active)
		h.mu.Unlock()
		if n == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if rec, _ := post(t, mux, "/api/v1/adapters/a1/baud-detect", `{"dwell":"100ms"}`, nil); rec.Code != 409 {
		t.Errorf("same target = %d", rec.Code)
	}
	if rec, _ := post(t, mux, "/api/v1/adapters/a3/baud-detect", `{"dwell":"100ms"}`, nil); rec.Code != 429 {
		t.Errorf("global = %d", rec.Code)
	}
	close(op.block)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Errorf("blocked run = %d", c)
		}
	}
	if len(h.active) != 0 {
		t.Fatalf("slots leaked: %v", h.active)
	}
}

func TestWriteError(t *testing.T) {
	for code, want := range map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409, contracts.ErrForbidden: 403,
		contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503, contracts.ErrInternal: 500,
	} {
		rec := httptest.NewRecorder()
		writeError(rec, contracts.Errf(code, "x"))
		if rec.Code != want {
			t.Errorf("%s = %d", code, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	writeError(rec, errors.New("leak"))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "leak") {
		t.Fatalf("plain = %d %s", rec.Code, rec.Body)
	}
}
