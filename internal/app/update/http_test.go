package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func do(t *testing.T, h http.Handler, method, path string, body io.Reader, ct string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestHTTP(t *testing.T) {
	e := newEnv(t)
	e.cfg.OS = &fakeOS{}
	e.inst.onActive = func() { e.version.Store("1.5.0") }
	s := e.svc()
	s.Start(context.Background())
	mux := http.NewServeMux()
	s.Register(mux)
	const p = "/api/v1/system/updates"
	b := coreBundle(e, "1.5.0")

	if c, out := do(t, mux, "GET", p, nil, ""); c != 200 || out["version"] != "1.0.0" {
		t.Fatalf("status: %d %v", c, out)
	}
	if c, out := do(t, mux, "POST", p+"/inspect", bytes.NewReader(b), "application/octet-stream"); c != 200 || out["key_id"] == nil {
		t.Fatalf("inspect: %d %v", c, out)
	}
	if c, _ := do(t, mux, "POST", p+"/inspect", strings.NewReader("junk"), ""); c != 400 {
		t.Fatalf("inspect junk: %d", c)
	}
	// Multipart upload.
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	mw.WriteField("other", "x")
	fw, _ := mw.CreateFormFile("file", "b.csdb")
	fw.Write(b)
	mw.Close()
	c, out := do(t, mux, "POST", p+"/uploads", &mp, mw.FormDataContentType())
	if c != 201 {
		t.Fatalf("upload: %d %v", c, out)
	}
	id := out["id"].(string)
	if c, _ := do(t, mux, "POST", p+"/uploads", strings.NewReader("x"), "multipart/form-data"); c != 400 {
		t.Fatalf("bad multipart: %d", c)
	}
	var mp2 bytes.Buffer
	mw2 := multipart.NewWriter(&mp2)
	mw2.WriteField("other", "x")
	mw2.Close()
	if c, _ := do(t, mux, "POST", p+"/uploads", &mp2, mw2.FormDataContentType()); c != 400 {
		t.Fatalf("no file part: %d", c)
	}
	if c, out := do(t, mux, "GET", p+"/uploads", nil, ""); c != 200 || len(out["items"].([]any)) != 1 {
		t.Fatalf("list: %d %v", c, out)
	}
	if c, _ := do(t, mux, "GET", p+"/uploads/"+id, nil, ""); c != 200 {
		t.Fatal("get upload")
	}
	if c, _ := do(t, mux, "GET", p+"/uploads/nope", nil, ""); c != 404 {
		t.Fatal("get missing upload")
	}
	if c, _ := do(t, mux, "POST", p+"/uploads/"+id+"/apply", strings.NewReader("{bad"), ""); c != 400 {
		t.Fatal("bad json")
	}
	if c, _ := do(t, mux, "POST", p+"/uploads/"+id+"/apply", nil, ""); c != 400 {
		t.Fatal("apply without confirm")
	}
	c, out = do(t, mux, "POST", p+"/uploads/"+id+"/apply", strings.NewReader(`{"confirm":true}`), "")
	if c != 202 {
		t.Fatalf("apply: %d %v", c, out)
	}
	jid := out["id"].(string)
	waitJob(t, s, jid, StateSucceeded)
	s.Wait()
	if c, _ := do(t, mux, "GET", p+"/jobs/"+jid, nil, ""); c != 200 {
		t.Fatal("job")
	}
	if c, _ := do(t, mux, "GET", p+"/jobs/nope", nil, ""); c != 404 {
		t.Fatal("job missing")
	}
	if c, out := do(t, mux, "GET", p+"/history", nil, ""); c != 200 || len(out["items"].([]any)) != 1 {
		t.Fatal("history")
	}
	if c, _ := do(t, mux, "DELETE", p+"/uploads/"+id, nil, ""); c != 204 {
		t.Fatal("delete")
	}
	if c, _ := do(t, mux, "DELETE", p+"/uploads/"+id, nil, ""); c != 404 {
		t.Fatal("delete again")
	}
	if c, _ := do(t, mux, "POST", p+"/rollback", strings.NewReader("{"), ""); c != 400 {
		t.Fatal("rollback bad json")
	}
	if c, _ := do(t, mux, "POST", p+"/rollback", strings.NewReader(`{}`), ""); c != 400 {
		t.Fatal("rollback no confirm")
	}
	if c, _ := do(t, mux, "POST", p+"/rollback", strings.NewReader(`{"confirm":true}`), ""); c != 202 {
		t.Fatal("rollback")
	}
	defer s.Wait()
	if c, out := do(t, mux, "GET", p+"/os-packages", nil, ""); c != 200 || len(out["items"].([]any)) != 1 {
		t.Fatal("os list")
	}
	if c, _ := do(t, mux, "GET", p+"/os-packages?refresh=maybe", nil, ""); c != 400 {
		t.Fatal("bad refresh")
	}
	if c, _ := do(t, mux, "GET", p+"/os-packages?refresh=1", nil, ""); c != 503 {
		t.Fatal("refresh without refresher")
	}
	if c, _ := do(t, mux, "GET", p+"/os-packages?refresh=0", nil, ""); c != 200 {
		t.Fatal("refresh=0")
	}
	// Busy (rollback still rolling_back).
	if c, _ := do(t, mux, "POST", p+"/os-packages/upgrade", strings.NewReader(`{"confirm":true}`), ""); c != 409 {
		t.Fatalf("os upgrade busy: %d", c)
	}
	if c, _ := do(t, mux, "POST", p+"/os-packages/upgrade", strings.NewReader(`{`), ""); c != 400 {
		t.Fatal("os bad json")
	}
	if c, _ := do(t, mux, "POST", p+"/channel/check", nil, ""); c != 503 {
		t.Fatal("channel not configured")
	}
	if c, _ := do(t, mux, "POST", p+"/channel/download", nil, ""); c != 503 {
		t.Fatal("download not configured")
	}
	// OS unavailable.
	e.cfg.OS = nil
	s2 := e.svc()
	m2 := http.NewServeMux()
	s2.Register(m2)
	if c, _ := do(t, m2, "GET", p+"/os-packages", nil, ""); c != 503 {
		t.Fatal("os unavailable")
	}
	// Body too large.
	e.cfg.MaxUploadBytes = 10
	s3 := e.svc()
	m3 := http.NewServeMux()
	s3.Register(m3)
	if c, _ := do(t, m3, "POST", p+"/uploads", bytes.NewReader(make([]byte, 2<<20)), "application/octet-stream"); c != 413 {
		t.Fatalf("too large: %d", c)
	}
}

func TestWriteErr(t *testing.T) {
	for err, want := range map[error]int{
		&contracts.Error{Code: contracts.ErrLocked}: 500,
		errors.New("x"):                                    500,
		&http.MaxBytesError{Limit: 1}:                      413,
		&contracts.Error{Code: contracts.ErrResourceLimit}: 413,
	} {
		rec := httptest.NewRecorder()
		writeErr(rec, err)
		if rec.Code != want {
			t.Errorf("%v: %d", err, rec.Code)
		}
	}
}

func channelServer(t *testing.T, e *env, ver string, b []byte, tamper bool) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256(b)
	ptr, _ := json.Marshal(map[string]any{"product": "csd", "version": ver, "bundle_url": "bundles/b.csdb",
		"sha256": hex.EncodeToString(sum[:]), "size": len(b), "created_at": time.Now().UTC()})
	sig, _ := bundle.Sign(e.sk, bytes.NewReader(ptr), "latest", "")
	sigText := sig.MarshalText()
	if tamper {
		ptr = append(ptr, ' ')
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/csd/stable/latest.json", func(w http.ResponseWriter, r *http.Request) { w.Write(ptr) })
	mux.HandleFunc("/csd/stable/latest.json.minisig", func(w http.ResponseWriter, r *http.Request) { w.Write(sigText) })
	mux.HandleFunc("/csd/stable/bundles/b.csdb", func(w http.ResponseWriter, r *http.Request) { w.Write(b) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestChannel(t *testing.T) {
	e := newEnv(t)
	b := coreBundle(e, "1.5.0")
	srv := channelServer(t, e, "1.5.0", b, false)
	e.cfg.Channel = &ChannelConfig{URL: srv.URL + "/csd/stable"}
	s := e.svc()
	s.Start(context.Background())
	ctx := context.Background()
	info, err := s.CheckChannel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Available || info.BundleURL != srv.URL+"/csd/stable/bundles/b.csdb" || info.KeyID != e.sk.ID.String() {
		t.Fatalf("info = %+v", info)
	}
	if !e.events.has("update.available") {
		t.Fatal("no available event")
	}
	j, err := s.Download(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := waitJob(t, s, j.ID, StateSucceeded, StateFailed)
	if done.State != StateSucceeded || done.UploadID == "" {
		t.Fatalf("job = %+v", done)
	}
	s.Wait()
	if u, err := s.GetUpload(done.UploadID); err != nil || u.Source != "online" {
		t.Fatalf("upload: %v %+v", err, u)
	}
	if !s.Status(ctx).ChannelConfigured {
		t.Fatal("channel configured")
	}
}

func TestChannelErrors(t *testing.T) {
	e := newEnv(t)
	b := coreBundle(e, "1.5.0")
	ctx := context.Background()
	check := func(url string) error {
		e.cfg.Channel = &ChannelConfig{URL: url, Client: &http.Client{Timeout: 5 * time.Second}}
		_, err := e.svc().CheckChannel(ctx)
		return err
	}
	if err := check("ftp://x"); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if err := check("http://127.0.0.1:1/"); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	tampered := channelServer(t, e, "1.5.0", b, true)
	if err := check(tampered.URL + "/csd/stable/"); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	if err := check(notFound.URL); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	// Pointer variants signed correctly but invalid.
	serve := func(ptr []byte, sigOverride []byte) string {
		sig, _ := bundle.Sign(e.sk, bytes.NewReader(ptr), "x", "")
		st := sig.MarshalText()
		if sigOverride != nil {
			st = sigOverride
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/latest.json", func(w http.ResponseWriter, r *http.Request) { w.Write(ptr) })
		mux.HandleFunc("/latest.json.minisig", func(w http.ResponseWriter, r *http.Request) { w.Write(st) })
		mux.HandleFunc("/big/latest.json", func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, maxPointerBytes+1)) })
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return srv.URL
	}
	for name, ptr := range map[string]string{
		"json":       `{`,
		"incomplete": `{"product":"csd","version":"1.0.0"}`,
		"version":    `{"product":"csd","version":"x","bundle_url":"b","size":1,"sha256":"` + strings.Repeat("a", 64) + `"}`,
		"url":        `{"product":"csd","version":"1.0.0","bundle_url":"::%zz","size":1,"sha256":"` + strings.Repeat("a", 64) + `"}`,
	} {
		if err := check(serve([]byte(ptr), nil)); code(err) != contracts.ErrInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := check(serve([]byte("{}"), []byte("bad sig"))); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if err := check(serve([]byte("{}"), nil) + "/big"); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	// Download: size limit, space, digest mismatch, busy.
	good := channelServer(t, e, "1.5.0", b, false)
	e.cfg.Channel = &ChannelConfig{URL: good.URL + "/csd/stable/"}
	e.cfg.MaxUploadBytes = 10
	if _, err := e.svc().Download(ctx); code(err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
	e.cfg.MaxUploadBytes = 0
	e.cfg.FreeSpace = func(string) (uint64, error) { return 1, nil }
	if _, err := e.svc().Download(ctx); code(err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
	e.cfg.FreeSpace = func(string) (uint64, error) { return 1 << 40, nil }
	s := e.svc()
	s.begin(&Job{Kind: KindApply})
	if _, err := s.Download(ctx); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	// Bundle on the server differs from the pointer digest.
	other := coreBundle(e, "1.6.0")
	mux := http.NewServeMux()
	sum := sha256.Sum256(b)
	ptr, _ := json.Marshal(map[string]any{"product": "csd", "version": "1.5.0", "bundle_url": "/b", "sha256": hex.EncodeToString(sum[:]), "size": len(other)})
	sig, _ := bundle.Sign(e.sk, bytes.NewReader(ptr), "x", "")
	mux.HandleFunc("/latest.json", func(w http.ResponseWriter, r *http.Request) { w.Write(ptr) })
	mux.HandleFunc("/latest.json.minisig", func(w http.ResponseWriter, r *http.Request) { w.Write(sig.MarshalText()) })
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) { w.Write(other) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	e.cfg.Channel = &ChannelConfig{URL: srv.URL}
	s2 := e.svc()
	j, err := s2.Download(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d := waitJob(t, s2, j.ID, StateFailed); !strings.Contains(d.Error, "sha256") {
		t.Fatalf("job = %+v", d)
	}
	s2.Wait()
	// 404 on the bundle itself.
	mux.HandleFunc("/gone/latest.json", func(w http.ResponseWriter, r *http.Request) {})
	if _, err := s2.download(ctx, &ChannelInfo{BundleURL: srv.URL + "/missing"}); err == nil {
		t.Fatal("want 404")
	}
	if _, err := s2.download(ctx, &ChannelInfo{BundleURL: "http://127.0.0.1:1/x"}); err == nil {
		t.Fatal("want connect error")
	}
	if _, err := s2.download(ctx, &ChannelInfo{BundleURL: "::bad"}); err == nil {
		t.Fatal("want url error")
	}
	if _, err := s2.fetch(ctx, "::bad", 1); err == nil {
		t.Fatal("want url error")
	}
}
