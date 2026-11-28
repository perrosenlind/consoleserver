package csdplugin

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// fakeHost records host calls and answers with canned status/results.
type fakeHost struct {
	calls   []string
	reqs    []map[string]any
	status  int64
	result  string
	err     error
	readErr error
	pending []byte
}

func (f *fakeHost) call(name string, in []byte) (int64, error) {
	f.calls = append(f.calls, name)
	var m map[string]any
	_ = json.Unmarshal(in, &m)
	f.reqs = append(f.reqs, m)
	if f.err != nil {
		return 0, f.err
	}
	if f.status < 0 {
		f.pending = []byte(`{"code":"x","message":"because"}`)
	} else {
		f.pending = []byte(f.result)
	}
	return f.status, nil
}

func (f *fakeHost) readResult(n int) ([]byte, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	return f.pending, nil
}

func withHost(t *testing.T, f *fakeHost) {
	old := host
	host = f
	t.Cleanup(func() { host = old })
}

func ok(result string) *fakeHost { return &fakeHost{status: int64(len(result)), result: result} }

func TestHostFunctionsEncodeRequests(t *testing.T) {
	f := ok(`{}`)
	withHost(t, f)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	if err := Log("info", "m", map[string]any{"a": 1}); err != nil {
		t.Fatal(err)
	}
	SerialReadBuffer("s1", 5, 10)
	SerialSend("s1", "x")
	HTTPFetch(HTTPRequest{URL: "https://example.com"})
	SecretUse("n")
	SecretRead("n")
	FSRead("p")
	FSWrite("p", []byte("d"))
	DataRead("d")
	EmitEvent(Event{Type: "t", Message: "m"})
	KVGet("k")
	KVSet("k", []byte("v"))
	KVSet("k", nil)
	want := []string{"log", "serial_read_buffer", "serial_send", "http_fetch", "secret_use", "secret_read", "fs_read", "fs_write", "data_read", "emit_event", "kv_get", "kv_set", "kv_set"}
	if strings.Join(f.calls, ",") != strings.Join(want, ",") {
		t.Fatal(f.calls)
	}
	if f.reqs[1]["from_seq"] != 5.0 || f.reqs[7]["data"] != b64("d") || f.reqs[11]["value"] != b64("v") || f.reqs[12]["delete"] != true {
		t.Fatalf("%v", f.reqs)
	}
}

func TestHostFunctionsDecodeResults(t *testing.T) {
	withHost(t, ok(`{"data":"aGk=","next_seq":7}`))
	b, err := SerialReadBuffer("s", 0, 0)
	if err != nil || string(b.Data) != "hi" || b.NextSeq != 7 {
		t.Fatal(b, err)
	}
	withHost(t, ok(`{"handle":"h1"}`))
	if h, err := SecretUse("x"); err != nil || h != "h1" {
		t.Fatal(h, err)
	}
	withHost(t, ok(`{"value":"aGk="}`))
	if v, err := SecretRead("x"); err != nil || string(v) != "hi" {
		t.Fatal(v, err)
	}
	withHost(t, ok(`{"data":"aGk="}`))
	if v, err := FSRead("x"); err != nil || string(v) != "hi" {
		t.Fatal(v, err)
	}
	if v, err := DataRead("x"); err != nil || string(v) != "hi" {
		t.Fatal(v, err)
	}
	withHost(t, ok(`{"value":"aGk=","found":true}`))
	if v, found, err := KVGet("x"); err != nil || !found || string(v) != "hi" {
		t.Fatal(v, err)
	}
	withHost(t, ok(`{"status":201,"body":"aGk="}`))
	if r, err := HTTPFetch(HTTPRequest{}); err != nil || r.Status != 201 || string(r.Body) != "hi" {
		t.Fatal(r, err)
	}
	withHost(t, ok(`not json`))
	if _, err := SecretUse("x"); err == nil {
		t.Fatal("bad json")
	}
}

func TestHostErrors(t *testing.T) {
	f := &fakeHost{status: CodeDenied}
	withHost(t, f)
	err := SerialSend("s", "x")
	var e *Error
	if !errors.As(err, &e) || e.Code != CodeDenied || e.Name != "capability_denied" || e.Message != "because" {
		t.Fatalf("%#v", err)
	}
	if !IsCode(err, CodeDenied) || IsCode(err, CodeQuota) || IsCode(errors.New("x"), CodeDenied) {
		t.Fatal("IsCode")
	}
	if !strings.Contains(e.Error(), "because") || (&Error{Name: "n"}).Error() != "n" {
		t.Fatal(e.Error())
	}
	f.readErr = errors.New("read")
	if err := SerialSend("s", "x"); !IsCode(err, CodeDenied) {
		t.Fatal(err)
	}
	withHost(t, &fakeHost{err: ErrNotWasm})
	if err := Log("info", "x", nil); !errors.Is(err, ErrNotWasm) {
		t.Fatal(err)
	}
	withHost(t, &fakeHost{status: 5, readErr: errors.New("r")})
	if _, err := SecretUse("x"); err == nil {
		t.Fatal("read error")
	}
	withHost(t, &fakeHost{status: 0})
	if _, err := SecretUse("x"); err != nil {
		t.Fatal("empty result", err)
	}
	if err := callHost("x", func() {}, nil); err == nil {
		t.Fatal("unencodable request")
	}
	withHost(t, ok(`{}`))
	if err := callHost("x", nil, nil); err != nil {
		t.Fatal(err)
	}
	if CodeName(CodeQuota) != "quota_exceeded" || CodeName(-99) != "error_-99" {
		t.Fatal("CodeName")
	}
}

func TestStubHost(t *testing.T) {
	if _, err := (stubHost{}).call("x", nil); !errors.Is(err, ErrNotWasm) {
		t.Fatal(err)
	}
	if _, err := (stubHost{}).readResult(1); !errors.Is(err, ErrNotWasm) {
		t.Fatal(err)
	}
}

func TestDispatch(t *testing.T) {
	Handle("t.ok", func(in []byte) (any, error) { return map[string]string{"in": string(in)}, nil })
	Handle("t.err", func([]byte) (any, error) { return nil, errors.New("plain") })
	Handle("t.cerr", func([]byte) (any, error) { return nil, &Error{Name: "custom", Message: "m"} })
	Handle("t.panic", func([]byte) (any, error) { panic("boom") })
	Handle("t.bad", func([]byte) (any, error) { return make(chan int), nil })
	HandleJSON("t.json", func(in struct{ N int }) (int, error) { return in.N * 2, nil })
	cases := map[string]string{
		"t.ok":    `{"result":{"in":"x"}}`,
		"t.err":   `{"error":{"code":"plugin_error","message":"plain"}}`,
		"t.cerr":  `{"error":{"code":"custom","message":"m"}}`,
		"t.panic": `{"error":{"code":"internal","message":"panic: boom"}}`,
		"missing": `{"error":{"code":"not_found","message":"unknown function missing"}}`,
	}
	for fn, want := range cases {
		if got := string(dispatch(fn, []byte("x"))); got != want {
			t.Errorf("%s: %s", fn, got)
		}
	}
	if got := string(dispatch("t.bad", nil)); !strings.Contains(got, `"code":"internal"`) {
		t.Error(got)
	}
	if got := string(dispatch("t.json", []byte(`{"N":21}`))); got != `{"result":42}` {
		t.Error(got)
	}
	if got := string(dispatch("t.json", []byte(`{`))); !strings.Contains(got, "invalid_argument") {
		t.Error(got)
	}
	if got := string(dispatch("t.json", nil)); got != `{}` && got != `{"result":0}` {
		// zero result is omitted by omitempty -> "{}"
		t.Error(got)
	}
	fns := Functions()
	if len(fns) < 6 || fns[0] > fns[len(fns)-1] {
		t.Fatal(fns)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("Handle without name must panic")
		}
	}()
	Handle("", nil)
}
