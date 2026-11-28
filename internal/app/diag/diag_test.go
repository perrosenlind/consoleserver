package diag

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var ctx = context.Background()

var (
	t0 = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	t1 = t0.Add(24 * time.Hour)
)

const secret = "S3CRET-hunter2"

func rules(t *testing.T) *RuleRedactor {
	t.Helper()
	r, err := NewRuleRedactor([]contracts.RedactionRule{
		{ID: "pw", Pattern: `(?i)password[ =:]+(\S+)`, Enabled: true},
		{ID: "lit", Pattern: `S3CRET-[a-z0-9]+`, Enabled: true},
		{ID: "off", Pattern: `show`, Enabled: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRuleRedactor(t *testing.T) {
	r := rules(t)
	cases := []struct {
		in, out string
		n       int
	}{
		{"nothing here", "nothing here", 0},
		{"password hunter2\n", "password ***\n", 1},
		{"Password: abc and password=def", "Password: *** and password=***", 2},
		{"token " + secret + " x", "token *** x", 1},
		{"show run", "show run", 0},
		{secret + secret, "******", 2},
	}
	for _, tc := range cases {
		out, n := r.Redact([]byte(tc.in))
		if string(out) != tc.out || n != tc.n {
			t.Errorf("%q -> %q (%d), want %q (%d)", tc.in, out, n, tc.out, tc.n)
		}
	}
	if _, err := NewRuleRedactor([]contracts.RedactionRule{{ID: "bad", Pattern: "(", Enabled: true}}); err == nil {
		t.Fatal("bad regex accepted")
	}
	// Optional group that did not participate masks the whole match.
	r2, _ := NewRuleRedactor([]contracts.RedactionRule{{Pattern: `key(=(\w+))?`, Enabled: true}})
	out, n := r2.Redact([]byte("key=abc key"))
	if string(out) != "key*** ***" || n != 2 {
		t.Fatalf("%q %d", out, n)
	}
}

// --- fakes ---

type console struct {
	data map[string]string
	err  error
	gen  *genReader
}

func (c *console) OpenConsoleLog(_ context.Context, sel ConsoleLogSelector, from, to time.Time) (io.ReadCloser, error) {
	if c.err != nil {
		return nil, c.err
	}
	if c.gen != nil {
		return io.NopCloser(c.gen), nil
	}
	return io.NopCloser(strings.NewReader(c.data[sel.AdapterID+"/"+sel.SessionID])), nil
}

type events struct {
	evs []contracts.Event
	err error
}

func (e *events) Events(_ context.Context, from, to time.Time, fn func(contracts.Event) error) error {
	for _, ev := range e.evs {
		if err := fn(ev); err != nil {
			return err
		}
	}
	return e.err
}

type bookmarks []contracts.Bookmark

func (b bookmarks) Bookmarks(_ context.Context, from, to time.Time, fn func(contracts.Bookmark) error) error {
	for _, bm := range b {
		if err := fn(bm); err != nil {
			return err
		}
	}
	return nil
}

type pcaps struct {
	files map[string][]byte
	gen   *genReader
}

func (p *pcaps) OpenPCAP(_ context.Context, id string) (io.ReadCloser, error) {
	if p.gen != nil {
		return io.NopCloser(p.gen), nil
	}
	b, ok := p.files[id]
	if !ok {
		return nil, errors.New("no such capture " + secret)
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

type logs map[string]string

func (l logs) AvailableLogs() []string {
	var out []string
	for k := range l {
		out = append(out, k)
	}
	return out
}

func (l logs) OpenLog(_ context.Context, name string, from, to time.Time) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(l[name])), nil
}

// genReader produces an endless stream of incompressible text lines and
// counts what was read, to prove the builder streams.
type genReader struct {
	read  int64
	limit int64
	buf   []byte
}

func (g *genReader) Read(p []byte) (int, error) {
	if g.limit > 0 && g.read >= g.limit {
		return 0, io.EOF
	}
	if len(g.buf) == 0 {
		raw := make([]byte, 4096)
		_, _ = rand.Read(raw)
		g.buf = []byte(hex.EncodeToString(raw) + " password " + secret + "\n")
	}
	n := copy(p, g.buf)
	g.buf = g.buf[n:]
	g.read += int64(n)
	return n, nil
}

type errReader struct{ n int }

func (e *errReader) Read(p []byte) (int, error) {
	if e.n == 0 {
		e.n++
		return copy(p, "line one\n"), nil
	}
	return 0, errors.New("disk read failed for " + secret)
}

func fullProviders() Providers {
	return Providers{
		Console: &console{data: map[string]string{
			"ad1/": "router> enable\npassword: " + secret + "\nrouter# show run\n",
			"/s1":  "login ok\n",
		}},
		Events: &events{evs: []contracts.Event{
			{ID: "e1", TS: t0, Category: "audit", Type: "lock", Message: "user typed password=" + secret},
			{ID: "e2", TS: t0, Category: "health", Type: "usb", Message: "adapter gone", Data: map[string]any{"seq": uint64(18446744073709551615), "password " + secret: true}},
		}},
		Bookmarks: bookmarks{{ID: "b1", SessionID: "s1", TS: t0, Comment: "creds " + secret}},
		PCAP:      &pcaps{files: map[string][]byte{"cap1": {0xd4, 0xc3, 0xb2, 0xa1, 1, 2, 3}}},
		Logs:      logs{"csd-app": "level=info msg=\"password " + secret + "\"\n", "csd-broker": "ok\n"},
	}
}

func newBuilder(t *testing.T, p Providers) *Builder {
	t.Helper()
	b, err := New(Config{Providers: p, Redactor: rules(t), ProductVersion: "1.0.0", Now: func() time.Time { return t1 }})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unzip(t *testing.T, b []byte) (map[string][]byte, Manifest) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("bundle is not a valid zip: %v", err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		d, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = d
	}
	var m Manifest
	if err := json.Unmarshal(out["manifest.json"], &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	return out, m
}

func TestBuildRedactsEverything(t *testing.T) {
	b := newBuilder(t, fullProviders())
	var buf bytes.Buffer
	req := Request{
		From: t0, To: t1,
		ConsoleLogs: []ConsoleLogSelector{{AdapterID: "ad1"}, {SessionID: "s1"}},
		Events:      true, Bookmarks: true,
		PCAPs: []string{"cap1"},
		Logs:  []string{"csd-app"},
	}
	m, err := b.Build(ctx, &buf, req)
	if err != nil {
		t.Fatal(err)
	}
	files, zm := unzip(t, buf.Bytes())
	want := []string{"console/ad1/all.log", "console/any/s1.log", "events.jsonl", "bookmarks.jsonl", "pcap/cap1.pcap", "logs/csd-app.log", "manifest.json"}
	if len(files) != len(want) {
		t.Fatalf("entries: %v", keys(files))
	}
	for _, n := range want {
		if _, ok := files[n]; !ok {
			t.Fatalf("missing %s; have %v", n, keys(files))
		}
	}
	for name, d := range files {
		if bytes.Contains(d, []byte(secret)) || bytes.Contains(d, []byte("hunter2")) {
			t.Errorf("secret in %s: %s", name, d)
		}
	}
	if !bytes.Contains(files["console/ad1/all.log"], []byte("password: ***")) {
		t.Fatalf("console: %s", files["console/ad1/all.log"])
	}
	if zm.TotalRedactions != m.TotalRedactions || m.TotalRedactions < 4 || m.Truncated {
		t.Fatalf("manifest %+v", m)
	}
	for _, e := range m.Entries {
		if e.Kind == "pcap" && e.Redacted {
			t.Fatal("pcap marked redacted")
		}
		if e.Kind != "pcap" && !e.Redacted {
			t.Fatalf("%s not marked redacted", e.Path)
		}
		if e.Path == "console/ad1/all.log" && (e.Lines != 3 || e.Redactions != 1) {
			t.Fatalf("counts %+v", e)
		}
	}
	if !bytes.Equal(files["pcap/cap1.pcap"], []byte{0xd4, 0xc3, 0xb2, 0xa1, 1, 2, 3}) {
		t.Fatal("pcap content")
	}
	if !bytes.Contains(files["events.jsonl"], []byte("18446744073709551615")) {
		t.Fatalf("number precision lost: %s", files["events.jsonl"])
	}
	// Events JSONL lines are valid JSON.
	for _, line := range bytes.Split(bytes.TrimSpace(files["events.jsonl"]), []byte("\n")) {
		if !json.Valid(line) {
			t.Fatalf("invalid jsonl %s", line)
		}
	}
	if zm.ProductVersion != "1.0.0" || !zm.From.Equal(t0) || zm.MaxBytes != 64<<20 || len(zm.Notes) == 0 {
		t.Fatalf("manifest %+v", zm)
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestOnlySelectedContent(t *testing.T) {
	b := newBuilder(t, fullProviders())
	var buf bytes.Buffer
	m, err := b.Build(ctx, &buf, Request{From: t0, To: t1, Events: true, EventCategories: []string{"health"}})
	if err != nil {
		t.Fatal(err)
	}
	files, _ := unzip(t, buf.Bytes())
	if len(files) != 2 || len(m.Entries) != 1 {
		t.Fatalf("entries %v", keys(files))
	}
	if bytes.Count(files["events.jsonl"], []byte("\n")) != 1 || !bytes.Contains(files["events.jsonl"], []byte("adapter gone")) {
		t.Fatalf("category filter: %s", files["events.jsonl"])
	}
}

func TestSizeLimitStreaming(t *testing.T) {
	cases := []struct {
		name string
		p    Providers
		req  Request
	}{
		{"console", Providers{Console: &console{gen: &genReader{}}, Logs: logs{"csd-app": "x\n"}},
			Request{ConsoleLogs: []ConsoleLogSelector{{AdapterID: "a"}}, Logs: []string{"csd-app"}}},
		{"pcap", Providers{PCAP: &pcaps{gen: &genReader{}}, Logs: logs{"csd-app": "x\n"}},
			Request{PCAPs: []string{"big"}, Logs: []string{"csd-app"}}},
		{"events", Providers{Events: &events{evs: manyEvents(20000)}, Logs: logs{"csd-app": "x\n"}},
			Request{Events: true, Logs: []string{"csd-app"}}},
	}
	for _, tc := range cases {
		for _, max := range []int64{MinMaxBytes, 300 << 10, 1 << 20} {
			t.Run(tc.name, func(t *testing.T) {
				// The generators are shared across subtests: reset read counters.
				if c, ok := tc.p.Console.(*console); ok && c.gen != nil {
					c.gen.read = 0
				}
				if pc, ok := tc.p.PCAP.(*pcaps); ok && pc.gen != nil {
					pc.gen.read = 0
				}
				b := newBuilder(t, tc.p)
				req := tc.req
				req.From, req.To, req.MaxBytes = t0, t1, max
				var buf bytes.Buffer
				m, err := b.Build(ctx, &buf, req)
				if err != nil {
					t.Fatal(err)
				}
				if int64(buf.Len()) > max {
					t.Fatalf("bundle %d bytes > limit %d", buf.Len(), max)
				}
				var content int64
				for _, e := range m.Entries {
					content += e.Bytes
				}
				if budget := max - manifestReserve(req); content < budget*8/10 {
					t.Fatalf("content %d bytes uses too little of budget %d", content, budget)
				}
				files, zm := unzip(t, buf.Bytes())
				if !zm.Truncated || !m.Truncated {
					t.Fatal("not marked truncated")
				}
				if !zm.Entries[0].Truncated {
					t.Fatalf("first entry %+v", zm.Entries[0])
				}
				if !zm.Entries[1].Skipped {
					t.Fatalf("second entry should be skipped: %+v", zm.Entries[1])
				}
				if _, ok := files["logs/csd-app.log"]; ok {
					t.Fatal("skipped entry present")
				}
				for name, d := range files {
					if name != "pcap/big.pcap" && bytes.Contains(d, []byte(secret)) {
						t.Fatalf("secret in %s", name)
					}
				}
				for _, p := range []Providers{tc.p} {
					var g *genReader
					if c, ok := p.Console.(*console); ok {
						g = c.gen
					}
					if pc, ok := p.PCAP.(*pcaps); ok {
						g = pc.gen
					}
					if g != nil && g.read > max+(256<<10) {
						t.Fatalf("read %d bytes for a %d limit: not streaming", g.read, max)
					}
				}
			})
		}
	}
}

func manyEvents(n int) []contracts.Event {
	out := make([]contracts.Event, n)
	for i := range out {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		out[i] = contracts.Event{ID: hex.EncodeToString(raw), TS: t0, Category: "audit", Message: "password " + secret}
	}
	return out
}

func TestJSONLSkippedWhenFull(t *testing.T) {
	p := Providers{Console: &console{gen: &genReader{}}, Events: &events{evs: manyEvents(3)}, Bookmarks: bookmarks{{ID: "b"}}}
	b := newBuilder(t, p)
	var buf bytes.Buffer
	m, err := b.Build(ctx, &buf, Request{From: t0, To: t1, ConsoleLogs: []ConsoleLogSelector{{AdapterID: "a"}}, Events: true, Bookmarks: true, MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Entries[1].Skipped || !m.Entries[2].Skipped || !m.Truncated {
		t.Fatalf("%+v", m.Entries)
	}
	files, _ := unzip(t, buf.Bytes())
	if _, ok := files["events.jsonl"]; ok {
		t.Fatal("skipped entry written")
	}
}

func TestLongLinesSplit(t *testing.T) {
	long := strings.Repeat("a", 300) + "\n"
	p := Providers{Logs: logs{"csd-app": long}}
	b, _ := New(Config{Providers: p, Redactor: rules(t), MaxLineBytes: 100})
	var buf bytes.Buffer
	m, err := b.Build(ctx, &buf, Request{From: t0, To: t1, Logs: []string{"csd-app"}})
	if err != nil {
		t.Fatal(err)
	}
	files, _ := unzip(t, buf.Bytes())
	if string(files["logs/csd-app.log"]) != long || m.Entries[0].Lines < 3 {
		t.Fatalf("lines=%d", m.Entries[0].Lines)
	}
}

func TestJSONBreakingRedaction(t *testing.T) {
	r, _ := NewRuleRedactor([]contracts.RedactionRule{{Pattern: `pass[^,]*`, Enabled: true}})
	p := Providers{Bookmarks: bookmarks{{ID: "b1", Comment: "pass word"}}}
	b, _ := New(Config{Providers: p, Redactor: r})
	var buf bytes.Buffer
	m, err := b.Build(ctx, &buf, Request{From: t0, To: t1, Bookmarks: true})
	if err != nil {
		t.Fatal(err)
	}
	files, _ := unzip(t, buf.Bytes())
	line := bytes.TrimSpace(files["bookmarks.jsonl"])
	var bm contracts.Bookmark
	if err := json.Unmarshal(line, &bm); err != nil || bm.Comment != "***" || m.Entries[0].Redactions != 1 {
		t.Fatalf("%s %v", line, err)
	}
}

func TestProviderErrors(t *testing.T) {
	p := fullProviders()
	p.Console = &console{err: errors.New("log store offline, password " + secret)}
	p.Events = &events{evs: []contracts.Event{{ID: "e1"}}, err: errors.New("db " + secret)}
	b := newBuilder(t, p)
	var buf bytes.Buffer
	m, err := b.Build(ctx, &buf, Request{From: t0, To: t1, ConsoleLogs: []ConsoleLogSelector{{AdapterID: "a"}}, Events: true, PCAPs: []string{"missing"}})
	if err != nil {
		t.Fatal(err)
	}
	files, zm := unzip(t, buf.Bytes())
	if bytes.Contains(files["manifest.json"], []byte(secret)) {
		t.Fatal("provider error leaked secret into manifest")
	}
	if zm.Truncated {
		t.Fatal("provider errors are not size truncation")
	}
	if m.Entries[0].Error == "" || !m.Entries[0].Skipped || m.Entries[1].Error == "" || m.Entries[1].Truncated || m.Entries[1].Lines != 1 || m.Entries[2].Error == "" {
		t.Fatalf("entries %+v", m.Entries)
	}
	// Mid-stream read error.
	p2 := Providers{Console: &readErrConsole{}}
	b2 := newBuilder(t, p2)
	buf.Reset()
	m, err = b2.Build(ctx, &buf, Request{From: t0, To: t1, ConsoleLogs: []ConsoleLogSelector{{AdapterID: "a"}}})
	if err != nil {
		t.Fatal(err)
	}
	if m.Entries[0].Lines != 1 || m.Entries[0].Error == "" || strings.Contains(m.Entries[0].Error, secret) {
		t.Fatalf("%+v", m.Entries[0])
	}
}

type readErrConsole struct{}

func (readErrConsole) OpenConsoleLog(context.Context, ConsoleLogSelector, time.Time, time.Time) (io.ReadCloser, error) {
	return io.NopCloser(&errReader{}), nil
}

type cancelConsole struct{ cancel context.CancelFunc }

func (c cancelConsole) OpenConsoleLog(context.Context, ConsoleLogSelector, time.Time, time.Time) (io.ReadCloser, error) {
	c.cancel()
	return nil, errors.New("canceled")
}

func TestCancelAndWriteErrors(t *testing.T) {
	cctx, cancel := context.WithCancel(ctx)
	b := newBuilder(t, Providers{Console: cancelConsole{cancel}})
	if _, err := b.Build(cctx, io.Discard, Request{From: t0, To: t1, ConsoleLogs: []ConsoleLogSelector{{AdapterID: "a"}}}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	cctx, cancel = context.WithCancel(ctx)
	cancel()
	for _, req := range []Request{
		{From: t0, To: t1, Logs: []string{"csd-app"}},
		{From: t0, To: t1, Events: true},
		{From: t0, To: t1, PCAPs: []string{"cap1"}},
	} {
		b := newBuilder(t, fullProviders())
		if _, err := b.Build(cctx, io.Discard, req); !errors.Is(err, context.Canceled) {
			t.Fatalf("%+v: %v", req, err)
		}
	}
	b = newBuilder(t, fullProviders())
	if _, err := b.Build(ctx, failWriter{}, Request{From: t0, To: t1, Logs: []string{"csd-app"}}); err == nil {
		t.Fatal("write error swallowed")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestHardLimitWriter(t *testing.T) {
	var buf bytes.Buffer
	h := &hardLimitWriter{w: &buf, max: 4}
	if _, err := h.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Write([]byte("de")); !errors.Is(err, errHardLimit) {
		t.Fatal(err)
	}
	if manifestReserve(Request{Events: true, PCAPs: []string{"a", "b"}}) != reserveBase+3*reservePerEntry {
		t.Fatal("reserve")
	}
}

func TestValidate(t *testing.T) {
	b := newBuilder(t, fullProviders())
	none := newBuilder(t, Providers{})
	ok := Request{From: t0, To: t1, Events: true}
	mod := func(f func(*Request)) Request { r := ok; f(&r); return r }
	many := make([]string, 65)
	for i := range many {
		many[i] = "c"
	}
	cases := []struct {
		name string
		b    *Builder
		req  Request
		code contracts.ErrorCode
	}{
		{"zero range", b, mod(func(r *Request) { r.From = time.Time{} }), contracts.ErrInvalid},
		{"reversed", b, mod(func(r *Request) { r.From, r.To = t1, t0 }), contracts.ErrInvalid},
		{"too long", b, mod(func(r *Request) { r.To = t0.Add(40 * 24 * time.Hour) }), contracts.ErrInvalid},
		{"max small", b, mod(func(r *Request) { r.MaxBytes = 1000 }), contracts.ErrInvalid},
		{"max big", b, mod(func(r *Request) { r.MaxBytes = 1 << 40 }), contracts.ErrInvalid},
		{"nothing", b, Request{From: t0, To: t1}, contracts.ErrInvalid},
		{"too many", b, mod(func(r *Request) { r.PCAPs = many }), contracts.ErrResourceLimit},
		{"no console", none, Request{From: t0, To: t1, ConsoleLogs: []ConsoleLogSelector{{AdapterID: "a"}}}, contracts.ErrUnavailable},
		{"no events", none, ok, contracts.ErrUnavailable},
		{"no bookmarks", none, Request{From: t0, To: t1, Bookmarks: true}, contracts.ErrUnavailable},
		{"no pcap", none, Request{From: t0, To: t1, PCAPs: []string{"x"}}, contracts.ErrUnavailable},
		{"no logs", none, Request{From: t0, To: t1, Logs: []string{"x"}}, contracts.ErrUnavailable},
		{"empty selector", b, Request{From: t0, To: t1, ConsoleLogs: []ConsoleLogSelector{{}}}, contracts.ErrInvalid},
		{"bad selector", b, Request{From: t0, To: t1, ConsoleLogs: []ConsoleLogSelector{{AdapterID: "../etc"}}}, contracts.ErrInvalid},
		{"bad pcap", b, Request{From: t0, To: t1, PCAPs: []string{"../../etc/shadow"}}, contracts.ErrInvalid},
		{"bad category", b, mod(func(r *Request) { r.EventCategories = []string{"a b"} }), contracts.ErrInvalid},
		{"reserve too big", b, Request{From: t0, To: t1, PCAPs: many[:64], MaxBytes: MinMaxBytes}, contracts.ErrInvalid},
		{"unknown log", b, Request{From: t0, To: t1, Logs: []string{"syslog"}}, contracts.ErrInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			_, err := tc.b.Build(ctx, &buf, tc.req)
			var ce *contracts.Error
			if !errors.As(err, &ce) || ce.Code != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
			if buf.Len() != 0 {
				t.Fatal("wrote output despite invalid request")
			}
		})
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("no redactor accepted")
	}
	d, _ := New(Config{Redactor: rules(t)})
	if d.cfg.MaxRange == 0 || d.cfg.DefaultMaxBytes == 0 || d.cfg.MaxBytesCap == 0 || d.cfg.MaxLineBytes == 0 || d.cfg.MaxSelectors == 0 || d.cfg.Now == nil {
		t.Fatal("defaults")
	}
}

type failAll struct{ msg string }

func (f failAll) OpenConsoleLog(context.Context, ConsoleLogSelector, time.Time, time.Time) (io.ReadCloser, error) {
	return nil, errors.New(f.msg)
}
func (f failAll) OpenPCAP(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New(f.msg)
}
func (f failAll) Events(context.Context, time.Time, time.Time, func(contracts.Event) error) error {
	return errors.New(f.msg)
}
func (f failAll) Bookmarks(context.Context, time.Time, time.Time, func(contracts.Bookmark) error) error {
	return errors.New(f.msg)
}

type manyLogs struct {
	failAll
	names []string
}

func (m manyLogs) AvailableLogs() []string { return m.names }
func (m manyLogs) OpenLog(context.Context, string, time.Time, time.Time) (io.ReadCloser, error) {
	return nil, errors.New(m.msg)
}

// TestWorstCaseManifestFits uses every selector at its maximum, with long ids
// and long provider errors, at the smallest MaxBytes validation accepts. The
// manifest must still fit.
func TestWorstCaseManifestFits(t *testing.T) {
	long := func(prefix string, i int) string {
		s := prefix + string(rune('a'+i%26)) + string(rune('a'+i/26)) + strings.Repeat("x", 200)
		return s[:128]
	}
	fail := failAll{msg: strings.Repeat("\u00e9rror \"<>&", 2000)}
	var req Request
	var names []string
	for i := 0; i < 64; i++ {
		req.ConsoleLogs = append(req.ConsoleLogs, ConsoleLogSelector{AdapterID: long("a", i), SessionID: long("s", i)})
		req.PCAPs = append(req.PCAPs, long("p", i))
		names = append(names, long("l", i))
		req.EventCategories = append(req.EventCategories, long("c", i))
	}
	req.Logs = names
	req.Events, req.Bookmarks = true, true
	req.From, req.To = t0, t1
	req.MaxBytes = 2 * manifestReserve(req)
	p := Providers{Console: fail, PCAP: fail, Events: fail, Bookmarks: fail, Logs: manyLogs{failAll: fail, names: names}}
	b := newBuilder(t, p)
	var buf bytes.Buffer
	m, err := b.Build(ctx, &buf, req)
	if err != nil {
		t.Fatal(err)
	}
	if int64(buf.Len()) > req.MaxBytes {
		t.Fatalf("%d > %d", buf.Len(), req.MaxBytes)
	}
	_, zm := unzip(t, buf.Bytes())
	if len(zm.Entries) != 64*3+2 || len(m.Entries[0].Error) > maxErrorBytes+3 {
		t.Fatalf("entries %d err %d", len(zm.Entries), len(m.Entries[0].Error))
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	if int64(len(mb)) > manifestReserve(req) {
		t.Fatalf("manifest %d bytes exceeds reserve %d", len(mb), manifestReserve(req))
	}
}
