package replay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek/csltest"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const (
	owner = "01JADAPTER0000000000000001"
	sid   = "01JSESSION0000000000000001"
)

func sec(n int) time.Duration { return time.Duration(n) * time.Second }

type bmList []contracts.Bookmark

func (b bmList) ListBookmarks(context.Context, string) ([]contracts.Bookmark, error) { return b, nil }

type bmErr struct{}

func (bmErr) ListBookmarks(context.Context, string) ([]contracts.Bookmark, error) {
	return nil, errors.New("db down")
}

var bookmarks = bmList{
	{ID: "bm2", SessionID: sid, TS: csltest.Base.Add(sec(4)), Comment: "HA failover observed here"},
	{ID: "bm1", SessionID: sid, TS: csltest.Base.Add(sec(1))},
	{ID: "other", SessionID: "someone-else", TS: csltest.Base.Add(sec(2))},
}

// fixture: a 10 s session with RX, TX, an event and a UTF-8 character split
// across two records.
func fixture(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	csltest.Write(t, dir, owner, sid, time.Second,
		csltest.RX(sec(0), "login: "),
		csltest.TX(sec(1), contracts.SourceWeb, "admin\r"),
		csltest.RX(sec(2), "\x1b[1mWelcome\x1b[0m\r\n"),
		csltest.RX(sec(3), "caf\xc3"),
		csltest.RX(sec(3)+time.Millisecond, "\xa9 \xe2\x82"),
		csltest.RX(sec(4), "\xac\r\n"),
		csltest.Event(sec(5), contracts.EvSettings, "baud 115200"),
		csltest.RX(sec(6), "router# "),
		csltest.RX(sec(10), "bye\r\n"),
	)
	return &Store{Dir: dir, Bookmarks: bookmarks}
}

func TestMeta(t *testing.T) {
	s := fixture(t)
	md, err := s.Meta(context.Background(), sid)
	if err != nil {
		t.Fatal(err)
	}
	if md.OwnerKey != owner || !md.Start.Equal(csltest.Base) || !md.End.Equal(csltest.Base.Add(sec(10))) ||
		md.DurationMS != 10000 || md.SizeBytes == 0 || md.Segments != 1 {
		t.Fatalf("meta = %+v", md)
	}
	if len(md.Bookmarks) != 2 || md.Bookmarks[0].ID != "bm1" || md.Bookmarks[0].OffsetMS != 1000 || md.Bookmarks[1].OffsetMS != 4000 {
		t.Fatalf("bookmarks = %+v", md.Bookmarks)
	}
	if _, err := s.Meta(context.Background(), "nope"); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	if _, err := s.Meta(context.Background(), ""); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("empty id = %v", err)
	}
	s.Bookmarks = bmErr{}
	if _, err := s.Meta(context.Background(), sid); err == nil {
		t.Fatal("bookmark error swallowed")
	}
	s.Bookmarks = nil
	s.Limits.MaxBookmarks = 1
	if md, _ := s.Meta(context.Background(), sid); len(md.Bookmarks) != 0 {
		t.Fatalf("nil lister = %+v", md.Bookmarks)
	}
	s.Bookmarks = bookmarks
	if md, _ := s.Meta(context.Background(), sid); len(md.Bookmarks) != 1 {
		t.Fatalf("capped = %+v", md.Bookmarks)
	}
}

func TestMetaMultiDayAndEmpty(t *testing.T) {
	dir := t.TempDir()
	csltest.Write(t, dir, owner, sid, 0, csltest.RX(0, "a"), csltest.RX(25*time.Hour, "b"))
	s := &Store{Dir: dir}
	md, err := s.Meta(context.Background(), sid)
	if err != nil || md.Segments != 2 || md.DurationMS != (25*time.Hour).Milliseconds() {
		t.Fatalf("multi-day = %+v %v", md, err)
	}
	// A session file with only the header.
	csltest.Write(t, dir, owner, "empty", 0)
	_ = logwriterTouch(t, dir, "empty")
	md, err = s.Meta(context.Background(), "empty")
	if err != nil || !md.Start.IsZero() || md.DurationMS != 0 {
		t.Fatalf("empty = %+v %v", md, err)
	}
	page, err := s.Frames(context.Background(), "empty", FramesRequest{})
	if err != nil || !page.EOF || len(page.Frames) != 0 {
		t.Fatalf("empty frames = %+v %v", page, err)
	}
	var b bytes.Buffer
	if err := s.WriteAsciicast(context.Background(), &b, "empty", AsciicastOptions{}); err != nil || strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("empty cast = %q %v", b.String(), err)
	}
}

// logwriterTouch creates an empty (header-only) segment for a session.
func logwriterTouch(t *testing.T, dir, session string) string {
	t.Helper()
	p := logwriter.Path(dir, owner, session, csltest.Base)
	f, err := logwriter.OpenOSFile(p)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte(logwriter.Magic))
	f.Close()
	return p
}

func isCode(err error, code contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == code
}

func TestFrames(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	page, err := s.Frames(ctx, sid, FramesRequest{IncludeTX: true, IncludeEvents: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Frames) != 9 || !page.EOF || page.NextCursor == "" || !page.Start.Equal(csltest.Base) {
		t.Fatalf("page = %+v", page)
	}
	if page.Frames[1].Dir != contracts.DirTX || page.Frames[1].Source != contracts.SourceWeb || page.Frames[1].TMS != 1000 {
		t.Fatalf("tx frame = %+v", page.Frames[1])
	}
	if page.Frames[6].Event == nil || page.Frames[6].Event.Type != contracts.EvSettings {
		t.Fatalf("event frame = %+v", page.Frames[6])
	}
	// RX only, seek to 3 s.
	page, _ = s.Frames(ctx, sid, FramesRequest{FromMS: 3000})
	if len(page.Frames) != 5 || page.Frames[0].TMS != 3000 || page.Frames[1].TMS != 3001 {
		t.Fatalf("seek = %+v", page.Frames)
	}
	// Time window.
	page, _ = s.Frames(ctx, sid, FramesRequest{FromMS: 2000, ToMS: 4000})
	if len(page.Frames) != 4 || !page.EOF {
		t.Fatalf("window = %+v", page.Frames)
	}
	// JSON shape: data is base64.
	b, _ := json.Marshal(page.Frames[0])
	if !strings.Contains(string(b), `"data":"`) || !strings.Contains(string(b), `"t_ms":2000`) {
		t.Fatalf("json = %s", b)
	}
}

func TestFramesPaging(t *testing.T) {
	dir := t.TempDir()
	var frames []contracts.Frame
	// 3 records per timestamp, across two days.
	for i := 0; i < 90; i++ {
		off := time.Duration(i/3) * time.Second
		if i >= 45 {
			off += 24 * time.Hour
		}
		frames = append(frames, csltest.RX(off, fmt.Sprintf("r%02d|", i)))
		if i%10 == 0 {
			frames = append(frames, csltest.TX(off, contracts.SourceMCP, "tx"))
		}
	}
	csltest.Write(t, dir, owner, sid, time.Second, frames...)
	s := &Store{Dir: dir}
	ctx := context.Background()
	for _, mb := range []int{1, 4, 9, 50} {
		var got strings.Builder
		req := FramesRequest{MaxBytes: mb}
		for i := 0; ; i++ {
			if i > 200 {
				t.Fatal("no termination")
			}
			page, err := s.Frames(ctx, sid, req)
			if err != nil {
				t.Fatal(err)
			}
			if len(page.Frames) == 0 && !page.EOF {
				t.Fatalf("empty non-EOF page")
			}
			for _, f := range page.Frames {
				got.Write(f.Data)
			}
			if page.EOF {
				// Polling at EOF returns nothing new and keeps the cursor.
				again, err := s.Frames(ctx, sid, FramesRequest{Cursor: page.NextCursor})
				if err != nil || len(again.Frames) != 0 || again.NextCursor != page.NextCursor {
					t.Fatalf("poll at EOF = %+v %v", again, err)
				}
				break
			}
			req = FramesRequest{Cursor: page.NextCursor, MaxBytes: mb}
		}
		var want strings.Builder
		for i := 0; i < 90; i++ {
			fmt.Fprintf(&want, "r%02d|", i)
		}
		if got.String() != want.String() {
			t.Fatalf("max_bytes %d: got %q", mb, got.String())
		}
	}
	// Frame-count cap.
	s.Limits.MaxFrames = 5
	page, _ := s.Frames(ctx, sid, FramesRequest{})
	if len(page.Frames) != 5 || page.EOF {
		t.Fatalf("frame cap = %d eof=%v", len(page.Frames), page.EOF)
	}
}

func TestFramesErrors(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	for _, req := range []FramesRequest{
		{MaxBytes: -1}, {MaxBytes: 2 << 20}, {FromMS: -1}, {ToMS: -1}, {FromMS: 10, ToMS: 5},
		{Cursor: "%%%"}, {Cursor: encodeFrameCursor(frameCursor{V: 2, Ord: 1})}, {Cursor: encodeFrameCursor(frameCursor{V: 1})},
	} {
		if _, err := s.Frames(ctx, sid, req); !isCode(err, contracts.ErrInvalid) {
			t.Errorf("%+v: err = %v", req, err)
		}
	}
	if _, err := s.Frames(ctx, "missing", FramesRequest{}); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Frames(cctx, sid, FramesRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled = %v", err)
	}
}

type castLine struct {
	t    float64
	code string
	data string
}

func parseCast(t *testing.T, s string) (castHeader, []castLine) {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(s))
	if !sc.Scan() {
		t.Fatal("no header")
	}
	var h castHeader
	if err := json.Unmarshal(sc.Bytes(), &h); err != nil {
		t.Fatalf("header %q: %v", sc.Text(), err)
	}
	var out []castLine
	for sc.Scan() {
		var ev []any
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil || len(ev) != 3 {
			t.Fatalf("event %q: %v", sc.Text(), err)
		}
		out = append(out, castLine{ev[0].(float64), ev[1].(string), ev[2].(string)})
	}
	return h, out
}

func TestAsciicast(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	var b bytes.Buffer
	if err := s.WriteAsciicast(ctx, &b, sid, AsciicastOptions{}); err != nil {
		t.Fatal(err)
	}
	h, evs := parseCast(t, b.String())
	if h.Version != 2 || h.Width != 80 || h.Height != 24 || h.Timestamp != csltest.Base.Unix() || h.Env["TERM"] == "" || h.Title == "" {
		t.Fatalf("header = %+v", h)
	}
	var out strings.Builder
	last := -1.0
	for _, e := range evs {
		if e.code != "o" {
			t.Fatalf("RX-only cast has %q event", e.code)
		}
		if e.t < last {
			t.Fatalf("time went backwards: %v", evs)
		}
		last = e.t
		out.WriteString(e.data)
	}
	// The split "é" and "€" are reassembled, not replaced.
	if !strings.Contains(out.String(), "café €\r\n") || strings.Contains(out.String(), "�") {
		t.Fatalf("output = %q", out.String())
	}
	if evs[0].t != 0 || evs[len(evs)-1].t != 10 {
		t.Fatalf("times = %v", evs)
	}

	// TX and markers, range 1s..6s, custom size.
	b.Reset()
	err := s.WriteAsciicast(ctx, &b, sid, AsciicastOptions{From: csltest.Base.Add(sec(1)), To: csltest.Base.Add(sec(6)),
		IncludeTX: true, Markers: true, Width: 132, Height: 43, Title: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	h, evs = parseCast(t, b.String())
	if h.Width != 132 || h.Height != 43 || h.Title != "lab" || h.Timestamp != csltest.Base.Add(sec(1)).Unix() {
		t.Fatalf("header = %+v", h)
	}
	var codes []string
	for _, e := range evs {
		codes = append(codes, e.code+":"+e.data)
	}
	if evs[0] != (castLine{0, "m", "bookmark"}) || evs[1].code != "i" || evs[1].data != "admin\r" {
		t.Fatalf("events = %q", codes)
	}
	joined := strings.Join(codes, "|")
	if !strings.Contains(joined, "m:HA failover observed here") || !strings.Contains(joined, "m:settings_changed: baud 115200") ||
		strings.Contains(joined, "bye") {
		t.Fatalf("events = %q", codes)
	}

	// Bookmarks after the last record are still emitted when the range is open.
	s.Bookmarks = append(bmList{{ID: "late", SessionID: sid, TS: csltest.Base.Add(sec(20)), Comment: "late"}}, bookmarks...)
	b.Reset()
	s.WriteAsciicast(ctx, &b, sid, AsciicastOptions{Markers: true})
	_, evs = parseCast(t, b.String())
	if l := evs[len(evs)-1]; l.code != "m" || l.data != "late" || l.t != 20 {
		t.Fatalf("late marker = %+v", l)
	}
	// Errors.
	if err := s.WriteAsciicast(ctx, &b, sid, AsciicastOptions{Width: -1}); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("bad size = %v", err)
	}
	if err := s.WriteAsciicast(ctx, &b, "missing", AsciicastOptions{}); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	s.Bookmarks = bmErr{}
	if err := s.WriteAsciicast(ctx, &b, sid, AsciicastOptions{Markers: true}); err == nil {
		t.Fatal("bookmark error swallowed")
	}
	s.Bookmarks = nil
	if err := s.WriteAsciicast(ctx, failWriter{}, sid, AsciicastOptions{}); err == nil {
		t.Fatal("write error swallowed")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestUTF8Carry(t *testing.T) {
	cases := []struct {
		chunks []string
		want   string
	}{
		{[]string{"a", "b"}, "ab"},
		{[]string{"\xc3", "\xa9"}, "é"},
		{[]string{"\xe2", "\x82", "\xac"}, "€"},
		{[]string{"\xf0\x9f", "\x98\x80x"}, "😀x"},
		{[]string{"bad\xffbyte"}, "bad�byte"},
		{[]string{"tail\xe2\x82"}, "tail�"}, // flushed at end
	}
	for _, c := range cases {
		var u utf8Carry
		var out strings.Builder
		for _, ch := range c.chunks {
			out.WriteString(u.take([]byte(ch)))
		}
		out.WriteString(u.flush())
		if out.String() != c.want {
			t.Errorf("%q: got %q, want %q", c.chunks, out.String(), c.want)
		}
	}
}

func TestResolveRange(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	b1, b2 := csltest.Base.Add(sec(1)), csltest.Base.Add(sec(4))
	cases := []struct {
		name     string
		req      ExportRequest
		from, to time.Time
		code     contracts.ErrorCode
	}{
		{"open", ExportRequest{}, time.Time{}, time.Time{}, ""},
		{"times", ExportRequest{From: b1, To: b2}, b1, b2, ""},
		{"reversed times", ExportRequest{From: b2, To: b1}, time.Time{}, time.Time{}, contracts.ErrInvalid},
		{"bookmarks", ExportRequest{FromBookmark: "bm1", ToBookmark: "bm2"}, b1, b2, ""},
		{"bookmarks reversed", ExportRequest{FromBookmark: "bm2", ToBookmark: "bm1"}, b1, b2, ""},
		{"from bookmark only", ExportRequest{FromBookmark: "bm2"}, b2, time.Time{}, ""},
		{"to bookmark + from", ExportRequest{From: b1, ToBookmark: "bm2"}, b1, b2, ""},
		{"exclusive from", ExportRequest{From: b1, FromBookmark: "bm1"}, time.Time{}, time.Time{}, contracts.ErrInvalid},
		{"exclusive to", ExportRequest{To: b1, ToBookmark: "bm1"}, time.Time{}, time.Time{}, contracts.ErrInvalid},
		{"foreign bookmark", ExportRequest{FromBookmark: "other"}, time.Time{}, time.Time{}, contracts.ErrNotFound},
		{"unknown bookmark", ExportRequest{ToBookmark: "zzz"}, time.Time{}, time.Time{}, contracts.ErrNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			from, to, err := s.ResolveRange(ctx, sid, c.req)
			if c.code != "" {
				if !isCode(err, c.code) {
					t.Fatalf("err = %v, want %s", err, c.code)
				}
				return
			}
			if err != nil || !from.Equal(c.from) || !to.Equal(c.to) {
				t.Fatalf("got %v..%v %v", from, to, err)
			}
		})
	}
	s.Bookmarks = nil
	if _, _, err := s.ResolveRange(ctx, sid, ExportRequest{FromBookmark: "bm1"}); !isCode(err, contracts.ErrUnavailable) {
		t.Fatalf("no lister = %v", err)
	}
	s.Bookmarks = bmErr{}
	if _, _, err := s.ResolveRange(ctx, sid, ExportRequest{FromBookmark: "bm1"}); err == nil {
		t.Fatal("lister error swallowed")
	}
}

func TestExport(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	exp := func(req ExportRequest) string {
		t.Helper()
		var b bytes.Buffer
		if err := s.Export(ctx, &b, sid, req); err != nil {
			t.Fatalf("%+v: %v", req, err)
		}
		return b.String()
	}
	// Text between the two bookmarks (1s..4s), ANSI stripped, with TX.
	txt := exp(ExportRequest{Format: FormatText, FromBookmark: "bm1", ToBookmark: "bm2", IncludeTX: true})
	if strings.Contains(txt, "\x1b") || !strings.Contains(txt, "> [WEB] admin") || !strings.Contains(txt, "Welcome") ||
		strings.Contains(txt, "login") || strings.Contains(txt, "router") {
		t.Fatalf("text = %q", txt)
	}
	if keep := exp(ExportRequest{Format: FormatText, KeepANSI: true}); !strings.Contains(keep, "\x1b[1m") {
		t.Fatalf("keep ansi = %q", keep)
	}
	if ts := exp(ExportRequest{Format: FormatText, Timestamps: true, To: csltest.Base}); !strings.HasPrefix(ts, "[2026-11-28 10:00:00.000] login") {
		t.Fatalf("timestamps = %q", ts)
	}
	if raw := exp(ExportRequest{Format: FormatRaw, From: csltest.Base.Add(sec(6))}); raw != "router# bye\r\n" {
		t.Fatalf("raw = %q", raw)
	}
	csl := exp(ExportRequest{Format: FormatCSL, FromBookmark: "bm1", ToBookmark: "bm2"})
	n := 0
	if err := logwriter.DecodeCSL(strings.NewReader(csl), func(logwriter.Record) error { n++; return nil }); err != nil || n != 5 {
		t.Fatalf("csl records = %d %v", n, err)
	}
	cast := exp(ExportRequest{Format: FormatAsciicast, IncludeEvents: true, Width: 100})
	h, _ := parseCast(t, cast)
	if h.Width != 100 {
		t.Fatalf("cast header = %+v", h)
	}
	var b bytes.Buffer
	for _, c := range []struct {
		req  ExportRequest
		id   string
		code contracts.ErrorCode
	}{
		{ExportRequest{Format: "pdf"}, sid, contracts.ErrInvalid},
		{ExportRequest{Format: FormatCSL}, "missing", contracts.ErrNotFound},
		{ExportRequest{Format: FormatText, FromBookmark: "zzz"}, sid, contracts.ErrNotFound},
	} {
		if err := s.Export(ctx, &b, c.id, c.req); !isCode(err, c.code) {
			t.Errorf("%+v: %v", c.req, err)
		}
	}
	if b.Len() != 0 {
		t.Fatalf("error exports wrote %q", b.String())
	}
	s.Resolver = stubResolver{key: owner}
	if err := s.Export(ctx, &b, "missing", ExportRequest{Format: FormatCSL}); !isCode(err, contracts.ErrNotFound) || b.Len() != 0 {
		t.Fatalf("csl missing = %v %q", err, b.String())
	}
}

type stubResolver struct{ key string }

func (r stubResolver) LogKey(context.Context, string) (string, error) { return r.key, nil }

func TestContentType(t *testing.T) {
	for _, f := range []string{FormatText, FormatRaw, FormatCSL, FormatAsciicast} {
		if ct, ext, ok := ContentType(f); !ok || ct == "" || ext == "" {
			t.Errorf("%s: %q %q %v", f, ct, ext, ok)
		}
	}
	if _, _, ok := ContentType("x"); ok {
		t.Fatal("unknown format accepted")
	}
}
