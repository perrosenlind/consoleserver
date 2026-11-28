package netapi

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/app/pcapconv"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestConverters(t *testing.T) {
	e := newEnv(t, nil)
	w := e.do("GET", "/api/v1/pcap/converters", "")
	var p contracts.Page[Converter]
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != 200 {
		t.Fatal(w.Code, err)
	}
	ids := map[string]bool{}
	for _, c := range p.Items {
		ids[c.ID] = c.Vendor != ""
	}
	if !ids["fortigate.sniffer"] || !ids["cisco.iosxe.epc"] || !ids["tcpdump.hex"] {
		t.Fatalf("%+v", p.Items)
	}
}

func readPcap(t *testing.T, fm *files.Manager, p string) (int, bool) {
	t.Helper()
	f, _, err := fm.Open(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rd, err := pcapconv.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		if _, err := rd.Next(); err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			break
		}
		n++
	}
	return n, rd.IsPCAPNG()
}

func TestConversionText(t *testing.T) {
	e := newEnv(t, nil)
	sample := readTestdata(t, "fortigate_v6_any.txt")
	body, _ := json.Marshal(map[string]any{"source": map[string]any{"text": sample}})
	w := e.do("POST", "/api/v1/pcap/conversions", string(body))
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var res ConversionResult
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res.Packets != 2 || res.Converter != "fortigate.sniffer" || res.Format != "pcapng" || res.Warnings == nil ||
		!strings.HasPrefix(res.FilePath, "pcap/console-20261128T100000Z-") || !strings.HasSuffix(res.FilePath, ".pcapng") || res.SHA256 == "" {
		t.Fatalf("%+v", res)
	}
	if n, ng := readPcap(t, e.files, res.FilePath); n != 2 || !ng {
		t.Fatalf("file has %d packets ng=%v", n, ng)
	}
	// Classic pcap with explicit converter, name and link type.
	body, _ = json.Marshal(map[string]any{"source": map[string]any{"text": sample}, "converter": "fortigate.sniffer",
		"format": "pcap", "link_type": "en10mb", "name": "lab capture.pcap"})
	w = e.do("POST", "/api/v1/pcap/conversions", string(body))
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 201 || res.FilePath != "pcap/lab_capture.pcap" || res.Format != "pcap" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if n, ng := readPcap(t, e.files, res.FilePath); n != 2 || ng {
		t.Fatalf("pcap has %d packets ng=%v", n, ng)
	}
	// Same name again: never overwritten.
	w = e.do("POST", "/api/v1/pcap/conversions", string(body))
	if ce := decodeErr(t, w); ce.Code != contracts.ErrConflict {
		t.Fatalf("%+v", ce)
	}
}

func TestConversionSessionAndFile(t *testing.T) {
	e := newEnv(t, nil)
	e.logs.text = "noise before\n" + readTestdata(t, "fortigate_v6_any.txt")
	from := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	body := `{"source":{"session_id":"s1","from":"2026-11-28T09:00:00Z","to":"2026-11-28T09:30:00Z"}}`
	w := e.do("POST", "/api/v1/pcap/conversions", body)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if e.logs.id != "s1" || e.logs.format != "text" || !e.logs.from.Equal(from) || e.logs.to.IsZero() {
		t.Fatalf("%+v", e.logs)
	}
	// File source from the files manager.
	sample := readTestdata(t, "tcpdump_XX_tttt.txt")
	if _, err := e.files.Upload(context.Background(), "exports/dump.txt", strings.NewReader(sample), files.UploadOptions{}); err != nil {
		t.Fatal(err)
	}
	w = e.do("POST", "/api/v1/pcap/conversions", `{"source":{"file_path":"exports/dump.txt"},"format":"pcap"}`)
	var res ConversionResult
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 201 || res.Converter != "tcpdump.hex" || res.Packets == 0 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// Errors.
	e.logs.err = contracts.Errf(contracts.ErrNotFound, "no session")
	if w := e.do("POST", "/api/v1/pcap/conversions", `{"source":{"session_id":"nope"}}`); w.Code != 404 {
		t.Fatalf("session err %d", w.Code)
	}
	if w := e.do("POST", "/api/v1/pcap/conversions", `{"source":{"file_path":"exports"}}`); w.Code != 400 {
		t.Fatalf("dir %d", w.Code)
	}
	if w := e.do("POST", "/api/v1/pcap/conversions", `{"source":{"file_path":"exports/missing.txt"}}`); w.Code != 404 {
		t.Fatalf("missing %d", w.Code)
	}
}

func TestConversionErrors(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.MaxConvertInput = 4096 })
	sample := readTestdata(t, "fortigate_v6_any.txt")
	txt := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	cases := []struct {
		body string
		code contracts.ErrorCode
	}{
		{`{"source":{}}`, contracts.ErrInvalid},
		{`{"source":{"text":"a","session_id":"s"}}`, contracts.ErrInvalid},
		{`{"source":{"text":"a","from":"2026-01-01T00:00:00Z"}}`, contracts.ErrInvalid},
		{`{"source":{"session_id":"s","from":"2026-01-02T00:00:00Z","to":"2026-01-01T00:00:00Z"}}`, contracts.ErrInvalid},
		{`{"source":{"text":"a"},"format":"pcap-ns"}`, contracts.ErrInvalid},
		{`{"source":{"text":"a"},"format":"pcap","link_type":"tokenring"}`, contracts.ErrInvalid},
		{`{"source":{"text":"a"},"link_type":"raw"}`, contracts.ErrInvalid},
		{`{"source":{"text":"a"},"converter":"nope"}`, contracts.ErrInvalid},
		{`{"source":{"text":"a"},"name":"..."}`, contracts.ErrInvalid},
		{`{"source":{"text":"hello world\nnothing to see\n"}}`, contracts.ErrInvalid},
		{`{"source":{"text":"hello"},"converter":"fortigate.sniffer"}`, contracts.ErrInvalid},
		{`{"source":{"text":` + txt(strings.Repeat(sample, 10)) + `}}`, contracts.ErrResourceLimit},
		{`{"source":{"text":"a"},"bogus":1}`, contracts.ErrInvalid},
	}
	for _, c := range cases {
		w := e.do("POST", "/api/v1/pcap/conversions", c.body)
		if ce := decodeErr(t, w); ce.Code != c.code {
			t.Errorf("%.80s: %d %+v", c.body, w.Code, ce)
		}
	}
	// Nothing partial was left in pcap/.
	pg, err := e.files.List(context.Background(), "pcap", "", 100)
	if err != nil || len(pg.Items) != 0 {
		t.Fatalf("leftovers %+v %v", pg.Items, err)
	}
}

func TestConversionUnavailableAndLimits(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Files = nil; d.Logs = nil })
	if ce := decodeErr(t, e.do("POST", "/api/v1/pcap/conversions", `{"source":{"text":"a"}}`)); ce.Details["component"] != "files" {
		t.Fatalf("%+v", ce)
	}
	e = newEnv(t, func(d *Deps) { d.Logs = nil })
	if ce := decodeErr(t, e.do("POST", "/api/v1/pcap/conversions", `{"source":{"session_id":"s"}}`)); ce.Details["component"] != "broker" {
		t.Fatalf("%+v", ce)
	}
	// Concurrency bound.
	e = newEnv(t, func(d *Deps) { d.MaxConversions = 1 })
	e.h.convSem <- struct{}{}
	if ce := decodeErr(t, e.do("POST", "/api/v1/pcap/conversions", `{"source":{"text":"a"}}`)); ce.Code != contracts.ErrResourceLimit {
		t.Fatalf("%+v", ce)
	}
	<-e.h.convSem
	// File source without a files manager.
	e.h.d.Files = nil
	if _, _, err := e.h.openSource(context.Background(), ConversionSource{FilePath: "pcap/x"}); err == nil {
		t.Fatal("no files manager accepted")
	}
}

func TestWarningsAndErrors(t *testing.T) {
	st := pcapconv.Stats{LongLines: 1, Truncated: 2, Synthesized: 3,
		SkipReasons: map[pcapconv.SkipReason]int{pcapconv.SkipOffsetGap: 1, pcapconv.SkipEmpty: 2}}
	ws := warnings(st, "pcap")
	if len(ws) != 5 || !strings.Contains(ws[0], "empty") || !strings.Contains(ws[1], "offset_gap") {
		t.Fatalf("%v", ws)
	}
	if len(warnings(st, "pcapng")) != 4 {
		t.Fatal("synthesized warning for pcapng")
	}
	if e := conversionError(context.DeadlineExceeded, st).(*contracts.Error); e.Code != contracts.ErrUnavailable {
		t.Fatalf("%+v", e)
	}
	if e := conversionError(io.ErrUnexpectedEOF, st).(*contracts.Error); e.Code != contracts.ErrInvalid {
		t.Fatalf("%+v", e)
	}
	if !causedByInput(errNoPackets) || causedByInput(io.ErrClosedPipe) {
		t.Fatal("causedByInput")
	}
	lr := &limitReader{r: strings.NewReader("abcdef"), max: 3}
	b, err := io.ReadAll(lr)
	if err == nil || len(b) > 3 {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := lr.Read(make([]byte, 1)); err == nil {
		t.Fatal("read after limit")
	}
}
