// Package diag builds support/diagnostics ZIP bundles (§72).
//
// A bundle holds only what the request selects, for a bounded time range:
//   - console logs of chosen adapters or sessions
//   - events and bookmarks
//   - PCAP files picked by id
//   - component logs picked by name
//
// Data comes through provider interfaces. There is no broad system dump:
// the package collects no host information (no hostname, interfaces,
// processes, dmesg or package lists) beyond what a provider returns for an
// explicit selector.
//
// Every text byte (log lines, every string and key of serialized events and
// bookmarks, provider error messages) goes through a Redactor before it is
// written. PCAPs are binary and cannot be text-redacted. They are added only when picked by id,
// and the manifest marks them "redacted": false.
//
// The bundle is streamed to the writer, never held whole in memory. A byte
// budget keeps the final ZIP, manifest included, at or under
// Request.MaxBytes. When the budget runs out, the current entry is cut off,
// remaining entries are skipped, and the manifest records both.
package diag

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// FormatVersion of the bundle manifest.
const FormatVersion = 1

// ConsoleLogSelector picks console logs by adapter and/or session.
type ConsoleLogSelector struct {
	AdapterID string `json:"adapter_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
}

// ConsoleLogProvider returns console output as text (one record per line)
// for a selector within [from, to).
type ConsoleLogProvider interface {
	OpenConsoleLog(ctx context.Context, sel ConsoleLogSelector, from, to time.Time) (io.ReadCloser, error)
}

// EventProvider streams events within [from, to) to fn, oldest first.
type EventProvider interface {
	Events(ctx context.Context, from, to time.Time, fn func(contracts.Event) error) error
}

// BookmarkProvider streams bookmarks within [from, to) to fn.
type BookmarkProvider interface {
	Bookmarks(ctx context.Context, from, to time.Time, fn func(contracts.Bookmark) error) error
}

// PCAPProvider opens a stored capture by id.
type PCAPProvider interface {
	OpenPCAP(ctx context.Context, id string) (io.ReadCloser, error)
}

// LogProvider serves component logs (csd-app, csd-broker, ...) by name.
// Only names returned by AvailableLogs may be requested.
type LogProvider interface {
	AvailableLogs() []string
	OpenLog(ctx context.Context, name string, from, to time.Time) (io.ReadCloser, error)
}

// Providers groups the data sources. Any may be nil if that content is unavailable.
type Providers struct {
	Console   ConsoleLogProvider
	Events    EventProvider
	Bookmarks BookmarkProvider
	PCAP      PCAPProvider
	Logs      LogProvider
}

// Request selects bundle content.
type Request struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`

	ConsoleLogs []ConsoleLogSelector `json:"console_logs,omitempty"`
	Events      bool                 `json:"events,omitempty"`
	// EventCategories filters events (empty = all categories).
	EventCategories []string `json:"event_categories,omitempty"`
	Bookmarks       bool     `json:"bookmarks,omitempty"`
	PCAPs           []string `json:"pcaps,omitempty"`
	Logs            []string `json:"logs,omitempty"`

	// MaxBytes bounds the ZIP size (0 = Config.DefaultMaxBytes).
	MaxBytes int64 `json:"max_bytes,omitempty"`
}

// Config configures a Builder.
type Config struct {
	Providers       Providers
	Redactor        Redactor // required
	ProductVersion  string
	Now             func() time.Time
	MaxRange        time.Duration // default 31 days
	DefaultMaxBytes int64         // default 64 MiB
	MaxBytesCap     int64         // hard upper bound on MaxBytes (default 512 MiB)
	MaxLineBytes    int           // longer lines are split (default 64 KiB)
	MaxSelectors    int           // per selector list (default 64)
}

// MinMaxBytes is the smallest accepted size limit.
const MinMaxBytes = 128 << 10

// Builder creates bundles.
type Builder struct {
	cfg Config
}

// New validates cfg and returns a Builder.
func New(cfg Config) (*Builder, error) {
	if cfg.Redactor == nil {
		return nil, errors.New("diag: a Redactor is required")
	}
	if cfg.Now == nil {
		cfg.Now = contracts.Now
	}
	if cfg.MaxRange <= 0 {
		cfg.MaxRange = 31 * 24 * time.Hour
	}
	if cfg.DefaultMaxBytes <= 0 {
		cfg.DefaultMaxBytes = 64 << 20
	}
	if cfg.MaxBytesCap <= 0 {
		cfg.MaxBytesCap = 512 << 20
	}
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = 64 << 10
	}
	if cfg.MaxSelectors <= 0 {
		cfg.MaxSelectors = 64
	}
	return &Builder{cfg: cfg}, nil
}

// Manifest is manifest.json in the bundle.
type Manifest struct {
	FormatVersion   int         `json:"format_version"`
	ProductVersion  string      `json:"product_version"`
	CreatedAt       time.Time   `json:"created_at"`
	From            time.Time   `json:"from"`
	To              time.Time   `json:"to"`
	Request         Request     `json:"request"`
	MaxBytes        int64       `json:"max_bytes"`
	Truncated       bool        `json:"truncated"`
	TotalRedactions int         `json:"total_redactions"`
	Entries         []EntryInfo `json:"entries"`
	Notes           []string    `json:"notes"`
}

// EntryInfo describes one bundle entry.
type EntryInfo struct {
	Path       string `json:"path"`
	Kind       string `json:"kind"` // console_log, events, bookmarks, pcap, log
	Source     string `json:"source,omitempty"`
	Bytes      int64  `json:"bytes"` // uncompressed bytes written
	Lines      int    `json:"lines,omitempty"`
	Redactions int    `json:"redactions"`
	Redacted   bool   `json:"redacted"`            // false only for binary content (pcap)
	Truncated  bool   `json:"truncated,omitempty"` // cut off by the size limit
	Skipped    bool   `json:"skipped,omitempty"`   // not included (size limit, or provider error if Error set)
	Error      string `json:"error,omitempty"`     // provider error (redacted); content may be incomplete
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func invalid(format string, a ...any) error {
	return &contracts.Error{Code: contracts.ErrInvalid, Message: fmt.Sprintf(format, a...)}
}

func (b *Builder) validate(req *Request) error {
	c := b.cfg
	if req.From.IsZero() || req.To.IsZero() || !req.From.Before(req.To) {
		return invalid("time range: from must be before to")
	}
	if req.To.Sub(req.From) > c.MaxRange {
		return invalid("time range exceeds %s", c.MaxRange)
	}
	if req.MaxBytes == 0 {
		req.MaxBytes = c.DefaultMaxBytes
	}
	if req.MaxBytes < MinMaxBytes || req.MaxBytes > c.MaxBytesCap {
		return invalid("max_bytes must be between %d and %d", MinMaxBytes, c.MaxBytesCap)
	}
	if len(req.ConsoleLogs) == 0 && !req.Events && !req.Bookmarks && len(req.PCAPs) == 0 && len(req.Logs) == 0 {
		return invalid("select at least one kind of content")
	}
	for _, n := range []int{len(req.ConsoleLogs), len(req.PCAPs), len(req.Logs), len(req.EventCategories)} {
		if n > c.MaxSelectors {
			return contracts.Errf(contracts.ErrResourceLimit, "too many selectors")
		}
	}
	p := c.Providers
	unavailable := func(what string) error {
		return contracts.Errf(contracts.ErrUnavailable, what+" are not available")
	}
	if len(req.ConsoleLogs) > 0 && p.Console == nil {
		return unavailable("console logs")
	}
	if req.Events && p.Events == nil {
		return unavailable("events")
	}
	if req.Bookmarks && p.Bookmarks == nil {
		return unavailable("bookmarks")
	}
	if len(req.PCAPs) > 0 && p.PCAP == nil {
		return unavailable("packet captures")
	}
	if len(req.Logs) > 0 && p.Logs == nil {
		return unavailable("component logs")
	}
	for _, s := range req.ConsoleLogs {
		if s.AdapterID == "" && s.SessionID == "" {
			return invalid("console log selector needs adapter_id or session_id")
		}
		for _, id := range []string{s.AdapterID, s.SessionID} {
			if id != "" && !idRe.MatchString(id) {
				return invalid("invalid console log selector id")
			}
		}
	}
	for _, id := range req.PCAPs {
		if !idRe.MatchString(id) {
			return invalid("invalid pcap id")
		}
	}
	for _, c := range req.EventCategories {
		if !idRe.MatchString(c) {
			return invalid("invalid event category")
		}
	}
	if manifestReserve(*req) > req.MaxBytes/2 {
		return invalid("max_bytes %d is too small for %d selected items (need at least %d)",
			req.MaxBytes, entryCount(*req), 2*manifestReserve(*req))
	}
	if len(req.Logs) > 0 {
		avail := map[string]bool{}
		for _, n := range p.Logs.AvailableLogs() {
			avail[n] = true
		}
		for _, n := range req.Logs {
			if !avail[n] || !idRe.MatchString(n) {
				return invalid("log %q is not available", n)
			}
		}
	}
	return nil
}

// Build streams a bundle for req to w and returns its manifest. Validation
// errors are returned before anything is written. A provider error on one
// entry is recorded in the manifest and the build continues. Context
// cancellation and write errors abort the build.
func (b *Builder) Build(ctx context.Context, w io.Writer, req Request) (Manifest, error) {
	if err := b.validate(&req); err != nil {
		return Manifest{}, err
	}
	m := Manifest{
		FormatVersion: FormatVersion, ProductVersion: b.cfg.ProductVersion, CreatedAt: b.cfg.Now().UTC(),
		From: req.From.UTC(), To: req.To.UTC(), Request: req, MaxBytes: req.MaxBytes, Entries: []EntryInfo{},
		Notes: []string{
			"Content is limited to the selected items and time range; no host system information is collected.",
			"All text was passed through redaction rules before export; packet captures are binary and not redacted.",
		},
	}
	hw := &hardLimitWriter{w: w, max: req.MaxBytes}
	bw := &bundleWriter{
		b: b, ctx: ctx, zw: zip.NewWriter(hw), hw: hw, m: &m,
		budget: req.MaxBytes - manifestReserve(req),
	}
	if err := bw.run(req); err != nil {
		return Manifest{}, err
	}
	for _, e := range m.Entries {
		m.TotalRedactions += e.Redactions
		if e.Truncated || e.Skipped && e.Error == "" {
			m.Truncated = true
		}
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	fw, err := bw.zw.CreateHeader(&zip.FileHeader{Name: "manifest.json", Method: zip.Deflate, Modified: m.CreatedAt})
	if err != nil {
		return Manifest{}, err
	}
	if _, err := fw.Write(mb); err != nil {
		return Manifest{}, err
	}
	if err := bw.zw.Close(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Per-entry manifest size bound: path and source (selector ids are at most
// 128 bytes), an error of at most maxErrorBytes, the numeric fields, JSON
// indentation and the entry's echo in Request.
const (
	reserveBase     = 32 << 10
	reservePerEntry = 2 << 10
	maxErrorBytes   = 512
)

// entryCount bounds the number of manifest entries and selector echoes req produces.
func entryCount(req Request) int {
	n := len(req.ConsoleLogs) + len(req.PCAPs) + len(req.Logs) + len(req.EventCategories)
	if req.Events {
		n++
	}
	if req.Bookmarks {
		n++
	}
	return n
}

// manifestReserve is the part of MaxBytes held back for the manifest and the
// ZIP central directory. It bounds their uncompressed size, so the manifest
// always fits.
func manifestReserve(req Request) int64 {
	return reserveBase + reservePerEntry*int64(entryCount(req))
}

// errHardLimit means the output would exceed MaxBytes. The budget accounting
// should prevent it; this is the backstop.
var errHardLimit = contracts.Errf(contracts.ErrResourceLimit, "diagnostics bundle exceeded its size limit")

type hardLimitWriter struct {
	w   io.Writer
	n   int64
	max int64
}

func (h *hardLimitWriter) Write(p []byte) (int, error) {
	if h.n+int64(len(p)) > h.max {
		return 0, errHardLimit
	}
	n, err := h.w.Write(p)
	h.n += int64(n)
	return n, err
}

// errBudget stops an entry when the content budget is used up.
var errBudget = errors.New("size budget exhausted")

type bundleWriter struct {
	b      *Builder
	ctx    context.Context
	zw     *zip.Writer
	hw     *hardLimitWriter
	m      *Manifest
	budget int64 // remaining charge for entry content and headers
	full   bool
}

// entryOverhead is charged per entry: local header, data descriptor and
// central directory record, all of which include the name.
func entryOverhead(name string) int64 { return 160 + 2*int64(len(name)) }

// charge accounts for n uncompressed bytes. Deflate can expand
// incompressible data slightly (5 bytes per 16 KiB stored block), so charge 1%.
func (bw *bundleWriter) charge(n int) bool {
	c := int64(n) + int64(n)/100 + 8
	if c > bw.budget {
		bw.full = true
		return false
	}
	bw.budget -= c
	return true
}

func (bw *bundleWriter) run(req Request) error {
	p := bw.b.cfg.Providers
	for _, sel := range req.ConsoleLogs {
		name := "console/" + nonEmpty(sel.AdapterID, "any") + "/" + nonEmpty(sel.SessionID, "all") + ".log"
		src := "adapter=" + sel.AdapterID + " session=" + sel.SessionID
		if err := bw.textEntry(name, "console_log", src, func() (io.ReadCloser, error) {
			return p.Console.OpenConsoleLog(bw.ctx, sel, req.From, req.To)
		}); err != nil {
			return err
		}
	}
	if req.Events {
		cats := map[string]bool{}
		for _, c := range req.EventCategories {
			cats[c] = true
		}
		if err := bw.jsonlEntry("events.jsonl", "events", func(emit func(any) error) error {
			return p.Events.Events(bw.ctx, req.From, req.To, func(ev contracts.Event) error {
				if len(cats) > 0 && !cats[ev.Category] {
					return nil
				}
				return emit(ev)
			})
		}); err != nil {
			return err
		}
	}
	if req.Bookmarks {
		if err := bw.jsonlEntry("bookmarks.jsonl", "bookmarks", func(emit func(any) error) error {
			return p.Bookmarks.Bookmarks(bw.ctx, req.From, req.To, func(bm contracts.Bookmark) error { return emit(bm) })
		}); err != nil {
			return err
		}
	}
	for _, id := range req.PCAPs {
		if err := bw.binaryEntry("pcap/"+id+".pcap", "pcap", id, func() (io.ReadCloser, error) {
			return p.PCAP.OpenPCAP(bw.ctx, id)
		}); err != nil {
			return err
		}
	}
	for _, n := range req.Logs {
		if err := bw.textEntry("logs/"+n+".log", "log", n, func() (io.ReadCloser, error) {
			return p.Logs.OpenLog(bw.ctx, n, req.From, req.To)
		}); err != nil {
			return err
		}
	}
	return nil
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// begin opens a zip entry, or records it as skipped once the budget is gone.
func (bw *bundleWriter) begin(info *EntryInfo) (io.Writer, bool, error) {
	if bw.full || entryOverhead(info.Path) > bw.budget {
		bw.full = true
		info.Skipped = true
		return nil, false, nil
	}
	bw.budget -= entryOverhead(info.Path)
	fw, err := bw.zw.CreateHeader(&zip.FileHeader{Name: info.Path, Method: zip.Deflate, Modified: bw.m.CreatedAt})
	if err != nil {
		return nil, false, err
	}
	return fw, true, nil
}

// providerError records a provider failure; its message is redacted too.
func (bw *bundleWriter) providerError(info *EntryInfo, err error) {
	msg, n := bw.b.cfg.Redactor.Redact([]byte(err.Error()))
	if len(msg) > maxErrorBytes {
		msg = append(msg[:maxErrorBytes:maxErrorBytes], "..."...)
	}
	info.Error = strings.ToValidUTF8(string(msg), "?")
	info.Redactions += n
}

func (bw *bundleWriter) textEntry(name, kind, src string, open func() (io.ReadCloser, error)) error {
	info := EntryInfo{Path: name, Kind: kind, Source: src, Redacted: true}
	defer func() { bw.m.Entries = append(bw.m.Entries, info) }()
	if bw.full {
		info.Skipped = true
		return nil
	}
	rc, err := open()
	if err != nil {
		if cerr := bw.ctx.Err(); cerr != nil {
			return cerr
		}
		bw.providerError(&info, err)
		info.Skipped = true
		return nil
	}
	defer rc.Close()
	fw, ok, err := bw.begin(&info)
	if err != nil || !ok {
		return err
	}
	br := bufio.NewReaderSize(rc, bw.b.cfg.MaxLineBytes)
	for {
		if err := bw.ctx.Err(); err != nil {
			return err
		}
		// ReadSlice returns at most MaxLineBytes; longer lines are split
		// (a secret spanning the split point may escape redaction).
		line, rerr := br.ReadSlice('\n')
		if len(line) > 0 {
			out, n := bw.b.cfg.Redactor.Redact(line)
			if !bw.charge(len(out)) {
				info.Truncated = true
				return nil
			}
			if _, err := fw.Write(out); err != nil {
				return err
			}
			info.Redactions += n
			info.Bytes += int64(len(out))
			info.Lines++
		}
		switch {
		case rerr == nil, errors.Is(rerr, bufio.ErrBufferFull):
			continue
		case errors.Is(rerr, io.EOF):
			return nil
		default:
			bw.providerError(&info, rerr)
			return nil
		}
	}
}

// jsonlEntry writes one JSON object per line. Each value is serialized,
// then every string in it (object keys included) is passed through the
// redactor separately, so masking can never break the JSON structure.
func (bw *bundleWriter) jsonlEntry(name, kind string, produce func(emit func(any) error) error) error {
	info := EntryInfo{Path: name, Kind: kind, Redacted: true}
	defer func() { bw.m.Entries = append(bw.m.Entries, info) }()
	fw, ok, err := bw.begin(&info)
	if err != nil || !ok {
		return err
	}
	err = produce(func(v any) error {
		if err := bw.ctx.Err(); err != nil {
			return err
		}
		out, n, err := redactJSON(bw.b.cfg.Redactor, v)
		if err != nil {
			return err
		}
		out = append(out, '\n')
		if !bw.charge(len(out)) {
			info.Truncated = true
			return errBudget
		}
		if _, err := fw.Write(out); err != nil {
			return err
		}
		info.Redactions += n
		info.Bytes += int64(len(out))
		info.Lines++
		return nil
	})
	switch {
	case err == nil, errors.Is(err, errBudget):
		return nil
	case bw.ctx.Err() != nil:
		return bw.ctx.Err()
	case errors.Is(err, errHardLimit):
		return err
	default:
		bw.providerError(&info, err)
		return nil
	}
}

// redactJSON serializes v with every string value and key redacted.
func redactJSON(r Redactor, v any) ([]byte, int, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, 0, err
	}
	var tree any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep 64-bit integers exact
	if err := dec.Decode(&tree); err != nil {
		return nil, 0, err
	}
	n := 0
	str := func(s string) string {
		out, c := r.Redact([]byte(s))
		n += c
		return string(out)
	}
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case string:
			return str(t)
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
			return t
		case map[string]any:
			out := make(map[string]any, len(t))
			for k, val := range t {
				out[str(k)] = walk(val)
			}
			return out
		default:
			return x
		}
	}
	out, err := json.Marshal(walk(tree))
	return out, n, err
}

func (bw *bundleWriter) binaryEntry(name, kind, src string, open func() (io.ReadCloser, error)) error {
	info := EntryInfo{Path: name, Kind: kind, Source: src, Redacted: false}
	defer func() { bw.m.Entries = append(bw.m.Entries, info) }()
	if bw.full {
		info.Skipped = true
		return nil
	}
	rc, err := open()
	if err != nil {
		if cerr := bw.ctx.Err(); cerr != nil {
			return cerr
		}
		bw.providerError(&info, err)
		info.Skipped = true
		return nil
	}
	defer rc.Close()
	fw, ok, err := bw.begin(&info)
	if err != nil || !ok {
		return err
	}
	buf := make([]byte, 32<<10)
	for {
		if err := bw.ctx.Err(); err != nil {
			return err
		}
		n, rerr := rc.Read(buf)
		if n > 0 {
			if !bw.charge(n) {
				// Whole-chunk granularity: write what still fits, then stop.
				fit := int(bw.budget*100/101) - 8
				if fit > 0 && fit < n {
					bw.budget -= int64(fit) + int64(fit)/100 + 8
					if _, err := fw.Write(buf[:fit]); err != nil {
						return err
					}
					info.Bytes += int64(fit)
				}
				info.Truncated = true
				return nil
			}
			if _, err := fw.Write(buf[:n]); err != nil {
				return err
			}
			info.Bytes += int64(n)
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			bw.providerError(&info, rerr)
			return nil
		}
	}
}
