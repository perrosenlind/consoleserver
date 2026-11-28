package netapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/app/pcapconv"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// LogExporter exports a session log range (implemented by
// brokerclient.Client). The second result is the content type.
type LogExporter interface {
	ExportLog(ctx context.Context, id string, from, to time.Time, format string) (io.ReadCloser, string, error)
}

// FileStore is the part of *files.Manager used for conversions.
type FileStore interface {
	Upload(ctx context.Context, p string, r io.Reader, opts files.UploadOptions) (files.UploadResult, error)
	Open(ctx context.Context, p string) (*os.File, files.Entry, error)
}

// PcapDir is the files-manager category conversion results go to.
const PcapDir = "pcap"

// ConversionSource selects exactly one input.
type ConversionSource struct {
	Text      *string    `json:"text,omitempty"`
	SessionID string     `json:"session_id,omitempty"`
	From      *time.Time `json:"from,omitempty"`
	To        *time.Time `json:"to,omitempty"`
	FilePath  string     `json:"file_path,omitempty"`

	// upload is console text streamed from a multipart request (REST
	// /captures/convert only; never set from JSON).
	upload io.Reader
}

// ConversionRequest is the body of POST /api/v1/pcap/conversions.
type ConversionRequest struct {
	Source    ConversionSource `json:"source"`
	Converter string           `json:"converter,omitempty"` // parser id; empty = auto-detect
	Format    string           `json:"format,omitempty"`    // pcapng (default) | pcap
	LinkType  string           `json:"link_type,omitempty"` // pcap only: en10mb (default) | raw | linux_sll
	Name      string           `json:"name,omitempty"`      // file base name; default generated
}

// ConversionResult describes the stored capture.
//
// SkippedLines counts input that did not become a packet: packets that
// could not be reconstructed (Stats.Skipped) plus over-long lines
// (Stats.LongLines). Warnings explain them per reason.
type ConversionResult struct {
	FilePath     string   `json:"file_path"`
	Packets      int      `json:"packets"`
	SkippedLines int      `json:"skipped_lines"`
	Warnings     []string `json:"warnings"`
	Converter    string   `json:"converter"`
	Format       string   `json:"format"`
	Bytes        int64    `json:"bytes"`
	SHA256       string   `json:"sha256,omitempty"`
	Interfaces   []string `json:"interfaces,omitempty"`
}

// Converter describes one console→pcap parser.
type Converter struct {
	ID     string `json:"id"`
	Vendor string `json:"vendor"`
}

// Converters lists the registered parsers sorted by id.
func (h *Handler) Converters() []Converter {
	ps := h.d.Converters.Parsers()
	out := make([]Converter, 0, len(ps))
	for _, p := range ps {
		out = append(out, Converter{ID: p.ID(), Vendor: p.Vendor()})
	}
	return out
}

func (h *Handler) listConverters(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, ActPcapRead, "converters"); !ok {
		return
	}
	restx.WriteJSON(w, http.StatusOK, contracts.Page[Converter]{Items: h.Converters()})
}

func (h *Handler) createConversion(w http.ResponseWriter, r *http.Request) {
	p, ok := restx.Allow(h.d.Authz, w, r, ActPcapConvert, "")
	if !ok {
		return
	}
	var req ConversionRequest
	if !restx.Decode(w, r, &req, false) {
		return
	}
	res, err := h.Convert(r.Context(), p, req)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusCreated, res)
}

var nameRe = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

// fileName returns the files-root relative output path.
func (h *Handler) fileName(name, ext string, now time.Time) (string, error) {
	if name != "" {
		base := strings.TrimSuffix(strings.TrimSuffix(name, ".pcapng"), ".pcap")
		base = strings.Trim(nameRe.ReplaceAllString(base, "_"), "._-")
		if base == "" || len(base) > 100 {
			return "", restx.InvalidField("name", "must be 1..100 characters of [A-Za-z0-9_.-]")
		}
		return PcapDir + "/" + base + ext, nil
	}
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s/console-%s-%s%s", PcapDir, now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]), ext), nil
}

// errNoPackets aborts the upload of an empty conversion.
var errNoPackets = errors.New("no packets")

// errUploadAborted unblocks the converter when the upload fails first.
var errUploadAborted = errors.New("upload aborted")

// limitReader fails with resource_limit after max bytes.
type limitReader struct {
	r   io.Reader
	n   int64
	max int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n > l.max {
		return 0, l.err()
	}
	if int64(len(p)) > l.max-l.n+1 {
		p = p[:l.max-l.n+1]
	}
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.max {
		return 0, l.err()
	}
	return n, err
}

func (l *limitReader) err() error {
	return &contracts.Error{Code: contracts.ErrResourceLimit, Message: fmt.Sprintf("console input exceeds %d bytes", l.max),
		Details: map[string]any{"limit": l.max}}
}

// openSource returns the console text reader and the base time for
// relative timestamps.
func (h *Handler) openSource(ctx context.Context, s ConversionSource) (io.ReadCloser, time.Time, error) {
	n := 0
	if s.Text != nil {
		n++
	}
	if s.SessionID != "" {
		n++
	}
	if s.FilePath != "" {
		n++
	}
	if s.upload != nil {
		n++
	}
	if n != 1 {
		return nil, time.Time{}, restx.InvalidField("source", "give exactly one of text, session_id or file_path")
	}
	if (s.From != nil || s.To != nil) && s.SessionID == "" {
		return nil, time.Time{}, restx.InvalidField("source.from", "from/to apply to session_id sources only")
	}
	switch {
	case s.upload != nil:
		return io.NopCloser(s.upload), h.now(), nil
	case s.Text != nil:
		return io.NopCloser(strings.NewReader(*s.Text)), h.now(), nil
	case s.SessionID != "":
		if h.d.Logs == nil {
			return nil, time.Time{}, unavailable("broker", "session log export not configured")
		}
		var from, to time.Time
		if s.From != nil {
			from = *s.From
		}
		if s.To != nil {
			to = *s.To
		}
		if !from.IsZero() && !to.IsZero() && to.Before(from) {
			return nil, time.Time{}, restx.InvalidField("source.to", "must not be before from")
		}
		rc, _, err := h.d.Logs.ExportLog(ctx, s.SessionID, from, to, "text")
		if err != nil {
			return nil, time.Time{}, err
		}
		base := from
		if base.IsZero() {
			base = h.now()
		}
		return rc, base, nil
	default:
		if h.d.Files == nil {
			return nil, time.Time{}, unavailable("files", "file manager not configured")
		}
		f, e, err := h.d.Files.Open(ctx, s.FilePath)
		if err != nil {
			return nil, time.Time{}, err
		}
		if e.Dir {
			f.Close()
			return nil, time.Time{}, restx.InvalidField("source.file_path", "is a directory")
		}
		return f, e.ModTime, nil
	}
}

// Convert runs one console→pcap conversion and stores the result under
// "pcap/" in the file manager. It is shared by REST and MCP.
func (h *Handler) Convert(ctx context.Context, p contracts.Principal, req ConversionRequest) (ConversionResult, error) {
	res, _, err := h.convert(ctx, p, req)
	return res, err
}

// convert is Convert that also returns the converter statistics.
func (h *Handler) convert(ctx context.Context, p contracts.Principal, req ConversionRequest) (ConversionResult, pcapconv.Stats, error) {
	var st pcapconv.Stats
	res, err := h.convertInto(ctx, p, req, &st)
	return res, st, err
}

func (h *Handler) convertInto(ctx context.Context, p contracts.Principal, req ConversionRequest, stats *pcapconv.Stats) (ConversionResult, error) {
	format := req.Format
	if format == "" {
		format = "pcapng"
	}
	var cfg pcapconv.Config
	ext := ".pcapng"
	switch format {
	case "pcapng":
		cfg.Format = pcapconv.FormatPCAPNG
	case "pcap":
		cfg.Format, ext = pcapconv.FormatPCAP, ".pcap"
		if req.LinkType != "" {
			lt, err := pcapconv.ParseLinkType(req.LinkType)
			if err != nil {
				return ConversionResult{}, restx.InvalidField("link_type", "must be en10mb, raw or linux_sll")
			}
			cfg.LinkType = lt
		}
	default:
		return ConversionResult{}, restx.InvalidField("format", `must be "pcap" or "pcapng"`)
	}
	if req.LinkType != "" && format != "pcap" {
		return ConversionResult{}, restx.InvalidField("link_type", "applies to format pcap only")
	}
	cfg.Registry = h.d.Converters
	if req.Converter != "" {
		if _, ok := h.d.Converters.Get(req.Converter); !ok {
			return ConversionResult{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "unknown converter " + req.Converter,
				Details: map[string]any{"field": "converter"}}
		}
		cfg.ParserID = req.Converter
	}
	if h.d.Files == nil {
		return ConversionResult{}, unavailable("files", "file manager not configured")
	}
	dst, err := h.fileName(req.Name, ext, h.now())
	if err != nil {
		return ConversionResult{}, err
	}
	select {
	case h.convSem <- struct{}{}:
		defer func() { <-h.convSem }()
	default:
		return ConversionResult{}, &contracts.Error{Code: contracts.ErrResourceLimit, Message: "too many concurrent conversions",
			Details: map[string]any{"limit": cap(h.convSem), "current": len(h.convSem)}}
	}
	ctx, cancel := context.WithTimeout(ctx, h.d.ConvertTimeout)
	defer cancel()
	src, base, err := h.openSource(ctx, req.Source)
	if err != nil {
		return ConversionResult{}, err
	}
	defer src.Close()
	cfg.Options.BaseTime = base

	type outcome struct {
		st  pcapconv.Stats
		p   pcapconv.Parser
		err error
	}
	pr, pw := io.Pipe()
	done := make(chan outcome, 1)
	go func() {
		st, parser, err := pcapconv.Convert(&limitReader{r: src, max: h.d.MaxConvertInput}, pw, cfg)
		if err == nil && st.Packets == 0 {
			err = errNoPackets
		}
		pw.CloseWithError(err) // nil → EOF
		done <- outcome{st, parser, err}
	}()
	up, uerr := h.d.Files.Upload(ctx, dst, pr, files.UploadOptions{})
	if uerr != nil {
		cancel() // stop reading the source; the result is discarded anyway
		pr.CloseWithError(errUploadAborted)
	} else {
		pr.Close()
	}
	out := <-done
	if out.err != nil && (uerr == nil || (causedByInput(out.err) && !errors.Is(out.err, context.Canceled))) {
		return ConversionResult{}, conversionError(out.err, out.st)
	}
	if uerr != nil {
		return ConversionResult{}, uerr
	}
	*stats = out.st
	h.log.Info("console converted to pcap", "file", up.Path, "packets", out.st.Packets, "skipped", out.st.Skipped,
		"converter", out.p.ID(), "principal", p.Name, "source", p.Source)
	return ConversionResult{
		FilePath: up.Path, Packets: out.st.Packets, SkippedLines: out.st.Skipped + out.st.LongLines,
		Warnings: warnings(out.st, format), Converter: out.p.ID(), Format: format, Bytes: up.Size, SHA256: up.SHA256,
		Interfaces: out.st.Interfaces,
	}, nil
}

// causedByInput reports whether a converter error stems from the input
// (and so explains a failed upload better than the upload's own error).
func causedByInput(err error) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) || errors.Is(err, pcapconv.ErrNoParser) || errors.Is(err, errNoPackets) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// conversionError maps a conversion failure to a contracts error.
func conversionError(err error, st pcapconv.Stats) error {
	var ce *contracts.Error
	switch {
	case errors.As(err, &ce):
		return ce
	case errors.Is(err, pcapconv.ErrNoParser):
		return &contracts.Error{Code: contracts.ErrInvalid, Message: "no converter recognizes the input; pass converter explicitly",
			Details: map[string]any{"field": "converter"}}
	case errors.Is(err, errNoPackets):
		return &contracts.Error{Code: contracts.ErrInvalid, Message: "no packets could be reconstructed from the input",
			Details: map[string]any{"lines": st.Lines, "skipped": st.Skipped, "skip_reasons": st.SkipReasons}}
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return restx.AsError(err)
	default:
		return contracts.Errf(contracts.ErrInvalid, "conversion failed: "+err.Error())
	}
}

// warnings renders the non-fatal findings of a conversion.
func warnings(st pcapconv.Stats, format string) []string {
	out := []string{}
	reasons := make([]string, 0, len(st.SkipReasons))
	for r := range st.SkipReasons {
		reasons = append(reasons, string(r))
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		out = append(out, fmt.Sprintf("%d packet(s) skipped: %s", st.SkipReasons[pcapconv.SkipReason(r)], r))
	}
	if st.LongLines > 0 {
		out = append(out, fmt.Sprintf("%d over-long line(s) ignored", st.LongLines))
	}
	if st.Truncated > 0 {
		out = append(out, fmt.Sprintf("%d truncated packet(s) written", st.Truncated))
	}
	if st.Synthesized > 0 && format == "pcap" {
		out = append(out, fmt.Sprintf("%d packet(s) had their link-layer header synthesized or converted", st.Synthesized))
	}
	return out
}
