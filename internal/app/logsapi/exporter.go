package logsapi

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/replay"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Exporter implements api.LogExporter over replay.Store: every format
// (text, raw, csl, asciicast) is streamed from the stored .csl files. When
// the store cannot serve a session (not_found or unavailable) a text, raw
// or csl export falls back to the broker (Fallback), so data the broker has
// not flushed to disk yet is still reachable.
//
// Text exports strip ANSI escapes (replay's default, doc 12 §4.5) and
// contain RX only; the broker's text export may differ.
type Exporter struct {
	Store    *replay.Store
	Fallback api.LogExporter // optional
}

var _ api.LogExporter = (*Exporter)(nil)

// ExportLog implements api.LogExporter. Errors that occur before the first
// byte (bad format, unknown session) are returned, never a broken body.
// The caller must Close the body; Close stops the export.
func (e *Exporter) ExportLog(ctx context.Context, id string, from, to time.Time, format string) (io.ReadCloser, string, error) {
	ctype, _, ok := replay.ContentType(format)
	if !ok {
		return nil, "", contracts.Errf(contracts.ErrInvalid, "format must be text|raw|csl|asciicast")
	}
	body, err := e.export(ctx, id, replay.ExportRequest{Format: format, From: from, To: to})
	if err == nil {
		return body, ctype, nil
	}
	if e.Fallback != nil && format != replay.FormatAsciicast && fallbackable(err) {
		return e.Fallback.ExportLog(ctx, id, from, to, format)
	}
	return nil, "", err
}

// ResolveRange resolves an export range given as times and/or bookmark ids
// (replay.Store.ResolveRange semantics: a bookmark id is exclusive with
// the time on the same side, the two bookmarks may come in either order,
// an unknown id is not_found). api's downloadLog uses it for
// ?bookmark_from=&bookmark_to=.
func (e *Exporter) ResolveRange(ctx context.Context, id string, from, to time.Time, fromBookmark, toBookmark string) (time.Time, time.Time, error) {
	return e.Store.ResolveRange(ctx, id, replay.ExportRequest{From: from, To: to,
		FromBookmark: fromBookmark, ToBookmark: toBookmark})
}

func fallbackable(err error) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && (ce.Code == contracts.ErrNotFound || ce.Code == contracts.ErrUnavailable)
}

// export runs Store.Export into a pipe and waits for the first write or
// the end of the export, so pre-output errors are returned synchronously.
func (e *Exporter) export(ctx context.Context, id string, req replay.ExportRequest) (io.ReadCloser, error) {
	ctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	fw := &firstWriter{w: pw, started: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		err := e.Store.Export(ctx, fw, id, req)
		_ = pw.CloseWithError(err)
		done <- err
	}()
	select {
	case <-fw.started:
		return &exportBody{PipeReader: pr, cancel: cancel}, nil
	case err := <-done:
		// A pipe write blocks until it is read, so finishing first means
		// nothing was written.
		cancel()
		_ = pr.Close()
		if err != nil {
			return nil, err
		}
		return io.NopCloser(strings.NewReader("")), nil
	}
}

// firstWriter signals started before the first Write blocks on the pipe.
type firstWriter struct {
	w       io.Writer
	once    sync.Once
	started chan struct{}
}

func (f *firstWriter) Write(p []byte) (int, error) {
	f.once.Do(func() { close(f.started) })
	return f.w.Write(p)
}

// exportBody cancels the export when closed.
type exportBody struct {
	*io.PipeReader
	cancel context.CancelFunc
}

func (b *exportBody) Close() error {
	b.cancel()
	return b.PipeReader.Close()
}
