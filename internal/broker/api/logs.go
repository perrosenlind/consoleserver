package api

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// LogQuery selects and formats a session log export.
type LogQuery struct {
	From, To time.Time // zero = unbounded
	Format   string    // text | raw | csl
	Text     logwriter.TextOptions
}

// LogSource exports session logs.
type LogSource interface {
	ExportLog(ctx context.Context, sessionID string, w io.Writer, q LogQuery) error
}

// LogExporter is a LogSource over logwriter files under Dir, resolving each
// session's log key through Lookup (e.g. session.Manager.SessionRecord).
type LogExporter struct {
	Dir    string
	Lookup func(ctx context.Context, sessionID string) (store.SessionRecord, error)
}

// ExportLog implements LogSource.
func (e *LogExporter) ExportLog(ctx context.Context, id string, w io.Writer, q LogQuery) error {
	rec, err := e.Lookup(ctx, id)
	if err != nil {
		return err
	}
	switch q.Format {
	case "", "text":
		return logwriter.ExportText(w, e.Dir, rec.LogKey, id, q.From, q.To, q.Text)
	case "raw":
		return logwriter.ExportRaw(w, e.Dir, rec.LogKey, id, q.From, q.To)
	case "csl":
		return logwriter.ExportCSL(w, e.Dir, rec.LogKey, id, q.From, q.To)
	}
	return contracts.Errf(contracts.ErrInvalid, "format must be text, raw or csl")
}

// lazyWriter sets headers on the first write so errors before any output can
// still be reported as a JSON envelope.
type lazyWriter struct {
	w       http.ResponseWriter
	ctype   string
	started bool
}

func (l *lazyWriter) Write(p []byte) (int, error) {
	if !l.started {
		l.started = true
		l.w.Header().Set("Content-Type", l.ctype)
		l.w.WriteHeader(http.StatusOK)
	}
	return l.w.Write(p)
}

func parseTime(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, v)
}

func (s *Server) exportLog(w http.ResponseWriter, r *http.Request) {
	if s.o.Logs == nil {
		WriteError(w, contracts.Errf(contracts.ErrNotFound, "log export not available"))
		return
	}
	q := r.URL.Query()
	from, err := parseTime(q.Get("from"))
	if err != nil {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "from: "+err.Error()))
		return
	}
	to, err := parseTime(q.Get("to"))
	if err != nil {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "to: "+err.Error()))
		return
	}
	lq := LogQuery{From: from, To: to, Format: q.Get("format")}
	truthy := func(k string) bool { v := q.Get(k); return v == "1" || v == "true" }
	lq.Text.Timestamps = truthy("timestamps")
	lq.Text.IncludeTX = truthy("include_tx")
	lq.Text.IncludeEvents = truthy("include_events")
	if tz := q.Get("tz"); tz != "" {
		loc, err := time.LoadLocation(tz)
		if err != nil {
			WriteError(w, contracts.Errf(contracts.ErrInvalid, "tz: "+err.Error()))
			return
		}
		lq.Text.Location = loc
	}
	ctype := "text/plain; charset=utf-8"
	switch lq.Format {
	case "raw":
		ctype = "application/octet-stream"
	case "csl":
		ctype = "application/x-csd-csl"
	}
	lw := &lazyWriter{w: w, ctype: ctype}
	if err := s.o.Logs.ExportLog(r.Context(), r.PathValue("id"), lw, lq); err != nil {
		if !lw.started {
			WriteError(w, err)
			return
		}
		s.log.Warn("log export aborted", "session", r.PathValue("id"), "err", err)
		return
	}
	if !lw.started {
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(http.StatusOK)
	}
}
