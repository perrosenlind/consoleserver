package api

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// OpenSessionBody is the body of POST /api/v1/sessions.
type OpenSessionBody struct {
	Kind   contracts.SessionKind `json:"kind"`
	Target string                `json:"target"`
	Title  string                `json:"title,omitempty"`
	Cols   int                   `json:"cols,omitempty"`
	Rows   int                   `json:"rows,omitempty"`
}

// InputBody is the body of POST /api/v1/sessions/{id}/input: exactly one of
// text or data_b64.
type InputBody struct {
	Text    *string `json:"text,omitempty"`
	DataB64 *string `json:"data_b64,omitempty"`
}

func validSize(cols, rows int) *contracts.Error {
	if cols < 0 || cols > 1000 {
		return invalidField("cols", "must be 0..1000")
	}
	if rows < 0 || rows > 1000 {
		return invalidField("rows", "must be 0..1000")
	}
	return nil
}

func (a *API) listSessions(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "sessions.list", "sessions"); !ok {
		return
	}
	q, ok := a.pageParams(w, r)
	if !ok {
		return
	}
	all, err := a.d.Broker.ListSessions(r.Context())
	if err != nil {
		WriteError(w, err)
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	p, _ := page(q, func(s contracts.Session) string { return s.ID }, func(q ListQuery) ([]contracts.Session, error) {
		i := sort.Search(len(all), func(i int) bool { return all[i].ID > q.After })
		return all[i:min(len(all), i+q.Limit)], nil
	})
	a.fillPortStates(r.Context(), p.Items)
	WriteJSON(w, http.StatusOK, p)
}

func (a *API) openSession(w http.ResponseWriter, r *http.Request) {
	p, ok := a.allow(w, r, "sessions.open", "sessions")
	if !ok {
		return
	}
	var b OpenSessionBody
	if !decode(w, r, &b, false) {
		return
	}
	switch b.Kind {
	case contracts.KindSerial, contracts.KindSSH, contracts.KindTelnet, contracts.KindShell:
	default:
		WriteError(w, invalidField("kind", "must be serial|ssh|telnet|shell"))
		return
	}
	if b.Target == "" || len(b.Target) > 256 {
		WriteError(w, invalidField("target", "required (max 256 chars)"))
		return
	}
	if b.Kind == contracts.KindShell {
		// A local shell needs admin (ADR-028 §8).
		if _, ok := a.allow(w, r, "sessions.open_shell", "sessions"); !ok {
			return
		}
	}
	if utf8.RuneCountInString(b.Title) > 128 {
		WriteError(w, invalidField("title", "too long (max 128)"))
		return
	}
	if e := validSize(b.Cols, b.Rows); e != nil {
		WriteError(w, e)
		return
	}
	// Target validity (adapter exists/present) is decided by the broker,
	// which owns adapter presence.
	s, err := a.d.Broker.OpenSession(r.Context(), contracts.OpenSessionRequest{
		Kind: b.Kind, Target: b.Target, Title: b.Title, Cols: b.Cols, Rows: b.Rows, Principal: p,
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/sessions/"+s.ID)
	WriteJSON(w, http.StatusCreated, s)
}

func (a *API) getSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "sessions.get", "session:"+id); !ok {
		return
	}
	s, err := a.d.Broker.GetSession(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, a.withLines(r.Context(), s))
}

// PortStater is optionally implemented by the broker client: it reports the
// current serial settings and modem lines of a session.
type PortStater interface {
	PortState(ctx context.Context, id string) (contracts.SerialSettings, contracts.ModemLines, error)
}

// withLines fills Session.Lines and Session.Settings (live port state) for
// serial sessions from the broker's port state when the broker did not
// include them. Failures leave them unset.
func (a *API) withLines(ctx context.Context, s contracts.Session) contracts.Session {
	if (s.Lines != nil && s.Settings != nil) || s.Kind != contracts.KindSerial {
		return s
	}
	ps, ok := a.d.Broker.(PortStater)
	if !ok {
		return s
	}
	if st, l, err := ps.PortState(ctx, s.ID); err == nil {
		if s.Lines == nil {
			s.Lines = &l
		}
		if s.Settings == nil && st.Baud > 0 {
			s.Settings = &st
		}
	}
	return s
}

func (a *API) closeSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.close", "session:"+id)
	if !ok {
		return
	}
	if err := a.d.Broker.CloseSession(r.Context(), id, p); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// DecodeInput validates an InputBody into raw bytes bounded by max.
func DecodeInput(b InputBody, max int) ([]byte, *contracts.Error) {
	if (b.Text == nil) == (b.DataB64 == nil) {
		return nil, invalid("exactly one of text or data_b64 is required")
	}
	var data []byte
	if b.Text != nil {
		data = []byte(*b.Text)
	} else {
		var err error
		data, err = base64.StdEncoding.DecodeString(*b.DataB64)
		if err != nil {
			return nil, invalidField("data_b64", "not valid base64")
		}
	}
	if len(data) == 0 {
		return nil, invalid("input is empty")
	}
	if len(data) > max {
		return nil, &contracts.Error{Code: contracts.ErrInvalid, Message: "input too large", Details: map[string]any{"max_bytes": max}}
	}
	return data, nil
}

func (a *API) sendInput(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.input", "session:"+id)
	if !ok {
		return
	}
	var b InputBody
	if !decode(w, r, &b, false) {
		return
	}
	data, e := DecodeInput(b, a.d.Limits.MaxInputBytes)
	if e != nil {
		WriteError(w, e)
		return
	}
	if err := a.d.Broker.Send(r.Context(), id, contracts.TXRequest{Data: data, Principal: p}); err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"bytes": len(data)})
}

func (a *API) readOutput(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.output", "session:"+id)
	if !ok {
		return
	}
	qv := r.URL.Query()
	var from uint64
	if s := qv.Get("from_seq"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			WriteError(w, invalidField("from_seq", "must be an unsigned integer"))
			return
		}
		from = n
	}
	var wait time.Duration
	if s := qv.Get("wait"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			// also accept plain milliseconds
			ms, err2 := strconv.Atoi(s)
			if err2 != nil {
				WriteError(w, invalidField("wait", "must be a duration like 5s"))
				return
			}
			d = time.Duration(ms) * time.Millisecond
		}
		if d < 0 || d > a.d.Limits.MaxOutputWait {
			WriteError(w, invalidField("wait", "must be 0.."+a.d.Limits.MaxOutputWait.String()))
			return
		}
		wait = d
	}
	maxBytes := 64 << 10
	if s := qv.Get("max_bytes"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > a.d.Limits.MaxOutputBytes {
			WriteError(w, invalidField("max_bytes", "must be 1.."+strconv.Itoa(a.d.Limits.MaxOutputBytes)))
			return
		}
		maxBytes = n
	}
	// Long-poll: lift the server's write deadline for this request.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(wait + 30*time.Second))
	out, err := CollectOutput(r.Context(), a.d.Broker, id, p, from, wait, maxBytes)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, out)
}

func (a *API) resize(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "sessions.resize", "session:"+id); !ok {
		return
	}
	var b struct {
		Cols int `json:"cols"`
		Rows int `json:"rows"`
	}
	if !decode(w, r, &b, false) {
		return
	}
	if b.Cols < 1 || b.Rows < 1 {
		WriteError(w, invalid("cols and rows must be >= 1"))
		return
	}
	if e := validSize(b.Cols, b.Rows); e != nil {
		WriteError(w, e)
		return
	}
	if err := a.d.Broker.Resize(r.Context(), id, b.Cols, b.Rows); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ValidateTXMode checks a tx-mode change and defaults the exclusive owner to
// the caller's client id.
func ValidateTXMode(mode contracts.TXMode, owner string, p contracts.Principal) (string, *contracts.Error) {
	switch mode {
	case contracts.TXShared, contracts.TXReadOnly:
		if owner != "" {
			return "", invalidField("owner", "only valid with mode exclusive")
		}
		return "", nil
	case contracts.TXExclusive:
		if owner == "" {
			owner = p.ClientID
		}
		if owner == "" {
			return "", invalidField("owner", "required for exclusive mode")
		}
		return owner, nil
	default:
		return "", invalidField("mode", "must be shared|exclusive|readonly")
	}
}

func (a *API) setTXMode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.tx_mode", "session:"+id)
	if !ok {
		return
	}
	var b struct {
		Mode  contracts.TXMode `json:"mode"`
		Owner string           `json:"owner,omitempty"`
	}
	if !decode(w, r, &b, false) {
		return
	}
	owner, e := ValidateTXMode(b.Mode, b.Owner, p)
	if e != nil {
		WriteError(w, e)
		return
	}
	if err := a.d.Broker.SetTXMode(r.Context(), id, b.Mode, owner, p); err != nil {
		WriteError(w, err)
		return
	}
	a.ports.forget(id)
	a.sessionReply(w, r, id)
}

// sessionReply returns the current session after a mutation.
func (a *API) sessionReply(w http.ResponseWriter, r *http.Request, id string) {
	s, err := a.d.Broker.GetSession(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, a.withLines(r.Context(), s))
}

func lockTTL(w http.ResponseWriter, r *http.Request) (time.Duration, bool) {
	var b struct {
		TTL *contracts.Duration `json:"ttl,omitempty"`
	}
	if !decode(w, r, &b, true) {
		return 0, false
	}
	if b.TTL == nil {
		return 0, true // broker default
	}
	d := time.Duration(*b.TTL)
	if d < time.Second || d > time.Hour {
		WriteError(w, invalidField("ttl", "must be 1s..1h"))
		return 0, false
	}
	return d, true
}

func (a *API) acquireLock(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.lock.acquire", "session:"+id)
	if !ok {
		return
	}
	ttl, ok := lockTTL(w, r)
	if !ok {
		return
	}
	l, err := a.d.Broker.AcquireConfigLock(r.Context(), id, p, ttl)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, l)
}

func (a *API) heartbeatLock(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.lock.heartbeat", "session:"+id)
	if !ok {
		return
	}
	if !decode(w, r, &struct{}{}, true) {
		return
	}
	l, err := a.d.Broker.HeartbeatConfigLock(r.Context(), id, p)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, l)
}

func (a *API) releaseLock(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.lock.release", "session:"+id)
	if !ok {
		return
	}
	if err := a.d.Broker.ReleaseConfigLock(r.Context(), id, p); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) forceReleaseLock(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.lock.force_release", "session:"+id)
	if !ok {
		return
	}
	if !decode(w, r, &struct{}{}, true) {
		return
	}
	if err := a.d.Broker.ForceReleaseConfigLock(r.Context(), id, p); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) forceTakeoverLock(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.lock.force_takeover", "session:"+id)
	if !ok {
		return
	}
	ttl, ok := lockTTL(w, r)
	if !ok {
		return
	}
	l, err := a.d.Broker.ForceTakeoverConfigLock(r.Context(), id, p, ttl)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, l)
}

func (a *API) applySettings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.settings", "session:"+id)
	if !ok {
		return
	}
	var s contracts.SerialSettings
	if !decode(w, r, &s, false) {
		return
	}
	if e := ValidateSettings(s); e != nil {
		WriteError(w, e)
		return
	}
	if err := a.d.Broker.ApplySettings(r.Context(), id, s, p); err != nil {
		WriteError(w, err)
		return
	}
	a.sessionReply(w, r, id)
}

func (a *API) setLines(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.lines", "session:"+id)
	if !ok {
		return
	}
	var b struct {
		DTR *bool `json:"dtr"`
		RTS *bool `json:"rts"`
	}
	if !decode(w, r, &b, false) {
		return
	}
	if b.DTR == nil || b.RTS == nil {
		WriteError(w, invalid("both dtr and rts are required"))
		return
	}
	if err := a.d.Broker.SetLines(r.Context(), id, contracts.ModemLines{DTR: *b.DTR, RTS: *b.RTS}, p); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// BreakDuration validates a BREAK duration; nil = 250ms default.
func BreakDuration(d *contracts.Duration) (time.Duration, *contracts.Error) {
	if d == nil {
		return 250 * time.Millisecond, nil
	}
	v := time.Duration(*d)
	if v < time.Millisecond || v > 10*time.Second {
		return 0, invalidField("duration", "must be 1ms..10s")
	}
	return v, nil
}

func (a *API) sendBreak(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.break", "session:"+id)
	if !ok {
		return
	}
	var b struct {
		Duration *contracts.Duration `json:"duration,omitempty"`
	}
	if !decode(w, r, &b, true) {
		return
	}
	d, e := BreakDuration(b.Duration)
	if e != nil {
		WriteError(w, e)
		return
	}
	if err := a.d.Broker.SendBreak(r.Context(), id, d, p); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) setLogging(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.logging", "session:"+id)
	if !ok {
		return
	}
	var b struct {
		Enabled *bool `json:"enabled"`
	}
	if !decode(w, r, &b, false) {
		return
	}
	if b.Enabled == nil {
		WriteError(w, invalidField("enabled", "required"))
		return
	}
	if err := a.d.Broker.SetLogging(r.Context(), id, *b.Enabled, p); err != nil {
		WriteError(w, err)
		return
	}
	a.sessionReply(w, r, id)
}

func (a *API) listBookmarks(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "sessions.bookmarks.list", "session:"+id); !ok {
		return
	}
	q, ok := a.pageParams(w, r)
	if !ok {
		return
	}
	p, err := page(q, func(b contracts.Bookmark) string { return b.ID }, func(q ListQuery) ([]contracts.Bookmark, error) {
		return a.d.Bookmarks.ListBookmarks(r.Context(), id, q)
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, p)
}

// AddBookmark creates a bookmark through the broker and records it.
func AddBookmark(ctx context.Context, b contracts.Broker, repo BookmarkRepo, id, comment string, p contracts.Principal) (contracts.Bookmark, error) {
	if utf8.RuneCountInString(comment) > 1024 {
		return contracts.Bookmark{}, invalidField("comment", "too long (max 1024)")
	}
	bm, err := b.AddBookmark(ctx, id, comment, p)
	if err != nil {
		return bm, err
	}
	if bm.SessionID == "" {
		bm.SessionID = id
	}
	if err := repo.PutBookmark(ctx, bm); err != nil {
		return bm, err
	}
	return bm, nil
}

func (a *API) addBookmark(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.bookmarks.create", "session:"+id)
	if !ok {
		return
	}
	var b struct {
		Comment string `json:"comment,omitempty"`
	}
	if !decode(w, r, &b, true) {
		return
	}
	bm, err := AddBookmark(r.Context(), a.d.Broker, a.d.Bookmarks, id, b.Comment, p)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, bm)
}

var logExt = map[string]string{"text": "txt", "raw": "bin", "csl": "csl", "asciicast": "cast"}

// LogRangeResolver is optionally implemented by the LogExporter: it turns
// bookmark ids into a time range (bookmark_from / bookmark_to).
type LogRangeResolver interface {
	ResolveRange(ctx context.Context, id string, from, to time.Time, fromBookmark, toBookmark string) (time.Time, time.Time, error)
}

func (a *API) downloadLog(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := a.allow(w, r, "sessions.log.download", "session:"+id)
	if !ok {
		return
	}
	qv := r.URL.Query()
	// Browser downloads cannot set headers: ?client=web&client_id= attribute
	// the download like X-CSD-Client / X-CSD-Client-Id would.
	if c := qv.Get("client"); strings.EqualFold(c, "web") {
		p.Source = contracts.SourceWeb
	}
	if cid := qv.Get("client_id"); cid != "" {
		if !authz.ValidClientID(cid) {
			WriteError(w, invalidField("client_id", "invalid"))
			return
		}
		p.ClientID = cid
	}
	format := qv.Get("format")
	if format == "" {
		format = "text"
	}
	ext, ok := logExt[format]
	if !ok {
		WriteError(w, invalidField("format", "must be text|raw|csl|asciicast"))
		return
	}
	var from, to time.Time
	for _, f := range []struct {
		name string
		dst  *time.Time
	}{{"from", &from}, {"to", &to}} {
		if s := qv.Get(f.name); s != "" {
			t, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				WriteError(w, invalidField(f.name, "must be RFC3339"))
				return
			}
			*f.dst = t.UTC()
		}
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		WriteError(w, invalid("to must not be before from"))
		return
	}
	if a.d.Logs == nil {
		WriteError(w, contracts.Errf(contracts.ErrUnavailable, "log export not available"))
		return
	}
	bf, bt := qv.Get("bookmark_from"), qv.Get("bookmark_to")
	if bf == "" {
		bf = qv.Get("from_bookmark")
	}
	if bt == "" {
		bt = qv.Get("to_bookmark")
	}
	if bf != "" || bt != "" {
		rr, ok := a.d.Logs.(LogRangeResolver)
		if !ok {
			WriteError(w, contracts.Errf(contracts.ErrUnavailable, "bookmark ranges not available"))
			return
		}
		var err error
		if from, to, err = rr.ResolveRange(r.Context(), id, from, to, bf, bt); err != nil {
			WriteError(w, err)
			return
		}
	}
	body, ctype, err := a.d.Logs.ExportLog(r.Context(), id, from, to, format)
	if err != nil {
		WriteError(w, err)
		return
	}
	defer body.Close()
	if _, err := a.d.Events.AppendEvent(r.Context(), contracts.Event{
		TS: contracts.Now(), Severity: "info", Category: "audit", Type: "session.log_downloaded",
		Message: "session log downloaded", SessionID: id, Source: p.Source,
		Data: map[string]any{"client_id": p.ClientID, "format": format},
	}); err != nil {
		a.log.Warn("audit log download", "err", err)
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{}) // large downloads
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="session-`+sanitizeFilename(id)+`.`+ext+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, body); err != nil {
		a.log.Debug("log download aborted", "session", id, "err", err)
	}
}

func sanitizeFilename(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			out = append(out, r)
		} else {
			out = append(out, '_')
		}
	}
	return string(out)
}
