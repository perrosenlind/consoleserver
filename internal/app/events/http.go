package events

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events/restutil"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// API serves /api/v1/events.
type API struct {
	Store EventStore
	// Heartbeat is the SSE keep-alive interval (default 15s).
	Heartbeat time.Duration
}

// Register mounts the event endpoints on mux.
func (a *API) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/events", a.list)
	mux.HandleFunc("POST /api/v1/events", a.create)
	mux.HandleFunc("GET /api/v1/events/stream", a.stream)
	mux.HandleFunc("GET /api/v1/events/{id}", a.get)
}

// Register is a convenience wrapper: events.Register(mux, store).
func Register(mux *http.ServeMux, store EventStore) { (&API{Store: store}).Register(mux) }

func filterFromRequest(r *http.Request) (Filter, error) {
	q := r.URL.Query()
	f := Filter{
		Categories:  restutil.QueryList(r, "category"),
		Types:       restutil.QueryList(r, "type"),
		MinSeverity: q.Get("min_severity"),
		SessionID:   q.Get("session_id"),
		AdapterID:   q.Get("adapter_id"),
		DeviceID:    q.Get("device_id"),
		Text:        q.Get("q"),
	}
	for _, s := range restutil.QueryList(r, "source") {
		f.Sources = append(f.Sources, contracts.Source(s))
	}
	if f.MinSeverity != "" && !ValidSeverity(f.MinSeverity) {
		return f, contracts.Errf(contracts.ErrInvalid, "invalid min_severity")
	}
	return f, nil
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	f, err := filterFromRequest(r)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	q := Query{Filter: f, Since: r.URL.Query().Get("since"), Cursor: r.URL.Query().Get("cursor"),
		Desc: r.URL.Query().Get("order") == "desc"}
	if q.From, err = restutil.QueryTime(r, "from"); err == nil {
		q.To, err = restutil.QueryTime(r, "to")
	}
	if err == nil {
		q.Limit, err = restutil.QueryInt(r, "limit", 100, 1000)
	}
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	page, err := a.Store.Query(r.Context(), q)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, page)
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	ev, err := a.Store.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, ev)
}

// create lets operators/integrations post annotation events (category "user").
func (a *API) create(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Severity  string         `json:"severity"`
		Type      string         `json:"type"`
		Message   string         `json:"message"`
		SessionID string         `json:"session_id"`
		AdapterID string         `json:"adapter_id"`
		DeviceID  string         `json:"device_id"`
		Data      map[string]any `json:"data"`
	}
	if err := restutil.DecodeJSON(r, &in); err != nil {
		restutil.WriteError(w, err)
		return
	}
	p := restutil.PrincipalFrom(r)
	ev, err := a.Store.Publish(r.Context(), contracts.Event{
		Severity: in.Severity, Category: "user", Type: in.Type, Message: in.Message,
		SessionID: in.SessionID, AdapterID: in.AdapterID, DeviceID: in.DeviceID, Source: p.Source, Data: in.Data,
	})
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusCreated, ev)
}

// stream is a Server-Sent Events feed. ?since=<id> (or Last-Event-ID)
// replays retained events first. Drops are reported as "gap" events.
func (a *API) stream(w http.ResponseWriter, r *http.Request) {
	f, err := filterFromRequest(r)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		restutil.WriteError(w, contracts.Errf(contracts.ErrUnavailable, "streaming unsupported"))
		return
	}
	sub, err := a.Store.Subscribe(f, 256)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	defer sub.Close()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	since := r.URL.Query().Get("since")
	if since == "" {
		since = r.Header.Get("Last-Event-ID")
	}
	var lastSeq uint64
	if since != "" {
		// Subscribed first, then replay: events published in between are
		// de-duplicated by sequence below.
		cursor := since
		for i := 0; i < 10; i++ { // replay at most 10 pages
			page, err := a.Store.Query(r.Context(), Query{Filter: f, Since: cursor, Limit: 1000})
			if err != nil {
				break
			}
			for _, ev := range page.Items {
				writeSSE(w, ev)
				lastSeq, _ = ParseID(ev.ID)
			}
			if page.NextCursor == "" {
				break
			}
			cursor = page.NextCursor
		}
		fl.Flush()
	}
	hb := a.Heartbeat
	if hb <= 0 {
		hb = 15 * time.Second
	}
	tick := time.NewTicker(hb)
	defer tick.Stop()
	var reportedDrops uint64
	fmt.Fprint(w, ": ok\n\n")
	fl.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-sub.C():
			if !ok {
				return
			}
			if seq, _ := ParseID(ev.ID); seq <= lastSeq {
				continue
			}
			if d := sub.Dropped(); d > reportedDrops {
				fmt.Fprintf(w, "event: gap\ndata: {\"dropped\":%d}\n\n", d-reportedDrops)
				reportedDrops = d
			}
			writeSSE(w, ev)
			fl.Flush()
		case <-tick.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

func writeSSE(w http.ResponseWriter, ev contracts.Event) {
	b, _ := json.Marshal(ev)
	fmt.Fprintf(w, "id: %s\nevent: event\ndata: %s\n\n", ev.ID, b)
}
