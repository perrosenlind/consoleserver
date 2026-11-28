package timeline

import (
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/app/events/restutil"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts GET /api/v1/timeline on mux.
func (t *Timeline) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/timeline", t.hQuery)
	mux.HandleFunc("GET /api/v1/timeline/kinds", func(w http.ResponseWriter, r *http.Request) {
		restutil.WriteJSON(w, http.StatusOK, map[string]any{"kinds": t.Kinds(), "default": DefaultKinds})
	})
}

func (t *Timeline) hQuery(w http.ResponseWriter, r *http.Request) {
	var q Query
	var err error
	if q.From, err = restutil.QueryTime(r, "from"); err == nil {
		if q.To, err = restutil.QueryTime(r, "to"); err == nil {
			q.Limit, err = restutil.QueryInt(r, "limit", 200, 1000)
		}
	}
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	for _, k := range restutil.QueryList(r, "kinds") {
		switch Kind(k) {
		case KindEvent, KindBookmark, KindSyslog, KindConsole:
			q.Kinds = append(q.Kinds, Kind(k))
		default:
			restutil.WriteError(w, contracts.Errf(contracts.ErrInvalid, "unknown kind "+k))
			return
		}
	}
	q.SessionIDs = restutil.QueryList(r, "session_id")
	q.DeviceIDs = restutil.QueryList(r, "device_id")
	q.Hosts = restutil.QueryList(r, "host")
	q.Text = r.URL.Query().Get("q")
	q.Desc = r.URL.Query().Get("order") == "desc"
	q.Cursor = r.URL.Query().Get("cursor")
	page, err := t.Query(r.Context(), q)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, page)
}
