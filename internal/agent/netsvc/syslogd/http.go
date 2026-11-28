package syslogd

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// MaxWait bounds the long-poll wait of the messages endpoint (a variable
// only so tests can shorten it).
var MaxWait = 30 * time.Second

const base = "/agent/v1/services/syslog"

// Register mounts the syslog endpoints:
//
//	GET    /agent/v1/services/syslog/receivers             -> Page<ReceiverStatus>
//	GET    /agent/v1/services/syslog/receivers/{id}        -> ReceiverStatus
//	PUT    /agent/v1/services/syslog/receivers/{id}        ReceiverConfig -> ReceiverStatus (create/replace + start)
//	DELETE /agent/v1/services/syslog/receivers/{id}        -> 204
//	POST   /agent/v1/services/syslog/receivers/{id}/start  -> ReceiverStatus
//	POST   /agent/v1/services/syslog/receivers/{id}/stop   -> ReceiverStatus
//	GET    /agent/v1/services/syslog/stats                 -> Stats
//	GET    /agent/v1/services/syslog/messages?since=N&limit=N&wait=5s -> MessagePage
func (m *Manager) Register(mux *http.ServeMux, az httpx.Authorizer) {
	read := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, "services.read", h) }
	write := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, "services.write", h) }

	mux.HandleFunc("GET "+base+"/receivers", read(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, contracts.Page[ReceiverStatus]{Items: m.List()}, nil)
	}))
	mux.HandleFunc("GET "+base+"/receivers/{id}", read(func(w http.ResponseWriter, r *http.Request) {
		st, err := m.Get(r.PathValue("id"))
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("PUT "+base+"/receivers/{id}", write(func(w http.ResponseWriter, r *http.Request) {
		var c ReceiverConfig
		if err := httpx.Decode(r, &c); err != nil {
			httpx.WriteError(w, err)
			return
		}
		id := r.PathValue("id")
		if c.ID != "" && c.ID != id {
			httpx.WriteError(w, contracts.Errf(contracts.ErrInvalid, "body id does not match path"))
			return
		}
		c.ID = id
		st, err := m.Put(c)
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("DELETE "+base+"/receivers/{id}", write(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, nil, m.Delete(r.PathValue("id")))
	}))
	mux.HandleFunc("POST "+base+"/receivers/{id}/start", write(func(w http.ResponseWriter, r *http.Request) {
		st, err := m.Start(r.PathValue("id"))
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("POST "+base+"/receivers/{id}/stop", write(func(w http.ResponseWriter, r *http.Request) {
		st, err := m.Stop(r.PathValue("id"))
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("GET "+base+"/stats", read(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, m.Stats(), nil)
	}))
	mux.HandleFunc("GET "+base+"/messages", read(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var since uint64
		var limit int
		var wait time.Duration
		var err error
		if v := q.Get("since"); v != "" {
			if since, err = strconv.ParseUint(v, 10, 64); err != nil {
				httpx.WriteError(w, contracts.Errf(contracts.ErrInvalid, "invalid since"))
				return
			}
		}
		if v := q.Get("limit"); v != "" {
			if limit, err = strconv.Atoi(v); err != nil || limit < 0 {
				httpx.WriteError(w, contracts.Errf(contracts.ErrInvalid, "invalid limit"))
				return
			}
		}
		if v := q.Get("wait"); v != "" {
			if wait, err = time.ParseDuration(v); err != nil || wait < 0 {
				httpx.WriteError(w, contracts.Errf(contracts.ErrInvalid, "invalid wait"))
				return
			}
			wait = min(wait, MaxWait)
		}
		httpx.Reply(w, m.Messages(r.Context(), since, limit, wait), nil)
	}))
}
