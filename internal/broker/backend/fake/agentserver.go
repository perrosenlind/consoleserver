package fake

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// NewAgentHandler serves b over the host agent HTTP/WebSocket API
// (internal/contracts/agent.go), for client and end-to-end tests.
func NewAgentHandler(b *Backend) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /agent/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, contracts.Health{Component: "agent", Status: "ok", Version: "fake"})
	})
	mux.HandleFunc("GET /agent/v1/events", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, []contracts.HostEvent{})
	})
	mux.HandleFunc("GET /agent/v1/serial/ports", func(w http.ResponseWriter, r *http.Request) {
		ps, err := b.ListPorts(r.Context())
		reply(w, ps, err)
	})
	mux.HandleFunc("POST /agent/v1/serial/ports/{key}/open", func(w http.ResponseWriter, r *http.Request) {
		var req contracts.PortOpenRequest
		if !readJSON(w, r, &req) {
			return
		}
		info, err := b.OpenPort(r.Context(), r.PathValue("key"), req)
		reply(w, info, err)
	})
	mux.HandleFunc("POST /agent/v1/serial/ports/{key}/close", func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, b.ClosePort(r.Context(), r.PathValue("key")))
	})
	mux.HandleFunc("PUT /agent/v1/serial/ports/{key}/settings", func(w http.ResponseWriter, r *http.Request) {
		var s contracts.SerialSettings
		if !readJSON(w, r, &s) {
			return
		}
		reply(w, nil, b.ApplySettings(r.Context(), r.PathValue("key"), s))
	})
	mux.HandleFunc("PUT /agent/v1/serial/ports/{key}/lines", func(w http.ResponseWriter, r *http.Request) {
		var l contracts.ModemLines
		if !readJSON(w, r, &l) {
			return
		}
		reply(w, nil, b.SetLines(r.Context(), r.PathValue("key"), l))
	})
	mux.HandleFunc("POST /agent/v1/serial/ports/{key}/break", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Duration contracts.Duration `json:"duration"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		reply(w, nil, b.SendBreak(r.Context(), r.PathValue("key"), timeDur(req.Duration)))
	})
	mux.HandleFunc("POST /agent/v1/pty", func(w http.ResponseWriter, r *http.Request) {
		var req contracts.PTYOpenRequest
		if !readJSON(w, r, &req) {
			return
		}
		info, err := b.OpenPTY(r.Context(), req)
		reply(w, info, err)
	})
	mux.HandleFunc("POST /agent/v1/pty/{key}/resize", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Cols, Rows int }
		if !readJSON(w, r, &req) {
			return
		}
		reply(w, nil, b.ResizePTY(r.Context(), r.PathValue("key"), req.Cols, req.Rows))
	})
	mux.HandleFunc("GET /agent/v1/serial/ports/{key}/stream", func(w http.ResponseWriter, r *http.Request) {
		from, _ := strconv.ParseUint(r.URL.Query().Get("from_seq"), 10, 64)
		st, err := b.Stream(r.Context(), r.PathValue("key"), from)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer st.Close()
		if ep := backend.StreamEpoch(st); ep != "" {
			w.Header().Set(wire.RingEpochHeader, ep)
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		go func() {
			defer cancel()
			for {
				typ, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				if typ == websocket.MessageBinary {
					if st.Send(ctx, data) != nil {
						return
					}
				}
			}
		}()
		for {
			f, err := st.Recv(ctx)
			if err != nil {
				c.Close(websocket.StatusGoingAway, "stream ended")
				return
			}
			buf, _ := wire.AppendAgentFrame(nil, f)
			if c.Write(ctx, websocket.MessageBinary, buf) != nil {
				return
			}
		}
	})
	return mux
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.ContentLength == 0 {
		return true
	}
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		reply(w, nil, contracts.Errf(contracts.ErrInvalid, err.Error()))
		return false
	}
	return true
}

func reply(w http.ResponseWriter, v any, err error) {
	if err != nil {
		var ce *contracts.Error
		if !errors.As(err, &ce) {
			ce = contracts.Errf(contracts.ErrInternal, err.Error())
		}
		st := 500
		switch ce.Code {
		case contracts.ErrNotFound:
			st = 404
		case contracts.ErrInvalid:
			st = 400
		case contracts.ErrUnavailable:
			st = 503
		}
		writeJSON(w, st, map[string]any{"error": ce})
		return
	}
	if v == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, 200, v)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
