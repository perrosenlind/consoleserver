package tools

import (
	"context"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// Authorization actions used by the tool endpoints.
const (
	ActionTools = "network.tools"
	ActionRead  = "network.read"
)

// maxBufferedEvents caps the events collected for a non-streaming response.
// Every tool's own limits keep runs below this; it is a second safety net.
const maxBufferedEvents = 1024

// Aggregated is the non-streaming response: all events plus the summary.
type Aggregated struct {
	Events    []any `json:"events"`
	Summary   any   `json:"summary"`
	Truncated bool  `json:"truncated,omitempty"`
}

// Register mounts the tool endpoints on mux:
//
//	POST /agent/v1/network/tools/ping        PingRequest       (stream: PingEvent..., PingSummary)
//	POST /agent/v1/network/tools/traceroute  TracerouteRequest (stream: Hop..., TracerouteSummary)
//	POST /agent/v1/network/tools/dns         DNSRequest        (stream: DNSRecord..., DNSResult)
//	POST /agent/v1/network/tools/tcp-test    TCPTestRequest    -> TCPTestResult
//	GET  /agent/v1/network/tools/neighbors?iface=eth0          -> {"items":[Neighbor]}
//
// Streaming (NDJSON) is selected with ?stream=1 or Accept: application/x-ndjson.
func (t *Toolkit) Register(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("POST /agent/v1/network/tools/ping", httpx.Guard(az, ActionTools, func(w http.ResponseWriter, r *http.Request) {
		var req PingRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		runTool(w, r, func(ctx context.Context, e Emit) (any, error) { return t.Ping(ctx, req, e) })
	}))
	mux.HandleFunc("POST /agent/v1/network/tools/traceroute", httpx.Guard(az, ActionTools, func(w http.ResponseWriter, r *http.Request) {
		var req TracerouteRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		runTool(w, r, func(ctx context.Context, e Emit) (any, error) { return t.Traceroute(ctx, req, e) })
	}))
	mux.HandleFunc("POST /agent/v1/network/tools/dns", httpx.Guard(az, ActionTools, func(w http.ResponseWriter, r *http.Request) {
		var req DNSRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		runTool(w, r, func(ctx context.Context, e Emit) (any, error) { return t.LookupDNS(ctx, req, e) })
	}))
	mux.HandleFunc("POST /agent/v1/network/tools/tcp-test", httpx.Guard(az, ActionTools, func(w http.ResponseWriter, r *http.Request) {
		var req TCPTestRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := t.TCPTest(r.Context(), req)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("GET /agent/v1/network/tools/neighbors", httpx.Guard(az, ActionRead, func(w http.ResponseWriter, r *http.Request) {
		items, err := t.Neighbors(r.URL.Query().Get("iface"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if items == nil {
			items = []sys.Neighbor{}
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}))
}

// runTool executes fn, streaming events as NDJSON when requested, otherwise
// collecting them (bounded) into one Aggregated JSON response.
func runTool(w http.ResponseWriter, r *http.Request, fn func(context.Context, Emit) (any, error)) {
	if httpx.WantsStream(r) {
		st := httpx.NewStream(w)
		sum, err := fn(r.Context(), func(ev any) error { return st.Send(ev) })
		if err != nil {
			st.Fail(err)
			return
		}
		_ = st.Send(sum)
		return
	}
	agg := Aggregated{Events: []any{}}
	sum, err := fn(r.Context(), func(ev any) error {
		if len(agg.Events) >= maxBufferedEvents {
			agg.Truncated = true
			return nil
		}
		agg.Events = append(agg.Events, ev)
		return nil
	})
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	agg.Summary = sum
	httpx.WriteJSON(w, http.StatusOK, agg)
}
