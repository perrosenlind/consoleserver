package logsapi

import (
	"encoding/base64"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/logsearch"
	"github.com/perrosenlind/consoleserver/internal/app/replay"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// The web terminal-plus feature (web/src/features/terminal-plus/api.ts)
// uses its own wire shapes. The alias routes translate them onto the same
// Searcher and Store as the canonical routes.

const (
	webSearchMaxBody = 64 << 10
	webDefaultCtx    = 2
)

// webSearchRequest is the POST /api/v1/logs/search body: the web shape
// (from/to/session_ids/adapter_ids/preset/limit), plus the canonical
// logsearch.Query fields for clients that send those.
type webSearchRequest struct {
	Query           string             `json:"query"`
	Regex           bool               `json:"regex"`
	CaseInsensitive bool               `json:"case_insensitive"`
	From            time.Time          `json:"from"`
	To              time.Time          `json:"to"`
	SessionIDs      []string           `json:"session_ids"`
	AdapterIDs      []string           `json:"adapter_ids"`
	Preset          string             `json:"preset"`
	Cursor          string             `json:"cursor"`
	Limit           int                `json:"limit"`
	Scope           *logsearch.Scope   `json:"scope"`
	Presets         []string           `json:"presets"`
	Context         *int               `json:"context"`
	MaxResults      int                `json:"max_results"`
	IncludeTX       bool               `json:"include_tx"`
	Timeout         contracts.Duration `json:"timeout"`
}

// webPresets maps web preset names to logsearch presets.
var webPresets = map[string][]string{"ip": {"ipv4", "ipv6"}}

func (q webSearchRequest) toQuery() logsearch.Query {
	out := logsearch.Query{Query: q.Query, Regex: q.Regex, CaseInsensitive: q.CaseInsensitive,
		Presets: append([]string(nil), q.Presets...), MaxResults: q.MaxResults, IncludeTX: q.IncludeTX,
		Timeout: q.Timeout, Cursor: q.Cursor, Context: webDefaultCtx}
	if q.Scope != nil {
		out.Scope = *q.Scope
	}
	out.Scope.SessionIDs = append(out.Scope.SessionIDs, q.SessionIDs...)
	out.Scope.AdapterIDs = append(out.Scope.AdapterIDs, q.AdapterIDs...)
	if !q.From.IsZero() {
		out.Scope.Since = q.From
	}
	if !q.To.IsZero() {
		out.Scope.Until = q.To
	}
	if q.Preset != "" {
		if m, ok := webPresets[q.Preset]; ok {
			out.Presets = append(out.Presets, m...)
		} else {
			out.Presets = append(out.Presets, q.Preset)
		}
	}
	if out.MaxResults == 0 {
		out.MaxResults = q.Limit
	}
	if q.Context != nil {
		out.Context = *q.Context
	}
	return out
}

// webSearchResult is one hit in the web shape.
type webSearchResult struct {
	TS        time.Time           `json:"ts"`
	SessionID string              `json:"session_id"`
	AdapterID string              `json:"adapter_id,omitempty"`
	OwnerKey  string              `json:"owner_key,omitempty"`
	DeviceID  string              `json:"device_id,omitempty"`
	Dir       contracts.Direction `json:"dir"`
	Line      string              `json:"line"`
	Truncated bool                `json:"truncated,omitempty"`
	Spans     [][2]int            `json:"spans"`
	Before    []string            `json:"before,omitempty"`
	After     []string            `json:"after,omitempty"`
	Live      bool                `json:"live,omitempty"`
}

type webSearchResponse struct {
	Results   []webSearchResult `json:"results"`
	Cursor    string            `json:"cursor,omitempty"`
	Truncated bool              `json:"truncated"`
	Reason    string            `json:"reason,omitempty"`
	Stats     logsearch.Stats   `json:"stats"`
}

func toWebSearch(res logsearch.Result) webSearchResponse {
	out := webSearchResponse{Results: make([]webSearchResult, 0, len(res.Hits)), Cursor: res.NextCursor,
		Truncated: res.Truncated, Reason: res.Reason, Stats: res.Stats}
	for _, h := range res.Hits {
		r := webSearchResult{TS: h.TS, SessionID: h.SessionID, AdapterID: h.AdapterID, OwnerKey: h.OwnerKey,
			DeviceID: h.DeviceID, Dir: h.Dir, Line: h.Line, Truncated: h.Truncated, Spans: h.Spans, Live: h.Live}
		if h.Context != nil {
			r.Before, r.After = h.Context.Before, h.Context.After
		}
		out.Results = append(out.Results, r)
	}
	return out
}

func (s *Service) webSearch(w http.ResponseWriter, r *http.Request) {
	if err := s.allow(authz.PrincipalOf(r.Context()), "logs.search", "logs"); err != nil {
		restx.WriteError(w, err)
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, webSearchMaxBody)
	}
	var req webSearchRequest
	if !restx.Decode(w, r, &req, false) {
		return
	}
	res, err := s.searcher.Run(r.Context(), clientKey(r), req.toQuery())
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, toWebSearch(res))
}

// webBookmark adds the web's t_ms offset to a replay bookmark.
type webBookmark struct {
	replay.BookmarkMark
	TMS int64 `json:"t_ms"`
}

// webMetaResponse is replay.Metadata plus the web's size and t_ms names.
type webMetaResponse struct {
	replay.Metadata
	Size      int64         `json:"size"`
	Bookmarks []webBookmark `json:"bookmarks"`
}

func (s *Service) webMeta(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.allow(authz.PrincipalOf(r.Context()), "replay.read", "session:"+id); err != nil {
		restx.WriteError(w, err)
		return
	}
	md, err := s.store.Meta(r.Context(), id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	out := webMetaResponse{Metadata: md, Size: md.SizeBytes, Bookmarks: make([]webBookmark, 0, len(md.Bookmarks))}
	for _, b := range md.Bookmarks {
		out.Bookmarks = append(out.Bookmarks, webBookmark{BookmarkMark: b, TMS: b.OffsetMS})
	}
	restx.WriteJSON(w, http.StatusOK, out)
}

// webFrame is a replay frame with base64 data under data_b64.
type webFrame struct {
	TMS     float64                 `json:"t_ms"`
	Dir     contracts.Direction     `json:"dir"`
	Source  contracts.Source        `json:"source,omitempty"`
	DataB64 string                  `json:"data_b64"`
	Event   *contracts.SessionEvent `json:"event,omitempty"`
}

type webFramesResponse struct {
	SessionID  string     `json:"session_id"`
	Start      time.Time  `json:"start,omitzero"`
	Frames     []webFrame `json:"frames"`
	NextMS     *int64     `json:"next_ms,omitempty"`
	Done       bool       `json:"done"`
	NextCursor string     `json:"next_cursor,omitempty"`
}

// parseMS parses a non-negative millisecond offset; fractions (the web
// engine sends tail+1 of a float t_ms) are floored.
func parseMS(r *http.Request, k string) (int64, error) {
	v := r.URL.Query().Get(k)
	if v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) || f > 1e15 {
		return 0, restx.InvalidField(k, "must be a non-negative number of milliseconds")
	}
	return int64(math.Floor(f)), nil
}

func parseBool(r *http.Request, k string) (bool, error) {
	v := r.URL.Query().Get(k)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, restx.InvalidField(k, "must be a boolean")
	}
	return b, nil
}

func (s *Service) webFrames(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.allow(authz.PrincipalOf(r.Context()), "replay.read", "session:"+id); err != nil {
		restx.WriteError(w, err)
		return
	}
	req := replay.FramesRequest{Cursor: r.URL.Query().Get("cursor")}
	var err error
	var maxBytes int64
	if req.FromMS, err = parseMS(r, "from_ms"); err == nil {
		if req.ToMS, err = parseMS(r, "to_ms"); err == nil {
			if maxBytes, err = parseMS(r, "max_bytes"); err == nil {
				if req.IncludeTX, err = parseBool(r, "tx"); err == nil {
					req.IncludeEvents, err = parseBool(r, "events")
				}
			}
		}
	}
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	if maxBytes > math.MaxInt32 {
		restx.WriteError(w, restx.InvalidField("max_bytes", "out of range"))
		return
	}
	req.MaxBytes = int(maxBytes)
	page, err := s.store.Frames(r.Context(), id, req)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, toWebFrames(page, req.Cursor != ""))
}

// toWebFrames converts a page. The web continues with integer from_ms =
// next_ms, so a page that stopped early is cut at a millisecond boundary:
// frames in the last millisecond are dropped and next_ms is that
// millisecond, so the next page starts with them (no loss, no duplicate).
// Only when one millisecond alone fills a page does next_ms skip past it.
// With a cursor request the page is returned whole (the client uses
// next_cursor).
func toWebFrames(p replay.FramesPage, cursorMode bool) webFramesResponse {
	frames := p.Frames
	var next *int64
	if n := len(frames); n > 0 {
		lastMS := int64(math.Floor(frames[n-1].TMS))
		nm := lastMS + 1
		if !p.EOF && !cursorMode {
			k := n
			for k > 0 && int64(math.Floor(frames[k-1].TMS)) == lastMS {
				k--
			}
			if k > 0 {
				frames, nm = frames[:k], lastMS
			}
		}
		next = &nm
	}
	out := webFramesResponse{SessionID: p.SessionID, Start: p.Start, Frames: make([]webFrame, 0, len(frames)),
		NextMS: next, Done: p.EOF, NextCursor: p.NextCursor}
	if len(frames) != len(p.Frames) {
		out.NextCursor = "" // the cursor points past the dropped frames
	}
	for _, f := range frames {
		out.Frames = append(out.Frames, webFrame{TMS: f.TMS, Dir: f.Dir, Source: f.Source,
			DataB64: base64.StdEncoding.EncodeToString(f.Data), Event: f.Event})
	}
	return out
}
