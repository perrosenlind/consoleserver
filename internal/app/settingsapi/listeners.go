package settingsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Listener TLS modes accepted by the settings API.
const (
	TLSSelfSigned = "self-signed"
	TLSUploaded   = "uploaded"
	TLSACME       = "acme"
	TLSPlain      = "plain" // loopback only
)

// MaxListeners bounds the listener set.
const MaxListeners = 16

// applyTimeout bounds one ApplyListeners call made outside a request.
const applyTimeout = 30 * time.Second

// Listener is one public listener as edited by the settings UI.
type Listener struct {
	Service  string `json:"service"` // web | api | mcp
	Address  string `json:"address"` // explicit host:port
	TLS      string `json:"tls"`     // self-signed | uploaded | acme | plain
	AllowAny bool   `json:"allow_any"`
}

// ValidateListeners checks a listener set: 1..MaxListeners entries, known
// services, explicit host:port with port 1..65535, wildcard binds only with
// allow_any, plain only on loopback and no duplicate addresses.
func ValidateListeners(ls []Listener) error {
	if len(ls) == 0 {
		return restx.Invalid("at least one listener is required")
	}
	if len(ls) > MaxListeners {
		return restx.Invalid(fmt.Sprintf("at most %d listeners", MaxListeners))
	}
	seen := map[string]bool{}
	for i, l := range ls {
		f := fmt.Sprintf("listeners[%d]", i)
		switch l.Service {
		case "web", "api", "mcp":
		default:
			return restx.InvalidField(f+".service", "must be web, api or mcp")
		}
		host, port, err := net.SplitHostPort(l.Address)
		if err != nil {
			return restx.InvalidField(f+".address", "must be host:port")
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return restx.InvalidField(f+".address", "port must be 1..65535")
		}
		if server.IsWildcard(host) && !l.AllowAny {
			return restx.InvalidField(f+".address", "binding all interfaces requires allow_any; bind an explicit address instead")
		}
		if !server.IsWildcard(host) && !validHost(host) {
			return restx.InvalidField(f+".address", "invalid host")
		}
		switch l.TLS {
		case TLSSelfSigned, TLSUploaded, TLSACME:
		case TLSPlain:
			if !server.IsLoopback(host) {
				return restx.InvalidField(f+".tls", "plain HTTP is only allowed on loopback addresses")
			}
		default:
			return restx.InvalidField(f+".tls", "must be self-signed, uploaded, acme or plain")
		}
		key := strings.ToLower(l.Address)
		if seen[key] {
			return restx.InvalidField(f+".address", "duplicate address")
		}
		seen[key] = true
	}
	return nil
}

// pendingChange is a listener change awaiting confirmation.
type pendingChange struct {
	ID       string     `json:"change_id"`
	RevertAt time.Time  `json:"revert_at"`
	Previous []Listener `json:"previous"`
	Proposed []Listener `json:"proposed"`
	timer    Timer
}

// Listeners returns the persisted listener set (or Deps.InitialListeners).
func (h *Handler) Listeners(ctx context.Context) ([]Listener, error) {
	var ls []Listener
	ok, err := h.getSetting(ctx, KeyListeners, &ls)
	if err != nil {
		return nil, err
	}
	if !ok {
		ls = slices.Clone(h.d.InitialListeners)
	}
	if ls == nil {
		ls = []Listener{}
	}
	return ls, nil
}

// Bounds of the confirm_within request field.
const (
	MinConfirmWithin = 10 * time.Second
	MaxConfirmWithin = 10 * time.Minute
)

// pendingView is the wire form of a pending change inside listener
// responses ({id, revert_at}; change_id is the legacy alias).
type pendingView struct {
	ID       string    `json:"id"`
	ChangeID string    `json:"change_id"`
	RevertAt time.Time `json:"revert_at"`
}

func (p *pendingChange) view() *pendingView {
	return &pendingView{ID: p.ID, ChangeID: p.ID, RevertAt: p.RevertAt}
}

// listenersResp is GET /settings/listeners: {listeners, pending?}.
type listenersResp struct {
	Listeners []Listener   `json:"listeners"`
	Pending   *pendingView `json:"pending,omitempty"`
}

func (h *Handler) getListeners(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "listeners.read", "listeners") {
		return
	}
	ls, err := h.Listeners(r.Context())
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	out := listenersResp{Listeners: ls}
	h.lmu.Lock()
	if h.pending != nil {
		out.Pending = h.pending.view()
	}
	h.lmu.Unlock()
	restx.WriteJSON(w, http.StatusOK, out)
}

// decodeListenersPut accepts either a bare listener array (legacy) or
// {listeners, confirm_within?}. confirm_within is a Go duration string
// ("120s") or a number of seconds, bounded to MinConfirmWithin..MaxConfirmWithin;
// zero means Deps.RevertAfter.
func decodeListenersPut(w http.ResponseWriter, r *http.Request) ([]Listener, time.Duration, bool) {
	var raw json.RawMessage
	if !restx.Decode(w, r, &raw, false) {
		return nil, 0, false
	}
	strict := func(b []byte, dst any) error {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		return dec.Decode(dst)
	}
	b := bytes.TrimSpace(raw)
	if len(b) > 0 && b[0] == '[' {
		var ls []Listener
		if err := strict(b, &ls); err != nil {
			restx.WriteError(w, restx.Invalid("invalid JSON: "+err.Error()))
			return nil, 0, false
		}
		return ls, 0, true
	}
	var in struct {
		Listeners     []Listener      `json:"listeners"`
		ConfirmWithin json.RawMessage `json:"confirm_within"`
	}
	if err := strict(b, &in); err != nil {
		restx.WriteError(w, restx.Invalid("invalid JSON: "+err.Error()))
		return nil, 0, false
	}
	d, err := parseConfirmWithin(in.ConfirmWithin)
	if err != nil {
		restx.WriteError(w, err)
		return nil, 0, false
	}
	return in.Listeners, d, true
}

func parseConfirmWithin(raw json.RawMessage) (time.Duration, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return 0, nil
	}
	bad := restx.InvalidField("confirm_within", fmt.Sprintf("must be a duration between %s and %s", MinConfirmWithin, MaxConfirmWithin))
	var d time.Duration
	var s string
	var n float64
	switch {
	case json.Unmarshal(t, &s) == nil:
		if s == "" {
			return 0, nil
		}
		v, err := time.ParseDuration(s)
		if err != nil {
			return 0, bad
		}
		d = v
	case json.Unmarshal(t, &n) == nil:
		if n > MaxConfirmWithin.Seconds() || n < 0 {
			return 0, bad
		}
		d = time.Duration(n * float64(time.Second))
	default:
		return 0, bad
	}
	if d < MinConfirmWithin || d > MaxConfirmWithin {
		return 0, bad
	}
	return d, nil
}

func (h *Handler) putListeners(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "listeners.update", "listeners") {
		return
	}
	ls, within, ok := decodeListenersPut(w, r)
	if !ok {
		return
	}
	if within == 0 {
		within = h.d.RevertAfter
	}
	if err := ValidateListeners(ls); err != nil {
		restx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if h.pending != nil {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrConflict, Message: "a listener change is pending confirmation",
			Details: map[string]any{"change_id": h.pending.ID, "id": h.pending.ID}})
		return
	}
	prev, err := h.Listeners(ctx)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	if h.d.Listeners == nil {
		if err := h.d.DB.Settings().Set(ctx, KeyListeners, ls); err != nil {
			restx.WriteError(w, err)
			return
		}
		h.log.Info("listeners persisted; restart required", "count", len(ls))
		restx.WriteJSON(w, http.StatusOK, map[string]any{"listeners": ls, "restart_required": true})
		return
	}
	local, _ := ctx.Value(http.LocalAddrContextKey).(net.Addr)
	affected := affectsLocal(prev, ls, local)
	if err := h.d.Listeners.ApplyListeners(ctx, ls); err != nil {
		h.log.Warn("apply listeners failed", "err", err)
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrUnavailable, Message: "applying listeners failed",
			Details: map[string]any{"component": "listeners"}})
		return
	}
	if err := h.d.DB.Settings().Set(ctx, KeyListeners, ls); err != nil {
		h.reapply(prev)
		restx.WriteError(w, err)
		return
	}
	if !affected {
		h.log.Info("listeners applied", "count", len(ls))
		restx.WriteJSON(w, http.StatusOK, map[string]any{"listeners": ls, "restart_required": false})
		return
	}
	p := &pendingChange{ID: db.NewID(), RevertAt: h.d.Now().Add(within).UTC(), Previous: prev, Proposed: ls}
	p.timer = h.d.AfterFunc(within, func() { h.revert(p.ID) })
	h.pending = p
	h.log.Info("listener change pending confirmation", "change_id", p.ID, "revert_at", p.RevertAt)
	restx.WriteJSON(w, http.StatusAccepted, map[string]any{"change_id": p.ID, "requires_confirm": true,
		"revert_at": p.RevertAt, "listeners": ls, "pending": p.view()})
}

// reapply restores ls on the running server after a failed change.
func (h *Handler) reapply(ls []Listener) {
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	if err := h.d.Listeners.ApplyListeners(ctx, ls); err != nil {
		h.log.Error("re-applying previous listeners failed", "err", err)
	}
}

// revert is the auto-revert timer callback for change id.
func (h *Handler) revert(id string) {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	p := h.pending
	if p == nil || p.ID != id {
		return
	}
	h.log.Warn("listener change not confirmed; reverting", "change_id", id)
	h.revertLocked(p)
}

// revertLocked (h.lmu held) drops the pending change p and restores its
// previous listener set on the running server and in the settings.
func (h *Handler) revertLocked(p *pendingChange) {
	h.pending = nil
	p.timer.Stop()
	h.reapply(p.Previous)
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	if err := h.d.DB.Settings().Set(ctx, KeyListeners, p.Previous); err != nil {
		h.log.Error("persisting reverted listeners failed", "err", err)
	}
}

func (h *Handler) getPending(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "listeners.read", "listeners") {
		return
	}
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if h.pending == nil {
		restx.WriteJSON(w, http.StatusOK, map[string]any{"pending": nil})
		return
	}
	restx.WriteJSON(w, http.StatusOK, map[string]any{"pending": h.pending})
}

func (h *Handler) confirmListeners(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "listeners.confirm", "listeners") {
		return
	}
	id, ok := decodeChangeID(w, r)
	if !ok {
		return
	}
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if h.pending == nil || h.pending.ID != id {
		restx.WriteError(w, restx.NotFound("listener change", id))
		return
	}
	// ADR-026: the confirmation must arrive through a new listener, proving
	// the new set is reachable (a keep-alive connection to the old address
	// proves nothing).
	if !arrivedOn(h.pending.Proposed, r) {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrConflict,
			Message: "confirm through one of the new listener addresses",
			Details: map[string]any{"change_id": id}})
		return
	}
	h.pending.timer.Stop()
	ls := h.pending.Proposed
	h.pending = nil
	h.log.Info("listener change confirmed", "change_id", id)
	restx.WriteJSON(w, http.StatusOK, map[string]any{"confirmed": true, "change_id": id, "id": id, "listeners": ls})
}

// decodeChangeID reads {id} (or the legacy {change_id}) from a confirm or
// revert body.
func decodeChangeID(w http.ResponseWriter, r *http.Request) (string, bool) {
	var in struct {
		ID       string `json:"id"`
		ChangeID string `json:"change_id"`
	}
	if !restx.Decode(w, r, &in, false) {
		return "", false
	}
	if in.ID != "" && in.ChangeID != "" && in.ID != in.ChangeID {
		restx.WriteError(w, restx.InvalidField("id", "id and change_id differ"))
		return "", false
	}
	if in.ID == "" {
		in.ID = in.ChangeID
	}
	return in.ID, true
}

// revertListeners is POST /settings/listeners/revert {id}: it re-applies the
// previous listener set at once. Unlike confirm it may arrive on any
// listener (reverting never strands the operator).
func (h *Handler) revertListeners(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "listeners.update", "listeners") {
		return
	}
	id, ok := decodeChangeID(w, r)
	if !ok {
		return
	}
	h.lmu.Lock()
	defer h.lmu.Unlock()
	p := h.pending
	if p == nil || p.ID != id {
		restx.WriteError(w, restx.NotFound("listener change", id))
		return
	}
	h.log.Info("listener change reverted by request", "change_id", id)
	h.revertLocked(p)
	restx.WriteJSON(w, http.StatusOK, map[string]any{"reverted": true, "id": id, "change_id": id, "listeners": p.Previous})
}

// arrivedOn reports whether r was accepted by one of the listeners in ls.
// An unknown local address does not count.
func arrivedOn(ls []Listener, r *http.Request) bool {
	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if local == nil {
		return false
	}
	lap, err := netip.ParseAddrPort(local.String())
	if err != nil {
		return false
	}
	return slices.ContainsFunc(ls, func(l Listener) bool { return servesLocal(l, lap) })
}

// affectsLocal reports whether replacing prev by next changes or removes a
// listener that may be serving local (the request's local address). An
// unknown local address is treated as affected.
func affectsLocal(prev, next []Listener, local net.Addr) bool {
	if slices.Equal(prev, next) {
		return false
	}
	if local == nil {
		return true
	}
	lap, err := netip.ParseAddrPort(local.String())
	if err != nil {
		return true
	}
	for _, l := range prev {
		if !servesLocal(l, lap) {
			continue
		}
		if !slices.Contains(next, l) {
			return true
		}
	}
	return false
}

// servesLocal reports whether listener l may have accepted a connection on
// local. Unresolvable hostnames match on port alone (conservative).
func servesLocal(l Listener, local netip.AddrPort) bool {
	host, port, err := net.SplitHostPort(l.Address)
	if err != nil {
		return false
	}
	if p, err := strconv.Atoi(port); err != nil || p != int(local.Port()) {
		return false
	}
	if server.IsWildcard(host) {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if server.IsLoopback(host) {
			return local.Addr().Unmap().IsLoopback()
		}
		return true
	}
	return ip.Unmap() == local.Addr().Unmap()
}

// validHost accepts an IP literal or a DNS hostname.
func validHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
