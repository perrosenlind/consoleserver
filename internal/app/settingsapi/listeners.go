package settingsapi

import (
	"context"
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

func (h *Handler) getListeners(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "listeners.read", "listeners") {
		return
	}
	ls, err := h.Listeners(r.Context())
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, ls)
}

func (h *Handler) putListeners(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "listeners.update", "listeners") {
		return
	}
	var ls []Listener
	if !restx.Decode(w, r, &ls, false) {
		return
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
			Details: map[string]any{"change_id": h.pending.ID}})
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
	p := &pendingChange{ID: db.NewID(), RevertAt: h.d.Now().Add(h.d.RevertAfter).UTC(), Previous: prev, Proposed: ls}
	p.timer = h.d.AfterFunc(h.d.RevertAfter, func() { h.revert(p.ID) })
	h.pending = p
	h.log.Info("listener change pending confirmation", "change_id", p.ID, "revert_at", p.RevertAt)
	restx.WriteJSON(w, http.StatusAccepted, map[string]any{"change_id": p.ID, "requires_confirm": true,
		"revert_at": p.RevertAt, "listeners": ls})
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
	h.pending = nil
	h.log.Warn("listener change not confirmed; reverting", "change_id", id)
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
	var in struct {
		ChangeID string `json:"change_id"`
	}
	if !restx.Decode(w, r, &in, false) {
		return
	}
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if h.pending == nil || h.pending.ID != in.ChangeID {
		restx.WriteError(w, restx.NotFound("listener change", in.ChangeID))
		return
	}
	// ADR-026: the confirmation must arrive through a new listener, proving
	// the new set is reachable (a keep-alive connection to the old address
	// proves nothing).
	if !arrivedOn(h.pending.Proposed, r) {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrConflict,
			Message: "confirm through one of the new listener addresses",
			Details: map[string]any{"change_id": in.ChangeID}})
		return
	}
	h.pending.timer.Stop()
	ls := h.pending.Proposed
	h.pending = nil
	h.log.Info("listener change confirmed", "change_id", in.ChangeID)
	restx.WriteJSON(w, http.StatusOK, map[string]any{"confirmed": true, "change_id": in.ChangeID, "listeners": ls})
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
