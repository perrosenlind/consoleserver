package netapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// SecretReplacer is optionally implemented by the Deps.Secrets writer: it
// creates or replaces the secret called name and returns its id. It is used
// for AP-profile passphrases, which live under the deterministic vault name
// "wifiap-profile:<profile id>" (see APSecretName). Without it a second
// passphrase for the same profile fails with 409.
type SecretReplacer interface {
	ReplaceSecret(ctx context.Context, name, kind string, value []byte) (id string, err error)
}

// FallbackUIStore keeps the app-side opt-in to serve the web/REST/MCP UI on
// the Wi-Fi fallback AP address. The agent has no such setting (its
// FallbackConfig rejects unknown fields), so netapi strips "serve_ui" from
// roaming updates, stores it here, and adds it to roaming responses.
type FallbackUIStore interface {
	FallbackServeUI(ctx context.Context) (bool, error)
	SetFallbackServeUI(ctx context.Context, on bool) error
}

// Wi-Fi limits and names.
const (
	// MaxWifiBulk bounds the items of one bulk profile request (the agent
	// accepts 1..32).
	MaxWifiBulk = 32
	// maxScrubBody bounds a buffered (scrubbed) agent response.
	maxScrubBody = 4 << 20
	// secretKindWiFi is the vault kind of stored passphrases.
	secretKindWiFi = "wifi_psk"
	redacted       = "[redacted]"
	// wifiTxPrefix marks Wi-Fi transaction ids (wificlient "wtx-…").
	wifiTxPrefix = "wtx-"
)

// APSecretName is the vault name of an AP profile's passphrase. The
// agent's SecretSource contract is keyed by the AP profile id, so a bridge
// can resolve it as the reference "name:" + APSecretName(id).
func APSecretName(profileID string) string { return "wifiap-profile:" + profileID }

// secretMode selects request passphrase handling for a route.
type secretMode int

const (
	secretNone secretMode = iota
	secretOne             // one JSON object
	secretBulk            // {profiles|items:[…]} or a bare array
)

// apMode says where the AP profile id of a secret-bearing route comes from.
type apMode int

const (
	apNone    apMode = iota
	apPath           // the {id} path value
	apRoaming        // body fallback.ap_profile
)

// sensitiveKeys are removed from every scrubbed response object.
var sensitiveKeys = []string{"passphrase", "ap_passphrase", "psk", "wpa_psk", "wpa_passphrase", "sae_password", "password"}

// wifiRoutes returns the Wi-Fi client routes (agent wificlient, API.md
// "Wi-Fi client profiles").
func wifiRoutes() []route {
	const nr, nw = ActNetworkRead, ActNetworkWrite
	rev := []string{"revert_after"}
	b := "/network/wifi"
	r := func(method, p, action string) route {
		return route{method: method, public: b + p, agent: b + p, action: action, scrub: true}
	}
	withID := func(rt route) route { rt.id = "id"; return rt }
	withBody := func(rt route) route { rt.body = true; return rt }
	withQuery := func(rt route, q ...string) route { rt.query, rt.rawQuery = q, true; return rt }
	withSecret := func(rt route, m secretMode) route { rt.secrets = m; return rt }
	roam := withQuery(withSecret(withBody(r("PUT", "/roaming", nw)), secretOne), rev...)
	roam.secretKey, roam.ap, roam.autoLookup, roam.roaming = "ap_passphrase", apRoaming, true, true
	roamGet := r("GET", "/roaming", nr)
	roamGet.roaming = true
	return []route{
		r("GET", "/interfaces", nr),
		withQuery(r("GET", "/scan", nr), "interface", "rescan"),
		r("GET", "/status", nr),
		r("GET", "/profiles", nr),
		withSecret(withBody(r("POST", "/profiles", nw)), secretOne),
		withSecret(withBody(r("POST", "/profiles/bulk", nw)), secretBulk),
		r("GET", "/profiles/export", nr),
		withBody(r("PUT", "/profiles/order", nw)),
		withID(r("GET", "/profiles/{id}", nr)),
		withSecret(withID(withBody(r("PUT", "/profiles/{id}", nw))), secretOne),
		withQuery(withID(r("DELETE", "/profiles/{id}", nw)), rev...),
		withID(withBody(r("POST", "/profiles/{id}/connect", nw))),
		withID(withBody(r("POST", "/profiles/{id}/disconnect", nw))),
		withSecret(withID(withBody(r("POST", "/profiles/{id}/adopt", nw))), secretOne),
		roamGet,
		roam,
		r("GET", "/transactions", nr),
		withID(r("GET", "/transactions/{id}", nr)),
		withID(r("POST", "/transactions/{id}/confirm", nw)),
		withID(r("POST", "/transactions/{id}/revert", nw)),
	}
}

// apProfileRoutes returns the wifiap profile routes (agent
// /services/wifiap/profiles) plus the settings-UI aliases
// /services/wifiap/{id}[/activate|/deactivate].
func apProfileRoutes() []route {
	const sr, sw = ActServicesRead, ActServicesWrite
	b := "/services/wifiap/profiles"
	put := func(public string) route {
		return route{method: "PUT", public: public, agent: b + "/{id}", action: sw, id: "id", body: true, scrub: true,
			secrets: secretOne, dropSecret: true, ap: apPath}
	}
	act := func(public string) route {
		return route{method: "POST", public: public, agent: b + "/{id}/activate", action: sw, id: "id", body: true, scrub: true,
			secrets: secretOne, ap: apPath, autoLookup: true}
	}
	deact := func(public string) route {
		return route{method: "POST", public: public, agent: b + "/{id}/deactivate", action: sw, id: "id", scrub: true}
	}
	return []route{
		{method: "GET", public: b, agent: b, action: sr, scrub: true},
		{method: "GET", public: b + "/{id}", agent: b + "/{id}", action: sr, id: "id", scrub: true},
		put(b + "/{id}"),
		{method: "DELETE", public: b + "/{id}", agent: b + "/{id}", action: sw, id: "id", scrub: true},
		act(b + "/{id}/activate"),
		deact(b + "/{id}/deactivate"),
		put("/services/wifiap/{id}"),
		act("/services/wifiap/{id}/activate"),
		deact("/services/wifiap/{id}/deactivate"),
	}
}

// secretKeys returns the plaintext, ref and has_ field names of rt.
func (rt route) secretKeys() (pk, rk, hk string) {
	pk = rt.secretKey
	if pk == "" {
		pk = "passphrase"
	}
	return pk, pk + "_ref", "has_" + pk
}

// secretCall tracks the plaintext-bearing buffers of one request.
type secretCall struct {
	wipe    [][]byte // zeroed by done
	plains  [][]byte // plaintexts (and their JSON-escaped forms) to redact
	refs    []string // per item: the ref used ("" = none or name lookup)
	stored  []string // refs created in the vault by this request
	bulk    bool
	any     bool  // a passphrase was handled
	serveUI *bool // roaming: serve_ui from the request
}

func (sc *secretCall) track(b []byte) []byte { sc.wipe = append(sc.wipe, b); return b }

// done zeroes every tracked buffer.
func (sc *secretCall) done() {
	for _, b := range sc.wipe {
		clear(b)
	}
	sc.wipe, sc.plains = nil, nil
}

// applySecrets rewrites body b for rt. It returns b unchanged when there is
// nothing to do.
func (h *Handler) applySecrets(ctx context.Context, rt route, r *http.Request, b []byte, sc *secretCall) ([]byte, error) {
	sc.track(b)
	trim := bytes.TrimSpace(b)
	label := r.PathValue("id")
	if rt.secrets == secretBulk {
		sc.bulk = true
		return h.applyBulk(ctx, rt, trim, sc)
	}
	m, err := decodeObject(trim, sc)
	if err != nil {
		return nil, err
	}
	changed, ref, err := h.processObject(ctx, rt, m, label, sc)
	if err != nil {
		return nil, err
	}
	sc.refs = []string{ref}
	if !changed {
		return b, nil
	}
	return sc.track(encodeObject(m)), nil
}

func (h *Handler) applyBulk(ctx context.Context, rt route, trim []byte, sc *secretCall) ([]byte, error) {
	var items []json.RawMessage
	var top map[string]json.RawMessage
	itemsKey := ""
	if len(trim) > 0 && trim[0] == '[' {
		if err := json.Unmarshal(trim, &items); err != nil {
			return nil, restx.Invalid("invalid JSON body")
		}
	} else {
		var err error
		if top, err = decodeObject(trim, sc); err != nil {
			return nil, err
		}
		for _, k := range []string{"profiles", "items"} {
			if raw, ok := top[k]; ok {
				itemsKey = k
				if err := json.Unmarshal(raw, &items); err != nil {
					return nil, restx.InvalidField(k, "must be an array of profiles")
				}
				break
			}
		}
	}
	for _, it := range items {
		sc.track(it)
	}
	if len(items) > MaxWifiBulk {
		return nil, restx.InvalidField("profiles", "at most 32 profiles per bulk request")
	}
	changed := false
	sc.refs = make([]string, len(items))
	for i, it := range items {
		m, err := decodeObject(it, sc)
		if err != nil {
			return nil, restx.InvalidField("profiles", "every item must be a JSON object")
		}
		c, ref, err := h.processObject(ctx, rt, m, "", sc)
		if err != nil {
			return nil, withItem(err, i)
		}
		sc.refs[i] = ref
		if c {
			items[i] = sc.track(encodeObject(m))
			changed = true
		}
	}
	if !changed {
		return trim, nil
	}
	arr := sc.track(encodeArray(items))
	if top == nil {
		return arr, nil
	}
	top[itemsKey] = arr
	return sc.track(encodeObject(top)), nil
}

// withItem adds the failing bulk index to a contracts error.
func withItem(err error, i int) error {
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		return err
	}
	out := *ce
	out.Details = map[string]any{"item": i}
	for k, v := range ce.Details {
		out.Details[k] = v
	}
	return &out
}

// decodeObject decodes a JSON object into raw members (tracked for wiping).
func decodeObject(b []byte, sc *secretCall) (map[string]json.RawMessage, error) {
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return nil, restx.Invalid("request body must be a JSON object")
	}
	for _, v := range m {
		sc.track(v)
	}
	return m, nil
}

func isNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || string(t) == "null" || string(t) == `""`
}

// roamingFields reads fallback.ap_profile and fallback.enabled, and strips
// serve_ui (top level or inside fallback) into sc.serveUI.
func roamingFields(m map[string]json.RawMessage, sc *secretCall) (profile string, enabled, changed bool, err error) {
	takeServe := func(mm map[string]json.RawMessage) error {
		raw, ok := mm["serve_ui"]
		if !ok {
			return nil
		}
		var v bool
		if json.Unmarshal(raw, &v) != nil {
			return restx.InvalidField("serve_ui", "must be a boolean")
		}
		sc.serveUI = &v
		delete(mm, "serve_ui")
		changed = true
		return nil
	}
	if err = takeServe(m); err != nil {
		return "", false, false, err
	}
	raw, ok := m["fallback"]
	if !ok || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return "", false, changed, nil
	}
	fb := map[string]json.RawMessage{}
	if json.Unmarshal(raw, &fb) != nil {
		return "", false, false, restx.InvalidField("fallback", "must be an object")
	}
	_ = json.Unmarshal(fb["ap_profile"], &profile)
	_ = json.Unmarshal(fb["enabled"], &enabled)
	had := changed
	if err = takeServe(fb); err != nil {
		return "", false, false, err
	}
	if changed && !had {
		m["fallback"] = encodeObject(fb)
	}
	return profile, enabled, changed, nil
}

// processObject handles <key>/<key>_ref (key = passphrase or
// ap_passphrase) in m. changed reports whether m must be re-encoded; ref is
// the vault id used.
func (h *Handler) processObject(ctx context.Context, rt route, m map[string]json.RawMessage, label string, sc *secretCall) (changed bool, ref string, err error) {
	pk, rk, hk := rt.secretKeys()
	for _, k := range []string{hk, "has_passphrase"} { // response-only fields
		if _, ok := m[k]; ok {
			delete(m, k)
			changed = true
		}
	}
	profile, lookup := "", rt.autoLookup
	switch rt.ap {
	case apPath:
		profile = label
	case apRoaming:
		p, enabled, c, err := roamingFields(m, sc)
		if err != nil {
			return false, "", err
		}
		profile, lookup, changed = p, lookup && enabled, changed || c
		if sc.serveUI != nil && h.d.FallbackUI == nil {
			return false, "", unavailable("settings", "fallback UI setting store not configured")
		}
	}
	rawP, hasP := m[pk]
	rawR, hasR := m[rk]
	hasP = hasP && !isNull(rawP)
	hasR = hasR && !isNull(rawR)
	if _, ok := m[rk]; ok && !rt.keepRef {
		delete(m, rk)
		changed = true
	}
	if hasP && hasR {
		return false, "", restx.InvalidField(pk, "give either "+pk+" or "+rk)
	}
	var plain []byte
	switch {
	case hasP:
		if h.d.Secrets == nil || h.d.SecretResolver == nil {
			return false, "", unavailable("vault", "secrets vault not configured")
		}
		p, err := unquoteBytes(rawP)
		if err != nil {
			return false, "", restx.InvalidField(pk, "must be a string")
		}
		plain = sc.track(p)
		if ref, err = h.storeSecret(ctx, rt, m, label, profile, plain); err != nil {
			return false, "", vaultError(err, pk)
		}
		sc.stored = append(sc.stored, ref)
	case hasR:
		if h.d.Secrets == nil || h.d.SecretResolver == nil {
			return false, "", unavailable("vault", "secrets vault not configured")
		}
		if err := json.Unmarshal(rawR, &ref); err != nil {
			return false, "", restx.InvalidField(rk, "must be a non-empty string")
		}
		// Refs are bare vault ids; accept the legacy "vault:<id>" form.
		ref = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ref), "vault:"))
		if ref == "" {
			return false, "", restx.InvalidField(rk, "must be a non-empty string")
		}
		p, err := h.d.SecretResolver.Bytes(ctx, ref)
		if err != nil {
			clear(p)
			return false, "", vaultError(err, rk)
		}
		plain = sc.track(p)
	case lookup && profile != "" && h.d.SecretResolver != nil && !rt.dropSecret:
		// No passphrase given: use the one stored for the AP profile.
		p, err := h.d.SecretResolver.Bytes(ctx, "name:"+APSecretName(profile))
		if err != nil || len(p) == 0 {
			clear(p)
			return changed, "", nil // the agent decides (its own copy, or 400)
		}
		plain = sc.track(p)
	default:
		return changed, "", nil
	}
	q := sc.track(quoteBytes(plain))
	sc.plains = append(sc.plains, plain, q[1:len(q)-1])
	if rt.dropSecret {
		delete(m, pk) // the agent stores no passphrase for this object
	} else {
		m[pk] = q
	}
	if rt.keepRef && ref != "" {
		rb, _ := json.Marshal(ref)
		m[rk] = rb
	}
	sc.any = true
	return true, ref, nil
}

// storeSecret stores plain in the vault and returns its id. AP profile
// passphrases use the deterministic APSecretName (replaced when the writer
// supports it); everything else gets a unique name.
func (h *Handler) storeSecret(ctx context.Context, rt route, m map[string]json.RawMessage, label, profile string, plain []byte) (string, error) {
	if profile != "" {
		name := APSecretName(profile)
		if rp, ok := h.d.Secrets.(SecretReplacer); ok {
			return rp.ReplaceSecret(ctx, name, secretKindWiFi, plain)
		}
		return h.d.Secrets.PutSecret(ctx, name, secretKindWiFi, plain)
	}
	if label == "" {
		label = labelFrom(m)
	}
	id, err := h.d.Secrets.PutSecret(ctx, vaultName(rt, label), secretKindWiFi, plain)
	if err != nil {
		h.log.Warn("wifi passphrase not stored", "route", rt.method+" "+rt.public, "err", err)
	}
	return id, err
}

// injectRefs records the refs of a write in the (scrubbed) response: on the
// object itself and on a ChangeResult's "profile".
func injectRefs(v any, rt route, sc *secretCall) {
	if sc == nil || !sc.any {
		return
	}
	_, rk, hk := rt.secretKeys()
	set := func(x any, ref string) {
		m, ok := x.(map[string]any)
		if !ok {
			return
		}
		targets := []map[string]any{m}
		if p, ok := m["profile"].(map[string]any); ok {
			targets = append(targets, p)
		}
		for _, t := range targets {
			if ref != "" {
				if _, ok := t[rk]; !ok {
					t[rk] = ref
				}
			}
			t[hk] = true
		}
	}
	if !sc.bulk {
		if len(sc.refs) == 1 {
			set(v, sc.refs[0])
		}
		return
	}
	list, _ := v.([]any)
	if m, ok := v.(map[string]any); ok {
		for _, k := range []string{"items", "profiles", "results"} {
			if l, ok := m[k].([]any); ok {
				list = l
				break
			}
		}
	}
	if len(list) != len(sc.refs) {
		return
	}
	for i, x := range list {
		if sc.refs[i] != "" {
			set(x, sc.refs[i])
		}
	}
}

// injectServeUI adds the app-side serve_ui opt-in to a roaming response.
func injectServeUI(v any, on bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	m["serve_ui"] = on
	if c, ok := m["config"].(map[string]any); ok {
		if f, ok := c["fallback"].(map[string]any); ok {
			f["serve_ui"] = on
		}
	}
}

// relayScrubbed buffers (bounded), scrubs and writes an agent response.
func (h *Handler) relayScrubbed(w http.ResponseWriter, r *http.Request, resp *http.Response, rt route, sc *secretCall) {
	if resp.StatusCode >= 400 {
		h.relayScrubbedError(w, resp, sc)
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxScrubBody+1))
	if err != nil {
		restx.WriteError(w, unavailable("agent", "read agent response"))
		return
	}
	if len(b) > maxScrubBody {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrInternal, Message: "agent response too large"})
		return
	}
	b = redactPlain(b, sc)
	var v any
	if len(bytes.TrimSpace(b)) > 0 && resp.StatusCode != http.StatusNoContent {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			restx.WriteError(w, &contracts.Error{Code: contracts.ErrInternal, Message: "invalid agent response"})
			return
		}
	}
	if rt.roaming && h.d.FallbackUI != nil {
		var on bool
		if sc != nil && sc.serveUI != nil {
			on = *sc.serveUI
			if err := h.d.FallbackUI.SetFallbackServeUI(r.Context(), on); err != nil {
				restx.WriteError(w, unavailable("settings", "store serve_ui"))
				return
			}
		} else if on, err = h.d.FallbackUI.FallbackServeUI(r.Context()); err != nil {
			h.log.Warn("fallback serve_ui unreadable", "err", err)
		}
		injectServeUI(v, on)
	}
	for _, k := range forwardedResponseHeaders {
		if k == "Content-Length" || k == "Content-Type" {
			continue
		}
		if hv := resp.Header.Get(k); hv != "" {
			w.Header().Set(k, hv)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if v == nil {
		w.WriteHeader(resp.StatusCode)
		return
	}
	v = scrubValue(v)
	injectRefs(v, rt, sc)
	restx.WriteJSON(w, resp.StatusCode, v)
}

// listTransactions serves GET /api/v1/network/transactions: the pending
// interface transactions (agent /network/transactions, kind "iface") merged
// with the Wi-Fi ones (agent /network/wifi/transactions, kind "wifi").
// ?state= filters on the item state.
func (h *Handler) listTransactions(w http.ResponseWriter, r *http.Request) {
	p, ok := restx.Allow(h.d.Authz, w, r, ActNetworkRead, "")
	if !ok {
		return
	}
	if h.d.Agent == nil {
		restx.WriteError(w, errNotConfigured)
		return
	}
	ctx := h.callContext(r.Context(), p, r)
	state := r.URL.Query().Get("state")
	items := make([]any, 0, 2)
	for _, src := range []struct{ path, kind string }{
		{"/agent/v1/network/transactions", "iface"},
		{"/agent/v1/network/wifi/transactions", "wifi"},
	} {
		got, err := h.fetchPage(ctx, src.path)
		if err != nil {
			if src.kind == "wifi" && isCode(err, contracts.ErrNotFound) {
				continue // agent without Wi-Fi client support
			}
			restx.WriteError(w, err)
			return
		}
		for _, it := range got {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			if s, ok := m["state"].(string); state != "" && ok && s != state {
				continue
			}
			m["kind"] = src.kind
			items = append(items, scrubValue(m))
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	restx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// fetchPage GETs an agent Page and returns its items (bounded).
func (h *Handler) fetchPage(ctx context.Context, path string) ([]any, error) {
	ctx, cancel := context.WithTimeout(ctx, agentTimeout)
	defer cancel()
	resp, err := h.d.Agent.Do(ctx, http.MethodGet, path, nil, http.Header{"Accept": {"application/json"}}, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxScrubBody+1))
	if resp.StatusCode >= 400 {
		return nil, errorFromBody(resp, b)
	}
	if len(b) > maxScrubBody {
		return nil, &contracts.Error{Code: contracts.ErrInternal, Message: "agent response too large"}
	}
	var pg struct {
		Items []any `json:"items"`
	}
	if err := json.Unmarshal(b, &pg); err != nil {
		return nil, &contracts.Error{Code: contracts.ErrInternal, Message: "invalid agent response"}
	}
	return pg.Items, nil
}

// agentTimeout bounds one buffered agent read (transaction lists).
const agentTimeout = 30 * time.Second

// errorFromBody builds the error of an agent response with body b.
func errorFromBody(resp *http.Response, b []byte) *contracts.Error {
	var env struct {
		Error *contracts.Error `json:"error"`
	}
	if json.Unmarshal(b, &env) == nil && env.Error != nil && env.Error.Code != "" {
		return env.Error
	}
	return agentclient.ErrorFrom(resp.StatusCode, resp.Status, b)
}

// FallbackAPHost implements wiring.FallbackAP: host is the Wi-Fi fallback
// AP's own IP and ok is true only when the fallback is enabled on the agent,
// an address is known (status.fallback_address, else
// config.fallback.address) and the operator opted in (FallbackUIStore
// serve_ui). Without a FallbackUIStore it is never ok.
func (h *Handler) FallbackAPHost(ctx context.Context) (string, bool, error) {
	if h.d.Agent == nil {
		return "", false, errNotConfigured
	}
	if h.d.FallbackUI == nil {
		return "", false, nil
	}
	on, err := h.d.FallbackUI.FallbackServeUI(ctx)
	if err != nil || !on {
		return "", false, err
	}
	rs, err := h.d.Agent.WifiRoaming(ctx)
	if err != nil {
		return "", false, err
	}
	a, ok := rs.APHost()
	if !ok {
		return "", false, nil
	}
	return a.String(), true, nil
}
