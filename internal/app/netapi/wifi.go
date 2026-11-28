package netapi

// Wi-Fi client routes and passphrase handling.
//
// Public /api/v1/network/wifi/* maps 1:1 onto /agent/v1/network/wifi/*.
// Requests that create or update a Wi-Fi client profile, the roaming
// (fallback AP) settings, a wifiap or a service-ap may carry either
// "passphrase_ref" (a vault secret id/reference) or a one-time plaintext
// "passphrase". A plaintext is first stored in the vault (kind wifi_psk)
// and replaced by the returned ref; a ref is resolved through the
// SecretResolver. The plaintext reaches the agent only inside the agent
// request body. Every byte slice that held it is zeroed once the agent
// exchange is over. Responses (including agent error envelopes) on all of
// these routes are scrubbed: passphrase/psk-like keys are removed and
// replaced by has_passphrase, the ref of a write is injected as
// passphrase_ref, and any verbatim occurrence of the plaintext is redacted.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// SecretWriter stores a new vault secret and returns its id (the wiring's
// vault putter satisfies it).
type SecretWriter interface {
	PutSecret(ctx context.Context, name, kind string, value []byte) (id string, err error)
}

// SecretResolver returns a copy of a secret's plaintext by reference; the
// caller zeroes it (*adminapi.Resolver satisfies it).
type SecretResolver interface {
	Bytes(ctx context.Context, ref string) ([]byte, error)
}

// Wi-Fi limits and names.
const (
	// MaxWifiBulk bounds the items of one bulk profile request.
	MaxWifiBulk = 64
	// maxScrubBody bounds a buffered (scrubbed) agent success response.
	maxScrubBody = 4 << 20
	// secretKindWiFi is the vault kind of stored passphrases.
	secretKindWiFi = "wifi_psk"
	redacted       = "[redacted]"
)

// secretMode selects request passphrase handling for a route.
type secretMode int

const (
	secretNone secretMode = iota
	secretOne             // one object (top level plus nested AP objects)
	secretBulk            // array of objects, or {items|profiles:[...]}
)

// sensitiveKeys are removed from every scrubbed response object.
var sensitiveKeys = []string{"passphrase", "psk", "wpa_psk", "wpa_passphrase", "sae_password", "password"}

// nestedSecretKeys are object members that may themselves carry an AP
// passphrase (roaming fallback AP, service-ap).
var nestedSecretKeys = []string{"ap", "fallback_ap", "fallback"}

// wifiRoutes returns the Wi-Fi client routes (agent /network/wifi).
func wifiRoutes() []route {
	const nr, nw = ActNetworkRead, ActNetworkWrite
	rev := []string{"revert_after"}
	b := "/network/wifi"
	r := func(method, p, action string) route {
		return route{method: method, public: b + p, agent: b + p, action: action, scrub: true}
	}
	withID := func(rt route) route { rt.id = "id"; return rt }
	withBody := func(rt route) route { rt.body = true; return rt }
	withQuery := func(rt route, q []string) route { rt.query = q; return rt }
	withSecret := func(rt route, m secretMode) route { rt.secrets, rt.keepRef = m, true; return rt }
	return []route{
		r("GET", "/interfaces", nr),
		withQuery(r("GET", "/scan", nr), []string{"iface", "interface"}),
		withBody(r("POST", "/scan", nw)),
		withQuery(r("GET", "/status", nr), []string{"iface", "interface"}),
		r("GET", "/profiles", nr),
		withSecret(withBody(r("POST", "/profiles", nw)), secretOne),
		withSecret(withBody(r("POST", "/profiles/bulk", nw)), secretBulk),
		withQuery(withBody(r("PUT", "/profiles/order", nw)), rev),
		withID(r("GET", "/profiles/{id}", nr)),
		withQuery(withSecret(withID(withBody(r("PUT", "/profiles/{id}", nw))), secretOne), rev),
		withQuery(withSecret(withID(withBody(r("PATCH", "/profiles/{id}", nw))), secretOne), rev),
		withQuery(withID(r("DELETE", "/profiles/{id}", nw)), rev),
		withQuery(withID(withBody(r("POST", "/profiles/{id}/connect", nw))), rev),
		withQuery(withID(withBody(r("POST", "/profiles/{id}/disconnect", nw))), rev),
		r("GET", "/roaming", nr),
		withQuery(withSecret(withBody(r("PUT", "/roaming", nw)), secretOne), rev),
	}
}

// secretCall tracks the plaintext-bearing buffers of one request.
type secretCall struct {
	wipe   [][]byte // zeroed by done
	plains [][]byte // plaintexts (and their JSON-escaped forms) to redact
	refs   []string // per item: the ref used ("" = no passphrase)
	stored []string // refs created in the vault by this request
	bulk   bool
	any    bool // a passphrase was forwarded
}

func (sc *secretCall) track(b []byte) []byte { sc.wipe = append(sc.wipe, b); return b }

// done zeroes every tracked buffer.
func (sc *secretCall) done() {
	for _, b := range sc.wipe {
		clear(b)
	}
	sc.wipe, sc.plains = nil, nil
}

// applySecrets rewrites body b for rt (see package comment). It returns b
// unchanged when no passphrase field is present.
func (h *Handler) applySecrets(ctx context.Context, rt route, r *http.Request, b []byte, sc *secretCall) ([]byte, error) {
	sc.track(b)
	trim := bytes.TrimSpace(b)
	label := r.PathValue("id")
	if rt.secrets == secretBulk {
		sc.bulk = true
		return h.applyBulk(ctx, rt, trim, label, sc)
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

func (h *Handler) applyBulk(ctx context.Context, rt route, trim []byte, label string, sc *secretCall) ([]byte, error) {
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
		for _, k := range []string{"items", "profiles"} {
			if raw, ok := top[k]; ok {
				itemsKey = k
				sc.track(raw)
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
		return nil, restx.InvalidField("items", "at most 64 profiles per bulk request")
	}
	changed := false
	if top != nil {
		c, _, err := h.processObject(ctx, rt, top, label, sc)
		if err != nil {
			return nil, err
		}
		changed = c
	}
	sc.refs = make([]string, len(items))
	for i, it := range items {
		m, err := decodeObject(it, sc)
		if err != nil {
			return nil, restx.InvalidField("items", "every item must be a JSON object")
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

// processObject handles passphrase/passphrase_ref in m (and in nested AP
// objects). changed reports whether m must be re-encoded; ref is the ref
// used for m's own passphrase.
func (h *Handler) processObject(ctx context.Context, rt route, m map[string]json.RawMessage, label string, sc *secretCall) (changed bool, ref string, err error) {
	if _, ok := m["has_passphrase"]; ok { // response-only field
		delete(m, "has_passphrase")
		changed = true
	}
	for _, k := range nestedSecretKeys {
		raw, ok := m[k]
		if !ok || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
			continue
		}
		nm, err := decodeObject(raw, sc)
		if err != nil {
			return false, "", err
		}
		c, _, err := h.processObject(ctx, rt, nm, label, sc)
		if err != nil {
			return false, "", err
		}
		if c {
			m[k] = sc.track(encodeObject(nm))
			changed = true
		}
	}
	rawP, hasP := m["passphrase"]
	rawR, hasR := m["passphrase_ref"]
	hasP = hasP && !isNull(rawP)
	hasR = hasR && !isNull(rawR)
	if !rt.keepRef {
		if _, ok := m["passphrase_ref"]; ok {
			delete(m, "passphrase_ref")
			changed = true
		}
	}
	if !hasP && !hasR {
		return changed, "", nil
	}
	if hasP && hasR {
		return false, "", restx.InvalidField("passphrase", "give either passphrase or passphrase_ref")
	}
	if h.d.Secrets == nil || h.d.SecretResolver == nil {
		return false, "", unavailable("vault", "secrets vault not configured")
	}
	var plain []byte
	if hasP {
		p, err := unquoteBytes(rawP)
		if err != nil {
			return false, "", restx.InvalidField("passphrase", "must be a string")
		}
		plain = sc.track(p)
		if label == "" {
			label = labelFrom(m)
		}
		id, err := h.d.Secrets.PutSecret(ctx, vaultName(rt, label), secretKindWiFi, plain)
		if err != nil {
			h.log.Warn("wifi passphrase not stored", "route", rt.method+" "+rt.public, "err", err)
			return false, "", vaultError(err, "passphrase")
		}
		ref = id
		sc.stored = append(sc.stored, id)
	} else {
		if err := json.Unmarshal(rawR, &ref); err != nil {
			return false, "", restx.InvalidField("passphrase_ref", "must be a non-empty string")
		}
		// Refs are bare vault ids; accept the legacy "vault:<id>" form.
		ref = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ref), "vault:"))
		if ref == "" {
			return false, "", restx.InvalidField("passphrase_ref", "must be a non-empty string")
		}
		p, err := h.d.SecretResolver.Bytes(ctx, ref)
		if err != nil {
			clear(p)
			return false, "", vaultError(err, "passphrase_ref")
		}
		plain = sc.track(p)
	}
	q := sc.track(quoteBytes(plain))
	sc.plains = append(sc.plains, plain, q[1:len(q)-1])
	m["passphrase"] = q
	if rt.keepRef {
		rb, _ := json.Marshal(ref)
		m["passphrase_ref"] = rb
	}
	sc.any = true
	return true, ref, nil
}

// vaultError maps a vault failure without exposing vault internals.
func vaultError(err error, field string) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var ce *contracts.Error
	if errors.As(err, &ce) {
		switch ce.Code {
		case contracts.ErrNotFound:
			return restx.InvalidField(field, "secret not found")
		case contracts.ErrInvalid, contracts.ErrConflict, contracts.ErrResourceLimit, contracts.ErrForbidden:
			return &contracts.Error{Code: ce.Code, Message: "vault: " + ce.Message, Details: map[string]any{"field": field}}
		}
	}
	return unavailable("vault", "secret unavailable")
}

// labelFrom picks a human label for the vault name from an object.
func labelFrom(m map[string]json.RawMessage) string {
	for _, k := range []string{"id", "name", "ssid"} {
		var s string
		if raw, ok := m[k]; ok && json.Unmarshal(raw, &s) == nil && s != "" {
			return s
		}
	}
	return ""
}

// vaultName builds a unique, bounded vault secret name.
func vaultName(rt route, label string) string {
	scope := "wifi-client"
	switch {
	case strings.HasPrefix(rt.public, "/services/"):
		scope = strings.TrimPrefix(rt.public, "/services/")
		if i := strings.IndexByte(scope, '/'); i >= 0 {
			scope = scope[:i]
		}
	case strings.HasSuffix(rt.public, "/roaming"):
		scope = "wifi-roaming"
	}
	var sb strings.Builder
	for _, r := range label {
		if sb.Len() >= 64 {
			break
		}
		if r >= 0x20 && r != 0x7f && r != utf8.RuneError {
			sb.WriteRune(r)
		}
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	n := "wifi:" + scope + ":"
	if sb.Len() > 0 {
		n += sb.String() + ":"
	}
	return n + hex.EncodeToString(rnd[:])
}

// unquoteBytes decodes a JSON string literal into a new byte slice without
// creating a Go string.
func unquoteBytes(raw []byte) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, errors.New("not a string")
	}
	s := raw[1 : len(raw)-1]
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			if c < 0x20 || c == '"' {
				return nil, errors.New("invalid string")
			}
			out = append(out, c)
			continue
		}
		i++
		if i >= len(s) {
			return nil, errors.New("invalid escape")
		}
		switch s[i] {
		case '"', '\\', '/':
			out = append(out, s[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, n, ok := hex4(s[i+1:])
			if !ok {
				return nil, errors.New("invalid escape")
			}
			i += n
			if r >= 0xD800 && r < 0xDC00 && i+2 < len(s) && s[i+1] == '\\' && s[i+2] == 'u' {
				if r2, n2, ok := hex4(s[i+3:]); ok && r2 >= 0xDC00 && r2 < 0xE000 {
					r = (r-0xD800)<<10 + (r2 - 0xDC00) + 0x10000
					i += 2 + n2
				}
			}
			out = utf8.AppendRune(out, r)
		default:
			return nil, errors.New("invalid escape")
		}
	}
	return out, nil
}

func hex4(s []byte) (rune, int, bool) {
	if len(s) < 4 {
		return 0, 0, false
	}
	var r rune
	for _, c := range s[:4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			r |= rune(c - 'A' + 10)
		default:
			return 0, 0, false
		}
	}
	return r, 4, true
}

// quoteBytes encodes p as a JSON string literal into an exactly sized slice.
func quoteBytes(p []byte) []byte {
	const hexd = "0123456789abcdef"
	n := 2
	for _, c := range p {
		switch {
		case c == '"' || c == '\\':
			n += 2
		case c < 0x20:
			n += 6
		default:
			n++
		}
	}
	out := make([]byte, 0, n)
	out = append(out, '"')
	for _, c := range p {
		switch {
		case c == '"' || c == '\\':
			out = append(out, '\\', c)
		case c < 0x20:
			out = append(out, '\\', 'u', '0', '0', hexd[c>>4], hexd[c&0xF])
		default:
			out = append(out, c)
		}
	}
	return append(out, '"')
}

// encodeObject writes m with sorted keys into an exactly sized slice (no
// intermediate buffers that could keep a plaintext copy).
func encodeObject(m map[string]json.RawMessage) []byte {
	keys := make([]string, 0, len(m))
	qk := make(map[string][]byte, len(m))
	n := 2
	for k, v := range m {
		keys = append(keys, k)
		q, _ := json.Marshal(k)
		qk[k] = q
		n += len(q) + 1 + len(v) + 1
	}
	slices.Sort(keys)
	out := make([]byte, 0, n)
	out = append(out, '{')
	for i, k := range keys {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, qk[k]...)
		out = append(out, ':')
		out = append(out, bytes.TrimSpace(m[k])...)
	}
	return append(out, '}')
}

// encodeArray writes items as a JSON array into an exactly sized slice.
func encodeArray(items []json.RawMessage) []byte {
	n := 2
	for _, it := range items {
		n += len(it) + 1
	}
	out := make([]byte, 0, n)
	out = append(out, '[')
	for i, it := range items {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, bytes.TrimSpace(it)...)
	}
	return append(out, ']')
}

// redactPlain replaces every verbatim plaintext occurrence in b.
func redactPlain(b []byte, sc *secretCall) []byte {
	if sc == nil {
		return b
	}
	for _, p := range sc.plains {
		if len(p) >= 4 && bytes.Contains(b, p) {
			b = bytes.ReplaceAll(b, p, []byte(redacted))
		}
	}
	return b
}

// scrubValue removes sensitive keys from every object in v, recording
// has_passphrase where one was set.
func scrubValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		had := false
		for _, k := range sensitiveKeys {
			if x, ok := t[k]; ok {
				if x != nil && x != "" && x != false {
					had = true
				}
				delete(t, k)
			}
		}
		if had {
			if _, ok := t["has_passphrase"]; !ok {
				t["has_passphrase"] = true
			}
		}
		for k, x := range t {
			t[k] = scrubValue(x)
		}
		return t
	case []any:
		for i, x := range t {
			t[i] = scrubValue(x)
		}
		return t
	}
	return v
}

// injectRefs records the refs of a write in the (scrubbed) response.
func injectRefs(v any, sc *secretCall) {
	if sc == nil || !sc.any {
		return
	}
	set := func(x any, ref string) {
		if m, ok := x.(map[string]any); ok && ref != "" {
			if _, ok := m["passphrase_ref"]; !ok {
				m["passphrase_ref"] = ref
			}
			m["has_passphrase"] = true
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
		set(x, sc.refs[i])
	}
}

// relayScrubbed buffers (bounded), scrubs and writes an agent response.
func (h *Handler) relayScrubbed(w http.ResponseWriter, resp *http.Response, sc *secretCall) {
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
	for _, k := range forwardedResponseHeaders {
		if k == "Content-Length" || k == "Content-Type" {
			continue
		}
		if v := resp.Header.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if len(bytes.TrimSpace(b)) == 0 || resp.StatusCode == http.StatusNoContent {
		w.WriteHeader(resp.StatusCode)
		return
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrInternal, Message: "invalid agent response"})
		return
	}
	v = scrubValue(v)
	injectRefs(v, sc)
	restx.WriteJSON(w, resp.StatusCode, v)
}

// relayScrubbedError relays an agent error with secrets removed.
func (h *Handler) relayScrubbedError(w http.ResponseWriter, resp *http.Response, sc *secretCall) {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	b = redactPlain(b, sc)
	var env struct {
		Error *contracts.Error `json:"error"`
	}
	var ce *contracts.Error
	if dec := json.NewDecoder(bytes.NewReader(b)); dec.Decode(&env) == nil && env.Error != nil && env.Error.Code != "" {
		ce = env.Error
	} else {
		ce = agentclient.ErrorFrom(resp.StatusCode, resp.Status, b)
	}
	if ce.Details != nil {
		if d, ok := scrubValue(map[string]any(ce.Details)).(map[string]any); ok {
			ce.Details = d
		}
	}
	addStoredRefs(ce, sc)
	if v := resp.Header.Get("Retry-After"); v != "" {
		w.Header().Set("Retry-After", v)
	}
	restx.WriteJSON(w, resp.StatusCode, map[string]*contracts.Error{"error": ce})
}

// addStoredRefs tells the client which vault secrets this request created,
// so a retry can use the ref instead of storing the plaintext again.
func addStoredRefs(ce *contracts.Error, sc *secretCall) {
	if sc == nil || len(sc.stored) == 0 {
		return
	}
	if ce.Details == nil {
		ce.Details = map[string]any{}
	}
	if sc.bulk {
		ce.Details["passphrase_refs"] = sc.refs
	} else {
		ce.Details["passphrase_ref"] = sc.stored[0]
	}
}

// withStoredRefs adds the refs created by sc to a *contracts.Error (as a
// copy); other errors are returned unchanged.
func withStoredRefs(err error, sc *secretCall) error {
	var ce *contracts.Error
	if sc == nil || len(sc.stored) == 0 || !errors.As(err, &ce) {
		return err
	}
	out := *ce
	out.Details = make(map[string]any, len(ce.Details)+1)
	for k, v := range ce.Details {
		out.Details[k] = v
	}
	addStoredRefs(&out, sc)
	return &out
}
