package netapi

// Wi-Fi client routes and passphrase handling.
//
// Public /api/v1/network/wifi/* maps 1:1 onto /agent/v1/network/wifi/*.
// Requests that create, update or adopt a Wi-Fi client profile, a wifiap
// / service-ap / AP profile, or the roaming settings ("ap_passphrase") may
// carry either "<key>_ref" (a bare vault id; "vault:<id>" is accepted) or a
// one-time plaintext "<key>". A plaintext is first stored in the vault
// (kind wifi_psk) and replaced by the returned ref; a ref is resolved
// through the SecretResolver. The agent accepts no refs (its decoders
// reject unknown fields), so the plaintext alone reaches the agent, only
// inside the agent request body; AP profiles (which the agent stores
// without passphrase) keep it in the vault only, under
// APSecretName(profile id), and activate / roaming fill it in from there.
// Every byte slice that held it is zeroed once the agent exchange is over. Responses (including agent error envelopes) on all of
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
	if h.log != nil && resp.Request != nil {
		// Failed network/Wi-Fi writes used to leave no trace in the logs; the
		// message is already scrubbed of plaintext secrets at this point.
		h.log.Warn("agent rejected network request", "method", resp.Request.Method,
			"path", resp.Request.URL.Path, "status", resp.StatusCode, "code", ce.Code, "error", ce.Message)
	}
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
