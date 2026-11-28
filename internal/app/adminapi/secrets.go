package adminapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/secrets"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// maxSecretBody bounds a secrets request body: a base64 MaxValueSize value
// plus a base64 passphrase and the metadata fields.
const maxSecretBody = 2*secrets.MaxValueSize + 16<<10

// secretInput is a decoded POST/PUT body. Value and Passphrase are owned
// buffers that wipe zeroes.
type secretInput struct {
	Name        string
	Kind        secrets.Kind
	Description string
	Value       []byte
	Passphrase  []byte
	hasValue    bool
	hasPass     bool
}

func (s *secretInput) wipe() {
	clear(s.Value)
	clear(s.Passphrase)
}

// decodeSecret reads a bounded body and decodes it without routing the
// value through strings or json.Decoder's internal buffer; every copy it
// makes is zeroed before return. allowed lists the accepted keys. Error
// messages never contain body bytes.
func decodeSecret(r *http.Request, allowed ...string) (secretInput, *contracts.Error) {
	var in secretInput
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		return in, restx.Invalid("Content-Type must be application/json")
	}
	buf := make([]byte, 0, 4<<10)
	defer func() { clear(buf[:cap(buf)]) }()
	var body io.Reader = http.NoBody
	if r.Body != nil {
		body = io.LimitReader(r.Body, maxSecretBody+1)
	}
	for {
		if len(buf) == cap(buf) {
			nb := make([]byte, len(buf), 2*cap(buf))
			copy(nb, buf)
			clear(buf)
			buf = nb
		}
		n, err := body.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			return in, restx.Invalid("read body failed")
		}
	}
	if len(buf) > maxSecretBody {
		return in, restx.Invalid("request body too large")
	}
	if len(bytes.TrimSpace(buf)) == 0 {
		return in, restx.Invalid("request body required")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(buf, &raw); err != nil || raw == nil {
		return in, restx.Invalid("invalid JSON object")
	}
	defer func() {
		for _, v := range raw {
			clear(v)
		}
	}()
	for k := range raw {
		ok := false
		for _, a := range allowed {
			ok = ok || a == k
		}
		if !ok {
			if !safeKey(k) {
				return in, restx.Invalid("unknown field")
			}
			return in, restx.InvalidField(k, "unknown field")
		}
	}
	str := func(k string, dst *string) *contracts.Error {
		if v, ok := raw[k]; ok {
			if err := json.Unmarshal(v, dst); err != nil {
				return restx.InvalidField(k, "must be a string")
			}
		}
		return nil
	}
	var kind string
	for k, dst := range map[string]*string{"name": &in.Name, "kind": &kind, "description": &in.Description} {
		if e := str(k, dst); e != nil {
			return in, e
		}
	}
	in.Kind = secrets.Kind(kind)
	var e *contracts.Error
	if in.Value, in.hasValue, e = secretField(raw, "value", "value_b64"); e != nil {
		in.wipe()
		return in, e
	}
	if in.Passphrase, in.hasPass, e = secretField(raw, "passphrase", "passphrase_b64"); e != nil {
		in.wipe()
		return in, e
	}
	return in, nil
}

// secretField decodes exactly one of the text/base64 variants.
func secretField(raw map[string]json.RawMessage, text, b64 string) ([]byte, bool, *contracts.Error) {
	tv, tok := raw[text]
	bv, bok := raw[b64]
	if tok && string(tv) == "null" {
		tok = false
	}
	if bok && string(bv) == "null" {
		bok = false
	}
	switch {
	case tok && bok:
		return nil, false, restx.InvalidField(text, "give either "+text+" or "+b64+", not both")
	case tok:
		v, err := unquoteBytes(tv)
		if err != nil {
			return nil, false, restx.InvalidField(text, "must be a JSON string")
		}
		return v, true, nil
	case bok:
		inner := bytes.TrimSpace(bv)
		if len(inner) < 2 || inner[0] != '"' || inner[len(inner)-1] != '"' {
			return nil, false, restx.InvalidField(b64, "must be a base64 string")
		}
		inner = inner[1 : len(inner)-1]
		out := make([]byte, base64.StdEncoding.DecodedLen(len(inner)))
		n, err := base64.StdEncoding.Decode(out, inner)
		if err != nil {
			clear(out)
			return nil, false, restx.InvalidField(b64, "must be standard base64")
		}
		return out[:n], true, nil
	}
	return nil, false, nil
}

// safeKey reports whether an unknown key is short and plain enough to echo.
func safeKey(k string) bool {
	if k == "" || len(k) > 32 {
		return false
	}
	for _, c := range k {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

var errBadString = errors.New("bad JSON string")

// unquoteBytes decodes a JSON string literal into a new byte slice without
// creating a Go string.
func unquoteBytes(b []byte) ([]byte, error) {
	b = bytes.TrimSpace(b)
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return nil, errBadString
	}
	b = b[1 : len(b)-1]
	out := make([]byte, 0, len(b))
	fail := func() ([]byte, error) { clear(out[:cap(out)]); return nil, errBadString }
	for i := 0; i < len(b); {
		c := b[i]
		if c != '\\' {
			if c < 0x20 || c == '"' {
				return fail()
			}
			out = append(out, c)
			i++
			continue
		}
		if i+1 >= len(b) {
			return fail()
		}
		switch b[i+1] {
		case '"', '\\', '/':
			out = append(out, b[i+1])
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
			r1, ok := hex4(b, i+2)
			if !ok {
				return fail()
			}
			i += 6
			if utf16.IsSurrogate(r1) {
				if r2, ok := hex4(b, i+2); ok && i+1 < len(b) && b[i] == '\\' && b[i+1] == 'u' {
					if r := utf16.DecodeRune(r1, r2); r != utf8.RuneError {
						out = utf8.AppendRune(out, r)
						i += 6
						continue
					}
				}
				r1 = utf8.RuneError
			}
			out = utf8.AppendRune(out, r1)
			continue
		default:
			return fail()
		}
		i += 2
	}
	return out, nil
}

func hex4(b []byte, at int) (rune, bool) {
	if at+4 > len(b) {
		return 0, false
	}
	var r rune
	for _, c := range b[at : at+4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			r |= rune(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return r, true
}

// writeVaultError maps vault errors; a locked or closed vault is 503
// unavailable with details.component "vault" (docs/06-rest-api.md §2.8).
func writeVaultError(w http.ResponseWriter, err error) {
	switch {
	case secrets.IsCode(err, contracts.ErrLocked):
		unavailable(w, "vault", "vault sealed")
	case errors.Is(err, secrets.ErrClosed) || secrets.IsCode(err, contracts.ErrUnavailable):
		unavailable(w, "vault", "vault closed")
	default:
		restx.WriteError(w, err)
	}
}

func (h *Handler) secretsReady(w http.ResponseWriter) bool {
	if h.d.Secrets == nil {
		unavailable(w, "vault", "secrets vault not configured")
		return false
	}
	return true
}

func secretKey(m secrets.Metadata) string { return m.Name + "\x00" + m.ID }

func (h *Handler) listSecrets(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.guard(w, r, "secrets.list", "secrets"); !ok || !h.secretsReady(w) {
		return
	}
	if err := checkQuery(r, "limit", "cursor", "kind", "q"); err != nil {
		restx.WriteError(w, err)
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	all, err := h.d.Secrets.List(r.Context())
	if err != nil {
		writeVaultError(w, err)
		return
	}
	kind, text := r.URL.Query().Get("kind"), strings.ToLower(r.URL.Query().Get("q"))
	items := all[:0:0]
	for _, m := range all {
		if kind != "" && string(m.Kind) != kind {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(m.Name), text) {
			continue
		}
		items = append(items, m)
	}
	slices.SortFunc(items, func(a, b secrets.Metadata) int { return strings.Compare(secretKey(a), secretKey(b)) })
	restx.WriteJSON(w, http.StatusOK, restx.Paginate(items, secretKey, q))
}

// secretID validates the {id} path value.
func secretID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !secrets.ValidID(id) {
		restx.WriteError(w, restx.NotFound("secret", id))
		return "", false
	}
	return id, true
}

func (h *Handler) getSecret(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.guard(w, r, "secrets.get", "secrets:"+r.PathValue("id")); !ok || !h.secretsReady(w) {
		return
	}
	id, ok := secretID(w, r)
	if !ok {
		return
	}
	m, err := h.d.Secrets.Get(r.Context(), id)
	if err != nil {
		writeVaultError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, m)
}

func (h *Handler) createSecret(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "secrets.create", "secrets")
	if !ok || !h.secretsReady(w) {
		return
	}
	in, e := decodeSecret(r, "name", "kind", "description", "value", "value_b64", "passphrase", "passphrase_b64")
	defer in.wipe()
	if e != nil {
		restx.WriteError(w, e)
		return
	}
	if !in.hasValue {
		restx.WriteError(w, restx.InvalidField("value", "value or value_b64 required"))
		return
	}
	if in.Kind == "" {
		in.Kind = secrets.KindGeneric
	}
	m, err := h.d.Secrets.Put(r.Context(), secrets.PutRequest{Name: in.Name, Kind: in.Kind, Value: in.Value, Passphrase: in.Passphrase}, p)
	if err != nil {
		writeVaultError(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/secrets/"+m.ID)
	restx.WriteJSON(w, http.StatusCreated, m)
}

func (h *Handler) replaceSecret(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "secrets.update", "secrets:"+r.PathValue("id"))
	if !ok || !h.secretsReady(w) {
		return
	}
	id, ok := secretID(w, r)
	if !ok {
		return
	}
	in, e := decodeSecret(r, "name", "kind", "description", "value", "value_b64", "passphrase", "passphrase_b64")
	defer in.wipe()
	if e != nil {
		restx.WriteError(w, e)
		return
	}
	if !in.hasValue {
		restx.WriteError(w, restx.InvalidField("value", "value or value_b64 required"))
		return
	}
	cur, err := h.d.Secrets.Get(r.Context(), id)
	if err != nil {
		writeVaultError(w, err)
		return
	}
	if in.Name == "" {
		in.Name = cur.Name
	}
	if in.Kind == "" {
		in.Kind = cur.Kind
	}
	m, err := h.d.Secrets.Replace(r.Context(), id, secrets.PutRequest{Name: in.Name, Kind: in.Kind, Value: in.Value, Passphrase: in.Passphrase}, p)
	if err != nil {
		writeVaultError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, m)
}

func (h *Handler) deleteSecret(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "secrets.delete", "secrets:"+r.PathValue("id"))
	if !ok || !h.secretsReady(w) {
		return
	}
	if err := checkQuery(r, "force"); err != nil {
		restx.WriteError(w, err)
		return
	}
	force, err := boolQuery(r, "force")
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	id, ok := secretID(w, r)
	if !ok {
		return
	}
	if _, err := h.d.Secrets.Get(r.Context(), id); err != nil {
		writeVaultError(w, err)
		return
	}
	if h.d.SecretRefs != nil && !force {
		refs, err := h.d.SecretRefs.SecretRefs(r.Context(), id)
		if err != nil {
			restx.WriteError(w, err)
			return
		}
		if len(refs) > 0 {
			restx.WriteError(w, &contracts.Error{Code: contracts.ErrConflict, Message: "secret is referenced; use ?force=true",
				Details: map[string]any{"reason": "referenced", "used_by": refs}})
			return
		}
	}
	if err := h.d.Secrets.Delete(r.Context(), id, p); err != nil {
		writeVaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// vaultInfo is GET /secrets/vault.
type vaultInfo struct {
	State     string `json:"state"` // "unsealed" (this vault has no runtime sealed state)
	Sealed    bool   `json:"sealed"`
	Protected bool   `json:"protected"` // master key wrapped by a passphrase
	Count     int    `json:"count"`
	Seal      bool   `json:"seal_supported"`
	Rotate    bool   `json:"rotate_supported"`
}

func (h *Handler) vaultStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.guard(w, r, "secrets.status", "secrets:vault"); !ok || !h.secretsReady(w) {
		return
	}
	all, err := h.d.Secrets.List(r.Context())
	if err != nil {
		writeVaultError(w, err)
		return
	}
	vi := vaultInfo{State: "unsealed", Count: len(all)}
	if s, ok := h.d.Secrets.(VaultStatus); ok {
		vi.Protected = s.Protected()
	}
	_, vi.Rotate = h.d.Secrets.(VaultRotator)
	restx.WriteJSON(w, http.StatusOK, vi)
}

func (h *Handler) vaultRotate(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "secrets.rotate", "secrets:vault")
	if !ok || !h.secretsReady(w) {
		return
	}
	rot, ok := h.d.Secrets.(VaultRotator)
	if !ok {
		unavailable(w, "vault", "rotation not supported")
		return
	}
	if err := rot.RotateDataKey(r.Context(), p); err != nil {
		writeVaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// vaultSeal answers seal and unseal: the vault unlocks its master key only
// at Open (Options.Passphrase), so runtime sealing is not supported. The
// body is never read.
func (h *Handler) vaultSeal(w http.ResponseWriter, r *http.Request) {
	verb := "seal"
	if strings.HasSuffix(r.URL.Path, "/unseal") {
		verb = "unseal"
	}
	if _, ok := h.guard(w, r, "secrets."+verb, "secrets:vault"); !ok || !h.secretsReady(w) {
		return
	}
	unavailable(w, "vault", "sealed mode not supported: the master passphrase is supplied at startup")
}

// lookup resolves an id or name to metadata (used by adapters).
func lookup(ctx context.Context, m secrets.Manager, ref string) (secrets.Metadata, error) {
	if name, ok := strings.CutPrefix(ref, "name:"); ok {
		return byName(ctx, m, name)
	}
	if secrets.ValidID(ref) {
		md, err := m.Get(ctx, ref)
		if err == nil || !secrets.IsCode(err, contracts.ErrNotFound) {
			return md, err
		}
	}
	return byName(ctx, m, ref)
}

func byName(ctx context.Context, m secrets.Manager, name string) (secrets.Metadata, error) {
	all, err := m.List(ctx)
	if err != nil {
		return secrets.Metadata{}, err
	}
	for _, md := range all {
		if md.Name == name {
			return md, nil
		}
	}
	return secrets.Metadata{}, secrets.ErrNotFound
}
