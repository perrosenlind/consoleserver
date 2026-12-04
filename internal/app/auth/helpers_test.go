package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// ---- fixtures ----

type recorder struct {
	mu  sync.Mutex
	evs []contracts.Event
}

func (r *recorder) Publish(_ context.Context, ev contracts.Event) (contracts.Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
	return ev, nil
}

func (r *recorder) types() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.evs {
		out = append(out, e.Type)
	}
	return out
}

func (r *recorder) has(typ string) bool {
	for _, t := range r.types() {
		if t == typ {
			return true
		}
	}
	return false
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fixture struct {
	t   *testing.T
	d   *db.DB
	svc *Service
	ev  *recorder
	clk *clock
}

var cheap = Argon2Params{Memory: 64, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func openTestDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), db.Options{DSN: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func newFixture(t *testing.T, mod ...func(*Options)) *fixture {
	t.Helper()
	f := &fixture{t: t, d: openTestDB(t), ev: &recorder{}, clk: &clock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}}
	o := Options{DB: f.d, Events: f.ev, Logger: quietLog(), Hasher: NewHasher(cheap, 2, time.Second), Now: f.clk.now,
		WebPorts: func() []int { return []int{8443} }}
	for _, m := range mod {
		m(&o)
	}
	svc, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

const testPW = "correct horse battery"

func (f *fixture) user(name string, role contracts.Role) User {
	f.t.Helper()
	u, _, err := f.svc.CreateUser(context.Background(), name, "", role, testPW)
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

// http returns a handler like the real server: middleware + API mux with
// the auth routes and a few probe routes.
func (f *fixture) handler() http.Handler {
	mux := http.NewServeMux()
	f.svc.Register(mux)
	ok := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) }
	for _, p := range []string{"GET /api/v1/devices", "POST /api/v1/devices", "PUT /api/v1/settings/general", "GET /api/v1/secrets",
		"GET /api/v1/health", "GET /healthz"} {
		mux.HandleFunc(p, ok)
	}
	mux.HandleFunc("/mcp", ok)
	mux.HandleFunc("GET /api/v1/sessions/{id}/stream", ok)
	mux.HandleFunc("/", ok)
	return f.svc.Middleware(func(r *http.Request) string {
		_, p := mux.Handler(r)
		if p == "/" {
			return ""
		}
		return p
	})(mux)
}

type resp struct {
	code int
	body map[string]any
	raw  string
	hdr  http.Header
}

func (r resp) errCode() string {
	e, _ := r.body["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func (r resp) detail(k string) any {
	e, _ := r.body["error"].(map[string]any)
	d, _ := e["details"].(map[string]any)
	return d[k]
}

func do(h http.Handler, method, path string, body any, hdr ...string) resp {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = "192.0.2.50:1234"
	if rd != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	out := resp{code: w.Code, raw: w.Body.String(), hdr: w.Header()}
	_ = json.Unmarshal(w.Body.Bytes(), &out.body)
	return out
}

func cookieOf(r resp) string {
	for _, c := range (&http.Response{Header: r.hdr}).Cookies() {
		if c.Name == CookieName {
			return c.Value
		}
	}
	return ""
}

// login logs in over HTTP and returns the cookie header value.
func login(t *testing.T, h http.Handler, user, pw string) string {
	t.Helper()
	r := do(h, "POST", "/api/v1/auth/login", map[string]any{"username": user, "password": pw})
	if r.code != 200 || r.body["status"] != "ok" {
		t.Fatalf("login %d %s", r.code, r.raw)
	}
	return CookieName + "=" + cookieOf(r)
}

// ---- software authenticator ----

const (
	testRPID   = "csd.example.com"
	testOrigin = "https://csd.example.com:8443"
)

// softKey is a software WebAuthn authenticator holding one ES256 credential.
type softKey struct {
	key    *ecdsa.PrivateKey
	credID []byte
	handle []byte // user handle stored at registration (resident key)
	count  uint32
	flags  byte // extra flags (BE/BS)
	fixed  bool // do not increment the counter
	origin string
	rpID   string
}

func newSoftKey() *softKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &softKey{key: k, credID: randomBytes(32), origin: testOrigin, rpID: testRPID}
}

func challengeOf(t *testing.T, opts any) (string, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(opts)
	var m struct {
		PublicKey map[string]any `json:"publicKey"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	c, _ := m.PublicKey["challenge"].(string)
	if c == "" {
		t.Fatalf("no challenge in %s", b)
	}
	return c, m.PublicKey
}

func (k *softKey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return b
}

func (k *softKey) authData(flags byte, attested bool) []byte {
	h := sha256.Sum256([]byte(k.rpID))
	var buf bytes.Buffer
	buf.Write(h[:])
	if attested {
		flags |= 0x40
	}
	buf.WriteByte(flags | k.flags)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], k.count)
	buf.Write(c[:])
	if attested {
		buf.Write(make([]byte, 16)) // AAGUID
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(k.credID)))
		buf.Write(l[:])
		buf.Write(k.credID)
		em, _ := cbor.CoreDetEncOptions().EncMode()
		x, y := k.key.PublicKey.X.FillBytes(make([]byte, 32)), k.key.PublicKey.Y.FillBytes(make([]byte, 32))
		pk, _ := em.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
		buf.Write(pk)
	}
	return buf.Bytes()
}

// register answers creation options.
func (k *softKey) register(t *testing.T, opts any) []byte {
	t.Helper()
	ch, pk := challengeOf(t, opts)
	if u, ok := pk["user"].(map[string]any); ok {
		k.handle, _ = b64.DecodeString(u["id"].(string))
	}
	cd := k.clientData("webauthn.create", ch)
	em, _ := cbor.CoreDetEncOptions().EncMode()
	att, _ := em.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(0x01|0x04, true)})
	id := b64.EncodeToString(k.credID)
	b, _ := json.Marshal(map[string]any{"id": id, "rawId": id, "type": "public-key", "clientExtensionResults": map[string]any{},
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att),
			"transports": []string{"internal"}}})
	return b
}

// assert answers request options; it increments the counter first.
func (k *softKey) assert(t *testing.T, opts any) []byte {
	t.Helper()
	ch, _ := challengeOf(t, opts)
	if !k.fixed {
		k.count++
	}
	cd := k.clientData("webauthn.get", ch)
	ad := k.authData(0x01|0x04, false)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	id := b64.EncodeToString(k.credID)
	b, _ := json.Marshal(map[string]any{"id": id, "rawId": id, "type": "public-key", "clientExtensionResults": map[string]any{},
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(k.handle)}})
	return b
}

// configurePasskeys sets the RP ID for the software authenticator.
func (f *fixture) configurePasskeys() {
	f.t.Helper()
	if _, err := f.svc.UpdateSettings(context.Background(), WebAuthnSettings{RPID: testRPID}, Policy{}, false); err != nil {
		f.t.Fatal(err)
	}
}

// enroll registers a soft key for u (direct service calls).
func (f *fixture) enroll(u User) *softKey {
	f.t.Helper()
	ctx := context.Background()
	id := &Identity{User: u, Role: u.Role}
	cid, opts, err := f.svc.BeginRegistration(ctx, id, "laptop")
	if err != nil {
		f.t.Fatal(err)
	}
	k := newSoftKey()
	if _, err := f.svc.FinishRegistration(ctx, id, cid, k.register(f.t, opts)); err != nil {
		f.t.Fatal(err)
	}
	return k
}
