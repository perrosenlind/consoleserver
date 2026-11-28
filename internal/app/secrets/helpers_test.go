package secrets

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var errSimulatedCrash = errors.New("simulated crash")

var ctx = context.Background()

var admin = contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb}

func fastKDF() KDFParams { return KDFParams{Alg: "argon2id", Time: 1, MemoryKiB: 8, Threads: 1} }

type sink struct {
	mu  sync.Mutex
	evs []contracts.Event
}

func (s *sink) Emit(ev contracts.Event) {
	s.mu.Lock()
	s.evs = append(s.evs, ev)
	s.mu.Unlock()
}

func (s *sink) types() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, e := range s.evs {
		out = append(out, e.Type)
	}
	return out
}

func (s *sink) has(t string) bool {
	for _, x := range s.types() {
		if x == t {
			return true
		}
	}
	return false
}

type env struct {
	dir  string
	v    *Vault
	c    *Consumer
	sink *sink
}

func newEnv(t *testing.T, opts ...func(*Options)) *env {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "vault")
	e := &env{dir: dir, sink: &sink{}}
	e.open(t, opts...)
	return e
}

func (e *env) options(opts ...func(*Options)) Options {
	o := Options{KDF: fastKDF(), ExportKDF: fastKDF(), Events: e.sink}
	for _, f := range opts {
		f(&o)
	}
	return o
}

func (e *env) open(t *testing.T, opts ...func(*Options)) {
	t.Helper()
	v, err := Open(e.dir, e.options(opts...))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	c, err := NewConsumer(v, "test")
	if err != nil {
		t.Fatalf("NewConsumer: %v", err)
	}
	e.v, e.c = v, c
	t.Cleanup(func() { _ = v.Close() })
}

func (e *env) reopen(t *testing.T, opts ...func(*Options)) {
	t.Helper()
	_ = e.v.Close()
	e.open(t, opts...)
}

func (e *env) value(t *testing.T, id string) []byte {
	t.Helper()
	var out []byte
	if err := e.c.Use(ctx, id, func(b []byte) error { out = append([]byte(nil), b...); return nil }); err != nil {
		t.Fatalf("Use(%s): %v", id, err)
	}
	return out
}

func (e *env) put(t *testing.T, name string, kind Kind, value []byte) Metadata {
	t.Helper()
	m, err := e.v.Put(ctx, PutRequest{Name: name, Kind: kind, Value: value}, admin)
	if err != nil {
		t.Fatalf("Put(%s): %v", name, err)
	}
	return m
}

// withCrash installs crashHook for the test; fn decides per destination.
func withCrash(t *testing.T, fn func(dst string) error) {
	t.Helper()
	crashHook = fn
	t.Cleanup(func() { crashHook = nil })
}

func sshKey(t *testing.T, pass []byte) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blk *pem.Block
	if pass != nil {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", pass)
	} else {
		blk, err = ssh.MarshalPrivateKey(priv, "test")
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}

func tlsKeyPKCS8(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func tlsKeyEC(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func tlsKeyRSA(t *testing.T) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // test only
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

// encodings returns representations of v that must never appear in output.
func encodings(v []byte) [][]byte {
	return [][]byte{
		v,
		[]byte(base64.StdEncoding.EncodeToString(v)),
		[]byte(base64.RawStdEncoding.EncodeToString(v)),
		[]byte(base64.URLEncoding.EncodeToString(v)),
		[]byte(hex.EncodeToString(v)),
	}
}

func containsAny(hay []byte, v []byte) bool {
	for _, enc := range encodings(v) {
		if bytes.Contains(hay, enc) {
			return true
		}
	}
	return false
}

// scanDir fails if any file under dir contains v in any common encoding.
func scanDir(t *testing.T, dir string, v []byte) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if containsAny(b, v) {
			t.Errorf("plaintext found in %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
