package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestRoundTripAllKinds(t *testing.T) {
	e := newEnv(t)
	sshPass := []byte("key-passphrase-1")
	cases := []struct {
		name string
		req  PutRequest
	}{
		{"password", PutRequest{Name: "pw", Kind: KindPassword, Value: []byte("hunter2-SENTINEL")}},
		{"ssh", PutRequest{Name: "ssh", Kind: KindSSHPrivateKey, Value: sshKey(t, nil)}},
		{"ssh-pass", PutRequest{Name: "ssh-enc", Kind: KindSSHPrivateKey, Value: sshKey(t, sshPass), Passphrase: sshPass}},
		{"token", PutRequest{Name: "tok", Kind: KindToken, Value: []byte("tok-0123456789")}},
		{"psk", PutRequest{Name: "psk", Kind: KindWiFiPSK, Value: []byte("correct horse battery")}},
		{"psk-hex", PutRequest{Name: "psk-hex", Kind: KindWiFiPSK, Value: []byte(strings.Repeat("ab", 32))}},
		{"tls-pkcs8", PutRequest{Name: "tls8", Kind: KindTLSPrivateKey, Value: tlsKeyPKCS8(t)}},
		{"tls-ec", PutRequest{Name: "tlsec", Kind: KindTLSPrivateKey, Value: tlsKeyEC(t)}},
		{"tls-rsa", PutRequest{Name: "tlsrsa", Kind: KindTLSPrivateKey, Value: tlsKeyRSA(t)}},
		{"generic", PutRequest{Name: "gen", Kind: KindGeneric, Value: []byte{0, 1, 2, 255}}},
	}
	ids := map[string]string{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := e.v.Put(ctx, tc.req, admin)
			if err != nil {
				t.Fatal(err)
			}
			if !ValidID(m.ID) || m.Name != tc.req.Name || m.Kind != tc.req.Kind || m.Integrity != IntegrityOK {
				t.Fatalf("bad metadata %+v", m)
			}
			if m.Fingerprint == "" || m.CreatedAt.IsZero() || !m.CreatedAt.Equal(m.UpdatedAt) {
				t.Fatalf("bad metadata %+v", m)
			}
			if m.HasPassphrase != (tc.req.Passphrase != nil) {
				t.Fatal("HasPassphrase mismatch")
			}
			ids[tc.name] = m.ID
			if got := e.value(t, m.ID); !bytes.Equal(got, tc.req.Value) {
				t.Fatal("value mismatch")
			}
		})
	}
	e.reopen(t)
	list, err := e.v.List(ctx)
	if err != nil || len(list) != len(cases) {
		t.Fatalf("List = %d, %v", len(list), err)
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].Name > list[i].Name {
			t.Fatal("List not sorted")
		}
	}
	for _, tc := range cases {
		if got := e.value(t, ids[tc.name]); !bytes.Equal(got, tc.req.Value) {
			t.Fatalf("%s: value mismatch after reopen", tc.name)
		}
	}
	var gotPass []byte
	err = e.c.UseSecret(ctx, ids["ssh-pass"], func(p Plaintext) error {
		gotPass = append([]byte(nil), p.Passphrase...)
		return nil
	})
	if err != nil || !bytes.Equal(gotPass, sshPass) {
		t.Fatalf("passphrase round trip: %v", err)
	}
	scanDir(t, e.dir, []byte("hunter2-SENTINEL"))
	scanDir(t, e.dir, sshPass)
}

func TestFingerprints(t *testing.T) {
	e := newEnv(t)
	key := sshKey(t, nil)
	m := e.put(t, "k", KindSSHPrivateKey, key)
	signer, _ := ssh.ParsePrivateKey(key)
	if m.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("ssh fingerprint %q", m.Fingerprint)
	}
	tl := e.put(t, "t", KindTLSPrivateKey, tlsKeyPKCS8(t))
	if !strings.HasPrefix(tl.Fingerprint, "SHA256-SPKI:") {
		t.Fatal(tl.Fingerprint)
	}
	a := e.put(t, "a", KindPassword, []byte("same-value"))
	b := e.put(t, "b", KindPassword, []byte("same-value"))
	if !strings.HasPrefix(a.Fingerprint, "HMAC-SHA256:") || a.Fingerprint != b.Fingerprint {
		t.Fatal("hmac fingerprint not stable")
	}
	// A different vault has a different fingerprint key.
	e2 := newEnv(t)
	c := e2.put(t, "a", KindPassword, []byte("same-value"))
	if c.Fingerprint == a.Fingerprint {
		t.Fatal("fingerprint is not keyed per vault")
	}
	// Survives data-key rotation.
	if err := e.v.RotateDataKey(ctx, admin); err != nil {
		t.Fatal(err)
	}
	e.reopen(t)
	r, _ := e.v.Replace(ctx, a.ID, PutRequest{Name: "a", Kind: KindPassword, Value: []byte("same-value")}, admin)
	if r.Fingerprint != a.Fingerprint {
		t.Fatal("fingerprint changed after rotation")
	}
}

func TestValidation(t *testing.T) {
	e := newEnv(t)
	pass := []byte("pp-123456")
	enc := sshKey(t, pass)
	cases := []struct {
		name string
		req  PutRequest
		msg  string
	}{
		{"empty name", PutRequest{Kind: KindPassword, Value: []byte("x")}, "name"},
		{"long name", PutRequest{Name: strings.Repeat("n", MaxNameLen+1), Kind: KindPassword, Value: []byte("x")}, "name"},
		{"bad utf8", PutRequest{Name: "\xff", Kind: KindPassword, Value: []byte("x")}, "name"},
		{"control", PutRequest{Name: "a\nb", Kind: KindPassword, Value: []byte("x")}, "control"},
		{"kind", PutRequest{Name: "n", Kind: "nope", Value: []byte("x")}, "kind"},
		{"empty", PutRequest{Name: "n", Kind: KindPassword}, "empty"},
		{"big", PutRequest{Name: "n", Kind: KindGeneric, Value: make([]byte, MaxValueSize+1)}, "exceeds"},
		{"pass non-ssh", PutRequest{Name: "n", Kind: KindPassword, Value: []byte("x"), Passphrase: []byte("y")}, "only valid"},
		{"pass big", PutRequest{Name: "n", Kind: KindSSHPrivateKey, Value: enc, Passphrase: make([]byte, MaxPassphraseSize+1)}, "exceeds"},
		{"ssh garbage", PutRequest{Name: "n", Kind: KindSSHPrivateKey, Value: []byte("SENTINEL-garbage")}, "not a valid"},
		{"ssh missing pass", PutRequest{Name: "n", Kind: KindSSHPrivateKey, Value: enc}, "passphrase required"},
		{"ssh wrong pass", PutRequest{Name: "n", Kind: KindSSHPrivateKey, Value: enc, Passphrase: []byte("wrong")}, "wrong passphrase"},
		{"tls not pem", PutRequest{Name: "n", Kind: KindTLSPrivateKey, Value: []byte("SENTINEL")}, "PEM"},
		{"tls type", PutRequest{Name: "n", Kind: KindTLSPrivateKey, Value: pemBlock("CERTIFICATE", []byte("x"))}, "unsupported"},
		{"tls bad der", PutRequest{Name: "n", Kind: KindTLSPrivateKey, Value: pemBlock("PRIVATE KEY", []byte("SENTINEL"))}, "not a valid"},
		{"psk short", PutRequest{Name: "n", Kind: KindWiFiPSK, Value: []byte("short")}, "8..63"},
		{"psk long", PutRequest{Name: "n", Kind: KindWiFiPSK, Value: bytes.Repeat([]byte("z"), 64)}, "8..63"},
		{"psk nonascii", PutRequest{Name: "n", Kind: KindWiFiPSK, Value: []byte("pässwörd123")}, "printable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.v.Put(ctx, tc.req, admin)
			if !IsCode(err, contracts.ErrInvalid) || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("err = %v, want invalid containing %q", err, tc.msg)
			}
			if strings.Contains(err.Error(), "SENTINEL") {
				t.Fatal("error leaks input")
			}
		})
	}
}

func pemBlock(typ string, b []byte) []byte {
	return []byte("-----BEGIN " + typ + "-----\n" + "U0VOVElORUw=" + "\n-----END " + typ + "-----\n")
}

func TestKinds(t *testing.T) {
	if len(Kinds()) != 6 {
		t.Fatal("kinds")
	}
	for _, k := range Kinds() {
		if !k.Valid() {
			t.Fatal(k)
		}
	}
	if Kind("x").Valid() {
		t.Fatal("x valid")
	}
}

// TestAPITypesHaveNoPlaintext asserts that nothing the management surface
// returns, or the request type, can expose a secret value.
func TestAPITypesHaveNoPlaintext(t *testing.T) {
	mt := reflect.TypeOf(Metadata{})
	for i := 0; i < mt.NumField(); i++ {
		f := mt.Field(i)
		if f.Type.Kind() == reflect.Slice || f.Type.Kind() == reflect.Interface || f.Type.Kind() == reflect.Map {
			t.Errorf("Metadata.%s has type %s that could carry a value", f.Name, f.Type)
		}
		low := strings.ToLower(f.Name)
		if strings.Contains(low, "value") || strings.Contains(low, "secret") || low == "passphrase" {
			t.Errorf("Metadata.%s looks like a value field", f.Name)
		}
	}
	// No Manager method returns []byte or Plaintext.
	man := reflect.TypeOf((*Manager)(nil)).Elem()
	for i := 0; i < man.NumMethod(); i++ {
		m := man.Method(i)
		for j := 0; j < m.Type.NumOut(); j++ {
			out := m.Type.Out(j)
			if out == reflect.TypeOf([]byte(nil)) || out == reflect.TypeOf(Plaintext{}) {
				t.Errorf("Manager.%s returns %s", m.Name, out)
			}
		}
	}
	// *Vault must not expose a Use method.
	if _, ok := reflect.TypeOf(&Vault{}).MethodByName("Use"); ok {
		t.Error("Vault has a Use method")
	}

	sentinel := []byte("SENTINEL-PLAINTEXT-42")
	req := PutRequest{Name: "n", Kind: KindPassword, Value: sentinel, Passphrase: sentinel}
	pt := Plaintext{Kind: KindPassword, Value: sentinel, Passphrase: sentinel}
	var outs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		outs = append(outs, fmt.Sprintf(verb, req), fmt.Sprintf(verb, &req), fmt.Sprintf(verb, pt))
	}
	outs = append(outs, req.String(), req.GoString(), pt.String(), pt.GoString())
	jb, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	outs = append(outs, string(jb))
	jb, _ = json.Marshal(map[string]any{"r": req})
	outs = append(outs, string(jb))
	if _, err := json.Marshal(pt); err == nil {
		t.Error("Plaintext marshalled")
	}
	var lb bytes.Buffer
	slog.New(slog.NewJSONHandler(&lb, nil)).Info("x", "req", req)
	slog.New(slog.NewTextHandler(&lb, nil)).Info("x", "req", req)
	outs = append(outs, lb.String())
	for _, o := range outs {
		if containsAny([]byte(o), sentinel) {
			t.Errorf("plaintext leaked: %s", o)
		}
	}
	if !strings.Contains(lb.String(), redactedText) {
		t.Error("slog output not redacted form")
	}

	// Real flow: metadata and events from a stored secret carry no value.
	e := newEnv(t)
	m := e.put(t, "s", KindPassword, sentinel)
	_ = e.value(t, m.ID)
	if _, err := e.v.Replace(ctx, m.ID, PutRequest{Name: "s", Kind: KindPassword, Value: sentinel}, admin); err != nil {
		t.Fatal(err)
	}
	list, _ := e.v.List(ctx)
	lj, _ := json.Marshal(list)
	ej, _ := json.Marshal(e.sink.evs)
	if containsAny(lj, sentinel) || containsAny(ej, sentinel) {
		t.Fatal("plaintext in list/events")
	}
	scanDir(t, e.dir, sentinel)
}

func TestManageErrors(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.MaxSecrets = 2 })
	a := e.put(t, "a", KindPassword, []byte("1"))
	if _, err := e.v.Put(ctx, PutRequest{Name: "a", Kind: KindPassword, Value: []byte("2")}, admin); !IsCode(err, contracts.ErrConflict) {
		t.Fatalf("dup name: %v", err)
	}
	b := e.put(t, "b", KindPassword, []byte("2"))
	if _, err := e.v.Put(ctx, PutRequest{Name: "c", Kind: KindPassword, Value: []byte("3")}, admin); !IsCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("limit: %v", err)
	}
	if _, err := e.v.Replace(ctx, a.ID, PutRequest{Name: "b", Kind: KindPassword, Value: []byte("x")}, admin); !IsCode(err, contracts.ErrConflict) {
		t.Fatalf("replace dup name: %v", err)
	}
	if _, err := e.v.Replace(ctx, "sec_missing", PutRequest{Name: "z", Kind: KindPassword, Value: []byte("x")}, admin); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := e.v.Replace(ctx, a.ID, PutRequest{Name: "z"}, admin); !IsCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	r, err := e.v.Replace(ctx, a.ID, PutRequest{Name: "a2", Kind: KindToken, Value: []byte("new")}, admin)
	if err != nil || !r.CreatedAt.Equal(a.CreatedAt) || !r.UpdatedAt.After(a.UpdatedAt) || r.Kind != KindToken {
		t.Fatalf("replace: %+v %v", r, err)
	}
	if string(e.value(t, a.ID)) != "new" {
		t.Fatal("replace value")
	}
	if g, err := e.v.Get(ctx, b.ID); err != nil || g.Name != "b" {
		t.Fatal(err)
	}
	if _, err := e.v.Get(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := e.v.Delete(ctx, b.ID, admin); err != nil {
		t.Fatal(err)
	}
	if err := e.v.Delete(ctx, b.ID, admin); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := e.c.Use(ctx, b.ID, func([]byte) error { return nil }); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.v.recordPath(b.ID)); !os.IsNotExist(err) {
		t.Fatal("record file not removed")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.v.List(cctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := e.c.Use(cctx, a.ID, func([]byte) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, typ := range []string{"secret.created", "secret.replaced", "secret.deleted", "secret.used"} {
		if !e.sink.has(typ) {
			t.Errorf("missing event %s", typ)
		}
	}
	// Callback errors propagate.
	boom := errors.New("boom")
	if err := e.c.Use(ctx, a.ID, func([]byte) error { return boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
}

func TestClosed(t *testing.T) {
	e := newEnv(t)
	m := e.put(t, "a", KindPassword, []byte("1"))
	if err := e.v.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.v.Close(); err != nil {
		t.Fatal("double close")
	}
	calls := []error{
		func() error {
			_, err := e.v.Put(ctx, PutRequest{Name: "b", Kind: KindPassword, Value: []byte("1")}, admin)
			return err
		}(),
		func() error {
			_, err := e.v.Replace(ctx, m.ID, PutRequest{Name: "b", Kind: KindPassword, Value: []byte("1")}, admin)
			return err
		}(),
		e.v.Delete(ctx, m.ID, admin),
		func() error { _, err := e.v.Get(ctx, m.ID); return err }(),
		func() error { _, err := e.v.List(ctx); return err }(),
		e.v.RotateDataKey(ctx, admin),
		e.v.RotateMasterKey(ctx, nil, admin),
		e.v.SetMasterPassphrase(ctx, nil, nil, admin),
		e.c.Use(ctx, m.ID, func([]byte) error { return nil }),
		func() error { _, err := e.v.ExportSealed(ctx, []byte("long-enough-pass"), admin); return err }(),
		func() error { _, err := NewConsumer(e.v, "x"); return err }(),
	}
	for i, err := range calls {
		if !errors.Is(err, ErrClosed) {
			t.Errorf("call %d after close: %v", i, err)
		}
	}
}

func TestConsumerCapability(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Consumers = []string{"test", "ssh-client"} })
	m := e.put(t, "a", KindPassword, []byte("1"))
	noop := func([]byte) error { return nil }
	var zeroC Consumer
	if err := zeroC.Use(ctx, m.ID, noop); !errors.Is(err, ErrCapability) {
		t.Fatalf("zero consumer: %v", err)
	}
	var nilC *Consumer
	if err := nilC.Use(ctx, m.ID, noop); !errors.Is(err, ErrCapability) {
		t.Fatalf("nil consumer: %v", err)
	}
	if nilC.Component() != "" || zeroC.Component() != "" {
		t.Fatal("component of invalid consumer")
	}
	if _, err := NewConsumer(nil, "x"); !errors.Is(err, ErrCapability) {
		t.Fatal(err)
	}
	if _, err := NewConsumer(e.v, "Bad Name"); !IsCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := NewConsumer(e.v, "web-api"); !errors.Is(err, ErrCapability) {
		t.Fatalf("allowlist: %v", err)
	}
	c, err := NewConsumer(e.v, "ssh-client")
	if err != nil || c.Component() != "ssh-client" {
		t.Fatal(err)
	}
	if err := c.Use(ctx, m.ID, noop); err != nil {
		t.Fatal(err)
	}
	// Copying the struct copies the pointer to a registered capability: fine.
	// A capability from another vault is not registered here.
	e2 := newEnv(t)
	foreign := &Consumer{cap: &capability{vault: e.v, component: "test"}}
	if err := foreign.Use(ctx, m.ID, noop); !errors.Is(err, ErrCapability) {
		t.Fatalf("unregistered capability: %v", err)
	}
	_ = e2
	// Use audit names the component.
	found := false
	for _, ev := range e.sink.evs {
		if ev.Type == "secret.used" && ev.Data["component"] == "ssh-client" {
			found = true
		}
	}
	if !found {
		t.Fatal("use event without component")
	}
}

func TestUseZeroizes(t *testing.T) {
	e := newEnv(t)
	m := e.put(t, "a", KindPassword, []byte("zero-me-please"))
	var kept []byte
	if err := e.c.Use(ctx, m.ID, func(b []byte) error { kept = b; return nil }); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kept, make([]byte, len(kept))) {
		t.Fatal("buffer not zeroed after callback")
	}
}

func TestUseSSHSigner(t *testing.T) {
	e := newEnv(t)
	pass := []byte("signer-pass")
	m, err := e.v.Put(ctx, PutRequest{Name: "k", Kind: KindSSHPrivateKey, Value: sshKey(t, pass), Passphrase: pass}, admin)
	if err != nil {
		t.Fatal(err)
	}
	err = e.c.UseSSHSigner(ctx, m.ID, func(s ssh.Signer) error {
		sig, err := s.Sign(nil, []byte("data"))
		if err != nil {
			return err
		}
		return s.PublicKey().Verify([]byte("data"), sig)
	})
	if err != nil {
		t.Fatal(err)
	}
	plain := e.put(t, "k2", KindSSHPrivateKey, sshKey(t, nil))
	if err := e.c.UseSSHSigner(ctx, plain.ID, func(ssh.Signer) error { return nil }); err != nil {
		t.Fatal(err)
	}
	pw := e.put(t, "p", KindPassword, []byte("x"))
	if err := e.c.UseSSHSigner(ctx, pw.ID, func(ssh.Signer) error { return nil }); !IsCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestPermissions(t *testing.T) {
	e := newEnv(t)
	for _, f := range []string{masterFile, keyringFile} {
		st, err := os.Stat(filepath.Join(e.dir, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v %v", f, st.Mode(), err)
		}
	}
	st, _ := os.Stat(e.dir)
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode())
	}
	m := e.put(t, "a", KindPassword, []byte("1"))
	st, _ = os.Stat(e.v.recordPath(m.ID))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %v", st.Mode())
	}
	_ = e.v.Close()

	cases := []struct {
		path string
		mode os.FileMode
	}{
		{filepath.Join(e.dir, masterFile), 0o644},
		{filepath.Join(e.dir, masterFile), 0o640},
		{e.dir, 0o755},
		{filepath.Join(e.dir, recordsDir), 0o750},
	}
	for _, tc := range cases {
		orig, _ := os.Stat(tc.path)
		if err := os.Chmod(tc.path, tc.mode); err != nil {
			t.Fatal(err)
		}
		_, err := Open(e.dir, e.options())
		if !IsPermError(err) {
			t.Errorf("%s %#o: err = %v, want perm error", tc.path, tc.mode, err)
		}
		_ = os.Chmod(tc.path, orig.Mode().Perm())
	}
	// Stricter is fine.
	_ = os.Chmod(filepath.Join(e.dir, masterFile), 0o400)
	v, err := Open(e.dir, e.options())
	if err != nil {
		t.Fatal(err)
	}
	_ = v.Close()
	if IsPermError(errors.New("x")) {
		t.Fatal("IsPermError false positive")
	}
	pe := &permError{path: "p", got: 0o644, want: 0o600}
	if !strings.Contains(pe.Error(), "0644") {
		t.Fatal(pe.Error())
	}
}

func TestTamperDetection(t *testing.T) {
	type mutate func(t *testing.T, e *env, a, b Metadata)
	rewrite := func(t *testing.T, path string, fn func(*recordV1)) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var r recordV1
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		fn(&r)
		out, _ := json.Marshal(r)
		if err := os.WriteFile(path, out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		fn   mutate
	}{
		{"flip ciphertext", func(t *testing.T, e *env, a, _ Metadata) {
			rewrite(t, e.v.recordPath(a.ID), func(r *recordV1) { r.Box[len(r.Box)-1] ^= 1 })
		}},
		{"flip nonce", func(t *testing.T, e *env, a, _ Metadata) {
			rewrite(t, e.v.recordPath(a.ID), func(r *recordV1) { r.Box[0] ^= 1 })
		}},
		{"truncate box", func(t *testing.T, e *env, a, _ Metadata) {
			rewrite(t, e.v.recordPath(a.ID), func(r *recordV1) { r.Box = r.Box[:10] })
		}},
		{"edit metadata", func(t *testing.T, e *env, a, _ Metadata) {
			rewrite(t, e.v.recordPath(a.ID), func(r *recordV1) {
				r.Meta = json.RawMessage(strings.Replace(string(r.Meta), `"kind":"password"`, `"kind":"token"`, 1))
			})
		}},
		{"edit key id", func(t *testing.T, e *env, a, _ Metadata) {
			rewrite(t, e.v.recordPath(a.ID), func(r *recordV1) { r.KeyID = "dk_other" })
		}},
		{"bad format", func(t *testing.T, e *env, a, _ Metadata) {
			rewrite(t, e.v.recordPath(a.ID), func(r *recordV1) { r.Format = 2 })
		}},
		{"not json", func(t *testing.T, e *env, a, _ Metadata) {
			_ = os.WriteFile(e.v.recordPath(a.ID), []byte("garbage"), 0o600)
		}},
		{"swap files", func(t *testing.T, e *env, a, b Metadata) {
			ra, _ := os.ReadFile(e.v.recordPath(a.ID))
			rb, _ := os.ReadFile(e.v.recordPath(b.ID))
			_ = os.WriteFile(e.v.recordPath(a.ID), rb, 0o600)
			_ = os.WriteFile(e.v.recordPath(b.ID), ra, 0o600)
		}},
		{"swap with id rewritten", func(t *testing.T, e *env, a, b Metadata) {
			rb, _ := os.ReadFile(e.v.recordPath(b.ID))
			_ = os.WriteFile(e.v.recordPath(a.ID), rb, 0o600)
			rewrite(t, e.v.recordPath(a.ID), func(r *recordV1) { r.ID = a.ID })
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			a := e.put(t, "a", KindPassword, []byte("value-a"))
			b := e.put(t, "b", KindPassword, []byte("value-b"))
			tc.fn(t, e, a, b)
			// Detected at use time on the running vault ...
			if err := e.c.Use(ctx, a.ID, func([]byte) error { return nil }); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("Use on running vault: %v", err)
			}
			if !e.sink.has("secret.use_failed") {
				t.Fatal("no use_failed event")
			}
			// ... and at load time.
			e.reopen(t)
			g, err := e.v.Get(ctx, a.ID)
			if err != nil || g.Integrity != IntegrityFailed {
				t.Fatalf("Get after reopen: %+v %v", g, err)
			}
			if !e.sink.has("secret.integrity_failure") {
				t.Fatal("no integrity event")
			}
			if err := e.c.Use(ctx, a.ID, func([]byte) error { return nil }); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("Use after reopen: %v", err)
			}
			// Export refuses rather than silently dropping.
			if _, err := e.v.ExportSealed(ctx, []byte("long-enough-pass"), admin); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("export: %v", err)
			}
			// Rotation skips the bad record and keeps working.
			if err := e.v.RotateDataKey(ctx, admin); err != nil {
				t.Fatal(err)
			}
			// Replace repairs it.
			if _, err := e.v.Replace(ctx, a.ID, PutRequest{Name: "a-fixed", Kind: KindPassword, Value: []byte("fixed")}, admin); err != nil {
				t.Fatal(err)
			}
			if string(e.value(t, a.ID)) != "fixed" {
				t.Fatal("repair")
			}
		})
	}
}

func TestTamperKeyring(t *testing.T) {
	e := newEnv(t)
	e.put(t, "a", KindPassword, []byte("1"))
	_ = e.v.Close()
	p := filepath.Join(e.dir, keyringFile)
	raw, _ := os.ReadFile(p)
	var kr keyringV1
	_ = json.Unmarshal(raw, &kr)
	kr.DataKeys[0].Wrapped[5] ^= 1
	out, _ := json.Marshal(kr)
	_ = os.WriteFile(p, out, 0o600)
	if _, err := Open(e.dir, e.options()); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered keyring: %v", err)
	}
	_ = json.Unmarshal(raw, &kr)
	kr.FPKey[5] ^= 1
	out, _ = json.Marshal(kr)
	_ = os.WriteFile(p, out, 0o600)
	if _, err := Open(e.dir, e.options()); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered fp key: %v", err)
	}
	_ = os.WriteFile(p, []byte("{"), 0o600)
	if _, err := Open(e.dir, e.options()); err == nil {
		t.Fatal("bad keyring json accepted")
	}
	_ = os.Remove(p)
	if _, err := Open(e.dir, e.options()); err == nil {
		t.Fatal("missing keyring accepted")
	}
}

func TestMissingMasterRefusesReinit(t *testing.T) {
	e := newEnv(t)
	e.put(t, "a", KindPassword, []byte("1"))
	_ = e.v.Close()
	_ = os.Remove(filepath.Join(e.dir, masterFile))
	if _, err := Open(e.dir, e.options()); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadIgnoresForeignFiles(t *testing.T) {
	e := newEnv(t)
	e.put(t, "a", KindPassword, []byte("1"))
	rd := filepath.Join(e.dir, recordsDir)
	_ = os.WriteFile(filepath.Join(rd, "README"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(rd, "not-an-id.json"), []byte("x"), 0o600)
	_ = os.Mkdir(filepath.Join(rd, "sec_"+strings.Repeat("0", 32)+".json"), 0o700)
	e.reopen(t)
	l, _ := e.v.List(ctx)
	if len(l) != 1 {
		t.Fatalf("list = %d", len(l))
	}
	// Too many records on disk for MaxSecrets.
	_ = e.v.Close()
	if _, err := Open(e.dir, e.options(func(o *Options) { o.MaxSecrets = 1 })); err != nil {
		t.Fatal(err)
	}
	e.open(t)
	e.put(t, "b", KindPassword, []byte("2"))
	_ = e.v.Close()
	if _, err := Open(e.dir, e.options(func(o *Options) { o.MaxSecrets = 1 })); !IsCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenErrors(t *testing.T) {
	base := t.TempDir()
	f := filepath.Join(base, "file")
	_ = os.WriteFile(f, nil, 0o600)
	if _, err := Open(filepath.Join(f, "vault"), Options{}); err == nil {
		t.Fatal("open under a file")
	}
	// records is a file
	d := filepath.Join(base, "v2")
	_ = os.MkdirAll(d, 0o700)
	_ = os.WriteFile(filepath.Join(d, recordsDir), nil, 0o600)
	if _, err := Open(d, Options{}); err == nil {
		t.Fatal("records as file")
	}
	// defaults applied
	v, err := Open(filepath.Join(base, "v3"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if v.opts.MaxSecrets != DefaultMaxSecrets || v.opts.KDF.MemoryKiB != DefaultKDFParams().MemoryKiB || v.opts.Now == nil {
		t.Fatal("defaults")
	}
	_ = v.Close()
	if DefaultDir != "/var/lib/csd/vault" {
		t.Fatal(DefaultDir)
	}
}

func TestCrashAtomicityPutReplace(t *testing.T) {
	e := newEnv(t)
	m := e.put(t, "a", KindPassword, []byte("old-value"))
	withCrash(t, func(dst string) error {
		if strings.HasSuffix(dst, m.ID+".json") {
			return errSimulatedCrash
		}
		return nil
	})
	if _, err := e.v.Replace(ctx, m.ID, PutRequest{Name: "a", Kind: KindPassword, Value: []byte("new-value")}, admin); !errors.Is(err, errSimulatedCrash) {
		t.Fatal(err)
	}
	// Temp file is left behind as a real crash would.
	ents, _ := os.ReadDir(filepath.Join(e.dir, recordsDir))
	tmp := 0
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), tmpPrefix) {
			tmp++
		}
	}
	if tmp != 1 {
		t.Fatalf("temp files = %d", tmp)
	}
	crashHook = nil
	e.reopen(t)
	if string(e.value(t, m.ID)) != "old-value" {
		t.Fatal("torn replace")
	}
	ents, _ = os.ReadDir(filepath.Join(e.dir, recordsDir))
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), tmpPrefix) {
			t.Fatal("temp not cleaned")
		}
	}
	// Crash on a new Put: nothing appears.
	withCrash(t, func(dst string) error {
		if strings.Contains(dst, recordsDir) {
			return errSimulatedCrash
		}
		return nil
	})
	if _, err := e.v.Put(ctx, PutRequest{Name: "b", Kind: KindPassword, Value: []byte("x")}, admin); err == nil {
		t.Fatal("put succeeded")
	}
	crashHook = nil
	e.reopen(t)
	l, _ := e.v.List(ctx)
	if len(l) != 1 {
		t.Fatalf("list = %d", len(l))
	}
	// Crash while deleting (dir sync after remove) is still consistent.
	if err := removeDurable(filepath.Join(e.dir, "does-not-exist")); err != nil {
		t.Fatal(err)
	}
}

func TestCrashDuringInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "v")
	withCrash(t, func(dst string) error {
		if strings.HasSuffix(dst, masterFile) {
			return errSimulatedCrash
		}
		return nil
	})
	if _, err := Open(dir, Options{KDF: fastKDF()}); !errors.Is(err, errSimulatedCrash) {
		t.Fatal(err)
	}
	crashHook = nil
	// keyring.json exists without master.key -> refuse (no silent re-key).
	if _, err := Open(dir, Options{KDF: fastKDF()}); err == nil {
		t.Fatal("expected refusal")
	}
}

func TestRotateDataKey(t *testing.T) {
	e := newEnv(t)
	var ids []string
	for i := 0; i < 5; i++ {
		ids = append(ids, e.put(t, fmt.Sprintf("s%d", i), KindPassword, []byte(fmt.Sprintf("v%d", i))).ID)
	}
	old := e.v.kr.active
	if err := e.v.RotateDataKey(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if e.v.kr.active == old || len(e.v.kr.keys) != 1 {
		t.Fatalf("keys after rotate: %d", len(e.v.kr.keys))
	}
	for _, id := range ids {
		raw, _ := os.ReadFile(e.v.recordPath(id))
		var r recordV1
		_ = json.Unmarshal(raw, &r)
		if r.KeyID != e.v.kr.active {
			t.Fatal("record not re-encrypted")
		}
	}
	e.reopen(t)
	for i, id := range ids {
		if string(e.value(t, id)) != fmt.Sprintf("v%d", i) {
			t.Fatal("value after rotation")
		}
	}
	if !e.sink.has("vault.data_key_rotated") {
		t.Fatal("no rotation event")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := e.v.RotateDataKey(cctx, admin); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestRotateDataKeyCrashMidway(t *testing.T) {
	e := newEnv(t)
	var ids []string
	for i := 0; i < 6; i++ {
		ids = append(ids, e.put(t, fmt.Sprintf("s%d", i), KindPassword, []byte(fmt.Sprintf("v%d", i))).ID)
	}
	writes := 0
	withCrash(t, func(dst string) error {
		if strings.Contains(dst, recordsDir) {
			writes++
			if writes == 3 {
				return errSimulatedCrash
			}
		}
		return nil
	})
	if err := e.v.RotateDataKey(ctx, admin); !errors.Is(err, errSimulatedCrash) {
		t.Fatal(err)
	}
	crashHook = nil
	e.reopen(t)
	if len(e.v.kr.keys) != 2 {
		t.Fatalf("expected old and new key retained, got %d", len(e.v.kr.keys))
	}
	for i, id := range ids {
		if string(e.value(t, id)) != fmt.Sprintf("v%d", i) {
			t.Fatal("value lost after crash")
		}
	}
	if err := e.v.RotateDataKey(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if len(e.v.kr.keys) != 1 {
		t.Fatalf("keys = %d", len(e.v.kr.keys))
	}
	// Crash while saving the new keyring: nothing changes.
	withCrash(t, func(dst string) error {
		if strings.HasSuffix(dst, keyringFile) {
			return errSimulatedCrash
		}
		return nil
	})
	if err := e.v.RotateDataKey(ctx, admin); !errors.Is(err, errSimulatedCrash) {
		t.Fatal(err)
	}
	crashHook = nil
	e.reopen(t)
	for i, id := range ids {
		if string(e.value(t, id)) != fmt.Sprintf("v%d", i) {
			t.Fatal("value lost")
		}
	}
}

func TestRotateMasterKey(t *testing.T) {
	e := newEnv(t)
	m := e.put(t, "a", KindPassword, []byte("value"))
	oldID := e.v.mk.id
	recBefore, _ := os.ReadFile(e.v.recordPath(m.ID))
	if err := e.v.RotateMasterKey(ctx, nil, admin); err != nil {
		t.Fatal(err)
	}
	if e.v.mk.id == oldID {
		t.Fatal("master id unchanged")
	}
	recAfter, _ := os.ReadFile(e.v.recordPath(m.ID))
	if !bytes.Equal(recBefore, recAfter) {
		t.Fatal("records should not be rewritten by master rotation")
	}
	if _, err := os.Stat(filepath.Join(e.dir, masterNextFile)); !os.IsNotExist(err) {
		t.Fatal("master.key.next left behind")
	}
	if string(e.value(t, m.ID)) != "value" {
		t.Fatal("value")
	}
	e.reopen(t)
	if string(e.value(t, m.ID)) != "value" {
		t.Fatal("value after reopen")
	}
	if err := e.v.RotateMasterKey(ctx, []byte("unexpected"), admin); !errors.Is(err, ErrBadPass) {
		t.Fatalf("pass on unprotected vault: %v", err)
	}
	if !e.sink.has("vault.master_key_rotated") {
		t.Fatal("event")
	}
}

func TestRotateMasterKeyCrashPoints(t *testing.T) {
	cases := []struct {
		name string
		hook func(dir string) func(string) error
	}{
		{"writing next", func(dir string) func(string) error {
			return func(dst string) error {
				if strings.HasSuffix(dst, masterNextFile) {
					return errSimulatedCrash
				}
				return nil
			}
		}},
		{"writing keyring", func(dir string) func(string) error {
			return func(dst string) error {
				if strings.HasSuffix(dst, keyringFile) {
					return errSimulatedCrash
				}
				return nil
			}
		}},
		{"promoting next", func(dir string) func(string) error {
			return func(dst string) error {
				if dst == filepath.Join(dir, masterFile) {
					return errSimulatedCrash
				}
				return nil
			}
		}},
	}
	for _, protected := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%s/protected=%v", tc.name, protected), func(t *testing.T) {
				var pass []byte
				if protected {
					pass = []byte("master-pass")
				}
				withPass := func(o *Options) { o.Passphrase = append([]byte(nil), pass...) }
				e := newEnv(t, withPass)
				m := e.put(t, "a", KindPassword, []byte("value"))
				withCrash(t, tc.hook(e.dir))
				if err := e.v.RotateMasterKey(ctx, pass, admin); !errors.Is(err, errSimulatedCrash) {
					t.Fatal(err)
				}
				crashHook = nil
				e.reopen(t, withPass)
				if string(e.value(t, m.ID)) != "value" {
					t.Fatal("value lost")
				}
				if _, err := os.Stat(filepath.Join(e.dir, masterNextFile)); !os.IsNotExist(err) {
					t.Fatal("next left behind after recovery")
				}
				e.reopen(t, withPass)
				if err := e.v.RotateMasterKey(ctx, pass, admin); err != nil {
					t.Fatal(err)
				}
				e.reopen(t, withPass)
				if string(e.value(t, m.ID)) != "value" {
					t.Fatal("value lost")
				}
			})
		}
	}
}

func TestMasterMismatchWithoutNext(t *testing.T) {
	e := newEnv(t)
	e.put(t, "a", KindPassword, []byte("1"))
	_ = e.v.Close()
	// Replace master.key with an unrelated key.
	mb, _ := encodeMaster(masterKey{id: "mk_other", key: make([]byte, keySize)}, nil, fastKDF(), time.Now())
	_ = os.WriteFile(filepath.Join(e.dir, masterFile), mb, 0o600)
	if _, err := Open(e.dir, e.options()); err == nil || !strings.Contains(err.Error(), "wrapped by master") {
		t.Fatalf("err = %v", err)
	}
	// A next file that does not match either.
	_ = os.WriteFile(filepath.Join(e.dir, masterNextFile), mb, 0o600)
	if _, err := Open(e.dir, e.options()); err == nil || !strings.Contains(err.Error(), "no master key matches") {
		t.Fatalf("err = %v", err)
	}
	_ = os.WriteFile(filepath.Join(e.dir, masterNextFile), []byte("x"), 0o600)
	if _, err := Open(e.dir, e.options()); err == nil {
		t.Fatal("bad next accepted")
	}
	_ = os.WriteFile(filepath.Join(e.dir, masterFile), []byte("x"), 0o600)
	if _, err := Open(e.dir, e.options()); err == nil {
		t.Fatal("bad master accepted")
	}
}

func TestPassphraseProtectedMaster(t *testing.T) {
	pass := []byte("correct horse")
	e := newEnv(t, func(o *Options) { o.Passphrase = []byte("correct horse") })
	if !e.v.Protected() {
		t.Fatal("not protected")
	}
	m := e.put(t, "a", KindPassword, []byte("value"))
	_ = e.v.Close()
	raw, _ := os.ReadFile(filepath.Join(e.dir, masterFile))
	var mf masterFileV1
	_ = json.Unmarshal(raw, &mf)
	if mf.Key != nil || mf.KDF == nil || mf.Protection != protectionPassphrase {
		t.Fatal("master key stored raw")
	}
	if _, err := Open(e.dir, e.options()); !errors.Is(err, ErrLocked) {
		t.Fatalf("no pass: %v", err)
	}
	if _, err := Open(e.dir, e.options(func(o *Options) { o.Passphrase = []byte("wrong") })); !errors.Is(err, ErrBadPass) {
		t.Fatalf("wrong pass: %v", err)
	}
	e.open(t, func(o *Options) { o.Passphrase = []byte("correct horse") })
	if e.v.opts.Passphrase != nil {
		t.Fatal("passphrase retained")
	}
	if string(e.value(t, m.ID)) != "value" {
		t.Fatal("value")
	}
	// Change passphrase.
	if err := e.v.SetMasterPassphrase(ctx, []byte("wrong"), []byte("new pass"), admin); !errors.Is(err, ErrBadPass) {
		t.Fatal(err)
	}
	if err := e.v.SetMasterPassphrase(ctx, nil, []byte("new pass"), admin); !errors.Is(err, ErrBadPass) {
		t.Fatal(err)
	}
	if err := e.v.SetMasterPassphrase(ctx, pass, []byte("new pass"), admin); err != nil {
		t.Fatal(err)
	}
	if err := e.v.RotateMasterKey(ctx, pass, admin); !errors.Is(err, ErrBadPass) {
		t.Fatal("old pass accepted")
	}
	if err := e.v.RotateMasterKey(ctx, []byte("new pass"), admin); err != nil {
		t.Fatal(err)
	}
	e.reopen(t, func(o *Options) { o.Passphrase = []byte("new pass") })
	if string(e.value(t, m.ID)) != "value" {
		t.Fatal("value")
	}
	// Remove passphrase.
	if err := e.v.SetMasterPassphrase(ctx, []byte("new pass"), nil, admin); err != nil {
		t.Fatal(err)
	}
	if e.v.Protected() {
		t.Fatal("still protected")
	}
	e.reopen(t)
	if string(e.value(t, m.ID)) != "value" {
		t.Fatal("value")
	}
	if !e.sink.has("vault.master_passphrase_changed") {
		t.Fatal("event")
	}
}

func TestConcurrentUseAndReplace(t *testing.T) {
	e := newEnv(t)
	m := e.put(t, "a", KindPassword, []byte("v0"))
	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if err := e.c.Use(ctx, m.ID, func(b []byte) error {
					if len(b) == 0 {
						return errors.New("empty")
					}
					return nil
				}); err != nil {
					errs <- err
				}
				_, _ = e.v.List(ctx)
			}
		}()
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if _, err := e.v.Replace(ctx, m.ID, PutRequest{Name: "a", Kind: KindPassword, Value: []byte(fmt.Sprintf("v%d-%d", i, j))}, admin); err != nil {
					errs <- err
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() { defer wg.Done(); _ = e.v.RotateDataKey(ctx, admin) }()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestErrorHelpers(t *testing.T) {
	if !IsCode(ErrNotFound, contracts.ErrNotFound) || IsCode(errors.New("x"), contracts.ErrNotFound) {
		t.Fatal("IsCode")
	}
	if !IsCode(fmt.Errorf("wrap: %w", ErrLocked), contracts.ErrLocked) {
		t.Fatal("wrapped")
	}
}
