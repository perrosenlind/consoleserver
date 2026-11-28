package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var exportPass = []byte("export-passphrase-1")

func TestExportImportSealed(t *testing.T) {
	src := newEnv(t)
	sshPass := []byte("sshpass-x")
	sentinel := []byte("SENTINEL-EXPORT-VALUE")
	a := src.put(t, "a", KindPassword, sentinel)
	b, err := src.v.Put(ctx, PutRequest{Name: "b", Kind: KindSSHPrivateKey, Value: sshKey(t, sshPass), Passphrase: sshPass}, admin)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := src.v.ExportSealed(ctx, exportPass, admin)
	if err != nil {
		t.Fatal(err)
	}
	if containsAny(blob, sentinel) || containsAny(blob, sshPass) {
		t.Fatal("cleartext in sealed blob")
	}
	if !src.sink.has("secrets.exported") {
		t.Fatal("event")
	}
	if n, err := VerifySealed(blob, exportPass); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if _, err := VerifySealed(blob, []byte("wrong-passphrase")); !errors.Is(err, ErrBadPass) {
		t.Fatal(err)
	}

	dst := newEnv(t)
	keep := dst.put(t, "keep", KindToken, []byte("t"))
	// wrong passphrase, also in dry-run
	for _, dry := range []bool{true, false} {
		if _, _, _, err := dst.v.ImportSealed(ctx, blob, []byte("wrong-passphrase"), false, dry, admin); !errors.Is(err, ErrBadPass) {
			t.Fatalf("dry=%v: %v", dry, err)
		}
	}
	add, upd, rem, err := dst.v.ImportSealed(ctx, blob, exportPass, false, true, admin)
	if err != nil || add != 2 || upd != 0 || rem != 0 {
		t.Fatal(add, upd, rem, err)
	}
	if l, _ := dst.v.List(ctx); len(l) != 1 {
		t.Fatal("dry run wrote")
	}
	add, upd, rem, err = dst.v.ImportSealed(ctx, blob, exportPass, false, false, admin)
	if err != nil || add != 2 || upd != 0 || rem != 0 {
		t.Fatal(add, upd, rem, err)
	}
	if !bytes.Equal(dst.value(t, a.ID), sentinel) {
		t.Fatal("value")
	}
	var gotPass []byte
	_ = dst.c.UseSecret(ctx, b.ID, func(p Plaintext) error { gotPass = append([]byte(nil), p.Passphrase...); return nil })
	if !bytes.Equal(gotPass, sshPass) {
		t.Fatal("ssh passphrase")
	}
	gb, _ := dst.v.Get(ctx, b.ID)
	if gb.Fingerprint != b.Fingerprint || !gb.CreatedAt.Equal(b.CreatedAt) {
		t.Fatal("metadata not preserved")
	}
	// merge again: all updated
	add, upd, rem, err = dst.v.ImportSealed(ctx, blob, exportPass, false, false, admin)
	if err != nil || add != 0 || upd != 2 || rem != 0 {
		t.Fatal(add, upd, rem, err)
	}
	// replace removes "keep"
	add, upd, rem, err = dst.v.ImportSealed(ctx, blob, exportPass, true, true, admin)
	if err != nil || rem != 1 {
		t.Fatal(add, upd, rem, err)
	}
	if _, err := dst.v.Get(ctx, keep.ID); err != nil {
		t.Fatal("dry-run replace deleted")
	}
	if _, _, _, err = dst.v.ImportSealed(ctx, blob, exportPass, true, false, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.v.Get(ctx, keep.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("replace kept extra secret")
	}
	scanDir(t, dst.dir, sentinel)
	if !dst.sink.has("secrets.imported") {
		t.Fatal("event")
	}
}

func TestImportSealedErrors(t *testing.T) {
	src := newEnv(t)
	src.put(t, "a", KindPassword, []byte("x"))
	blob, _ := src.v.ExportSealed(ctx, exportPass, admin)

	if _, err := src.v.ExportSealed(ctx, []byte("short"), admin); !IsCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	// name collision in merge mode
	dst := newEnv(t)
	dst.put(t, "a", KindPassword, []byte("y"))
	if _, _, _, err := dst.v.ImportSealed(ctx, blob, exportPass, false, false, admin); !IsCode(err, contracts.ErrConflict) {
		t.Fatal(err)
	}
	// replace mode resolves it
	if _, _, _, err := dst.v.ImportSealed(ctx, blob, exportPass, true, false, admin); err != nil {
		t.Fatal(err)
	}
	// capacity
	small := newEnv(t, func(o *Options) { o.MaxSecrets = 1 })
	small.put(t, "z", KindPassword, []byte("y"))
	if _, _, _, err := small.v.ImportSealed(ctx, blob, exportPass, false, true, admin); !IsCode(err, contracts.ErrResourceLimit) {
		t.Fatal(err)
	}

	var envl sealedEnvelope
	_ = json.Unmarshal(blob, &envl)
	mut := func(f func(*sealedEnvelope)) []byte {
		e := envl
		e.Box = append([]byte(nil), envl.Box...)
		f(&e)
		b, _ := json.Marshal(e)
		return b
	}
	bad := map[string][]byte{
		"not json": []byte("{"),
		"format":   mut(func(e *sealedEnvelope) { e.Format = "x" }),
		"kdf json": mut(func(e *sealedEnvelope) { e.KDF = json.RawMessage(`"x"`) }),
		"kdf huge": mut(func(e *sealedEnvelope) {
			e.KDF = json.RawMessage(strings.Replace(string(e.KDF), `"memory_kib":8`, `"memory_kib":4194304`, 1))
		}),
		"kdf time": mut(func(e *sealedEnvelope) {
			e.KDF = json.RawMessage(strings.Replace(string(e.KDF), `"time":1`, `"time":1000`, 1))
		}),
		"kdf edited": mut(func(e *sealedEnvelope) {
			e.KDF = json.RawMessage(strings.Replace(string(e.KDF), `"time":1`, `"time":2`, 1))
		}),
		"box":     mut(func(e *sealedEnvelope) { e.Box[len(e.Box)-1] ^= 1 }),
		"too big": make([]byte, MaxSealedSize+1),
	}
	for name, b := range bad {
		if _, _, _, err := dst.v.ImportSealed(ctx, b, exportPass, false, true, admin); err == nil {
			t.Errorf("%s accepted", name)
		}
		if _, err := VerifySealed(b, exportPass); err == nil {
			t.Errorf("verify %s accepted", name)
		}
	}
}

func TestCheckPayload(t *testing.T) {
	id1, _ := newID("sec_")
	id2, _ := newID("sec_")
	rec := func(id, name string) exportRecord {
		return exportRecord{ID: id, Name: name, Kind: KindPassword, Value: []byte("v")}
	}
	cases := []struct {
		name string
		p    exportPayload
		ok   bool
	}{
		{"ok", exportPayload{Secrets: []exportRecord{rec(id1, "a"), rec(id2, "b")}}, true},
		{"bad id", exportPayload{Secrets: []exportRecord{rec("../x", "a")}}, false},
		{"dup id", exportPayload{Secrets: []exportRecord{rec(id1, "a"), rec(id1, "b")}}, false},
		{"dup name", exportPayload{Secrets: []exportRecord{rec(id1, "a"), rec(id2, "a")}}, false},
		{"invalid value", exportPayload{Secrets: []exportRecord{{ID: id1, Name: "a", Kind: KindWiFiPSK, Value: []byte("x")}}}, false},
	}
	for _, tc := range cases {
		if err := checkPayload(&tc.p); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
