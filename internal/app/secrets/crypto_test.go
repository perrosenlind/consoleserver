package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckKDFParams(t *testing.T) {
	good := fastKDF()
	good.Salt = make([]byte, 16)
	mod := func(f func(*KDFParams)) KDFParams { p := good; f(&p); return p }
	cases := []struct {
		name string
		p    KDFParams
		ok   bool
	}{
		{"good", good, true},
		{"alg", mod(func(p *KDFParams) { p.Alg = "scrypt" }), false},
		{"time0", mod(func(p *KDFParams) { p.Time = 0 }), false},
		{"time big", mod(func(p *KDFParams) { p.Time = maxKDFTime + 1 }), false},
		{"mem small", mod(func(p *KDFParams) { p.MemoryKiB = 1 }), false},
		{"mem huge", mod(func(p *KDFParams) { p.MemoryKiB = 4 << 20 }), false},
		{"threads0", mod(func(p *KDFParams) { p.Threads = 0 }), false},
		{"threads big", mod(func(p *KDFParams) { p.Threads = 64 }), false},
		{"salt short", mod(func(p *KDFParams) { p.Salt = []byte("x") }), false},
		{"salt long", mod(func(p *KDFParams) { p.Salt = make([]byte, 65) }), false},
		{"default", mod(func(p *KDFParams) { d := DefaultKDFParams(); d.Salt = p.Salt; *p = d }), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckKDFParams(tc.p)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v", err)
			}
		})
	}
	if _, err := deriveKey(nil, good); err == nil {
		t.Fatal("empty pass")
	}
	if _, err := deriveKey([]byte("x"), KDFParams{}); err == nil {
		t.Fatal("bad params")
	}
	k1, _ := deriveKey([]byte("x"), good)
	k2, _ := deriveKey([]byte("x"), good)
	if len(k1) != keySize || !bytes.Equal(k1, k2) {
		t.Fatal("derive not deterministic")
	}
}

func TestSealOpen(t *testing.T) {
	key, _ := randomKey()
	box, err := seal(key, []byte("hello"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := open(key, box, []byte("aad"))
	if err != nil || string(pt) != "hello" {
		t.Fatal(err)
	}
	if _, err := open(key, box, []byte("other")); !errors.Is(err, errOpen) {
		t.Fatal("aad not bound")
	}
	if _, err := open(key, box[:5], nil); !errors.Is(err, errOpen) {
		t.Fatal("short box")
	}
	if _, err := seal([]byte("short"), nil, nil); err == nil {
		t.Fatal("bad key len")
	}
	if _, err := open([]byte("short"), box, nil); err == nil {
		t.Fatal("bad key len")
	}
	b := []byte{1, 2, 3}
	zero(b)
	if !bytes.Equal(b, []byte{0, 0, 0}) {
		t.Fatal("zero")
	}
}

func TestPlainEncoding(t *testing.T) {
	cases := []struct{ v, p []byte }{
		{[]byte("v"), nil},
		{[]byte("value"), []byte("pass")},
		{[]byte{}, []byte("p")},
	}
	for _, tc := range cases {
		v, p, err := decodePlain(encodePlain(tc.v, tc.p))
		if err != nil || !bytes.Equal(v, tc.v) || !bytes.Equal(p, tc.p) {
			t.Fatalf("round trip %q %q: %q %q %v", tc.v, tc.p, v, p, err)
		}
	}
	bad := [][]byte{
		nil,
		{0, 0},
		{0, 0, 0, 9, 1},
		{0, 0, 0, 0, 0, 0, 0, 5},
		append(encodePlain([]byte("a"), nil), 1),
	}
	for i, b := range bad {
		if _, _, err := decodePlain(b); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestMasterEncoding(t *testing.T) {
	key, _ := randomKey()
	mk := masterKey{id: "mk_1", key: key}
	raw, err := encodeMaster(mk, nil, fastKDF(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeMaster(raw, nil)
	if err != nil || got.id != mk.id || !bytes.Equal(got.key, key) {
		t.Fatal(err)
	}
	wrapped, err := encodeMaster(mk, []byte("pw"), fastKDF(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wrapped, key) {
		t.Fatal("raw key in wrapped file")
	}
	if _, err := decodeMaster(wrapped, nil); !errors.Is(err, ErrLocked) {
		t.Fatal(err)
	}
	if _, err := decodeMaster(wrapped, []byte("nope")); !errors.Is(err, ErrBadPass) {
		t.Fatal(err)
	}
	if got, err := decodeMaster(wrapped, []byte("pw")); err != nil || !bytes.Equal(got.key, key) {
		t.Fatal(err)
	}
	if _, err := encodeMaster(mk, []byte("pw"), KDFParams{Alg: "bad"}, time.Now()); err == nil {
		t.Fatal("bad kdf accepted")
	}
	edit := func(f func(*masterFileV1)) []byte {
		var m masterFileV1
		_ = json.Unmarshal(wrapped, &m)
		f(&m)
		b, _ := json.Marshal(m)
		return b
	}
	editRaw := func(f func(*masterFileV1)) []byte {
		var m masterFileV1
		_ = json.Unmarshal(raw, &m)
		f(&m)
		b, _ := json.Marshal(m)
		return b
	}
	bad := map[string][]byte{
		"json":       []byte("{"),
		"version":    editRaw(func(m *masterFileV1) { m.Version = 9 }),
		"no id":      editRaw(func(m *masterFileV1) { m.ID = "" }),
		"key len":    editRaw(func(m *masterFileV1) { m.Key = []byte("x") }),
		"protection": editRaw(func(m *masterFileV1) { m.Protection = "tpm" }),
		"no kdf":     edit(func(m *masterFileV1) { m.KDF = nil }),
		"bad kdf":    edit(func(m *masterFileV1) { m.KDF.MemoryKiB = 1 << 30 }),
		"id swapped": edit(func(m *masterFileV1) { m.ID = "mk_2" }),
	}
	for name, b := range bad {
		if _, err := decodeMaster(b, []byte("pw")); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Wrapped key of wrong length.
	kek, _ := deriveKey([]byte("pw"), func() KDFParams { p, _ := withFreshSalt(fastKDF()); return p }())
	_ = kek
}

func TestKeyring(t *testing.T) {
	key, _ := randomKey()
	mk := masterKey{id: "mk_a", key: key}
	fp, _ := randomKey()
	kr := &keyring{fpKey: fp, keys: map[string][]byte{}, created: map[string]time.Time{}}
	k1, _ := kr.addKey(time.Now())
	k2, _ := kr.addKey(time.Now())
	if kr.active != k2 {
		t.Fatal("active")
	}
	b, err := kr.encode(mk)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := keyringMasterID(b); err != nil || id != "mk_a" {
		t.Fatal(id, err)
	}
	if _, err := keyringMasterID([]byte("x")); err == nil {
		t.Fatal("bad json")
	}
	got, err := decodeKeyring(b, mk)
	if err != nil || len(got.keys) != 2 || !bytes.Equal(got.fpKey, fp) {
		t.Fatal(err)
	}
	if _, err := decodeKeyring(b, masterKey{id: "mk_b", key: key}); err == nil {
		t.Fatal("wrong master id")
	}
	other, _ := randomKey()
	var f keyringV1
	_ = json.Unmarshal(b, &f)
	f.MasterID = "mk_a"
	if _, err := decodeKeyring(b, masterKey{id: "mk_a", key: other}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("wrong master key: %v", err)
	}
	f.Version = 2
	vb, _ := json.Marshal(f)
	if _, err := decodeKeyring(vb, mk); err == nil {
		t.Fatal("version")
	}
	f.Version = 1
	f.Active = "dk_missing"
	ab, _ := json.Marshal(f)
	if _, err := decodeKeyring(ab, mk); err == nil {
		t.Fatal("missing active")
	}
	if _, err := decodeKeyring([]byte("x"), mk); err == nil {
		t.Fatal("json")
	}
	if !got.prune(map[string]bool{}) || len(got.keys) != 1 {
		t.Fatal("prune")
	}
	if got.prune(map[string]bool{k1: true}) {
		t.Fatal("prune twice changed")
	}
}

func TestAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := writeFileAtomic(p, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(p, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "two" {
		t.Fatal(string(b))
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	if err := writeFileAtomic(filepath.Join(dir, "missing", "f"), nil, 0o600); err == nil {
		t.Fatal("missing dir")
	}
	withCrash(t, func(string) error { return errSimulatedCrash })
	if err := writeFileAtomic(p, []byte("three"), 0o600); !errors.Is(err, errSimulatedCrash) {
		t.Fatal(err)
	}
	if err := renameDurable(p, p+".x"); !errors.Is(err, errSimulatedCrash) {
		t.Fatal(err)
	}
	crashHook = nil
	b, _ = os.ReadFile(p)
	if string(b) != "two" {
		t.Fatal("torn write")
	}
	if err := cleanTemp(dir); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			t.Fatal("temp left")
		}
	}
	if err := cleanTemp(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("missing dir")
	}
	if err := renameDurable(filepath.Join(dir, "nope"), p); err == nil {
		t.Fatal("rename missing")
	}
	if err := syncDir(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("sync missing")
	}
	if err := removeDurable(p); err != nil {
		t.Fatal(err)
	}
}

func TestNewID(t *testing.T) {
	a, _ := newID("sec_")
	b, _ := newID("sec_")
	if a == b || !ValidID(a) {
		t.Fatal(a, b)
	}
	for _, bad := range []string{"", "sec_", "sec_ABC", "../x", "sec_" + strings.Repeat("0", 31)} {
		if ValidID(bad) {
			t.Fatal(bad)
		}
	}
}
