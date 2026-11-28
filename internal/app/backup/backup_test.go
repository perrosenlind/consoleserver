package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/secrets"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var ctx = context.Background()

var admin = contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb}

type txKey struct{}

// fakeTransactor snapshots every fake store on Begin and restores on Rollback.
type fakeTransactor struct {
	stores    []*fakeSection
	beginErr  error
	commitErr error
	begun     int
	committed int
	rolled    int
}

type fakeTx struct {
	t    *fakeTransactor
	snap []map[string]string
	done bool
}

func (ft *fakeTransactor) Begin(ctx context.Context) (context.Context, Tx, error) {
	if ft.beginErr != nil {
		return nil, nil, ft.beginErr
	}
	ft.begun++
	tx := &fakeTx{t: ft}
	for _, s := range ft.stores {
		cp := map[string]string{}
		for k, v := range s.items {
			cp[k] = v
		}
		tx.snap = append(tx.snap, cp)
	}
	return context.WithValue(ctx, txKey{}, tx), tx, nil
}

func (tx *fakeTx) Commit() error {
	if tx.t.commitErr != nil {
		return tx.t.commitErr
	}
	tx.done = true
	tx.t.committed++
	return nil
}

func (tx *fakeTx) Rollback() error {
	if tx.done {
		return nil
	}
	for i, s := range tx.t.stores {
		s.items = tx.snap[i]
	}
	tx.done = true
	tx.t.rolled++
	return nil
}

type item struct {
	ID    string `json:"id"`
	Value string `json:"value"`
}

type fakeSection struct {
	name       string
	items      map[string]string
	failExport error
	badJSON    bool
	failImport error
	sawTx      bool
}

func (f *fakeSection) Name() string { return f.name }

func (f *fakeSection) Export(context.Context) (json.RawMessage, error) {
	if f.failExport != nil {
		return nil, f.failExport
	}
	if f.badJSON {
		return json.RawMessage("{"), nil
	}
	var out []item
	for k, v := range f.items {
		out = append(out, item{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if out == nil {
		out = []item{}
	}
	return json.Marshal(out)
}

func (f *fakeSection) Validate(data json.RawMessage) error {
	var items []item
	if err := json.Unmarshal(data, &items); err != nil {
		return err
	}
	for _, it := range items {
		if it.Value == "INVALID" {
			return errors.New("invalid item")
		}
	}
	return nil
}

func (f *fakeSection) Import(ctx context.Context, data json.RawMessage, mode Mode) error {
	if ctx.Value(txKey{}) == nil {
		return errors.New("no tx in context")
	}
	f.sawTx = true
	var items []item
	if err := json.Unmarshal(data, &items); err != nil {
		return err
	}
	if mode == ModeReplace {
		f.items = map[string]string{}
	}
	for _, it := range items {
		f.items[it.ID] = it.Value
	}
	return f.failImport
}

// differSection adds a custom Diff.
type differSection struct {
	*fakeSection
	err error
}

func (d differSection) Diff(context.Context, json.RawMessage, Mode) (SectionDiff, error) {
	return SectionDiff{Added: 42}, d.err
}

type env struct {
	reg  *Registry
	tx   *fakeTransactor
	secs map[string]*fakeSection
	svc  *Service
}

func newEnv(t *testing.T, vault SecretsArchive, data map[string]map[string]string) *env {
	t.Helper()
	e := &env{reg: NewRegistry(), tx: &fakeTransactor{}, secs: map[string]*fakeSection{}}
	for _, n := range []string{"adapters", "devices", "macros"} {
		s := &fakeSection{name: n, items: map[string]string{}}
		for k, v := range data[n] {
			s.items[k] = v
		}
		e.secs[n] = s
		e.tx.stores = append(e.tx.stores, s)
		if err := e.reg.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	svc, err := New(Config{Registry: e.reg, Transactor: e.tx, Secrets: vault, ProductVersion: "1.2.3",
		Now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

var sample = map[string]map[string]string{
	"adapters": {"a1": "CONSOLE-01", "a2": "CONSOLE-02"},
	"devices":  {"d1": "FGT-LAB-A"},
	"macros":   {"m1": "show version"},
}

func (e *env) export(t *testing.T, opt ExportOptions) ([]byte, Manifest) {
	t.Helper()
	var buf bytes.Buffer
	m, err := e.svc.Export(ctx, &buf, opt)
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), m
}

func (e *env) imp(b []byte, opt ImportOptions) (ImportReport, error) {
	return e.svc.Import(ctx, bytes.NewReader(b), int64(len(b)), opt)
}

func TestRoundTrip(t *testing.T) {
	src := newEnv(t, nil, sample)
	arc, m := src.export(t, ExportOptions{})
	if m.FormatVersion != FormatVersion || m.ProductVersion != "1.2.3" || m.CreatedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("manifest %+v", m)
	}
	if strings.Join(m.Sections, ",") != "adapters,devices,macros" || m.SecretsIncluded || len(m.Checksums) != 3 {
		t.Fatalf("manifest %+v", m)
	}
	// manifest.json in archive equals returned manifest
	zr, _ := zip.NewReader(bytes.NewReader(arc), int64(len(arc)))
	for _, f := range zr.File {
		if f.Name == secretsPath {
			t.Fatal("secrets exported by default")
		}
	}
	dst := newEnv(t, nil, nil)
	rep, err := dst.imp(arc, ImportOptions{Mode: ModeReplace})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DryRun || rep.Secrets != nil || len(rep.Sections) != 3 {
		t.Fatalf("report %+v", rep)
	}
	for n, want := range sample {
		got := dst.secs[n].items
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("%s: %v != %v", n, got, want)
		}
		if !dst.secs[n].sawTx {
			t.Fatal("import without tx ctx")
		}
	}
	if dst.tx.committed != 1 || dst.tx.rolled != 0 {
		t.Fatal("tx")
	}
}

func TestExportSubsetAndErrors(t *testing.T) {
	e := newEnv(t, nil, sample)
	_, m := e.export(t, ExportOptions{Sections: []string{"devices"}})
	if len(m.Sections) != 1 || m.Sections[0] != "devices" {
		t.Fatal(m.Sections)
	}
	var buf bytes.Buffer
	cases := []struct {
		name string
		opt  ExportOptions
		prep func()
		code contracts.ErrorCode
	}{
		{"unknown", ExportOptions{Sections: []string{"nope"}}, nil, contracts.ErrInvalid},
		{"dup", ExportOptions{Sections: []string{"devices", "devices"}}, nil, contracts.ErrInvalid},
		{"no vault", ExportOptions{IncludeSecrets: true, Passphrase: []byte("x")}, nil, contracts.ErrUnavailable},
	}
	for _, tc := range cases {
		if _, err := e.svc.Export(ctx, &buf, tc.opt); !isCode(err, tc.code) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	ev := newEnv(t, &fakeVault{}, sample)
	if _, err := ev.svc.Export(ctx, &buf, ExportOptions{IncludeSecrets: true}); !isCode(err, contracts.ErrInvalid) {
		t.Fatal("no passphrase", err)
	}
	ev.svc.cfg.Secrets = &fakeVault{exportErr: errors.New("vault down")}
	if _, err := ev.svc.Export(ctx, &buf, ExportOptions{IncludeSecrets: true, Passphrase: []byte("p")}); err == nil {
		t.Fatal("vault error swallowed")
	}
	e.secs["devices"].failExport = errors.New("db down")
	if _, err := e.svc.Export(ctx, &buf, ExportOptions{}); err == nil || !strings.Contains(err.Error(), "db down") {
		t.Fatal(err)
	}
	e.secs["devices"].failExport = nil
	e.secs["devices"].badJSON = true
	if _, err := e.svc.Export(ctx, &buf, ExportOptions{}); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Fatal(err)
	}
	e.secs["devices"].badJSON = false
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.svc.Export(cctx, &buf, ExportOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := e.svc.Export(ctx, failWriter{}, ExportOptions{}); err == nil {
		t.Fatal("writer error swallowed")
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("nil registry")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func isCode(err error, c contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == c
}

func TestMergeReplaceAndDiff(t *testing.T) {
	src := newEnv(t, nil, sample)
	arc, _ := src.export(t, ExportOptions{})
	cur := map[string]map[string]string{
		"adapters": {"a1": "CONSOLE-01", "a2": "OLD", "a9": "EXTRA"},
		"devices":  {},
		"macros":   {"m1": "show version"},
	}
	for _, tc := range []struct {
		mode Mode
		want map[string]SectionDiff
	}{
		{ModeReplace, map[string]SectionDiff{
			"adapters": {Name: "adapters", Unchanged: 1, Changed: 1, Removed: 1},
			"devices":  {Name: "devices", Added: 1},
			"macros":   {Name: "macros", Unchanged: 1},
		}},
		{ModeMerge, map[string]SectionDiff{
			"adapters": {Name: "adapters", Unchanged: 2, Changed: 1},
			"devices":  {Name: "devices", Added: 1},
			"macros":   {Name: "macros", Unchanged: 1},
		}},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			dst := newEnv(t, nil, cur)
			rep, err := dst.imp(arc, ImportOptions{Mode: tc.mode, DryRun: true})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.DryRun || dst.tx.begun != 0 {
				t.Fatal("dry run began tx")
			}
			for _, d := range rep.Sections {
				if d != tc.want[d.Name] {
					t.Errorf("%s: %+v want %+v", d.Name, d, tc.want[d.Name])
				}
			}
			if dst.secs["adapters"].items["a2"] != "OLD" {
				t.Fatal("dry run wrote")
			}
			if _, err := dst.imp(arc, ImportOptions{Mode: tc.mode}); err != nil {
				t.Fatal(err)
			}
			_, extra := dst.secs["adapters"].items["a9"]
			if extra != (tc.mode == ModeMerge) {
				t.Fatalf("a9 present=%v in mode %s", extra, tc.mode)
			}
			if dst.secs["adapters"].items["a2"] != "CONSOLE-02" {
				t.Fatal("not updated")
			}
		})
	}
}

func TestDifferAndDiffErrors(t *testing.T) {
	src := newEnv(t, nil, sample)
	arc, _ := src.export(t, ExportOptions{})
	reg := NewRegistry()
	fs := &fakeSection{name: "adapters", items: map[string]string{}}
	_ = reg.Register(differSection{fakeSection: fs})
	fd := &fakeSection{name: "devices", items: map[string]string{}, failExport: errors.New("offline")}
	_ = reg.Register(fd)
	_ = reg.Register(&fakeSection{name: "macros", items: map[string]string{}})
	svc, _ := New(Config{Registry: reg})
	rep, err := svc.Import(ctx, bytes.NewReader(arc), int64(len(arc)), ImportOptions{Mode: ModeMerge, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Sections[0].Added != 42 || rep.Sections[0].Name != "adapters" {
		t.Fatalf("differ not used: %+v", rep.Sections[0])
	}
	if !strings.Contains(rep.Sections[1].Note, "offline") {
		t.Fatalf("export error note: %+v", rep.Sections[1])
	}
	// No transactor: only dry-run works.
	if _, err := svc.Import(ctx, bytes.NewReader(arc), int64(len(arc)), ImportOptions{Mode: ModeMerge}); !isCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
	reg2 := NewRegistry()
	_ = reg2.Register(differSection{fakeSection: fs, err: errors.New("diff broke")})
	svc2, _ := New(Config{Registry: reg2})
	if _, err := svc2.Import(ctx, bytes.NewReader(arc), int64(len(arc)), ImportOptions{Mode: ModeMerge, DryRun: true, IgnoreUnknown: true}); err == nil {
		t.Fatal("diff error swallowed")
	}
}

func TestGenericDiff(t *testing.T) {
	cases := []struct {
		name      string
		cur, next string
		mode      Mode
		want      SectionDiff
	}{
		{"object equal", `{"a":1,"b":2}`, `{"b":2, "a":1}`, ModeReplace, SectionDiff{Unchanged: 1}},
		{"object changed", `{"a":1}`, `{"a":2}`, ModeReplace, SectionDiff{Changed: 1, Note: "compared as a whole"}},
		{"keyed by name", `[{"name":"x","v":1}]`, `[{"name":"x","v":2},{"name":"y"}]`, ModeMerge, SectionDiff{Changed: 1, Added: 1}},
		{"no key", `[{"v":1}]`, `[{"v":1}]`, ModeMerge, SectionDiff{Unchanged: 1}},
		{"dup key", `[{"id":"a"},{"id":"a"}]`, `[{"id":"a"}]`, ModeMerge, SectionDiff{Changed: 1, Note: "compared as a whole"}},
		{"invalid", `{`, `{`, ModeMerge, SectionDiff{Unchanged: 1}},
		{"removed merge", `[{"id":"a"}]`, `[]`, ModeMerge, SectionDiff{Unchanged: 1}},
		{"removed replace", `[{"id":"a"}]`, `[]`, ModeReplace, SectionDiff{Removed: 1}},
	}
	for _, tc := range cases {
		if got := genericDiff(json.RawMessage(tc.cur), json.RawMessage(tc.next), tc.mode); got != tc.want {
			t.Errorf("%s: %+v want %+v", tc.name, got, tc.want)
		}
	}
}

func TestTransactionalApply(t *testing.T) {
	src := newEnv(t, nil, sample)
	arc, _ := src.export(t, ExportOptions{})
	cur := map[string]map[string]string{"adapters": {"keep": "me"}, "devices": {"keep": "me"}}

	dst := newEnv(t, nil, cur)
	dst.secs["devices"].failImport = errors.New("constraint violation")
	if _, err := dst.imp(arc, ImportOptions{Mode: ModeReplace}); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatal(err)
	}
	if dst.tx.rolled != 1 || dst.tx.committed != 0 {
		t.Fatal("no rollback")
	}
	if fmt.Sprint(dst.secs["adapters"].items) != "map[keep:me]" {
		t.Fatalf("first section not rolled back: %v", dst.secs["adapters"].items)
	}

	dst = newEnv(t, nil, cur)
	dst.tx.commitErr = errors.New("commit failed")
	if _, err := dst.imp(arc, ImportOptions{Mode: ModeReplace}); err == nil || !strings.Contains(err.Error(), "commit") {
		t.Fatal(err)
	}
	if fmt.Sprint(dst.secs["adapters"].items) != "map[keep:me]" {
		t.Fatal("commit failure not rolled back")
	}

	dst = newEnv(t, nil, cur)
	dst.tx.beginErr = errors.New("db locked")
	if _, err := dst.imp(arc, ImportOptions{Mode: ModeReplace}); err == nil || !strings.Contains(err.Error(), "begin") {
		t.Fatal(err)
	}

	// Rollback failure is reported.
	dst = newEnv(t, nil, cur)
	dst.secs["adapters"].failImport = errors.New("x")
	dst.svc.cfg.Transactor = badRollback{}
	if _, err := dst.imp(arc, ImportOptions{Mode: ModeReplace}); err == nil || !strings.Contains(err.Error(), "rollback failed") {
		t.Fatal(err)
	}
}

type badRollback struct{}

func (badRollback) Begin(ctx context.Context) (context.Context, Tx, error) {
	return context.WithValue(ctx, txKey{}, 1), badRollback{}, nil
}
func (badRollback) Commit() error   { return nil }
func (badRollback) Rollback() error { return errors.New("rollback broke") }

func TestImportOptions(t *testing.T) {
	src := newEnv(t, nil, sample)
	arc, _ := src.export(t, ExportOptions{})
	dst := newEnv(t, nil, nil)
	if _, err := dst.imp(arc, ImportOptions{Mode: "upsert"}); !isCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	rep, err := dst.imp(arc, ImportOptions{Mode: ModeMerge, Sections: []string{"devices"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(dst.secs["adapters"].items) != 0 || len(dst.secs["devices"].items) != 1 {
		t.Fatal("filter not applied")
	}
	skipped := 0
	for _, s := range rep.Sections {
		if s.Skipped {
			skipped++
		}
	}
	if skipped != 2 {
		t.Fatalf("skipped = %d", skipped)
	}
	if _, err := dst.imp(arc, ImportOptions{Mode: ModeMerge, Sections: []string{"nope"}}); !isCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	// Archive with a section this build does not know.
	reg := NewRegistry()
	_ = reg.Register(&fakeSection{name: "devices", items: map[string]string{}})
	small, _ := New(Config{Registry: reg, Transactor: &fakeTransactor{}})
	if _, err := small.Import(ctx, bytes.NewReader(arc), int64(len(arc)), ImportOptions{Mode: ModeMerge}); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatal(err)
	}
	rep, err = small.Import(ctx, bytes.NewReader(arc), int64(len(arc)), ImportOptions{Mode: ModeMerge, IgnoreUnknown: true})
	if err != nil || len(rep.Sections) != 3 {
		t.Fatal(rep, err)
	}
	// Selecting only a known section ignores unknown ones too.
	if _, err := small.Import(ctx, bytes.NewReader(arc), int64(len(arc)), ImportOptions{Mode: ModeMerge, Sections: []string{"devices"}}); err != nil {
		t.Fatal(err)
	}
	// Validation failure blocks everything.
	bad := newEnv(t, nil, map[string]map[string]string{"macros": {"m": "INVALID"}})
	barc, _ := bad.export(t, ExportOptions{})
	dst2 := newEnv(t, nil, nil)
	if _, err := dst2.imp(barc, ImportOptions{Mode: ModeReplace}); !isCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	if dst2.tx.begun != 0 {
		t.Fatal("tx begun despite invalid section")
	}
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(nil); err == nil {
		t.Fatal("nil")
	}
	for _, bad := range []string{"", "Bad", "1x", "a-b", strings.Repeat("a", 65)} {
		if err := r.Register(&fakeSection{name: bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, n := range StandardSections {
		if err := r.Register(&fakeSection{name: n}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Register(&fakeSection{name: "devices"}); err == nil {
		t.Fatal("dup")
	}
	if strings.Join(r.Sections(), ",") != strings.Join(StandardSections, ",") {
		t.Fatal("order")
	}
	if err := r.RegisterMigration(1, func(map[string]json.RawMessage) error { return nil }); err == nil {
		t.Fatal("migration from current version accepted")
	}
	if Mode("x").Valid() || !ModeMerge.Valid() {
		t.Fatal("mode")
	}
}

func TestMigrations(t *testing.T) {
	// Write a v1 archive whose macros section is called "old_macros".
	reg1 := NewRegistry()
	old := &fakeSection{name: "old_macros", items: map[string]string{"m1": "show ver"}}
	_ = reg1.Register(old)
	svc1, _ := New(Config{Registry: reg1})
	var buf bytes.Buffer
	if _, err := svc1.Export(ctx, &buf, ExportOptions{}); err != nil {
		t.Fatal(err)
	}
	arc := buf.Bytes()

	mk := func() (*Registry, *fakeSection) {
		r := NewRegistry()
		r.current = 3
		s := &fakeSection{name: "macros", items: map[string]string{}}
		_ = r.Register(s)
		return r, s
	}
	r, s := mk()
	calls := []int{}
	_ = r.RegisterMigration(1, func(d map[string]json.RawMessage) error {
		calls = append(calls, 1)
		d["macros"] = d["old_macros"]
		delete(d, "old_macros")
		return nil
	})
	_ = r.RegisterMigration(2, func(d map[string]json.RawMessage) error {
		calls = append(calls, 2)
		var items []item
		_ = json.Unmarshal(d["macros"], &items)
		for i := range items {
			items[i].Value = strings.ToUpper(items[i].Value)
		}
		d["macros"], _ = json.Marshal(items)
		return nil
	})
	if err := r.RegisterMigration(2, func(map[string]json.RawMessage) error { return nil }); err == nil {
		t.Fatal("dup migration")
	}
	if err := r.RegisterMigration(0, func(map[string]json.RawMessage) error { return nil }); err == nil {
		t.Fatal("from 0")
	}
	if err := r.RegisterMigration(1, nil); err == nil {
		t.Fatal("nil")
	}
	svc, _ := New(Config{Registry: r, Transactor: &fakeTransactor{}})
	rep, err := svc.Import(ctx, bytes.NewReader(arc), int64(len(arc)), ImportOptions{Mode: ModeReplace})
	if err != nil {
		t.Fatal(err)
	}
	if rep.MigratedFrom != 1 || fmt.Sprint(calls) != "[1 2]" || s.items["m1"] != "SHOW VER" {
		t.Fatalf("migrated=%d calls=%v items=%v", rep.MigratedFrom, calls, s.items)
	}
	// Missing step.
	r2, _ := mk()
	_ = r2.RegisterMigration(1, func(map[string]json.RawMessage) error { return nil })
	svc2, _ := New(Config{Registry: r2})
	if _, err := svc2.Import(ctx, bytes.NewReader(arc), int64(len(arc)), ImportOptions{Mode: ModeReplace, DryRun: true}); err == nil || !strings.Contains(err.Error(), "no migration from format version 2") {
		t.Fatal(err)
	}
	// Failing step.
	r3, _ := mk()
	_ = r3.RegisterMigration(1, func(map[string]json.RawMessage) error { return errors.New("bad data") })
	svc3, _ := New(Config{Registry: r3})
	if _, err := svc3.Import(ctx, bytes.NewReader(arc), int64(len(arc)), ImportOptions{Mode: ModeReplace, DryRun: true}); err == nil || !strings.Contains(err.Error(), "bad data") {
		t.Fatal(err)
	}
	// Newer than supported is rejected by an older build.
	_, _ = svc.Export(ctx, &buf, ExportOptions{})
	var v3 bytes.Buffer
	_, _ = svc.Export(ctx, &v3, ExportOptions{})
	old1, _ := New(Config{Registry: reg1})
	if _, err := old1.Import(ctx, bytes.NewReader(v3.Bytes()), int64(v3.Len()), ImportOptions{Mode: ModeReplace, DryRun: true}); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatal(err)
	}
}

// --- crafted, untrusted archives ---

type entry struct {
	name string
	data []byte
	dir  bool
}

func craft(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		name := e.name
		if e.dir {
			name += "/"
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(e.data)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func manifestFor(entries []entry, f func(*Manifest)) entry {
	m := Manifest{FormatVersion: 1, Checksums: map[string]string{}, Sections: []string{}}
	for _, e := range entries {
		m.Checksums[e.name] = checksum(e.data)
		if strings.HasPrefix(e.name, sectionsPrefix) {
			m.Sections = append(m.Sections, strings.TrimSuffix(strings.TrimPrefix(e.name, sectionsPrefix), ".json"))
		}
		if e.name == secretsPath {
			m.SecretsIncluded = true
			m.SecretsEncryption = SecretsEncryption
		}
	}
	if f != nil {
		f(&m)
	}
	b, _ := json.Marshal(m)
	return entry{name: manifestPath, data: b}
}

func TestUntrustedArchives(t *testing.T) {
	sec := entry{name: "sections/devices.json", data: []byte(`[{"id":"d1","value":"x"}]`)}
	good := []entry{sec}
	with := func(extra []entry, f func(*Manifest)) []byte {
		all := append(append([]entry{}, good...), extra...)
		return craft(t, append(all, manifestFor(all, f)))
	}
	cases := []struct {
		name string
		arc  []byte
		want string
	}{
		{"traversal", with([]entry{{name: "../evil.json", data: []byte("x")}}, nil), "unexpected"},
		{"section traversal", with([]entry{{name: "sections/../../evil.json", data: []byte("x")}}, nil), "unexpected"},
		{"absolute", with([]entry{{name: "/etc/passwd", data: []byte("x")}}, nil), "unexpected"},
		{"backslash", with([]entry{{name: "sections\\x.json", data: []byte("x")}}, nil), "unexpected"},
		{"unknown file", with([]entry{{name: "extra.txt", data: []byte("x")}}, nil), "unexpected"},
		{"bad section name", with([]entry{{name: "sections/Bad.json", data: []byte("[]")}}, nil), "unexpected"},
		{"dir entry", with([]entry{{name: "sections", dir: true}}, nil), "unexpected"},
		{"duplicate", with([]entry{sec}, nil), "duplicate"},
		{"no manifest", craft(t, good), "no manifest"},
		{"manifest json", craft(t, append(good, entry{name: manifestPath, data: []byte("{")})), "manifest.json"},
		{"version 0", with(nil, func(m *Manifest) { m.FormatVersion = 0 }), "format_version"},
		{"version newer", with(nil, func(m *Manifest) { m.FormatVersion = 99 }), "newer"},
		{"checksum mismatch", with(nil, func(m *Manifest) { m.Checksums[sec.name] = checksum([]byte("other")) }), "checksum mismatch"},
		{"checksum missing", with(nil, func(m *Manifest) { delete(m.Checksums, sec.name) }), "not in manifest"},
		{"checksum extra", with(nil, func(m *Manifest) { m.Checksums["sections/macros.json"] = "sha256:00" }), "missing entry"},
		{"section unlisted", with(nil, func(m *Manifest) { m.Sections = nil }), "do not match"},
		{"section listed twice", with(nil, func(m *Manifest) { m.Sections = []string{"devices", "devices"} }), "twice"},
		{"section listed missing", with(nil, func(m *Manifest) { m.Sections = append(m.Sections, "macros") }), "missing section"},
		{"secrets flag", with(nil, func(m *Manifest) { m.SecretsIncluded = true }), "secrets_included"},
		{"secrets file unflagged", with([]entry{{name: secretsPath, data: []byte("{}")}}, func(m *Manifest) { m.SecretsIncluded = false }), "secrets_included"},
		{"secrets encryption", with([]entry{{name: secretsPath, data: []byte("{}")}}, func(m *Manifest) { m.SecretsEncryption = "rot13" }), "unsupported secrets"},
		{"not zip", []byte("PK definitely not a zip"), "not a backup archive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil, nil)
			_, err := e.imp(tc.arc, ImportOptions{Mode: ModeMerge, DryRun: true})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if e.tx.begun != 0 {
				t.Fatal("tx begun")
			}
		})
	}
	// Sanity: the good archive imports.
	e := newEnv(t, nil, nil)
	if _, err := e.imp(with(nil, nil), ImportOptions{Mode: ModeMerge}); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveLimits(t *testing.T) {
	big := entry{name: "sections/devices.json", data: []byte(`[{"id":"d1","value":"` + strings.Repeat("A", 4096) + `"}]`)}
	arc := craft(t, []entry{big, manifestFor([]entry{big}, nil)})
	cases := []struct {
		name string
		lim  Limits
	}{
		{"archive", Limits{MaxArchiveBytes: int64(len(arc) - 1)}},
		{"entry", Limits{MaxEntryBytes: 1024}},
		{"total", Limits{MaxTotalBytes: 2048}},
		{"entries", Limits{MaxEntries: 1}},
	}
	for _, tc := range cases {
		e := newEnv(t, nil, nil)
		e.svc.cfg.Limits = tc.lim
		e.svc.cfg.Limits.defaults()
		if _, err := e.imp(arc, ImportOptions{Mode: ModeMerge, DryRun: true}); !isCode(err, contracts.ErrResourceLimit) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	var l Limits
	l.defaults()
	if l.MaxArchiveBytes == 0 || l.MaxEntries == 0 || l.MaxEntryBytes == 0 || l.MaxTotalBytes == 0 {
		t.Fatal("defaults")
	}
}

// --- secrets ---

type fakeVault struct {
	exportErr error
	importErr error // on non-dry-run only
	calls     []bool
}

func (f *fakeVault) ExportSealed(context.Context, []byte, contracts.Principal) ([]byte, error) {
	if f.exportErr != nil {
		return nil, f.exportErr
	}
	return []byte(`{"format":"fake"}`), nil
}

func (f *fakeVault) ImportSealed(_ context.Context, _, _ []byte, _, dry bool, _ contracts.Principal) (int, int, int, error) {
	f.calls = append(f.calls, dry)
	if !dry && f.importErr != nil {
		return 0, 0, 0, f.importErr
	}
	return 1, 0, 0, nil
}

func openVault(t *testing.T) (*secrets.Vault, *secrets.Consumer) {
	t.Helper()
	kdf := secrets.KDFParams{Alg: "argon2id", Time: 1, MemoryKiB: 8, Threads: 1}
	v, err := secrets.Open(filepath.Join(t.TempDir(), "vault"), secrets.Options{KDF: kdf, ExportKDF: kdf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	c, err := secrets.NewConsumer(v, "test")
	if err != nil {
		t.Fatal(err)
	}
	return v, c
}

// decompressed returns every entry's decompressed content.
func decompressed(t *testing.T, arc []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(arc), int64(len(arc)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		out[f.Name] = b
	}
	return out
}

func assertNoCleartext(t *testing.T, arc []byte, sentinels ...[]byte) {
	t.Helper()
	files := decompressed(t, arc)
	files["<raw archive>"] = arc
	for _, s := range sentinels {
		encs := [][]byte{s, []byte(base64.StdEncoding.EncodeToString(s)), []byte(base64.RawStdEncoding.EncodeToString(s)),
			[]byte(base64.URLEncoding.EncodeToString(s)), []byte(hex.EncodeToString(s)), []byte(strings.ToUpper(hex.EncodeToString(s)))}
		for name, b := range files {
			for _, enc := range encs {
				if bytes.Contains(b, enc) {
					t.Errorf("cleartext secret (%q) found in %s", enc, name)
				}
			}
		}
	}
}

func TestSecretsRoundTripWithPassphrase(t *testing.T) {
	v, _ := openVault(t)
	sentinel := []byte("SENTINEL-SECRET-PASSWORD-123")
	m, err := v.Put(ctx, secrets.PutRequest{Name: "router", Kind: secrets.KindPassword, Value: sentinel}, admin)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := v.Put(ctx, secrets.PutRequest{Name: "webhook", Kind: secrets.KindToken, Value: []byte("tok-SENTINEL-2")}, admin)
	src := newEnv(t, v, sample)
	pass := []byte("backup passphrase 1")

	// Default export: no secrets at all.
	plain, pm := src.export(t, ExportOptions{})
	if pm.SecretsIncluded {
		t.Fatal("secrets included by default")
	}
	assertNoCleartext(t, plain, sentinel, []byte("tok-SENTINEL-2"))

	arc, man := src.export(t, ExportOptions{IncludeSecrets: true, Passphrase: pass, Principal: admin})
	if !man.SecretsIncluded || man.SecretsEncryption != SecretsEncryption || man.Checksums[secretsPath] == "" {
		t.Fatalf("manifest %+v", man)
	}
	assertNoCleartext(t, arc, sentinel, []byte("tok-SENTINEL-2"), pass)

	v2, c2 := openVault(t)
	dst := newEnv(t, v2, nil)
	// Missing / wrong passphrase: nothing applied, also in dry-run.
	if _, err := dst.imp(arc, ImportOptions{Mode: ModeReplace}); !isCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		if _, err := dst.imp(arc, ImportOptions{Mode: ModeReplace, DryRun: dry, Passphrase: []byte("wrong passphrase!")}); !errors.Is(err, secrets.ErrBadPass) {
			t.Fatalf("dry=%v: %v", dry, err)
		}
	}
	if dst.tx.begun != 0 || len(dst.secs["adapters"].items) != 0 {
		t.Fatal("applied despite wrong passphrase")
	}
	rep, err := dst.imp(arc, ImportOptions{Mode: ModeReplace, DryRun: true, Passphrase: pass})
	if err != nil || rep.Secrets == nil || rep.Secrets.Added != 2 || rep.Secrets.Applied {
		t.Fatalf("%+v %v", rep.Secrets, err)
	}
	if l, _ := v2.List(ctx); len(l) != 0 {
		t.Fatal("dry run wrote secrets")
	}
	rep, err = dst.imp(arc, ImportOptions{Mode: ModeReplace, Passphrase: pass})
	if err != nil || !rep.Secrets.Applied {
		t.Fatal(err)
	}
	var got []byte
	if err := c2.Use(ctx, m.ID, func(b []byte) error { got = append([]byte(nil), b...); return nil }); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Fatal("secret mismatch")
	}
	if _, err := v2.Get(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if len(dst.secs["adapters"].items) != 2 {
		t.Fatal("sections not applied")
	}

	// SkipSecrets imports config without a passphrase.
	v3, _ := openVault(t)
	dst3 := newEnv(t, v3, nil)
	rep, err = dst3.imp(arc, ImportOptions{Mode: ModeReplace, SkipSecrets: true})
	if err != nil || rep.Secrets != nil {
		t.Fatal(err)
	}
	if l, _ := v3.List(ctx); len(l) != 0 {
		t.Fatal("secrets imported despite SkipSecrets")
	}
	// No vault configured on the importing side.
	dst4 := newEnv(t, nil, nil)
	if _, err := dst4.imp(arc, ImportOptions{Mode: ModeReplace, Passphrase: pass}); !isCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
	// Tampered sealed blob is caught by the checksum first.
	files := decompressed(t, arc)
	blob := files[secretsPath]
	blob[len(blob)/2] ^= 1
	var ents []entry
	for _, n := range []string{"sections/adapters.json", secretsPath} {
		ents = append(ents, entry{name: n, data: files[n]})
	}
	tampered := craft(t, append(ents, manifestFor(ents, nil)))
	if _, err := dst.imp(tampered, ImportOptions{Mode: ModeReplace, Passphrase: pass, DryRun: true}); err == nil {
		t.Fatal("tampered blob accepted")
	}
}

func TestSecretsFailureAfterCommit(t *testing.T) {
	fv := &fakeVault{}
	src := newEnv(t, fv, sample)
	arc, _ := src.export(t, ExportOptions{IncludeSecrets: true, Passphrase: []byte("p")})
	fv2 := &fakeVault{importErr: errors.New("disk full")}
	dst := newEnv(t, fv2, nil)
	rep, err := dst.imp(arc, ImportOptions{Mode: ModeMerge, Passphrase: []byte("p")})
	if err == nil || !strings.Contains(err.Error(), "configuration was applied") {
		t.Fatal(err)
	}
	if dst.tx.committed != 1 || rep.Secrets == nil || rep.Secrets.Applied {
		t.Fatal("report")
	}
	if fmt.Sprint(fv2.calls) != "[true false]" {
		t.Fatalf("vault calls %v: want dry-run validation before apply", fv2.calls)
	}
}

func TestValidName(t *testing.T) {
	cases := map[string]bool{
		"manifest.json": true, "sections/a.json": true, secretsPath: true,
		"": false, "sections/a.txt": false, "sections/.json": false, "./manifest.json": false,
		"sections//a.json": false, "sections/a/b.json": false, "x\x00": false,
	}
	for n, want := range cases {
		if _, _, ok := validName(n); ok != want {
			t.Errorf("%q: %v", n, ok)
		}
	}
}
