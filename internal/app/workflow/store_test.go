package workflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestMemoryStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := OpenMemoryStore(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(id string, st RunStatus, wf string, age time.Duration) *Run {
		return &Run{ID: id, WorkflowID: wf, Status: st, CreatedAt: t0.Add(-age), Vars: map[string]any{"n": int64(1)}}
	}
	for _, r := range []*Run{mk("r1", RunSucceeded, "a", 4*time.Hour), mk("r2", RunRunning, "a", 3*time.Hour), mk("r3", RunFailed, "b", 2*time.Hour), mk("r4", RunQueued, "b", time.Hour)} {
		if err := s.SaveRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	// r1 (oldest finished) evicted from memory and disk
	if _, err := s.GetRun(ctx, "r1"); err == nil {
		t.Fatal("r1 should be evicted")
	}
	if _, err := os.Stat(filepath.Join(dir, "r1.json")); !os.IsNotExist(err) {
		t.Fatal("r1 snapshot should be removed")
	}
	var ce *contracts.Error
	if _, err := s.GetRun(ctx, "zz"); !errors.As(err, &ce) || ce.Code != contracts.ErrNotFound {
		t.Fatal(err)
	}
	r2, _ := s.GetRun(ctx, "r2")
	if r2.Vars["n"] != int64(1) {
		t.Fatalf("int64 preserved: %#v", r2.Vars["n"])
	}
	all, _ := s.ListRuns(ctx, RunFilter{})
	if len(all) != 3 || all[0].ID != "r4" {
		t.Fatalf("%d %s", len(all), all[0].ID)
	}
	unf, _ := s.ListRuns(ctx, RunFilter{Unfinished: true})
	if len(unf) != 2 {
		t.Fatal(len(unf))
	}
	b, _ := s.ListRuns(ctx, RunFilter{WorkflowID: "b", Limit: 1})
	if len(b) != 1 || b[0].ID != "r4" {
		t.Fatal(b)
	}
	if err := s.SaveRun(ctx, &Run{ID: "../evil"}); err == nil {
		t.Fatal("path traversal id accepted")
	}
	if err := s.SaveRun(ctx, &Run{ID: ""}); err == nil {
		t.Fatal("empty id")
	}
	// Reload from disk, skipping corrupt files and foreign entries.
	_ = os.WriteFile(filepath.Join(dir, "bad.json"), []byte("{"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "noid.json"), []byte("{}"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "readme.txt"), []byte("x"), 0o600)
	_ = os.Mkdir(filepath.Join(dir, "sub.json"), 0o700)
	s2, err := OpenMemoryStore(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	all, _ = s2.ListRuns(ctx, RunFilter{})
	if len(all) != 3 {
		t.Fatalf("reloaded %d", len(all))
	}
	// same CreatedAt -> ordered by id desc
	s3 := NewMemoryStore()
	_ = s3.SaveRun(ctx, &Run{ID: "a", CreatedAt: t0})
	_ = s3.SaveRun(ctx, &Run{ID: "b", CreatedAt: t0})
	l, _ := s3.ListRuns(ctx, RunFilter{})
	if l[0].ID != "b" {
		t.Fatal("tie order")
	}
}

func TestStoreErrors(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(f, []byte("x"), 0o600)
	if _, err := OpenMemoryStore(filepath.Join(f, "sub"), 0); err == nil {
		t.Fatal("mkdir under a file should fail")
	}
	dir := t.TempDir()
	s, _ := OpenMemoryStore(dir, 0)
	_ = os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if err := s.SaveRun(context.Background(), &Run{ID: "x"}); err == nil && os.Geteuid() != 0 {
		t.Fatal("write into read-only dir should fail")
	}
	if err := writeAtomic(filepath.Join(dir, "nope", "x.json"), []byte("{}")); err == nil {
		t.Fatal("missing dir")
	}
	// unreadable snapshot file
	dir2 := t.TempDir()
	p := filepath.Join(dir2, "r.json")
	_ = os.WriteFile(p, []byte("{}"), 0o000)
	if _, err := OpenMemoryStore(dir2, 0); err == nil && os.Geteuid() != 0 {
		t.Fatal("unreadable snapshot should fail")
	}
	// unreadable directory
	dir3 := t.TempDir()
	_ = os.Chmod(dir3, 0o300)
	defer os.Chmod(dir3, 0o700)
	if _, err := OpenMemoryStore(dir3, 0); err == nil && os.Geteuid() != 0 {
		t.Fatal("unreadable dir should fail")
	}
}

func TestRunHelpers(t *testing.T) {
	for _, s := range []RunStatus{RunSucceeded, RunFailed, RunCancelled} {
		if !s.Terminal() {
			t.Fatal(s)
		}
	}
	if RunQueued.Terminal() || RunRunning.Terminal() || StepRetryWait.Terminal() || !StepInterrupted.Terminal() {
		t.Fatal("terminal")
	}
	r := &Run{ID: "x", Vars: map[string]any{"f": func() {}}}
	if r.Clone() != nil {
		t.Fatal("unmarshalable run should clone to nil")
	}
	if _, err := decodeRun([]byte("{")); err == nil {
		t.Fatal("decode")
	}
	if newID() == newID() {
		t.Fatal("ids")
	}
	if c := (&Run{ID: "x", Steps: map[string]*StepState{"a": {Outputs: map[string]any{"n": int64(2)}}}}).Clone(); c.Steps["a"].Outputs["n"] != int64(2) {
		t.Fatal("clone types")
	}
}

type failStore struct{ *MemoryStore }

func (failStore) SaveRun(ctx context.Context, r *Run) error { return errors.New("disk full") }

func TestStartPersistFailure(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Store = failStore{NewMemoryStore()} })
	if _, err := h.e.Start(context.Background(), def(script("a")), nil, Trigger{}); err == nil {
		t.Fatal("want persist error")
	}
}

type errListStore struct{ *MemoryStore }

func (errListStore) ListRuns(ctx context.Context, f RunFilter) ([]*Run, error) {
	return nil, errors.New("db down")
}

func TestResumeListError(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Store = errListStore{NewMemoryStore()} })
	if _, err := h.e.Resume(context.Background()); err == nil {
		t.Fatal("want error")
	}
}
