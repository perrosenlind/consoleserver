package vendor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStagedVendor validates vendor directories under $CSD_VENDOR_STAGE as a
// runtime overlay (so a half-written vendor never breaks the built-in set) and
// runs the fingerprint fixtures of those vendors against the merged registry.
//
//	CSD_VENDOR_STAGE=/path/to/stage go test -run TestStagedVendor ./internal/app/vendor/
func TestStagedVendor(t *testing.T) {
	dir := os.Getenv("CSD_VENDOR_STAGE")
	if dir == "" {
		t.Skip("CSD_VENDOR_STAGE not set")
	}
	r, err := Load(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range r.Warnings() {
		t.Error(w)
	}
	ents, _ := os.ReadDir(dir)
	staged := map[string]bool{}
	for _, e := range ents {
		if e.IsDir() {
			staged[e.Name()] = true
			p, ok := r.Get(e.Name())
			if !ok {
				t.Errorf("%s not loaded", e.Name())
				continue
			}
			t.Logf("%s: %d platforms, %d commands, %d risk, %d redaction, %d capture",
				p.ID, len(p.Platforms), len(p.CLI.Commands), len(p.Risk.Risk), len(p.Risk.Redaction), len(p.Capture.Procedures))
		}
	}
	for _, f := range loadFixtures(t) {
		if !staged[f.want.Vendor] && !staged[strings.Split(filepath.ToSlash(f.name), "/")[2]] {
			continue
		}
		t.Run(f.name, func(t *testing.T) { checkResult(t, r.Fingerprint(f.text), f.want) })
	}
}
