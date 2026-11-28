package storage

import (
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestCategories(t *testing.T) {
	cs := Categories()
	if len(cs) != 8 {
		t.Fatalf("got %d categories", len(cs))
	}
	for _, c := range cs {
		if !c.Valid() {
			t.Errorf("%s invalid", c)
		}
	}
	if Category("tmp").Valid() || Category("").Valid() {
		t.Error("unknown category valid")
	}
}

func TestForcedProtected(t *testing.T) {
	want := map[Category]bool{CatFirmware: true, CatUploads: true}
	for _, c := range Categories() {
		if c.ForcedProtected() != want[c] {
			t.Errorf("%s forced=%v", c, c.ForcedProtected())
		}
	}
}

func TestPolicyValidate(t *testing.T) {
	tests := []struct {
		name string
		p    Policy
		ok   bool
	}{
		{"zero logs", Policy{Category: CatLogs}, true},
		{"full", Policy{Category: CatPCAP, MaxAge: contracts.Duration(time.Hour), QuotaBytes: 1, RotateSize: 1, PurgeAboveDiskPercent: 100}, true},
		{"bad category", Policy{Category: "x"}, false},
		{"neg age", Policy{Category: CatLogs, MaxAge: -1}, false},
		{"neg quota", Policy{Category: CatLogs, QuotaBytes: -1}, false},
		{"neg rotate", Policy{Category: CatLogs, RotateSize: -1}, false},
		{"pct high", Policy{Category: CatLogs, PurgeAboveDiskPercent: 101}, false},
		{"pct neg", Policy{Category: CatLogs, PurgeAboveDiskPercent: -1}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.p.Validate(); (err == nil) != tc.ok {
				t.Fatalf("Validate()=%v ok=%v", err, tc.ok)
			}
		})
	}
}

func TestPolicyProtection(t *testing.T) {
	tests := []struct {
		p    Policy
		want bool
	}{
		{Policy{Category: CatLogs}, false},
		{Policy{Category: CatLogs, Protected: true}, true},
		{Policy{Category: CatFirmware}, true},
		{Policy{Category: CatUploads, Protected: false}, true},
		{Policy{Category: CatBackups}, false},
	}
	for _, tc := range tests {
		if got := tc.p.IsProtected(); got != tc.want {
			t.Errorf("%s IsProtected=%v", tc.p.Category, got)
		}
		if got := tc.p.Normalize().Protected; got != tc.want {
			t.Errorf("%s Normalize.Protected=%v", tc.p.Category, got)
		}
	}
}

func TestShouldRotate(t *testing.T) {
	tests := []struct {
		rotate, size int64
		want         bool
	}{
		{0, 1 << 40, false},
		{100, 99, false},
		{100, 100, true},
		{100, 101, true},
	}
	for _, tc := range tests {
		if got := (Policy{RotateSize: tc.rotate}).ShouldRotate(tc.size); got != tc.want {
			t.Errorf("rotate=%d size=%d got %v", tc.rotate, tc.size, got)
		}
	}
}

func TestDefaultPolicies(t *testing.T) {
	ps := DefaultPolicies()
	for _, c := range Categories() {
		p, ok := ps[c]
		if !ok {
			t.Fatalf("missing default for %s", c)
		}
		if p.Category != c {
			t.Errorf("%s has category %s", c, p.Category)
		}
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", c, err)
		}
	}
	for _, c := range []Category{CatFirmware, CatUploads, CatConfigs, CatBackups} {
		if !ps[c].IsProtected() {
			t.Errorf("%s must be protected by default", c)
		}
	}
	for _, c := range []Category{CatLogs, CatPCAP, CatHistories, CatExports} {
		if ps[c].IsProtected() {
			t.Errorf("%s must not be protected by default", c)
		}
		if ps[c].MaxAge == 0 && ps[c].QuotaBytes == 0 && ps[c].PurgeAboveDiskPercent == 0 {
			t.Errorf("%s is unbounded by default", c)
		}
	}
}
