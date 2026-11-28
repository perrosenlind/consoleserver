package storage

import (
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Category is a class of stored data with its own routing and retention.
type Category string

const (
	CatLogs      Category = "logs"      // terminal/session logs
	CatPCAP      Category = "pcap"      // packet captures
	CatFirmware  Category = "firmware"  // firmware images (always protected)
	CatBackups   Category = "backups"   // configuration backups / pre-change captures
	CatHistories Category = "histories" // command/event histories
	CatExports   Category = "exports"   // exported logs, reports
	CatUploads   Category = "uploads"   // other user uploads (always protected)
	CatConfigs   Category = "configs"   // saved device configurations
)

// Categories returns all known categories in a fixed order.
func Categories() []Category {
	return []Category{CatLogs, CatPCAP, CatFirmware, CatBackups, CatHistories, CatExports, CatUploads, CatConfigs}
}

// Valid reports whether c is a known category.
func (c Category) Valid() bool {
	for _, k := range Categories() {
		if k == c {
			return true
		}
	}
	return false
}

// ForcedProtected reports whether c is protected regardless of policy:
// firmware and user uploads are never treated as disposable (§68).
func (c Category) ForcedProtected() bool { return c == CatFirmware || c == CatUploads }

// Policy is the retention policy of one category. Zero values disable the
// corresponding rule.
type Policy struct {
	Category Category `json:"category"`
	// MaxAge deletes files whose mtime is older than now-MaxAge.
	MaxAge contracts.Duration `json:"max_age,omitempty"`
	// QuotaBytes deletes oldest files until the category total fits.
	QuotaBytes int64 `json:"quota_bytes,omitempty"`
	// RotateSize is advisory for writers: rotate the active file at this size.
	RotateSize int64 `json:"rotate_size,omitempty"`
	// PurgeAboveDiskPercent deletes oldest files of this category while the
	// target's filesystem usage is above this percentage (0 < p <= 100).
	PurgeAboveDiskPercent float64 `json:"purge_above_disk_percent,omitempty"`
	// Protected categories are never purged by retention.
	Protected bool `json:"protected"`
}

// Validate checks policy values.
func (p Policy) Validate() error {
	if !p.Category.Valid() {
		return invalid("unknown category " + string(p.Category))
	}
	if p.MaxAge < 0 || p.QuotaBytes < 0 || p.RotateSize < 0 {
		return invalid("max_age, quota_bytes and rotate_size must not be negative")
	}
	if p.PurgeAboveDiskPercent < 0 || p.PurgeAboveDiskPercent > 100 {
		return invalid("purge_above_disk_percent must be within 0..100")
	}
	return nil
}

// IsProtected reports the effective protection (policy flag or forced).
func (p Policy) IsProtected() bool { return p.Protected || p.Category.ForcedProtected() }

// Normalize returns p with forced protection applied.
func (p Policy) Normalize() Policy {
	p.Protected = p.IsProtected()
	return p
}

// ShouldRotate reports whether a file of the given size must be rotated.
func (p Policy) ShouldRotate(size int64) bool { return p.RotateSize > 0 && size >= p.RotateSize }

const (
	day = 24 * time.Hour
	mib = int64(1) << 20
	gib = int64(1) << 30
)

// DefaultPolicies are conservative defaults suited to a Raspberry Pi with an
// SD card: disposable data is bounded, user data is protected.
func DefaultPolicies() map[Category]Policy {
	return map[Category]Policy{
		CatLogs:      {Category: CatLogs, MaxAge: contracts.Duration(90 * day), RotateSize: 64 * mib, PurgeAboveDiskPercent: 90},
		CatPCAP:      {Category: CatPCAP, MaxAge: contracts.Duration(30 * day), QuotaBytes: 2 * gib, RotateSize: 100 * mib, PurgeAboveDiskPercent: 85},
		CatHistories: {Category: CatHistories, MaxAge: contracts.Duration(180 * day), PurgeAboveDiskPercent: 95},
		CatExports:   {Category: CatExports, MaxAge: contracts.Duration(30 * day), QuotaBytes: 1 * gib, PurgeAboveDiskPercent: 90},
		CatFirmware:  {Category: CatFirmware, Protected: true},
		CatUploads:   {Category: CatUploads, Protected: true},
		CatConfigs:   {Category: CatConfigs, Protected: true},
		CatBackups:   {Category: CatBackups, Protected: true},
	}
}
