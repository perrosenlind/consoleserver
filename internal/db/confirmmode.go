package db

import "context"

// GeneralSettingsKey is the Settings key of the general settings document.
const GeneralSettingsKey = "app.general"

// CriticalConfirmation returns the raw critical_confirmation value of the
// general settings ("" when unset or unreadable; callers normalise).
func (r *SettingsRepo) CriticalConfirmation(ctx context.Context) string {
	var g struct {
		CriticalConfirmation string `json:"critical_confirmation"`
	}
	if err := r.Get(ctx, GeneralSettingsKey, &g); err != nil {
		return ""
	}
	return g.CriticalConfirmation
}
