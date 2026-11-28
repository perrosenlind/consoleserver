package wiring

import (
	"context"
	"log/slog"
	"os"
	"sort"

	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Restore-on-start events (category "backup").
const (
	EventBackupRestored      = "backup.restored"
	EventBackupRestoreFailed = "backup.restore_failed"
)

// policySectionNames are the backup sections that feed the broker policy.
func policySectionNames() []string {
	var out []string
	for name, table := range docSectionTables {
		if policyTables[table] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// restorePending imports an archive staged by csd-recovery in dir (replace mode, secrets skipped,
// bounded by backup.DefaultRestoreTimeout), emits backup.restored or backup.restore_failed and
// returns the result (nil when nothing was pending). It never fails the start: a failed restore
// is recorded, moved aside and reported through GET /api/v1/backup/last-restore.
func restorePending(ctx context.Context, svc *backup.Service, dir string, sink eventSink, log *slog.Logger) *backup.RestoreResult {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		log.Warn("restore dir", "dir", dir, "err", err)
		return nil
	}
	res, err := svc.ApplyPending(ctx, backup.PendingOptions{Dir: dir, PolicySections: policySectionNames(),
		Principal: contracts.Principal{Name: "recovery", Source: contracts.SourceSystem}})
	if res == nil {
		if err != nil {
			log.Warn("restore on start", "err", err)
		}
		return nil
	}
	data := map[string]any{"archive": res.Archive, "source": res.Source, "mode": string(res.Mode),
		"secrets_skipped": res.SecretsSkipped, "policy_restored": res.PolicyRestored}
	ev := contracts.Event{Category: "backup", Data: data}
	if res.Status == backup.RestoreApplied {
		n := 0
		for _, d := range res.Sections {
			if !d.Skipped {
				n++
			}
		}
		data["sections"] = n
		ev.Type, ev.Severity = EventBackupRestored, "notice"
		ev.Message = "configuration restored from the archive staged by recovery"
		if res.SecretsSkipped {
			ev.Message += "; secrets were not restored (import them with the export passphrase)"
		}
		log.Info("configuration restored on start", "archive", res.Archive, "source", res.Source, "sections", n)
	} else {
		data["error"] = res.Error
		ev.Type, ev.Severity = EventBackupRestoreFailed, "error"
		ev.Message = "restoring the archive staged by recovery failed: " + res.Error
		log.Error("configuration restore on start failed", "archive", res.Archive, "err", res.Error)
	}
	sink.publish(ctx, ev)
	return res
}
