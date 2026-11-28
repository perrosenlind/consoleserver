package storage

import (
	"context"
	"fmt"
	"sort"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Reason explains why a file is purged.
type Reason string

const (
	ReasonMaxAge       Reason = "max_age"
	ReasonQuota        Reason = "quota"
	ReasonDiskPressure Reason = "disk_pressure"
)

// Event types emitted by this package (Category "storage").
const (
	EventCategory         = "storage"
	EvRetentionPurged     = "retention.purged"
	EvRetentionSummary    = "retention.summary"
	EvStorageLowSpace     = "storage.low_space"
	EvStorageUnhealthy    = "storage.unhealthy"
	EvStorageRecovered    = "storage.recovered"
	DefaultMaxFiles       = 200_000 // per scope listing bound
	DefaultMaxPurgeEvents = 64      // per Apply; the summary event carries totals
)

// EventSink receives storage events. Implementations must not block.
type EventSink interface {
	Emit(ev contracts.Event)
}

// EventSinkFunc adapts a function to EventSink.
type EventSinkFunc func(contracts.Event)

// Emit implements EventSink.
func (f EventSinkFunc) Emit(ev contracts.Event) { f(ev) }

// Scope is one directory subject to one category's policy.
type Scope struct {
	Category Category `json:"category"`
	TargetID string   `json:"target_id"`
	Dir      string   `json:"dir"`
	Policy   Policy   `json:"policy"`
}

// Action is one planned (or executed) deletion.
type Action struct {
	Path     string    `json:"path"`
	Category Category  `json:"category"`
	TargetID string    `json:"target_id"`
	Size     int64     `json:"size"`
	ModTime  time.Time `json:"mtime"`
	Reason   Reason    `json:"reason"`
	Done     bool      `json:"done,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// Report is the result of Plan (DryRun=true) or Apply.
type Report struct {
	GeneratedAt           time.Time `json:"generated_at"`
	DryRun                bool      `json:"dry_run"`
	Actions               []Action  `json:"actions"`
	FreedBytes            int64     `json:"freed_bytes"` // planned (dry run) or actually freed
	SkippedProtected      int       `json:"skipped_protected"`
	SkippedProtectedBytes int64     `json:"skipped_protected_bytes"`
	SkippedInUse          int       `json:"skipped_in_use"`
	Truncated             []string  `json:"truncated,omitempty"` // scopes whose listing hit MaxFiles
	Errors                []string  `json:"errors,omitempty"`
}

// Engine computes and applies retention. It is deterministic for a given
// FS state and clock: files are ordered by (mtime, path).
type Engine struct {
	FS     FS
	Clock  func() time.Time
	InUse  func(path string) bool // files currently being written are never purged
	Events EventSink
	// MaxFiles bounds each scope's listing (default DefaultMaxFiles).
	MaxFiles int
	// MaxPurgeEvents bounds per-file events in Apply (default DefaultMaxPurgeEvents).
	MaxPurgeEvents int
}

func (e *Engine) now() time.Time {
	if e.Clock != nil {
		return e.Clock().UTC()
	}
	return contracts.Now()
}

func (e *Engine) inUse(p string) bool { return e.InUse != nil && e.InUse(p) }

func sortFiles(fs []FileInfo) {
	sort.Slice(fs, func(i, j int) bool {
		if !fs[i].ModTime.Equal(fs[j].ModTime) {
			return fs[i].ModTime.Before(fs[j].ModTime)
		}
		return fs[i].Path < fs[j].Path
	})
}

type candidate struct {
	FileInfo
	scope *Scope
}

// Plan computes a dry-run Report for the given scopes without deleting.
func (e *Engine) Plan(ctx context.Context, scopes []Scope) (Report, error) {
	if e.FS == nil {
		return Report{}, contracts.Errf(contracts.ErrInternal, "storage engine has no FS")
	}
	limit := e.MaxFiles
	if limit <= 0 {
		limit = DefaultMaxFiles
	}
	now := e.now()
	rep := Report{GeneratedAt: now, DryRun: true, Actions: []Action{}}
	seen := map[string]bool{}
	// remaining non-protected, not-yet-purged files per target for the disk-pressure pass
	byTarget := map[string][]candidate{}
	targetDir := map[string]string{}
	var targetOrder []string

	for i := range scopes {
		sc := &scopes[i]
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		files, truncated, err := e.FS.List(ctx, sc.Dir, limit)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: list %s: %v", sc.Category, sc.Dir, err))
			continue
		}
		if truncated {
			rep.Truncated = append(rep.Truncated, sc.Dir)
		}
		sortFiles(files)
		if sc.Policy.IsProtected() {
			for _, f := range files {
				if !seen[f.Path] {
					seen[f.Path] = true
					rep.SkippedProtected++
					rep.SkippedProtectedBytes += f.Size
				}
			}
			continue
		}
		var total int64
		var keep []FileInfo
		for _, f := range files {
			if seen[f.Path] {
				continue
			}
			seen[f.Path] = true
			if e.inUse(f.Path) {
				rep.SkippedInUse++
				continue
			}
			total += f.Size
			keep = append(keep, f)
		}
		// max age
		if sc.Policy.MaxAge > 0 {
			cutoff := now.Add(-time.Duration(sc.Policy.MaxAge))
			rest := keep[:0]
			for _, f := range keep {
				if f.ModTime.Before(cutoff) {
					rep.add(f, sc, ReasonMaxAge)
					total -= f.Size
				} else {
					rest = append(rest, f)
				}
			}
			keep = rest
		}
		// quota (oldest first)
		if sc.Policy.QuotaBytes > 0 {
			n := 0
			for n < len(keep) && total > sc.Policy.QuotaBytes {
				rep.add(keep[n], sc, ReasonQuota)
				total -= keep[n].Size
				n++
			}
			keep = keep[n:]
		}
		if sc.Policy.PurgeAboveDiskPercent > 0 {
			if _, ok := targetDir[sc.TargetID]; !ok {
				targetDir[sc.TargetID] = sc.Dir
				targetOrder = append(targetOrder, sc.TargetID)
			}
			for _, f := range keep {
				byTarget[sc.TargetID] = append(byTarget[sc.TargetID], candidate{f, sc})
			}
		}
	}

	// disk pressure, per target, oldest first across its categories
	for _, tid := range targetOrder {
		u, err := e.FS.Usage(targetDir[tid])
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("target %s: usage: %v", tid, err))
			continue
		}
		if u.Total == 0 {
			continue
		}
		var planned int64
		for _, a := range rep.Actions {
			if a.TargetID == tid {
				planned += a.Size
			}
		}
		used := int64(u.Used()) - planned
		cands := byTarget[tid]
		sort.SliceStable(cands, func(i, j int) bool {
			if !cands[i].ModTime.Equal(cands[j].ModTime) {
				return cands[i].ModTime.Before(cands[j].ModTime)
			}
			return cands[i].Path < cands[j].Path
		})
		for _, c := range cands {
			pct := float64(used) * 100 / float64(u.Total)
			if pct <= c.scope.Policy.PurgeAboveDiskPercent {
				continue
			}
			rep.add(c.FileInfo, c.scope, ReasonDiskPressure)
			used -= c.Size
		}
	}
	return rep, nil
}

func (r *Report) add(f FileInfo, sc *Scope, reason Reason) {
	r.Actions = append(r.Actions, Action{
		Path: f.Path, Category: sc.Category, TargetID: sc.TargetID,
		Size: f.Size, ModTime: f.ModTime, Reason: reason,
	})
	r.FreedBytes += f.Size
}

var eventSeq atomic.Uint64

func newEvent(ts time.Time, severity, typ, msg string, data map[string]any) contracts.Event {
	return contracts.Event{
		ID:       fmt.Sprintf("storage-%d-%d", ts.UnixNano(), eventSeq.Add(1)),
		TS:       ts,
		Severity: severity,
		Category: EventCategory,
		Type:     typ,
		Message:  msg,
		Source:   contracts.SourceSystem,
		Data:     data,
	}
}

func (e *Engine) emit(ev contracts.Event) {
	if e.Events != nil {
		e.Events.Emit(ev)
	}
}

// Apply executes a planned report: deletes each action's file (skipping files
// now in use), emits per-file events (bounded) and a summary event, and
// returns the executed report (DryRun=false, FreedBytes = actually freed).
func (e *Engine) Apply(ctx context.Context, plan Report) (Report, error) {
	if e.FS == nil {
		return Report{}, contracts.Errf(contracts.ErrInternal, "storage engine has no FS")
	}
	maxEv := e.MaxPurgeEvents
	if maxEv <= 0 {
		maxEv = DefaultMaxPurgeEvents
	}
	out := plan
	out.DryRun = false
	out.GeneratedAt = e.now()
	out.FreedBytes = 0
	out.Actions = make([]Action, len(plan.Actions))
	out.Errors = append([]string(nil), plan.Errors...)
	copy(out.Actions, plan.Actions)
	emitted := 0
	var ctxErr error
	for i := range out.Actions {
		a := &out.Actions[i]
		if err := ctx.Err(); err != nil {
			ctxErr = err
			a.Error = "canceled"
			continue
		}
		if a.Category.ForcedProtected() {
			a.Error = "protected category"
			continue
		}
		if e.inUse(a.Path) {
			a.Error = "in use"
			out.SkippedInUse++
			continue
		}
		if err := e.FS.Remove(a.Path); err != nil {
			a.Error = err.Error()
			out.Errors = append(out.Errors, a.Path+": "+err.Error())
			continue
		}
		a.Done = true
		out.FreedBytes += a.Size
		if emitted < maxEv {
			emitted++
			e.emit(newEvent(out.GeneratedAt, "info", EvRetentionPurged,
				fmt.Sprintf("purged %s (%s)", a.Path, a.Reason),
				map[string]any{"path": a.Path, "category": string(a.Category), "target_id": a.TargetID, "size": a.Size, "reason": string(a.Reason)}))
		}
	}
	done := 0
	for _, a := range out.Actions {
		if a.Done {
			done++
		}
	}
	sev := "info"
	if len(out.Errors) > 0 {
		sev = "warning"
	}
	e.emit(newEvent(out.GeneratedAt, sev, EvRetentionSummary,
		fmt.Sprintf("retention purged %d file(s), %d bytes", done, out.FreedBytes),
		map[string]any{"purged": done, "planned": len(out.Actions), "freed_bytes": out.FreedBytes,
			"errors": len(out.Errors), "skipped_protected": out.SkippedProtected, "skipped_in_use": out.SkippedInUse}))
	return out, ctxErr
}
