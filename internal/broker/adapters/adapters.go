// Package adapters keeps the shared `adapters` table in sync with the host
// agent's view of serial ports (docs/02-interfaces.md §4: the broker owns
// adapter presence fields) and resolves session targets to agent ports.
//
// Sync consumes the agent hotplug log (GET /agent/v1/events long-poll) and
// reconciles against GET /agent/v1/serial/ports: every present port is
// MarkPresent'ed (new identities appear unconfigured with an auto-generated
// name CONSOLE-NN, the lowest free number), every known adapter that is no
// longer present is MarkAbsent'ed. A full resync runs at start, after an
// event-log gap, after an agent restart and after connection errors.
package adapters

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Agent is the part of the agent API Sync needs (agentclient.Client).
type Agent interface {
	ListPorts(ctx context.Context) ([]contracts.PortInfo, error)
	Events(ctx context.Context, since uint64, wait time.Duration) ([]contracts.HostEvent, error)
}

// NamePrefix is the prefix of auto-generated adapter names.
const NamePrefix = "CONSOLE-"

// minPoll bounds the poll rate against an agent that answers at once.
const minPoll = 200 * time.Millisecond

// gapType is the agent's synthetic "events were evicted" event.
const gapType = "events.gap"

// Sync mirrors agent port presence into the database.
type Sync struct {
	DB    *db.DB
	Agent Agent
	// OnChange is called after every reconcile with all known adapters
	// (e.g. to ensure background-logging sessions exist).
	OnChange func(ctx context.Context, all []contracts.Adapter)
	Logger   *slog.Logger
	Wait     time.Duration // long-poll wait (default 20s)
	Backoff  time.Duration // retry delay after errors (default 2s)
	Now      func() time.Time

	mu     sync.Mutex // serialises Resync (naming must not race)
	cursor atomic.Uint64
}

func (s *Sync) log() *slog.Logger {
	if s.Logger == nil {
		return slog.Default()
	}
	return s.Logger
}

func (s *Sync) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return contracts.Now()
}

// Resync reconciles the adapters table with the agent's port list.
func (s *Sync) Resync(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ports, err := s.Agent.ListPorts(ctx)
	if err != nil {
		return err
	}
	repo := s.DB.Adapters()
	now := s.now()
	present := map[string]bool{}
	var errs []error
	for _, p := range ports {
		if strings.HasPrefix(p.Key, "pty:") || !p.Present {
			continue
		}
		id := p.Identity
		if id.Key == "" {
			id.Key = p.Key
		}
		present[id.Key] = true
		a, isNew, err := repo.MarkPresent(ctx, id, p.DevNode, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("mark present %s: %w", id.Key, err))
			continue
		}
		if isNew || a.Name == "" {
			if name, err := s.assignName(ctx, a.ID); err != nil {
				errs = append(errs, err)
			} else {
				s.log().Info("new adapter discovered", "adapter", a.ID, "name", name, "key", id.Key, "dev", p.DevNode)
			}
		}
	}
	all, err := repo.List(ctx, db.AdapterFilter{})
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for i, a := range all {
		if a.State == contracts.AdapterPresent && !present[a.Identity.Key] {
			if err := repo.MarkAbsent(ctx, a.Identity.Key, now); err != nil {
				errs = append(errs, err)
				continue
			}
			all[i].State, all[i].DevNode = contracts.AdapterAbsent, ""
			s.log().Info("adapter removed", "adapter", a.ID, "name", a.Name, "key", a.Identity.Key)
		}
	}
	if s.OnChange != nil {
		s.OnChange(ctx, all)
	}
	return errors.Join(errs...)
}

// assignName gives adapter id the lowest free CONSOLE-NN name.
func (s *Sync) assignName(ctx context.Context, id string) (string, error) {
	repo := s.DB.Adapters()
	for attempt := 0; attempt < 5; attempt++ {
		all, err := repo.List(ctx, db.AdapterFilter{})
		if err != nil {
			return "", err
		}
		name := NextName(all)
		_, err = repo.UpdateConfig(ctx, id, db.AdapterConfig{Name: &name})
		if err == nil {
			return name, nil
		}
		if !db.IsConflict(err) {
			return "", err
		}
	}
	return "", fmt.Errorf("adapter %s: no free name", id)
}

// NextName returns the lowest free CONSOLE-NN name (two digits minimum).
func NextName(all []contracts.Adapter) string {
	used := map[int]bool{}
	for _, a := range all {
		if n, ok := strings.CutPrefix(strings.ToUpper(a.Name), NamePrefix); ok {
			if v, err := strconv.Atoi(n); err == nil {
				used[v] = true
			}
		}
	}
	n := 1
	for used[n] {
		n++
	}
	return fmt.Sprintf("%s%02d", NamePrefix, n)
}

// relevant reports whether an event changes adapter presence.
func relevant(ev contracts.HostEvent) bool {
	return ev.Type == gapType || strings.HasPrefix(ev.Type, "adapter.")
}

// Run captures the agent event cursor, resyncs, then follows the event log
// until ctx is done. Errors are logged and retried with backoff.
func (s *Sync) Run(ctx context.Context) {
	wait, backoff := s.Wait, s.Backoff
	if wait <= 0 {
		wait = 20 * time.Second
	}
	if backoff <= 0 {
		backoff = 2 * time.Second
	}
	needSync := true
	for ctx.Err() == nil {
		if needSync {
			// Capture the cursor first so no event between the list and
			// the first poll is missed.
			evs, err := s.Agent.Events(ctx, 0, -1)
			if err == nil {
				s.cursor.Store(maxSeq(evs, 0))
				err = s.Resync(ctx)
			}
			if err != nil {
				if ctx.Err() == nil {
					s.log().Warn("adapter resync failed", "err", err)
					sleep(ctx, backoff)
				}
				continue
			}
			needSync = false
		}
		cur := s.cursor.Load()
		started := time.Now()
		evs, err := s.Agent.Events(ctx, cur, wait)
		if err != nil {
			if ctx.Err() == nil {
				s.log().Warn("agent event poll failed", "err", err)
				sleep(ctx, backoff)
				needSync = true
			}
			continue
		}
		changed := false
		for _, ev := range evs {
			if ev.Type != gapType && ev.Seq <= cur {
				changed = true // seqs went backwards: the agent restarted
			}
			if relevant(ev) {
				changed = true
			}
		}
		s.cursor.Store(maxSeq(evs, cur))
		if len(evs) == 0 && time.Since(started) < minPoll {
			sleep(ctx, minPoll) // agent did not long-poll: never spin
		}
		if changed {
			if err := s.Resync(ctx); err != nil && ctx.Err() == nil {
				s.log().Warn("adapter resync failed", "err", err)
				needSync = true
			}
		}
	}
}

// Cursor returns the last processed agent event seq.
func (s *Sync) Cursor() uint64 { return s.cursor.Load() }

func maxSeq(evs []contracts.HostEvent, cur uint64) uint64 {
	m := uint64(0)
	for _, e := range evs {
		m = max(m, e.Seq)
	}
	if len(evs) > 0 && m < cur {
		return m // agent restarted: follow its new numbering
	}
	return max(m, cur)
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Resolver resolves session targets (adapter id, identity key or adapter
// name, case-insensitive) through the adapters table.
type Resolver struct{ DB *db.DB }

var _ session.AdapterResolver = Resolver{}

// ResolveAdapter implements session.AdapterResolver.
func (r Resolver) ResolveAdapter(ctx context.Context, target string) (session.AdapterInfo, error) {
	if strings.TrimSpace(target) == "" {
		return session.AdapterInfo{}, contracts.Errf(contracts.ErrInvalid, "adapter id required")
	}
	repo := r.DB.Adapters()
	a, err := repo.Get(ctx, target)
	if db.IsNotFound(err) {
		a, err = repo.GetByKey(ctx, target)
	}
	if db.IsNotFound(err) {
		a, err = byName(ctx, repo, target)
	}
	if err != nil {
		if db.IsNotFound(err) {
			return session.AdapterInfo{}, contracts.Errf(contracts.ErrNotFound, "adapter not found: "+target)
		}
		return session.AdapterInfo{}, err
	}
	return Info(a), nil
}

func byName(ctx context.Context, repo *db.AdapterRepo, name string) (contracts.Adapter, error) {
	all, err := repo.List(ctx, db.AdapterFilter{})
	if err != nil {
		return contracts.Adapter{}, err
	}
	for _, a := range all {
		if a.Name != "" && strings.EqualFold(a.Name, name) {
			return a, nil
		}
	}
	return contracts.Adapter{}, contracts.Errf(contracts.ErrNotFound, "adapter not found: "+name)
}

// Info converts an adapter row to the session view.
func Info(a contracts.Adapter) session.AdapterInfo {
	st := a.Settings
	if st.Baud == 0 {
		st = contracts.DefaultSerialSettings()
	}
	name := a.Name
	if name == "" {
		name = a.ID
	}
	return session.AdapterInfo{ID: a.ID, Key: a.Identity.Key, Name: name, Settings: st, BackgroundLogging: a.BackgroundLog}
}
