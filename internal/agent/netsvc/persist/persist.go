// Package persist stores network-service specs and restores them at agent
// start (§79). Every service (dhcp/dns instance, NAT rule, Wi-Fi AP, NTP
// serving, syslog receiver, background capture) is recorded as a Spec with
// a Persistent flag. On start the Reconciler re-applies persistent specs and
// discards temporary ones: temporary things are never re-enabled after a
// reboot or agent restart.
package persist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultPath is where the spec store lives on a native install.
const DefaultPath = "/var/lib/csd/netsvc/services.json"

// MaxSpecs bounds the number of stored specs.
const MaxSpecs = 256

// Spec is one stored service definition.
type Spec struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"` // dnsmasq, nat, wifiap, serviceap, ntp, syslog, pcap, iface
	Persistent bool            `json:"persistent"`
	Config     json.RawMessage `json:"config"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

// Key is the unique store key.
func (s Spec) Key() string { return s.Kind + "/" + s.ID }

// Store is a file-backed, concurrency-safe spec store. Temporary specs are
// stored too (so the reconciler can clean up their leftovers after a crash)
// but are never restored.
type Store struct {
	fs    sys.FS
	path  string
	clock sys.Clock

	mu    sync.Mutex
	specs map[string]Spec
}

// Open loads the store from path (missing file = empty store).
func Open(fs sys.FS, path string, clock sys.Clock) (*Store, error) {
	if clock == nil {
		clock = sys.RealClock{}
	}
	s := &Store{fs: fs, path: path, clock: clock, specs: map[string]Spec{}}
	var list []Spec
	if _, err := sys.LoadJSON(fs, path, &list); err != nil {
		return nil, err
	}
	for _, sp := range list {
		s.specs[sp.Key()] = sp
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	list := make([]Spec, 0, len(s.specs))
	for _, sp := range s.specs {
		list = append(list, sp)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Key() < list[j].Key() })
	return sys.SaveJSON(s.fs, s.path, list, 0o600)
}

// Put inserts or replaces a spec. config is marshalled to JSON.
func (s *Store) Put(kind, id string, persistent bool, config any) error {
	raw, err := json.Marshal(config)
	if err != nil {
		return err
	}
	sp := Spec{ID: id, Kind: kind, Persistent: persistent, Config: raw, UpdatedAt: s.clock.Now()}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.specs[sp.Key()]; !ok && len(s.specs) >= MaxSpecs {
		return contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("too many stored services (max %d)", MaxSpecs))
	}
	prev, had := s.specs[sp.Key()]
	s.specs[sp.Key()] = sp
	if err := s.saveLocked(); err != nil {
		if had {
			s.specs[sp.Key()] = prev
		} else {
			delete(s.specs, sp.Key())
		}
		return err
	}
	return nil
}

// Delete removes a spec (no error if absent).
func (s *Store) Delete(kind, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := kind + "/" + id
	if _, ok := s.specs[k]; !ok {
		return nil
	}
	prev := s.specs[k]
	delete(s.specs, k)
	if err := s.saveLocked(); err != nil {
		s.specs[k] = prev
		return err
	}
	return nil
}

// Get returns one spec.
func (s *Store) Get(kind, id string) (Spec, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.specs[kind+"/"+id]
	return sp, ok
}

// List returns all specs (optionally of one kind), sorted by key.
func (s *Store) List(kind string) []Spec {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Spec
	for _, sp := range s.specs {
		if kind == "" || sp.Kind == kind {
			out = append(out, sp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// Restorer re-applies (or cleans up) specs of one kind.
type Restorer interface {
	// Restore re-applies a persistent spec.
	Restore(ctx context.Context, spec Spec) error
	// Cleanup removes leftovers (config files, rules) of a temporary spec
	// that was active when the agent stopped. It must be idempotent.
	Cleanup(ctx context.Context, spec Spec) error
}

// Result summarizes one reconcile run.
type Result struct {
	Restored []string          `json:"restored"`
	Removed  []string          `json:"removed"` // temporary specs discarded
	Failed   map[string]string `json:"failed,omitempty"`
}

// Reconciler restores persistent specs at agent start.
type Reconciler struct {
	Store     *Store
	Restorers map[string]Restorer
	// Order lists kinds in restore order (dependencies first, e.g. iface,
	// nat, dnsmasq, wifiap). Kinds not listed run afterwards, sorted.
	Order []string
	Log   *slog.Logger
}

// Reconcile restores every persistent spec and removes temporary ones.
// Failures of one spec do not stop the others.
func (r *Reconciler) Reconcile(ctx context.Context) (Result, error) {
	if r.Store == nil {
		return Result{}, errors.New("reconciler: no store")
	}
	log := r.Log
	if log == nil {
		log = slog.Default()
	}
	res := Result{Failed: map[string]string{}}
	specs := r.Store.List("")
	rank := func(kind string) int {
		if i := slices.Index(r.Order, kind); i >= 0 {
			return i
		}
		return len(r.Order)
	}
	sort.SliceStable(specs, func(i, j int) bool {
		ri, rj := rank(specs[i].Kind), rank(specs[j].Kind)
		if ri != rj {
			return ri < rj
		}
		return specs[i].Key() < specs[j].Key()
	})
	for _, sp := range specs {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		rs := r.Restorers[sp.Kind]
		if !sp.Persistent {
			if rs != nil {
				if err := rs.Cleanup(ctx, sp); err != nil {
					log.Warn("cleanup of temporary service failed", "service", sp.Key(), "err", err)
				}
			}
			if err := r.Store.Delete(sp.Kind, sp.ID); err != nil {
				res.Failed[sp.Key()] = err.Error()
				continue
			}
			res.Removed = append(res.Removed, sp.Key())
			continue
		}
		if rs == nil {
			res.Failed[sp.Key()] = "no restorer for kind " + sp.Kind
			continue
		}
		if err := rs.Restore(ctx, sp); err != nil {
			log.Error("restore of persistent service failed", "service", sp.Key(), "err", err)
			res.Failed[sp.Key()] = err.Error()
			continue
		}
		res.Restored = append(res.Restored, sp.Key())
	}
	if len(res.Failed) == 0 {
		res.Failed = nil
	}
	return res, nil
}

// RestorerFuncs adapts two functions to Restorer.
type RestorerFuncs struct {
	RestoreFn func(ctx context.Context, spec Spec) error
	CleanupFn func(ctx context.Context, spec Spec) error
}

func (f RestorerFuncs) Restore(ctx context.Context, s Spec) error {
	if f.RestoreFn == nil {
		return nil
	}
	return f.RestoreFn(ctx, s)
}

func (f RestorerFuncs) Cleanup(ctx context.Context, s Spec) error {
	if f.CleanupFn == nil {
		return nil
	}
	return f.CleanupFn(ctx, s)
}
