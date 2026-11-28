package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Config wires the service.
type Config struct {
	Secrets SecretResolver
	Pub     events.Publisher  // delivery status events (optional)
	Sub     events.Subscriber // event routing source (optional)
	Store   Persister         // optional
	Client  *http.Client
	Logger  *slog.Logger
	Now     func() time.Time

	QueueSize   int           // default 256
	Workers     int           // default 2
	BaseBackoff time.Duration // default 2s (doubles per attempt)
	MaxBackoff  time.Duration // default 5m
	History     int           // recent deliveries kept (default 200)
}

type job struct {
	delivery *Delivery
	target   string
	ev       contracts.Event
}

type bucket struct {
	times []time.Time
}

// Service manages targets, routes and deliveries.
type Service struct {
	cfg Config
	log *slog.Logger

	mu      sync.Mutex
	targets map[string]Target
	routes  map[string]Route
	buckets map[string]*bucket
	history []Delivery // ring
	hnext   int
	byID    map[string]int // delivery id -> history index

	queue   chan job
	pending sync.WaitGroup
	dropped atomic.Uint64
	stopped atomic.Bool
}

// New creates the service and loads persisted targets/routes.
func New(ctx context.Context, cfg Config) (*Service, error) {
	if cfg.Client == nil {
		cfg.Client = &http.Client{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = contracts.Now
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 256
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 2
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 2 * time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 5 * time.Minute
	}
	if cfg.History <= 0 {
		cfg.History = 200
	}
	s := &Service{cfg: cfg, log: cfg.Logger.With("component", "notify"),
		targets: map[string]Target{}, routes: map[string]Route{}, buckets: map[string]*bucket{},
		byID: map[string]int{}, queue: make(chan job, cfg.QueueSize)}
	if cfg.Store != nil {
		ts, rs, err := cfg.Store.Load(ctx)
		if err != nil {
			return nil, fmt.Errorf("load notification targets: %w", err)
		}
		for _, t := range ts {
			if t.Validate() == nil {
				s.targets[t.ID] = t
			}
		}
		for _, r := range rs {
			if r.Validate() == nil {
				s.routes[r.ID] = r
			}
		}
	}
	return s, nil
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// --- targets ---------------------------------------------------------------

// ListTargets returns all targets sorted by name.
func (s *Service) ListTargets() []Target {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Target, 0, len(s.targets))
	for _, t := range s.targets {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].ID < out[j].Name+out[j].ID })
	return out
}

// GetTarget returns one target.
func (s *Service) GetTarget(id string) (Target, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.targets[id]
	if !ok {
		return Target{}, contracts.Errf(contracts.ErrNotFound, "notification target not found")
	}
	return t, nil
}

// PutTarget creates (empty ID) or replaces a target.
func (s *Service) PutTarget(ctx context.Context, t Target) (Target, error) {
	if err := t.Validate(); err != nil {
		return Target{}, contracts.Errf(contracts.ErrInvalid, err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	if t.ID == "" {
		if len(s.targets) >= MaxTargets {
			return Target{}, contracts.Errf(contracts.ErrResourceLimit, "too many notification targets")
		}
		t.ID, t.CreatedAt = newID("ntg_"), now
	} else if old, ok := s.targets[t.ID]; ok {
		t.CreatedAt = old.CreatedAt
	} else {
		return Target{}, contracts.Errf(contracts.ErrNotFound, "notification target not found")
	}
	t.UpdatedAt = now
	if s.cfg.Store != nil {
		if err := s.cfg.Store.SaveTarget(ctx, t); err != nil {
			return Target{}, err
		}
	}
	s.targets[t.ID] = t
	delete(s.buckets, t.ID)
	return t, nil
}

// DeleteTarget removes a target.
func (s *Service) DeleteTarget(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.targets[id]; !ok {
		return contracts.Errf(contracts.ErrNotFound, "notification target not found")
	}
	if s.cfg.Store != nil {
		if err := s.cfg.Store.DeleteTarget(ctx, id); err != nil {
			return err
		}
	}
	delete(s.targets, id)
	delete(s.buckets, id)
	return nil
}

// --- routes ----------------------------------------------------------------

// ListRoutes returns all routes.
func (s *Service) ListRoutes() []Route {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Route, 0, len(s.routes))
	for _, r := range s.routes {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].ID < out[j].Name+out[j].ID })
	return out
}

// PutRoute creates (empty ID) or replaces a route.
func (s *Service) PutRoute(ctx context.Context, r Route) (Route, error) {
	if err := r.Validate(); err != nil {
		return Route{}, contracts.Errf(contracts.ErrInvalid, err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range r.Targets {
		if _, ok := s.targets[id]; !ok {
			return Route{}, contracts.Errf(contracts.ErrInvalid, "unknown target "+id)
		}
	}
	if r.ID == "" {
		if len(s.routes) >= MaxRoutes {
			return Route{}, contracts.Errf(contracts.ErrResourceLimit, "too many notification routes")
		}
		r.ID = newID("nrt_")
	} else if _, ok := s.routes[r.ID]; !ok {
		return Route{}, contracts.Errf(contracts.ErrNotFound, "route not found")
	}
	if s.cfg.Store != nil {
		if err := s.cfg.Store.SaveRoute(ctx, r); err != nil {
			return Route{}, err
		}
	}
	s.routes[r.ID] = r
	return r, nil
}

// DeleteRoute removes a route.
func (s *Service) DeleteRoute(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.routes[id]; !ok {
		return contracts.Errf(contracts.ErrNotFound, "route not found")
	}
	if s.cfg.Store != nil {
		if err := s.cfg.Store.DeleteRoute(ctx, id); err != nil {
			return err
		}
	}
	delete(s.routes, id)
	return nil
}

// --- deliveries ------------------------------------------------------------

// Deliveries returns recent deliveries, newest first, optionally for one target.
func (s *Service) Deliveries(targetID string, limit int) []Delivery {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Delivery{}
	n := len(s.history)
	for i := 0; i < n && len(out) < limit; i++ {
		d := s.history[(s.hnext-1-i+n)%n]
		if targetID == "" || d.TargetID == targetID {
			out = append(out, d)
		}
	}
	return out
}

// Dropped counts deliveries dropped on a full queue.
func (s *Service) Dropped() uint64 { return s.dropped.Load() }

// record stores/updates a delivery in the bounded history (caller holds mu).
func (s *Service) recordLocked(d Delivery) {
	if i, ok := s.byID[d.ID]; ok && i < len(s.history) && s.history[i].ID == d.ID {
		s.history[i] = d
		return
	}
	if len(s.history) < s.cfg.History {
		s.history = append(s.history, d)
		s.byID[d.ID] = len(s.history) - 1
		s.hnext = len(s.history) % s.cfg.History
		return
	}
	delete(s.byID, s.history[s.hnext].ID)
	s.history[s.hnext] = d
	s.byID[d.ID] = s.hnext
	s.hnext = (s.hnext + 1) % s.cfg.History
}

func (s *Service) record(d Delivery) {
	s.mu.Lock()
	s.recordLocked(d)
	s.mu.Unlock()
}

// allowLocked applies the per-target sliding-window rate limit.
func (s *Service) allowLocked(t Target, now time.Time) bool {
	b := s.buckets[t.ID]
	if b == nil {
		b = &bucket{}
		s.buckets[t.ID] = b
	}
	per := time.Duration(t.RatePer)
	kept := b.times[:0]
	for _, ts := range b.times {
		if now.Sub(ts) < per {
			kept = append(kept, ts)
		}
	}
	b.times = kept
	if len(b.times) >= t.RateMax {
		return false
	}
	b.times = append(b.times, now)
	return true
}

// Notify enqueues delivery of ev to targetID. It never blocks: a full queue
// or an exceeded rate limit is reported as an error (resource_limit).
// Implements trigger.Notifier.
func (s *Service) Notify(_ context.Context, targetID string, ev contracts.Event) error {
	s.mu.Lock()
	t, ok := s.targets[targetID]
	if !ok {
		s.mu.Unlock()
		return contracts.Errf(contracts.ErrNotFound, "notification target not found: "+targetID)
	}
	if !t.Enabled {
		s.mu.Unlock()
		return nil
	}
	now := s.cfg.Now()
	d := &Delivery{ID: newID("ndl_"), TargetID: t.ID, EventID: ev.ID, EventType: ev.Type, State: StateQueued, TS: now}
	if !s.allowLocked(t, now) {
		d.State, d.Error = StateRateLimited, "rate limit exceeded"
		s.recordLocked(*d)
		s.mu.Unlock()
		s.status(*d, ev)
		return contracts.Errf(contracts.ErrResourceLimit, "notification rate limit exceeded for "+t.Name)
	}
	s.recordLocked(*d)
	s.mu.Unlock()
	if !s.enqueue(job{delivery: d, target: t.ID, ev: ev}) {
		return contracts.Errf(contracts.ErrResourceLimit, "notification queue full")
	}
	return nil
}

func (s *Service) enqueue(j job) bool {
	if s.stopped.Load() {
		return false
	}
	select {
	case s.queue <- j:
		return true
	default:
		s.dropped.Add(1)
		j.delivery.State, j.delivery.Error = StateDropped, "queue full"
		s.record(*j.delivery)
		s.status(*j.delivery, j.ev)
		return false
	}
}

// Run processes the queue and (if Sub is set) routes events. Blocks until ctx ends.
func (s *Service) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for i := 0; i < s.cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-s.queue:
					s.process(ctx, j)
				}
			}
		}()
	}
	if s.cfg.Sub != nil {
		sub, err := s.cfg.Sub.Subscribe(events.Filter{}, 256)
		if err != nil {
			s.log.Warn("notify: cannot subscribe to events", "err", err)
		} else {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer sub.Close()
				for {
					select {
					case <-ctx.Done():
						return
					case ev, ok := <-sub.C():
						if !ok {
							return
						}
						s.Route(ctx, ev)
					}
				}
			}()
		}
	}
	wg.Wait()
	s.stopped.Store(true)
	return nil
}

// Route sends ev to the targets of every matching enabled route. Events of
// category "notify" are never routed (prevents feedback loops).
func (s *Service) Route(ctx context.Context, ev contracts.Event) int {
	if ev.Category == "notify" {
		return 0
	}
	s.mu.Lock()
	seen := map[string]bool{}
	var targets []string
	for _, r := range s.routes {
		if !r.Enabled || !r.Filter.Match(ev) {
			continue
		}
		for _, id := range r.Targets {
			if !seen[id] {
				seen[id] = true
				targets = append(targets, id)
			}
		}
	}
	s.mu.Unlock()
	sort.Strings(targets)
	n := 0
	for _, id := range targets {
		if err := s.Notify(ctx, id, ev); err == nil {
			n++
		}
	}
	return n
}

func (s *Service) backoff(attempt int) time.Duration {
	d := s.cfg.BaseBackoff << (attempt - 1)
	if d <= 0 || d > s.cfg.MaxBackoff {
		d = s.cfg.MaxBackoff
	}
	return d
}

func (s *Service) process(ctx context.Context, j job) {
	t, err := s.GetTarget(j.target)
	d := j.delivery
	if err != nil {
		d.State, d.Error = StateFailed, "target deleted"
		s.record(*d)
		return
	}
	d.Attempts++
	code, err := s.send(ctx, t, j.ev)
	d.StatusCode, d.TS = code, s.cfg.Now()
	if err == nil {
		d.State, d.Error = StateDelivered, ""
		s.record(*d)
		s.status(*d, j.ev)
		return
	}
	d.Error = err.Error()
	if retryable(code, err) && d.Attempts <= t.retries() && ctx.Err() == nil {
		d.State = StateRetrying
		s.record(*d)
		jj := j
		time.AfterFunc(s.backoff(d.Attempts), func() { s.enqueue(jj) })
		return
	}
	d.State = StateFailed
	s.record(*d)
	s.status(*d, j.ev)
}

// errPermanent marks non-retryable failures.
type errPermanent struct{ error }

func retryable(code int, err error) bool {
	var p errPermanent
	if errors.As(err, &p) {
		return false
	}
	if code == 0 {
		return true // transport error
	}
	return code == http.StatusTooManyRequests || code >= 500
}

// status publishes the final state of a delivery as an event.
func (s *Service) status(d Delivery, ev contracts.Event) {
	if s.cfg.Pub == nil || ev.Category == "notify" && ev.Type == "notify.test" {
		return
	}
	sev := "info"
	if d.State != StateDelivered {
		sev = "warning"
	}
	_, _ = s.cfg.Pub.Publish(context.Background(), contracts.Event{
		Severity: sev, Category: "notify", Type: "notify." + string(d.State), Source: contracts.SourceSystem,
		Message: fmt.Sprintf("notification to %s %s", d.TargetID, d.State),
		Data: map[string]any{"delivery_id": d.ID, "target_id": d.TargetID, "event_id": d.EventID,
			"attempts": d.Attempts, "status_code": d.StatusCode, "error": d.Error},
	})
}

// Test sends a synthetic event synchronously (single attempt, no rate limit).
func (s *Service) Test(ctx context.Context, id string) (Delivery, error) {
	t, err := s.GetTarget(id)
	if err != nil {
		return Delivery{}, err
	}
	ev := sampleEvent()
	ev.ID = newID("ev_test_")
	ev.TS = s.cfg.Now()
	ev.Message = "Test notification from consoleserver target " + t.Name
	d := Delivery{ID: newID("ndl_"), TargetID: id, EventID: ev.ID, EventType: ev.Type, Attempts: 1}
	code, err := s.send(ctx, t, ev)
	d.StatusCode, d.TS = code, s.cfg.Now()
	if err != nil {
		d.State, d.Error = StateFailed, err.Error()
	} else {
		d.State = StateDelivered
	}
	s.record(d)
	return d, nil
}

func (s *Service) secret(ctx context.Context, ref string) (string, error) {
	if ref == "" {
		return "", nil
	}
	if s.cfg.Secrets == nil {
		return "", errPermanent{fmt.Errorf("secret %q: no secret resolver configured", ref)}
	}
	v, err := s.cfg.Secrets.ResolveSecret(ctx, ref)
	if err != nil {
		return "", errPermanent{fmt.Errorf("secret %q: %v", ref, err)}
	}
	return v, nil
}

// BuildRequest constructs the HTTP request for a target and event.
func (s *Service) BuildRequest(ctx context.Context, t Target, ev contracts.Event) (*http.Request, error) {
	switch t.Type {
	case TypeWebhook:
		return s.buildWebhook(ctx, t.Webhook, ev)
	case TypeNtfy:
		return s.buildNtfy(ctx, t.Ntfy, ev)
	}
	return nil, errPermanent{fmt.Errorf("unknown target type")}
}

func (s *Service) buildWebhook(ctx context.Context, w *Webhook, ev contracts.Event) (*http.Request, error) {
	var body []byte
	var err error
	if w.Template != "" {
		if body, err = RenderJSON(w.Template, ev); err != nil {
			return nil, errPermanent{err}
		}
	} else if body, err = json.Marshal(ev); err != nil {
		return nil, errPermanent{err}
	}
	var rd io.Reader
	if w.Method != "GET" {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, w.Method, w.URL, rd)
	if err != nil {
		return nil, errPermanent{err}
	}
	req.Header.Set("User-Agent", "consoleserver-notify/1")
	if w.Method != "GET" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range w.Headers {
		req.Header.Set(k, v)
	}
	tok, err := s.secret(ctx, w.TokenRef)
	if err != nil {
		return nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	key, err := s.secret(ctx, w.HMACSecretRef)
	if err != nil {
		return nil, err
	}
	if key != "" {
		req.Header.Set(w.HMACHeader, "sha256="+Sign([]byte(key), body))
	}
	req.Header.Set("X-CSD-Event-Id", ev.ID)
	return req, nil
}

// Sign returns hex(HMAC-SHA256(key, body)).
func Sign(key, body []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// SeverityPriority maps an event severity to an ntfy priority (1..5).
func SeverityPriority(sev string) int {
	switch sev {
	case "critical":
		return 5
	case "error", "warning":
		return 4
	case "debug":
		return 2
	default:
		return 3
	}
}

func headerSafe(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	if len(s) > 250 {
		s = s[:250]
	}
	return s
}

func (s *Service) buildNtfy(ctx context.Context, n *Ntfy, ev contracts.Event) (*http.Request, error) {
	titleT, msgT := n.Title, n.Message
	if titleT == "" {
		titleT = "[${event.severity}] ${event.type}"
	}
	if msgT == "" {
		msgT = "${event.message}"
	}
	title, err := RenderText(titleT, ev)
	if err != nil {
		return nil, errPermanent{err}
	}
	msg, err := RenderText(msgT, ev)
	if err != nil {
		return nil, errPermanent{err}
	}
	if msg == "" {
		msg = ev.Type
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.Server+"/"+n.Topic, strings.NewReader(msg))
	if err != nil {
		return nil, errPermanent{err}
	}
	prio := n.Priority
	if prio == 0 {
		prio = SeverityPriority(ev.Severity)
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", headerSafe(title))
	req.Header.Set("Priority", strconv.Itoa(prio))
	tags := append([]string{}, n.Tags...)
	if ev.Category != "" {
		tags = append(tags, ev.Category)
	}
	if len(tags) > 0 {
		req.Header.Set("Tags", headerSafe(strings.Join(tags, ",")))
	}
	tok, err := s.secret(ctx, n.TokenRef)
	if err != nil {
		return nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return req, nil
}

// send performs one attempt; returns status code (0 = transport error).
func (s *Service) send(ctx context.Context, t Target, ev contracts.Event) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, t.timeout())
	defer cancel()
	req, err := s.BuildRequest(ctx, t, ev)
	if err != nil {
		return 0, err
	}
	resp, err := s.cfg.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxRespRead))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
}
