package inventory

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// principal is the identity of the runtime's attachments and probes.
func principal(sessionID string) contracts.Principal {
	return contracts.Principal{Name: "inventory", Source: contracts.SourceSystem, ClientID: "inventory:" + sessionID}
}

// watcher fingerprints one session.
type watcher struct {
	s         *Service
	sessionID string
	adapterID string
	stream    *vendor.Stream

	runMu     sync.Mutex // serialises start/stop
	runCancel context.CancelFunc
	runDone   chan struct{}

	mu        sync.Mutex
	deviceID  string                    // linked device ("" = none yet); guarded by mu
	inv       contracts.DeviceInventory // cached device inventory
	ident     Identified                // persisted per-adapter identification
	last      vendor.FingerprintResult
	lastKey   string
	bytes     int64 // RX bytes fed in the current run
	changedAt int64 // bytes at the last result change
	state     string
	seenAt    time.Time // last observation of the equipment

	// Prompt tracking; touched only by the run goroutine (reset in start).
	trk        *vendor.PromptTracker
	tracking   bool
	lastLines  uint64
	candHost   string
	candN      int
	foreignN   int
	wasLogin   bool
	lastRearm  time.Time
	warnSerial string // serial a mismatch warning was already emitted for
	carry      string // unterminated line handed to the stream on re-arm
}

func (s *Service) newWatcher(sess contracts.Session, devID, adID string, inv contracts.DeviceInventory) *watcher {
	return &watcher{
		s: s, sessionID: sess.ID, deviceID: devID, adapterID: adID, inv: inv, state: StateStopped,
		stream: s.o.Registry().NewStream(vendor.StreamOptions{Window: s.o.Window, MaxBytes: s.o.MaxBytes}),
		trk:    vendor.NewPromptTracker(),
	}
}

func (w *watcher) running() bool {
	if w.runDone == nil {
		return false
	}
	select {
	case <-w.runDone:
		return false
	default:
		return true
	}
}

// start attaches and begins a new fingerprint run (no-op while running).
func (w *watcher) start() error {
	w.runMu.Lock()
	defer w.runMu.Unlock()
	if w.running() {
		return nil
	}
	ctx, cancel := context.WithCancel(w.s.base)
	sub, err := w.s.o.Sessions.Attach(ctx, w.sessionID, principal(w.sessionID), 0, false)
	if err != nil {
		cancel()
		w.setState(StateStopped)
		return err
	}
	w.s.mu.Lock()
	if w.s.closed {
		w.s.mu.Unlock()
		cancel()
		_ = sub.Close()
		return contracts.Errf(contracts.ErrUnavailable, "inventory service closed")
	}
	w.s.wg.Add(1)
	w.s.mu.Unlock()
	w.stream.Reset()
	w.trk.Reset()
	w.tracking, w.lastLines, w.candHost, w.candN, w.foreignN, w.wasLogin = false, noLines, "", 0, 0, false
	w.mu.Lock()
	w.state, w.bytes, w.changedAt, w.lastKey, w.last = StateWatching, 0, 0, "", vendor.FingerprintResult{}
	w.mu.Unlock()
	done := make(chan struct{})
	w.runCancel, w.runDone = cancel, done
	go func() {
		defer w.s.wg.Done()
		defer close(done)
		defer cancel()
		defer sub.Close()
		w.run(ctx, sub)
	}()
	return nil
}

// stoppedUnexpectedly reports a watcher that is neither running nor
// finished by its own budget/stability rules.
func (w *watcher) stoppedUnexpectedly() bool {
	w.runMu.Lock()
	running := w.running()
	w.runMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	return !running && w.state == StateStopped
}

// stop ends the current run and waits for it.
func (w *watcher) stop() {
	w.runMu.Lock()
	defer w.runMu.Unlock()
	if w.runCancel != nil {
		w.runCancel()
		<-w.runDone
	}
}

// restart discards evidence and starts a fresh run.
func (w *watcher) restart() error {
	w.stop()
	return w.start()
}

func (w *watcher) setState(st string) {
	w.mu.Lock()
	w.state = st
	w.mu.Unlock()
}

func (w *watcher) devID() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.deviceID
}

// setDevice changes the linked device without discarding fingerprint evidence.
func (w *watcher) setDevice(id string, inv contracts.DeviceInventory) {
	w.mu.Lock()
	w.deviceID, w.inv = id, inv
	w.mu.Unlock()
}

func (w *watcher) setInventory(inv contracts.DeviceInventory) {
	w.mu.Lock()
	w.inv = inv
	w.mu.Unlock()
}

func (w *watcher) result() vendor.FingerprintResult {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last
}

func (w *watcher) info() VendorInfo {
	w.mu.Lock()
	defer w.mu.Unlock()
	vi := VendorInfo{SessionID: w.sessionID, DeviceID: w.deviceID, State: w.state, Bytes: w.bytes, LastSeen: w.seenAt}
	fillInfo(&vi, w.inv, w.last, w.ident, w.s.o.MinConfidence)
	return vi
}

func (w *watcher) run(ctx context.Context, sub contracts.Subscription) {
	t := w.s.o.Clock.NewTicker(w.s.o.EvalInterval)
	defer t.Stop()
	dirty := false
	frames := sub.Frames()
	for {
		select {
		case <-ctx.Done():
			w.setState(StateStopped)
			return
		case f, ok := <-frames:
			if !ok {
				if dirty && !w.tracking {
					w.evaluate(ctx)
				}
				w.setState(StateStopped)
				return
			}
			switch f.Dir {
			case contracts.DirRX:
				if len(f.Data) == 0 {
					continue
				}
				if w.tracking {
					w.trk.Write(f.Data)
					dirty = true
					continue
				}
				_, _ = w.stream.Write(f.Data)
				w.mu.Lock()
				w.bytes = min(w.bytes+int64(len(f.Data)), w.s.o.MaxBytes)
				w.mu.Unlock()
				dirty = true
			case contracts.DirEvent:
				if f.Event == nil {
					continue
				}
				switch f.Event.Type {
				case contracts.EvDeviceBack:
					// The adapter came back: the equipment behind it may differ.
					w.rearm()
					dirty = false
				case contracts.EvClosed:
					if dirty && !w.tracking {
						w.evaluate(ctx)
					}
					w.setState(StateStopped)
					return
				}
			}
			if !w.tracking && w.stream.Exhausted() {
				w.evaluate(ctx)
				w.setState(StateExhausted)
				w.enterTracking()
			}
		case <-t.C():
			if !dirty {
				continue
			}
			dirty = false
			if w.tracking {
				if w.track(ctx) {
					w.rearm()
					dirty = true // the carried prompt is evaluated on the next tick
				}
				continue
			}
			if w.evaluate(ctx) {
				w.setState(StateStable)
				w.enterTracking()
			}
		}
	}
}

// enterTracking ends the full fingerprint run: from now on the session is
// attached only for cheap prompt tracking.
func (w *watcher) enterTracking() {
	w.trk.Reset()
	w.tracking, w.lastLines, w.candHost, w.candN, w.foreignN, w.wasLogin = true, noLines, "", 0, 0, false
}

// rearm discards all evidence and returns to the full fingerprint run.
func (w *watcher) rearm() {
	w.stream.Reset()
	w.trk.Reset()
	w.tracking, w.candHost, w.candN, w.foreignN, w.wasLogin = false, "", 0, 0, false
	if w.carry != "" {
		_, _ = w.stream.Write([]byte(w.carry)) // the live prompt is evidence too
	}
	w.mu.Lock()
	w.bytes, w.changedAt, w.lastKey, w.last, w.state = int64(len(w.carry)), 0, "", vendor.FingerprintResult{}, StateWatching
	w.mu.Unlock()
	w.carry = ""
}

// noLines is the "nothing observed yet" line counter: the first prompt counts.
const noLines = ^uint64(0)

var loginTail = regexp.MustCompile(`(?i)\blogin: ?$`)

// curHostname is the hostname currently shown for the session.
func (w *watcher) curHostname() string { return w.info().Hostname }

// track inspects the live prompt (at most once per EvalInterval) and reports
// whether strong signals call for a full re-fingerprint. Hostname changes seen
// on HostnameConfirm consecutive prompts are applied here.
func (w *watcher) track(ctx context.Context) (rearm bool) {
	o := &w.s.o
	tail, lines, boot := w.trk.Snapshot()
	now := o.Clock.Now()
	cooled := w.lastRearm.IsZero() || now.Sub(w.lastRearm) >= o.RearmCooldown
	login := tail != "" && loginTail.MatchString(tail)
	edge := login && !w.wasLogin
	w.wasLogin = login
	if (boot || edge) && cooled {
		w.lastRearm, w.carry = now, tail
		return true
	}
	if tail == "" || login || lines == w.lastLines {
		return false // no new prompt line since the last observation
	}
	w.lastLines = lines
	reg := o.Registry()
	vid := w.info().Vendor
	matches := reg.MatchPrompts(tail)
	if vid != "" && len(matches) > 0 && !slices.ContainsFunc(matches, func(m vendor.PromptMatch) bool { return m.Vendor == vid }) {
		w.foreignN++
		if w.foreignN >= o.ForeignConfirm && cooled {
			w.lastRearm, w.carry = now, tail
			return true
		}
	} else {
		w.foreignN = 0
	}
	host, ok := reg.PromptHostname(vid, tail)
	if !ok {
		return false
	}
	w.mu.Lock()
	w.seenAt = now
	w.mu.Unlock()
	if host == w.curHostname() {
		w.candHost, w.candN = "", 0
		return false
	}
	if host != w.candHost {
		w.candHost, w.candN = host, 0
	}
	if w.candN++; w.candN >= o.HostnameConfirm {
		w.candHost, w.candN = "", 0
		w.applyHostname(ctx, host)
	}
	return false
}

// signature identifies the applicable content of a result.
func signature(res vendor.FingerprintResult, minConf float64) string {
	if res.Vendor == "" {
		return ""
	}
	// The confident bit makes a result that only crosses the threshold (no
	// new field values) count as a change, so it is applied.
	parts := []string{res.Vendor, "", "low"}
	if res.PlatformConfidence >= minConf {
		parts[1] = res.Platform
	}
	if res.Confidence >= minConf {
		parts[2] = "ok"
	}
	for _, f := range []string{vendor.FieldHostname, vendor.FieldModel, vendor.FieldSerial, vendor.FieldVersion, vendor.FieldHARole} {
		parts = append(parts, res.Fields[f].Value)
	}
	return strings.Join(parts, "\x00")
}

// evaluate refreshes the live result, applies it when it changed and reports
// whether the result is confident and stable (the run may end).
func (w *watcher) evaluate(ctx context.Context) bool {
	minConf := w.s.o.MinConfidence
	res := w.stream.Result()
	key := signature(res, minConf)
	w.mu.Lock()
	w.last = res
	changed := key != w.lastKey
	if changed {
		w.lastKey, w.changedAt = key, w.bytes
	}
	stable := res.Vendor != "" && res.Confidence >= minConf && w.bytes-w.changedAt >= w.s.o.StableBytes
	w.mu.Unlock()
	if changed && key != "" && res.Confidence >= minConf {
		w.s.persistIdentified(ctx, w, res)
		w.mu.Lock()
		w.seenAt = w.s.o.Clock.Now()
		w.mu.Unlock()
		if w.devID() != "" {
			w.handleMismatch(ctx, res)
		}
		if w.devID() == "" {
			w.s.autoLink(ctx, w, res)
		}
		if w.devID() != "" && !w.apply(ctx, res) {
			w.mu.Lock()
			w.lastKey = "" // retry on the next evaluation
			w.mu.Unlock()
			return false
		}
	}
	return stable
}

// apply merges res into the device inventory. It returns false on store errors.
func (w *watcher) apply(ctx context.Context, res vendor.FingerprintResult) bool {
	log := w.s.o.Logger
	devID := w.devID()
	dev, err := w.s.o.Devices.Get(ctx, devID)
	if err != nil {
		log.Warn("inventory: load device", "device", devID, "err", err)
		return false
	}
	w.setInventory(dev.Inventory)
	if ov, _ := override(dev.Inventory); ov != "" && ov != res.Vendor {
		// Manual vendor override: fields detected for another vendor are
		// not trusted.
		return true
	}
	merged, changed := vendor.ApplyInventory(dev.Inventory, res, w.s.o.MinConfidence)
	if len(changed) == 0 {
		return true
	}
	var fp contracts.DeviceInventory
	fields := make(map[string]any, len(changed))
	for _, name := range changed {
		src, dst := fieldPtr(&merged, name), fieldPtr(&fp, name)
		if src == nil || dst == nil {
			continue
		}
		*dst = *src
		fields[name] = src.Value
	}
	out, err := w.s.o.Devices.ApplyFingerprint(ctx, devID, fp)
	if err != nil {
		log.Warn("inventory: apply fingerprint", "device", devID, "err", err)
		return false
	}
	for _, o := range w.s.watchersFor(devID) {
		o.setInventory(out.Inventory)
	}
	if hostnameIn(changed) {
		w.s.hostnameChanged(ctx, w, dev, out)
	}
	w.s.publish(ctx, contracts.Event{
		Severity: "info", Category: EventCategory, Type: EventUpdated,
		Message:   "inventory of " + out.Name + " updated by fingerprinting (" + strings.Join(changed, ", ") + ")",
		SessionID: w.sessionID, AdapterID: w.adapterID, DeviceID: devID, Source: contracts.SourceSystem,
		Data: map[string]any{
			"origin": SourceFingerprint, "changed": changed, "fields": fields,
			"vendor": res.Vendor, "platform": res.Platform, "confidence": res.Confidence,
		},
	})
	return true
}
