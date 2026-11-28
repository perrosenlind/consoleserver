package trigger

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Fire is the context of one trigger firing, passed to every action in
// order. Actions may enrich Event (create_event sets its ID) for later ones.
type Fire struct {
	Trigger Trigger
	Source  SourceKind
	TS      time.Time
	Line    string // matched line (or joined window)
	Match   string
	Groups  []string
	Session SessionInfo
	Seq     uint64         // frame seq of the line end (console)
	Syslog  *SyslogMessage // syslog fires
	Event   contracts.Event
}

// Vars returns the fire context as a flat map (workflow/macro inputs).
func (f *Fire) Vars() map[string]any {
	m := map[string]any{
		"trigger_id": f.Trigger.ID, "trigger_name": f.Trigger.Name, "source": string(f.Source),
		"ts": f.TS.Format(time.RFC3339Nano), "line": f.Line, "match": f.Match,
		"session_id": f.Session.SessionID, "adapter_id": f.Session.AdapterID, "device_id": f.Session.DeviceID,
		"vendor": f.Session.Vendor, "event_id": f.Event.ID,
	}
	for i, g := range f.Groups {
		m[fmt.Sprintf("group%d", i+1)] = g
	}
	if f.Syslog != nil {
		m["syslog_host"] = f.Syslog.Host
		m["syslog_app"] = f.Syslog.App
		m["syslog_severity"] = f.Syslog.Severity
	}
	return m
}

// Principal is the identity actions act under.
func (f *Fire) Principal() contracts.Principal {
	return contracts.Principal{Name: "trigger:" + f.Trigger.ID, Source: contracts.SourceTrigger, ClientID: "trigger:" + f.Trigger.ID}
}

// Action executes one action type.
type Action interface {
	Type() string
	Execute(ctx context.Context, f *Fire, params map[string]any) error
}

// ActionValidator optionally validates params at trigger create/update.
type ActionValidator interface {
	Validate(params map[string]any) error
}

// --- param helpers ---------------------------------------------------------

func paramString(p map[string]any, k string) string {
	if v, ok := p[k].(string); ok {
		return v
	}
	return ""
}

func paramDuration(p map[string]any, k string, def, max time.Duration) (time.Duration, error) {
	v, ok := p[k]
	if !ok || v == nil {
		return def, nil
	}
	var d time.Duration
	switch x := v.(type) {
	case string:
		var err error
		if d, err = time.ParseDuration(x); err != nil {
			return 0, fmt.Errorf("%s: %v", k, err)
		}
	case float64:
		d = time.Duration(x * float64(time.Second))
	case int:
		d = time.Duration(x) * time.Second
	case time.Duration:
		d = x
	default:
		return 0, fmt.Errorf("%s: expected duration", k)
	}
	if d < 0 || d > max {
		return 0, fmt.Errorf("%s must be between 0 and %s", k, max)
	}
	return d, nil
}

func requireString(p map[string]any, k string) error {
	if paramString(p, k) == "" {
		return fmt.Errorf("param %q required", k)
	}
	return nil
}

// expand replaces ${name} placeholders with fire variables.
func expand(s string, f *Fire) string {
	if !strings.Contains(s, "${") {
		return s
	}
	vars := f.Vars()
	var b strings.Builder
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			b.WriteString(s)
			break
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		if v, ok := vars[s[i+2:i+j]]; ok {
			fmt.Fprint(&b, v)
		}
		s = s[i+j+1:]
	}
	return b.String()
}

// --- create_event ----------------------------------------------------------

// EventAction publishes the fire event (category "trigger").
type EventAction struct{ Pub events.Publisher }

func (EventAction) Type() string { return "create_event" }
func (a EventAction) Execute(ctx context.Context, f *Fire, p map[string]any) error {
	ev := f.Event
	if m := paramString(p, "message"); m != "" {
		ev.Message = expand(m, f)
	}
	if s := paramString(p, "severity"); s != "" {
		ev.Severity = s
	}
	out, err := a.Pub.Publish(ctx, ev)
	if err != nil {
		return err
	}
	f.Event = out
	return nil
}
func (EventAction) Validate(p map[string]any) error {
	if s := paramString(p, "severity"); s != "" && !events.ValidSeverity(s) {
		return fmt.Errorf("invalid severity")
	}
	return nil
}

// --- create_bookmark -------------------------------------------------------

// BookmarkAction bookmarks the session at the match.
type BookmarkAction struct{ Broker Bookmarker }

func (BookmarkAction) Type() string { return "create_bookmark" }
func (a BookmarkAction) Execute(ctx context.Context, f *Fire, p map[string]any) error {
	if f.Session.SessionID == "" {
		return nil // syslog fire without a session: nothing to bookmark
	}
	c := paramString(p, "comment")
	if c == "" {
		c = "trigger " + f.Trigger.Name + ": " + f.Match
	}
	_, err := a.Broker.AddBookmark(ctx, f.Session.SessionID, expand(c, f), f.Principal())
	return err
}

// --- webhook / ntfy --------------------------------------------------------

// NotifyAction sends the fire event to a notification target. Registered
// twice, as "webhook" and "ntfy"; params: {"target": "<target id>"}.
type NotifyAction struct {
	Kind     string // "webhook" or "ntfy"
	Notifier Notifier
}

func (a NotifyAction) Type() string { return a.Kind }
func (a NotifyAction) Execute(ctx context.Context, f *Fire, p map[string]any) error {
	return a.Notifier.Notify(ctx, paramString(p, "target"), f.Event)
}
func (NotifyAction) Validate(p map[string]any) error { return requireString(p, "target") }

// --- start_logging ---------------------------------------------------------

// LoggingAction enables session logging for a duration (default 5m). It
// only disables logging afterwards if it was the one that enabled it, and
// re-fires extend the window.
type LoggingAction struct {
	Broker LoggingControl
	Clock  Clock

	mu     sync.Mutex
	active map[string]*logHold // session id -> hold we own
}

type logHold struct {
	until time.Time
	stop  func() bool
}

const maxLogHolds = 256

func (*LoggingAction) Type() string { return "start_logging" }
func (*LoggingAction) Validate(p map[string]any) error {
	_, err := paramDuration(p, "duration", 0, 24*time.Hour)
	return err
}
func (a *LoggingAction) Execute(ctx context.Context, f *Fire, p map[string]any) error {
	d, err := paramDuration(p, "duration", 5*time.Minute, 24*time.Hour)
	if err != nil {
		return err
	}
	return a.hold(ctx, f.Session.SessionID, f.TS.Add(d), f.Principal())
}

// hold ensures logging is on for sessionID until `until`.
func (a *LoggingAction) hold(ctx context.Context, sessionID string, until time.Time, p contracts.Principal) error {
	if sessionID == "" {
		return nil
	}
	clk := a.Clock
	if clk == nil {
		clk = RealClock{}
	}
	a.mu.Lock()
	if a.active == nil {
		a.active = map[string]*logHold{}
	}
	if h, ok := a.active[sessionID]; ok {
		if until.After(h.until) {
			h.stop()
			h.until = until
			h.stop = clk.AfterFunc(until.Sub(clk.Now()), func() { a.release(sessionID, p) })
		}
		a.mu.Unlock()
		return nil
	}
	if len(a.active) >= maxLogHolds {
		a.mu.Unlock()
		return contracts.Errf(contracts.ErrResourceLimit, "too many trigger logging holds")
	}
	a.mu.Unlock()

	s, err := a.Broker.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if s.Logging {
		return nil // already logging (operator or background); leave it alone
	}
	if err := a.Broker.SetLogging(ctx, sessionID, true, p); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.active[sessionID]; ok { // raced with another fire
		return nil
	}
	h := &logHold{until: until}
	h.stop = clk.AfterFunc(until.Sub(clk.Now()), func() { a.release(sessionID, p) })
	a.active[sessionID] = h
	return nil
}

func (a *LoggingAction) release(sessionID string, p contracts.Principal) {
	a.mu.Lock()
	delete(a.active, sessionID)
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = a.Broker.SetLogging(ctx, sessionID, false, p)
}

// Holds returns the sessions whose logging this action currently holds.
func (a *LoggingAction) Holds() map[string]time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]time.Time, len(a.active))
	for k, h := range a.active {
		out[k] = h.until
	}
	return out
}

// --- start_pcap ------------------------------------------------------------

// PcapAction starts a packet capture with pre/post window.
type PcapAction struct {
	Starter PcapStarter
	Pub     events.Publisher // optional: records capture id
}

func (PcapAction) Type() string { return "start_pcap" }
func (PcapAction) Validate(p map[string]any) error {
	if err := requireString(p, "interface"); err != nil {
		return err
	}
	if _, err := paramDuration(p, "pre", 0, time.Hour); err != nil {
		return err
	}
	_, err := paramDuration(p, "post", 0, time.Hour)
	return err
}
func (a PcapAction) Execute(ctx context.Context, f *Fire, p map[string]any) error {
	pre, err := paramDuration(p, "pre", 60*time.Second, time.Hour)
	if err != nil {
		return err
	}
	post, err := paramDuration(p, "post", 5*time.Minute, time.Hour)
	if err != nil {
		return err
	}
	var maxBytes int64
	if v, ok := p["max_bytes"].(float64); ok && v > 0 {
		maxBytes = int64(v)
	}
	id, err := a.Starter.StartPcap(ctx, PcapRequest{
		Interface: paramString(p, "interface"), Filter: paramString(p, "filter"),
		TS: f.TS, Pre: pre, Post: post, MaxBytes: maxBytes,
		Reason: "trigger " + f.Trigger.Name, TriggerID: f.Trigger.ID, Principal: f.Principal(),
	})
	if err != nil {
		return err
	}
	if a.Pub != nil {
		_, _ = a.Pub.Publish(ctx, contracts.Event{Severity: "info", Category: "trigger", Type: "trigger.pcap_started",
			Message: "capture " + id + " started by trigger " + f.Trigger.Name, Source: contracts.SourceTrigger,
			SessionID: f.Session.SessionID, DeviceID: f.Session.DeviceID,
			Data: map[string]any{"capture_id": id, "trigger_id": f.Trigger.ID, "event_id": f.Event.ID}})
	}
	return nil
}

// --- run_macro / run_workflow ---------------------------------------------

// MacroAction runs a macro on the matching session.
type MacroAction struct{ Runner MacroRunner }

func (MacroAction) Type() string                    { return "run_macro" }
func (MacroAction) Validate(p map[string]any) error { return requireString(p, "macro_id") }
func (a MacroAction) Execute(ctx context.Context, f *Fire, p map[string]any) error {
	sid := paramString(p, "session_id")
	if sid == "" {
		sid = f.Session.SessionID
	}
	if sid == "" {
		return errors.New("run_macro: no session (syslog fire needs params.session_id)")
	}
	vars := map[string]string{}
	for k, v := range f.Vars() {
		vars[k] = fmt.Sprint(v)
	}
	if m, ok := p["vars"].(map[string]any); ok {
		for k, v := range m {
			vars[k] = expand(fmt.Sprint(v), f)
		}
	}
	_, err := a.Runner.RunMacro(ctx, paramString(p, "macro_id"), sid, vars, f.Principal())
	return err
}

// WorkflowAction starts a workflow with the fire context.
type WorkflowAction struct{ Runner WorkflowRunner }

func (WorkflowAction) Type() string                    { return "run_workflow" }
func (WorkflowAction) Validate(p map[string]any) error { return requireString(p, "workflow_id") }
func (a WorkflowAction) Execute(ctx context.Context, f *Fire, p map[string]any) error {
	in := map[string]any{}
	if m, ok := p["inputs"].(map[string]any); ok {
		for k, v := range m {
			if s, ok := v.(string); ok {
				v = expand(s, f)
			}
			in[k] = v
		}
	}
	_, err := a.Runner.RunWorkflow(ctx, WorkflowRunRequest{WorkflowID: paramString(p, "workflow_id"), Inputs: in,
		Trigger: f.Vars(), Principal: f.Principal()})
	return err
}

// ActionDeps are the optional dependencies of the standard actions.
type ActionDeps struct {
	Pub    events.Publisher
	Broker interface {
		Bookmarker
		LoggingControl
	}
	Notifier Notifier
	Pcap     PcapStarter
	Macros   MacroRunner
	Flows    WorkflowRunner
	Exporter LogExporter
	Clock    Clock
}

// StandardActions builds every action whose dependencies are present.
func StandardActions(d ActionDeps) []Action {
	var out []Action
	if d.Pub != nil {
		out = append(out, EventAction{Pub: d.Pub})
	}
	if d.Broker != nil {
		logging := &LoggingAction{Broker: d.Broker, Clock: d.Clock}
		out = append(out, BookmarkAction{Broker: d.Broker}, logging)
		if d.Pub != nil {
			out = append(out, &IncidentAction{Logging: logging, Bookmark: d.Broker, Exporter: d.Exporter, Pub: d.Pub, Clock: d.Clock})
		}
	}
	if d.Notifier != nil {
		out = append(out, NotifyAction{Kind: "webhook", Notifier: d.Notifier}, NotifyAction{Kind: "ntfy", Notifier: d.Notifier})
	}
	if d.Pcap != nil {
		out = append(out, PcapAction{Starter: d.Pcap, Pub: d.Pub})
	}
	if d.Macros != nil {
		out = append(out, MacroAction{Runner: d.Macros})
	}
	if d.Flows != nil {
		out = append(out, WorkflowAction{Runner: d.Flows})
	}
	return out
}

// --- capture_incident (console pre-trigger, §41) ---------------------------

// IncidentAction captures a console incident window [match-pre, match+post].
// It holds no console data in RAM: the window references the on-disk session
// log. It enables logging for the post window (via Logging), bookmarks the
// match, publishes a "trigger.incident" event and, when the post window has
// elapsed and Exporter is set, exports the range and publishes
// "trigger.incident.exported".
//
// The pre window only contains data if the session was already logging
// (background logging or an interactive client); data.pre_logged says so.
type IncidentAction struct {
	Logging  *LoggingAction
	Bookmark Bookmarker  // optional
	Exporter LogExporter // optional
	Pub      events.Publisher
	Clock    Clock

	mu      sync.Mutex
	pending int
}

const maxPendingExports = 32

func (*IncidentAction) Type() string { return "capture_incident" }
func (*IncidentAction) Validate(p map[string]any) error {
	if _, err := paramDuration(p, "pre", 0, time.Hour); err != nil {
		return err
	}
	if _, err := paramDuration(p, "post", 0, time.Hour); err != nil {
		return err
	}
	switch paramString(p, "format") {
	case "", "text", "raw", "csl":
		return nil
	}
	return fmt.Errorf("format must be text, raw or csl")
}

func (a *IncidentAction) Execute(ctx context.Context, f *Fire, p map[string]any) error {
	if f.Session.SessionID == "" {
		return errors.New("capture_incident requires a console session")
	}
	pre, err := paramDuration(p, "pre", 60*time.Second, time.Hour)
	if err != nil {
		return err
	}
	post, err := paramDuration(p, "post", 5*time.Minute, time.Hour)
	if err != nil {
		return err
	}
	format := paramString(p, "format")
	if format == "" {
		format = "text"
	}
	clk := a.Clock
	if clk == nil {
		clk = RealClock{}
	}
	from, to := f.TS.Add(-pre), f.TS.Add(post)
	preLogged := false
	if a.Logging != nil {
		if s, err := a.Logging.Broker.GetSession(ctx, f.Session.SessionID); err == nil {
			preLogged = s.Logging
		}
		if err := a.Logging.hold(ctx, f.Session.SessionID, to, f.Principal()); err != nil {
			return fmt.Errorf("enable logging: %w", err)
		}
	}
	var bookmarkID string
	if a.Bookmark != nil {
		bm, err := a.Bookmark.AddBookmark(ctx, f.Session.SessionID, "incident: "+f.Trigger.Name+": "+f.Match, f.Principal())
		if err == nil {
			bookmarkID = bm.ID
		}
	}
	data := map[string]any{
		"trigger_id": f.Trigger.ID, "from": from.Format(time.RFC3339Nano), "to": to.Format(time.RFC3339Nano),
		"pre_logged": preLogged, "bookmark_id": bookmarkID, "line": f.Line, "fire_event_id": f.Event.ID,
		"log_ref": map[string]any{"session_id": f.Session.SessionID, "adapter_id": f.Session.AdapterID},
	}
	inc, err := a.Pub.Publish(ctx, contracts.Event{Severity: f.Trigger.Severity, Category: "trigger", Type: "trigger.incident",
		Message: "console incident window captured: " + f.Trigger.Name, SessionID: f.Session.SessionID,
		AdapterID: f.Session.AdapterID, DeviceID: f.Session.DeviceID, Source: contracts.SourceTrigger, Data: data})
	if err != nil {
		return err
	}
	if a.Exporter == nil || p["export"] == false || paramString(p, "export") == "false" {
		return nil
	}
	a.mu.Lock()
	if a.pending >= maxPendingExports {
		a.mu.Unlock()
		return contracts.Errf(contracts.ErrResourceLimit, "too many pending incident exports")
	}
	a.pending++
	a.mu.Unlock()
	req := ExportRequest{SessionID: f.Session.SessionID, AdapterID: f.Session.AdapterID, From: from, To: to, Format: format,
		Name: fmt.Sprintf("incident-%s-%s", f.Trigger.ID, f.TS.Format("20060102T150405Z"))}
	fire := *f
	clk.AfterFunc(to.Sub(clk.Now()), func() {
		defer func() { a.mu.Lock(); a.pending--; a.mu.Unlock() }()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ref, err := a.Exporter.ExportLog(ctx, req)
		ev := contracts.Event{Severity: "info", Category: "trigger", Type: "trigger.incident.exported",
			Message: "incident log exported: " + ref, SessionID: fire.Session.SessionID, AdapterID: fire.Session.AdapterID,
			DeviceID: fire.Session.DeviceID, Source: contracts.SourceTrigger,
			Data: map[string]any{"incident_event_id": inc.ID, "ref": ref, "trigger_id": fire.Trigger.ID}}
		if err != nil {
			ev.Severity, ev.Type, ev.Message = "error", "trigger.incident.export_failed", "incident export failed: "+err.Error()
		}
		_, _ = a.Pub.Publish(ctx, ev)
	})
	return nil
}
