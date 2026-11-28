package wiring

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/logsapi"
	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/riskapi"
	"github.com/perrosenlind/consoleserver/internal/app/secrets"
	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/app/workflowapi"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Event sinks with the per-package method shapes. All publish
// synchronously into the DB event store (one bounded insert); none of them
// sit on the serial data path.
type (
	vaultSink  struct{ eventSink } // secrets.EventSink: Emit(ev)
	riskSink   struct{ eventSink } // risk.EventSink: Emit(e)
	pluginSink struct{ eventSink } // plugin.EventSink: Publish(ctx, ev) error
)

func (p pluginSink) Publish(ctx context.Context, ev contracts.Event) error {
	p.publish(ctx, ev)
	return nil
}

// approvalNotifier forwards decisions on session-held TX to the broker
// (ADR-022). A broker without the endpoint (404) is not an error: the
// broker may observe decisions via the shared approvals table instead.
type approvalNotifier struct {
	b   BrokerClient
	log *slog.Logger
}

func (n approvalNotifier) NotifyDecision(ctx context.Context, a contracts.Approval) error {
	if a.SessionID == "" {
		return nil
	}
	err := n.b.DecideApproval(ctx, a.SessionID, brokerApprovalID(a), string(a.State))
	var ce *contracts.Error
	if err != nil && asErr(err, &ce) && ce.Code == contracts.ErrNotFound {
		n.log.Debug("broker has no approval endpoint; decision stays in the approvals table", "approval", a.ID)
		return nil
	}
	if err != nil && ce != nil && ce.Code == contracts.ErrConflict && a.State != contracts.ApprovalApproved {
		// Already settled at the broker (e.g. withdrawn by the typing user's
		// Cancel before the app's deny arrived): nothing is held any more.
		n.log.Debug("broker approval already decided", "approval", a.ID, "err", err)
		return nil
	}
	return err
}

func asErr(err error, ce **contracts.Error) bool {
	e, ok := err.(*contracts.Error)
	if ok {
		*ce = e
	}
	return ok
}

// riskResolver maps a session/device to the risk scope (vendor from the
// device inventory).
func riskResolver(adapters api.AdapterRepo, devices api.DeviceRepo, b contracts.Broker) riskapi.Resolver {
	return func(ctx context.Context, sessionID, deviceID string) (risk.Target, error) {
		t := risk.Target{Device: deviceID}
		if deviceID == "" && sessionID != "" {
			id, err := sessionDevice(adapters, b)(ctx, sessionID)
			if err != nil {
				return t, nil // unknown device: global rules only
			}
			t.Device = id
		}
		if t.Device != "" {
			if d, err := devices.GetDevice(ctx, t.Device); err == nil {
				t.Vendor = d.Inventory.Vendor.Value
			}
		}
		return t, nil
	}
}

// sessionDevice maps a session to its device id (serial: adapter → device;
// ssh/telnet: the session target when it names a device).
func sessionDevice(adapters api.AdapterRepo, b contracts.Broker) func(ctx context.Context, sessionID string) (string, error) {
	return func(ctx context.Context, sessionID string) (string, error) {
		s, err := b.GetSession(ctx, sessionID)
		if err != nil {
			return "", err
		}
		if s.Kind == contracts.KindSerial {
			a, err := adapters.GetAdapter(ctx, s.Target)
			if err != nil {
				return "", err
			}
			if a.DeviceID == "" {
				return "", contracts.Errf(contracts.ErrNotFound, "adapter has no device")
			}
			return a.DeviceID, nil
		}
		return "", contracts.Errf(contracts.ErrNotFound, "session has no device")
	}
}

// sessionVendor returns the vendor of the device behind a session.
func sessionVendor(adapters api.AdapterRepo, devices api.DeviceRepo, b contracts.Broker) func(ctx context.Context, sessionID string) string {
	sd := sessionDevice(adapters, b)
	return func(ctx context.Context, sessionID string) string {
		id, err := sd(ctx, sessionID)
		if err != nil {
			return ""
		}
		d, err := devices.GetDevice(ctx, id)
		if err != nil {
			return ""
		}
		return d.Inventory.Vendor.Value
	}
}

// mgmtPeers lists the remote addresses of attached interactive clients
// (ADR-027), so the agent protects the interfaces carrying them.
func mgmtPeers(b contracts.Broker) func() []string {
	return func() []string {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ss, err := b.ListSessions(ctx)
		if err != nil {
			return nil
		}
		seen := map[string]bool{}
		var out []string
		for _, s := range ss {
			for _, c := range s.Clients {
				if c.Remote != "" && !seen[c.Remote] && len(out) < 64 {
					seen[c.Remote] = true
					out = append(out, c.Remote)
				}
			}
		}
		return out
	}
}

// triggerMacros implements trigger.MacroRunner.
type triggerMacros struct {
	store  *workflowapi.MacroStore
	runner *macro.Runner
}

// maxTriggerMacro bounds a macro started by a trigger.
const maxTriggerMacro = 10 * time.Minute

func (t triggerMacros) RunMacro(ctx context.Context, macroID, sessionID string, vars map[string]string, p contracts.Principal) (string, error) {
	m, err := t.store.GetMacro(ctx, macroID)
	if err != nil {
		return "", err
	}
	runID := fmt.Sprintf("trg-%d", time.Now().UnixNano())
	go func() {
		rctx, cancel := context.WithTimeout(context.Background(), maxTriggerMacro)
		defer cancel()
		_, _ = t.runner.Run(rctx, sessionID, m, macro.Options{Source: contracts.SourceTrigger, PrincipalName: p.Name, ClientID: runID, Vars: vars})
	}()
	return runID, nil
}

// triggerFlows implements trigger.WorkflowRunner.
type triggerFlows struct {
	engine *workflow.Engine
	defs   *workflowapi.WorkflowStore
}

func (t triggerFlows) RunWorkflow(ctx context.Context, req trigger.WorkflowRunRequest) (string, error) {
	def, err := t.defs.GetDefinition(ctx, req.WorkflowID)
	if err != nil {
		return "", err
	}
	p := req.Principal
	if p.Source == "" {
		p.Source = contracts.SourceTrigger
	}
	run, err := t.engine.Start(ctx, def, req.Inputs, workflow.Trigger{Type: "trigger", Principal: p})
	if err != nil {
		return "", err
	}
	return run.ID, nil
}

// redactionRules returns the enabled redaction rules of the policy
// service for the diagnostics redactor.
func redactionRules(s *riskapi.Service) []contracts.RedactionRule {
	var out []contracts.RedactionRule
	for _, r := range s.RedactionRules() {
		out = append(out, r.RedactionRule)
	}
	return out
}

// vaultPutter implements settingsapi.SecretStore on the vault.
type vaultPutter struct{ v *secrets.Vault }

func (p vaultPutter) PutSecret(ctx context.Context, name, kind string, value []byte) (string, error) {
	md, err := p.v.Put(ctx, secrets.PutRequest{Name: name, Kind: secrets.Kind(kind), Value: value},
		contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb})
	if err != nil {
		return "", err
	}
	return md.ID, nil
}

func dbHealth(d *db.DB) api.HealthFunc {
	return func(ctx context.Context) (contracts.Health, error) {
		if err := d.Ping(ctx); err != nil {
			return contracts.Health{}, contracts.Errf(contracts.ErrUnavailable, "database unreachable")
		}
		return contracts.Health{Component: "database", Status: "ok"}, nil
	}
}

func vaultHealth(v *secrets.Vault) api.HealthFunc {
	return func(context.Context) (contracts.Health, error) {
		if v == nil {
			return contracts.Health{}, contracts.Errf(contracts.ErrUnavailable, "vault not open")
		}
		return contracts.Health{Component: "vault", Status: "ok"}, nil
	}
}

// serviceHealth implements health.ServiceHealthSource: broker and agent
// health, "failing" when unreachable.
type serviceHealth struct {
	b     BrokerClient
	agent *agentclient.Client
	// issues lists listener problems (see Options.ListenerIssues).
	issues func() []string
}

// appHealth is the "app" component: degraded with a
// listener_address_missing check naming the address(es) when a configured
// listener address is not assigned to any interface (the GUI may then be
// unreachable even though the listener is bound).
func (s serviceHealth) appHealth() contracts.Health {
	h := contracts.Health{Component: "app", Status: "ok"}
	if s.issues == nil {
		return h
	}
	var addrs []string
	for _, i := range s.issues() {
		addrs = append(addrs, strings.TrimPrefix(i, "listener_address_missing: "))
	}
	if len(addrs) > 0 {
		h.Status = "degraded"
		h.Checks = map[string]string{"listener_address_missing": strings.Join(addrs, ", ")}
	}
	return h
}

func (s serviceHealth) ServiceHealth(ctx context.Context) []contracts.Health {
	out := []contracts.Health{s.appHealth()}
	probe := func(name string, fn func(context.Context) (contracts.Health, error)) {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		h, err := fn(cctx)
		if err != nil {
			h = contracts.Health{Component: name, Status: "failing", Checks: map[string]string{"error": "unreachable"}}
		}
		if h.Component == "" {
			h.Component = name
		}
		out = append(out, h)
	}
	probe("broker", s.b.Health)
	if s.agent != nil {
		probe("agent", s.agent.Health)
	}
	return out
}

// keyTriggersSeeded marks that the built-in triggers were persisted once.
const keyTriggersSeeded = "triggers.defaults_seeded"

// seedTriggers persists trigger.DefaultTriggers on first boot so they
// survive restarts alongside custom triggers; afterwards the store is
// authoritative (deleting a default sticks).
func seedTriggers(ctx context.Context, d *db.DB, st trigger.Persister) error {
	var done bool
	if err := d.Settings().Get(ctx, keyTriggersSeeded, &done); err == nil && done {
		return nil
	} else if err != nil && !db.IsNotFound(err) {
		return err
	}
	existing, err := st.LoadTriggers(ctx)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, t := range existing {
		have[t.ID] = true
	}
	for _, t := range trigger.DefaultTriggers() {
		if have[t.ID] {
			continue
		}
		if err := st.SaveTrigger(ctx, t); err != nil {
			return err
		}
	}
	return d.Settings().Set(ctx, keyTriggersSeeded, true)
}

// liveFirstLogs serves session log downloads: open sessions come from the
// broker (it includes the not-yet-flushed tail), closed sessions and
// asciicast from the stored segments (logsapi). Bookmark ranges resolve via
// the stored index.
type liveFirstLogs struct {
	b      BrokerClient
	stored *logsapi.Exporter
}

func (l liveFirstLogs) ExportLog(ctx context.Context, id string, from, to time.Time, format string) (io.ReadCloser, string, error) {
	if format != "asciicast" {
		if s, err := l.b.GetSession(ctx, id); err == nil && s.State != contracts.SessionClosed {
			return l.b.ExportLog(ctx, id, from, to, format)
		}
	}
	return l.stored.ExportLog(ctx, id, from, to, format)
}

func (l liveFirstLogs) ResolveRange(ctx context.Context, id string, from, to time.Time, fb, tb string) (time.Time, time.Time, error) {
	return l.stored.ResolveRange(ctx, id, from, to, fb, tb)
}

// secretExists reports whether a vault secret id exists (metadata only).
func secretExists(v *secrets.Vault) func(ctx context.Context, id string) bool {
	return func(ctx context.Context, id string) bool {
		if v == nil {
			return false
		}
		_, err := v.Get(ctx, strings.TrimPrefix(id, "vault:"))
		return err == nil
	}
}

// ReplaceSecret implements netapi.SecretReplacer: create or replace the
// secret named name (AP-profile passphrases use deterministic names).
func (p vaultPutter) ReplaceSecret(ctx context.Context, name, kind string, value []byte) (string, error) {
	sys := contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb}
	all, err := p.v.List(ctx)
	if err != nil {
		return "", err
	}
	for _, md := range all {
		if md.Name == name {
			out, err := p.v.Replace(ctx, md.ID, secrets.PutRequest{Name: name, Kind: secrets.Kind(kind), Value: value}, sys)
			if err != nil {
				return "", err
			}
			return out.ID, nil
		}
	}
	return p.PutSecret(ctx, name, kind, value)
}

// keyFallbackServeUI is the app-side opt-in to serve the UI on the Wi-Fi
// fallback AP (the agent has no such setting).
const keyFallbackServeUI = "network.wifi.fallback_serve_ui"

// fallbackUI implements netapi.FallbackUIStore on the settings table.
type fallbackUI struct{ d *db.DB }

func (f fallbackUI) FallbackServeUI(ctx context.Context) (bool, error) {
	var on bool
	if err := f.d.Settings().Get(ctx, keyFallbackServeUI, &on); err != nil {
		if db.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return on, nil
}

func (f fallbackUI) SetFallbackServeUI(ctx context.Context, on bool) error {
	return f.d.Settings().Set(ctx, keyFallbackServeUI, on)
}

// stackHealth is the post-update health gate: broker reachable and the
// database answering.
func stackHealth(b BrokerClient, d *db.DB) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		if _, err := b.Health(ctx); err != nil {
			return err
		}
		return d.Ping(ctx)
	}
}

// reloadBackoff bounds the start-up policy reload retries.
var reloadBackoff = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}

// reloadWhenReachable calls the broker policy reload once, retrying with
// bounded backoff while the broker is not reachable yet.
func reloadWhenReachable(ctx context.Context, b BrokerClient, log *slog.Logger) {
	for i := 0; ; i++ {
		err := b.ReloadPolicy(ctx)
		if err == nil {
			return
		}
		if i >= len(reloadBackoff) {
			log.Warn("broker policy reload at start failed; it will reload on the next policy change", "err", err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(reloadBackoff[i]):
		}
	}
}
