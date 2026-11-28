package workflow

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/macro/macrotest"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

type events struct {
	mu  sync.Mutex
	evs []contracts.Event
}

func (e *events) Emit(ev contracts.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.evs = append(e.evs, ev)
}

func (e *events) types() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, ev := range e.evs {
		out = append(out, ev.Type)
	}
	return out
}

func (e *events) has(typ string) bool {
	for _, t := range e.types() {
		if t == typ {
			return true
		}
	}
	return false
}

// fakeScripts records calls; behaviour per script id.
type fakeScripts struct {
	mu    sync.Mutex
	calls []ScriptRequest
	order []string
	fn    map[string]func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error)
	count map[string]int
}

func newScripts() *fakeScripts {
	return &fakeScripts{fn: map[string]func(context.Context, ScriptRequest, int) (ScriptResult, error){}, count: map[string]int{}}
}

func (f *fakeScripts) on(id string, fn func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fn[id] = fn
}

func (f *fakeScripts) RunScript(ctx context.Context, req ScriptRequest) (ScriptResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.order = append(f.order, req.ScriptID)
	f.count[req.ScriptID]++
	n := f.count[req.ScriptID]
	fn := f.fn[req.ScriptID]
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, n)
	}
	return ScriptResult{Stdout: "ok " + req.ScriptID, Outputs: map[string]any{"id": req.ScriptID}}, nil
}

func (f *fakeScripts) ran() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.order...)
}

func (f *fakeScripts) n(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count[id]
}

type fakeTools struct {
	res ToolResult
	err error
	got []ToolRequest
	mu  sync.Mutex
}

func (f *fakeTools) RunTool(ctx context.Context, req ToolRequest) (ToolResult, error) {
	f.mu.Lock()
	f.got = append(f.got, req)
	f.mu.Unlock()
	return f.res, f.err
}

type fakeTransfers struct {
	got []TransferRequest
	err error
	mu  sync.Mutex
}

func (f *fakeTransfers) Transfer(ctx context.Context, req TransferRequest) (TransferResult, error) {
	f.mu.Lock()
	f.got = append(f.got, req)
	f.mu.Unlock()
	if f.err != nil {
		return TransferResult{}, f.err
	}
	return TransferResult{Bytes: 42, LocalPath: req.LocalPath, SHA256: "abc"}, nil
}

type fakeConfigs struct {
	captureErr error
	deploy     ConfigDeployResult
	deployErr  error
	preview    ConfigPreview
	previewErr error
	got        []any
	mu         sync.Mutex
}

func (f *fakeConfigs) Capture(ctx context.Context, req ConfigCaptureRequest) (ConfigCaptureResult, error) {
	f.mu.Lock()
	f.got = append(f.got, req)
	f.mu.Unlock()
	return ConfigCaptureResult{Path: "configs/" + req.DeviceID + ".conf", Size: 10}, f.captureErr
}

func (f *fakeConfigs) Deploy(ctx context.Context, req ConfigDeployRequest) (ConfigDeployResult, error) {
	f.mu.Lock()
	f.got = append(f.got, req)
	f.mu.Unlock()
	return f.deploy, f.deployErr
}

func (f *fakeConfigs) PreviewDeploy(ctx context.Context, req ConfigDeployRequest) (ConfigPreview, error) {
	return f.preview, f.previewErr
}

type fakeNotifier struct {
	mu  sync.Mutex
	got []Notification
	err error
}

func (f *fakeNotifier) Notify(ctx context.Context, n Notification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, n)
	return f.err
}

// fakeGate is an ApprovalGate whose decisions are set per id.
type fakeGate struct {
	mu        sync.Mutex
	requests  []ApprovalRequest
	decisions map[string]contracts.ApprovalState
	waitErr   error
	reqErr    error
	changed   chan struct{}
	waiting   map[string]int
}

func newGate() *fakeGate {
	return &fakeGate{decisions: map[string]contracts.ApprovalState{}, changed: make(chan struct{}), waiting: map[string]int{}}
}

func (g *fakeGate) RequestApproval(ctx context.Context, req ApprovalRequest) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reqErr != nil {
		return "", g.reqErr
	}
	g.requests = append(g.requests, req)
	return fmt.Sprintf("ap-%d", len(g.requests)), nil
}

func (g *fakeGate) decide(id string, st contracts.ApprovalState) {
	g.mu.Lock()
	g.decisions[id] = st
	close(g.changed)
	g.changed = make(chan struct{})
	g.mu.Unlock()
}

func (g *fakeGate) WaitApproval(ctx context.Context, id string) (contracts.ApprovalState, error) {
	g.mu.Lock()
	g.waiting[id]++
	g.mu.Unlock()
	for {
		g.mu.Lock()
		if g.waitErr != nil {
			err := g.waitErr
			g.mu.Unlock()
			return "", err
		}
		st, ok := g.decisions[id]
		ch := g.changed
		g.mu.Unlock()
		if ok {
			return st, nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

func (g *fakeGate) waiters(id string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.waiting[id]
}

func (g *fakeGate) nreq() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.requests)
}

type fakeDevices struct {
	mu       sync.Mutex
	devices  map[string]contracts.Device
	groups   map[string][]string
	sessions int
	err      error
}

func newDevices() *fakeDevices {
	return &fakeDevices{
		devices: map[string]contracts.Device{
			"fgt-a": {ID: "fgt-a", Name: "FGT-LAB-A", Inventory: contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "fortinet"}}},
			"fgt-b": {ID: "fgt-b", Name: "FGT-LAB-B", Inventory: contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "fortinet"}}},
			"sw-1":  {ID: "sw-1", Name: "SW-1", Inventory: contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "cisco"}}},
		},
		groups: map[string][]string{"lab": {"fgt-a", "fgt-b"}, "empty": {}},
	}
}

func (f *fakeDevices) LookupDevice(ctx context.Context, id string) (contracts.Device, error) {
	d, ok := f.devices[id]
	if !ok {
		return d, contracts.Errf(contracts.ErrNotFound, "no device "+id)
	}
	return d, nil
}

func (f *fakeDevices) GroupMembers(ctx context.Context, g string) ([]string, error) {
	m, ok := f.groups[g]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "no group "+g)
	}
	return m, nil
}

func (f *fakeDevices) SessionFor(ctx context.Context, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions++
	if f.err != nil {
		return "", f.err
	}
	return "sess-" + id, nil
}

func (f *fakeDevices) sessionCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sessions
}

type fakeSecrets map[string]string

func (f fakeSecrets) ResolveSecret(ctx context.Context, ref string) (string, error) {
	v, ok := f[ref]
	if !ok {
		return "", errors.New("no such secret")
	}
	return v, nil
}

type fakeMacros map[string]*macro.Macro

func (f fakeMacros) GetMacro(ctx context.Context, id string) (*macro.Macro, error) {
	m, ok := f[id]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "no macro "+id)
	}
	return m, nil
}

type fakeDefs map[string]*Definition

func (f fakeDefs) GetDefinition(ctx context.Context, id string) (*Definition, error) {
	d, ok := f[id]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "no workflow "+id)
	}
	return d, nil
}

type fakeRisk struct{}

func (fakeRisk) Evaluate(command, vendor, deviceID string) []RiskMatch {
	switch {
	case command == "execute factoryreset":
		return []RiskMatch{{RuleID: "r-reset", Name: "factory reset", Action: contracts.RiskBlock}}
	case command == "execute reboot":
		return []RiskMatch{{RuleID: "r-reboot", Name: "reboot", Action: contracts.RiskApproval}}
	case command == "diag debug":
		return []RiskMatch{{RuleID: "r-diag", Name: "diag", Action: contracts.RiskAllow}}
	}
	return nil
}

type harness struct {
	t       *testing.T
	e       *Engine
	clk     *clock.Fake
	ev      *events
	scripts *fakeScripts
	broker  *macrotest.Broker
	gate    *fakeGate
	devices *fakeDevices
	store   RunStore
	cfg     Config
}

func newHarness(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	h := &harness{t: t, clk: clock.NewFake(t0), ev: &events{}, scripts: newScripts(), broker: macrotest.New(), gate: newGate(), devices: newDevices()}
	cfg := Config{
		Broker: h.broker, Events: h.ev, Scripts: h.scripts, Clock: h.clk, Approvals: h.gate, Devices: h.devices,
		Secrets: fakeSecrets{"vault:admin": "S3cr3t-Pa55"}, Risk: fakeRisk{},
	}
	if mod != nil {
		mod(&cfg)
	}
	h.cfg = cfg
	h.e = New(cfg)
	h.store = h.e.cfg.Store
	t.Cleanup(h.e.Close)
	return h
}

func (h *harness) start(def *Definition, inputs map[string]any) *Run {
	h.t.Helper()
	r, err := h.e.Start(context.Background(), def, inputs, Trigger{})
	if err != nil {
		h.t.Fatalf("start: %v", err)
	}
	return r
}

func (h *harness) wait(id string) *Run {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := h.e.Wait(ctx, id)
	if err != nil {
		h.t.Fatalf("wait: %v", err)
	}
	return r
}

func (h *harness) run(def *Definition, inputs map[string]any) *Run {
	h.t.Helper()
	return h.wait(h.start(def, inputs).ID)
}

// waitFor polls the store until cond holds.
func (h *harness) waitFor(id string, cond func(*Run) bool) *Run {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r, err := h.store.GetRun(context.Background(), id)
		if err == nil && cond(r) {
			return r
		}
		time.Sleep(time.Millisecond)
	}
	h.t.Fatalf("condition not reached for run %s", id)
	return nil
}

func step(id, typ string, params map[string]any, deps ...string) Step {
	return Step{ID: id, Type: typ, Params: params, DependsOn: deps}
}

func script(id string, deps ...string) Step {
	return step(id, "script", map[string]any{"script_id": id}, deps...)
}

func def(steps ...Step) *Definition {
	return &Definition{ID: "wf", Name: "test", Steps: steps}
}

func status(r *Run, id string) StepStatus { return r.Steps[id].Status }

func indexOf(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}
