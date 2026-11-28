package configmgmt

import (
	"context"
	"log/slog"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Deps are the collaborators of the service. Broker, Configs and Changes are
// required; the rest have fallbacks or disable the related feature.
type Deps struct {
	Broker     contracts.Broker
	Procedures ProcedureProvider // nil = Builtins(); otherwise chained before Builtins()
	Configs    ConfigStore
	Changes    ChangeStore
	Differ     Differ          // nil = LineDiffer
	Risk       RiskEvaluator   // nil = BuiltinRisk
	Approvals  Approvals       // nil = approval-required commands cannot be deployed
	Redactor   Redactor        // nil = BuiltinRedactor
	Tools      ToolRunner      // nil = ping checks fail as unavailable
	Dialer     Dialer          // nil = net.Dialer
	Sessions   DeviceSessions  // nil = rollback uses the deploy session
	Devices    DeviceDirectory // nil = vendor must be given in requests
	Events     EventSink       // nil = no system events
	Logger     *slog.Logger
}

// Config holds tunables.
type Config struct {
	MaxCaptureBytes   int64    // default 16 MiB
	MaxCandidateBytes int64    // default 4 MiB
	Timeouts          Timeouts // capture/prompt timeouts
	MaxConcurrentJobs int      // default 2
	MaxJobs           int      // retained job records; default 256
	// PreviewCommandLimit bounds the commands listed in a preview.
	PreviewCommandLimit int // default 2000
	// DefaultSerialBaud is used for duration estimates.
	DefaultSerialBaud int // default 9600
	// RollbackTimeout bounds cleanup + rollback after a failure; it runs even
	// when the job is cancelled (shutdown). Default 10 min.
	RollbackTimeout time.Duration
}

func (c Config) withDefaults() Config {
	if c.MaxCaptureBytes <= 0 {
		c.MaxCaptureBytes = DefaultMaxCapture
	}
	if c.MaxCandidateBytes <= 0 {
		c.MaxCandidateBytes = 4 << 20
	}
	c.Timeouts = c.Timeouts.withDefaults()
	if c.MaxConcurrentJobs <= 0 {
		c.MaxConcurrentJobs = 2
	}
	if c.MaxJobs <= 0 {
		c.MaxJobs = 256
	}
	if c.PreviewCommandLimit <= 0 {
		c.PreviewCommandLimit = 2000
	}
	if c.DefaultSerialBaud <= 0 {
		c.DefaultSerialBaud = 9600
	}
	if c.RollbackTimeout <= 0 {
		c.RollbackTimeout = 10 * time.Minute
	}
	return c
}

// Service implements configuration capture, preview, deploy, verification
// and rollback.
type Service struct {
	d    Deps
	cfg  Config
	log  *slog.Logger
	now  func() time.Time
	jobs *jobManager
}

// New builds the service.
func New(d Deps, cfg Config) (*Service, error) {
	if d.Broker == nil || d.Configs == nil || d.Changes == nil {
		return nil, contracts.Errf(contracts.ErrInvalid, "configmgmt: Broker, Configs and Changes are required")
	}
	if d.Procedures == nil {
		d.Procedures = Builtins()
	} else {
		d.Procedures = ChainProviders(d.Procedures, Builtins())
	}
	if d.Differ == nil {
		d.Differ = LineDiffer{}
	}
	if d.Risk == nil {
		d.Risk = BuiltinRisk()
	}
	if d.Redactor == nil {
		d.Redactor = BuiltinRedactor()
	}
	if d.Dialer == nil {
		d.Dialer = netDialer{}
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	cfg = cfg.withDefaults()
	s := &Service{d: d, cfg: cfg, log: d.Logger.With("component", "configmgmt"), now: contracts.Now}
	s.jobs = newJobManager(cfg.MaxConcurrentJobs, cfg.MaxJobs, s.now)
	return s, nil
}

// Close cancels running jobs and waits for them.
func (s *Service) Close() { s.jobs.close() }

// target is a resolved device + session + procedure.
type target struct {
	deviceID string
	vendor   string
	platform string
	session  contracts.Session
	proc     *compiled
}

func (s *Service) resolve(ctx context.Context, deviceID, sessionID, vendor, platform string) (*target, error) {
	if !ValidDeviceID(deviceID) {
		return nil, contracts.Errf(contracts.ErrInvalid, "device_id is required and must match [A-Za-z0-9._-]")
	}
	if vendor == "" && s.d.Devices != nil {
		dev, err := s.d.Devices.GetDevice(ctx, deviceID)
		if err != nil {
			return nil, wrapErr(contracts.ErrNotFound, "lookup device", err)
		}
		vendor = dev.Inventory.Vendor.Value
		if platform == "" {
			platform = dev.Inventory.Platform.Value
		}
	}
	if vendor == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "vendor is unknown for device; pass vendor")
	}
	pr, err := s.d.Procedures.Procedure(ctx, vendor, platform)
	if err != nil {
		return nil, err
	}
	cp, err := compileProcedure(pr)
	if err != nil {
		return nil, err
	}
	t := &target{deviceID: deviceID, vendor: pr.Vendor, platform: pr.Platform, proc: cp}
	if platform != "" {
		t.platform = platform
	}
	if sessionID == "" && s.d.Sessions != nil {
		ss, err := s.d.Sessions.SessionsForDevice(ctx, deviceID)
		if err == nil {
			for _, x := range ss {
				if x.State == contracts.SessionActive {
					sessionID = x.ID
					break
				}
			}
		}
	}
	if sessionID == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "session_id is required (no active session for device)")
	}
	sess, err := s.d.Broker.GetSession(ctx, sessionID)
	if err != nil {
		return nil, wrapErr(contracts.ErrNotFound, "session "+sessionID, err)
	}
	if sess.Kind == contracts.KindShell {
		return nil, contracts.Errf(contracts.ErrInvalid, "config management needs a serial, SSH or Telnet session")
	}
	t.session = sess
	return t, nil
}

// exclusiveTX switches the session to exclusive TX for owner and returns a
// restore func that puts back the previous mode, even after cancellation.
func (s *Service) exclusiveTX(ctx context.Context, sessionID string, p contracts.Principal) (func() error, error) {
	prev, err := s.d.Broker.GetSession(ctx, sessionID)
	if err != nil {
		return nil, wrapErr(contracts.ErrUnavailable, "get session", err)
	}
	if err := s.d.Broker.SetTXMode(ctx, sessionID, contracts.TXExclusive, p.ClientID, p); err != nil {
		return nil, wrapErr(contracts.ErrTXDenied, "set exclusive TX mode", err)
	}
	restore := func() error {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		mode := prev.TXMode
		if mode == "" {
			mode = contracts.TXShared
		}
		return s.d.Broker.SetTXMode(rctx, sessionID, mode, prev.TXOwner, p)
	}
	return restore, nil
}

func (s *Service) emit(ctx context.Context, sev, typ, msg, deviceID, sessionID string, data map[string]any) {
	if s.d.Events == nil {
		return
	}
	s.d.Events.Emit(ctx, contracts.Event{
		ID: newID("evt_"), TS: s.now(), Severity: sev, Category: "audit", Type: typ, Message: msg,
		DeviceID: deviceID, SessionID: sessionID, Source: contracts.SourceSystem, Data: data,
	})
}
