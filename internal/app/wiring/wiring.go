// Package wiring assembles csd-app: it opens the DB-backed stores, builds
// every logical service (events/triggers, notify, scripts, files, diff,
// transfers, storage, config management, plugins, secrets, backup,
// diagnostics, risk/approvals, vendors, workflows/macros/schedules, network
// proxy), wires their dependencies, mounts their REST routes on the shared
// /api/v1 mux (one Principal/authz/limit/idempotency chain) and registers
// their MCP tool providers.
//
// Bounded-concurrency defaults target the Raspberry Pi 3 (docs/15):
// 4 workflows, 2 scripts, 4 plugin calls, 2 transfers, 2 config jobs,
// 2 trigger action workers, 4 macro runs.
package wiring

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/adminapi"
	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/auth"
	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/configmgmt"
	"github.com/perrosenlind/consoleserver/internal/app/dbstore"
	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/app/diff"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/app/health"
	"github.com/perrosenlind/consoleserver/internal/app/inventory"
	"github.com/perrosenlind/consoleserver/internal/app/logsapi"
	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/mcptools"
	"github.com/perrosenlind/consoleserver/internal/app/netapi"
	"github.com/perrosenlind/consoleserver/internal/app/notify"
	"github.com/perrosenlind/consoleserver/internal/app/opsapi"
	"github.com/perrosenlind/consoleserver/internal/app/plugin"
	"github.com/perrosenlind/consoleserver/internal/app/restx"

	"github.com/perrosenlind/consoleserver/internal/app/riskapi"
	"github.com/perrosenlind/consoleserver/internal/app/schedule"
	"github.com/perrosenlind/consoleserver/internal/app/script"
	"github.com/perrosenlind/consoleserver/internal/app/secrets"
	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/app/settingsapi"
	"github.com/perrosenlind/consoleserver/internal/app/storage"
	"github.com/perrosenlind/consoleserver/internal/app/timeline"
	"github.com/perrosenlind/consoleserver/internal/app/transfer"
	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/app/update"
	"github.com/perrosenlind/consoleserver/internal/app/updatewire"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/app/vendorapi"
	"github.com/perrosenlind/consoleserver/internal/app/webui"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/app/workflowapi"
	"github.com/perrosenlind/consoleserver/internal/app/ws"
	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// BrokerClient is what the app needs from the broker (implemented by
// *brokerclient.Client over mTLS).
type BrokerClient interface {
	contracts.Broker
	api.LogExporter
	Health(ctx context.Context) (contracts.Health, error)
	// ReloadPolicy asks the broker to reload DB-synced policy
	// (POST /broker/v1/policy/reload).
	ReloadPolicy(ctx context.Context) error
	// DecideApproval delivers an approval decision for held TX.
	DecideApproval(ctx context.Context, sessionID, approvalID, decision string) error
}

// Options configure Build.
type Options struct {
	Config  *config.Config // required
	DB      *db.DB         // required (migrated)
	Broker  BrokerClient   // required
	Agent   *agentclient.Client
	Logger  *slog.Logger
	Version string
	// WebUI serves the SPA (default webui.New()).
	WebUI http.Handler
	// Authz is the handler-level authorization hook (default: the ADR-028
	// role rules, auth.Authorizer).
	Authz authz.Authorizer
	// VaultPassphrase unlocks a passphrase-protected vault (ADR-010);
	// nil for the default key-file mode.
	VaultPassphrase []byte
	// MCPNetworkServices / MCPNetworkConfig enable the off-by-default MCP
	// tool groups (ADR-024).
	MCPNetworkServices bool
	MCPNetworkConfig   bool
	// ScriptUser runs scripts as this unprivileged user (needs root).
	ScriptUser string
	// AgentURL + AgentHTTP (mTLS client, app identity) let the update
	// service call the agent's update API; empty disables core/OS updates.
	AgentURL  string
	AgentHTTP *http.Client
	// ListenerIssues (optional) reports listener problems such as a
	// configured address no longer on any interface; any entry degrades the
	// "app" health component with a listener_address_missing check.
	ListenerIssues func() []string
}

// App is the assembled application.
type App struct {
	Handler http.Handler
	API     *api.API
	MCP     *mcp.Server
	// Services exposes the built services (tests, csdctl-in-process).
	Services *Services

	log       *slog.Logger
	listeners *liveListeners
	runners   []func(ctx context.Context)
	closers   []func(ctx context.Context) error
	wg        sync.WaitGroup
	startMu   sync.Mutex
	started   bool
	closeErr  error
	closed    bool
}

// Services are the built feature services.
type Services struct {
	Auth      *auth.Service
	Stores    *dbstore.Stores
	Events    events.EventStore
	Files     *files.Manager
	Notify    *notify.Service
	Triggers  *trigger.Engine
	Scripts   *script.Runner
	Transfers *transfer.JobManager
	Servers   *transfer.ServiceManager
	Storage   *storage.Manager
	Config    *configmgmt.Service
	Plugins   *plugin.Manager
	Vault     *secrets.Vault
	Backup    *backup.Service
	Diag      *diag.Builder
	Risk      *riskapi.Service
	Vendors   *vendor.Store
	Vendor    *vendorapi.Service
	Workflows *workflow.Engine
	Scheduler *schedule.Scheduler
	Flows     *workflowapi.Handler
	FlowStore *workflowapi.Stores
	Network   *netapi.Handler
	Settings  *settingsapi.Handler
	Timeline  *timeline.Timeline
	Inventory *inventory.Service
	Logs      *logsapi.Service
	Updates   *update.Service
	Health    *health.Monitor
}

// Pi 3 defaults.
const (
	defWorkflows   = 4
	defScripts     = 2
	defPluginCalls = 4
	defTransfers   = 2
	defConfigJobs  = 2
)

func (a *App) onClose(fn func(ctx context.Context) error) { a.closers = append(a.closers, fn) }
func (a *App) onRun(fn func(ctx context.Context))         { a.runners = append(a.runners, fn) }

// Build assembles the app. On error everything built so far is closed.
func Build(ctx context.Context, o Options) (_ *App, err error) {
	if o.Config == nil || o.DB == nil || o.Broker == nil {
		return nil, errors.New("wiring: Config, DB and Broker are required")
	}
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	if o.Version == "" {
		o.Version = "dev"
	}
	if o.WebUI == nil {
		o.WebUI = webui.New()
	}
	c := o.Config
	a := &App{log: log, Services: &Services{}}
	defer func() {
		if err != nil {
			_ = a.Close(context.Background())
		}
	}()
	s := a.Services
	state := c.StateDir
	sub := func(parts ...string) string { return filepath.Join(append([]string{state}, parts...)...) }

	// ---- persistence ------------------------------------------------------
	if s.Stores, err = dbstore.Open(ctx, o.DB, dbstore.Options{}); err != nil {
		return nil, fmt.Errorf("stores: %w", err)
	}
	s.Events = s.Stores.Events
	a.onRun(func(ctx context.Context) { s.Stores.Events.RunRetention(ctx, time.Hour) })
	// The broker writes its events (risk, audit, lock) directly into the
	// shared table; move them into the app's event sequence so queries, SSE
	// and the Policy timeline see them.
	a.onRun(func(ctx context.Context) { s.Stores.Events.RunImport(ctx, time.Second) })
	sink := eventSink{pub: s.Events, log: log}

	// ---- authentication (ADR-028) -----------------------------------------
	if s.Auth, err = auth.New(auth.Options{DB: o.DB, Events: s.Events, Logger: log,
		IdleTimeout: c.App.Auth.SessionIdleTimeout.D(), MaxLifetime: c.App.Auth.SessionMaxLifetime.D(),
		Disabled: c.App.Auth.Disabled, WebPorts: webPorts(c)}); err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	a.onRun(s.Auth.Run)
	if o.Authz == nil {
		o.Authz = auth.Authorizer{Disabled: c.App.Auth.Disabled}
	}

	// ---- backup + restore-on-start ----------------------------------------
	// Built first: an archive staged by csd-recovery (<state>/app/restore/pending.zip) is imported
	// before any service below loads its configuration from the database.
	reg, err := newBackupRegistry(o.DB, func(ctx context.Context) {
		if s.Risk == nil {
			// Restore at start: the risk engine is built below from the restored tables and the
			// broker reloads its policy once reachable (reloadWhenReachable in Start).
			return
		}
		if err := s.Risk.Rebuild(ctx); err != nil {
			log.Warn("policy rebuild after restore", "err", err)
		}
		if err := o.Broker.ReloadPolicy(ctx); err != nil {
			log.Warn("broker policy reload after restore", "err", err)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("backup registry: %w", err)
	}
	if s.Backup, err = backup.New(backup.Config{Registry: reg, Transactor: bestEffortTx{}, ProductVersion: o.Version}); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	restoreDir := sub("app", "restore")
	if res := restorePending(ctx, s.Backup, restoreDir, sink, log); res != nil && res.PolicyRestored {
		// Explicit reload for the restored policy (in addition to the start-up reload below).
		a.onRun(func(ctx context.Context) { reloadWhenReachable(ctx, o.Broker, log) })
	}

	// ---- files, diff ------------------------------------------------------
	if s.Files, err = files.New(files.Config{Root: c.FilesDir(), Trash: true}); err != nil {
		return nil, fmt.Errorf("files: %w", err)
	}
	a.onClose(func(context.Context) error { return s.Files.Close() })

	// ---- secrets vault (ADR-010) -----------------------------------------
	vault, verr := secrets.Open(c.VaultDir(), secrets.Options{Passphrase: o.VaultPassphrase, Events: vaultSink{sink}})
	if verr != nil {
		log.Error("secrets vault unavailable; secret-dependent features disabled", "err", verr)
	} else {
		s.Vault = vault
		a.onClose(func(context.Context) error { return vault.Close() })
	}
	consumer := func(name string) *secrets.Consumer {
		if s.Vault == nil {
			return nil
		}
		cons, err := secrets.NewConsumer(s.Vault, name)
		if err != nil {
			log.Warn("vault consumer", "component", name, "err", err)
			return nil
		}
		return cons
	}
	var mgr secrets.Manager
	if s.Vault != nil {
		mgr = s.Vault
	}

	// ---- notify -----------------------------------------------------------
	ncfg := notify.Config{Pub: s.Events, Sub: s.Events, Store: s.Stores.Notify, Logger: log}
	if cons := consumer("notify"); cons != nil {
		ncfg.Secrets = adminapi.NewNotifySecrets(cons, mgr)
	}
	if s.Notify, err = notify.New(ctx, ncfg); err != nil {
		return nil, fmt.Errorf("notify: %w", err)
	}
	a.onRun(func(ctx context.Context) { _ = s.Notify.Run(ctx) })

	// ---- scripts (bounded: 2 concurrent) ----------------------------------
	s.Scripts = script.NewRunner(script.Config{Store: s.Stores.Scripts, WorkRoot: sub("run", "scripts"),
		User: o.ScriptUser, Concurrency: defScripts, Logger: log})
	a.onClose(func(context.Context) error { s.Scripts.Shutdown(); return nil })

	// ---- transfers --------------------------------------------------------
	var creds transfer.CredentialProvider
	if cons := consumer("transfer"); cons != nil {
		creds = adminapi.NewTransferCredentials(cons, mgr)
	}
	tclient := &transfer.Client{Creds: creds, Store: transfer.FilesStore{M: s.Files}, Log: log}
	s.Transfers = transfer.NewJobManager(tclient, transfer.JobManagerConfig{MaxConcurrent: defTransfers})
	a.onClose(func(context.Context) error { s.Transfers.Close(); return nil })
	if s.Servers, err = transfer.NewServiceManager(transfer.ManagerConfig{FilesRoot: c.FilesDir(), StateDir: sub("transfer"),
		Creds: creds, Store: s.Stores.Transfer, Log: log}); err != nil {
		return nil, fmt.Errorf("transfer services: %w", err)
	}
	a.onClose(func(ctx context.Context) error { s.Servers.Close(ctx); return nil })

	// ---- storage + retention ---------------------------------------------
	scfg := storage.Config{Events: storage.EventSinkFunc(func(e contracts.Event) { sink.Emit(e) }),
		Persist: s.Stores.Storage, Authz: o.Authz}
	if err := s.Stores.Storage.LoadInto(ctx, &scfg); err != nil {
		log.Warn("storage config", "err", err)
	}
	if s.Storage, err = storage.NewManager(scfg); err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}

	// ---- vendor profiles --------------------------------------------------
	if s.Vendors, err = vendor.NewStore(vendor.Options{Dir: sub("vendor-profiles"), Logger: log}); err != nil {
		return nil, fmt.Errorf("vendor profiles: %w", err)
	}

	// ---- risk / approvals (policy owned by the app, ADR-022) --------------
	if s.Risk, err = riskapi.New(ctx, riskapi.Deps{
		DB: o.DB, Store: riskapi.StoreConfig{Events: riskSink{sink}, Logger: log},
		VendorRules: vendorapi.RiskRuleSource(s.Vendors), VendorRedaction: vendorapi.RedactionSource(s.Vendors),
		Reloader: o.Broker, Notifier: approvalNotifier{b: o.Broker, log: log},
		Resolve: riskResolver(s.Stores.Adapters, s.Stores.Devices, o.Broker), Authz: o.Authz, Logger: log,
	}); err != nil {
		return nil, fmt.Errorf("risk: %w", err)
	}
	a.onRun(func(ctx context.Context) { s.Risk.Run(ctx) })
	// The app materializes vendor/plugin rules into the policy tables at
	// start; tell the broker once it is reachable.
	a.onRun(func(ctx context.Context) { reloadWhenReachable(ctx, o.Broker, log) })
	a.onClose(func(context.Context) error { s.Risk.Close(); return nil })
	approvals := s.Risk.Approvals()
	if ba, ok := o.Broker.(BrokerApprovals); ok {
		a.onRun(func(ctx context.Context) { mirrorBrokerApprovals(ctx, ba, approvals, 2*time.Second, log) })
	}

	// ---- devices ----------------------------------------------------------
	devs := deviceResolver{devices: s.Stores.Devices, broker: o.Broker, adapter: s.Stores.Adapters}

	// ---- configuration management ----------------------------------------
	cfgStore, err := configmgmt.NewFSConfigStore(c.FilesDir())
	if err != nil {
		return nil, fmt.Errorf("config store: %w", err)
	}
	changes, err := configmgmt.NewFileChangeStore(sub("configmgmt", "changes"))
	if err != nil {
		return nil, fmt.Errorf("config changes: %w", err)
	}
	var tools *netapi.ToolRunner
	if o.Agent != nil {
		tools = netapi.NewToolRunner(o.Agent)
	}
	cdeps := configmgmt.Deps{Broker: o.Broker, Procedures: vendorapi.NewProcedureProvider(s.Vendors),
		Configs: cfgStore, Changes: changes, Risk: riskapi.NewConfigRisk(s.Risk), Approvals: riskapi.NewConfigApprovals(s.Risk),
		Redactor: riskapi.NewConfigRedactor(s.Risk), Sessions: devs, Devices: devs, Events: ctxSink{sink}, Logger: log}
	if tools != nil {
		cdeps.Tools = tools
	}
	if s.Config, err = configmgmt.New(cdeps, configmgmt.Config{MaxConcurrentJobs: defConfigJobs}); err != nil {
		return nil, fmt.Errorf("configmgmt: %w", err)
	}
	a.onClose(func(context.Context) error { s.Config.Close(); return nil })

	// ---- plugins ----------------------------------------------------------
	trust, terr := plugin.LoadTrustStore(sub("plugins", "trust"))
	if terr != nil {
		log.Warn("plugin trust store", "err", terr)
		trust = plugin.NewTrustStore()
	}
	psvc := plugin.HostServices{Serial: plugin.BrokerSerial{Broker: o.Broker}, Events: pluginSink{sink},
		FileRoot: c.FilesDir(), Logger: log}
	if cons := consumer("plugin"); cons != nil {
		psvc.Secrets = adminapi.NewPluginSecrets(cons, mgr)
	}
	if s.Plugins, err = plugin.NewManager(plugin.Config{Dir: sub("plugins"), Trust: trust,
		Engine: plugin.EngineConfig{MaxConcurrentCalls: defPluginCalls}, Services: psvc}); err != nil {
		return nil, fmt.Errorf("plugins: %w", err)
	}
	a.onClose(s.Plugins.Close)

	// ---- workflows, macros, schedules ------------------------------------
	if s.FlowStore, err = workflowapi.NewStores(o.DB, workflowapi.StoreOptions{Logger: log}); err != nil {
		return nil, fmt.Errorf("workflow stores: %w", err)
	}
	wcfg := workflow.Config{Broker: o.Broker, Store: s.FlowStore.Runs, Events: sink, Devices: devs,
		Macros: s.FlowStore.Macros, Scripts: scriptRunner{s.Scripts}, Transfers: transferRunner{s.Transfers},
		Configs: configManager{svc: s.Config, read: s.Files.ReadText}, Notifier: workflowNotifier{s.Notify},
		Approvals: brokerAwareGate{inner: riskapi.NewWorkflowApprovals(s.Risk), st: approvals}, Definitions: s.FlowStore.Workflows,
		Risk: riskapi.NewWorkflowRisk(s.Risk), Logger: log, MaxConcurrentRuns: defWorkflows}
	if cons := consumer("workflow"); cons != nil {
		wcfg.Secrets = adminapi.NewWorkflowSecrets(cons, mgr)
	}
	if tools != nil {
		wcfg.Tools = tools
	}
	s.Workflows = workflow.New(wcfg)
	// Shutdown order: engine first, then flush coalesced run writes.
	a.onClose(func(ctx context.Context) error { return s.FlowStore.Close(ctx) })
	a.onClose(func(context.Context) error { s.Workflows.Close(); return nil })
	s.Scheduler = schedule.New(schedule.Config{Store: s.FlowStore.Schedules,
		Trigger: workflowapi.NewScheduleTrigger(s.Workflows, s.FlowStore.Workflows), Logger: log})
	macroRunner := &macro.Runner{Broker: o.Broker, Approvals: approvalWaiter{approvals}, Logger: log}
	if s.Flows, err = workflowapi.New(workflowapi.Deps{Engine: s.Workflows, Workflows: s.FlowStore.Workflows,
		Macros: s.FlowStore.Macros, MacroRunner: macroRunner, Scheduler: s.Scheduler, Runs: s.FlowStore.Runs, Authz: o.Authz, Logger: log,
		Risk: riskapi.NewWorkflowRisk(s.Risk), SessionVendor: sessionVendor(s.Stores.Adapters, s.Stores.Devices, o.Broker),
		DeviceSession: devs.SessionFor, GroupMembers: devs.GroupMembers, SecretExists: secretExists(s.Vault)}); err != nil {
		return nil, fmt.Errorf("workflow api: %w", err)
	}
	a.onClose(func(context.Context) error { s.Flows.Close(); return nil })
	a.onRun(func(ctx context.Context) {
		if n, err := s.Workflows.Resume(ctx); err != nil {
			log.Warn("workflow resume", "err", err)
		} else if n > 0 {
			log.Info("resumed interrupted workflow runs", "count", n)
		}
	})
	a.onRun(func(ctx context.Context) {
		if err := s.Scheduler.Load(ctx); err != nil {
			log.Warn("schedules load", "err", err)
		}
		_ = s.Scheduler.Run(ctx)
	})

	// ---- triggers (attached to broker streams) ---------------------------
	adeps := trigger.ActionDeps{Pub: s.Events, Broker: o.Broker, Notifier: s.Notify,
		Macros: triggerMacros{store: s.FlowStore.Macros, runner: macroRunner},
		Flows:  triggerFlows{engine: s.Workflows, defs: s.FlowStore.Workflows}}
	if o.Agent != nil {
		adeps.Pcap = netapi.NewPcapStarter(o.Agent, log)
	}
	if err := seedTriggers(ctx, o.DB, s.Stores.Triggers); err != nil {
		log.Warn("seeding default triggers", "err", err)
	}
	if s.Triggers, err = trigger.New(ctx, trigger.Config{Broker: o.Broker, NoDefaults: true,
		Resolver: sessionResolver{adapters: s.Stores.Adapters, devices: s.Stores.Devices},
		Actions:  trigger.StandardActions(adeps), Store: s.Stores.Triggers, Logger: log, ActionWorkers: 2}); err != nil {
		return nil, fmt.Errorf("triggers: %w", err)
	}
	a.onRun(func(ctx context.Context) { _ = s.Triggers.Run(ctx) })

	// ---- vendor service ---------------------------------------------------
	if s.Vendor, err = vendorapi.New(vendorapi.Deps{Vendors: s.Vendors, Devices: deviceStore{s.Stores.Devices},
		Output: recentOutput{o.Broker}, Broker: o.Broker, DeviceSession: devs.SessionFor,
		SessionDevice: sessionDevice(s.Stores.Adapters, o.Broker), Authz: o.Authz, ProfileAliases: true, Logger: log}); err != nil {
		return nil, fmt.Errorf("vendor api: %w", err)
	}

	// ---- inventory fingerprinting runtime ---------------------------------
	if s.Inventory, err = inventory.New(inventory.Options{Registry: s.Vendors.Registry, Devices: o.DB.Devices(),
		Sessions: o.Broker, Resolver: inventory.Resolver{Adapters: o.DB.Adapters()}, Events: s.Events,
		Settings: o.DB.Settings(), Catalog: invCatalog{o.DB.Devices()}, Adapters: invAdapters{o.DB.Adapters()}, Logger: log}); err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	a.onRun(func(ctx context.Context) { _ = s.Inventory.Run(ctx) })
	a.onClose(func(context.Context) error { s.Inventory.Close(); return nil })

	// ---- health monitor -------------------------------------------------
	hopts := health.Options{Services: serviceHealth{b: o.Broker, agent: o.Agent, issues: o.ListenerIssues}, Events: s.Events, Notifier: s.Notify,
		Store: o.DB.Settings(), Logger: log}
	if o.Agent != nil {
		hopts.USB = o.Agent
		hopts.AgentEvents = o.Agent
		hopts.Agent = health.AgentHealthFunc(o.Agent.HealthSystem)
	}
	if s.Health, err = health.New(hopts); err != nil {
		return nil, fmt.Errorf("health: %w", err)
	}
	a.onRun(func(ctx context.Context) {
		if err := s.Health.Load(ctx); err != nil {
			log.Warn("health thresholds", "err", err)
		}
		_ = s.Health.Run(ctx)
	})

	// ---- network proxy + console→pcap -----------------------------------
	ndeps := netapi.Deps{Agent: o.Agent, Files: s.Files, Logs: o.Broker, Authz: o.Authz, Logger: log,
		MgmtPeers: mgmtPeers(o.Broker), FallbackUI: fallbackUI{o.DB}}
	if s.Vault != nil {
		ndeps.Secrets = vaultPutter{s.Vault}
		if cons := consumer("network"); cons != nil {
			ndeps.SecretResolver = adminapi.NewResolver(cons, mgr)
		}
	}
	if s.Network, err = netapi.New(ndeps); err != nil {
		return nil, fmt.Errorf("network api: %w", err)
	}

	// ---- diagnostics ------------------------------------------------------
	red, err := diag.NewRuleRedactor(redactionRules(s.Risk))
	if err != nil {
		return nil, fmt.Errorf("diag redactor: %w", err)
	}
	if s.Diag, err = diag.New(diag.Config{Redactor: red, ProductVersion: o.Version, Providers: diag.Providers{
		Console: consoleLogs{o.Broker}, Events: diagEvents{s.Events}, Bookmarks: bookmarkSource{s.Stores.Bookmarks},
		PCAP: filesPcaps{s.Files},
	}}); err != nil {
		return nil, fmt.Errorf("diag: %w", err)
	}
	admin, err := adminapi.New(adminapi.Deps{Secrets: mgr, Backup: s.Backup, BackupRegistry: reg,
		BackupDir: sub("app", "backups"), Diag: s.Diag, BundleDir: filepath.Join(c.FilesDir(), "bundles"), Authz: o.Authz, Logger: log})
	if err != nil {
		return nil, fmt.Errorf("admin api: %w", err)
	}

	odeps := opsapi.Deps{Backup: s.Backup, BackupRegistry: reg, RestoreDir: restoreDir, TempDir: sub("run", "tmp"), Diag: s.Diag,
		BundleDir: filepath.Join(c.FilesDir(), "bundles"), Pcaps: filesPcaps{s.Files}, Authz: o.Authz, Logger: log}
	if o.Agent != nil {
		odeps.System = o.Agent
	}
	if err := os.MkdirAll(odeps.TempDir, 0o700); err != nil {
		return nil, err
	}
	ops, err := opsapi.New(odeps)
	if err != nil {
		return nil, fmt.Errorf("ops api: %w", err)
	}

	// ---- settings ---------------------------------------------------------
	a.listeners = &liveListeners{added: map[string]bool{}, base: map[string]bool{}, log: log}
	sdeps := settingsapi.Deps{DB: o.DB, Authz: o.Authz, Adapters: s.Stores.Adapters, TLSDir: sub("app", "tls"),
		DefaultTimezone: c.Timezone, Logger: log, Listeners: a.listeners}
	if s.Vault != nil {
		sdeps.Secrets = vaultPutter{s.Vault}
	}
	if ls, lerr := MapListeners(c.App.Listeners); lerr == nil {
		for _, l := range ls {
			sdeps.InitialListeners = append(sdeps.InitialListeners, settingsapi.Listener{Service: l.Service,
				Address: l.Address, TLS: string(l.TLS), AllowAny: l.AllowAny})
		}
	}
	if s.Settings, err = settingsapi.New(sdeps); err != nil {
		return nil, fmt.Errorf("settings api: %w", err)
	}
	a.onClose(func(context.Context) error { s.Settings.Close(); return nil })

	// ---- log search, replay, baud detection -------------------------------
	if s.Logs, err = logsapi.New(logsapi.Deps{Broker: o.Broker, LogsDir: c.LogsDir(), Bookmarks: s.Stores.Bookmarks,
		Adapters: s.Stores.Adapters, Authz: o.Authz, Logger: log}); err != nil {
		return nil, fmt.Errorf("logs api: %w", err)
	}

	// ---- timeline ---------------------------------------------------------
	s.Timeline = timeline.New(timeline.EventSource{Store: s.Events}, timeline.BookmarkSource{Lister: bookmarkSource{s.Stores.Bookmarks}})

	// ---- REST -------------------------------------------------------------
	tz := c.Timezone
	if g, err := s.Settings.General(ctx); err == nil && g.Timezone != "" {
		tz = g.Timezone
	}
	health := map[string]api.HealthFunc{"broker": o.Broker.Health, "database": dbHealth(o.DB)}
	var apiAgent api.Agent
	if o.Agent != nil {
		apiAgent = o.Agent
		health["agent"] = o.Agent.Health
	}
	health["vault"] = vaultHealth(s.Vault)
	routes := []restx.Routes{
		s.Auth, &events.API{Store: s.Events}, s.Triggers, s.Notify, s.Scripts, s.Timeline, s.Files,
		diff.NewHandler(s.Files), &transfer.Handler{Jobs: s.Transfers, Services: s.Servers}, s.Storage, s.Config,
		s.Plugins, admin, s.Risk, s.Vendor, s.Flows, s.Network, s.Settings, s.Inventory, s.Health, ops, s.Logs,
	}
	upd, updRoutes, err := updatewire.NewUpdate(updatewire.UpdateDeps{StateDir: state, AgentURL: o.AgentURL, AgentHTTP: o.AgentHTTP,
		Backup: s.Backup, Plugins: s.Plugins, Health: stackHealth(o.Broker, o.DB), Events: s.Events,
		Version: func() string { return o.Version }, Logger: log})
	if err != nil {
		return nil, fmt.Errorf("updates: %w", err)
	}
	s.Updates = upd
	a.onRun(upd.Start)
	routes = append(routes, updRoutes)
	a.API = api.New(api.Deps{Broker: o.Broker, Logs: liveFirstLogs{b: o.Broker, stored: s.Logs.LogExporter()}, Agent: apiAgent,
		Adapters: s.Stores.Adapters, Devices: s.Stores.Devices, Groups: s.Stores.Groups, Bookmarks: s.Stores.Bookmarks,
		Events: s.Stores.Events, Workspaces: s.Stores.Workspaces, Authz: o.Authz, Health: health,
		Logger: log, Version: o.Version, Timezone: tz, Routes: routes, ExternalEvents: true,
		StreamingPrefixes: append(slices.Clone(api.DefaultStreamingPrefixes), updatewire.StreamingPrefixes...)})

	// ---- MCP --------------------------------------------------------------
	a.MCP = mcp.NewServer(mcp.Options{Version: o.Version, Logger: log, Authz: o.Authz, AdminTool: adminMCPTool,
		Instructions: "csd console server: use list_adapters/list_sessions, open_session, then read_output (cursor next_seq) and send_input or send_and_expect. " +
			"Automation: list_macros/run_macro, list_workflows/run_workflow, run_script. Approvals are decided by humans in the web UI."})
	core := mcp.CoreDeps{Broker: o.Broker, Adapters: s.Stores.Adapters, Devices: s.Stores.Devices, Bookmarks: s.Stores.Bookmarks, Agent: apiAgent}
	providers := []mcp.ToolProvider{
		mcp.Core(core),
		s.Flows.MCPTools(),
		mcptools.Scripts(s.Scripts),
		s.Network.MCPTools(netapi.MCPOptions{NetworkServices: o.MCPNetworkServices, NetworkConfig: o.MCPNetworkConfig}),
		mcptools.Files(s.Files),
		mcptools.Config(s.Config, cfgStore, approvalQueue{approvals}),
		s.Vendor.MCPTools(),
		mcptools.Logs(s.Events, s.Timeline),
		s.Logs.MCPTools(),
		s.Risk.MCPTools(),
		pluginTools{s.Plugins},
	}
	for _, p := range providers {
		if err := a.MCP.Register(p); err != nil {
			return nil, err
		}
	}
	a.MCP.RegisterResources(mcp.CoreResources(core))

	a.Handler = server.NewHandler(server.Handlers{API: a.API, Stream: ws.New(o.Broker, ws.Options{Logger: log, Authz: o.Authz}),
		MCP: a.MCP, WebUI: o.WebUI, CACertFile: sub("app", "tls", "ca.pem"), Auth: s.Auth.Middleware(a.API.Pattern)}, log)

	// Plugins start last: they may call into the services above.
	a.onRun(func(ctx context.Context) {
		if err := s.Plugins.Start(ctx); err != nil {
			log.Warn("plugins start", "err", err)
		}
	})
	if err := os.MkdirAll(sub("app", "backups"), 0o700); err != nil {
		return nil, err
	}
	return a, nil
}

// Start launches the background loops (retention, notification delivery,
// triggers, scheduler, workflow resume, plugins). It returns immediately.
func (a *App) Start(ctx context.Context) {
	a.startMu.Lock()
	defer a.startMu.Unlock()
	if a.started || a.closed {
		return
	}
	a.started = true
	for _, fn := range a.runners {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			fn(ctx)
		}()
	}
}

// Close stops services in reverse build order. The caller cancels the
// Start context first; Close waits (bounded by ctx) for the loops to end.
func (a *App) Close(ctx context.Context) error {
	a.startMu.Lock()
	if a.closed {
		a.startMu.Unlock()
		return a.closeErr
	}
	a.closed = true
	a.startMu.Unlock()
	done := make(chan struct{})
	go func() { a.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		a.log.Warn("background loops did not stop in time")
	}
	var errs []error
	for _, fn := range slices.Backward(a.closers) {
		if err := fn(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	a.closeErr = errors.Join(errs...)
	return a.closeErr
}

// webPorts returns the ports of the configured web listeners (default
// WebAuthn origins, ADR-028 §6).
func webPorts(c *config.Config) func() []int {
	return func() []int {
		var out []int
		for _, l := range c.App.Listeners {
			if l.Service != "" && l.Service != "web" {
				continue
			}
			if _, p, err := net.SplitHostPort(l.Address); err == nil {
				if n, err := strconv.Atoi(p); err == nil {
					out = append(out, n)
				}
			}
		}
		return out
	}
}

// adminMCPTool reports MCP tools reserved for admins (ADR-028 §8):
// network configuration and services, and plugin tools.
func adminMCPTool(name string) bool {
	switch netapi.ToolGroup(name) {
	case netapi.GroupNetworkConfig, netapi.GroupNetworkServices:
		return true
	}
	return name == "list_plugin_tools" || name == "call_plugin_tool" || strings.HasPrefix(name, "plugin_")
}
