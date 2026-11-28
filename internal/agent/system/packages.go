package system

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// OS package bounds.
const (
	MaxUpgradable      = 2000
	MaxUpgradePackages = 200
	aptRefreshTimeout  = 5 * time.Minute
	aptListTimeout     = 2 * time.Minute
	aptUpgradeMax      = time.Hour
	osUpdateUnit       = "csd-os-update.service"
	rebootRequiredFile = "/run/reboot-required"
	rebootRequiredPkgs = "/run/reboot-required.pkgs"
)

// DpkgLocks are the lock files probed before an upgrade.
var DpkgLocks = []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock"}

var pkgRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,99}(:[a-z0-9]+)?$`)

// UpgradablePackage is one line of `apt list --upgradable`.
type UpgradablePackage struct {
	Name      string `json:"name"`
	Suite     string `json:"suite,omitempty"`
	Candidate string `json:"candidate"`
	Current   string `json:"current,omitempty"`
	Arch      string `json:"arch,omitempty"`
	Security  bool   `json:"security"`
}

// UpgradableList is the response of GET packages/upgradable.
type UpgradableList struct {
	Items     []UpgradablePackage `json:"items"`
	Refreshed bool                `json:"refreshed"`
	Truncated bool                `json:"truncated,omitempty"`
}

// UpgradeRequest asks for an OS package upgrade.
type UpgradeRequest struct {
	// Packages limits the upgrade to installed packages (apt-get --only-upgrade
	// install ...). Empty upgrades everything upgradable (apt-get upgrade:
	// no removals, no new packages).
	Packages []string `json:"packages,omitempty"`
	Confirm  bool     `json:"confirm"`
	Force    bool     `json:"force,omitempty"` // ignore a live installer maintenance flag
}

// UpgradeResult is the result of a packages.upgrade job.
type UpgradeResult struct {
	RebootRequired bool     `json:"reboot_required"`
	RebootPackages []string `json:"reboot_packages,omitempty"`
}

// ParseAptUpgradable parses `apt list --upgradable` output:
//
//	openssl/stable-security 3.0.15-1~deb12u1 arm64 [upgradable from: 3.0.14-1~deb12u2]
func ParseAptUpgradable(out []byte) (items []UpgradablePackage, truncated bool) {
	items = []UpgradablePackage{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Listing") || strings.HasPrefix(line, "WARNING") || !strings.Contains(line, "/") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		name, suite, _ := strings.Cut(f[0], "/")
		if !pkgRE.MatchString(name) {
			continue
		}
		p := UpgradablePackage{Name: name, Suite: suite, Candidate: f[1]}
		if len(f) > 2 {
			p.Arch = f[2]
		}
		if i := strings.Index(line, "[upgradable from: "); i >= 0 {
			p.Current = strings.TrimSuffix(strings.TrimSpace(line[i+len("[upgradable from: "):]), "]")
		}
		for _, s := range strings.Split(suite, ",") {
			if strings.Contains(s, "security") {
				p.Security = true
			}
		}
		if len(items) >= MaxUpgradable {
			return items, true
		}
		items = append(items, p)
	}
	return items, false
}

// hostCmd runs argv synchronously in a transient unit (outside the agent
// sandbox, where /var/lib/apt and /var/cache/apt are writable) with its
// output piped back.
func hostCmd(unit string, env []string, argv ...string) sys.Cmd {
	args := []string{"--pipe", "--wait", "--collect", "--quiet", "--no-ask-password", "--unit=" + unit}
	for _, e := range env {
		args = append(args, "--setenv="+e)
	}
	args = append(args, "--")
	return sys.Cmd{Name: "systemd-run", Args: append(args, argv...)}
}

var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_SUSPEND=1", "LC_ALL=C.UTF-8"}

func (s *Service) checkDpkgLocks() error {
	for _, l := range DpkgLocks {
		held, err := s.deps.LockHeld(l)
		if err != nil {
			s.log.Warn("dpkg lock probe", "path", l, "err", err)
			continue
		}
		if held {
			return &contracts.Error{Code: contracts.ErrConflict, Message: "dpkg/apt is busy (" + l + " is locked)",
				Details: map[string]any{"active": []string{l}}}
		}
	}
	return nil
}

func aptLockError(out string) bool {
	return strings.Contains(out, "Could not get lock") || strings.Contains(out, "Unable to acquire the dpkg frontend lock")
}

// Upgradable lists upgradable packages; refresh first runs apt-get update.
func (s *Service) Upgradable(ctx context.Context, refresh bool) (UpgradableList, error) {
	out := UpgradableList{Items: []UpgradablePackage{}}
	if refresh {
		if b := s.jobs.busy(); b != nil && b.Kind == KindPackages {
			return out, conflict("a package upgrade is running")
		}
		if err := s.checkDpkgLocks(); err != nil {
			return out, err
		}
		rctx, cancel := context.WithTimeout(ctx, aptRefreshTimeout)
		res, err := s.deps.Runner.Run(rctx, hostCmd("csd-apt-update.service", aptEnv, "apt-get", "-q", "update"))
		cancel()
		if err != nil {
			if aptLockError(string(res.Stdout) + string(res.Stderr) + err.Error()) {
				return out, conflict("dpkg/apt is busy")
			}
			return out, unavailable("apt-get update: " + err.Error())
		}
		out.Refreshed = true
	}
	lctx, cancel := context.WithTimeout(ctx, aptListTimeout)
	defer cancel()
	res, err := s.deps.Runner.Run(lctx, hostCmd("csd-apt-list-"+s.newID(4)+".service", []string{"LC_ALL=C.UTF-8"}, "apt", "list", "--upgradable"))
	if err != nil {
		return out, unavailable("apt list: " + err.Error())
	}
	out.Items, out.Truncated = ParseAptUpgradable(res.Stdout)
	return out, nil
}

// Upgrade starts the package upgrade job (unit csd-os-update.service).
func (s *Service) Upgrade(ctx context.Context, req UpgradeRequest) (*Job, error) {
	if !req.Confirm {
		return nil, invalid("confirm must be true")
	}
	if len(req.Packages) > MaxUpgradePackages {
		return nil, invalid("too many packages")
	}
	for _, p := range req.Packages {
		if !pkgRE.MatchString(p) {
			return nil, invalid("invalid package name " + p)
		}
	}
	if err := s.checkMaintenance(req.Force); err != nil {
		return nil, err
	}
	if err := s.checkDpkgLocks(); err != nil {
		return nil, err
	}
	argv := []string{"apt-get", "-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
	params := map[string]string{"packages": "all"}
	if len(req.Packages) > 0 {
		argv = append(argv, "--only-upgrade", "install")
		argv = append(argv, req.Packages...)
		params["packages"] = strings.Join(req.Packages, " ")
	} else {
		argv = append(argv, "upgrade")
	}
	u := unitSpec{Unit: osUpdateUnit, Description: "csd OS package upgrade", Env: aptEnv, Argv: argv,
		MaxDuration: aptUpgradeMax, Kill: true, OnDone: s.packagesDone}
	return s.jobs.startUnit(ctx, KindPackages, params, u)
}

// packagesDone reports reboot_required and maps apt lock failures to conflict.
func (s *Service) packagesDone(_ context.Context, j *Job, ok bool) (any, error) {
	res := UpgradeResult{}
	if _, err := s.deps.FS.Stat(rebootRequiredFile); err == nil {
		res.RebootRequired = true
		if b, err := s.deps.FS.ReadFile(rebootRequiredPkgs); err == nil {
			for _, l := range strings.Fields(string(b)) {
				if len(res.RebootPackages) < 64 {
					res.RebootPackages = append(res.RebootPackages, l)
				}
			}
		}
	}
	if !ok && aptLockError(j.Output) {
		return res, conflict("dpkg/apt is busy")
	}
	return res, nil
}

func (s *Service) registerPackages(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("GET /agent/v1/system/packages/upgradable", httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		refresh := r.URL.Query().Get("refresh")
		do := refresh == "1" || refresh == "true"
		if do {
			// Refreshing the package lists changes host state.
			if err := az.Allow(r, ActionPackages); err != nil {
				httpx.WriteError(w, contracts.Errf(contracts.ErrForbidden, "refresh requires "+ActionPackages))
				return
			}
		}
		l, err := s.Upgradable(r.Context(), do)
		httpx.Reply(w, l, err)
	}))
	// Alias in the shape of docs/09 §11 / the app update service: a bare array, no refresh.
	mux.HandleFunc("GET /agent/v1/system/packages/updates", httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		l, err := s.Upgradable(r.Context(), false)
		httpx.Reply(w, l.Items, err)
	}))
	mux.HandleFunc("POST /agent/v1/system/packages/upgrade", httpx.Guard(az, ActionPackages, func(w http.ResponseWriter, r *http.Request) {
		var req UpgradeRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		j, err := s.Upgrade(r.Context(), req)
		replyJob(w, j, err)
	}))
}
