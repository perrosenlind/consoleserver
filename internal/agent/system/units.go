package system

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// MaxUnits bounds the unit list.
const MaxUnits = 64

// CSDUnits are always reported.
var CSDUnits = []string{"csd.target", "csd-agent.service", "csd-broker.service", "csd-app.service", "csd-recovery.service"}

// HostUnits are the distro units of the network services the agent manages.
var HostUnits = []string{"chrony.service", "dnsmasq.service", "hostapd.service"}

// RestartableUnits may be restarted through the API. csd-agent restarts
// itself with --no-block (systemd restarts it after the response is sent).
var RestartableUnits = []string{"csd-broker.service", "csd-app.service", "csd-recovery.service", "csd-agent.service"}

// discoverPatterns finds instance units (csd-update-*, dnsmasq@*, ...).
var discoverPatterns = []string{"csd*", "dnsmasq*", "hostapd*", "chrony*"}

var unitRE = regexp.MustCompile(`^[A-Za-z0-9@._:-]{1,128}\.(service|target|timer|mount)$`)

// UnitStatus is one unit of GET /agent/v1/system/services.
type UnitStatus struct {
	Name          string `json:"name"`
	LoadState     string `json:"load_state"`
	ActiveState   string `json:"active_state"`
	SubState      string `json:"sub_state"`
	UnitFileState string `json:"unit_file_state,omitempty"`
	Result        string `json:"result,omitempty"`
	Restarts      int    `json:"restarts"`
	MainPID       int    `json:"main_pid,omitempty"`
	Since         string `json:"since,omitempty"`
	Restartable   bool   `json:"restartable"`
	Note          string `json:"note,omitempty"`
}

func normalizeUnit(n string) string {
	if !strings.Contains(n, ".") {
		return n + ".service"
	}
	return n
}

// ParseSystemctlShow parses multi-unit `systemctl show` output (blocks
// separated by blank lines).
func ParseSystemctlShow(out []byte) []UnitStatus {
	var items []UnitStatus
	for _, block := range strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n\n") {
		kv := parseKV([]byte(block))
		if kv["Id"] == "" {
			continue
		}
		u := UnitStatus{Name: kv["Id"], LoadState: kv["LoadState"], ActiveState: kv["ActiveState"], SubState: kv["SubState"],
			UnitFileState: kv["UnitFileState"], Result: kv["Result"], Since: kv["ActiveEnterTimestamp"]}
		u.Restarts, _ = strconv.Atoi(kv["NRestarts"])
		u.MainPID, _ = strconv.Atoi(kv["MainPID"])
		u.Restartable = slices.Contains(RestartableUnits, u.Name)
		if (u.Name == "dnsmasq.service" || u.Name == "hostapd.service") && (u.LoadState == "masked" || u.UnitFileState == "masked") {
			u.Note = "distro unit masked by the installer; csd instances run as csd-agent child processes (see /agent/v1/services)"
		}
		items = append(items, u)
		if len(items) >= MaxUnits {
			break
		}
	}
	return items
}

// Services reports the csd units, the distro network-service units and any
// discovered instances.
func (s *Service) Services(ctx context.Context) ([]UnitStatus, error) {
	names := slices.Clone(CSDUnits)
	names = append(names, HostUnits...)
	args := append([]string{"list-units", "--all", "--plain", "--no-legend", "--no-pager"}, discoverPatterns...)
	if res, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: args}); err == nil {
		for _, l := range strings.Split(string(res.Stdout), "\n") {
			f := strings.Fields(l)
			if len(f) == 0 {
				continue
			}
			n := strings.TrimPrefix(f[0], "●")
			if unitRE.MatchString(n) && !slices.Contains(names, n) && len(names) < MaxUnits {
				names = append(names, n)
			}
		}
	}
	args = []string{"show", "--no-pager", "-p", "Id", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
		"-p", "UnitFileState", "-p", "Result", "-p", "NRestarts", "-p", "MainPID", "-p", "ActiveEnterTimestamp"}
	res, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: append(args, names...)})
	if err != nil {
		return nil, unavailable("systemctl show: " + err.Error())
	}
	items := ParseSystemctlShow(res.Stdout)
	if items == nil {
		items = []UnitStatus{}
	}
	return items, nil
}

// RestartUnit restarts an allowlisted csd unit.
func (s *Service) RestartUnit(ctx context.Context, name string) error {
	u := normalizeUnit(name)
	if !slices.Contains(RestartableUnits, u) {
		return invalid("unit " + strconv.Quote(name) + " may not be restarted (allowed: " + strings.Join(RestartableUnits, ", ") + ")")
	}
	args := []string{"restart", u}
	if u == "csd-agent.service" {
		args = []string{"--no-block", "restart", u}
	}
	if _, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: args}); err != nil {
		return unavailable("systemctl restart " + u + ": " + err.Error())
	}
	return nil
}

func (s *Service) registerUnits(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("GET /agent/v1/system/services", httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		items, err := s.Services(r.Context())
		httpx.Reply(w, map[string]any{"items": items}, err)
	}))
	mux.HandleFunc("POST /agent/v1/system/services/{name}/restart", httpx.Guard(az, ActionSystemWrite, func(w http.ResponseWriter, r *http.Request) {
		name := normalizeUnit(r.PathValue("name"))
		err := s.RestartUnit(r.Context(), name)
		httpx.Reply(w, map[string]string{"restarted": name}, err)
	}))
}
