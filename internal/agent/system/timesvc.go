package system

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// MaxTimezones bounds the timezone list.
const MaxTimezones = 1000

var tzRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]{0,31}(/[A-Za-z0-9][A-Za-z0-9_+-]{0,31}){0,2}$`)

// TimeStatus is GET /agent/v1/system/time (timedatectl show). Storage is
// always UTC (§53); the timezone only affects display and local schedules.
// NTP server/upstream configuration lives in /agent/v1/services/ntp.
type TimeStatus struct {
	Now             time.Time `json:"now"`
	Timezone        string    `json:"timezone"`
	LocalRTC        bool      `json:"local_rtc"`
	CanNTP          bool      `json:"can_ntp"`
	NTPEnabled      bool      `json:"ntp_enabled"`
	NTPSynchronized bool      `json:"ntp_synchronized"`
	TimeUSec        string    `json:"time_usec,omitempty"`
	RTCTimeUSec     string    `json:"rtc_time_usec,omitempty"`
}

// TimezoneInfo is GET /agent/v1/system/timezone.
type TimezoneInfo struct {
	Timezone  string   `json:"timezone"`
	Timezones []string `json:"timezones,omitempty"`
}

// ParseTimedatectl parses `timedatectl show`.
func ParseTimedatectl(out []byte) TimeStatus {
	kv := parseKV(out)
	return TimeStatus{
		Timezone: kv["Timezone"], LocalRTC: kv["LocalRTC"] == "yes", CanNTP: kv["CanNTP"] == "yes",
		NTPEnabled: kv["NTP"] == "yes", NTPSynchronized: kv["NTPSynchronized"] == "yes",
		TimeUSec: kv["TimeUSec"], RTCTimeUSec: kv["RTCTimeUSec"],
	}
}

// Time returns the clock and NTP sync status.
func (s *Service) Time(ctx context.Context) (TimeStatus, error) {
	res, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "timedatectl", Args: []string{"show"}})
	if err != nil {
		return TimeStatus{}, unavailable("timedatectl show: " + err.Error())
	}
	st := ParseTimedatectl(res.Stdout)
	st.Now = s.deps.Clock.Now().UTC()
	return st, nil
}

func (s *Service) timezones(ctx context.Context) ([]string, error) {
	res, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "timedatectl", Args: []string{"list-timezones", "--no-pager"}})
	if err != nil {
		return nil, unavailable("timedatectl list-timezones: " + err.Error())
	}
	out := []string{}
	for _, l := range strings.Split(string(res.Stdout), "\n") {
		l = strings.TrimSpace(l)
		if tzRE.MatchString(l) && len(out) < MaxTimezones {
			out = append(out, l)
		}
	}
	return out, nil
}

// Timezone returns the current timezone and, with list, the valid names.
func (s *Service) Timezone(ctx context.Context, list bool) (TimezoneInfo, error) {
	res, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "timedatectl", Args: []string{"show", "-p", "Timezone", "--value"}})
	if err != nil {
		return TimezoneInfo{}, unavailable("timedatectl show: " + err.Error())
	}
	info := TimezoneInfo{Timezone: strings.TrimSpace(string(res.Stdout))}
	if list {
		if info.Timezones, err = s.timezones(ctx); err != nil {
			return info, err
		}
	}
	return info, nil
}

// SetTimezone validates tz against `timedatectl list-timezones` and sets it.
func (s *Service) SetTimezone(ctx context.Context, tz string) (TimezoneInfo, error) {
	if !tzRE.MatchString(tz) {
		return TimezoneInfo{}, invalid("invalid timezone name")
	}
	all, err := s.timezones(ctx)
	if err != nil {
		return TimezoneInfo{}, err
	}
	if !slices.Contains(all, tz) {
		return TimezoneInfo{}, invalid("unknown timezone " + tz)
	}
	if _, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "timedatectl", Args: []string{"set-timezone", tz}}); err != nil {
		return TimezoneInfo{}, unavailable("timedatectl set-timezone: " + err.Error())
	}
	return TimezoneInfo{Timezone: tz}, nil
}

func (s *Service) registerTime(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("GET /agent/v1/system/time", httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		st, err := s.Time(r.Context())
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("GET /agent/v1/system/timezone", httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		list := r.URL.Query().Get("list") != "0"
		info, err := s.Timezone(r.Context(), list)
		httpx.Reply(w, info, err)
	}))
	mux.HandleFunc("PUT /agent/v1/system/timezone", httpx.Guard(az, ActionSystemWrite, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Timezone string `json:"timezone"`
		}
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		info, err := s.SetTimezone(r.Context(), req.Timezone)
		httpx.Reply(w, info, err)
	}))
}
