package recovery

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// UnitState is one systemd unit as reported by `systemctl show`.
type UnitState struct {
	Name     string
	Active   string // ActiveState
	Sub      string // SubState
	Result   string
	Restarts string
	Since    string
}

// OK reports whether the unit is active and running.
func (u UnitState) OK() bool { return u.Active == "active" }

// HistoryEntry is one line of watchdog/history.jsonl (csd-escalate.sh).
type HistoryEntry struct {
	TS     string `json:"ts"`
	Unit   string `json:"unit"`
	Level  int    `json:"level"`
	Action string `json:"action"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

// DiskUsage is free/total space of one filesystem.
type DiskUsage struct {
	Path        string
	Total, Free uint64
}

// UsedPct returns the used percentage.
func (d DiskUsage) UsedPct() int {
	if d.Total == 0 {
		return 0
	}
	return int((d.Total - d.Free) * 100 / d.Total)
}

// SystemStatus is everything the status page shows.
type SystemStatus struct {
	Time         time.Time
	Units        []UnitState
	UnitsErr     string
	Errors       string // recent warnings/errors from the journal
	History      []HistoryEntry
	RecoveryFlag string // content of watchdog/recovery-mode, "" when not in recovery mode
	Maintenance  string
	Disks        []DiskUsage
	MemTotal     uint64 // bytes
	MemAvail     uint64
	AgentPort    bool // csd-agent.service is active (no TCP probe of the mTLS port)
	Current      string
	Previous     string
	LastUpgrade  string
}

const historyTail = 50

func (s *Server) collectStatus(ctx context.Context) SystemStatus {
	o := &s.opt
	st := SystemStatus{Time: o.Now()}
	st.Units, st.UnitsErr = s.units(ctx)
	out, err := o.Runner.Run(ctx, "journalctl", journalArgs(Units[:3], 50, true)...)
	st.Errors = string(out)
	if err != nil && st.Errors == "" {
		st.Errors = "journalctl: " + err.Error()
	}
	st.History = readHistory(filepath.Join(o.watchdogDir(), "history.jsonl"), historyTail)
	st.RecoveryFlag = readSmall(filepath.Join(o.watchdogDir(), "recovery-mode"))
	st.Maintenance = readSmall(filepath.Join(o.watchdogDir(), "maintenance"))
	for _, p := range []string{"/", o.StateDir} {
		var fs unix.Statfs_t
		if unix.Statfs(o.path(p), &fs) == nil {
			st.Disks = append(st.Disks, DiskUsage{Path: p, Total: uint64(fs.Blocks) * uint64(fs.Bsize), Free: uint64(fs.Bavail) * uint64(fs.Bsize)}) //nolint:unconvert
		}
	}
	st.MemTotal, st.MemAvail = readMeminfo(o.path("/proc/meminfo"))
	// The agent's port is mTLS only: a bare TCP probe makes it log a TLS
	// handshake error on every status refresh, so use the unit state instead.
	for _, u := range st.Units {
		if u.Name == "csd-agent.service" && u.OK() {
			st.AgentPort = true
		}
	}
	st.Current, st.Previous = s.versions()
	st.LastUpgrade = readSmall(filepath.Join(o.backupsDir(), "last-upgrade"))
	return st
}

func (s *Server) versions() (cur, prev string) {
	lib := s.opt.path(s.opt.LibDir)
	if t, err := os.Readlink(filepath.Join(lib, "current")); err == nil {
		cur = filepath.Base(t)
	}
	if t, err := os.Readlink(filepath.Join(lib, "previous")); err == nil {
		prev = filepath.Base(t)
	}
	return cur, prev
}

func journalArgs(units []string, n int, warnings bool) []string {
	var a []string
	for _, u := range units {
		a = append(a, "-u", u)
	}
	if warnings {
		a = append(a, "-p", "warning")
	}
	return append(a, "-n", strconv.Itoa(n), "--no-pager", "-o", "short-iso")
}

// units queries systemd for the csd units.
func (s *Server) units(ctx context.Context) ([]UnitState, string) {
	args := append([]string{"show", "-p", "Id,ActiveState,SubState,Result,NRestarts,ActiveEnterTimestamp"}, Units...)
	out, err := s.opt.Runner.Run(ctx, "systemctl", args...)
	us := parseShow(string(out))
	if err != nil && len(us) == 0 {
		return nil, "systemctl: " + err.Error() + " " + strings.TrimSpace(string(out))
	}
	return us, ""
}

// parseShow parses `systemctl show` output: key=value blocks separated by blank lines.
func parseShow(out string) []UnitState {
	var us []UnitState
	cur := map[string]string{}
	flush := func() {
		if len(cur) > 0 {
			us = append(us, UnitState{Name: cur["Id"], Active: cur["ActiveState"], Sub: cur["SubState"],
				Result: cur["Result"], Restarts: cur["NRestarts"], Since: cur["ActiveEnterTimestamp"]})
			cur = map[string]string{}
		}
	}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			flush()
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			cur[k] = v
		}
	}
	flush()
	return us
}

// readSmall returns the trimmed content of a small file ("" if missing).
func readSmall(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4<<10))
	return strings.TrimSpace(string(b))
}

// readHistory returns the last n parsable entries of a JSONL file, newest first. Only the last
// 256 KiB are read, so a large file costs bounded memory.
func readHistory(p string, n int) []HistoryEntry {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	const tail = 256 << 10
	if st, err := f.Stat(); err == nil && st.Size() > tail {
		f.Seek(st.Size()-tail, io.SeekStart)
	}
	var all []HistoryEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		var e HistoryEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.TS != "" {
			all = append(all, e)
			if len(all) > n {
				all = all[1:]
			}
		}
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all
}

// readMeminfo returns MemTotal and MemAvailable in bytes.
func readMeminfo(p string) (total, avail uint64) {
	f, err := os.Open(p)
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = v * 1024
		case "MemAvailable:":
			avail = v * 1024
		}
	}
	return total, avail
}
