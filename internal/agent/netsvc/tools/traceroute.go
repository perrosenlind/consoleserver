package tools

import (
	"bufio"
	"context"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// TracerouteRequest configures a traceroute run. It is implemented by
// supervising the system `traceroute` binary (package "traceroute" on
// Debian) with -n -q 1, parsing its output line by line as it arrives.
type TracerouteRequest struct {
	Host    string             `json:"host"`
	Iface   string             `json:"iface,omitempty"`
	MaxHops int                `json:"max_hops,omitempty"` // default 30, max 64
	Wait    contracts.Duration `json:"wait,omitempty"`     // per probe, default 2s, 1s..10s
	IPv6    bool               `json:"ipv6,omitempty"`
}

// Hop is one streamed traceroute hop.
type Hop struct {
	Type    string  `json:"type"` // "hop"
	TTL     int     `json:"ttl"`
	Addr    string  `json:"addr,omitempty"`
	RTTMs   float64 `json:"rtt_ms,omitempty"`
	Timeout bool    `json:"timeout,omitempty"`
	Note    string  `json:"note,omitempty"` // e.g. "!H" (host unreachable)
}

// TracerouteSummary is the final result.
type TracerouteSummary struct {
	Type    string `json:"type"` // "summary"
	Host    string `json:"host"`
	Hops    int    `json:"hops"`
	Reached bool   `json:"reached"`
	Header  string `json:"header,omitempty"`
}

// TracerouteArgs builds the traceroute command line (exported for tests and docs).
func TracerouteArgs(r TracerouteRequest) (sys.Cmd, error) {
	if !ValidHost(r.Host) {
		return sys.Cmd{}, invalid("invalid host")
	}
	if err := validIface(r.Iface); err != nil {
		return sys.Cmd{}, err
	}
	hops := r.MaxHops
	switch {
	case hops == 0:
		hops = 30
	case hops < 1 || hops > MaxHops:
		return sys.Cmd{}, invalid("max_hops must be 1..64")
	}
	wait := clampDur(r.Wait, 2*time.Second, time.Second, MaxHopWait)
	args := []string{"-n", "-q", "1", "-w", strconv.Itoa(int(wait / time.Second)), "-m", strconv.Itoa(hops)}
	if r.IPv6 {
		args = append(args, "-6")
	} else {
		args = append(args, "-4")
	}
	if r.Iface != "" {
		args = append(args, "-i", r.Iface)
	}
	args = append(args, "--", r.Host)
	return sys.Cmd{Name: "traceroute", Args: args}, nil
}

var hopRE = regexp.MustCompile(`^\s*(\d+)\s+(.*)$`)

// ParseHop parses one output line of `traceroute -n -q 1`.
// ok is false for the header and unparseable lines.
func ParseHop(line string) (Hop, bool) {
	m := hopRE.FindStringSubmatch(line)
	if m == nil {
		return Hop{}, false
	}
	ttl, err := strconv.Atoi(m[1])
	if err != nil {
		return Hop{}, false
	}
	h := Hop{Type: "hop", TTL: ttl}
	f := strings.Fields(m[2])
	if len(f) == 0 {
		return Hop{}, false
	}
	if f[0] == "*" {
		h.Timeout = true
		return h, true
	}
	h.Addr = f[0]
	for i := 1; i < len(f); i++ {
		switch {
		case f[i] == "ms":
		case strings.HasPrefix(f[i], "!"):
			h.Note = f[i]
		default:
			if v, err := strconv.ParseFloat(f[i], 64); err == nil && h.RTTMs == 0 {
				h.RTTMs = v
			}
		}
	}
	return h, true
}

// Traceroute runs traceroute and streams one Hop per output line.
func (t *Toolkit) Traceroute(ctx context.Context, req TracerouteRequest, emit Emit) (TracerouteSummary, error) {
	cmd, err := TracerouteArgs(req)
	if err != nil {
		return TracerouteSummary{}, err
	}
	if t.Runner == nil {
		return TracerouteSummary{}, contracts.Errf(contracts.ErrUnavailable, "no command runner")
	}
	hops := req.MaxHops
	if hops == 0 {
		hops = 30
	}
	wait := clampDur(req.Wait, 2*time.Second, time.Second, MaxHopWait)
	limit := time.Duration(hops)*wait*3 + 5*time.Second // traceroute sends 3 probes in parallel per TTL at most
	if limit > MaxToolDuration {
		limit = MaxToolDuration
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	pr, pw := io.Pipe()
	defer pr.Close()
	cmd.Stdout = pw
	proc, err := t.Runner.Start(ctx, cmd)
	if err != nil {
		pw.Close()
		return TracerouteSummary{}, contracts.Errf(contracts.ErrUnavailable, "start traceroute: "+err.Error())
	}
	waitErr := make(chan error, 1)
	go func() {
		err := proc.Wait()
		pw.Close()
		waitErr <- err
	}()
	stop := context.AfterFunc(ctx, func() {
		_ = proc.Signal(syscall.SIGTERM)
		_ = proc.Kill()
		pr.Close()
	})
	defer stop()

	sum := TracerouteSummary{Type: "summary", Host: req.Host}
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 0, 1024), maxLineLen)
	lines, maxLines := 0, hops+8
	var emitErr error
	for sc.Scan() {
		lines++
		if lines > maxLines {
			break
		}
		line := sc.Text()
		h, ok := ParseHop(line)
		if !ok {
			if strings.HasPrefix(line, "traceroute") && sum.Header == "" {
				sum.Header = strings.TrimSpace(line)
			}
			continue
		}
		sum.Hops++
		if !h.Timeout && h.Addr == targetAddr(sum.Header, req.Host) {
			sum.Reached = true
		}
		if emitErr = emit.send(h); emitErr != nil {
			break
		}
	}
	if lines > maxLines || emitErr != nil {
		_ = proc.Kill()
		pr.Close()
	}
	err = <-waitErr
	switch {
	case emitErr != nil:
		return sum, emitErr
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return sum, contracts.Errf(contracts.ErrUnavailable, "traceroute timed out")
	case ctx.Err() != nil:
		return sum, ctx.Err()
	case lines > maxLines:
		return sum, nil
	case err != nil:
		var ee *sys.ExitError
		if errors.As(err, &ee) || sum.Hops == 0 {
			return sum, contracts.Errf(contracts.ErrUnavailable, "traceroute failed: "+err.Error())
		}
	}
	return sum, nil
}

var headerAddrRE = regexp.MustCompile(`\(([0-9a-fA-F:.]+)\)`)

// targetAddr extracts the resolved target address from the traceroute
// header ("traceroute to host (192.0.2.1), 30 hops max, ...").
func targetAddr(header, host string) string {
	if m := headerAddrRE.FindStringSubmatch(header); m != nil {
		return m[1]
	}
	return host
}
