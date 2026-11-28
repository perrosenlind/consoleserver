package tools

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Neighbors returns the ARP/NDP table, optionally filtered by interface,
// sorted by interface then address and capped at MaxNeighbors.
func (t *Toolkit) Neighbors(iface string) ([]sys.Neighbor, error) {
	if err := validIface(iface); err != nil {
		return nil, err
	}
	if t.Netlink == nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "no netlink")
	}
	all, err := t.Netlink.Neighbors()
	if err != nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "neighbour table: "+err.Error())
	}
	out := make([]sys.Neighbor, 0, len(all))
	for _, n := range all {
		if iface == "" || n.Link == iface {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Link != out[j].Link {
			return out[i].Link < out[j].Link
		}
		return out[i].IP.Less(out[j].IP)
	})
	if len(out) > MaxNeighbors {
		out = out[:MaxNeighbors]
	}
	return out, nil
}

// TCPTestRequest configures a TCP connect test.
type TCPTestRequest struct {
	Host    string             `json:"host"`
	Port    int                `json:"port"`
	Iface   string             `json:"iface,omitempty"`
	Timeout contracts.Duration `json:"timeout,omitempty"` // default 5s, max 30s
	IPv6    bool               `json:"ipv6,omitempty"`
}

// TCPTestResult is the outcome of a TCP connect test. A refused or timed
// out connection is a successful test with Open=false.
type TCPTestResult struct {
	Type   string  `json:"type"` // "summary"
	Host   string  `json:"host"`
	Addr   string  `json:"addr"`
	Port   int     `json:"port"`
	Open   bool    `json:"open"`
	RTTMs  float64 `json:"rtt_ms,omitempty"`
	Local  string  `json:"local,omitempty"`
	Error  string  `json:"error,omitempty"`
	Result string  `json:"result"` // open | refused | timeout | error
}

// TCPTest attempts one TCP connection.
func (t *Toolkit) TCPTest(ctx context.Context, req TCPTestRequest) (TCPTestResult, error) {
	if !ValidHost(req.Host) {
		return TCPTestResult{}, invalid("invalid host")
	}
	if req.Port < 1 || req.Port > 65535 {
		return TCPTestResult{}, invalid("port must be 1..65535")
	}
	if err := validIface(req.Iface); err != nil {
		return TCPTestResult{}, err
	}
	timeout := clampDur(req.Timeout, 5*time.Second, 10*time.Millisecond, MaxTCPTimeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ip, err := t.resolve(ctx, req.Host, req.IPv6)
	if err != nil {
		return TCPTestResult{}, err
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(req.Port))
	res := TCPTestResult{Type: "summary", Host: req.Host, Addr: ip.String(), Port: req.Port}
	start := time.Now()
	c, err := t.dial()(ctx, "tcp", addr, req.Iface)
	if err != nil {
		if errors.Is(err, sys.ErrUnsupported) {
			return TCPTestResult{}, contracts.Errf(contracts.ErrUnavailable, "interface binding not supported on this platform")
		}
		res.Error = err.Error()
		switch {
		case isTimeout(err) || ctx.Err() != nil:
			res.Result = "timeout"
		case isRefused(err):
			res.Result = "refused"
		default:
			res.Result = "error"
		}
		return res, nil
	}
	res.RTTMs = ms(time.Since(start))
	res.Open = true
	res.Result = "open"
	res.Local = c.LocalAddr().String()
	c.Close()
	return res, nil
}
