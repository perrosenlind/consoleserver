package recovery

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Basic network configuration with mandatory auto-revert (ADR-016, ADR-026): a change is applied
// with `ip` at runtime only (not persisted, so a reboot also undoes it) and reverted automatically
// after RevertAfter unless the operator confirms it.

// NetRequest is a requested IPv4 configuration for one interface.
type NetRequest struct {
	Iface   string
	Mode    string // "static" or "dhcp"
	Address string // CIDR, static only
	Gateway string // optional, static only
}

// netSnapshot is the IPv4 state of an interface before a change.
type netSnapshot struct {
	Addrs   []string // CIDRs
	Dynamic bool     // at least one address came from DHCP
	Gateway string
}

// PendingChange is an applied, unconfirmed change.
type PendingChange struct {
	Req      NetRequest
	Deadline time.Time
	prev     netSnapshot
	timer    interface{ Stop() bool }
}

// NetManager applies and reverts network changes through the Runner.
type NetManager struct {
	r           Runner
	revertAfter time.Duration
	now         func() time.Time
	afterFunc   func(d time.Duration, f func()) interface{ Stop() bool }
	audit       func(action, detail string)

	mu      sync.Mutex
	pending *PendingChange
	last    string // result of the last revert/confirm
}

func newNetManager(o *Options, audit func(action, detail string)) *NetManager {
	return &NetManager{r: o.Runner, revertAfter: o.RevertAfter, now: o.Now, audit: audit,
		afterFunc: func(d time.Duration, f func()) interface{ Stop() bool } { return time.AfterFunc(d, f) }}
}

var ifaceRE = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,15}$`)

// Interfaces returns `ip -br addr` output and the interface names it lists.
func (n *NetManager) Interfaces(ctx context.Context) (string, []string, error) {
	out, err := n.r.Run(ctx, "ip", "-br", "addr")
	if err != nil {
		return string(out), nil, err
	}
	var names []string
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		name, _, _ := strings.Cut(f[0], "@")
		if name != "lo" && ifaceRE.MatchString(name) {
			names = append(names, name)
		}
	}
	return string(out), names, nil
}

// Pending returns a copy of the pending change (nil if none) and the last result message.
func (n *NetManager) Pending() (*PendingChange, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending == nil {
		return nil, n.last
	}
	c := *n.pending
	return &c, n.last
}

func (n *NetManager) validate(ctx context.Context, req *NetRequest) error {
	_, names, err := n.Interfaces(ctx)
	if err != nil {
		return fmt.Errorf("listing interfaces: %w", err)
	}
	if !slices.Contains(names, req.Iface) {
		return fmt.Errorf("unknown interface %q", req.Iface)
	}
	switch req.Mode {
	case "dhcp":
		req.Address, req.Gateway = "", ""
	case "static":
		p, err := netip.ParsePrefix(strings.TrimSpace(req.Address))
		if err != nil || !p.Addr().Is4() || p.Bits() < 1 || p.Bits() > 32 {
			return fmt.Errorf("address must be IPv4 CIDR like 192.0.2.10/24, got %q", req.Address)
		}
		req.Address = p.String()
		if g := strings.TrimSpace(req.Gateway); g != "" {
			ga, err := netip.ParseAddr(g)
			if err != nil || !ga.Is4() || !p.Masked().Contains(ga) || ga == p.Addr() {
				return fmt.Errorf("gateway %q must be an IPv4 address inside %s", g, p.Masked())
			}
			req.Gateway = ga.String()
		}
	default:
		return fmt.Errorf("mode must be static or dhcp")
	}
	return nil
}

func (n *NetManager) snapshot(ctx context.Context, iface string) (netSnapshot, error) {
	var s netSnapshot
	out, err := n.r.Run(ctx, "ip", "-4", "-o", "addr", "show", "dev", iface)
	if err != nil {
		return s, fmt.Errorf("ip addr show: %w", err)
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "inet" {
				if _, err := netip.ParsePrefix(f[i+1]); err == nil {
					s.Addrs = append(s.Addrs, f[i+1])
				}
			}
			if f[i] == "dynamic" {
				s.Dynamic = true
			}
		}
	}
	out, err = n.r.Run(ctx, "ip", "-4", "route", "show", "default", "dev", iface)
	if err != nil {
		return s, fmt.Errorf("ip route show: %w", err)
	}
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "via" {
			if _, err := netip.ParseAddr(f[i+1]); err == nil {
				s.Gateway = f[i+1]
				break
			}
		}
	}
	return s, nil
}

// Apply validates req, snapshots the current state, applies the change and arms the revert timer.
func (n *NetManager) Apply(ctx context.Context, req NetRequest) (*PendingChange, error) {
	n.mu.Lock()
	busy := n.pending != nil
	n.mu.Unlock()
	if busy {
		return nil, errors.New("another network change is pending; confirm or revert it first")
	}
	if err := n.validate(ctx, &req); err != nil {
		return nil, err
	}
	prev, err := n.snapshot(ctx, req.Iface)
	if err != nil {
		return nil, err
	}
	pc := &PendingChange{Req: req, prev: prev, Deadline: n.now().Add(n.revertAfter)}
	n.mu.Lock()
	if n.pending != nil {
		n.mu.Unlock()
		return nil, errors.New("another network change is pending")
	}
	n.pending = pc
	n.mu.Unlock()
	if err := n.apply(ctx, req); err != nil {
		// Partial changes are reverted right away.
		rerr := n.restore(context.Background(), req.Iface, prev)
		n.mu.Lock()
		n.pending = nil
		n.mu.Unlock()
		if rerr != nil {
			return nil, fmt.Errorf("%w (and restoring the previous state failed: %v)", err, rerr)
		}
		return nil, fmt.Errorf("%w (previous state restored)", err)
	}
	t := n.afterFunc(n.revertAfter, func() { _ = n.Revert(context.Background(), "not confirmed within "+n.revertAfter.String()) })
	n.mu.Lock()
	pc.timer = t
	c := *pc
	n.mu.Unlock()
	return &c, nil
}

func (n *NetManager) run(ctx context.Context, args ...string) error {
	out, err := n.r.Run(ctx, "ip", args...)
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *NetManager) apply(ctx context.Context, req NetRequest) error {
	if err := n.run(ctx, "-4", "addr", "flush", "dev", req.Iface); err != nil {
		return err
	}
	if err := n.run(ctx, "link", "set", req.Iface, "up"); err != nil {
		return err
	}
	if req.Mode == "dhcp" {
		return n.dhcp(ctx, req.Iface)
	}
	if err := n.run(ctx, "addr", "add", req.Address, "dev", req.Iface); err != nil {
		return err
	}
	if req.Gateway != "" {
		return n.run(ctx, "route", "replace", "default", "via", req.Gateway, "dev", req.Iface)
	}
	return nil
}

// dhcp requests a lease with the first available client.
func (n *NetManager) dhcp(ctx context.Context, iface string) error {
	clients := [][]string{
		{"networkctl", "reconfigure", iface},
		{"dhcpcd", "-n", iface},
		{"dhclient", "-1", "-4", iface},
		{"udhcpc", "-i", iface, "-n", "-q"},
	}
	for _, c := range clients {
		if !n.r.LookPath(c[0]) {
			continue
		}
		out, err := n.r.Run(ctx, c[0], c[1:]...)
		if err != nil {
			return fmt.Errorf("%s: %w: %s", c[0], err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	return errors.New("no DHCP client found (networkctl, dhcpcd, dhclient, udhcpc)")
}

func (n *NetManager) restore(ctx context.Context, iface string, prev netSnapshot) error {
	var errs []error
	if err := n.run(ctx, "-4", "addr", "flush", "dev", iface); err != nil {
		errs = append(errs, err)
	}
	if prev.Dynamic {
		if err := n.dhcp(ctx, iface); err != nil {
			errs = append(errs, err)
		}
	} else {
		for _, a := range prev.Addrs {
			if err := n.run(ctx, "addr", "add", a, "dev", iface); err != nil {
				errs = append(errs, err)
			}
		}
		if prev.Gateway != "" {
			if err := n.run(ctx, "route", "replace", "default", "via", prev.Gateway, "dev", iface); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Confirm keeps the pending change.
func (n *NetManager) Confirm() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending == nil {
		return errors.New("no pending network change")
	}
	if n.pending.timer != nil {
		n.pending.timer.Stop()
	}
	n.last = fmt.Sprintf("confirmed: %s %s %s", n.pending.Req.Iface, n.pending.Req.Mode, n.pending.Req.Address)
	n.pending = nil
	n.audit("network.confirm", n.last)
	return nil
}

// Revert restores the state from before the pending change.
func (n *NetManager) Revert(ctx context.Context, reason string) error {
	n.mu.Lock()
	pc := n.pending
	n.pending = nil
	n.mu.Unlock()
	if pc == nil {
		return errors.New("no pending network change")
	}
	if pc.timer != nil {
		pc.timer.Stop()
	}
	err := n.restore(ctx, pc.Req.Iface, pc.prev)
	msg := fmt.Sprintf("reverted %s (%s)", pc.Req.Iface, reason)
	if err != nil {
		msg += ": " + err.Error()
	}
	n.mu.Lock()
	n.last = msg
	n.mu.Unlock()
	n.audit("network.revert", msg)
	return err
}
