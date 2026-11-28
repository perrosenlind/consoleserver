//go:build linux

package sys

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
)

// OSNetlink is the real netlink implementation (Linux only).
type OSNetlink struct{}

// NewNetlink returns the platform netlink implementation.
func NewNetlink() Netlink { return OSNetlink{} }

func toLink(l netlink.Link, byIndex map[int]string) Link {
	a := l.Attrs()
	out := Link{
		Index:     a.Index,
		Name:      a.Name,
		Type:      l.Type(),
		MTU:       a.MTU,
		AdminUp:   a.Flags&net.FlagUp != 0,
		OperState: a.OperState.String(),
		Loopback:  a.Flags&net.FlagLoopback != 0,
	}
	if len(a.HardwareAddr) > 0 {
		out.MAC = a.HardwareAddr.String()
	}
	if v, ok := l.(*netlink.Vlan); ok {
		out.VLANID = v.VlanId
		out.Parent = byIndex[a.ParentIndex]
	}
	if addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL); err == nil {
		for _, ad := range addrs {
			if p, ok := ipNetToPrefix(ad.IPNet); ok {
				out.Addrs = append(out.Addrs, p)
			}
		}
	}
	return out
}

func ipNetToPrefix(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), ones), true
}

func prefixToIPNet(p netip.Prefix) *net.IPNet {
	bits := 32
	if p.Addr().Is6() {
		bits = 128
	}
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), bits)}
}

func (OSNetlink) Links() ([]Link, error) {
	ls, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	byIndex := map[int]string{}
	for _, l := range ls {
		byIndex[l.Attrs().Index] = l.Attrs().Name
	}
	out := make([]Link, 0, len(ls))
	for _, l := range ls {
		out = append(out, toLink(l, byIndex))
	}
	return out, nil
}

func (n OSNetlink) LinkByName(name string) (Link, error) {
	ls, err := n.Links()
	if err != nil {
		return Link{}, err
	}
	for _, l := range ls {
		if l.Name == name {
			return l, nil
		}
	}
	return Link{}, fmt.Errorf("link %q: %w", name, ErrNotExist)
}

func (OSNetlink) AddrAdd(link string, p netip.Prefix) error {
	l, err := netlink.LinkByName(link)
	if err != nil {
		return err
	}
	return netlink.AddrReplace(l, &netlink.Addr{IPNet: prefixToIPNet(p)})
}

func (OSNetlink) AddrDel(link string, p netip.Prefix) error {
	l, err := netlink.LinkByName(link)
	if err != nil {
		return err
	}
	return netlink.AddrDel(l, &netlink.Addr{IPNet: prefixToIPNet(p)})
}

func (OSNetlink) SetLinkUp(link string, up bool) error {
	l, err := netlink.LinkByName(link)
	if err != nil {
		return err
	}
	if up {
		return netlink.LinkSetUp(l)
	}
	return netlink.LinkSetDown(l)
}

func (OSNetlink) AddVLAN(parent string, id int, name string) error {
	p, err := netlink.LinkByName(parent)
	if err != nil {
		return err
	}
	v := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: name, ParentIndex: p.Attrs().Index}, VlanId: id}
	return netlink.LinkAdd(v)
}

func (OSNetlink) DelLink(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return netlink.LinkDel(l)
}

func (OSNetlink) Routes() ([]Route, error) {
	rs, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	if ls, err := netlink.LinkList(); err == nil {
		for _, l := range ls {
			names[l.Attrs().Index] = l.Attrs().Name
		}
	}
	out := make([]Route, 0, len(rs))
	for _, r := range rs {
		rt := Route{Link: names[r.LinkIndex], Metric: r.Priority}
		if r.Dst != nil {
			rt.Dst, _ = ipNetToPrefix(r.Dst)
		} else if r.Family == netlink.FAMILY_V6 {
			rt.Dst = netip.MustParsePrefix("::/0")
		} else {
			rt.Dst = netip.MustParsePrefix("0.0.0.0/0")
		}
		if r.Gw != nil {
			if a, ok := netip.AddrFromSlice(r.Gw); ok {
				rt.Gateway = a.Unmap()
			}
		}
		out = append(out, rt)
	}
	return out, nil
}

func toNLRoute(r Route) (*netlink.Route, error) {
	l, err := netlink.LinkByName(r.Link)
	if err != nil {
		return nil, err
	}
	nr := &netlink.Route{LinkIndex: l.Attrs().Index, Dst: prefixToIPNet(r.Dst), Priority: r.Metric}
	if r.Gateway.IsValid() {
		nr.Gw = net.IP(r.Gateway.AsSlice())
	}
	return nr, nil
}

func (OSNetlink) RouteReplace(r Route) error {
	nr, err := toNLRoute(r)
	if err != nil {
		return err
	}
	return netlink.RouteReplace(nr)
}

func (OSNetlink) RouteDel(r Route) error {
	nr, err := toNLRoute(r)
	if err != nil {
		return err
	}
	return netlink.RouteDel(nr)
}

func neighState(s int) string {
	switch {
	case s&netlink.NUD_PERMANENT != 0:
		return "permanent"
	case s&netlink.NUD_NOARP != 0:
		return "noarp"
	case s&netlink.NUD_REACHABLE != 0:
		return "reachable"
	case s&netlink.NUD_STALE != 0:
		return "stale"
	case s&netlink.NUD_DELAY != 0:
		return "delay"
	case s&netlink.NUD_PROBE != 0:
		return "probe"
	case s&netlink.NUD_FAILED != 0:
		return "failed"
	case s&netlink.NUD_INCOMPLETE != 0:
		return "incomplete"
	}
	return "none"
}

func (OSNetlink) Neighbors() ([]Neighbor, error) {
	ns, err := netlink.NeighList(0, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	if ls, err := netlink.LinkList(); err == nil {
		for _, l := range ls {
			names[l.Attrs().Index] = l.Attrs().Name
		}
	}
	out := make([]Neighbor, 0, len(ns))
	for _, n := range ns {
		a, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		nb := Neighbor{Link: names[n.LinkIndex], IP: a.Unmap(), State: neighState(n.State)}
		if len(n.HardwareAddr) > 0 {
			nb.MAC = n.HardwareAddr.String()
		}
		out = append(out, nb)
	}
	return out, nil
}
