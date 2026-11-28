//go:build !linux

package sys

import "net/netip"

// unsupportedNetlink is returned on non-Linux platforms; every call fails
// with ErrUnsupported. It exists so the agent builds (and unit tests run) on
// developer machines.
type unsupportedNetlink struct{}

// NewNetlink returns the platform netlink implementation.
func NewNetlink() Netlink { return unsupportedNetlink{} }

func (unsupportedNetlink) Links() ([]Link, error)             { return nil, ErrUnsupported }
func (unsupportedNetlink) LinkByName(string) (Link, error)    { return Link{}, ErrUnsupported }
func (unsupportedNetlink) AddrAdd(string, netip.Prefix) error { return ErrUnsupported }
func (unsupportedNetlink) AddrDel(string, netip.Prefix) error { return ErrUnsupported }
func (unsupportedNetlink) SetLinkUp(string, bool) error       { return ErrUnsupported }
func (unsupportedNetlink) AddVLAN(string, int, string) error  { return ErrUnsupported }
func (unsupportedNetlink) DelLink(string) error               { return ErrUnsupported }
func (unsupportedNetlink) Routes() ([]Route, error)           { return nil, ErrUnsupported }
func (unsupportedNetlink) RouteReplace(Route) error           { return ErrUnsupported }
func (unsupportedNetlink) RouteDel(Route) error               { return ErrUnsupported }
func (unsupportedNetlink) Neighbors() ([]Neighbor, error)     { return nil, ErrUnsupported }
