//go:build !linux

package iface

// NewDHCPClient returns the platform DHCP client (nil where unsupported:
// the manager then reports "no DHCP client available").
func NewDHCPClient() DHCPClient { return nil }
