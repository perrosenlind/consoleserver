package iface

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Owner names the software that manages an interface's addressing.
type Owner string

const (
	OwnerNone           Owner = ""
	OwnerCSD            Owner = "csd" // our own DHCP client / static config
	OwnerNetworkManager Owner = "NetworkManager"
	OwnerDhcpcd         Owner = "dhcpcd"
	OwnerNetworkd       Owner = "systemd-networkd"
)

// nmManaged parses `nmcli -t -f DEVICE,STATE device status` output and
// reports whether dev is managed by NetworkManager (any state other than
// "unmanaged"). In terse mode ':' inside fields is escaped as '\:'.
func nmManaged(out []byte, dev string) bool {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		// split on the last unescaped ':'
		idx := -1
		for i := len(line) - 1; i >= 0; i-- {
			if line[i] == ':' && (i == 0 || line[i-1] != '\\') {
				idx = i
				break
			}
		}
		if idx < 0 {
			continue
		}
		name := strings.ReplaceAll(line[:idx], `\:`, ":")
		state := line[idx+1:]
		if name == dev {
			return state != "unmanaged" && state != ""
		}
	}
	return false
}

// networkdState parses a /run/systemd/netif/links/<ifindex> file and
// reports whether networkd manages the link (ADMIN_STATE configured,
// configuring or initialized-but-not-unmanaged).
func networkdManaged(content []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(content))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && k == "ADMIN_STATE" {
			switch v {
			case "configured", "configuring", "pending", "failed", "linger":
				return true
			}
			return false
		}
	}
	return false
}

// dhcpcdPidFiles lists the pid files dhcpcd uses (per-interface and
// manager mode) across dhcpcd 7-10 layouts.
func dhcpcdPidFiles(dev string) (perIface []string, manager []string) {
	return []string{
		"/run/dhcpcd/" + dev + ".pid",
		"/run/dhcpcd/" + dev + "-4.pid",
		"/run/dhcpcd/" + dev + "-6.pid",
		"/run/dhcpcd-" + dev + ".pid",
		"/run/dhcpcd-" + dev + "-4.pid",
	}, []string{
		"/run/dhcpcd/pid",
		"/run/dhcpcd.pid",
	}
}

// DetectOwner reports which external network manager owns link l, or
// OwnerNone. Detection failures (missing tools) count as "not owned".
func (m *Manager) DetectOwner(ctx context.Context, l sys.Link) Owner {
	if l.Loopback {
		return OwnerNone
	}
	if b, err := m.fs.ReadFile(path.Join(m.runDir, "systemd/netif/links", strconv.Itoa(l.Index))); err == nil && networkdManaged(b) {
		return OwnerNetworkd
	}
	per, mgr := dhcpcdPidFiles(l.Name)
	for _, p := range append(per, mgr...) {
		if sys.Exists(m.fs, m.runPath(p)) {
			return OwnerDhcpcd
		}
	}
	if sys.Exists(m.fs, path.Join(m.runDir, "NetworkManager")) {
		res, err := m.runner.Run(ctx, sys.Cmd{Name: "nmcli", Args: []string{"-t", "-f", "DEVICE,STATE", "device", "status"}})
		if err == nil && nmManaged(res.Stdout, l.Name) {
			return OwnerNetworkManager
		}
	}
	return OwnerNone
}

// runPath maps an absolute /run/... path onto the configured run directory.
func (m *Manager) runPath(p string) string {
	return path.Join(m.runDir, strings.TrimPrefix(p, "/run/"))
}

// NetworkdUnmanagedFile is the runtime networkd drop-in that releases a link.
func (m *Manager) networkdUnmanagedFile(dev string) string {
	return path.Join(m.runDir, "systemd/network", "00-csd-"+dev+".network")
}

// takeover releases dev from owner. Choices (all runtime-only, so a reboot
// returns the interface to the distro unless csd persists its own config):
//   - NetworkManager: `nmcli device set <dev> managed no`
//   - dhcpcd: `dhcpcd -k <dev>` (release the lease and stop managing dev)
//   - systemd-networkd: write /run/systemd/network/00-csd-<dev>.network with
//     [Link] Unmanaged=yes and `networkctl reload`
func (m *Manager) takeover(ctx context.Context, dev string, owner Owner) error {
	var err error
	switch owner {
	case OwnerNone, OwnerCSD:
		return nil
	case OwnerNetworkManager:
		_, err = m.runner.Run(ctx, sys.Cmd{Name: "nmcli", Args: []string{"device", "set", dev, "managed", "no"}})
	case OwnerDhcpcd:
		_, err = m.runner.Run(ctx, sys.Cmd{Name: "dhcpcd", Args: []string{"-k", dev}})
	case OwnerNetworkd:
		conf := "# written by csd-agent: interface taken over by csd\n[Match]\nName=" + dev + "\n\n[Link]\nUnmanaged=yes\n"
		if err = m.fs.WriteFile(m.networkdUnmanagedFile(dev), []byte(conf), 0o644); err == nil {
			_, err = m.runner.Run(ctx, sys.Cmd{Name: "networkctl", Args: []string{"reload"}})
		}
	default:
		return fmt.Errorf("unknown owner %q", owner)
	}
	if err != nil {
		return contracts.Errf(contracts.ErrUnavailable, fmt.Sprintf("takeover of %s from %s failed: %v", dev, owner, err))
	}
	return nil
}

// checkOwner refuses changes to an externally managed interface unless
// takeover is requested, in which case the owner is told to let go.
func (m *Manager) checkOwner(ctx context.Context, l sys.Link, takeover bool) error {
	owner := m.DetectOwner(ctx, l)
	if owner == OwnerNone {
		return nil
	}
	if !takeover {
		e := contracts.Errf(contracts.ErrConflict, fmt.Sprintf("interface %s is managed by %s; set takeover=true to let csd take it over", l.Name, owner))
		e.Details = map[string]any{"owner": string(owner)}
		return e
	}
	return m.takeover(ctx, l.Name, owner)
}
