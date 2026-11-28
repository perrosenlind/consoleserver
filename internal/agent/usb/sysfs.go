package usb

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Adapter is one discovered serial port.
type Adapter struct {
	Identity contracts.AdapterIdentity
	TTY      string // e.g. "ttyUSB0"
	DevNode  string // e.g. "/dev/ttyUSB0"
	Platform bool   // on-board UART (no USB)
	sysDev   string // resolved sysfs dir of the USB device (USB only)
}

// Scanner reads sysfs. All paths are relative to SysRoot so tests can use a
// fake tree.
type Scanner struct {
	SysRoot string // default "/sys"
	DevRoot string // default "/dev"
	// IncludePlatform lists platform UART tty names (e.g. "ttyAMA0") to
	// expose even if they look like a console or are used by Bluetooth.
	IncludePlatform []string
}

func (s *Scanner) sys(p ...string) string {
	root := s.SysRoot
	if root == "" {
		root = "/sys"
	}
	return filepath.Join(append([]string{root}, p...)...)
}

func (s *Scanner) dev(name string) string {
	root := s.DevRoot
	if root == "" {
		root = "/dev"
	}
	return filepath.Join(root, name)
}

func readAttr(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func linkBase(p string) string {
	t, err := os.Readlink(p)
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// findUp walks up from dir (inclusive) to the first directory containing
// file, stopping at stop.
func findUp(dir, file, stop string) (string, bool) {
	for d := dir; len(d) > len(stop) && strings.HasPrefix(d, stop); d = filepath.Dir(d) {
		if exists(filepath.Join(d, file)) {
			return d, true
		}
	}
	return "", false
}

func (s *Scanner) consoles() map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Fields(readAttr(s.sys("class", "tty", "console"), "active")) {
		out[f] = true
	}
	return out
}

// hasSerdevChild reports whether a platform UART has a serdev child (e.g.
// "serial0/serial0-0" used by the Pi's Bluetooth HCI).
func hasSerdevChild(dir string) bool {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		n := e.Name()
		if n == "bluetooth" {
			return true
		}
		if !strings.HasPrefix(n, "serial") {
			continue
		}
		if strings.Contains(n, "-") {
			return true
		}
		sub, _ := os.ReadDir(filepath.Join(dir, n)) // serdev controller "serialN"
		for _, s := range sub {
			if strings.HasPrefix(s.Name(), n+"-") {
				return true
			}
		}
	}
	return false
}

// Adapters returns all serial adapters, sorted by key.
func (s *Scanner) Adapters() ([]Adapter, error) {
	classDir := s.sys("class", "tty")
	ents, err := os.ReadDir(classDir)
	if err != nil {
		return nil, fmt.Errorf("usb: read %s: %w", classDir, err)
	}
	devRoot, err := filepath.EvalSymlinks(s.sys("devices"))
	if err != nil {
		devRoot = s.sys("devices")
	}
	include := map[string]bool{}
	for _, n := range s.IncludePlatform {
		include[n] = true
	}
	consoles := s.consoles()
	var out []Adapter
	for _, e := range ents {
		name := e.Name()
		devDir, err := filepath.EvalSymlinks(filepath.Join(classDir, name, "device"))
		if err != nil {
			continue // virtual tty (tty1, console, ptmx, ...)
		}
		ifDir, okIf := findUp(devDir, "bInterfaceNumber", devRoot)
		if okIf {
			usbDir, ok := findUp(filepath.Dir(ifDir), "idVendor", devRoot)
			if !ok {
				continue
			}
			ifn, _ := strconv.ParseInt(readAttr(ifDir, "bInterfaceNumber"), 16, 32)
			driver := linkBase(filepath.Join(ifDir, "driver"))
			if driver == "" {
				driver = linkBase(filepath.Join(devDir, "driver"))
			}
			out = append(out, Adapter{
				TTY: name, DevNode: s.dev(name), sysDev: usbDir,
				Identity: contracts.AdapterIdentity{
					VendorID: strings.ToLower(readAttr(usbDir, "idVendor")), ProductID: strings.ToLower(readAttr(usbDir, "idProduct")),
					SerialNumber: readAttr(usbDir, "serial"), Manufacturer: readAttr(usbDir, "manufacturer"),
					Product: readAttr(usbDir, "product"), Interface: int(ifn),
					USBPath: filepath.Base(usbDir), Driver: driver,
				},
			})
			continue
		}
		// Platform UART.
		if !include[name] {
			if consoles[name] || hasSerdevChild(devDir) {
				continue
			}
			if strings.HasPrefix(name, "ttyS") {
				// 8250 placeholders without hardware report type 0 (PORT_UNKNOWN).
				if t := readAttr(filepath.Join(classDir, name), "type"); t == "" || t == "0" {
					continue
				}
			}
		}
		out = append(out, Adapter{
			TTY: name, DevNode: s.dev(name), Platform: true,
			Identity: contracts.AdapterIdentity{
				Key: PlatformKey(filepath.Base(devDir)), Driver: linkBase(filepath.Join(devDir, "driver")),
			},
		})
	}
	assignKeys(out)
	sort.Slice(out, func(i, j int) bool { return out[i].Identity.Key < out[j].Identity.Key })
	return out, nil
}

// assignKeys sets USB keys, demoting serial numbers that are unusable or
// shared by more than one attached device with the same vid:pid.
func assignKeys(as []Adapter) {
	owners := map[string]map[string]bool{} // vid:pid:serial -> set of usb paths
	for _, a := range as {
		if a.Platform {
			continue
		}
		id := a.Identity
		k := id.VendorID + ":" + id.ProductID + ":" + id.SerialNumber
		if owners[k] == nil {
			owners[k] = map[string]bool{}
		}
		owners[k][id.USBPath] = true
	}
	for i := range as {
		if as[i].Platform {
			continue
		}
		id := &as[i].Identity
		use := usableSerial(id.SerialNumber) && len(owners[id.VendorID+":"+id.ProductID+":"+id.SerialNumber]) == 1
		id.Key = USBKey(id.VendorID, id.ProductID, id.SerialNumber, id.USBPath, id.Interface, use)
	}
}
