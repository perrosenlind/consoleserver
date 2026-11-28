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
	ctx := s.scanCtx()
	var out []Adapter
	for _, e := range ents {
		if a, ok := s.adapterFor(ctx, e.Name()); ok {
			out = append(out, a)
		}
	}
	assignKeys(out)
	sort.Slice(out, func(i, j int) bool { return out[i].Identity.Key < out[j].Identity.Key })
	return out, nil
}

type scanCtx struct {
	classDir, devRoot string
	include, consoles map[string]bool
}

func (s *Scanner) scanCtx() scanCtx {
	devRoot, err := filepath.EvalSymlinks(s.sys("devices"))
	if err != nil {
		devRoot = s.sys("devices")
	}
	include := map[string]bool{}
	for _, n := range s.IncludePlatform {
		include[n] = true
	}
	return scanCtx{classDir: s.sys("class", "tty"), devRoot: devRoot, include: include, consoles: s.consoles()}
}

// adapterFor derives the adapter behind tty name (without its key for USB
// devices; see assignKeys). ok=false for virtual or excluded ttys.
func (s *Scanner) adapterFor(c scanCtx, name string) (Adapter, bool) {
	devDir, err := filepath.EvalSymlinks(filepath.Join(c.classDir, name, "device"))
	if err != nil {
		return Adapter{}, false // virtual tty (tty1, console, ptmx, ...)
	}
	if ifDir, ok := findUp(devDir, "bInterfaceNumber", c.devRoot); ok {
		usbDir, ok := findUp(filepath.Dir(ifDir), "idVendor", c.devRoot)
		if !ok {
			return Adapter{}, false
		}
		ifn, _ := strconv.ParseInt(readAttr(ifDir, "bInterfaceNumber"), 16, 32)
		driver := linkBase(filepath.Join(ifDir, "driver"))
		if driver == "" {
			driver = linkBase(filepath.Join(devDir, "driver"))
		}
		return Adapter{
			TTY: name, DevNode: s.dev(name), sysDev: usbDir,
			Identity: contracts.AdapterIdentity{
				VendorID: strings.ToLower(readAttr(usbDir, "idVendor")), ProductID: strings.ToLower(readAttr(usbDir, "idProduct")),
				SerialNumber: readAttr(usbDir, "serial"), Manufacturer: readAttr(usbDir, "manufacturer"),
				Product: readAttr(usbDir, "product"), Interface: int(ifn),
				USBPath: filepath.Base(usbDir), Driver: driver,
			},
		}, true
	}
	// Platform UART.
	if !c.include[name] {
		if c.consoles[name] || hasSerdevChild(devDir) {
			return Adapter{}, false
		}
		if strings.HasPrefix(name, "ttyS") {
			// 8250 placeholders without hardware report type 0 (PORT_UNKNOWN).
			if t := readAttr(filepath.Join(c.classDir, name), "type"); t == "" || t == "0" {
				return Adapter{}, false
			}
		}
	}
	return Adapter{
		TTY: name, DevNode: s.dev(name), Platform: true,
		Identity: contracts.AdapterIdentity{
			Key: PlatformKey(filepath.Base(devDir)), Driver: linkBase(filepath.Join(devDir, "driver")),
		},
	}, true
}

// Verify reports whether a's tty still belongs to the same hardware (vid,
// pid, serial, USB path, interface; or platform device). Used before opening
// a cached device node so a node reused by another adapter is never opened
// under the wrong identity.
func (s *Scanner) Verify(a Adapter) bool {
	cur, ok := s.adapterFor(s.scanCtx(), a.TTY)
	if !ok || cur.Platform != a.Platform {
		return false
	}
	if a.Platform {
		return cur.Identity.Key == a.Identity.Key
	}
	x, y := cur.Identity, a.Identity
	return x.VendorID == y.VendorID && x.ProductID == y.ProductID && x.SerialNumber == y.SerialNumber &&
		x.USBPath == y.USBPath && x.Interface == y.Interface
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
