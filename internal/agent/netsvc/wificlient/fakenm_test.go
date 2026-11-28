package wificlient

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
)

// fakeConn is one NM connection in the fake.
type fakeConn struct {
	name, uuid, typ, filename string
	device                    string // active device
	autoconnect               bool
	priority                  int
	settings                  map[string]string // setting.property -> value
	psk                       string
}

// fakeNM simulates the subset of nmcli used by wificlient, backed by the
// fake FS for `connection load`.
type fakeNM struct {
	t      *testing.T
	mu     sync.Mutex
	fs     *systest.FS
	conns  map[string]*fakeConn
	devs   map[string]string // device -> state word
	scan   string            // raw terse scan output
	fail   map[string]error  // substring of argv -> error
	iwList string
	iwDev  string
	// upFails makes `connection up` of these uuids fail.
	upFails map[string]bool
	// managedOff tracks `device set X managed no`.
	managedOff map[string]bool
}

func newFakeNM(t *testing.T, fs *systest.FS) *fakeNM {
	return &fakeNM{t: t, fs: fs, conns: map[string]*fakeConn{}, devs: map[string]string{"wlan0": "disconnected"},
		fail: map[string]error{}, upFails: map[string]bool{}, managedOff: map[string]bool{}}
}

func esc(v string) string {
	return strings.NewReplacer(`\`, `\\`, `:`, `\:`).Replace(v)
}

func (f *fakeNM) install(r *systest.Runner) {
	r.On("env", f.handle)
	r.On("iw", func(c sys.Cmd) (sys.Result, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		line := strings.Join(c.Args, " ")
		if err := f.failFor("iw " + line); err != nil {
			return sys.Result{}, err
		}
		switch {
		case line == "list":
			return sys.Result{Stdout: []byte(f.iwList)}, nil
		case line == "dev":
			return sys.Result{Stdout: []byte(f.iwDev)}, nil
		}
		return sys.Result{}, nil
	})
}

func (f *fakeNM) failFor(line string) error {
	for k, e := range f.fail {
		if strings.Contains(line, k) {
			return e
		}
	}
	return nil
}

func (f *fakeNM) add(c *fakeConn) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c.typ == "" {
		c.typ = "802-11-wireless"
	}
	if c.settings == nil {
		c.settings = map[string]string{}
	}
	f.conns[c.uuid] = c
	if c.device != "" {
		f.devs[c.device] = "connected"
	}
}

func (f *fakeNM) active(dev string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.conns {
		if c.device == dev {
			return c.uuid
		}
	}
	return ""
}

func (f *fakeNM) get(uuid string) *fakeConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns[uuid]
}

func (f *fakeNM) handle(c sys.Cmd) (sys.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(c.Args) < 3 || c.Args[0] != "LC_ALL=C.UTF-8" || c.Args[1] != "LANGUAGE=C" || c.Args[2] != "nmcli" {
		f.t.Errorf("unexpected env invocation %v", c.Args)
		return sys.Result{}, errors.New("bad invocation")
	}
	a := c.Args[3:]
	line := strings.Join(a, " ")
	if err := f.failFor(line); err != nil {
		return sys.Result{}, err
	}
	out := func(s string) (sys.Result, error) { return sys.Result{Stdout: []byte(s)}, nil }
	exit := func(msg string) (sys.Result, error) {
		return sys.Result{ExitCode: 10}, &sys.ExitError{Cmd: "nmcli", ExitCode: 10, Stderr: msg}
	}
	switch {
	case line == "-t -e yes -f "+connFields+" connection show":
		var ls []string
		for _, u := range f.sortedUUIDs() {
			k := f.conns[u]
			act, dev := "no", ""
			if k.device != "" {
				act, dev = "yes", k.device
			}
			ls = append(ls, strings.Join([]string{esc(k.name), k.uuid, k.typ, dev, act, yn(k.autoconnect), fmt.Sprint(k.priority), esc(k.filename)}, ":"))
		}
		return out(strings.Join(ls, "\n") + "\n")
	case strings.HasPrefix(line, "-t -e yes -f "+showFields+" connection show uuid "):
		k := f.conns[a[len(a)-1]]
		if k == nil {
			return exit("no such connection profile")
		}
		return out(f.showLocked(k))
	case strings.HasPrefix(line, "-s -t -e yes -f 802-11-wireless-security.psk connection show uuid "):
		k := f.conns[a[len(a)-1]]
		if k == nil {
			return exit("no such connection profile")
		}
		return out("802-11-wireless-security.psk:" + esc(k.psk) + "\n")
	case line == "-t -e yes -f DEVICE,TYPE,STATE,CONNECTION device status":
		var ls []string
		var ds []string
		for d := range f.devs {
			ds = append(ds, d)
		}
		sort.Strings(ds)
		for _, d := range ds {
			name := ""
			for _, k := range f.conns {
				if k.device == d {
					name = k.name
				}
			}
			ls = append(ls, strings.Join([]string{d, "wifi", f.stateWord(d), esc(name)}, ":"))
		}
		ls = append(ls, "eth0:ethernet:connected:Wired connection 1", "lo:loopback:unmanaged:")
		return out(strings.Join(ls, "\n") + "\n")
	case strings.HasPrefix(line, "-t -e yes -f GENERAL.DEVICE,GENERAL.STATE,GENERAL.CONNECTION,IP4.ADDRESS,IP4.GATEWAY,IP4.DNS device show "):
		d := a[len(a)-1]
		if _, ok := f.devs[d]; !ok {
			return exit("Device not found")
		}
		st := map[string]string{"connected": "100 (connected)", "disconnected": "30 (disconnected)", "unmanaged": "10 (unmanaged)"}[f.stateWord(d)]
		s := "GENERAL.DEVICE:" + d + "\nGENERAL.STATE:" + st + "\n"
		for _, k := range f.conns {
			if k.device == d {
				s += "GENERAL.CONNECTION:" + esc(k.name) + "\nIP4.ADDRESS[1]:192.0.2.50/24\nIP4.GATEWAY:192.0.2.1\nIP4.DNS[1]:192.0.2.53\n"
			}
		}
		return out(s)
	case strings.HasPrefix(line, "-t -e yes -f "+scanFields+" device wifi list"):
		return out(f.scan)
	case len(a) == 3 && a[0] == "connection" && a[1] == "load":
		b, err := f.fs.ReadFile(a[2])
		if err != nil {
			return exit("cannot read file")
		}
		k, err := parseKeyfile(string(b))
		if err != nil {
			return exit("invalid keyfile")
		}
		c := f.conns[k.UUID]
		if c == nil {
			c = &fakeConn{uuid: k.UUID, typ: "802-11-wireless", settings: map[string]string{}}
			f.conns[k.UUID] = c
		}
		c.name, c.filename, c.autoconnect, c.priority, c.psk = k.ID, a[2], k.Autoconnect, k.Priority, k.PSK
		c.settings = keyfileSettings(k)
		return out("")
	case len(a) >= 6 && a[2] == "connection" && a[3] == "up":
		u := a[5]
		k := f.conns[u]
		if k == nil || f.upFails[u] {
			return exit("activation failed")
		}
		dev := "wlan0"
		if len(a) >= 8 {
			dev = a[7]
		}
		for _, o := range f.conns {
			if o.device == dev {
				o.device = ""
			}
		}
		k.device = dev
		f.devs[dev] = "connected"
		return out("Connection successfully activated\n")
	case len(a) == 6 && a[2] == "connection" && a[3] == "down":
		k := f.conns[a[5]]
		if k == nil || k.device == "" {
			return exit("not active")
		}
		f.devs[k.device] = "disconnected"
		k.device = ""
		return out("")
	case len(a) == 4 && a[0] == "connection" && a[1] == "delete":
		k := f.conns[a[3]]
		if k == nil {
			return exit("no such connection")
		}
		if k.device != "" {
			f.devs[k.device] = "disconnected"
		}
		delete(f.conns, a[3])
		if k.filename != "" {
			_ = f.fs.Remove(k.filename)
		}
		return out("")
	case len(a) == 3 && a[0] == "device" && a[1] == "disconnect":
		for _, k := range f.conns {
			if k.device == a[2] {
				k.device = ""
			}
		}
		f.devs[a[2]] = "disconnected"
		return out("")
	case len(a) == 5 && a[0] == "device" && a[1] == "set" && a[3] == "managed":
		f.managedOff[a[2]] = a[4] == "no"
		return out("")
	case len(a) == 6 && a[0] == "connection" && a[1] == "modify" && a[4] == "connection.autoconnect":
		k := f.conns[a[3]]
		if k == nil {
			return exit("no such connection")
		}
		k.autoconnect = a[5] == "yes"
		k.settings["connection.autoconnect"] = a[5]
		return out("")
	}
	f.t.Errorf("unhandled nmcli %q", line)
	return exit("unhandled")
}

func (f *fakeNM) stateWord(d string) string {
	if f.managedOff[d] {
		return "unmanaged"
	}
	for _, k := range f.conns {
		if k.device == d {
			return "connected"
		}
	}
	return "disconnected"
}

func (f *fakeNM) sortedUUIDs() []string {
	var us []string
	for u := range f.conns {
		us = append(us, u)
	}
	sort.Strings(us)
	return us
}

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (f *fakeNM) showLocked(k *fakeConn) string {
	var b strings.Builder
	set := map[string]string{
		"connection.id": k.name, "connection.uuid": k.uuid, "connection.type": k.typ,
		"connection.autoconnect": yn(k.autoconnect), "connection.autoconnect-priority": fmt.Sprint(k.priority),
	}
	for kk, v := range k.settings {
		if _, ok := set[kk]; !ok || kk == "connection.autoconnect" {
			set[kk] = v
		}
	}
	set["connection.autoconnect"] = yn(k.autoconnect)
	var keys []string
	for kk := range set {
		keys = append(keys, kk)
	}
	sort.Strings(keys)
	for _, kk := range keys {
		b.WriteString(kk + ":" + esc(set[kk]) + "\n")
	}
	return b.String()
}

// keyfileSettings renders what nmcli would show for a csd keyfile.
func keyfileSettings(k keyfile) map[string]string {
	m := map[string]string{
		"connection.interface-name":          k.Interface,
		"connection.autoconnect-retries":     "0 (forever)",
		"connection.metered":                 k.Metered,
		"802-11-wireless.ssid":               k.SSID,
		"802-11-wireless.mode":               "infrastructure",
		"802-11-wireless.hidden":             yn(k.Hidden),
		"802-11-wireless.cloned-mac-address": "",
		"ipv4.method":                        k.IPv4.Method,
		"ipv6.method":                        k.IPv6.Method,
	}
	if k.MAC != "default" {
		m["802-11-wireless.cloned-mac-address"] = k.MAC
	}
	switch k.Security {
	case SecWPA2:
		m["802-11-wireless-security.key-mgmt"] = "wpa-psk"
		m["802-11-wireless-security.psk-flags"] = "0 (none)"
	case SecWPA3:
		m["802-11-wireless-security.key-mgmt"] = "sae"
		m["802-11-wireless-security.psk-flags"] = "0 (none)"
	}
	if k.IPv4.Address.IsValid() {
		m["ipv4.addresses"] = k.IPv4.Address.String()
	}
	if k.IPv4.Gateway.IsValid() {
		m["ipv4.gateway"] = k.IPv4.Gateway.String()
	}
	var ds []string
	for _, d := range k.IPv4.DNS {
		ds = append(ds, d.String())
	}
	m["ipv4.dns"] = strings.Join(ds, ",")
	return m
}
