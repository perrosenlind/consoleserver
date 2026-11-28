package configmgmt

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ---- scripted fake broker ----------------------------------------------

// simTerm is a simulated device CLI attached to one session.
type simTerm interface {
	Input(b []byte) []byte
}

type sentRec struct {
	at     time.Time
	data   string
	client string
}

type fakeSess struct {
	s     contracts.Session
	term  simTerm
	subs  map[*fakeSub]struct{}
	sends []sentRec
	// hooks
	gapAfterBytes int // emit a gap event once this many RX bytes were sent (0 = never)
	rxBytes       int
	gapDone       bool
	echoTX        bool // emit DirTX copies (default true)
}

type fakeSub struct {
	ch     chan contracts.Frame
	b      *fakeBroker
	sid    string
	closed bool
	lost   uint64
}

func (s *fakeSub) Frames() <-chan contracts.Frame { return s.ch }
func (s *fakeSub) Close() error {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	if sess, ok := s.b.sessions[s.sid]; ok {
		delete(sess.subs, s)
	}
	s.closed = true
	return nil
}

type fakeBroker struct {
	mu       sync.Mutex
	sessions map[string]*fakeSess
	seq      uint64
	chunk    int
	subCap   int
	// injected failures
	setTXErr  error
	attachErr error
	sendErr   func(sid, data string) error
	modeCalls []string
}

func newFakeBroker() *fakeBroker {
	return &fakeBroker{sessions: map[string]*fakeSess{}, chunk: 37, subCap: 1 << 14}
}

func (b *fakeBroker) add(id string, kind contracts.SessionKind, term simTerm) *fakeSess {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := &fakeSess{
		s:    contracts.Session{ID: id, Kind: kind, Target: "tgt-" + id, Title: id, State: contracts.SessionActive, TXMode: contracts.TXShared, CreatedAt: contracts.Now()},
		term: term, subs: map[*fakeSub]struct{}{}, echoTX: true,
	}
	b.sessions[id] = s
	return s
}

func (b *fakeBroker) sess(id string) (*fakeSess, error) {
	s, ok := b.sessions[id]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "no session "+id)
	}
	return s, nil
}

func (b *fakeBroker) ListSessions(context.Context) ([]contracts.Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []contracts.Session
	for _, s := range b.sessions {
		out = append(out, s.s)
	}
	return out, nil
}

func (b *fakeBroker) GetSession(_ context.Context, id string) (contracts.Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, err := b.sess(id)
	if err != nil {
		return contracts.Session{}, err
	}
	return s.s, nil
}

func (b *fakeBroker) OpenSession(context.Context, contracts.OpenSessionRequest) (contracts.Session, error) {
	return contracts.Session{}, contracts.Errf(contracts.ErrInvalid, "not supported")
}
func (b *fakeBroker) CloseSession(context.Context, string, contracts.Principal) error { return nil }

func (b *fakeBroker) Attach(_ context.Context, id string, _ contracts.Principal, _ uint64, _ bool) (contracts.Subscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.attachErr != nil {
		return nil, b.attachErr
	}
	s, err := b.sess(id)
	if err != nil {
		return nil, err
	}
	sub := &fakeSub{ch: make(chan contracts.Frame, b.subCap), b: b, sid: id}
	s.subs[sub] = struct{}{}
	return sub, nil
}

// emitLocked delivers a frame to all subscribers without blocking.
func (b *fakeBroker) emitLocked(s *fakeSess, f contracts.Frame) {
	b.seq++
	f.Seq = b.seq
	f.TS = time.Now().UnixNano()
	for sub := range s.subs {
		if sub.lost > 0 {
			select {
			case sub.ch <- contracts.Frame{Seq: f.Seq, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap, Count: sub.lost}}:
				sub.lost = 0
			default:
				sub.lost++
				continue
			}
		}
		select {
		case sub.ch <- f:
		default:
			sub.lost++
		}
	}
}

func (b *fakeBroker) Send(_ context.Context, id string, req contracts.TXRequest) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, err := b.sess(id)
	if err != nil {
		return err
	}
	if s.s.TXMode == contracts.TXReadOnly || s.s.TXMode == contracts.TXExclusive && s.s.TXOwner != req.Principal.ClientID {
		return contracts.Errf(contracts.ErrTXDenied, "tx denied")
	}
	if b.sendErr != nil {
		if err := b.sendErr(id, string(req.Data)); err != nil {
			return err
		}
	}
	s.sends = append(s.sends, sentRec{at: time.Now(), data: string(req.Data), client: req.Principal.ClientID})
	if s.echoTX {
		b.emitLocked(s, contracts.Frame{Dir: contracts.DirTX, Source: req.Principal.Source, Client: req.Principal.ClientID, Data: append([]byte(nil), req.Data...)})
	}
	out := s.term.Input(req.Data)
	for len(out) > 0 {
		n := min(b.chunk, len(out))
		if s.gapAfterBytes > 0 && !s.gapDone && s.rxBytes+n > s.gapAfterBytes {
			s.gapDone = true
			for sub := range s.subs {
				sub.lost++
			}
		}
		b.emitLocked(s, contracts.Frame{Dir: contracts.DirRX, Data: append([]byte(nil), out[:n]...)})
		s.rxBytes += n
		out = out[n:]
	}
	return nil
}

func (b *fakeBroker) event(id string, ev contracts.SessionEventType) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, _ := b.sess(id)
	b.emitLocked(s, contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: ev}})
}

func (b *fakeBroker) Resize(context.Context, string, int, int) error { return nil }

func (b *fakeBroker) SetTXMode(_ context.Context, id string, mode contracts.TXMode, owner string, _ contracts.Principal) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.setTXErr != nil {
		return b.setTXErr
	}
	s, err := b.sess(id)
	if err != nil {
		return err
	}
	s.s.TXMode, s.s.TXOwner = mode, owner
	b.modeCalls = append(b.modeCalls, fmt.Sprintf("%s:%s:%s", id, mode, owner))
	return nil
}

func (b *fakeBroker) AcquireConfigLock(context.Context, string, contracts.Principal, time.Duration) (contracts.Lease, error) {
	return contracts.Lease{}, nil
}
func (b *fakeBroker) HeartbeatConfigLock(context.Context, string, contracts.Principal) (contracts.Lease, error) {
	return contracts.Lease{}, nil
}
func (b *fakeBroker) ReleaseConfigLock(context.Context, string, contracts.Principal) error {
	return nil
}
func (b *fakeBroker) ForceReleaseConfigLock(context.Context, string, contracts.Principal) error {
	return nil
}
func (b *fakeBroker) ForceTakeoverConfigLock(context.Context, string, contracts.Principal, time.Duration) (contracts.Lease, error) {
	return contracts.Lease{}, nil
}
func (b *fakeBroker) ApplySettings(context.Context, string, contracts.SerialSettings, contracts.Principal) error {
	return nil
}
func (b *fakeBroker) SetLines(context.Context, string, contracts.ModemLines, contracts.Principal) error {
	return nil
}
func (b *fakeBroker) SendBreak(context.Context, string, time.Duration, contracts.Principal) error {
	return nil
}
func (b *fakeBroker) SetLogging(context.Context, string, bool, contracts.Principal) error { return nil }
func (b *fakeBroker) AddBookmark(context.Context, string, string, contracts.Principal) (contracts.Bookmark, error) {
	return contracts.Bookmark{}, nil
}

// sent returns the data sent to a session (joined), and the per-call list.
func (b *fakeBroker) sent(id string) []sentRec {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]sentRec(nil), b.sessions[id].sends...)
}

func (b *fakeBroker) sentText(id string) string {
	var sb strings.Builder
	for _, r := range b.sent(id) {
		sb.WriteString(r.data)
	}
	return sb.String()
}

func (b *fakeBroker) session(id string) contracts.Session {
	s, _ := b.GetSession(context.Background(), id)
	return s
}

// ---- line-oriented CLI simulator base -------------------------------------

type lineSim struct {
	inbuf    []byte
	onLine   func(line string) string
	onKey    func(c byte) (string, bool) // pending interaction (pager/confirm); true = consumed
	noEcho   bool
	mute     bool // produce no output at all
	rawCtrlD func() string
}

func (l *lineSim) input(b []byte) []byte {
	if l.mute {
		return nil
	}
	var out strings.Builder
	for _, c := range b {
		if l.onKey != nil {
			if s, ok := l.onKey(c); ok {
				out.WriteString(s)
				continue
			}
		}
		switch c {
		case '\r':
			out.WriteString("\r\n")
			line := string(l.inbuf)
			l.inbuf = l.inbuf[:0]
			out.WriteString(l.onLine(line))
		case '\n':
		case 0x04:
			if l.rawCtrlD != nil {
				out.WriteString(l.rawCtrlD())
			}
		case 0x03:
			l.inbuf = l.inbuf[:0]
			out.WriteString("^C\r\n")
			out.WriteString(l.onLine(""))
		default:
			if !l.noEcho {
				out.WriteByte(c)
			}
			l.inbuf = append(l.inbuf, c)
		}
	}
	return []byte(out.String())
}

// pager paginates lines and installs an onKey handler for continuation.
type pager struct {
	l       *lineSim
	more    string // pager prompt
	erase   string // emitted on continue
	perPage int
}

func (p pager) page(lines []string, tail string) string {
	if len(lines) <= p.perPage {
		return strings.Join(lines, "\r\n") + "\r\n" + tail
	}
	head := strings.Join(lines[:p.perPage], "\r\n") + "\r\n" + p.more
	rest := lines[p.perPage:]
	p.l.onKey = func(c byte) (string, bool) {
		p.l.onKey = nil
		if c == 'q' || c == 0x03 {
			return "\r\n" + tail, true
		}
		return p.erase + p.page(rest, tail), true
	}
	return head
}

// ---- Cisco IOS simulator ------------------------------------------------

type ciscoDev struct {
	mu          sync.Mutex
	hostname    string
	running     []string // without trailing "end"
	flash       map[string][]string
	rejectLine  func(line string) bool
	showFails   bool // "show running-config" errors
	ignorePager bool // terminal length 0 has no effect
}

func newCiscoDev() *ciscoDev {
	return &ciscoDev{hostname: "R1", flash: map[string][]string{}, running: []string{
		"!",
		"! Last configuration change at 10:00:00 UTC Mon Nov 2 2026",
		"!",
		"version 15.2",
		"service timestamps debug datetime msec",
		"hostname R1",
		"!",
		"enable secret 5 $1$abcd$EXAMPLEHASHxxxxxxxx",
		"!",
		"interface GigabitEthernet0/0",
		" description uplink",
		" ip address 192.0.2.1 255.255.255.0",
		"!",
		"interface GigabitEthernet0/1",
		" ip address 198.51.100.1 255.255.255.0",
		" shutdown",
		"!",
		"ip route 0.0.0.0 0.0.0.0 192.0.2.254",
		"!",
		"snmp-server community s3cr3t RO",
		"!",
		"line con 0",
		" logging synchronous",
		"line vty 0 4",
		" transport input ssh",
		"!",
	}}
}

func (d *ciscoDev) snapshot() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.running...)
}

type ciscoTerm struct {
	d         *ciscoDev
	l         lineSim
	mode      string // exec | config | config-if
	pagingOff bool
	curIf     string
}

func newCiscoTerm(d *ciscoDev) *ciscoTerm {
	t := &ciscoTerm{d: d, mode: "exec"}
	t.l.onLine = t.line
	return t
}

func (t *ciscoTerm) Input(b []byte) []byte {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	return t.l.input(b)
}

func (t *ciscoTerm) prompt() string {
	switch t.mode {
	case "config":
		return t.d.hostname + "(config)#"
	case "config-if":
		return t.d.hostname + "(config-if)#"
	}
	return t.d.hostname + "#"
}

const ciscoInvalid = "                 ^\r\n% Invalid input detected at '^' marker.\r\n\r\n"

func (t *ciscoTerm) line(line string) string {
	ln := strings.TrimSpace(line)
	p := t.prompt
	if ln == "" {
		return p()
	}
	if t.mode == "exec" {
		switch {
		case ln == "terminal length 0":
			if !t.d.ignorePager {
				t.pagingOff = true
			}
			return p()
		case ln == "terminal width 0":
			return p()
		case ln == "show running-config":
			if t.d.showFails {
				return ciscoInvalid + p()
			}
			body := append([]string{"Building configuration...", "", fmt.Sprintf("Current configuration : %d bytes", 1234)}, t.d.running...)
			body = append(body, "end", "")
			if t.pagingOff {
				return strings.Join(body, "\r\n") + "\r\n" + p()
			}
			pg := pager{l: &t.l, more: " --More-- ", erase: "\b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\b", perPage: 8}
			return pg.page(body, p())
		case strings.HasPrefix(ln, "show running-config | include "):
			pat := strings.TrimPrefix(ln, "show running-config | include ")
			var out []string
			for _, r := range t.d.running {
				if strings.Contains(r, pat) {
					out = append(out, r)
				}
			}
			if len(out) == 0 {
				return p()
			}
			return strings.Join(out, "\r\n") + "\r\n" + p()
		case ln == "configure terminal":
			t.mode = "config"
			return "Enter configuration commands, one per line.  End with CNTL/Z.\r\n" + p()
		case strings.HasPrefix(ln, "copy running-config flash:"):
			name := strings.TrimPrefix(ln, "copy running-config flash:")
			t.l.onKey = func(c byte) (string, bool) {
				if c != '\r' {
					return "", false
				}
				t.l.onKey = nil
				t.d.flash[name] = append([]string(nil), t.d.running...)
				return "\r\n1234 bytes copied in 0.512 secs (2410 bytes/sec)\r\n" + p(), true
			}
			return "Destination filename [" + name + "]? "
		case strings.HasPrefix(ln, "configure replace flash:") && strings.HasSuffix(ln, " force"):
			name := strings.TrimSuffix(strings.TrimPrefix(ln, "configure replace flash:"), " force")
			f, ok := t.d.flash[name]
			if !ok {
				return "%Error opening flash:" + name + " (File not found)\r\n" + p()
			}
			t.d.running = append([]string(nil), f...)
			return "Total number of passes: 1\r\nRollback Done\r\n\r\n" + p()
		case ln == "write memory":
			return "Building configuration...\r\n[OK]\r\n" + p()
		}
		return ciscoInvalid + p()
	}
	// config modes
	switch {
	case ln == "end":
		t.mode = "exec"
		return p()
	case ln == "exit":
		if t.mode == "config-if" {
			t.mode = "config"
		} else {
			t.mode = "exec"
		}
		return p()
	}
	if t.d.rejectLine != nil && t.d.rejectLine(ln) {
		return ciscoInvalid + p()
	}
	if strings.HasPrefix(ln, "interface ") {
		t.mode, t.curIf = "config-if", ln
		t.add(ln)
		return p()
	}
	if t.mode == "config-if" && !strings.HasPrefix(line, " ") {
		line = " " + ln
	}
	if strings.HasPrefix(ln, "no ") {
		target := strings.TrimPrefix(ln, "no ")
		for i, r := range t.d.running {
			if strings.TrimSpace(r) == target {
				t.d.running = append(t.d.running[:i], t.d.running[i+1:]...)
				break
			}
		}
		return p()
	}
	t.add(line)
	return p()
}

func (t *ciscoTerm) add(line string) {
	for _, r := range t.d.running {
		if r == line {
			return
		}
	}
	t.d.running = append(t.d.running, line)
}

// ---- FortiGate simulator ----------------------------------------------------

type fortiDev struct {
	mu          sync.Mutex
	hostname    string
	config      []string
	applied     []string
	rejectLine  func(line string) bool
	ignorePager bool
}

func newFortiDev() *fortiDev {
	return &fortiDev{hostname: "FGT-LAB-A", config: []string{
		"#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:vdom=0:user=admin",
		"#conf_file_ver=1234567890",
		"#buildno=1517",
		"#global_vdom=1",
		"config system global",
		"    set admin-sport 443",
		"    set alias \"FGT60F\"",
		"    set hostname \"FGT-LAB-A\"",
		"    set timezone 04",
		"end",
		"config system interface",
		"    edit \"wan1\"",
		"        set vdom \"root\"",
		"        set ip 192.0.2.10 255.255.255.0",
		"        set allowaccess ping https ssh",
		"        set type physical",
		"    next",
		"    edit \"internal\"",
		"        set vdom \"root\"",
		"        set ip 198.51.100.1 255.255.255.0",
		"    next",
		"end",
		"config system admin",
		"    edit \"admin\"",
		"        set password ENC SH2EXAMPLEEXAMPLEEXAMPLE=",
		"    next",
		"end",
		"config router static",
		"    edit 1",
		"        set gateway 192.0.2.254",
		"        set device \"wan1\"",
		"    next",
		"end",
	}}
}

type fortiTerm struct {
	d         *fortiDev
	l         lineSim
	stack     []string
	isCfg     []bool
	pagingOff bool
}

func newFortiTerm(d *fortiDev) *fortiTerm {
	t := &fortiTerm{d: d}
	t.l.onLine = t.line
	return t
}

func (t *fortiTerm) Input(b []byte) []byte {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	return t.l.input(b)
}

func (t *fortiTerm) prompt() string {
	if len(t.stack) == 0 {
		return t.d.hostname + " # "
	}
	return t.d.hostname + " (" + t.stack[len(t.stack)-1] + ") # "
}

func (t *fortiTerm) line(line string) string {
	ln := strings.TrimSpace(line)
	p := t.prompt
	if ln == "" {
		return p()
	}
	if t.d.rejectLine != nil && t.d.rejectLine(ln) {
		w := strings.Fields(ln)
		return "command parse error before '" + w[len(w)-1] + "'\r\nCommand fail. Return code -61\r\n" + p()
	}
	f := strings.Fields(ln)
	switch {
	case len(t.stack) == 0 && ln == "show full-configuration":
		body := append([]string{}, t.d.config...)
		if t.pagingOff {
			return "\x1b[0m" + strings.Join(body, "\r\n") + "\r\n\r\n" + p()
		}
		pg := pager{l: &t.l, more: "--More-- ", erase: "\r          \r\x1b[K", perPage: 7}
		return "\x1b[0m" + pg.page(body, "\r\n"+p())
	case len(t.stack) == 0 && ln == "get system status":
		return "Version: FortiGate-60F v7.2.5,build1517,230606 (GA.F)\r\nSerial-Number: FGT60FTK00000001\r\nHostname: " + t.d.hostname + "\r\n" + p()
	case f[0] == "config" && len(f) >= 2:
		t.stack = append(t.stack, f[len(f)-1])
		t.isCfg = append(t.isCfg, true)
	case f[0] == "edit" && len(f) == 2 && len(t.stack) > 0:
		t.stack = append(t.stack, strings.Trim(f[1], `"`))
		t.isCfg = append(t.isCfg, false)
	case f[0] == "next" && len(t.stack) > 0 && !t.isCfg[len(t.isCfg)-1]:
		t.stack, t.isCfg = t.stack[:len(t.stack)-1], t.isCfg[:len(t.isCfg)-1]
	case f[0] == "end" && len(t.stack) > 0:
		// "end" closes the innermost config block, including open edits.
		for len(t.stack) > 0 {
			cfg := t.isCfg[len(t.isCfg)-1]
			t.stack, t.isCfg = t.stack[:len(t.stack)-1], t.isCfg[:len(t.isCfg)-1]
			if cfg {
				break
			}
		}
	case (f[0] == "set" || f[0] == "unset") && len(t.stack) > 0:
		if t.stack[len(t.stack)-1] == "console" && ln == "set output standard" {
			if !t.d.ignorePager {
				t.pagingOff = true
			}
			return p()
		}
	case len(t.stack) == 0:
		return "Unknown action 0\r\nCommand fail. Return code -1\r\n" + p()
	default:
		return "command parse error before '" + f[0] + "'\r\nCommand fail. Return code -61\r\n" + p()
	}
	t.d.applied = append(t.d.applied, ln)
	return p()
}

// ---- other fakes ----------------------------------------------------------

type fakeSessions struct {
	m map[string][]contracts.Session
}

func (f *fakeSessions) SessionsForDevice(_ context.Context, id string) ([]contracts.Session, error) {
	if s, ok := f.m[id]; ok {
		return s, nil
	}
	return nil, contracts.Errf(contracts.ErrNotFound, "unknown device")
}

type fakeTools struct {
	recv int
	err  error
	n    int
	mu   sync.Mutex
}

func (f *fakeTools) Ping(_ context.Context, target string, count int, _ time.Duration) (PingResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	if f.err != nil {
		return PingResult{}, f.err
	}
	return PingResult{Sent: count, Received: f.recv}, nil
}

type fakeApprovals struct {
	mu   sync.Mutex
	m    map[string]contracts.Approval
	n    int
	rerr error
}

func (f *fakeApprovals) Request(_ context.Context, a contracts.Approval) (contracts.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rerr != nil {
		return a, f.rerr
	}
	f.n++
	a.ID = fmt.Sprintf("apr-%d", f.n)
	if f.m == nil {
		f.m = map[string]contracts.Approval{}
	}
	f.m[a.ID] = a
	return a, nil
}

func (f *fakeApprovals) Get(_ context.Context, id string) (contracts.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.m[id]
	if !ok {
		return a, contracts.Errf(contracts.ErrNotFound, "no approval")
	}
	return a, nil
}

func (f *fakeApprovals) set(id string, st contracts.ApprovalState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.m[id]
	a.State = st
	f.m[id] = a
}

type fakeEvents struct {
	mu sync.Mutex
	ev []contracts.Event
}

func (f *fakeEvents) Emit(_ context.Context, e contracts.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ev = append(f.ev, e)
}

func (f *fakeEvents) types() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, e := range f.ev {
		out = append(out, e.Type)
	}
	return out
}

type fakeDevices struct{ m map[string]contracts.Device }

func (f fakeDevices) GetDevice(_ context.Context, id string) (contracts.Device, error) {
	d, ok := f.m[id]
	if !ok {
		return d, contracts.Errf(contracts.ErrNotFound, "no device")
	}
	return d, nil
}
