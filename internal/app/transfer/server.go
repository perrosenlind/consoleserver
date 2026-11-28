package transfer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ServerProtocol is a file-transfer server protocol.
type ServerProtocol string

const (
	SrvTFTP         ServerProtocol = "tftp"
	SrvHTTP         ServerProtocol = "http"
	SrvHTTPS        ServerProtocol = "https"
	SrvFTP          ServerProtocol = "ftp"           // plain; AUTH TLS offered if a cert is available
	SrvFTPS         ServerProtocol = "ftps"          // explicit TLS required
	SrvFTPSImplicit ServerProtocol = "ftps-implicit" // TLS from the first byte
	SrvSFTP         ServerProtocol = "sftp"          // SSH server: sftp subsystem + scp exec
)

// ServerUser is an account for authenticated protocols.
type ServerUser struct {
	Username       string   `json:"username"`
	PasswordRef    string   `json:"password_ref,omitempty"`    // CredentialProvider ref; Credential.Password is used
	AuthorizedKeys []string `json:"authorized_keys,omitempty"` // SSH authorized_keys lines
	ReadOnly       bool     `json:"read_only,omitempty"`
}

// ServerConfig configures one transfer service instance.
type ServerConfig struct {
	Name     string         `json:"name"`
	Protocol ServerProtocol `json:"protocol"`
	// Bind lists explicit "ip:port" listen addresses. Interfaces+Port is the
	// alternative: every address of each named interface on Port.
	Bind       []string `json:"bind,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"`
	Port       int      `json:"port,omitempty"`
	// AllowAllInterfaces must be set to listen on 0.0.0.0 / ::.
	AllowAllInterfaces bool `json:"allow_all_interfaces,omitempty"`

	// Root is the served directory relative to the files root ("" = whole root).
	Root string `json:"root,omitempty"`

	Persistent bool               `json:"persistent"`         // false = temporary
	Duration   contracts.Duration `json:"duration,omitempty"` // temporary lifetime; default 1h

	AllowUpload bool  `json:"allow_upload,omitempty"` // also governs delete/rename/mkdir
	UploadQuota int64 `json:"upload_quota,omitempty"` // bytes per run; 0 = unlimited
	MaxFileSize int64 `json:"max_file_size,omitempty"`

	Users     []ServerUser `json:"users,omitempty"`
	Anonymous bool         `json:"anonymous,omitempty"` // read-only access without credentials (ftp/http)
	Listing   bool         `json:"listing,omitempty"`   // http: directory listings

	TLSCertFile  string             `json:"tls_cert_file,omitempty"` // https/ftps; default self-signed persisted in StateDir
	TLSKeyFile   string             `json:"tls_key_file,omitempty"`
	PassivePorts [2]int             `json:"passive_ports,omitempty"` // ftp; default ephemeral
	IdleTimeout  contracts.Duration `json:"idle_timeout,omitempty"`  // default 5m
	MaxConns     int                `json:"max_conns,omitempty"`     // concurrent sessions; default 16
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Validate checks a config (bind addresses included) and fills defaults.
func (c *ServerConfig) Validate() error {
	inv := func(m string) error { return contracts.Errf(contracts.ErrInvalid, m) }
	if !nameRe.MatchString(c.Name) {
		return inv("name must match " + nameRe.String())
	}
	switch c.Protocol {
	case SrvTFTP, SrvHTTP, SrvHTTPS, SrvFTP, SrvFTPS, SrvFTPSImplicit, SrvSFTP:
	default:
		return inv("unsupported protocol")
	}
	if len(c.Bind) == 0 && len(c.Interfaces) == 0 {
		return inv("at least one bind address or interface is required")
	}
	if len(c.Bind) > 8 || len(c.Interfaces) > 8 {
		return inv("too many bind addresses")
	}
	for _, b := range c.Bind {
		if err := ValidateBind(b, c.AllowAllInterfaces); err != nil {
			return err
		}
	}
	if len(c.Interfaces) > 0 && (c.Port < 0 || c.Port > 65535) {
		return inv("invalid port")
	}
	if len(c.Interfaces) > 0 && c.Port == 0 {
		c.Port = DefaultServerPort(c.Protocol)
	}
	if _, err := files.CleanPath(c.Root); err != nil {
		return err
	}
	if c.UploadQuota < 0 || c.MaxFileSize < 0 {
		return inv("quota and max_file_size must be >= 0")
	}
	if !c.Persistent && c.Duration == 0 {
		c.Duration = contracts.Duration(time.Hour)
	}
	if c.Duration < 0 {
		return inv("duration must be > 0")
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = contracts.Duration(5 * time.Minute)
	}
	if c.MaxConns <= 0 {
		c.MaxConns = 16
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return inv("tls_cert_file and tls_key_file go together")
	}
	if p := c.PassivePorts; p != [2]int{} && (p[0] < 1024 || p[1] > 65535 || p[0] > p[1]) {
		return inv("passive_ports must be an ascending range within 1024-65535")
	}
	seen := map[string]bool{}
	for _, u := range c.Users {
		if u.Username == "" || strings.ContainsAny(u.Username, " :\n\r\x00") || seen[u.Username] {
			return inv("invalid or duplicate username")
		}
		seen[u.Username] = true
		if c.Protocol == SrvTFTP {
			return inv("tftp has no authentication; users are not allowed")
		}
		if u.PasswordRef == "" && len(u.AuthorizedKeys) == 0 {
			return inv("user " + u.Username + " needs password_ref or authorized_keys")
		}
		if len(u.AuthorizedKeys) > 0 && c.Protocol != SrvSFTP {
			return inv("authorized_keys only apply to sftp")
		}
	}
	if c.Protocol == SrvSFTP && len(c.Users) == 0 {
		return inv("sftp requires at least one user")
	}
	return nil
}

// DefaultServerPort returns the well-known port for a server protocol.
func DefaultServerPort(p ServerProtocol) int {
	switch p {
	case SrvTFTP:
		return 69
	case SrvHTTP:
		return 80
	case SrvHTTPS:
		return 443
	case SrvFTP, SrvFTPS:
		return 21
	case SrvFTPSImplicit:
		return 990
	case SrvSFTP:
		return 22
	}
	return 0
}

// ValidateBind checks an "ip:port" listen address. Host names and wildcard
// addresses are rejected (the latter unless allowAll).
func ValidateBind(addr string, allowAll bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return contracts.Errf(contracts.ErrInvalid, "bind address must be ip:port")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return contracts.Errf(contracts.ErrInvalid, "invalid bind port")
	}
	if host == "" {
		if !allowAll {
			return contracts.Errf(contracts.ErrInvalid, "empty bind host listens on all interfaces; set allow_all_interfaces")
		}
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return contracts.Errf(contracts.ErrInvalid, "bind host must be an IP address")
	}
	if ip.IsUnspecified() && !allowAll {
		return contracts.Errf(contracts.ErrInvalid, "binding all interfaces requires allow_all_interfaces")
	}
	return nil
}

// resolveBinds expands Bind and Interfaces+Port into listen addresses.
func resolveBinds(c ServerConfig, lookup Interfaces) ([]string, error) {
	out := append([]string(nil), c.Bind...)
	for _, name := range c.Interfaces {
		ips, err := lookup(name)
		if err != nil {
			return nil, err
		}
		n := 0
		for _, ip := range ips {
			if ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			out = append(out, net.JoinHostPort(ip.String(), strconv.Itoa(c.Port)))
			n++
		}
		if n == 0 {
			return nil, contracts.Errf(contracts.ErrUnavailable, "interface "+name+" has no usable address")
		}
	}
	return out, nil
}

// ServiceState is the run state of a service.
type ServiceState string

const (
	StateStopped ServiceState = "stopped"
	StateRunning ServiceState = "running"
	StateFailed  ServiceState = "failed"
)

// ServiceStatus is the public status of a service.
type ServiceStatus struct {
	Name          string         `json:"name"`
	Protocol      ServerProtocol `json:"protocol"`
	State         ServiceState   `json:"state"`
	Persistent    bool           `json:"persistent"`
	Listening     []string       `json:"listening,omitempty"`
	StartedAt     *time.Time     `json:"started_at,omitempty"`
	ExpiresAt     *time.Time     `json:"expires_at,omitempty"`
	Error         string         `json:"error,omitempty"`
	Downloads     int64          `json:"downloads"`
	Uploads       int64          `json:"uploads"`
	BytesUploaded int64          `json:"bytes_uploaded"`
	UploadQuota   int64          `json:"upload_quota,omitempty"`
	Config        ServerConfig   `json:"config"`
}

// Service is one running (or stopped) transfer server.
type Service interface {
	Name() string
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	Status() ServiceStatus
}

// deps are shared by all services of a manager.
type deps struct {
	filesRoot  string
	stateDir   string
	creds      CredentialProvider
	interfaces Interfaces
	log        *slog.Logger
	now        func() time.Time
}

// listener lifecycle shared by all protocol implementations.
type base struct {
	cfg  ServerConfig
	deps *deps
	impl interface {
		listen(ctx context.Context, addrs []string) ([]string, error)
		shutdown(ctx context.Context) error
	}

	mu        sync.Mutex
	state     ServiceState
	err       string
	listening []string
	startedAt *time.Time
	expiresAt *time.Time
	timer     *time.Timer

	root      *chroot
	quota     *Quota
	downloads atomic.Int64
	uploads   atomic.Int64
	sem       chan struct{}
}

func (b *base) Name() string { return b.cfg.Name }

func (b *base) Start(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == StateRunning {
		return nil
	}
	addrs, err := resolveBinds(b.cfg, b.deps.interfaces)
	if err != nil {
		b.state, b.err = StateFailed, err.Error()
		return err
	}
	for _, a := range addrs {
		if err := ValidateBind(a, b.cfg.AllowAllInterfaces); err != nil {
			b.state, b.err = StateFailed, err.Error()
			return err
		}
	}
	rel, _ := files.CleanPath(b.cfg.Root)
	dir := filepath.Join(b.deps.filesRoot, filepath.FromSlash(rel))
	r, err := os.OpenRoot(dir)
	if err != nil {
		b.state, b.err = StateFailed, "root: "+err.Error()
		return contracts.Errf(contracts.ErrNotFound, "service root not found")
	}
	b.root = &chroot{r: r}
	b.quota = NewQuota(b.cfg.UploadQuota)
	b.sem = make(chan struct{}, b.cfg.MaxConns)
	b.downloads.Store(0)
	b.uploads.Store(0)
	got, err := b.impl.listen(ctx, addrs)
	if err != nil {
		_ = b.impl.shutdown(ctx)
		r.Close()
		b.state, b.err = StateFailed, err.Error()
		return err
	}
	now := b.deps.now()
	b.state, b.err, b.listening, b.startedAt = StateRunning, "", got, &now
	b.expiresAt = nil
	if !b.cfg.Persistent {
		exp := now.Add(time.Duration(b.cfg.Duration))
		b.expiresAt = &exp
		b.timer = time.AfterFunc(time.Duration(b.cfg.Duration), func() {
			if b.deps.log != nil {
				b.deps.log.Info("temporary transfer service expired", "service", b.cfg.Name)
			}
			_ = b.Stop(context.Background())
		})
	}
	if b.deps.log != nil {
		b.deps.log.Info("transfer service started", "service", b.cfg.Name, "protocol", b.cfg.Protocol, "listen", got)
	}
	return nil
}

func (b *base) Stop(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state != StateRunning {
		return nil
	}
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	err := b.impl.shutdown(ctx)
	if b.root != nil {
		b.root.r.Close()
	}
	b.state, b.listening, b.expiresAt = StateStopped, nil, nil
	if b.deps.log != nil {
		b.deps.log.Info("transfer service stopped", "service", b.cfg.Name)
	}
	return err
}

func (b *base) Status() ServiceStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	cfg := b.cfg
	return ServiceStatus{Name: cfg.Name, Protocol: cfg.Protocol, State: b.state, Persistent: cfg.Persistent,
		Listening: append([]string(nil), b.listening...), StartedAt: b.startedAt, ExpiresAt: b.expiresAt,
		Error: b.err, Downloads: b.downloads.Load(), Uploads: b.uploads.Load(),
		BytesUploaded: b.quota.Used(), UploadQuota: cfg.UploadQuota, Config: cfg}
}

// acquire bounds concurrent sessions; false = limit reached.
func (b *base) acquire() bool {
	select {
	case b.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (b *base) release() { <-b.sem }

// authPassword checks username/password against configured users.
func (b *base) authPassword(ctx context.Context, user, pass string) (*ServerUser, bool) {
	for i := range b.cfg.Users {
		u := &b.cfg.Users[i]
		if u.Username != user || u.PasswordRef == "" || b.deps.creds == nil {
			continue
		}
		c, err := b.deps.creds.Credential(ctx, u.PasswordRef)
		if err != nil || c.Password == "" {
			return nil, false
		}
		if secureEqual(c.Password, pass) {
			return u, true
		}
		return nil, false
	}
	return nil, false
}

func (b *base) canWrite(u *ServerUser) bool {
	return b.cfg.AllowUpload && (u == nil || !u.ReadOnly)
}

// chroot is the sandboxed directory a service serves.
type chroot struct{ r *os.Root }

const partPrefix = ".csd-part-"

// rel maps a client path (absolute or relative to the chroot) to a
// root-relative path. Lexical ".." can never climb above the chroot; os.Root
// blocks symlink escapes.
func (c *chroot) rel(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", contracts.Errf(contracts.ErrInvalid, "invalid path")
	}
	p = strings.ReplaceAll(p, "\\", "/")
	r := strings.TrimPrefix(path.Clean("/"+p), "/")
	if r == "" {
		return ".", nil
	}
	if strings.HasPrefix(path.Base(r), partPrefix) {
		return "", contracts.Errf(contracts.ErrNotFound, "no such file")
	}
	return r, nil
}

// hidden reports names never shown in listings.
func hidden(name string) bool {
	return strings.HasPrefix(name, partPrefix) || name == ".csd-tmp" || name == ".csd-trash"
}

// upload is an in-progress atomic upload.
type upload struct {
	c     *chroot
	f     *os.File
	tmp   string
	final string
	qw    *quotaWriter
	done  bool
}

func (c *chroot) create(rel string, maxSize int64, q *Quota) (*upload, error) {
	if rel == "." {
		return nil, contracts.Errf(contracts.ErrInvalid, "invalid file name")
	}
	if fi, err := c.r.Lstat(rel); err == nil && (fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0) {
		return nil, contracts.Errf(contracts.ErrInvalid, "target is a directory or link")
	}
	tmp := path.Join(path.Dir(rel), partPrefix+randHex(6))
	f, err := c.r.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	return &upload{c: c, f: f, tmp: tmp, final: rel, qw: &quotaWriter{w: f, q: q, max: maxSize}}, nil
}

func (u *upload) Write(p []byte) (int, error) { return u.qw.Write(p) }

// WriteAt supports SFTP random-offset writes (quota by highest offset).
func (u *upload) WriteAt(p []byte, off int64) (int, error) {
	end := off + int64(len(p))
	if u.qw.max > 0 && end > u.qw.max {
		return 0, errFileTooLarge
	}
	if grow := end - u.qw.written; grow > 0 {
		if err := u.qw.q.Reserve(grow); err != nil {
			return 0, err
		}
		u.qw.written = end
	}
	return u.f.WriteAt(p, off)
}

// Commit fsyncs and renames into place.
func (u *upload) Commit() error {
	if u.done {
		return nil
	}
	u.done = true
	if err := u.f.Sync(); err != nil {
		u.f.Close()
		_ = u.c.r.Remove(u.tmp)
		return err
	}
	if err := u.f.Close(); err != nil {
		_ = u.c.r.Remove(u.tmp)
		return err
	}
	if err := u.c.r.Rename(u.tmp, u.final); err != nil {
		_ = u.c.r.Remove(u.tmp)
		return err
	}
	return nil
}

// Abort discards the upload.
func (u *upload) Abort() {
	if u.done {
		return
	}
	u.done = true
	u.f.Close()
	_ = u.c.r.Remove(u.tmp)
	// Failed uploads do not consume quota.
	if u.qw.written > 0 {
		_ = u.qw.q.Reserve(-u.qw.written)
	}
}

// ConfigStore persists persistent service configs.
type ConfigStore interface {
	LoadServers() ([]ServerConfig, error)
	SaveServers([]ServerConfig) error
}

// FileConfigStore stores configs as JSON at Path (atomic replace).
type FileConfigStore struct{ Path string }

func (s FileConfigStore) LoadServers() ([]ServerConfig, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ServerConfig
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s FileConfigStore) SaveServers(c []ServerConfig) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o750); err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

// ManagerConfig configures a ServiceManager.
type ManagerConfig struct {
	FilesRoot   string // /var/lib/csd/files
	StateDir    string // host keys / self-signed certs, e.g. /var/lib/csd/transfer
	Creds       CredentialProvider
	Interfaces  Interfaces
	Store       ConfigStore // optional persistence of persistent configs
	Log         *slog.Logger
	Now         func() time.Time
	MaxServices int // default 16
}

// ServiceManager owns all transfer services.
type ServiceManager struct {
	deps  *deps
	store ConfigStore
	max   int
	mu    sync.Mutex
	svcs  map[string]Service
}

// NewServiceManager returns an empty manager.
func NewServiceManager(cfg ManagerConfig) (*ServiceManager, error) {
	if cfg.FilesRoot == "" || cfg.StateDir == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "files root and state dir are required")
	}
	if cfg.Interfaces == nil {
		cfg.Interfaces = SystemInterfaces
	}
	if cfg.Now == nil {
		cfg.Now = contracts.Now
	}
	if cfg.MaxServices <= 0 {
		cfg.MaxServices = 16
	}
	d := &deps{filesRoot: cfg.FilesRoot, stateDir: cfg.StateDir, creds: cfg.Creds, interfaces: cfg.Interfaces,
		log: cfg.Log, now: cfg.Now}
	return &ServiceManager{deps: d, store: cfg.Store, max: cfg.MaxServices, svcs: map[string]Service{}}, nil
}

func (m *ServiceManager) newService(c ServerConfig) Service {
	b := &base{cfg: c, deps: m.deps, state: StateStopped}
	switch c.Protocol {
	case SrvTFTP:
		b.impl = &tftpServer{b: b}
	case SrvHTTP, SrvHTTPS:
		b.impl = &httpServer{b: b}
	case SrvFTP, SrvFTPS, SrvFTPSImplicit:
		b.impl = &ftpServer{b: b}
	case SrvSFTP:
		b.impl = &sshServer{b: b}
	}
	return b
}

// Create registers a service and, when start is true, starts it.
func (m *ServiceManager) Create(ctx context.Context, c ServerConfig, start bool) (ServiceStatus, error) {
	if err := c.Validate(); err != nil {
		return ServiceStatus{}, err
	}
	m.mu.Lock()
	if _, ok := m.svcs[c.Name]; ok {
		m.mu.Unlock()
		return ServiceStatus{}, contracts.Errf(contracts.ErrConflict, "service exists")
	}
	if len(m.svcs) >= m.max {
		m.mu.Unlock()
		return ServiceStatus{}, contracts.Errf(contracts.ErrResourceLimit, "too many services")
	}
	s := m.newService(c)
	m.svcs[c.Name] = s
	m.mu.Unlock()
	if err := m.persist(); err != nil {
		return s.Status(), err
	}
	if start {
		if err := s.Start(ctx); err != nil {
			return s.Status(), err
		}
	}
	return s.Status(), nil
}

func (m *ServiceManager) get(name string) (Service, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.svcs[name]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "service not found")
	}
	return s, nil
}

// Start starts a registered service.
func (m *ServiceManager) Start(ctx context.Context, name string) (ServiceStatus, error) {
	s, err := m.get(name)
	if err != nil {
		return ServiceStatus{}, err
	}
	err = s.Start(ctx)
	return s.Status(), err
}

// Stop stops a registered service.
func (m *ServiceManager) Stop(ctx context.Context, name string) (ServiceStatus, error) {
	s, err := m.get(name)
	if err != nil {
		return ServiceStatus{}, err
	}
	err = s.Stop(ctx)
	return s.Status(), err
}

// Delete stops and removes a service.
func (m *ServiceManager) Delete(ctx context.Context, name string) error {
	s, err := m.get(name)
	if err != nil {
		return err
	}
	_ = s.Stop(ctx)
	m.mu.Lock()
	delete(m.svcs, name)
	m.mu.Unlock()
	return m.persist()
}

// Get returns one service status.
func (m *ServiceManager) Get(name string) (ServiceStatus, error) {
	s, err := m.get(name)
	if err != nil {
		return ServiceStatus{}, err
	}
	return s.Status(), nil
}

// List returns all statuses sorted by name.
func (m *ServiceManager) List() []ServiceStatus {
	m.mu.Lock()
	svcs := make([]Service, 0, len(m.svcs))
	for _, s := range m.svcs {
		svcs = append(svcs, s)
	}
	m.mu.Unlock()
	out := make([]ServiceStatus, 0, len(svcs))
	for _, s := range svcs {
		out = append(out, s.Status())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// PersistentConfigs returns the configs of persistent services.
func (m *ServiceManager) PersistentConfigs() []ServerConfig {
	var out []ServerConfig
	for _, s := range m.List() {
		if s.Persistent {
			out = append(out, s.Config)
		}
	}
	return out
}

func (m *ServiceManager) persist() error {
	if m.store == nil {
		return nil
	}
	return m.store.SaveServers(m.PersistentConfigs())
}

// Restore loads persisted configs from the store and starts them (boot).
// Failures are reported per service but do not stop the others.
func (m *ServiceManager) Restore(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	cfgs, err := m.store.LoadServers()
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range cfgs {
		c.Persistent = true
		if _, err := m.Create(ctx, c, true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Close stops every service.
func (m *ServiceManager) Close(ctx context.Context) {
	m.mu.Lock()
	svcs := make([]Service, 0, len(m.svcs))
	for _, s := range m.svcs {
		svcs = append(svcs, s)
	}
	m.mu.Unlock()
	for _, s := range svcs {
		_ = s.Stop(ctx)
	}
}

// copyCtx copies with cancellation checks.
func copyCtx(ctx context.Context, w io.Writer, r io.Reader) (int64, error) {
	return io.Copy(w, &meterReader{ctx: ctx, r: r})
}
