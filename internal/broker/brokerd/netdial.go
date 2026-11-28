package brokerd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/netterm"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// ProfileBody is the JSON body of an ssh_profiles / telnet_profiles row as
// far as the broker uses it (secrets are references resolved by the app and
// passed as OpenSessionRequest.Credentials, ADR-011).
type ProfileBody struct {
	Host           string             `json:"host"`
	Port           int                `json:"port,omitempty"`
	Username       string             `json:"username,omitempty"`
	BindAddress    string             `json:"bind_address,omitempty"`
	Term           string             `json:"term,omitempty"`
	ConnectTimeout contracts.Duration `json:"connect_timeout,omitempty"`
	HostKeys       []string           `json:"host_keys,omitempty"` // pinned authorized_keys lines
}

// resolved is a dial target.
type resolved struct {
	profile   netterm.Profile
	profileID string   // "" = ad-hoc target
	pinned    []string // pinned host keys
}

// netDialer opens SSH/Telnet endpoints for sessions. Profiles come from
// the DB (target = profile id or name); OpenSessionRequest.Connection
// overrides them; otherwise the target is parsed as [user@]host[:port].
type netDialer struct {
	db       *db.DB // nil: no profiles
	hostKeys netterm.HostKeyPolicy
	log      *slog.Logger
	dial     netterm.DialFunc // test hook
}

func (d *netDialer) table(kind contracts.SessionKind) string {
	if kind == contracts.KindTelnet {
		return db.TableTelnetProfiles
	}
	return db.TableSSHProfiles
}

func (d *netDialer) resolve(ctx context.Context, req contracts.OpenSessionRequest) (resolved, error) {
	var r resolved
	if c := req.Connection; c != nil {
		if c.Host == "" {
			return r, contracts.Errf(contracts.ErrInvalid, "connection.host required")
		}
		r.profile = netterm.Profile{Host: c.Host, Port: c.Port, LocalAddr: c.BindAddress, Term: c.Options["term"]}
		r.pinned = c.HostKeys
		if req.Credentials != nil {
			r.profile.Username = req.Credentials.Username
		}
		if prof, ok, err := d.lookup(ctx, req.Kind, req.Target); err == nil && ok {
			r.profileID = prof.ID
		}
		return r, nil
	}
	if doc, ok, err := d.lookup(ctx, req.Kind, req.Target); err != nil {
		return r, err
	} else if ok {
		var b ProfileBody
		if err := doc.Decode(&b); err != nil {
			return r, contracts.Errf(contracts.ErrInvalid, "profile "+doc.ID+": "+err.Error())
		}
		if !doc.Enabled {
			return r, contracts.Errf(contracts.ErrInvalid, "profile "+doc.Name+" is disabled")
		}
		r.profile = netterm.Profile{Host: b.Host, Port: b.Port, Username: b.Username, LocalAddr: b.BindAddress, Term: b.Term,
			ConnectTimeout: time.Duration(b.ConnectTimeout)}
		r.profileID, r.pinned = doc.ID, b.HostKeys
		return r, nil
	}
	p, err := netterm.ParseTarget(req.Kind, req.Target)
	r.profile = p
	return r, err
}

// lookup finds a profile document by id or name.
func (d *netDialer) lookup(ctx context.Context, kind contracts.SessionKind, target string) (db.Doc, bool, error) {
	if d.db == nil || target == "" {
		return db.Doc{}, false, nil
	}
	repo, err := d.db.Docs(d.table(kind))
	if err != nil {
		return db.Doc{}, false, err
	}
	doc, err := repo.Get(ctx, target)
	if db.IsNotFound(err) {
		doc, err = repo.GetByName(ctx, target)
	}
	if db.IsNotFound(err) {
		return db.Doc{}, false, nil
	}
	if err != nil {
		return db.Doc{}, false, err
	}
	return doc, true, nil
}

// Dial implements session.NetDialer.
func (d *netDialer) Dial(ctx context.Context, req contracts.OpenSessionRequest) (backend.Endpoint, error) {
	r, err := d.resolve(ctx, req)
	if err != nil {
		return nil, err
	}
	if req.Kind == contracts.KindTelnet {
		return netterm.DialTelnet(ctx, netterm.TelnetOptions{Profile: r.profile, Cols: req.Cols, Rows: req.Rows, Logger: d.log, Dial: d.dial})
	}
	hk := d.hostKeys
	if len(r.pinned) > 0 {
		if hk, err = pinnedKeys(r.pinned); err != nil {
			return nil, err
		}
	}
	return netterm.DialSSH(ctx, netterm.SSHOptions{Profile: r.profile, Kind: req.Kind, Target: req.Target,
		Creds: requestCreds{req.Credentials}, HostKeys: hk, Cols: req.Cols, Rows: req.Rows, Logger: d.log, Dial: d.dial})
}

// LogKey derives the log owner key (ADR-015): "<kind>-<profile-id>" for a
// stored profile, "adhoc-<kind>-<sha256(host:port)[:12]>" otherwise.
func (d *netDialer) LogKey(req contracts.OpenSessionRequest) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, err := d.resolve(ctx, req)
	if err != nil {
		return ""
	}
	if r.profileID != "" {
		return string(req.Kind) + "-" + r.profileID
	}
	port := r.profile.Port
	if port == 0 {
		port = map[contracts.SessionKind]int{contracts.KindSSH: 22, contracts.KindTelnet: 23}[req.Kind]
	}
	sum := sha256.Sum256([]byte(net.JoinHostPort(strings.ToLower(r.profile.Host), strconv.Itoa(port))))
	return "adhoc-" + string(req.Kind) + "-" + hex.EncodeToString(sum[:])[:12]
}

// requestCreds is the netterm.CredentialProvider over the ephemeral
// credentials of the open request (never persisted or logged).
type requestCreds struct{ c *contracts.SessionCredentials }

func (r requestCreds) Credentials(context.Context, contracts.SessionKind, string, netterm.Profile) (netterm.Credentials, error) {
	if r.c == nil {
		return netterm.Credentials{}, nil
	}
	return netterm.Credentials{Username: r.c.Username, Password: r.c.Password, PrivateKey: r.c.PrivateKey, Passphrase: r.c.Passphrase}, nil
}

// pinned accepts only the listed host keys.
type pinned struct{ keys [][]byte }

func pinnedKeys(lines []string) (netterm.HostKeyPolicy, error) {
	var p pinned
	for _, l := range lines {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			return nil, contracts.Errf(contracts.ErrInvalid, "pinned host key: "+err.Error())
		}
		p.keys = append(p.keys, k.Marshal())
	}
	return p, nil
}

func (p pinned) Check(hostport string, _ net.Addr, key ssh.PublicKey) error {
	m := key.Marshal()
	for _, k := range p.keys {
		if bytes.Equal(k, m) {
			return nil
		}
	}
	return contracts.Errf(contracts.ErrConflict, fmt.Sprintf("host key of %s is not pinned (%s)", hostport, ssh.FingerprintSHA256(key)))
}
