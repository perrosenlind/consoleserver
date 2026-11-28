// Package mountclient implements internal/app/storage.Mounter on top of the
// host agent's storage endpoints (/agent/v1/storage/mounts/{id}). csd-app
// uses it to have the agent mount usb/ssd/smb/nfs targets; SMB credentials
// are resolved from the vault per call and sent write-only.
package mountclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/system"
	"github.com/perrosenlind/consoleserver/internal/app/storage"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MountRoot is where the agent mounts targets.
const MountRoot = "/var/lib/csd/mnt"

// Doer sends HTTP requests (an mTLS *http.Client).
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// CredentialFunc resolves an SMB credential_ref (vault id).
type CredentialFunc func(ctx context.Context, ref string) (system.Credentials, error)

// Client is a storage.Mounter backed by the agent API.
type Client struct {
	// BaseURL of the agent, e.g. https://127.0.0.1:7443.
	BaseURL string
	HTTP    Doer
	// Credentials resolves Target.CredentialRef; required for SMB targets
	// that have one.
	Credentials CredentialFunc
	// Persist asks the agent to restore the mount after a restart.
	Persist bool
}

var _ storage.Mounter = (*Client)(nil)

// idFor maps a mount point to its target id (MountRoot/<id>).
func idFor(mountPoint string) (string, error) {
	if path.Dir(mountPoint) != MountRoot || path.Clean(mountPoint) != mountPoint {
		return "", contracts.Errf(contracts.ErrInvalid, "mount point must be "+MountRoot+"/<target-id>")
	}
	id := path.Base(mountPoint)
	if !sys.ValidID(id) {
		return "", contracts.Errf(contracts.ErrInvalid, "invalid target id in mount point")
	}
	return id, nil
}

func (c *Client) do(ctx context.Context, method, p string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.BaseURL, "/")+p, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return contracts.Errf(contracts.ErrUnavailable, "agent: "+err.Error())
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var env struct {
			Error *contracts.Error `json:"error"`
		}
		if json.Unmarshal(data, &env) == nil && env.Error != nil {
			return env.Error
		}
		return contracts.Errf(contracts.ErrInternal, "agent: "+resp.Status)
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func mountPath(id string) string { return "/agent/v1/storage/mounts/" + url.PathEscape(id) }

// Mount asks the agent to mount t at its mount point.
func (c *Client) Mount(ctx context.Context, t storage.Target) error {
	if !t.NeedsMount() {
		return contracts.Errf(contracts.ErrInvalid, "local targets are not mounted")
	}
	id, err := idFor(t.MountPoint)
	if err != nil {
		return err
	}
	if id != t.ID {
		return contracts.Errf(contracts.ErrInvalid, "mount point must be "+MountRoot+"/"+t.ID)
	}
	req := system.MountRequest{Kind: string(t.Kind), Source: t.Source, Options: t.Options, ReadOnly: t.ReadOnly,
		Persist: c.Persist, MountPoint: t.MountPoint}
	if t.CredentialRef != "" {
		if c.Credentials == nil {
			return contracts.Errf(contracts.ErrUnavailable, "no credential resolver configured")
		}
		cr, err := c.Credentials(ctx, t.CredentialRef)
		if err != nil {
			return err
		}
		req.Credentials = &cr
	}
	var res system.MountResult
	if err := c.do(ctx, http.MethodPut, mountPath(id), req, &res); err != nil {
		return err
	}
	if res.Status.State != "mounted" {
		return contracts.Errf(contracts.ErrUnavailable, "agent reports state "+res.Status.State)
	}
	return nil
}

// Unmount asks the agent to unmount mountPoint.
func (c *Client) Unmount(ctx context.Context, mountPoint string) error {
	id, err := idFor(mountPoint)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, mountPath(id), nil, nil)
}

// IsMounted reports whether the agent sees mountPoint mounted.
func (c *Client) IsMounted(ctx context.Context, mountPoint string) (bool, error) {
	id, err := idFor(mountPoint)
	if err != nil {
		return false, err
	}
	var st system.MountStatus
	if err := c.do(ctx, http.MethodGet, mountPath(id), nil, &st); err != nil {
		var ce *contracts.Error
		if errors.As(err, &ce) && ce.Code == contracts.ErrNotFound {
			return false, nil
		}
		return false, err
	}
	return st.State == "mounted", nil
}
