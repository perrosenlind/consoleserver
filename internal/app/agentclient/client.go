// Package agentclient is a minimal client for the host agent endpoints the
// app is authorized to call (docs/02-interfaces.md §7): USB topology and
// identify, health and the host event long-poll.
package agentclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Client talks to /agent/v1 over mTLS (identity "app").
type Client struct {
	base    *url.URL
	hc      *http.Client // control calls
	poll    *http.Client // long-poll (no global timeout)
	timeout time.Duration
}

// New returns a client for the agent at baseURL. tlsCfg nil means plain HTTP
// (insecure dev only). hc overrides the transport (tests), may be nil.
func New(baseURL string, tlsCfg *tls.Config, hc *http.Client) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("agentclient: bad base url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("agentclient: base url scheme must be http or https, got %q", u.Scheme)
	}
	var poll *http.Client
	if hc != nil {
		c := *hc
		c.Timeout = 0
		poll = &c
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if tlsCfg != nil {
			tr.TLSClientConfig = tlsCfg.Clone()
		}
		poll = &http.Client{Transport: tr}
	}
	ctl := *poll
	ctl.Timeout = 15 * time.Second
	return &Client{base: u, hc: &ctl, poll: poll, timeout: 15 * time.Second}, nil
}

func (c *Client) do(ctx context.Context, hc *http.Client, method, path string, q url.Values, in, out any) error {
	u := *c.base
	u.Path = c.base.Path + path
	if strings.Contains(path, "%") { // already-escaped segments (see seg)
		unesc, err := url.PathUnescape(path)
		if err != nil {
			return contracts.Errf(contracts.ErrInvalid, "bad agent path")
		}
		u.Path = c.base.Path + unesc
		u.RawPath = c.base.EscapedPath() + path
	}
	if q != nil {
		u.RawQuery = q.Encode()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return contracts.Errf(contracts.ErrInternal, err.Error())
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return contracts.Errf(contracts.ErrInternal, err.Error())
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	applyCallHeaders(ctx, req.Header, method)
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return unreachable(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var env struct {
			Error *contracts.Error `json:"error"`
		}
		if json.Unmarshal(b, &env) == nil && env.Error != nil && env.Error.Code != "" {
			return env.Error
		}
		code := contracts.ErrInternal
		switch resp.StatusCode {
		case 400:
			code = contracts.ErrInvalid
		case 403:
			code = contracts.ErrForbidden
		case 404:
			code = contracts.ErrNotFound
		case 409:
			code = contracts.ErrConflict
		case 429:
			code = contracts.ErrResourceLimit
		case 502, 503, 504:
			code = contracts.ErrUnavailable
		}
		msg := strings.TrimSpace(string(b))
		if msg == "" {
			msg = resp.Status
		}
		ce := &contracts.Error{Code: code, Message: msg}
		if resp.StatusCode == http.StatusNotFound {
			// No error envelope: the agent has no such route (older agent).
			ce.Details = map[string]any{"component": "agent", "reason": ReasonEndpointMissing}
		}
		return ce
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil && err != io.EOF {
		return contracts.Errf(contracts.ErrInternal, "decode agent response: "+err.Error())
	}
	return nil
}

// USBTopology returns the root of the physical USB tree.
func (c *Client) USBTopology(ctx context.Context) (contracts.USBNode, error) {
	var n contracts.USBNode
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/usb/topology", nil, nil, &n)
	return n, err
}

// Identify blinks/power-cycles the port at USB path for d (if supported).
func (c *Client) Identify(ctx context.Context, path string, d time.Duration) error {
	body := struct {
		Path     string             `json:"path"`
		Duration contracts.Duration `json:"duration"`
	}{path, contracts.Duration(d)}
	return c.do(ctx, c.hc, http.MethodPost, "/agent/v1/usb/identify", nil, body, nil)
}

// Health returns the agent health report.
func (c *Client) Health(ctx context.Context) (contracts.Health, error) {
	var h contracts.Health
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/health", nil, nil, &h)
	return h, err
}

// Events long-polls host events with seq > since. The call blocks until the
// agent answers or ctx ends; wait (if >0) is passed as a hint and bounds
// the request at wait+15s.
func (c *Client) Events(ctx context.Context, since uint64, wait time.Duration) ([]contracts.HostEvent, error) {
	q := url.Values{"since": {strconv.FormatUint(since, 10)}}
	if wait > 0 {
		q.Set("wait", wait.String())
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, wait+c.timeout)
		defer cancel()
	}
	var evs []contracts.HostEvent
	err := c.do(ctx, c.poll, http.MethodGet, "/agent/v1/events", q, nil, &evs)
	return evs, err
}
