// Package client implements contracts.Broker over the broker internal API
// (docs/02-interfaces.md §4), for use by csd-app when the broker runs as a
// separate process.
package client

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
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Client is a contracts.Broker backed by the broker HTTP API.
type Client struct {
	base string
	hc   *http.Client
	// SubBuffer is the Subscription channel capacity (default 256). When the
	// consumer is slower than the stream, reading stalls and the broker side
	// delivers EvGap instead of blocking the session.
	SubBuffer int
}

var _ contracts.Broker = (*Client)(nil)

// New returns a client for baseURL (e.g. https://127.0.0.1:7444) using tlsConf
// for mTLS (nil: plain HTTP, development only).
func New(baseURL string, tlsConf *tls.Config) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("broker client: unsupported scheme %q", u.Scheme)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsConf
	return &Client{base: strings.TrimRight(baseURL, "/") + "/broker/v1", hc: &http.Client{Transport: tr}}, nil
}

func sp(id string) string { return "/sessions/" + url.PathEscape(id) }

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return contracts.Errf(contracts.ErrUnavailable, "broker: "+err.Error())
	}
	defer resp.Body.Close()
	return decode(resp, out)
}

func decode(resp *http.Response, out any) error {
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return contracts.Errf(contracts.ErrUnavailable, "broker: "+err.Error())
	}
	var env struct {
		Error *contracts.Error `json:"error"`
	}
	if resp.StatusCode >= 300 || resp.StatusCode == http.StatusAccepted {
		if json.Unmarshal(data, &env) == nil && env.Error != nil && env.Error.Code != "" {
			return env.Error
		}
		if resp.StatusCode >= 300 {
			return &contracts.Error{Code: api.CodeForStatus(resp.StatusCode), Message: fmt.Sprintf("broker: HTTP %d", resp.StatusCode)}
		}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return contracts.Errf(contracts.ErrInternal, "broker: bad response: "+err.Error())
		}
	}
	return nil
}

func (c *Client) Health(ctx context.Context) (contracts.Health, error) {
	var h contracts.Health
	return h, c.do(ctx, http.MethodGet, "/health", nil, &h)
}

func (c *Client) ListSessions(ctx context.Context) ([]contracts.Session, error) {
	var p contracts.Page[contracts.Session]
	err := c.do(ctx, http.MethodGet, "/sessions", nil, &p)
	return p.Items, err
}

func (c *Client) GetSession(ctx context.Context, id string) (contracts.Session, error) {
	var s contracts.Session
	return s, c.do(ctx, http.MethodGet, sp(id), nil, &s)
}

func (c *Client) OpenSession(ctx context.Context, req contracts.OpenSessionRequest) (contracts.Session, error) {
	var s contracts.Session
	return s, c.do(ctx, http.MethodPost, "/sessions", req, &s)
}

type pb struct {
	Principal contracts.Principal `json:"principal"`
	TTL       contracts.Duration  `json:"ttl,omitempty"`
}

func (c *Client) CloseSession(ctx context.Context, id string, p contracts.Principal) error {
	return c.do(ctx, http.MethodDelete, sp(id), pb{Principal: p}, nil)
}

func (c *Client) Send(ctx context.Context, id string, req contracts.TXRequest) error {
	return c.do(ctx, http.MethodPost, sp(id)+"/input", req, nil)
}

func (c *Client) Resize(ctx context.Context, id string, cols, rows int) error {
	return c.do(ctx, http.MethodPost, sp(id)+"/resize", map[string]int{"cols": cols, "rows": rows}, nil)
}

func (c *Client) SetTXMode(ctx context.Context, id string, mode contracts.TXMode, owner string, p contracts.Principal) error {
	return c.do(ctx, http.MethodPut, sp(id)+"/tx-mode", map[string]any{"mode": mode, "owner": owner, "principal": p}, nil)
}

func (c *Client) AcquireConfigLock(ctx context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	var l contracts.Lease
	return l, c.do(ctx, http.MethodPost, sp(id)+"/config-lock", pb{p, contracts.Duration(ttl)}, &l)
}

func (c *Client) HeartbeatConfigLock(ctx context.Context, id string, p contracts.Principal) (contracts.Lease, error) {
	var l contracts.Lease
	return l, c.do(ctx, http.MethodPut, sp(id)+"/config-lock", pb{Principal: p}, &l)
}

func (c *Client) ReleaseConfigLock(ctx context.Context, id string, p contracts.Principal) error {
	return c.do(ctx, http.MethodDelete, sp(id)+"/config-lock", pb{Principal: p}, nil)
}

func (c *Client) ForceReleaseConfigLock(ctx context.Context, id string, p contracts.Principal) error {
	return c.do(ctx, http.MethodPost, sp(id)+"/config-lock/force-release", pb{Principal: p}, nil)
}

func (c *Client) ForceTakeoverConfigLock(ctx context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	var l contracts.Lease
	return l, c.do(ctx, http.MethodPost, sp(id)+"/config-lock/force-takeover", pb{p, contracts.Duration(ttl)}, &l)
}

func (c *Client) ApplySettings(ctx context.Context, id string, s contracts.SerialSettings, p contracts.Principal) error {
	return c.do(ctx, http.MethodPut, sp(id)+"/settings", map[string]any{"settings": s, "principal": p}, nil)
}

func (c *Client) SetLines(ctx context.Context, id string, l contracts.ModemLines, p contracts.Principal) error {
	return c.do(ctx, http.MethodPut, sp(id)+"/lines", map[string]any{"lines": l, "principal": p}, nil)
}

func (c *Client) SendBreak(ctx context.Context, id string, d time.Duration, p contracts.Principal) error {
	return c.do(ctx, http.MethodPost, sp(id)+"/break", map[string]any{"duration": contracts.Duration(d), "principal": p}, nil)
}

func (c *Client) SetLogging(ctx context.Context, id string, on bool, p contracts.Principal) error {
	return c.do(ctx, http.MethodPut, sp(id)+"/logging", map[string]any{"enabled": on, "principal": p}, nil)
}

func (c *Client) AddBookmark(ctx context.Context, id string, comment string, p contracts.Principal) (contracts.Bookmark, error) {
	var b contracts.Bookmark
	return b, c.do(ctx, http.MethodPost, sp(id)+"/bookmarks", map[string]any{"comment": comment, "principal": p}, &b)
}

// ListBookmarks lists a session's bookmarks (broker extension endpoint).
func (c *Client) ListBookmarks(ctx context.Context, id string) ([]contracts.Bookmark, error) {
	var p contracts.Page[contracts.Bookmark]
	err := c.do(ctx, http.MethodGet, sp(id)+"/bookmarks", nil, &p)
	return p.Items, err
}

// PortState returns current serial settings and lines (broker extension endpoint).
func (c *Client) PortState(ctx context.Context, id string) (contracts.SerialSettings, contracts.ModemLines, error) {
	var out struct {
		Settings contracts.SerialSettings `json:"settings"`
		Lines    contracts.ModemLines     `json:"lines"`
	}
	err := c.do(ctx, http.MethodGet, sp(id)+"/port-state", nil, &out)
	return out.Settings, out.Lines, err
}

// ExportLog streams a session log export (broker extension endpoint) to w.
// Query parameters: from, to (RFC3339), format (text|raw|csl), timestamps,
// tz, include_tx, include_events.
func (c *Client) ExportLog(ctx context.Context, id string, q url.Values, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+sp(id)+"/log?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return contracts.Errf(contracts.ErrUnavailable, "broker: "+err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return decode(resp, nil)
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

// Attach opens the binary stream WebSocket. The subscription ends when ctx is
// cancelled, Close is called, or the session closes.
func (c *Client) Attach(ctx context.Context, id string, p contracts.Principal, fromSeq uint64, interactive bool) (contracts.Subscription, error) {
	st, err := c.Stream(ctx, id, p, fromSeq, interactive)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// Stream is Attach returning the concrete type, which can also send TX over
// the same connection (Write).
func (c *Client) Stream(ctx context.Context, id string, p contracts.Principal, fromSeq uint64, interactive bool) (*Stream, error) {
	q := url.Values{}
	q.Set("from_seq", strconv.FormatUint(fromSeq, 10))
	q.Set("client_id", p.ClientID)
	q.Set("source", string(p.Source))
	q.Set("principal", p.Name)
	if p.Remote != "" {
		q.Set("remote", p.Remote)
	}
	if interactive {
		q.Set("interactive", "1")
	}
	conn, resp, err := websocket.Dial(ctx, c.base+sp(id)+"/stream?"+q.Encode(), &websocket.DialOptions{HTTPClient: c.hc})
	if err != nil {
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			if derr := decode(resp, nil); derr != nil {
				return nil, derr
			}
		}
		return nil, contracts.Errf(contracts.ErrUnavailable, "broker stream: "+err.Error())
	}
	conn.SetReadLimit(wire.MaxPayload + 1024)
	n := c.SubBuffer
	if n <= 0 {
		n = 256
	}
	sctx, cancel := context.WithCancel(ctx)
	s := &Stream{c: conn, ch: make(chan contracts.Frame, n), cancel: cancel, done: make(chan struct{})}
	go s.read(sctx)
	return s, nil
}

// Stream is a client-side session stream subscription.
type Stream struct {
	c      *websocket.Conn
	ch     chan contracts.Frame
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func (s *Stream) read(ctx context.Context) {
	defer close(s.done)
	defer close(s.ch)
	for {
		typ, b, err := s.c.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			continue
		}
		f, err := wire.DecodeFrame(b)
		if err != nil {
			continue
		}
		select {
		case s.ch <- f:
		case <-ctx.Done():
			return
		}
	}
}

// Frames implements contracts.Subscription.
func (s *Stream) Frames() <-chan contracts.Frame { return s.ch }

// Write sends TX bytes over the stream (attributed to the stream's principal).
// Rejections arrive asynchronously as wire.EvTXRejected event frames.
func (s *Stream) Write(ctx context.Context, data []byte) error {
	return s.c.Write(ctx, websocket.MessageBinary, data)
}

// Close implements contracts.Subscription.
func (s *Stream) Close() error {
	s.once.Do(func() {
		s.cancel()
		s.c.Close(websocket.StatusNormalClosure, "")
	})
	<-s.done
	return nil
}
