// Package agentclient implements backend.PortBackend over the host agent's
// internal HTTPS/JSON + WebSocket API (internal/contracts/agent.go).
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

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Client is an agent API client. Safe for concurrent use.
type Client struct {
	base string // e.g. https://127.0.0.1:7443 (no trailing slash)
	hc   *http.Client
}

var _ backend.PortBackend = (*Client)(nil)

// New returns a client for baseURL using tlsConf for mTLS (nil: plain HTTP,
// development only).
func New(baseURL string, tlsConf *tls.Config) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("agentclient: unsupported scheme %q", u.Scheme)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsConf
	tr.MaxIdleConnsPerHost = 8
	return &Client{base: strings.TrimRight(baseURL, "/"), hc: &http.Client{Transport: tr}}, nil
}

func portPath(key string) string { return "/agent/v1/serial/ports/" + url.PathEscape(key) }

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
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
		return contracts.Errf(contracts.ErrUnavailable, "agent: "+err.Error())
	}
	defer resp.Body.Close()
	return decodeResponse(resp, out)
}

func decodeResponse(resp *http.Response, out any) error {
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return contracts.Errf(contracts.ErrUnavailable, "agent: "+err.Error())
	}
	if resp.StatusCode >= 300 {
		var env struct {
			Error *contracts.Error `json:"error"`
		}
		if json.Unmarshal(data, &env) == nil && env.Error != nil && env.Error.Code != "" {
			return env.Error
		}
		return &contracts.Error{Code: codeForStatus(resp.StatusCode), Message: fmt.Sprintf("agent: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(data))}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return contracts.Errf(contracts.ErrInternal, "agent: bad response: "+err.Error())
		}
	}
	return nil
}

func codeForStatus(s int) contracts.ErrorCode {
	switch s {
	case http.StatusNotFound:
		return contracts.ErrNotFound
	case http.StatusBadRequest:
		return contracts.ErrInvalid
	case http.StatusConflict:
		return contracts.ErrConflict
	case http.StatusForbidden, http.StatusUnauthorized:
		return contracts.ErrForbidden
	case http.StatusTooManyRequests:
		return contracts.ErrResourceLimit
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return contracts.ErrUnavailable
	}
	return contracts.ErrInternal
}

// Health returns the agent health.
func (c *Client) Health(ctx context.Context) (contracts.Health, error) {
	var h contracts.Health
	err := c.do(ctx, http.MethodGet, "/agent/v1/health", nil, &h)
	return h, err
}

// Events long-polls agent host events after since, waiting up to wait
// (0: agent default 25s; negative: return immediately).
func (c *Client) Events(ctx context.Context, since uint64, wait time.Duration) ([]contracts.HostEvent, error) {
	path := "/agent/v1/events?since=" + strconv.FormatUint(since, 10)
	switch {
	case wait < 0:
		path, wait = path+"&wait=0s", 0
	case wait > 0:
		path += "&wait=" + wait.String()
	default:
		wait = 25 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, wait+10*time.Second) // do() would otherwise impose 15s
	defer cancel()
	var evs []contracts.HostEvent
	err := c.do(ctx, http.MethodGet, path, nil, &evs)
	return evs, err
}

func (c *Client) ListPorts(ctx context.Context) ([]contracts.PortInfo, error) {
	var out []contracts.PortInfo
	err := c.do(ctx, http.MethodGet, "/agent/v1/serial/ports", nil, &out)
	return out, err
}

func (c *Client) OpenPort(ctx context.Context, key string, req contracts.PortOpenRequest) (contracts.PortInfo, error) {
	var out contracts.PortInfo
	err := c.do(ctx, http.MethodPost, portPath(key)+"/open", req, &out)
	return out, err
}

func (c *Client) ClosePort(ctx context.Context, key string) error {
	return c.do(ctx, http.MethodPost, portPath(key)+"/close", nil, nil)
}

func (c *Client) OpenPTY(ctx context.Context, req contracts.PTYOpenRequest) (contracts.PortInfo, error) {
	var out contracts.PortInfo
	err := c.do(ctx, http.MethodPost, "/agent/v1/pty", req, &out)
	return out, err
}

// ResizePTY uses POST /agent/v1/pty/{key}/resize {"cols","rows"}
// (docs/09-host-agent-api.md).
func (c *Client) ResizePTY(ctx context.Context, key string, cols, rows int) error {
	return c.do(ctx, http.MethodPost, "/agent/v1/pty/"+url.PathEscape(key)+"/resize", map[string]int{"cols": cols, "rows": rows}, nil)
}

func (c *Client) ApplySettings(ctx context.Context, key string, s contracts.SerialSettings) error {
	return c.do(ctx, http.MethodPut, portPath(key)+"/settings", s, nil)
}

func (c *Client) SetLines(ctx context.Context, key string, l contracts.ModemLines) error {
	return c.do(ctx, http.MethodPut, portPath(key)+"/lines", l, nil)
}

func (c *Client) SendBreak(ctx context.Context, key string, d time.Duration) error {
	return c.do(ctx, http.MethodPost, portPath(key)+"/break", map[string]contracts.Duration{"duration": contracts.Duration(d)}, nil)
}

// Stream dials the port stream WebSocket.
func (c *Client) Stream(ctx context.Context, key string, fromSeq uint64) (backend.PortStream, error) {
	u := c.base + portPath(key) + "/stream?from_seq=" + strconv.FormatUint(fromSeq, 10)
	conn, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: c.hc})
	if err != nil {
		if resp != nil {
			if derr := decodeResponse(resp, nil); derr != nil {
				return nil, derr
			}
		}
		return nil, contracts.Errf(contracts.ErrUnavailable, "agent stream: "+err.Error())
	}
	conn.SetReadLimit(wire.MaxPayload + wire.AgentHeaderLen)
	st := &stream{c: conn}
	if resp != nil {
		st.epoch = resp.Header.Get(wire.RingEpochHeader)
	}
	return st, nil
}

type stream struct {
	c     *websocket.Conn
	epoch string
}

// Epoch implements backend.EpochStream (the agent's X-CSD-Ring-Epoch).
func (s *stream) Epoch() string { return s.epoch }

func (s *stream) Recv(ctx context.Context) (wire.AgentFrame, error) {
	for {
		typ, b, err := s.c.Read(ctx)
		if err != nil {
			return wire.AgentFrame{}, err
		}
		if typ != websocket.MessageBinary {
			continue
		}
		return wire.DecodeAgentFrame(b)
	}
}

func (s *stream) Send(ctx context.Context, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.c.Write(ctx, websocket.MessageBinary, data)
}

func (s *stream) Close() error { return s.c.Close(websocket.StatusNormalClosure, "") }
