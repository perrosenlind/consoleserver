// Package brokerclient implements contracts.Broker over the broker internal
// API (docs/02-interfaces.md §4): HTTPS/JSON control calls plus a WebSocket
// stream carrying binary-encoded frames.
package brokerclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Options tunes the client. Zero values select defaults.
type Options struct {
	Logger *slog.Logger
	// RequestTimeout bounds each control call (default 15s). Streams and log
	// exports are bounded by the caller's context instead.
	RequestTimeout time.Duration
	// DialTimeout bounds the stream WebSocket handshake (default 10s).
	DialTimeout time.Duration
	// SubscriptionBuffer is the per-subscription frame channel capacity
	// (default 256). When full, frames are dropped and a gap event is
	// synthesised; the WebSocket reader never blocks on the consumer.
	SubscriptionBuffer int
	// MaxFramePayload bounds a single decoded frame payload (default 1 MiB).
	MaxFramePayload int
	// HTTPClient overrides the transport (tests). Its TLS config wins over tlsCfg.
	HTTPClient *http.Client
}

// Client is a contracts.Broker backed by the broker internal API.
type Client struct {
	base    *url.URL
	hc      *http.Client // control calls (with timeout)
	stream  *http.Client // streams/exports (no global timeout)
	log     *slog.Logger
	opts    Options
	maxBody int64
}

var _ contracts.Broker = (*Client)(nil)

// New returns a client for the broker at baseURL (e.g. https://127.0.0.1:7444).
// tlsCfg is the mTLS client config (identity "app"); nil means plain HTTP
// (insecure dev mode only).
func New(baseURL string, tlsCfg *tls.Config, opts Options) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("brokerclient: bad base url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("brokerclient: base url scheme must be http or https, got %q", u.Scheme)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 15 * time.Second
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 10 * time.Second
	}
	if opts.SubscriptionBuffer <= 0 {
		opts.SubscriptionBuffer = 256
	}
	if opts.MaxFramePayload <= 0 {
		opts.MaxFramePayload = 1 << 20
	}
	var stream *http.Client
	if opts.HTTPClient != nil {
		c := *opts.HTTPClient
		c.Timeout = 0
		stream = &c
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if tlsCfg != nil {
			tr.TLSClientConfig = tlsCfg.Clone()
		}
		tr.MaxIdleConnsPerHost = 8
		stream = &http.Client{Transport: tr}
	}
	hc := *stream
	hc.Timeout = opts.RequestTimeout
	return &Client{
		base:    u,
		hc:      &hc,
		stream:  stream,
		log:     opts.Logger.With("component", "brokerclient"),
		opts:    opts,
		maxBody: 8 << 20,
	}, nil
}

func (c *Client) url(path string, q url.Values) string {
	u := *c.base
	u.Path = c.base.Path + path
	if q != nil {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func sessPath(id string, suffix string) string {
	return "/broker/v1/sessions/" + url.PathEscape(id) + suffix
}

// do performs a JSON control call. A nil out discards the response body.
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	return c.doQ(ctx, method, path, nil, in, out)
}

// doQ is do with a query string.
func (c *Client) doQ(ctx context.Context, method, path string, q url.Values, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return contracts.Errf(contracts.ErrInternal, "encode request: "+err.Error())
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path, q), body)
	if err != nil {
		return contracts.Errf(contracts.ErrInternal, err.Error())
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return transportError(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return decodeError(resp)
	}
	if resp.StatusCode == http.StatusAccepted {
		// The broker reports approval_required (risk confirm/approval holds)
		// as 202 with an error envelope. Treating it as success silently
		// swallowed every interactive confirm prompt in the web UI.
		b, _ := io.ReadAll(io.LimitReader(resp.Body, c.maxBody))
		if ce := acceptedError(b); ce != nil {
			return ce
		}
		if out == nil || len(bytes.TrimSpace(b)) == 0 {
			return nil
		}
		if err := json.Unmarshal(b, out); err != nil {
			return contracts.Errf(contracts.ErrInternal, "decode broker response: "+err.Error())
		}
		return nil
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, c.maxBody))
		return nil
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, c.maxBody)).Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			return nil // empty body
		}
		return contracts.Errf(contracts.ErrInternal, "decode broker response: "+err.Error())
	}
	return nil
}

func transportError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return &contracts.Error{Code: contracts.ErrUnavailable, Message: "broker unreachable: " + err.Error()}
}

// acceptedError returns the error carried by a 202 body when that body is an
// error envelope ({"error":{code,...}} and nothing else), else nil.
func acceptedError(b []byte) *contracts.Error {
	var env map[string]json.RawMessage
	if json.Unmarshal(b, &env) != nil || len(env) != 1 {
		return nil
	}
	raw, ok := env["error"]
	if !ok {
		return nil
	}
	var ce contracts.Error
	if json.Unmarshal(raw, &ce) != nil || ce.Code == "" {
		return nil
	}
	return &ce
}

// decodeError maps a non-2xx broker response to *contracts.Error, preferring
// the error envelope {"error":{code,message,details}}.
func decodeError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var env struct {
		Error *contracts.Error `json:"error"`
	}
	if json.Unmarshal(b, &env) == nil && env.Error != nil && env.Error.Code != "" {
		return env.Error
	}
	msg := strings.TrimSpace(string(b))
	if msg == "" {
		msg = resp.Status
	}
	return &contracts.Error{Code: CodeForStatus(resp.StatusCode), Message: msg}
}

// CodeForStatus maps an HTTP status without an error envelope to an error code.
func CodeForStatus(status int) contracts.ErrorCode {
	switch {
	case status == http.StatusNotFound:
		return contracts.ErrNotFound
	case status == http.StatusBadRequest, status == http.StatusUnprocessableEntity, status == http.StatusRequestEntityTooLarge:
		return contracts.ErrInvalid
	case status == http.StatusConflict:
		return contracts.ErrConflict
	case status == http.StatusForbidden, status == http.StatusUnauthorized:
		return contracts.ErrForbidden
	case status == http.StatusTooManyRequests:
		return contracts.ErrResourceLimit
	case status == http.StatusServiceUnavailable, status == http.StatusBadGateway, status == http.StatusGatewayTimeout:
		return contracts.ErrUnavailable
	default:
		return contracts.ErrInternal
	}
}

type principalBody struct {
	Principal contracts.Principal `json:"principal"`
}

type ttlBody struct {
	Principal contracts.Principal `json:"principal"`
	TTL       *contracts.Duration `json:"ttl,omitempty"`
}

func ttlPtr(d time.Duration) *contracts.Duration {
	if d <= 0 {
		return nil
	}
	v := contracts.Duration(d)
	return &v
}

// ListSessions implements contracts.Broker.
func (c *Client) ListSessions(ctx context.Context) ([]contracts.Session, error) {
	// The broker may answer with a bare array or a Page envelope.
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodGet, "/broker/v1/sessions", nil, &raw); err != nil {
		return nil, err
	}
	var list []contracts.Session
	if len(raw) > 0 && raw[0] == '[' {
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, contracts.Errf(contracts.ErrInternal, "decode sessions: "+err.Error())
		}
		return list, nil
	}
	var page contracts.Page[contracts.Session]
	if err := json.Unmarshal(raw, &page); err != nil {
		return nil, contracts.Errf(contracts.ErrInternal, "decode sessions: "+err.Error())
	}
	return page.Items, nil
}

// GetSession implements contracts.Broker.
func (c *Client) GetSession(ctx context.Context, id string) (contracts.Session, error) {
	var s contracts.Session
	err := c.do(ctx, http.MethodGet, sessPath(id, ""), nil, &s)
	return s, err
}

// OpenSession implements contracts.Broker.
func (c *Client) OpenSession(ctx context.Context, req contracts.OpenSessionRequest) (contracts.Session, error) {
	var s contracts.Session
	err := c.do(ctx, http.MethodPost, "/broker/v1/sessions", req, &s)
	return s, err
}

// CloseSession implements contracts.Broker.
func (c *Client) CloseSession(ctx context.Context, id string, p contracts.Principal) error {
	return c.do(ctx, http.MethodDelete, sessPath(id, ""), principalBody{p}, nil)
}

// Send implements contracts.Broker.
func (c *Client) Send(ctx context.Context, id string, req contracts.TXRequest) error {
	return c.do(ctx, http.MethodPost, sessPath(id, "/input"), req, nil)
}

// Resize implements contracts.Broker.
func (c *Client) Resize(ctx context.Context, id string, cols, rows int) error {
	return c.do(ctx, http.MethodPost, sessPath(id, "/resize"), map[string]int{"cols": cols, "rows": rows}, nil)
}

// SetTXMode implements contracts.Broker.
func (c *Client) SetTXMode(ctx context.Context, id string, mode contracts.TXMode, owner string, p contracts.Principal) error {
	body := struct {
		Mode      contracts.TXMode    `json:"mode"`
		Owner     string              `json:"owner,omitempty"`
		Principal contracts.Principal `json:"principal"`
	}{mode, owner, p}
	return c.do(ctx, http.MethodPut, sessPath(id, "/tx-mode"), body, nil)
}

// AcquireConfigLock implements contracts.Broker.
func (c *Client) AcquireConfigLock(ctx context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	var l contracts.Lease
	err := c.do(ctx, http.MethodPost, sessPath(id, "/config-lock"), ttlBody{p, ttlPtr(ttl)}, &l)
	return l, err
}

// HeartbeatConfigLock implements contracts.Broker.
func (c *Client) HeartbeatConfigLock(ctx context.Context, id string, p contracts.Principal) (contracts.Lease, error) {
	var l contracts.Lease
	err := c.do(ctx, http.MethodPut, sessPath(id, "/config-lock"), principalBody{p}, &l)
	return l, err
}

// ReleaseConfigLock implements contracts.Broker.
func (c *Client) ReleaseConfigLock(ctx context.Context, id string, p contracts.Principal) error {
	return c.do(ctx, http.MethodDelete, sessPath(id, "/config-lock"), principalBody{p}, nil)
}

// ForceReleaseConfigLock implements contracts.Broker.
func (c *Client) ForceReleaseConfigLock(ctx context.Context, id string, p contracts.Principal) error {
	return c.do(ctx, http.MethodPost, sessPath(id, "/config-lock/force-release"), principalBody{p}, nil)
}

// ForceTakeoverConfigLock implements contracts.Broker.
func (c *Client) ForceTakeoverConfigLock(ctx context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	var l contracts.Lease
	err := c.do(ctx, http.MethodPost, sessPath(id, "/config-lock/force-takeover"), ttlBody{p, ttlPtr(ttl)}, &l)
	return l, err
}

// ApplySettings implements contracts.Broker.
func (c *Client) ApplySettings(ctx context.Context, id string, s contracts.SerialSettings, p contracts.Principal) error {
	body := struct {
		Settings  contracts.SerialSettings `json:"settings"`
		Principal contracts.Principal      `json:"principal"`
	}{s, p}
	return c.do(ctx, http.MethodPut, sessPath(id, "/settings"), body, nil)
}

// SetLines implements contracts.Broker.
func (c *Client) SetLines(ctx context.Context, id string, l contracts.ModemLines, p contracts.Principal) error {
	body := struct {
		Lines     contracts.ModemLines `json:"lines"`
		Principal contracts.Principal  `json:"principal"`
	}{l, p}
	return c.do(ctx, http.MethodPut, sessPath(id, "/lines"), body, nil)
}

// SendBreak implements contracts.Broker.
func (c *Client) SendBreak(ctx context.Context, id string, d time.Duration, p contracts.Principal) error {
	body := struct {
		Duration  contracts.Duration  `json:"duration"`
		Principal contracts.Principal `json:"principal"`
	}{contracts.Duration(d), p}
	return c.do(ctx, http.MethodPost, sessPath(id, "/break"), body, nil)
}

// SetLogging implements contracts.Broker.
func (c *Client) SetLogging(ctx context.Context, id string, on bool, p contracts.Principal) error {
	body := struct {
		Enabled   bool                `json:"enabled"`
		Principal contracts.Principal `json:"principal"`
	}{on, p}
	return c.do(ctx, http.MethodPut, sessPath(id, "/logging"), body, nil)
}

// AddBookmark implements contracts.Broker.
func (c *Client) AddBookmark(ctx context.Context, id string, comment string, p contracts.Principal) (contracts.Bookmark, error) {
	body := struct {
		Comment   string              `json:"comment,omitempty"`
		Principal contracts.Principal `json:"principal"`
	}{comment, p}
	var b contracts.Bookmark
	err := c.do(ctx, http.MethodPost, sessPath(id, "/bookmarks"), body, &b)
	return b, err
}

// PortState returns the current serial settings and modem lines of a
// session (GET /broker/v1/sessions/{id}/port-state).
func (c *Client) PortState(ctx context.Context, id string) (contracts.SerialSettings, contracts.ModemLines, error) {
	var out struct {
		Settings contracts.SerialSettings `json:"settings"`
		Lines    contracts.ModemLines     `json:"lines"`
	}
	err := c.do(ctx, http.MethodGet, sessPath(id, "/port-state"), nil, &out)
	return out.Settings, out.Lines, err
}

// ReloadPolicy asks the broker to reload risk/redaction policy (and other
// DB-synced configuration) from the shared database
// (POST /broker/v1/policy/reload).
func (c *Client) ReloadPolicy(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/broker/v1/policy/reload", struct{}{}, nil)
}

// DecideApproval delivers an approval decision for TX held by the broker
// (POST /broker/v1/sessions/{id}/approvals/{approval_id}, ADR-022).
// decision is "approved", "denied" or "expired".
func (c *Client) DecideApproval(ctx context.Context, sessionID, approvalID, decision string) error {
	body := struct {
		Decision string `json:"decision"`
	}{decision}
	return c.do(ctx, http.MethodPost, sessPath(sessionID, "/approvals/"+url.PathEscape(approvalID)), body, nil)
}

// ListApprovals lists approvals held by the broker's TX policy
// (GET /broker/v1/approvals?state=), e.g. interactive input waiting for a
// human decision.
func (c *Client) ListApprovals(ctx context.Context, state contracts.ApprovalState) ([]contracts.Approval, error) {
	q := url.Values{}
	if state != "" {
		q.Set("state", string(state))
	}
	q.Set("limit", "256")
	var p contracts.Page[contracts.Approval]
	err := c.doQ(ctx, http.MethodGet, "/broker/v1/approvals", q, nil, &p)
	return p.Items, err
}

// Health returns the broker's health report.
func (c *Client) Health(ctx context.Context) (contracts.Health, error) {
	var h contracts.Health
	err := c.do(ctx, http.MethodGet, "/broker/v1/health", nil, &h)
	return h, err
}

// ExportLog streams a session log export from
// GET /broker/v1/sessions/{id}/log?from&to&format. Zero times are omitted
// (whole session). The caller must close the returned body.
func (c *Client) ExportLog(ctx context.Context, id string, from, to time.Time, format string) (io.ReadCloser, string, error) {
	q := url.Values{}
	if !from.IsZero() {
		q.Set("from", from.UTC().Format(time.RFC3339Nano))
	}
	if !to.IsZero() {
		q.Set("to", to.UTC().Format(time.RFC3339Nano))
	}
	if format != "" {
		q.Set("format", format)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(sessPath(id, "/log"), q), nil)
	if err != nil {
		return nil, "", contracts.Errf(contracts.ErrInternal, err.Error())
	}
	resp, err := c.stream.Do(req)
	if err != nil {
		return nil, "", transportError(ctx, err)
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		return nil, "", decodeError(resp)
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	return resp.Body, ct, nil
}

// streamURL builds the WebSocket URL for Attach.
func (c *Client) streamURL(id string, p contracts.Principal, fromSeq uint64, interactive bool) string {
	q := url.Values{}
	q.Set("from_seq", strconv.FormatUint(fromSeq, 10))
	if p.ClientID != "" {
		q.Set("client_id", p.ClientID)
	}
	if p.Source != "" {
		q.Set("source", string(p.Source))
	}
	if p.Name != "" {
		q.Set("principal", p.Name)
	}
	if p.Remote != "" {
		q.Set("remote", p.Remote)
	}
	if interactive {
		q.Set("interactive", "1")
	}
	return c.url(sessPath(id, "/stream"), q)
}

// IsCode reports whether err is a *contracts.Error with the given code.
func IsCode(err error, code contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == code
}
