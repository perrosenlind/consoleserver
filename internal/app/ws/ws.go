// Package ws bridges browser WebSocket terminals to broker sessions using the
// JSON text protocol of docs/02-interfaces.md §5:
//
//	server→client: {"t":"hello","session":Session,"head_seq":N} first, then
//	               {"t":"rx"|"tx"|"ev","seq","ts","src","cid","d","ev"},
//	               {"t":"pong"}, {"t":"error","error":{code,message,details}}
//	client→server: {"t":"in","d":"<base64>","bid":"<broadcast id, optional>"}, {"t":"resize","cols","rows"}, {"t":"ping"}
//
// Each client gets a bounded send queue. The pump goroutine draining the
// broker subscription never blocks on the browser: when the queue is full,
// frames are dropped and one "gap" event reports the count once there is
// room. A browser that stops reading entirely is disconnected by the write
// timeout.
package ws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Options tunes the bridge. Zero values select defaults.
type Options struct {
	QueueSize      int           // per-client data message queue (default 256)
	WriteTimeout   time.Duration // per message; exceeded = client dead (default 10s)
	MaxClientMsg   int64         // max client→server message (default 128 KiB)
	MaxInputBytes  int           // max decoded input per "in" message (default 64 KiB)
	OriginPatterns []string      // extra allowed Origin hosts (same-origin always allowed)
	Authz          authz.Authorizer
	Logger         *slog.Logger
}

// maxBroadcastID bounds the optional broadcast id on "in" messages.
const maxBroadcastID = 128

// Handler serves GET /api/v1/sessions/{id}/stream.
type Handler struct {
	b    contracts.Broker
	opts Options
	log  *slog.Logger
}

// New returns a stream handler.
func New(b contracts.Broker, opts Options) *Handler {
	if opts.QueueSize <= 0 {
		opts.QueueSize = 256
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = 10 * time.Second
	}
	if opts.MaxClientMsg <= 0 {
		opts.MaxClientMsg = 128 << 10
	}
	if opts.MaxInputBytes <= 0 {
		opts.MaxInputBytes = 64 << 10
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Handler{b: b, opts: opts, log: opts.Logger.With("component", "ws")}
}

// ServerMsg is a server→client message.
type ServerMsg struct {
	T       string                  `json:"t"`
	Seq     uint64                  `json:"seq,omitempty"`
	TS      int64                   `json:"ts,omitempty"`
	Src     contracts.Source        `json:"src,omitempty"`
	CID     string                  `json:"cid,omitempty"`
	D       []byte                  `json:"d,omitempty"` // base64
	Ev      *contracts.SessionEvent `json:"ev,omitempty"`
	Session *contracts.Session      `json:"session,omitempty"`
	HeadSeq *uint64                 `json:"head_seq,omitempty"`
	Error   *contracts.Error        `json:"error,omitempty"`
}

// ClientMsg is a client→server message.
type ClientMsg struct {
	T    string `json:"t"`
	D    string `json:"d,omitempty"`
	BID  string `json:"bid,omitempty"` // optional broadcast id for "in" (§15)
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
}

// FrameMsg converts a broker frame to its wire message.
func FrameMsg(f contracts.Frame) ServerMsg {
	m := ServerMsg{Seq: f.Seq, TS: f.TS, Src: f.Source, CID: f.Client}
	switch f.Dir {
	case contracts.DirRX:
		m.T, m.D = "rx", f.Data
	case contracts.DirTX:
		m.T, m.D = "tx", f.Data
	default:
		m.T, m.Ev = "ev", f.Event
	}
	return m
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only our own types are marshalled
	}
	return b
}

// principal derives the stream principal. Browsers cannot set headers on a
// WebSocket upgrade, so the client id comes from ?client_id= (or the header,
// for non-browser clients) and the source is WEB.
func principal(r *http.Request) contracts.Principal {
	p := authz.PrincipalOf(r.Context())
	if _, ok := authz.FromContext(r.Context()); !ok {
		p = authz.Resolve(r)
	}
	p.Source = contracts.SourceWeb
	if id := r.URL.Query().Get("client_id"); authz.ValidClientID(id) {
		p.ClientID = id
	}
	if p.ClientID == "" {
		p.ClientID = authz.NewClientID()
	}
	return p
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := principal(r)
	if err := authz.Allow(h.opts.Authz, p, "sessions.stream", "session:"+id); err != nil {
		var ce *contracts.Error
		if !errors.As(err, &ce) {
			ce = contracts.Errf(contracts.ErrForbidden, err.Error())
		}
		api.WriteError(w, ce)
		return
	}
	var from uint64
	if s := r.URL.Query().Get("from_seq"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			api.WriteError(w, contracts.Errf(contracts.ErrInvalid, "from_seq: must be an unsigned integer"))
			return
		}
		from = n
	}
	sess, err := h.b.GetSession(r.Context(), id)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: h.opts.OriginPatterns})
	if err != nil {
		return // Accept already wrote the HTTP error
	}
	defer conn.CloseNow()
	conn.SetReadLimit(h.opts.MaxClientMsg)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	sub, err := h.b.Attach(ctx, id, p, from, true)
	if err != nil {
		ce := api.AsError(err)
		_ = conn.Write(ctx, websocket.MessageText, mustJSON(ServerMsg{T: "error", Error: ce}))
		_ = conn.Close(websocket.StatusPolicyViolation, string(ce.Code))
		return
	}
	defer sub.Close()

	br := newBridge(h, id, p, sub)
	br.initLock(sess)
	head := sess.HeadSeq
	write := func(ctx context.Context, b []byte) error {
		wctx, wcancel := context.WithTimeout(ctx, h.opts.WriteTimeout)
		defer wcancel()
		return conn.Write(wctx, websocket.MessageText, b)
	}
	if err := write(ctx, mustJSON(ServerMsg{T: "hello", Session: &sess, HeadSeq: &head})); err != nil {
		return
	}
	go br.pump(ctx)
	go func() {
		err := br.writeLoop(ctx, write)
		switch {
		case err == nil && br.closed.Load() && br.sawClosed.Load():
			_ = conn.Close(websocket.StatusNormalClosure, "session closed")
		case err == nil && br.closed.Load():
			// Stream ended without a "closed" event (e.g. broker restart):
			// tell the client to reconnect with from_seq.
			_ = conn.Close(websocket.StatusTryAgainLater, "stream interrupted; reconnect")
		case err != nil && ctx.Err() == nil:
			h.log.Debug("ws write ended", "session", id, "client", p.ClientID, "err", err)
		}
		cancel()
	}()
	for {
		typ, msg, err := conn.Read(ctx)
		if err != nil {
			break
		}
		if typ != websocket.MessageText {
			br.sendCtl(ServerMsg{T: "error", Error: contracts.Errf(contracts.ErrInvalid, "text messages only")})
			continue
		}
		br.handleClient(ctx, msg)
	}
	cancel()
}

// bridge is one browser attachment.
type bridge struct {
	h         *Handler
	id        string
	p         contracts.Principal
	sub       contracts.Subscription
	out       chan []byte // data messages (bounded)
	ctl       chan []byte // control replies (pong, error), bounded, may drop
	dropped   atomic.Uint64
	lockHint  atomic.Int32 // 0 unknown, 1 held, 2 not held
	closed    atomic.Bool  // broker ended the subscription
	sawClosed atomic.Bool  // an EvClosed frame was seen (session really closed)
}

const (
	lockUnknown int32 = iota
	lockHeld
	lockNotHeld
)

func newBridge(h *Handler, id string, p contracts.Principal, sub contracts.Subscription) *bridge {
	return &bridge{h: h, id: id, p: p, sub: sub, out: make(chan []byte, h.opts.QueueSize), ctl: make(chan []byte, 8)}
}

func (br *bridge) initLock(s contracts.Session) {
	if s.ConfigLock != nil && s.ConfigLock.Holder == br.p.ClientID {
		br.lockHint.Store(lockHeld)
	} else {
		br.lockHint.Store(lockNotHeld)
	}
}

// pump moves frames from the broker subscription into the bounded queue.
// It never blocks on the browser.
func (br *bridge) pump(ctx context.Context) {
	defer close(br.out)
	var pending uint64           // frames dropped and not yet reported
	var firstSeq, lastSeq uint64 // seq range of the unreported drops (0 = none sequenced)
	drop := func(f contracts.Frame) {
		pending++
		br.dropped.Add(1)
		if f.Seq != 0 {
			if firstSeq == 0 {
				firstSeq = f.Seq
			}
			lastSeq = f.Seq
		}
	}
	for {
		var f contracts.Frame
		var ok bool
		select {
		case f, ok = <-br.sub.Frames():
		case <-ctx.Done():
			return
		}
		if !ok {
			br.closed.Store(true)
			return
		}
		if f.Dir == contracts.DirEvent && f.Event != nil {
			switch f.Event.Type {
			case contracts.EvLockChanged:
				br.lockHint.Store(lockUnknown)
			case contracts.EvClosed:
				br.sawClosed.Store(true)
			}
		}
		if pending > 0 {
			select {
			case br.out <- mustJSON(gapMsg(pending, firstSeq, lastSeq, f.TS)):
				pending, firstSeq, lastSeq = 0, 0, 0
			default:
				drop(f)
				continue
			}
		}
		select {
		case br.out <- mustJSON(FrameMsg(f)):
		default:
			drop(f)
		}
	}
}

// gapMsg reports count frames dropped by the bridge. Like every gap on the
// stream its seq is the last lost seq and data carries the lost seq range,
// so the client can show it and resume correctly.
func gapMsg(count, from, to uint64, ts int64) ServerMsg {
	ev := &contracts.SessionEvent{Type: contracts.EvGap, Count: count, Message: "websocket client too slow"}
	if from != 0 && to >= from {
		ev.Data = map[string]any{"from_seq": from, "to_seq": to}
	}
	return ServerMsg{T: "ev", Seq: to, TS: ts, Ev: ev}
}

// writeLoop sends queued messages until the queue closes or a write fails.
func (br *bridge) writeLoop(ctx context.Context, write func(context.Context, []byte) error) error {
	for {
		select {
		case b := <-br.ctl:
			if err := write(ctx, b); err != nil {
				return err
			}
		case b, ok := <-br.out:
			if !ok {
				return nil
			}
			if err := write(ctx, b); err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// sendCtl enqueues a control reply; drops it if the control queue is full.
func (br *bridge) sendCtl(m ServerMsg) {
	select {
	case br.ctl <- mustJSON(m):
	default:
	}
}

func (br *bridge) sendErr(err error) { br.sendCtl(ServerMsg{T: "error", Error: api.AsError(err)}) }

// handleClient processes one client→server message.
func (br *bridge) handleClient(ctx context.Context, raw []byte) {
	var m ClientMsg
	if err := json.Unmarshal(raw, &m); err != nil {
		br.sendErr(contracts.Errf(contracts.ErrInvalid, "invalid JSON message"))
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if (m.T == "in" || m.T == "resize") && br.readOnly() {
		br.sendErr(&contracts.Error{Code: contracts.ErrTXDenied, Message: "viewers are read-only on the terminal stream",
			Details: map[string]any{"required_role": string(contracts.RoleOperator)}})
		return
	}
	switch m.T {
	case "in":
		data, err := base64.StdEncoding.DecodeString(m.D)
		if err != nil {
			br.sendErr(contracts.Errf(contracts.ErrInvalid, "d: not valid base64"))
			return
		}
		if len(data) == 0 {
			return
		}
		if len(data) > br.h.opts.MaxInputBytes {
			br.sendErr(contracts.Errf(contracts.ErrInvalid, "input too large"))
			return
		}
		if len(m.BID) > maxBroadcastID {
			br.sendErr(contracts.Errf(contracts.ErrInvalid, "bid too long"))
			return
		}
		if err := br.h.b.Send(cctx, br.id, contracts.TXRequest{Data: data, Principal: br.p, BroadcastID: m.BID}); err != nil {
			br.sendErr(err)
		}
	case "resize":
		if m.Cols < 1 || m.Rows < 1 || m.Cols > 1000 || m.Rows > 1000 {
			br.sendErr(contracts.Errf(contracts.ErrInvalid, "cols/rows must be 1..1000"))
			return
		}
		if err := br.h.b.Resize(cctx, br.id, m.Cols, m.Rows); err != nil {
			br.sendErr(err)
		}
	case "ping":
		br.sendCtl(ServerMsg{T: "pong"})
		br.heartbeat(cctx)
	default:
		br.sendErr(contracts.Errf(contracts.ErrInvalid, "unknown message type "+strconv.Quote(m.T)))
	}
}

// readOnly reports a viewer attachment (ADR-028 §8): input, resize, BREAK,
// mode and lock changes are rejected with tx_denied. Principals without a
// user (authentication disabled) are not restricted.
func (br *bridge) readOnly() bool {
	return br.p.UserID != "" && !br.p.Role.AtLeast(contracts.RoleOperator)
}

// heartbeat keeps this client's config lock alive if it (probably) holds it.
func (br *bridge) heartbeat(ctx context.Context) {
	if br.lockHint.Load() == lockNotHeld || br.readOnly() {
		return
	}
	if _, err := br.h.b.HeartbeatConfigLock(ctx, br.id, br.p); err != nil {
		br.lockHint.Store(lockNotHeld)
		return
	}
	br.lockHint.Store(lockHeld)
}
