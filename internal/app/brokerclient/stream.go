package brokerclient

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Attach implements contracts.Broker by opening the broker stream WebSocket.
// The subscription lives until Close is called, ctx is cancelled or the
// broker closes the stream; then Frames() is closed.
func (c *Client) Attach(ctx context.Context, id string, p contracts.Principal, fromSeq uint64, interactive bool) (contracts.Subscription, error) {
	dctx, dcancel := context.WithTimeout(ctx, c.opts.DialTimeout)
	defer dcancel()
	conn, resp, err := websocket.Dial(dctx, c.streamURL(id, p, fromSeq, interactive), &websocket.DialOptions{
		HTTPClient: c.stream,
		HTTPHeader: http.Header{"Accept": []string{"application/octet-stream"}},
	})
	if err != nil {
		if resp != nil && resp.StatusCode >= 300 {
			return nil, decodeError(resp)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &contracts.Error{Code: contracts.ErrUnavailable, Message: "broker stream: " + err.Error()}
	}
	// Header overhead: fixed header + u8 source + u16 client.
	conn.SetReadLimit(int64(c.opts.MaxFramePayload) + frameHeaderMin + 255 + 65535)

	sctx, cancel := context.WithCancel(ctx)
	s := &subscription{
		conn:   conn,
		frames: make(chan contracts.Frame, c.opts.SubscriptionBuffer),
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go s.run(sctx, c, id)
	return s, nil
}

type subscription struct {
	conn      *websocket.Conn
	frames    chan contracts.Frame
	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once
}

func (s *subscription) Frames() <-chan contracts.Frame { return s.frames }

func (s *subscription) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		_ = s.conn.Close(websocket.StatusNormalClosure, "")
	})
	<-s.done
	return nil
}

// run is the single reader. It never blocks on the consumer: when the frame
// channel is full, frames are dropped, counted and reported as one EvGap
// frame as soon as there is room again.
func (s *subscription) run(ctx context.Context, c *Client, id string) {
	defer close(s.done)
	defer close(s.frames)
	defer s.conn.CloseNow()
	var dropped, firstDropped, lastDropped uint64
	drop := func(f contracts.Frame) {
		dropped++
		if f.Seq != 0 {
			if firstDropped == 0 {
				firstDropped = f.Seq
			}
			lastDropped = f.Seq
		}
	}
	for {
		typ, b, err := s.conn.Read(ctx)
		if err != nil {
			if ctx.Err() == nil && websocket.CloseStatus(err) != websocket.StatusNormalClosure && !errors.Is(err, context.Canceled) {
				c.log.Debug("broker stream ended", "session", id, "err", err)
			}
			return
		}
		if typ != websocket.MessageBinary {
			continue
		}
		f, err := DecodeFrame(b, c.opts.MaxFramePayload)
		if err != nil {
			c.log.Warn("bad broker stream frame", "session", id, "err", err)
			return
		}
		if dropped > 0 {
			ev := &contracts.SessionEvent{Type: contracts.EvGap, Count: dropped, Message: "subscriber too slow"}
			if firstDropped != 0 {
				ev.Data = map[string]any{"from_seq": firstDropped, "to_seq": lastDropped}
			}
			gap := contracts.Frame{Seq: lastDropped, TS: f.TS, Dir: contracts.DirEvent, Event: ev}
			select {
			case s.frames <- gap:
				dropped, firstDropped, lastDropped = 0, 0, 0
			default:
				drop(f)
				continue
			}
		}
		select {
		case s.frames <- f:
		default:
			drop(f)
		}
	}
}
