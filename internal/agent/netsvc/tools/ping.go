package tools

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// PingRequest configures a ping run.
type PingRequest struct {
	Host     string             `json:"host"`
	Iface    string             `json:"iface,omitempty"`
	Count    int                `json:"count,omitempty"`    // default 4, max 100
	Interval contracts.Duration `json:"interval,omitempty"` // default 1s, 200ms..10s
	Timeout  contracts.Duration `json:"timeout,omitempty"`  // per reply, default 2s, max 10s
	Size     int                `json:"size,omitempty"`     // payload bytes, default 56, 8..1400
	IPv6     bool               `json:"ipv6,omitempty"`     // resolve AAAA for names
}

// PingEvent is one streamed reply or timeout.
type PingEvent struct {
	Type  string  `json:"type"` // "reply" | "timeout"
	Seq   int     `json:"seq"`
	From  string  `json:"from,omitempty"`
	Bytes int     `json:"bytes,omitempty"`
	RTTMs float64 `json:"rtt_ms,omitempty"`
}

// PingSummary is the final result.
type PingSummary struct {
	Type     string  `json:"type"` // "summary"
	Host     string  `json:"host"`
	Addr     string  `json:"addr"`
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"loss_pct"`
	MinMs    float64 `json:"min_ms"`
	AvgMs    float64 `json:"avg_ms"`
	MaxMs    float64 `json:"max_ms"`
}

func (t *Toolkit) normalizePing(r PingRequest) (PingRequest, time.Duration, time.Duration, error) {
	if !ValidHost(r.Host) {
		return r, 0, 0, invalid("invalid host")
	}
	if err := validIface(r.Iface); err != nil {
		return r, 0, 0, err
	}
	switch {
	case r.Count == 0:
		r.Count = 4
	case r.Count < 0 || r.Count > MaxPingCount:
		return r, 0, 0, invalid("count must be 1..100")
	}
	switch {
	case r.Size == 0:
		r.Size = 56
	case r.Size < 8 || r.Size > MaxPingSize:
		return r, 0, 0, invalid("size must be 8..1400")
	}
	minI := MinPingInterval
	if t.minInterval > 0 {
		minI = t.minInterval
	}
	interval := clampDur(r.Interval, time.Second, minI, MaxPingInterval)
	timeout := clampDur(r.Timeout, 2*time.Second, time.Millisecond, MaxPingTimeout)
	return r, interval, timeout, nil
}

// buildEcho marshals an ICMP(v6) echo request.
func buildEcho(v6 bool, id, seq int, data []byte) ([]byte, error) {
	var typ icmp.Type = ipv4.ICMPTypeEcho
	if v6 {
		typ = ipv6.ICMPTypeEchoRequest
	}
	m := icmp.Message{Type: typ, Body: &icmp.Echo{ID: id, Seq: seq, Data: data}}
	return m.Marshal(nil)
}

// parseEchoReply returns the echo body if b is an echo reply.
func parseEchoReply(v6 bool, b []byte) (*icmp.Echo, bool) {
	proto := 1
	if v6 {
		proto = 58
	}
	m, err := icmp.ParseMessage(proto, b)
	if err != nil {
		return nil, false
	}
	if m.Type != ipv4.ICMPTypeEchoReply && m.Type != ipv6.ICMPTypeEchoReply {
		return nil, false
	}
	e, ok := m.Body.(*icmp.Echo)
	return e, ok
}

// Ping sends echo requests and streams a PingEvent per reply/timeout.
// Replies are matched by sequence number and a random payload nonce, so it
// also works on datagram ICMP sockets where the kernel rewrites the ID.
func (t *Toolkit) Ping(ctx context.Context, req PingRequest, emit Emit) (PingSummary, error) {
	req, interval, timeout, err := t.normalizePing(req)
	if err != nil {
		return PingSummary{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, MaxToolDuration)
	defer cancel()
	ip, err := t.resolve(ctx, req.Host, req.IPv6)
	if err != nil {
		return PingSummary{}, err
	}
	v6 := ip.To4() == nil
	conn, err := t.openPacket()(ctx, v6, req.Iface)
	if err != nil {
		return PingSummary{}, contracts.Errf(contracts.ErrUnavailable, "open icmp socket: "+err.Error())
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	id := int(binary.BigEndian.Uint16(nonce[:2]))
	payload := make([]byte, req.Size)
	copy(payload, nonce)

	sum := PingSummary{Type: "summary", Host: req.Host, Addr: ip.String()}
	var total time.Duration
	min, max := time.Duration(math.MaxInt64), time.Duration(0)
	buf := make([]byte, 1600)
	for seq := 1; seq <= req.Count; seq++ {
		if seq > 1 {
			select {
			case <-ctx.Done():
				return t.finishPing(sum, total, min, max), ctx.Err()
			case <-time.After(interval):
			}
		}
		pkt, err := buildEcho(v6, id, seq, payload)
		if err != nil {
			return sum, err
		}
		start := time.Now()
		if _, err := conn.WriteTo(pkt, ip); err != nil {
			if ctx.Err() != nil {
				return t.finishPing(sum, total, min, max), ctx.Err()
			}
			return t.finishPing(sum, total, min, max), contracts.Errf(contracts.ErrUnavailable, "send: "+err.Error())
		}
		sum.Sent++
		ev, err := waitReply(ctx, conn, buf, v6, seq, nonce, start, timeout)
		if err != nil {
			return t.finishPing(sum, total, min, max), err
		}
		if ev.Type == "reply" {
			sum.Received++
			rtt := time.Duration(ev.RTTMs * float64(time.Millisecond))
			total += rtt
			if rtt < min {
				min = rtt
			}
			if rtt > max {
				max = rtt
			}
		}
		if err := emit.send(ev); err != nil {
			return t.finishPing(sum, total, min, max), err
		}
	}
	return t.finishPing(sum, total, min, max), nil
}

func waitReply(ctx context.Context, conn PacketConn, buf []byte, v6 bool, seq int, nonce []byte, start time.Time, timeout time.Duration) (PingEvent, error) {
	deadline := start.Add(timeout)
	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			return PingEvent{}, err
		}
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return PingEvent{}, ctx.Err()
			}
			if errors.Is(err, os.ErrDeadlineExceeded) || isTimeout(err) {
				return PingEvent{Type: "timeout", Seq: seq}, nil
			}
			return PingEvent{}, contracts.Errf(contracts.ErrUnavailable, "receive: "+err.Error())
		}
		e, ok := parseEchoReply(v6, buf[:n])
		if !ok || e.Seq != seq || !bytes.HasPrefix(e.Data, nonce) {
			if time.Now().After(deadline) {
				return PingEvent{Type: "timeout", Seq: seq}, nil
			}
			continue
		}
		return PingEvent{Type: "reply", Seq: seq, From: from.String(), Bytes: n, RTTMs: ms(time.Since(start))}, nil
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (t *Toolkit) finishPing(s PingSummary, total, min, max time.Duration) PingSummary {
	if s.Sent > 0 {
		s.LossPct = math.Round(float64(s.Sent-s.Received)*10000/float64(s.Sent)) / 100
	}
	if s.Received > 0 {
		s.MinMs, s.MaxMs = ms(min), ms(max)
		s.AvgMs = ms(total / time.Duration(s.Received))
	}
	return s
}

// netPacketConn adapts a net.PacketConn (raw IP or ICMP datagram socket).
type netPacketConn struct {
	pc  net.PacketConn
	udp bool // datagram ICMP socket: addresses are *net.UDPAddr
}

func (c *netPacketConn) WriteTo(b []byte, dst net.IP) (int, error) {
	if c.udp {
		return c.pc.WriteTo(b, &net.UDPAddr{IP: dst})
	}
	return c.pc.WriteTo(b, &net.IPAddr{IP: dst})
}

func (c *netPacketConn) ReadFrom(b []byte) (int, net.IP, error) {
	n, a, err := c.pc.ReadFrom(b)
	if err != nil {
		return n, nil, err
	}
	switch v := a.(type) {
	case *net.UDPAddr:
		return n, v.IP, nil
	case *net.IPAddr:
		return n, v.IP, nil
	}
	return n, nil, nil
}

func (c *netPacketConn) SetReadDeadline(t time.Time) error { return c.pc.SetReadDeadline(t) }
func (c *netPacketConn) Close() error                      { return c.pc.Close() }
