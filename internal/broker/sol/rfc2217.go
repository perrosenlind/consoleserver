package sol

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/telnet"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var escape = telnet.Escape

// RFC 2217 client→server command codes (server replies use code+100).
const (
	cpSignature    byte = 0
	cpSetBaudrate  byte = 1
	cpSetDatasize  byte = 2
	cpSetParity    byte = 3
	cpSetStopsize  byte = 4
	cpSetControl   byte = 5
	cpNotifyLine   byte = 6
	cpNotifyModem  byte = 7
	cpFlowSuspend  byte = 8
	cpFlowResume   byte = 9
	cpSetLineMask  byte = 10
	cpSetModemMask byte = 11
	cpPurgeData    byte = 12
	cpServerOffset byte = 100
	breakDuration       = 250 * time.Millisecond
	modemCTS       byte = 0x10
	modemDSR       byte = 0x20
	modemRI        byte = 0x40
	modemDCD       byte = 0x80
)

// Signature is returned for SIGNATURE requests.
const Signature = "csd"

func (c *client) rfcLoop(ctx context.Context) {
	opts := &telnet.Options{
		AcceptLocal: func(o byte) bool { return o == telnet.OptBinary || o == telnet.OptSGA },
		AcceptRemote: func(o byte) bool {
			return o == telnet.OptBinary || o == telnet.OptSGA || o == telnet.OptComPort
		},
	}
	var hello []byte
	hello = append(hello, opts.Request(telnet.DO, telnet.OptComPort)...)
	hello = append(hello, opts.Request(telnet.WILL, telnet.OptBinary)...)
	hello = append(hello, opts.Request(telnet.DO, telnet.OptBinary)...)
	hello = append(hello, opts.Request(telnet.WILL, telnet.OptSGA)...)
	hello = append(hello, opts.Request(telnet.DO, telnet.OptSGA)...)
	if c.write(hello) != nil {
		return
	}
	p := &telnet.Parser{}
	buf := make([]byte, readBuf)
	var data []byte
	var pending []telnet.Command
	collect := func(cmd telnet.Command) {
		cmd.Sub = append([]byte(nil), cmd.Sub...)
		pending = append(pending, cmd)
	}
	for {
		n, err := c.conn.Read(buf)
		if n > 0 {
			data = data[:0]
			// Feed byte-wise so data preceding a command is sent before the
			// command takes effect (ordering of TX vs. config changes).
			for i := 0; i < n; i++ {
				p.StripCRNUL = !opts.Remote(telnet.OptBinary)
				data = p.Feed(buf[i:i+1], data, collect)
				if len(pending) > 0 {
					c.send(ctx, data)
					data = data[:0]
					for _, cmd := range pending {
						c.handleCommand(ctx, opts, cmd)
					}
					pending = pending[:0]
				}
			}
			c.send(ctx, data)
		}
		if err != nil {
			return
		}
	}
}

func (c *client) handleCommand(ctx context.Context, opts *telnet.Options, cmd telnet.Command) {
	switch cmd.Verb {
	case telnet.WILL, telnet.WONT, telnet.DO, telnet.DONT:
		if reply := opts.Handle(cmd); reply != nil {
			c.write(reply)
		}
		if cmd.Verb == telnet.WILL && cmd.Option == telnet.OptComPort && opts.Remote(telnet.OptComPort) && !c.notifiedMS {
			c.notifiedMS = true
			c.notifyModem(ctx)
		}
	case telnet.SB:
		if cmd.Option == telnet.OptComPort && len(cmd.Sub) > 0 {
			c.comPort(ctx, cmd.Sub[0], cmd.Sub[1:])
		}
	case telnet.BRK:
		c.s.b.SendBreak(ctx, c.sid, breakDuration, c.p)
	}
}

func (c *client) reply(code byte, val []byte) {
	payload := append([]byte{code + cpServerOffset}, val...)
	c.write(telnet.Subneg(telnet.OptComPort, payload))
}

func (c *client) state(ctx context.Context) (contracts.SerialSettings, contracts.ModemLines) {
	s, l, err := c.s.b.PortState(ctx, c.sid)
	if err != nil {
		c.s.log.Debug("rfc2217: port state unavailable", "err", err)
	}
	return s, l
}

func (c *client) notifyModem(ctx context.Context) {
	_, l := c.state(ctx)
	c.reply(cpNotifyModem, []byte{modemBits(l) & c.modemMask})
}

func modemBits(l contracts.ModemLines) byte {
	var b byte
	if l.CTS {
		b |= modemCTS
	}
	if l.DSR {
		b |= modemDSR
	}
	if l.RI {
		b |= modemRI
	}
	if l.DCD {
		b |= modemDCD
	}
	return b
}

// applySettings changes the physical settings under the config lock and
// reports the settings in effect afterwards.
func (c *client) applySettings(ctx context.Context, cur, next contracts.SerialSettings) contracts.SerialSettings {
	if next == cur {
		// Still requires the lock semantically, but nothing changes: report.
		return cur
	}
	if !c.ensureLock(ctx) {
		return cur
	}
	if err := c.s.b.ApplySettings(ctx, c.sid, next, c.p); err != nil {
		c.s.log.Info("rfc2217: apply settings failed", "client", c.p.ClientID, "err", err)
		return cur
	}
	return next
}

func (c *client) applyLines(ctx context.Context, cur, next contracts.ModemLines) contracts.ModemLines {
	if next == cur {
		return cur
	}
	if !c.ensureLock(ctx) {
		return cur
	}
	if err := c.s.b.SetLines(ctx, c.sid, next, c.p); err != nil {
		c.s.log.Info("rfc2217: set lines failed", "client", c.p.ClientID, "err", err)
		return cur
	}
	return next
}

var parityToCode = map[contracts.Parity]byte{
	contracts.ParityNone: 1, contracts.ParityOdd: 2, contracts.ParityEven: 3, contracts.ParityMark: 4, contracts.ParitySpace: 5,
}

var codeToParity = map[byte]contracts.Parity{
	1: contracts.ParityNone, 2: contracts.ParityOdd, 3: contracts.ParityEven, 4: contracts.ParityMark, 5: contracts.ParitySpace,
}

func stopCode(sb float64) byte {
	switch sb {
	case 2:
		return 2
	case 1.5:
		return 3
	}
	return 1
}

func outboundFlowCode(f contracts.FlowControl) byte {
	switch f {
	case contracts.FlowXONXOFF:
		return 2
	case contracts.FlowRTSCTS:
		return 3
	case contracts.FlowDTRDSR:
		return 19
	}
	return 1
}

func inboundFlowCode(f contracts.FlowControl) byte {
	switch f {
	case contracts.FlowXONXOFF:
		return 15
	case contracts.FlowRTSCTS:
		return 16
	case contracts.FlowDTRDSR:
		return 18
	}
	return 14
}

func onOff(v bool, on, off byte) byte {
	if v {
		return on
	}
	return off
}

func (c *client) comPort(ctx context.Context, code byte, val []byte) {
	switch code {
	case cpSignature:
		c.reply(cpSignature, []byte(Signature))
	case cpSetBaudrate:
		cur, _ := c.state(ctx)
		if len(val) >= 4 {
			if v := binary.BigEndian.Uint32(val[:4]); v != 0 {
				next := cur
				next.Baud = int(v)
				cur = c.applySettings(ctx, cur, next)
			}
		}
		c.reply(cpSetBaudrate, binary.BigEndian.AppendUint32(nil, uint32(cur.Baud)))
	case cpSetDatasize:
		cur, _ := c.state(ctx)
		if len(val) >= 1 && val[0] >= 5 && val[0] <= 8 {
			next := cur
			next.DataBits = int(val[0])
			cur = c.applySettings(ctx, cur, next)
		}
		c.reply(cpSetDatasize, []byte{byte(cur.DataBits)})
	case cpSetParity:
		cur, _ := c.state(ctx)
		if len(val) >= 1 {
			if par, ok := codeToParity[val[0]]; ok {
				next := cur
				next.Parity = par
				cur = c.applySettings(ctx, cur, next)
			}
		}
		c.reply(cpSetParity, []byte{parityToCode[cur.Parity]})
	case cpSetStopsize:
		cur, _ := c.state(ctx)
		if len(val) >= 1 && val[0] >= 1 && val[0] <= 3 {
			next := cur
			next.StopBits = map[byte]float64{1: 1, 2: 2, 3: 1.5}[val[0]]
			cur = c.applySettings(ctx, cur, next)
		}
		c.reply(cpSetStopsize, []byte{stopCode(cur.StopBits)})
	case cpSetControl:
		if len(val) >= 1 {
			c.setControl(ctx, val[0])
		}
	case cpFlowSuspend, cpFlowResume:
		c.reply(code, nil)
	case cpSetLineMask:
		if len(val) >= 1 {
			c.lineMask = val[0]
		}
		c.reply(code, []byte{c.lineMask})
	case cpSetModemMask:
		if len(val) >= 1 {
			c.modemMask = val[0]
		}
		c.reply(code, []byte{c.modemMask})
	case cpPurgeData:
		v := byte(3)
		if len(val) >= 1 {
			v = val[0]
		}
		c.reply(code, []byte{v})
	case cpNotifyLine, cpNotifyModem:
		// Server→client only; ignore from client.
	}
}

func (c *client) setControl(ctx context.Context, v byte) {
	cur, lines := c.state(ctx)
	setFlow := func(f contracts.FlowControl) {
		next := cur
		next.Flow = f
		cur = c.applySettings(ctx, cur, next)
	}
	switch v {
	case 0:
		c.reply(cpSetControl, []byte{outboundFlowCode(cur.Flow)})
	case 1, 14:
		setFlow(contracts.FlowNone)
		c.replyFlow(v, cur)
	case 2, 15:
		setFlow(contracts.FlowXONXOFF)
		c.replyFlow(v, cur)
	case 3, 16:
		setFlow(contracts.FlowRTSCTS)
		c.replyFlow(v, cur)
	case 18, 19:
		setFlow(contracts.FlowDTRDSR)
		c.replyFlow(v, cur)
	case 17: // DCD flow control: not supported; report current
		c.reply(cpSetControl, []byte{outboundFlowCode(cur.Flow)})
	case 13:
		c.reply(cpSetControl, []byte{inboundFlowCode(cur.Flow)})
	case 4:
		c.reply(cpSetControl, []byte{onOff(c.breakOn, 5, 6)})
	case 5:
		if err := c.s.b.SendBreak(ctx, c.sid, breakDuration, c.p); err == nil {
			c.breakOn = true
		}
		c.reply(cpSetControl, []byte{onOff(c.breakOn, 5, 6)})
	case 6:
		c.breakOn = false
		c.reply(cpSetControl, []byte{6})
	case 7:
		c.reply(cpSetControl, []byte{onOff(lines.DTR, 8, 9)})
	case 8, 9:
		next := lines
		next.DTR = v == 8
		lines = c.applyLines(ctx, lines, next)
		c.reply(cpSetControl, []byte{onOff(lines.DTR, 8, 9)})
	case 10:
		c.reply(cpSetControl, []byte{onOff(lines.RTS, 11, 12)})
	case 11, 12:
		next := lines
		next.RTS = v == 11
		lines = c.applyLines(ctx, lines, next)
		c.reply(cpSetControl, []byte{onOff(lines.RTS, 11, 12)})
	default:
		c.reply(cpSetControl, []byte{v})
	}
}

// replyFlow answers a flow-control set in the same (inbound/outbound) space
// as the request.
func (c *client) replyFlow(req byte, cur contracts.SerialSettings) {
	if req >= 14 && req <= 16 || req == 18 {
		c.reply(cpSetControl, []byte{inboundFlowCode(cur.Flow)})
		return
	}
	c.reply(cpSetControl, []byte{outboundFlowCode(cur.Flow)})
}
