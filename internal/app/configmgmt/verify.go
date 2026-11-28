package configmgmt

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// CheckType is a post-change verification kind (§66).
type CheckType string

const (
	CheckPing   CheckType = "ping"   // Target reachable by ICMP (ToolRunner)
	CheckSSH    CheckType = "ssh"    // Target "host:port" answers with an SSH banner
	CheckPrompt CheckType = "prompt" // the CLI prompt returns on the session
	CheckExpect CheckType = "expect" // Command output matches Expect regex
)

// Check is one verification step.
type Check struct {
	Type    CheckType          `json:"type"`
	Target  string             `json:"target,omitempty"`
	Count   int                `json:"count,omitempty"`   // ping count (default 3)
	Command string             `json:"command,omitempty"` // expect
	Expect  string             `json:"expect,omitempty"`  // regex, expect
	Timeout contracts.Duration `json:"timeout,omitempty"` // per attempt (default 10s)
	Delay   contracts.Duration `json:"delay,omitempty"`   // wait before the first attempt
	Retries int                `json:"retries,omitempty"` // extra attempts (default 0, max 10)
}

func (c Check) validate() error {
	switch c.Type {
	case CheckPing:
		if c.Target == "" {
			return contracts.Errf(contracts.ErrInvalid, "ping check needs target")
		}
	case CheckSSH:
		if !strings.Contains(c.Target, ":") {
			return contracts.Errf(contracts.ErrInvalid, "ssh check target must be host:port")
		}
	case CheckPrompt:
	case CheckExpect:
		if c.Command == "" || c.Expect == "" {
			return contracts.Errf(contracts.ErrInvalid, "expect check needs command and expect")
		}
		if _, err := regexp.Compile(c.Expect); err != nil {
			return contracts.Errf(contracts.ErrInvalid, "expect regex: "+err.Error())
		}
	default:
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("unknown check type %q", c.Type))
	}
	if c.Retries < 0 || c.Retries > 10 {
		return contracts.Errf(contracts.ErrInvalid, "retries must be 0..10")
	}
	return nil
}

func (c Check) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 10 * time.Second
	}
	return time.Duration(c.Timeout)
}

func (c Check) estimate() time.Duration {
	return time.Duration(c.Delay) + 2*time.Second
}

const retryInterval = 2 * time.Second

// verify runs all checks; term may be nil when the session is gone.
func (s *Service) verify(ctx context.Context, term *terminal, checks []Check, retryWait time.Duration) *VerifyResult {
	res := &VerifyResult{OK: true, Checks: []CheckResult{}}
	for _, c := range checks {
		start := time.Now()
		var err error
		if d := time.Duration(c.Delay); d > 0 {
			if err = sleepCtx(ctx, d); err != nil {
				res.Checks = append(res.Checks, CheckResult{Check: c, Message: err.Error()})
				res.OK = false
				continue
			}
		}
		for attempt := 0; attempt <= c.Retries; attempt++ {
			if attempt > 0 {
				if serr := sleepCtx(ctx, retryWait); serr != nil {
					err = serr
					break
				}
			}
			err = s.runCheck(ctx, term, c)
			if err == nil {
				break
			}
		}
		cr := CheckResult{Check: c, OK: err == nil, Duration: time.Since(start)}
		if err != nil {
			cr.Message = err.Error()
			res.OK = false
		} else {
			cr.Message = "ok"
		}
		res.Checks = append(res.Checks, cr)
	}
	return res
}

func (s *Service) runCheck(ctx context.Context, term *terminal, c Check) error {
	cctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	switch c.Type {
	case CheckPing:
		if s.d.Tools == nil {
			return contracts.Errf(contracts.ErrUnavailable, "no tool runner for ping")
		}
		n := c.Count
		if n <= 0 {
			n = 3
		}
		r, err := s.d.Tools.Ping(cctx, c.Target, n, c.timeout())
		if err != nil {
			return err
		}
		if r.Received == 0 {
			return fmt.Errorf("ping %s: 0/%d replies", c.Target, r.Sent)
		}
		return nil
	case CheckSSH:
		conn, err := s.d.Dialer.DialContext(cctx, "tcp", c.Target)
		if err != nil {
			return fmt.Errorf("ssh %s: %w", c.Target, err)
		}
		defer conn.Close()
		done := make(chan error, 1)
		go func() {
			buf := make([]byte, 256)
			n, err := io.ReadAtLeast(conn, buf, 4)
			if err != nil && n < 4 {
				done <- fmt.Errorf("ssh %s: no banner: %w", c.Target, err)
				return
			}
			if !strings.HasPrefix(string(buf[:n]), "SSH-") {
				done <- fmt.Errorf("ssh %s: unexpected banner %q", c.Target, truncate(string(buf[:n]), 40))
				return
			}
			done <- nil
		}()
		select {
		case err := <-done:
			return err
		case <-cctx.Done():
			conn.Close()
			return fmt.Errorf("ssh %s: %w", c.Target, cctx.Err())
		}
	case CheckPrompt:
		if term == nil {
			return contracts.Errf(contracts.ErrUnavailable, "no session")
		}
		return term.detectPrompt(cctx, c.timeout())
	case CheckExpect:
		if term == nil {
			return contracts.Errf(contracts.ErrUnavailable, "no session")
		}
		re, err := regexp.Compile(c.Expect)
		if err != nil {
			return err
		}
		out, err := term.command(cctx, c.Command, c.timeout())
		if err != nil {
			return err
		}
		if !re.MatchString(out) {
			return fmt.Errorf("output of %q does not match %q", c.Command, c.Expect)
		}
		return nil
	}
	return contracts.Errf(contracts.ErrInvalid, "unknown check")
}
