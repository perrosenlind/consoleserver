package netterm

import (
	"regexp"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Default scripted-login prompts (case-insensitive, matched against the end
// of recent RX).
const (
	DefaultLoginPrompt    = `(?i)(login|user ?name|user)\s*:\s*$`
	DefaultPasswordPrompt = `(?i)pass(word|code|phrase)?\s*:\s*$`
	DefaultLoginFailure   = `(?i)(login incorrect|incorrect password|authentication failed|access denied|login invalid|bad password|% *login invalid)`
	DefaultLoginTimeout   = 30 * time.Second

	loginTail = 512 // bound on buffered RX for prompt matching
)

// TelnetLogin drives a scripted login with supplied credentials: on a login
// prompt it sends Username, on a password prompt Password, each at most
// once (a repeated prompt after the password means the login failed; the
// script never retries). The credentials are written directly to the
// connection, so they never enter the session ring or log as TX.
type TelnetLogin struct {
	Username string
	Password []byte // copied by DialTelnet; zeroed after use and on Close

	// Prompt regexes (nil: the Default* patterns). Matched against the tail
	// of recent RX.
	LoginPrompt    *regexp.Regexp
	PasswordPrompt *regexp.Regexp
	FailurePrompt  *regexp.Regexp
	// Timeout bounds the whole script from connect (default 30s).
	Timeout time.Duration
}

// CompileLoginPrompts compiles optional prompt regexes ("" = default).
func CompileLoginPrompts(login, password, failure string) (l, p, f *regexp.Regexp, err error) {
	c := func(s, def string) (*regexp.Regexp, error) {
		if s == "" {
			s = def
		}
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, contracts.Errf(contracts.ErrInvalid, "netterm: bad login prompt regex: "+err.Error())
		}
		return re, nil
	}
	if l, err = c(login, DefaultLoginPrompt); err != nil {
		return
	}
	if p, err = c(password, DefaultPasswordPrompt); err != nil {
		return
	}
	f, err = c(failure, DefaultLoginFailure)
	return
}

// Login script stages, reported in EvLogin events (Data["stage"]); events
// never contain credential values.
const (
	LoginUsernameSent = "username_sent"
	LoginPasswordSent = "password_sent"
	LoginFailed       = "failed"
	LoginTimeout      = "timeout"
)

type loginState struct {
	user     string
	pass     []byte
	reLogin  *regexp.Regexp
	rePass   *regexp.Regexp
	reFail   *regexp.Regexp
	deadline time.Time

	tail     []byte
	userSent bool
	passSent bool
	done     bool
}

func newLoginState(l *TelnetLogin, now time.Time) *loginState {
	if l == nil || (l.Username == "" && len(l.Password) == 0) {
		return nil
	}
	dl, dp, df, _ := CompileLoginPrompts("", "", "")
	st := &loginState{user: l.Username, pass: append([]byte(nil), l.Password...), reLogin: l.LoginPrompt, rePass: l.PasswordPrompt, reFail: l.FailurePrompt}
	if st.reLogin == nil {
		st.reLogin = dl
	}
	if st.rePass == nil {
		st.rePass = dp
	}
	if st.reFail == nil {
		st.reFail = df
	}
	to := l.Timeout
	if to <= 0 {
		to = DefaultLoginTimeout
	}
	st.deadline = now.Add(to)
	return st
}

// userDriving reports whether session TX p means the user has taken over:
// anything after the password was sent, or more than a wake-up CR/LF before.
func (st *loginState) userDriving(p []byte) bool {
	if st.passSent {
		return true
	}
	for _, b := range p {
		if b != '\r' && b != '\n' {
			return true
		}
	}
	return false
}

func (st *loginState) zero() {
	for i := range st.pass {
		st.pass[i] = 0
	}
	st.pass = nil
}

func (st *loginState) finish() {
	st.done = true
	st.tail = nil
	st.zero()
}

// feed consumes RX. It returns bytes to send (a credential line) and a
// stage to report ("" = none).
func (st *loginState) feed(rx []byte, now time.Time) (send []byte, stage string) {
	if st.done {
		return nil, ""
	}
	if now.After(st.deadline) {
		st.finish()
		if st.passSent {
			return nil, "" // no failure seen within the window: done
		}
		return nil, LoginTimeout
	}
	st.tail = append(st.tail, rx...)
	if len(st.tail) > loginTail {
		st.tail = append(st.tail[:0], st.tail[len(st.tail)-loginTail:]...)
	}
	switch {
	case st.passSent:
		if st.reFail.Match(st.tail) || st.reLogin.Match(st.tail) || st.rePass.Match(st.tail) {
			st.finish()
			return nil, LoginFailed
		}
	case st.rePass.Match(st.tail):
		st.tail = st.tail[:0]
		if len(st.pass) == 0 {
			st.finish() // nothing to send: the user types it
			return nil, ""
		}
		send = append(append([]byte(nil), st.pass...), '\r')
		st.zero()
		st.passSent = true
		return send, LoginPasswordSent
	case st.reLogin.Match(st.tail):
		st.tail = st.tail[:0]
		if st.userSent || st.user == "" {
			st.finish() // repeated login prompt before a password: failed
			if st.userSent {
				return nil, LoginFailed
			}
			return nil, ""
		}
		st.userSent = true
		return append([]byte(st.user), '\r'), LoginUsernameSent
	}
	return nil, ""
}

func loginEvent(stage string) contracts.SessionEvent {
	msg := map[string]string{
		LoginUsernameSent: "telnet login: username sent",
		LoginPasswordSent: "telnet login: password sent",
		LoginFailed:       "telnet login failed (no retry)",
		LoginTimeout:      "telnet login script timed out",
	}[stage]
	return contracts.SessionEvent{Type: contracts.EvLogin, Message: msg, Data: map[string]any{"stage": stage, "kind": "telnet"}}
}
