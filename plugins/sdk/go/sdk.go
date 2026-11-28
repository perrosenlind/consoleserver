// Package csdplugin is the guest-side SDK for consoleserver WebAssembly
// plugins written in Go.
//
// Build plugins with:
//
//	GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o plugin.wasm .
//
// The authoritative ABI reference is internal/app/plugin/ABI.md. In short:
// the guest exports csd_alloc, csd_free, csd_call and csd_abi_version; the
// host provides capability-gated functions in the "csd" import module. All
// payloads are JSON.
//
// A plugin registers handlers in init() (main is never called for a
// c-shared/reactor module):
//
//	func init() {
//		csdplugin.HandleJSON("fingerprint", func(in csdplugin.FingerprintInput) (csdplugin.FingerprintResult, error) { ... })
//	}
//	func main() {}
//
// On non-wasm platforms the package compiles (so `go vet ./...` works) but
// every host function returns ErrNotWasm.
package csdplugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
)

// ABIVersion is the ABI version implemented by this SDK.
const ABIVersion = 1

// Handler handles one exported plugin function. input is the raw JSON
// argument object; the returned value is JSON-encoded as the result.
type Handler func(input []byte) (any, error)

var (
	handlersMu sync.RWMutex
	handlers   = map[string]Handler{}
)

// Handle registers h as the implementation of function fn. Registering the
// same name twice replaces the earlier handler.
func Handle(fn string, h Handler) {
	if fn == "" || h == nil {
		panic("csdplugin: Handle requires a name and a handler")
	}
	handlersMu.Lock()
	handlers[fn] = h
	handlersMu.Unlock()
}

// HandleJSON registers a typed handler: the input is decoded into In and the
// returned Out is encoded as the result.
func HandleJSON[In, Out any](fn string, h func(In) (Out, error)) {
	Handle(fn, func(input []byte) (any, error) {
		var in In
		if len(input) > 0 {
			if err := json.Unmarshal(input, &in); err != nil {
				return nil, &Error{Code: CodeInvalid, Name: "invalid_argument", Message: "decode input: " + err.Error()}
			}
		}
		return h(in)
	})
}

// Functions returns the sorted names of all registered handlers.
func Functions() []string {
	handlersMu.RLock()
	defer handlersMu.RUnlock()
	out := make([]string, 0, len(handlers))
	for k := range handlers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Error is returned by host functions (negative status codes) and may be
// returned by handlers to report a structured error to the host.
type Error struct {
	Code    int    `json:"-"`
	Name    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	if e.Message == "" {
		return e.Name
	}
	return e.Name + ": " + e.Message
}

// Host status codes (negative return values of csd.* imports).
const (
	CodeDenied          = -1
	CodeInvalid         = -2
	CodeBudget          = -3
	CodeNotFound        = -4
	CodeQuota           = -5
	CodeTooLarge        = -6
	CodeRiskBlocked     = -7
	CodeApprovalRequire = -8
	CodeUnavailable     = -9
	CodeInternal        = -10
	CodeNoResult        = -11
)

var codeNames = map[int]string{
	CodeDenied: "capability_denied", CodeInvalid: "invalid_argument", CodeBudget: "budget_exceeded",
	CodeNotFound: "not_found", CodeQuota: "quota_exceeded", CodeTooLarge: "too_large",
	CodeRiskBlocked: "risk_blocked", CodeApprovalRequire: "approval_required",
	CodeUnavailable: "unavailable", CodeInternal: "internal", CodeNoResult: "no_result",
}

// CodeName returns the symbolic name of a host status code.
func CodeName(code int) string {
	if n, ok := codeNames[code]; ok {
		return n
	}
	return fmt.Sprintf("error_%d", code)
}

// ErrNotWasm is returned by host functions when not running inside the host.
var ErrNotWasm = errors.New("csdplugin: not running as a wasm plugin")

// IsCode reports whether err is a host *Error with the given status code.
func IsCode(err error, code int) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

type envelope struct {
	Result any    `json:"result,omitempty"`
	Error  *Error `json:"error,omitempty"`
}

// dispatch runs handler fn with input and returns the JSON response envelope.
// It never panics: handler panics are converted into an "internal" error.
func dispatch(fn string, input []byte) (out []byte) {
	defer func() {
		if r := recover(); r != nil {
			out, _ = json.Marshal(envelope{Error: &Error{Name: "internal", Message: fmt.Sprint("panic: ", r)}})
		}
	}()
	handlersMu.RLock()
	h, ok := handlers[fn]
	handlersMu.RUnlock()
	if !ok {
		out, _ = json.Marshal(envelope{Error: &Error{Name: "not_found", Message: "unknown function " + fn}})
		return out
	}
	res, err := h(input)
	if err != nil {
		var e *Error
		if !errors.As(err, &e) {
			e = &Error{Name: "plugin_error", Message: err.Error()}
		}
		out, _ = json.Marshal(envelope{Error: e})
		return out
	}
	b, merr := json.Marshal(envelope{Result: res})
	if merr != nil {
		b, _ = json.Marshal(envelope{Error: &Error{Name: "internal", Message: "encode result: " + merr.Error()}})
	}
	return b
}

// hostCaller is the transport to the host's csd module. The wasm build
// implements it with go:wasmimport; other builds use a stub (or a fake in
// tests).
type hostCaller interface {
	call(name string, in []byte) (status int64, err error)
	readResult(n int) ([]byte, error)
}

var host hostCaller = stubHost{}

type stubHost struct{}

func (stubHost) call(string, []byte) (int64, error) { return 0, ErrNotWasm }
func (stubHost) readResult(int) ([]byte, error)     { return nil, ErrNotWasm }

// callHost invokes a host function with a JSON request and decodes the JSON
// response into out (if non-nil).
func callHost(name string, req any, out any) error {
	var in []byte
	if req != nil {
		b, err := json.Marshal(req)
		if err != nil {
			return err
		}
		in = b
	}
	st, err := host.call(name, in)
	if err != nil {
		return err
	}
	if st < 0 {
		e := &Error{Code: int(st), Name: CodeName(int(st))}
		// The host leaves a {"code","message"} JSON error as pending result.
		if b, rerr := host.readResult(-1); rerr == nil && len(b) > 0 {
			var detail Error
			if json.Unmarshal(b, &detail) == nil {
				e.Message = detail.Message
			}
		}
		return e
	}
	if st == 0 {
		return nil
	}
	b, err := host.readResult(int(st))
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}
