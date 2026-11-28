//go:build wasip1 && wasm

package csdplugin

import (
	"runtime"
	"sync"
	"unsafe"
)

// ---- guest exports ----------------------------------------------------------

// pinned keeps host-visible buffers reachable until csd_free.
var (
	pinMu  sync.Mutex
	pinned = map[uint32][]byte{}
)

func pin(b []byte) uint32 {
	if len(b) == 0 {
		return 0
	}
	p := uint32(uintptr(unsafe.Pointer(&b[0])))
	pinMu.Lock()
	pinned[p] = b
	pinMu.Unlock()
	return p
}

func pinnedBytes(ptr, n uint32) []byte {
	if n == 0 {
		return nil
	}
	pinMu.Lock()
	b, ok := pinned[ptr]
	pinMu.Unlock()
	if !ok || uint32(len(b)) < n {
		return nil
	}
	return b[:n]
}

//go:wasmexport csd_abi_version
func csdABIVersion() uint32 { return ABIVersion }

//go:wasmexport csd_alloc
func csdAlloc(size uint32) uint32 {
	if size == 0 {
		size = 1
	}
	return pin(make([]byte, size))
}

//go:wasmexport csd_free
func csdFree(ptr, size uint32) {
	pinMu.Lock()
	delete(pinned, ptr)
	pinMu.Unlock()
}

//go:wasmexport csd_call
func csdCall(fnPtr, fnLen, inPtr, inLen uint32) uint64 {
	fn := string(pinnedBytes(fnPtr, fnLen))
	in := append([]byte(nil), pinnedBytes(inPtr, inLen)...)
	out := dispatch(fn, in)
	p := pin(out)
	return uint64(p)<<32 | uint64(uint32(len(out)))
}

// ---- host imports -----------------------------------------------------------

//go:wasmimport csd result_len
func hostResultLen() int32

//go:wasmimport csd result_read
func hostResultRead(ptr unsafe.Pointer, n uint32) int32

//go:wasmimport csd log
func hostLog(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd serial_read_buffer
func hostSerialRead(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd serial_send
func hostSerialSend(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd http_fetch
func hostHTTPFetch(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd secret_use
func hostSecretUse(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd secret_read
func hostSecretRead(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd fs_read
func hostFSRead(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd fs_write
func hostFSWrite(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd data_read
func hostDataRead(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd emit_event
func hostEmitEvent(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd kv_get
func hostKVGet(ptr unsafe.Pointer, n uint32) int64

//go:wasmimport csd kv_set
func hostKVSet(ptr unsafe.Pointer, n uint32) int64

var imports = map[string]func(unsafe.Pointer, uint32) int64{
	"log":                hostLog,
	"serial_read_buffer": hostSerialRead,
	"serial_send":        hostSerialSend,
	"http_fetch":         hostHTTPFetch,
	"secret_use":         hostSecretUse,
	"secret_read":        hostSecretRead,
	"fs_read":            hostFSRead,
	"fs_write":           hostFSWrite,
	"data_read":          hostDataRead,
	"emit_event":         hostEmitEvent,
	"kv_get":             hostKVGet,
	"kv_set":             hostKVSet,
}

type wasmHost struct{}

func init() { host = wasmHost{} }

func (wasmHost) call(name string, in []byte) (int64, error) {
	f, ok := imports[name]
	if !ok {
		return 0, &Error{Code: CodeNotFound, Name: "not_found", Message: "unknown host function " + name}
	}
	var p unsafe.Pointer
	if len(in) > 0 {
		p = unsafe.Pointer(&in[0])
	}
	st := f(p, uint32(len(in)))
	runtime.KeepAlive(in)
	return st, nil
}

func (wasmHost) readResult(n int) ([]byte, error) {
	if n < 0 {
		n = int(hostResultLen())
		if n <= 0 {
			return nil, nil
		}
	}
	buf := make([]byte, n)
	if hostResultRead(unsafe.Pointer(&buf[0]), uint32(n)) < 0 {
		return nil, &Error{Code: CodeNoResult, Name: "no_result"}
	}
	return buf, nil
}
