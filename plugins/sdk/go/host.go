package csdplugin

import "encoding/base64"

// Log writes a structured log line through the host (always allowed,
// rate-limited by the per-call host-call budget). level: debug|info|warn|error.
func Log(level, msg string, attrs map[string]any) error {
	return callHost("log", map[string]any{"level": level, "msg": msg, "attrs": attrs}, nil)
}

// SerialBuffer is the result of SerialReadBuffer.
type SerialBuffer struct {
	Data    []byte `json:"data"` // base64 on the wire
	NextSeq uint64 `json:"next_seq"`
}

// SerialReadBuffer reads recent output of a session the host bound to the
// current call. Requires capability serial.read.
func SerialReadBuffer(sessionID string, fromSeq uint64, maxBytes int) (SerialBuffer, error) {
	var out SerialBuffer
	err := callHost("serial_read_buffer", map[string]any{"session_id": sessionID, "from_seq": fromSeq, "max_bytes": maxBytes}, &out)
	return out, err
}

// SerialSend sends text to a session bound to the current call. The input
// passes the host's risk pipeline with source PLUGIN. Secret handles from
// SecretUse may be embedded as {{secret:<handle>}}. Requires serial.write.
func SerialSend(sessionID, text string) error {
	return callHost("serial_send", map[string]any{"session_id": sessionID, "text": text}, nil)
}

// HTTPRequest is an outbound request (allowlisted hosts only).
type HTTPRequest struct {
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers,omitempty"` // values may contain {{secret:<handle>}}
	Body      []byte            `json:"body,omitempty"`
	TimeoutMS int               `json:"timeout_ms,omitempty"`
}

// HTTPResponse is the (size-bounded) response.
type HTTPResponse struct {
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      []byte            `json:"body,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
}

// HTTPFetch performs an HTTP request. Requires http.outbound with the target host.
func HTTPFetch(req HTTPRequest) (HTTPResponse, error) {
	var out HTTPResponse
	err := callHost("http_fetch", req, &out)
	return out, err
}

// SecretUse returns an opaque handle for a granted secret. The handle is
// valid only during the current call and can be embedded in SerialSend text
// or HTTP headers; the plaintext never enters plugin memory.
func SecretUse(name string) (string, error) {
	var out struct {
		Handle string `json:"handle"`
	}
	err := callHost("secret_use", map[string]any{"name": name}, &out)
	return out.Handle, err
}

// SecretRead returns a secret's plaintext. Requires secrets with read: true.
func SecretRead(name string) ([]byte, error) {
	var out struct {
		Value []byte `json:"value"`
	}
	err := callHost("secret_read", map[string]any{"name": name}, &out)
	return out.Value, err
}

// FSRead reads a file inside a granted filesystem path.
func FSRead(path string) ([]byte, error) {
	var out struct {
		Data []byte `json:"data"`
	}
	err := callHost("fs_read", map[string]any{"path": path}, &out)
	return out.Data, err
}

// FSWrite writes a file inside a granted read-write filesystem path.
func FSWrite(path string, data []byte) error {
	return callHost("fs_write", map[string]any{"path": path, "data": base64.StdEncoding.EncodeToString(data)}, nil)
}

// DataRead reads one of the plugin's own data files declared in plugin.yaml.
func DataRead(name string) ([]byte, error) {
	var out struct {
		Data []byte `json:"data"`
	}
	err := callHost("data_read", map[string]any{"name": name}, &out)
	return out.Data, err
}

// Event is a plugin-originated event. The host prefixes Type with
// "plugin.<id>." and tags it with source PLUGIN.
type Event struct {
	Type      string         `json:"type"`
	Severity  string         `json:"severity,omitempty"`
	Message   string         `json:"message"`
	SessionID string         `json:"session_id,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// EmitEvent publishes an event.
func EmitEvent(ev Event) error { return callHost("emit_event", ev, nil) }

// KVGet reads a value from the plugin's private, persistent key-value store.
func KVGet(key string) (value []byte, found bool, err error) {
	var out struct {
		Value []byte `json:"value"`
		Found bool   `json:"found"`
	}
	err = callHost("kv_get", map[string]any{"key": key}, &out)
	return out.Value, out.Found, err
}

// KVSet stores a value (nil value deletes). Subject to the plugin's KV quota.
func KVSet(key string, value []byte) error {
	req := map[string]any{"key": key}
	if value == nil {
		req["delete"] = true
	} else {
		req["value"] = base64.StdEncoding.EncodeToString(value)
	}
	return callHost("kv_set", req, nil)
}
