//go:build !linux

package server

import "syscall"

// freebindControl is a no-op off Linux (bind retry covers late addresses).
func freebindControl(string, string, syscall.RawConn) error { return nil }
