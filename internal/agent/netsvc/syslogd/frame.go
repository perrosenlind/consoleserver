package syslogd

import (
	"bufio"
	"errors"
	"io"
)

// errOversize marks a frame longer than the configured maximum; the frame
// is skipped and reading can continue.
var errOversize = errors.New("syslog frame exceeds maximum size")

// errBadFrame marks an unrecoverable framing error (connection is closed).
var errBadFrame = errors.New("invalid octet-counting frame")

// readFrame reads one RFC 6587 frame: octet counting ("LEN SP MSG") when
// the frame starts with a digit, otherwise non-transparent framing ending
// in LF (a trailing NUL-terminated stream is tolerated by cleanText). max
// bounds the returned message length; longer frames are discarded and
// errOversize is returned.
func readFrame(r *bufio.Reader, max int) ([]byte, error) {
	c, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	if c[0] >= '1' && c[0] <= '9' {
		n := 0
		for i := 0; ; i++ {
			b, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			if b == ' ' {
				break
			}
			if b < '0' || b > '9' || i >= 9 {
				return nil, errBadFrame
			}
			n = n*10 + int(b-'0')
		}
		if n > max {
			if _, err := r.Discard(n); err != nil {
				return nil, err
			}
			return nil, errOversize
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
	var out []byte
	oversize := false
	for {
		chunk, err := r.ReadSlice('\n')
		if !oversize {
			if len(out)+len(chunk) > max+1 { // +1 for the LF itself
				oversize = true
				out = nil
			} else {
				out = append(out, chunk...)
			}
		}
		switch {
		case err == nil:
			if oversize {
				return nil, errOversize
			}
			return out, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(out) > 0 && !oversize:
			return out, nil
		default:
			if oversize && errors.Is(err, io.EOF) {
				return nil, errOversize
			}
			return nil, err
		}
	}
}
