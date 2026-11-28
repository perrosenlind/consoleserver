package api

import (
	"crypto/rand"
	"sync"
	"time"
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	idMu   sync.Mutex
	idLast [16]byte
	idMs   uint64
)

// NewID returns a ULID (26 chars, Crockford base32). IDs are monotonic
// within this process, so they sort by creation order.
func NewID() string { return newIDAt(time.Now()) }

func newIDAt(t time.Time) string {
	ms := uint64(t.UnixMilli())
	idMu.Lock()
	var b [16]byte
	if ms <= idMs {
		// Same (or earlier) millisecond: increment the random part.
		b = idLast
		for i := 15; i >= 6; i-- {
			b[i]++
			if b[i] != 0 {
				break
			}
		}
	} else {
		idMs = ms
		b[0], b[1], b[2] = byte(ms>>40), byte(ms>>32), byte(ms>>24)
		b[3], b[4], b[5] = byte(ms>>16), byte(ms>>8), byte(ms)
		_, _ = rand.Read(b[6:])
		b[6] &= 0x7f // headroom for increments
	}
	idLast = b
	idMu.Unlock()
	return encodeULID(b)
}

func encodeULID(b [16]byte) string {
	// 128 bits -> 26 base32 chars (first char holds 3 bits).
	var out [26]byte
	var hi, lo uint64
	for i := 0; i < 8; i++ {
		hi = hi<<8 | uint64(b[i])
		lo = lo<<8 | uint64(b[8+i])
	}
	for i := 25; i >= 0; i-- {
		out[i] = crockford[lo&31]
		lo = lo>>5 | (hi&31)<<59
		hi >>= 5
	}
	return string(out[:])
}
