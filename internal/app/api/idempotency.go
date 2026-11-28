package api

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// HeaderIdempotencyKey is honoured on POST requests.
const HeaderIdempotencyKey = "Idempotency-Key"

// idemEntry is one cached (or in-flight) response.
type idemEntry struct {
	key      string
	reqHash  [32]byte
	done     bool
	status   int
	ctype    string
	body     []byte
	storedAt time.Time
}

// IdempotencyCache is a bounded LRU of POST responses keyed by
// method+path+Idempotency-Key, with a TTL.
type IdempotencyCache struct {
	mu      sync.Mutex
	max     int
	ttl     time.Duration
	maxBody int
	now     func() time.Time
	ll      *list.List
	m       map[string]*list.Element
}

// NewIdempotencyCache returns a cache with at most max entries kept for ttl.
func NewIdempotencyCache(max int, ttl time.Duration) *IdempotencyCache {
	if max <= 0 {
		max = 1024
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &IdempotencyCache{max: max, ttl: ttl, maxBody: 256 << 10, now: time.Now, ll: list.New(), m: map[string]*list.Element{}}
}

// Len returns the number of entries (including in-flight).
func (c *IdempotencyCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

func (c *IdempotencyCache) removeLocked(el *list.Element) {
	c.ll.Remove(el)
	delete(c.m, el.Value.(*idemEntry).key)
}

// begin looks up key. It returns (entry, false) for a completed replayable
// entry, (nil, true) when the caller should run the request (an in-flight
// placeholder was inserted), or an error for conflicts.
func (c *IdempotencyCache) begin(key string, h [32]byte) (*idemEntry, bool, *contracts.Error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if el, ok := c.m[key]; ok {
		e := el.Value.(*idemEntry)
		if e.done && now.Sub(e.storedAt) > c.ttl {
			c.removeLocked(el)
		} else {
			if e.reqHash != h {
				return nil, false, contracts.Errf(contracts.ErrConflict, "Idempotency-Key reused with a different request")
			}
			if !e.done {
				return nil, false, contracts.Errf(contracts.ErrConflict, "a request with this Idempotency-Key is in progress")
			}
			c.ll.MoveToFront(el)
			cp := *e
			return &cp, false, nil
		}
	}
	for c.ll.Len() >= c.max {
		// Evict the least recently used entry; skip in-flight ones if possible.
		victim := c.ll.Back()
		for v := victim; v != nil; v = v.Prev() {
			if v.Value.(*idemEntry).done {
				victim = v
				break
			}
		}
		c.removeLocked(victim)
	}
	c.m[key] = c.ll.PushFront(&idemEntry{key: key, reqHash: h, storedAt: now})
	return nil, true, nil
}

// finish stores the response or forgets the key (cache=false).
func (c *IdempotencyCache) finish(key string, cache bool, status int, ctype string, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.m[key]
	if !ok {
		return
	}
	if !cache {
		c.removeLocked(el)
		return
	}
	e := el.Value.(*idemEntry)
	e.done, e.status, e.ctype, e.body, e.storedAt = true, status, ctype, body, c.now()
}

// captureWriter tees the response into a bounded buffer.
type captureWriter struct {
	http.ResponseWriter
	status   int
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (w *captureWriter) WriteHeader(s int) {
	if w.status == 0 {
		w.status = s
	}
	w.ResponseWriter.WriteHeader(s)
}

func (w *captureWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if !w.overflow {
		if w.buf.Len()+len(b) > w.max {
			w.overflow = true
			w.buf.Reset()
		} else {
			w.buf.Write(b)
		}
	}
	return w.ResponseWriter.Write(b)
}

// Middleware applies idempotency to POST requests that carry the header.
// The request body must already be size-limited by the caller.
func (c *IdempotencyCache) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ikey := r.Header.Get(HeaderIdempotencyKey)
		if r.Method != http.MethodPost || ikey == "" {
			next.ServeHTTP(w, r)
			return
		}
		if len(ikey) > 255 {
			WriteError(w, invalidField(HeaderIdempotencyKey, "longer than 255 characters"))
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeErrorStatus(w, http.StatusRequestEntityTooLarge, invalid("request body too large"))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		hh := sha256.New()
		hh.Write([]byte(r.URL.RawQuery))
		hh.Write([]byte{0})
		hh.Write(body)
		var h [32]byte
		copy(h[:], hh.Sum(nil))
		key := r.Method + " " + r.URL.Path + " " + ikey

		e, run, cerr := c.begin(key, h)
		if cerr != nil {
			WriteError(w, cerr)
			return
		}
		if !run {
			if e.ctype != "" {
				w.Header().Set("Content-Type", e.ctype)
			}
			w.Header().Set("Idempotent-Replayed", "true")
			w.WriteHeader(e.status)
			_, _ = w.Write(e.body)
			return
		}
		cw := &captureWriter{ResponseWriter: w, max: c.maxBody}
		cached := false
		defer func() {
			if !cached {
				c.finish(key, false, 0, "", nil)
			}
		}()
		next.ServeHTTP(cw, r)
		if cw.status == 0 {
			cw.status = http.StatusOK
		}
		// Server errors and oversized responses are not replayed: retrying
		// them must re-execute.
		if cw.status < 500 && !cw.overflow {
			c.finish(key, true, cw.status, w.Header().Get("Content-Type"), bytes.Clone(cw.buf.Bytes()))
			cached = true
		}
	})
}
