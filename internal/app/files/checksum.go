package files

import (
	"container/list"
	"context"
	"crypto/md5"  //nolint:gosec // firmware vendor compatibility, not security
	"crypto/sha1" //nolint:gosec // firmware vendor compatibility, not security
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Algo is a checksum algorithm name.
type Algo string

const (
	SHA256 Algo = "sha256"
	MD5    Algo = "md5"  // legacy firmware portals
	SHA1   Algo = "sha1" // legacy firmware portals
)

// Checksums holds the computed digests (hex, lower-case). Empty = not computed.
type Checksums struct {
	SHA256 string `json:"sha256,omitempty"`
	MD5    string `json:"md5,omitempty"`
	SHA1   string `json:"sha1,omitempty"`
}

func (c Checksums) has(a Algo) bool {
	switch a {
	case SHA256:
		return c.SHA256 != ""
	case MD5:
		return c.MD5 != ""
	case SHA1:
		return c.SHA1 != ""
	}
	return false
}

func (c Checksums) merge(o Checksums) Checksums {
	if o.SHA256 != "" {
		c.SHA256 = o.SHA256
	}
	if o.MD5 != "" {
		c.MD5 = o.MD5
	}
	if o.SHA1 != "" {
		c.SHA1 = o.SHA1
	}
	return c
}

// ParseAlgos parses a comma-separated algorithm list; empty means sha256.
func ParseAlgos(s string) ([]Algo, error) {
	if strings.TrimSpace(s) == "" {
		return []Algo{SHA256}, nil
	}
	var out []Algo
	seen := map[Algo]bool{}
	for _, p := range strings.Split(s, ",") {
		a := Algo(strings.ToLower(strings.TrimSpace(strings.ReplaceAll(p, "-", ""))))
		switch a {
		case SHA256, MD5, SHA1:
		default:
			return nil, contracts.Errf(contracts.ErrInvalid, "unknown checksum algorithm "+p)
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, nil
}

type cacheKey struct {
	path  string
	size  int64
	mtime int64
}

type cacheEntry struct {
	key  cacheKey
	sums Checksums
}

// checksumCache is a bounded LRU keyed by (path, size, mtime): a changed
// file never matches a stale entry.
type checksumCache struct {
	mu    sync.Mutex
	max   int
	ll    *list.List
	items map[cacheKey]*list.Element
}

func newChecksumCache(max int) *checksumCache {
	return &checksumCache{max: max, ll: list.New(), items: map[cacheKey]*list.Element{}}
}

func (c *checksumCache) get(p string, size int64, mt time.Time) (Checksums, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := cacheKey{p, size, mt.UnixNano()}
	if el, ok := c.items[k]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*cacheEntry).sums, true
	}
	return Checksums{}, false
}

func (c *checksumCache) put(p string, size int64, mt time.Time, s Checksums) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := cacheKey{p, size, mt.UnixNano()}
	if el, ok := c.items[k]; ok {
		e := el.Value.(*cacheEntry)
		e.sums = e.sums.merge(s)
		c.ll.MoveToFront(el)
		return
	}
	c.items[k] = c.ll.PushFront(&cacheEntry{key: k, sums: s})
	for c.ll.Len() > c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.items, old.Value.(*cacheEntry).key)
	}
}

func (c *checksumCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// Checksum computes (or returns cached) digests for a regular file in a
// single streaming pass over the requested algorithms.
func (m *Manager) Checksum(ctx context.Context, p string, algos []Algo) (Checksums, error) {
	if len(algos) == 0 {
		algos = []Algo{SHA256}
	}
	f, ent, err := m.Open(ctx, p)
	if err != nil {
		return Checksums{}, err
	}
	defer f.Close()
	cached, ok := m.cache.get(ent.Path, ent.Size, ent.ModTime)
	missing := algos[:0:0]
	for _, a := range algos {
		if !ok || !cached.has(a) {
			missing = append(missing, a)
		}
	}
	if len(missing) == 0 {
		return pick(cached, algos), nil
	}
	hs := map[Algo]hash.Hash{}
	var ws []io.Writer
	for _, a := range missing {
		var h hash.Hash
		switch a {
		case SHA256:
			h = sha256.New()
		case MD5:
			h = md5.New() //nolint:gosec
		case SHA1:
			h = sha1.New() //nolint:gosec
		default:
			return Checksums{}, contracts.Errf(contracts.ErrInvalid, "unknown checksum algorithm "+string(a))
		}
		hs[a] = h
		ws = append(ws, h)
	}
	if _, err := io.Copy(io.MultiWriter(ws...), ctxReader{ctx, f}); err != nil {
		if ctx.Err() != nil {
			return Checksums{}, ctx.Err()
		}
		return Checksums{}, mapFSError(err)
	}
	var got Checksums
	for a, h := range hs {
		v := hex.EncodeToString(h.Sum(nil))
		switch a {
		case SHA256:
			got.SHA256 = v
		case MD5:
			got.MD5 = v
		case SHA1:
			got.SHA1 = v
		}
	}
	// Re-stat: only cache if the file did not change while hashing.
	if fi, err := f.Stat(); err == nil && fi.Size() == ent.Size && fi.ModTime().Equal(ent.ModTime) {
		m.cache.put(ent.Path, ent.Size, ent.ModTime, got)
	}
	return pick(cached.merge(got), algos), nil
}

func pick(c Checksums, algos []Algo) Checksums {
	var out Checksums
	for _, a := range algos {
		switch a {
		case SHA256:
			out.SHA256 = c.SHA256
		case MD5:
			out.MD5 = c.MD5
		case SHA1:
			out.SHA1 = c.SHA1
		}
	}
	return out
}
