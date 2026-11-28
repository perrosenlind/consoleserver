// Package logwriter implements the per-session log consumer of ADR-004.
//
// Layout: <dir>/<log-key>/<YYYY-MM-DD>/<session-id>.csl plus a sparse
// <session-id>.idx alongside. New files are CSL2: the magic "CSL2" then
// framed records with a sync word, length and CRC32C so readers can
// resynchronise after damage (see format.go and docs/12-storage.md §4.2).
// Files written by older brokers (CSL1) are still read and, when reopened
// on the same UTC day, appended to in CSL1.
//
// Reopening an existing file for append (broker restart on the same day)
// first validates its tail: a torn last record (power loss mid-write) is
// truncated away, and index entries past the new end are dropped, so new
// records never follow garbage. The writer fsyncs the .csl every
// SyncInterval while it has unsynced data and on close.
//
// The .idx file is a sequence of 16-byte entries (i64 ts_ns, u64 offset)
// written for the first record of each opened file and then whenever the
// record time has advanced IndexInterval past the previous entry.
//
// The Writer never blocks its producer: Offer is a non-blocking send on a
// bounded channel; when full the frame is dropped and counted, OnOverflow is
// called once per overflow episode and an EvLogOverflow record is written to
// the log when the writer catches up.
package logwriter

import (
	"bufio"
	"encoding/binary"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Defaults.
const (
	DefaultIndexInterval = 5 * time.Second
	DefaultFlushInterval = time.Second
	DefaultFlushBytes    = 64 << 10
	DefaultBuffer        = 4096
	// DefaultSyncInterval bounds data loss on power failure. Every sync is
	// an SD-card flush: shorter intervals lose less but wear more.
	DefaultSyncInterval = 5 * time.Second
)

const idxEntryLen = 16

// Redactor masks secrets in the logged copy of TX data. It is applied only to
// TX frames and never alters what is sent to the equipment.
//
// A line-buffering redactor may return nil for a partial line; such TX
// frames are not written (the completed line is logged later).
type Redactor interface {
	RedactTX(sessionID string, src contracts.Source, data []byte) []byte
}

// RXObserver is optionally implemented by a Redactor that arms on password
// prompts in the RX stream; it is fed every logged RX frame in order.
type RXObserver interface {
	ObserveRX(sessionID string, data []byte)
}

// Flusher is optionally implemented by a line-buffering Redactor; the
// writer logs the pending (redacted) TX line when it closes.
type Flusher interface {
	Flush(sessionID string) (tx, rx []byte)
}

// File is the writable file abstraction used by the Writer (test hook).
type File interface {
	io.Writer
	io.Closer
	// Size returns the current file size (used to derive append offsets).
	Size() (int64, error)
}

// Options configures a Writer.
type Options struct {
	Dir           string // <state>/logs
	LogKey        string // adapter id for serial sessions (sanitized)
	SessionID     string
	IndexInterval time.Duration
	FlushInterval time.Duration
	FlushBytes    int
	Buffer        int
	// SyncInterval: fsync the .csl at most this often while data is
	// unsynced (0: DefaultSyncInterval; negative: only on close).
	SyncInterval time.Duration
	Redactor     Redactor
	// OnOverflow is called from Offer (the producer's goroutine) on the
	// transition into overflow, with the cumulative dropped count. It must
	// not block.
	OnOverflow func(dropped uint64)
	// OpenFile opens path for appending, creating it and parent directories
	// as needed. Default: os.OpenFile(O_APPEND|O_CREATE|O_WRONLY, 0640),
	// directories 0750. A File implementing Sync() error is fsynced.
	OpenFile func(path string) (File, error)
	// Repair validates and truncates the tail of an existing .csl/.idx
	// pair before it is reopened (default RepairTail; tests may stub it).
	Repair func(cslPath string) (version string, err error)
	Now    func() time.Time
	Logger *slog.Logger
}

type osFile struct{ *os.File }

func (f osFile) Size() (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// OpenOSFile is the default Options.OpenFile.
func OpenOSFile(path string) (File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	return osFile{f}, nil
}

// Writer is one session's log writer.
type Writer struct {
	o   Options
	log *slog.Logger

	mu     sync.RWMutex // guards closed + ch close
	closed bool
	ch     chan contracts.Frame
	flush  chan chan error
	done   chan struct{}
	err    error // final error (set before done closes)

	dropped     atomic.Uint64
	episode     atomic.Uint64
	overflowing atomic.Bool

	// goroutine state
	day     string
	csl     File
	idx     File
	cbuf    *bufio.Writer
	ibuf    *bufio.Writer
	offset  int64
	lastIdx int64
	needIdx bool
	scratch []byte
	version string    // format of the open file (MagicV1 or MagicV2)
	dirty   bool      // unsynced data written
	synced  time.Time // last fsync
}

type syncer interface{ Sync() error }

// New starts a Writer. Files are opened lazily on the first record.
func New(o Options) (*Writer, error) {
	if o.Dir == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "logwriter: Dir required")
	}
	if o.SessionID == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "logwriter: SessionID required")
	}
	if o.IndexInterval <= 0 {
		o.IndexInterval = DefaultIndexInterval
	}
	if o.FlushInterval <= 0 {
		o.FlushInterval = DefaultFlushInterval
	}
	if o.FlushBytes <= 0 {
		o.FlushBytes = DefaultFlushBytes
	}
	if o.Buffer <= 0 {
		o.Buffer = DefaultBuffer
	}
	if o.OpenFile == nil {
		o.OpenFile = OpenOSFile
	}
	if o.Repair == nil {
		o.Repair = RepairTail
	}
	if o.SyncInterval == 0 {
		o.SyncInterval = DefaultSyncInterval
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	l := o.Logger
	if l == nil {
		l = slog.Default()
	}
	w := &Writer{
		o:     o,
		log:   l.With("component", "logwriter", "session", o.SessionID),
		ch:    make(chan contracts.Frame, o.Buffer),
		flush: make(chan chan error),
		done:  make(chan struct{}),
	}
	go w.run()
	return w, nil
}

// Offer enqueues f without blocking. It returns false (and counts a drop) if
// the queue is full, or false if the writer is closed. f.Data must not be
// mutated afterwards.
func (w *Writer) Offer(f contracts.Frame) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return false
	}
	select {
	case w.ch <- f:
		return true
	default:
	}
	total := w.dropped.Add(1)
	w.episode.Add(1)
	if w.overflowing.CompareAndSwap(false, true) && w.o.OnOverflow != nil {
		w.o.OnOverflow(total)
	}
	return false
}

// Dropped returns the cumulative number of dropped frames.
func (w *Writer) Dropped() uint64 { return w.dropped.Load() }

// Flush forces buffered data to the files. It returns an error if the writer
// is closed or the write failed.
func (w *Writer) Flush() error {
	w.mu.RLock()
	if w.closed {
		w.mu.RUnlock()
		return contracts.Errf(contracts.ErrConflict, "logwriter closed")
	}
	reply := make(chan error, 1)
	w.mu.RUnlock()
	select {
	case w.flush <- reply:
		return <-reply
	case <-w.done:
		return contracts.Errf(contracts.ErrConflict, "logwriter closed")
	}
}

// Close drains queued frames, flushes and closes the files. Idempotent.
func (w *Writer) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.ch)
	}
	w.mu.Unlock()
	<-w.done
	return w.err
}

func (w *Writer) run() {
	t := time.NewTicker(w.o.FlushInterval)
	defer t.Stop()
	defer close(w.done)
	for {
		select {
		case f, ok := <-w.ch:
			if !ok {
				w.flushRedactor()
				w.err = w.closeFiles()
				return
			}
			w.handle(f)
		case reply := <-w.flush:
			reply <- w.flushFiles()
		case <-t.C:
			if err := w.flushFiles(); err != nil {
				w.log.Warn("log flush failed", "err", err)
			}
			w.maybeSync(false)
		}
	}
}

// maybeSync fsyncs the .csl if it has unsynced data and SyncInterval passed
// (or force).
func (w *Writer) maybeSync(force bool) {
	if w.csl == nil || !w.dirty {
		return
	}
	if !force && (w.o.SyncInterval < 0 || time.Since(w.synced) < w.o.SyncInterval) {
		return
	}
	if s, ok := w.csl.(syncer); ok {
		if err := s.Sync(); err != nil {
			w.log.Warn("log fsync failed", "err", err)
			return
		}
	}
	w.dirty = false
	w.synced = time.Now()
}

func (w *Writer) handle(f contracts.Frame) {
	if ep := w.episode.Swap(0); ep > 0 {
		w.overflowing.Store(false)
		ts := f.TS
		if ts == 0 {
			ts = w.o.Now().UnixNano()
		}
		w.write(contracts.Frame{TS: ts, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{
			Type: contracts.EvLogOverflow, Count: ep, Message: "log writer fell behind; frames dropped",
		}})
	}
	if w.o.Redactor != nil && len(f.Data) > 0 {
		switch f.Dir {
		case contracts.DirTX:
			f.Data = w.o.Redactor.RedactTX(w.o.SessionID, f.Source, f.Data)
			if len(f.Data) == 0 {
				return // partial line buffered by the redactor
			}
		case contracts.DirRX:
			if o, ok := w.o.Redactor.(RXObserver); ok {
				o.ObserveRX(w.o.SessionID, f.Data)
			}
		}
	}
	w.write(f)
}

// flushRedactor writes the redactor's pending TX line, if any.
func (w *Writer) flushRedactor() {
	fl, ok := w.o.Redactor.(Flusher)
	if !ok {
		return
	}
	if tx, _ := fl.Flush(w.o.SessionID); len(tx) > 0 {
		w.write(contracts.Frame{TS: w.o.Now().UnixNano(), Dir: contracts.DirTX, Data: tx})
	}
}

func (w *Writer) write(f contracts.Frame) {
	if f.TS == 0 {
		f.TS = w.o.Now().UnixNano()
	}
	day := time.Unix(0, f.TS).UTC().Format(time.DateOnly)
	if day != w.day || w.csl == nil {
		if err := w.roll(day); err != nil {
			w.log.Error("open log file failed", "err", err)
			return
		}
	}
	if w.needIdx || f.TS >= w.lastIdx+int64(w.o.IndexInterval) {
		var e [idxEntryLen]byte
		binary.BigEndian.PutUint64(e[:8], uint64(f.TS))
		binary.BigEndian.PutUint64(e[8:], uint64(w.offset))
		w.ibuf.Write(e[:])
		w.lastIdx = f.TS
		w.needIdx = false
	}
	if w.version == MagicV1 {
		w.scratch = encodeRecordV1(w.scratch[:0], f)
	} else {
		w.scratch = encodeRecord(w.scratch[:0], f)
	}
	n, err := w.cbuf.Write(w.scratch)
	w.offset += int64(n)
	w.dirty = true
	if err != nil {
		w.log.Error("log write failed", "err", err)
	}
	if w.cbuf.Buffered() >= w.o.FlushBytes {
		if err := w.flushFiles(); err != nil {
			w.log.Warn("log flush failed", "err", err)
		}
	}
}

func (w *Writer) roll(day string) error {
	if err := w.closeFiles(); err != nil {
		w.log.Warn("closing previous log day failed", "err", err)
	}
	t, _ := time.Parse(time.DateOnly, day)
	p := Path(w.o.Dir, w.o.LogKey, w.o.SessionID, t)
	version, err := w.o.Repair(p)
	if err != nil {
		w.log.Warn("log tail check failed; appending anyway", "path", p, "err", err)
	}
	csl, err := w.o.OpenFile(p)
	if err != nil {
		return err
	}
	idx, err := w.o.OpenFile(strings.TrimSuffix(p, ".csl") + ".idx")
	if err != nil {
		csl.Close()
		return err
	}
	size, err := csl.Size()
	if err != nil {
		csl.Close()
		idx.Close()
		return err
	}
	w.csl, w.idx = csl, idx
	w.cbuf = bufio.NewWriterSize(csl, w.o.FlushBytes+4096)
	w.ibuf = bufio.NewWriterSize(idx, 4096)
	w.offset = size
	w.version = version
	if size == 0 || (version != MagicV1 && version != MagicV2) {
		w.version = MagicV2
	}
	if size == 0 {
		w.cbuf.WriteString(Magic)
		w.offset = int64(len(Magic))
	}
	w.synced = time.Now()
	w.day = day
	w.needIdx = true
	return nil
}

func (w *Writer) flushFiles() error {
	if w.cbuf == nil {
		return nil
	}
	err := w.cbuf.Flush()
	if e := w.ibuf.Flush(); err == nil {
		err = e
	}
	return err
}

func (w *Writer) closeFiles() error {
	if w.csl == nil {
		return nil
	}
	err := w.flushFiles()
	w.maybeSync(true)
	if e := w.csl.Close(); err == nil {
		err = e
	}
	if e := w.idx.Close(); err == nil {
		err = e
	}
	w.csl, w.idx, w.cbuf, w.ibuf, w.day = nil, nil, nil, nil, ""
	return err
}

// sanitize makes s safe as a single path component.
func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '/', '\\', 0:
			return '_'
		}
		return r
	}, s)
	if s == "" || s == "." || s == ".." {
		return "unknown"
	}
	return s
}

// Path returns the .csl path for a session on the given (UTC) day.
func Path(dir, logKey, sessionID string, day time.Time) string {
	return filepath.Join(dir, sanitize(logKey), day.UTC().Format(time.DateOnly), sanitize(sessionID)+".csl")
}
