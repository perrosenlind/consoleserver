package logwriter

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Record is one decoded log record.
type Record struct {
	TS     int64
	Seq    uint64 // broker session seq (CSL2; 0 in CSL1 files)
	Dir    contracts.Direction
	Source contracts.Source
	Client string
	Data   []byte                  // rx/tx bytes (nil for events)
	Event  *contracts.SessionEvent // events only
}

// seekOffset returns the offset of the last index entry with ts <= from, or
// len(Magic) if there is none (or the index is missing).
func seekOffset(idxPath string, from int64) int64 {
	off := int64(len(Magic))
	b, err := os.ReadFile(idxPath)
	if err != nil {
		return off
	}
	for i := 0; i+idxEntryLen <= len(b); i += idxEntryLen {
		ts := int64(binary.BigEndian.Uint64(b[i:]))
		if ts > from {
			break
		}
		if o := int64(binary.BigEndian.Uint64(b[i+8:])); o >= off {
			off = o
		}
	}
	return off
}

// dayFiles lists the existing .csl files for the session, sorted by day.
func dayFiles(dir, logKey, sessionID string, from, to time.Time) ([]string, error) {
	base := filepath.Join(dir, sanitize(logKey))
	ents, err := os.ReadDir(base)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrNotFound, "no logs for "+logKey)
	}
	var days []string
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		d, err := time.Parse(time.DateOnly, e.Name())
		if err != nil {
			continue
		}
		if !from.IsZero() && d.Before(truncDay(from)) {
			continue
		}
		if !to.IsZero() && d.After(to.UTC()) {
			continue
		}
		days = append(days, e.Name())
	}
	sort.Strings(days)
	var files []string
	found := false
	for _, d := range days {
		p := filepath.Join(base, d, sanitize(sessionID)+".csl")
		if _, err := os.Stat(p); err == nil {
			files = append(files, p)
			found = true
		}
	}
	if !found {
		// Distinguish "nothing in range" from "no such session".
		exists := false
		for _, e := range ents {
			if _, err := os.Stat(filepath.Join(base, e.Name(), sanitize(sessionID)+".csl")); err == nil {
				exists = true
				break
			}
		}
		if !exists {
			return nil, contracts.Errf(contracts.ErrNotFound, "no logs for session "+sessionID)
		}
	}
	return files, nil
}

func truncDay(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

// Read calls fn for every record with from <= ts <= to (zero bounds are
// open), in file order across daily files. A truncated trailing record ends
// a file cleanly. Returns ErrNotFound if the session has no log files.
func Read(dir, logKey, sessionID string, from, to time.Time, fn func(Record) error) error {
	files, err := dayFiles(dir, logKey, sessionID, from, to)
	if err != nil {
		return err
	}
	var fromNS, toNS int64
	if !from.IsZero() {
		fromNS = from.UnixNano()
	}
	if !to.IsZero() {
		toNS = to.UnixNano()
	}
	for _, p := range files {
		if err := readFile(p, fromNS, toNS, !from.IsZero(), !to.IsZero(), fn); err != nil {
			return err
		}
	}
	return nil
}

func readFile(p string, fromNS, toNS int64, hasFrom, hasTo bool, fn func(Record) error) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || !ValidMagic(magic[:]) {
		return nil // empty or foreign file: nothing to read
	}
	if hasFrom {
		off := seekOffset(strings.TrimSuffix(p, ".csl")+".idx", fromNS)
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return err
		}
	}
	d := newDecoder(f, string(magic[:]))
	for {
		rec, err := d.next()
		if err != nil {
			return nil // EOF or truncated trailing record
		}
		if hasFrom && rec.TS < fromNS {
			continue
		}
		if hasTo && rec.TS > toNS {
			continue
		}
		if err := fn(rec); err != nil {
			return err
		}
	}
}

// TextOptions controls ExportText.
type TextOptions struct {
	Timestamps    bool
	Location      *time.Location // default UTC
	IncludeTX     bool
	IncludeEvents bool
}

const tsLayout = "2006-01-02 15:04:05.000"

// ExportText writes RX output as text, optionally with per-line timestamps,
// TX lines ("> [SOURCE] ...") and event lines ("*** type message").
func ExportText(w io.Writer, dir, logKey, sessionID string, from, to time.Time, o TextOptions) error {
	loc := o.Location
	if loc == nil {
		loc = time.UTC
	}
	bw := bufio.NewWriter(w)
	atStart := true
	prefix := func(ts int64) {
		if o.Timestamps {
			bw.WriteString("[" + time.Unix(0, ts).In(loc).Format(tsLayout) + "] ")
		}
	}
	newline := func() {
		if !atStart {
			bw.WriteByte('\n')
			atStart = true
		}
	}
	err := Read(dir, logKey, sessionID, from, to, func(r Record) error {
		switch r.Dir {
		case contracts.DirRX:
			for _, c := range r.Data {
				if atStart {
					prefix(r.TS)
					atStart = false
				}
				bw.WriteByte(c)
				if c == '\n' {
					atStart = true
				}
			}
		case contracts.DirTX:
			if !o.IncludeTX {
				return nil
			}
			newline()
			prefix(r.TS)
			bw.WriteString("> [" + string(r.Source) + "] ")
			bw.Write(bytes.TrimRight(r.Data, "\r\n"))
			bw.WriteByte('\n')
		case contracts.DirEvent:
			if !o.IncludeEvents || r.Event == nil {
				return nil
			}
			newline()
			prefix(r.TS)
			bw.WriteString("*** " + string(r.Event.Type))
			if r.Event.Message != "" {
				bw.WriteString(" " + r.Event.Message)
			}
			bw.WriteByte('\n')
		}
		return nil
	})
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	return err
}

// ExportRaw writes the concatenated RX bytes in the range.
func ExportRaw(w io.Writer, dir, logKey, sessionID string, from, to time.Time) error {
	bw := bufio.NewWriter(w)
	err := Read(dir, logKey, sessionID, from, to, func(r Record) error {
		if r.Dir == contracts.DirRX {
			_, err := bw.Write(r.Data)
			return err
		}
		return nil
	})
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	return err
}

// ExportCSL writes a self-contained .csl stream (header + records) for the range.
func ExportCSL(w io.Writer, dir, logKey, sessionID string, from, to time.Time) error {
	bw := bufio.NewWriter(w)
	// Validate existence before writing a header.
	if _, err := dayFiles(dir, logKey, sessionID, from, to); err != nil {
		return err
	}
	bw.WriteString(Magic)
	var buf []byte
	err := Read(dir, logKey, sessionID, from, to, func(r Record) error {
		buf = encodeRecord(buf[:0], contracts.Frame{TS: r.TS, Seq: r.Seq, Dir: r.Dir, Source: r.Source, Client: r.Client, Data: r.Data, Event: r.Event})
		_, err := bw.Write(buf)
		return err
	})
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	return err
}

// DecodeCSL iterates the records of a .csl stream (e.g. from ExportCSL),
// CSL1 or CSL2. In CSL2 streams unreadable bytes are skipped (resync on the
// next sync word) and reported as an EvGap record with reason log_corrupt;
// a truncated trailing record ends the stream cleanly.
func DecodeCSL(r io.Reader, fn func(Record) error) error {
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil || !ValidMagic(magic[:]) {
		return contracts.Errf(contracts.ErrInvalid, "not a csl stream")
	}
	d := newDecoder(r, string(magic[:]))
	for {
		rec, err := d.next()
		if err != nil {
			return nil
		}
		if err := fn(rec); err != nil {
			return err
		}
	}
}
