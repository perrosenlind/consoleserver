package logwriter

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// RepairTail prepares an existing .csl (and its .idx) for appending after a
// restart: a torn trailing record is truncated away, index entries pointing
// at or past the new end (and a partial trailing entry) are dropped. A file
// whose header is torn or foreign is moved aside to
// "<path>.corrupt-<unix-ns>" so a fresh file starts. It returns the format
// of the file to append to (MagicV1 or MagicV2), or "" when there is no
// usable file (a new CSL2 file will be created).
func RepairTail(path string) (string, error) {
	st, err := os.Stat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	idxPath := strings.TrimSuffix(path, ".csl") + ".idx"
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	var magic [4]byte
	_, rerr := io.ReadFull(f, magic[:])
	if st.Size() == 0 {
		f.Close()
		return "", nil
	}
	if rerr != nil || !ValidMagic(magic[:]) {
		f.Close()
		aside := fmt.Sprintf("%s.corrupt-%d", path, time.Now().UnixNano())
		if err := os.Rename(path, aside); err != nil {
			return "", err
		}
		_ = os.Rename(idxPath, strings.TrimSuffix(aside, ".csl")+".idx")
		return "", nil
	}
	version := string(magic[:])
	end := scanGoodEnd(f, version, lastIdxStart(idxPath, st.Size()), st.Size())
	f.Close()
	if end < st.Size() {
		if err := os.Truncate(path, end); err != nil {
			return version, err
		}
	}
	return version, trimIndex(idxPath, end)
}

// lastIdxStart returns the offset of the last index entry inside the file
// (a record start), or the header length.
func lastIdxStart(idxPath string, size int64) int64 {
	off := int64(len(Magic))
	b, err := os.ReadFile(idxPath)
	if err != nil {
		return off
	}
	for i := 0; i+idxEntryLen <= len(b); i += idxEntryLen {
		if o := int64(binary.BigEndian.Uint64(b[i+8:])); o > off && o < size {
			off = o
		}
	}
	return off
}

// scanGoodEnd returns the offset just past the last decodable record,
// decoding from start (falling back to the header if nothing decodes from
// there).
func scanGoodEnd(f *os.File, version string, start, size int64) int64 {
	try := func(from int64) (int64, bool) {
		d := newDecoder(io.NewSectionReader(f, from, size-from), version)
		got := false
		for {
			if _, err := d.next(); err != nil {
				break
			}
			got = true
		}
		return from + d.goodEnd(), got
	}
	if start > int64(len(Magic)) {
		if end, ok := try(start); ok {
			return end
		}
	}
	end, _ := try(int64(len(Magic)))
	return end
}

// trimIndex drops index entries at or past end and a partial trailing entry.
func trimIndex(idxPath string, end int64) error {
	b, err := os.ReadFile(idxPath)
	if err != nil {
		return nil // no index: rebuilt implicitly by new entries
	}
	keep := 0
	for i := 0; i+idxEntryLen <= len(b); i += idxEntryLen {
		if int64(binary.BigEndian.Uint64(b[i+8:])) >= end {
			break
		}
		keep = i + idxEntryLen
	}
	if keep == len(b) {
		return nil
	}
	return os.Truncate(idxPath, int64(keep))
}
