package session

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Ring snapshots carry a suspended session's retained ring across a clean
// broker restart, so a restored session still replays its recent output to
// newly attaching web terminals (instead of starting with an empty ring).
//
// File: <RingDir>/<session id>.ring, mode 0600, "CSDRING1" followed by
// records of u32 length | broker wire frame. The ring copy of TX is already
// redacted (Config.TXView), so a snapshot holds nothing a replay would not.

const ringSnapMagic = "CSDRING1"

func ringSnapPath(dir, id string) string { return filepath.Join(dir, sanitizeID(id)+".ring") }

// sanitizeID keeps a session id usable as a file name.
func sanitizeID(id string) string {
	b := []byte(id)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			b[i] = '_'
		}
	}
	return string(b)
}

// saveRingSnapshot writes frames atomically (temp file + rename).
func saveRingSnapshot(dir, id string, frames []contracts.Frame) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".ring-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	w := bufio.NewWriter(f)
	_, _ = w.WriteString(ringSnapMagic)
	var buf []byte
	for _, fr := range frames {
		buf, err = wire.AppendFrame(buf[:0], fr)
		if err != nil {
			continue // unencodable frame: skip it (seq run is checked on load)
		}
		_ = binary.Write(w, binary.BigEndian, uint32(len(buf)))
		_, _ = w.Write(buf)
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, ringSnapPath(dir, id))
}

// loadRingSnapshot reads the snapshot of id (removeRingSnapshot drops it). maxBytes bounds the
// payload read (the ring budget); a missing file yields nil, nil. A
// truncated or corrupt tail keeps the frames decoded before it.
func loadRingSnapshot(dir, id string, maxBytes int) ([]contracts.Frame, error) {
	p := ringSnapPath(dir, id)
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	magic := make([]byte, len(ringSnapMagic))
	if _, err := io.ReadFull(r, magic); err != nil || string(magic) != ringSnapMagic {
		return nil, fmt.Errorf("ring snapshot %s: bad header", p)
	}
	var frames []contracts.Frame
	total := 0
	for {
		var n uint32
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			break
		}
		if int(n) > wire.MaxPayload+wire.FrameHeaderLen+0xFFFF+0xFF {
			break
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			break
		}
		fr, err := wire.DecodeFrame(b)
		if err != nil {
			break
		}
		// Bound memory: keep only the newest maxBytes worth of frames.
		frames = append(frames, fr)
		total += len(fr.Data) + 64
		for maxBytes > 0 && total > 2*maxBytes && len(frames) > 1 {
			total -= len(frames[0].Data) + 64
			frames[0] = contracts.Frame{}
			frames = frames[1:]
		}
	}
	return frames, nil
}

// removeRingSnapshot drops a snapshot that will not be restored.
func removeRingSnapshot(dir, id string) {
	if dir != "" {
		_ = os.Remove(ringSnapPath(dir, id))
	}
}
