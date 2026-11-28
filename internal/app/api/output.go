package api

import (
	"context"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Output is the body of GET /api/v1/sessions/{id}/output.
//
// Cursor semantics (shared by REST, MCP read_output and the broker's
// Attach): from_seq is exclusive — frames with seq > from_seq are returned;
// from_seq=0 means "live tail". next_seq is the seq of the last returned
// frame (or the session head when nothing was returned); pass it back as
// from_seq to continue without loss or duplication.
type Output struct {
	Frames  []contracts.Frame `json:"frames"`
	NextSeq uint64            `json:"next_seq"`
	Bytes   int               `json:"bytes"`
	Gaps    uint64            `json:"gaps,omitempty"` // frames lost (sum of gap events)
}

// OutputLinger is how long collection continues after the first frame
// arrives, to batch a burst into one response.
const OutputLinger = 25 * time.Millisecond

// CollectOutput attaches (non-interactively) after fromSeq, waits up to wait
// for the first frame, then gathers whatever else arrives within
// OutputLinger, stopping at maxBytes of payload. A single frame larger than
// maxBytes is still returned (alone) so a reader never stalls.
func CollectOutput(ctx context.Context, b contracts.Broker, id string, p contracts.Principal, fromSeq uint64, wait time.Duration, maxBytes int) (Output, error) {
	out := Output{Frames: []contracts.Frame{}, NextSeq: fromSeq}
	sub, err := b.Attach(ctx, id, p, fromSeq, false)
	if err != nil {
		return out, err
	}
	defer sub.Close()
	if wait <= 0 {
		wait = OutputLinger
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	frames := sub.Frames()
loop:
	for {
		select {
		case f, ok := <-frames:
			if !ok {
				break loop
			}
			if fromSeq > 0 && f.Seq <= fromSeq && f.Dir != contracts.DirEvent {
				continue // defensive: never return what the caller already has
			}
			size := len(f.Data)
			if len(out.Frames) > 0 && out.Bytes+size > maxBytes {
				break loop // leave it for the next poll (cursor not advanced)
			}
			if len(out.Frames) == 0 {
				timer.Reset(OutputLinger) // Go >=1.23: Reset discards a stale fire
			}
			out.Frames = append(out.Frames, f)
			out.Bytes += size
			if f.Seq > out.NextSeq {
				out.NextSeq = f.Seq
			}
			if f.Dir == contracts.DirEvent && f.Event != nil && f.Event.Type == contracts.EvGap {
				out.Gaps += f.Event.Count
			}
			if out.Bytes >= maxBytes {
				break loop
			}
		case <-timer.C:
			break loop
		case <-ctx.Done():
			if len(out.Frames) == 0 {
				return out, ctx.Err()
			}
			break loop
		}
	}
	if out.NextSeq == 0 {
		// Live tail returned nothing: anchor the cursor at the head so the
		// next poll does not skip data arriving in between.
		if s, err := b.GetSession(ctx, id); err == nil {
			out.NextSeq = s.HeadSeq
		}
	}
	return out, nil
}
