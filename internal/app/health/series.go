package health

import (
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Point is one aggregated time-series bucket. CPU is averaged; the other
// metrics keep the worst value of the bucket.
type Point struct {
	TS          time.Time `json:"ts"` // bucket start
	CPUPct      float64   `json:"cpu_pct"`
	MemAvailMiB float64   `json:"mem_avail_mib"` // minimum
	MemUsedPct  float64   `json:"mem_used_pct"`  // maximum
	TempC       *float64  `json:"temp_c,omitempty"`
	DiskUsedPct float64   `json:"disk_used_pct"` // maximum over paths
	Samples     int       `json:"samples"`
}

// Series is the dashboard time series.
type Series struct {
	Resolution contracts.Duration `json:"resolution"`
	Points     []Point            `json:"points"`
}

// series is a fixed-capacity ring of buckets plus the bucket in progress.
type series struct {
	res   time.Duration
	ring  []Point
	head  int // next write index
	n     int
	cur   Point
	cpuSu float64
}

func newSeries(res time.Duration, capacity int) *series {
	return &series{res: res, ring: make([]Point, capacity)}
}

func maxTemp(s AgentSnapshot) (float64, bool) {
	best, ok := 0.0, false
	for _, t := range s.Temps {
		if !ok || t.Celsius > best {
			best, ok = t.Celsius, true
		}
	}
	return best, ok
}

func maxDisk(s AgentSnapshot) (float64, string, bool) {
	best, path, ok := 0.0, "", false
	for _, st := range s.Storage {
		if st.Error != "" {
			continue
		}
		if !ok || st.UsedPct > best {
			best, path, ok = st.UsedPct, st.Path, true
		}
	}
	return best, path, ok
}

const mib = 1 << 20

func (s *series) push(p Point) {
	s.ring[s.head] = p
	s.head = (s.head + 1) % len(s.ring)
	if s.n < len(s.ring) {
		s.n++
	}
}

// add folds a sample taken at ts into its bucket.
func (s *series) add(ts time.Time, snap AgentSnapshot) {
	b := ts.Truncate(s.res)
	if s.cur.Samples > 0 && !b.Equal(s.cur.TS) {
		s.push(s.cur)
		s.cur = Point{}
	}
	if s.cur.Samples == 0 {
		s.cur = Point{TS: b, MemAvailMiB: -1}
		s.cpuSu = 0
	}
	p := &s.cur
	p.Samples++
	s.cpuSu += snap.CPUPercent
	p.CPUPct = round2(s.cpuSu / float64(p.Samples))
	if snap.MemTotalBytes > 0 {
		avail := float64(snap.MemAvailBytes) / mib
		if p.MemAvailMiB < 0 || avail < p.MemAvailMiB {
			p.MemAvailMiB = round2(avail)
		}
		used := 100 - float64(snap.MemAvailBytes)*100/float64(snap.MemTotalBytes)
		p.MemUsedPct = max(p.MemUsedPct, round2(used))
	}
	if t, ok := maxTemp(snap); ok && (p.TempC == nil || t > *p.TempC) {
		v := round2(t)
		p.TempC = &v
	}
	if d, _, ok := maxDisk(snap); ok {
		p.DiskUsedPct = max(p.DiskUsedPct, round2(d))
	}
}

// points returns buckets with TS >= since, oldest first, including the
// bucket in progress.
func (s *series) points(since time.Time) []Point {
	out := make([]Point, 0, s.n+1)
	start := (s.head - s.n + len(s.ring)) % len(s.ring)
	for i := range s.n {
		p := s.ring[(start+i)%len(s.ring)]
		if !p.TS.Before(since) {
			out = append(out, fix(p))
		}
	}
	if s.cur.Samples > 0 && !s.cur.TS.Before(since) {
		out = append(out, fix(s.cur))
	}
	return out
}

func fix(p Point) Point {
	if p.MemAvailMiB < 0 {
		p.MemAvailMiB = 0
	}
	if p.TempC != nil {
		v := *p.TempC
		p.TempC = &v
	}
	return p
}

func round2(x float64) float64 {
	if x < 0 {
		return -round2(-x)
	}
	return float64(int64(x*100+0.5)) / 100
}
