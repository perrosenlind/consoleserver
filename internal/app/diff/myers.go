package diff

// Linear-space Myers diff (E. Myers, "An O(ND) Difference Algorithm and Its
// Variations", 1986) over integer sequences, following the structure of GNU
// diff's compareseq/diag: common prefix/suffix stripping, middle-snake
// bisection and a cost limit beyond which the split point is chosen
// heuristically (the result is then still a valid edit script, just not
// guaranteed minimal).

// edit is one step of an edit script. op is '=', '-' or '+'; a/b are the
// indices into the respective sequences (-1 when not applicable).
type edit struct {
	op   byte
	a, b int
}

type differ struct {
	a, b    []int
	fd, bd  []int // furthest-reaching x per diagonal, forward and backward
	off     int   // diagonal k is stored at index k+off
	maxCost int
	approx  bool
	delA    []bool
	insB    []bool
}

const maxInt = int(^uint(0) >> 1)

// diffInts returns an edit script transforming a into b. maxCost <= 0 means
// no limit. approx reports whether the cost heuristic kicked in.
func diffInts(a, b []int, maxCost int) ([]edit, bool) {
	n, m := len(a), len(b)
	d := &differ{
		a: a, b: b, maxCost: maxCost,
		delA: make([]bool, n), insB: make([]bool, m),
		fd: make([]int, n+m+3), bd: make([]int, n+m+3),
		off: m + 1,
	}
	if d.maxCost <= 0 {
		d.maxCost = maxInt
	}
	d.compareseq(0, n, 0, m)

	script := make([]edit, 0, max(n, m))
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && d.delA[i]:
			script = append(script, edit{'-', i, -1})
			i++
		case j < m && d.insB[j]:
			script = append(script, edit{'+', -1, j})
			j++
		default:
			script = append(script, edit{'=', i, j})
			i++
			j++
		}
	}
	return script, d.approx
}

func (d *differ) compareseq(xoff, xlim, yoff, ylim int) {
	for xoff < xlim && yoff < ylim && d.a[xoff] == d.b[yoff] {
		xoff++
		yoff++
	}
	for xlim > xoff && ylim > yoff && d.a[xlim-1] == d.b[ylim-1] {
		xlim--
		ylim--
	}
	switch {
	case xoff == xlim:
		for y := yoff; y < ylim; y++ {
			d.insB[y] = true
		}
	case yoff == ylim:
		for x := xoff; x < xlim; x++ {
			d.delA[x] = true
		}
	default:
		xmid, ymid := d.split(xoff, xlim, yoff, ylim)
		if (xmid == xoff && ymid == yoff) || (xmid == xlim && ymid == ylim) {
			// Defensive: no progress possible; treat the block as replaced.
			for x := xoff; x < xlim; x++ {
				d.delA[x] = true
			}
			for y := yoff; y < ylim; y++ {
				d.insB[y] = true
			}
			d.approx = true
			return
		}
		d.compareseq(xoff, xmid, yoff, ymid)
		d.compareseq(xmid, xlim, ymid, ylim)
	}
}

// split finds the midpoint of a shortest edit path (the middle snake) for the
// box [xoff,xlim) x [yoff,ylim). Diagonal k = x - y.
func (d *differ) split(xoff, xlim, yoff, ylim int) (int, int) {
	fd, bd, off := d.fd, d.bd, d.off
	dmin, dmax := xoff-ylim, xlim-yoff
	fmid, bmid := xoff-yoff, xlim-ylim
	fmin, fmax := fmid, fmid
	bmin, bmax := bmid, bmid
	odd := (fmid-bmid)&1 != 0

	fd[fmid+off] = xoff
	bd[bmid+off] = xlim

	for c := 1; ; c++ {
		// Extend the forward search by one edit.
		if fmin > dmin {
			fmin--
			fd[fmin-1+off] = -1
		} else {
			fmin++
		}
		if fmax < dmax {
			fmax++
			fd[fmax+1+off] = -1
		} else {
			fmax--
		}
		for k := fmax; k >= fmin; k -= 2 {
			tlo, thi := fd[k-1+off], fd[k+1+off]
			x := thi
			if tlo >= thi {
				x = tlo + 1
			}
			y := x - k
			for x < xlim && y < ylim && d.a[x] == d.b[y] {
				x++
				y++
			}
			fd[k+off] = x
			if odd && bmin <= k && k <= bmax && bd[k+off] <= x {
				return x, y
			}
		}

		// Extend the backward search by one edit.
		if bmin > dmin {
			bmin--
			bd[bmin-1+off] = maxInt
		} else {
			bmin++
		}
		if bmax < dmax {
			bmax++
			bd[bmax+1+off] = maxInt
		} else {
			bmax--
		}
		for k := bmax; k >= bmin; k -= 2 {
			tlo, thi := bd[k-1+off], bd[k+1+off]
			x := thi - 1
			if tlo < thi {
				x = tlo
			}
			y := x - k
			for x > xoff && y > yoff && d.a[x-1] == d.b[y-1] {
				x--
				y--
			}
			bd[k+off] = x
			if !odd && fmin <= k && k <= fmax && x <= fd[k+off] {
				return x, y
			}
		}

		if c >= d.maxCost {
			d.approx = true
			return d.heuristicSplit(xoff, xlim, yoff, ylim, fmin, fmax, bmin, bmax)
		}
	}
}

// heuristicSplit picks the furthest-progressing point of either search front
// when the cost limit is exceeded (GNU diff "too expensive" heuristic).
func (d *differ) heuristicSplit(xoff, xlim, yoff, ylim, fmin, fmax, bmin, bmax int) (int, int) {
	fd, bd, off := d.fd, d.bd, d.off
	fxybest, fxbest := -1, xoff
	for k := fmax; k >= fmin; k -= 2 {
		x := min(fd[k+off], xlim)
		y := x - k
		if ylim < y {
			x, y = ylim+k, ylim
		}
		if fxybest < x+y {
			fxybest, fxbest = x+y, x
		}
	}
	bxybest, bxbest := maxInt, xlim
	for k := bmax; k >= bmin; k -= 2 {
		x := max(xoff, bd[k+off])
		y := x - k
		if y < yoff {
			x, y = yoff+k, yoff
		}
		if x+y < bxybest {
			bxybest, bxbest = x+y, x
		}
	}
	if (xlim+ylim)-bxybest < fxybest-(xoff+yoff) {
		return fxbest, fxybest - fxbest
	}
	return bxbest, bxybest - bxbest
}
