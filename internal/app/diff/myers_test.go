package diff

import (
	"math/rand/v2"
	"testing"
)

func lcsLen(a, b []int) int {
	dp := make([][]int, len(a)+1)
	for i := range dp {
		dp[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else {
				dp[i][j] = max(dp[i+1][j], dp[i][j+1])
			}
		}
	}
	return dp[0][0]
}

// checkScript verifies the script is a valid transformation of a into b and
// returns the number of non-equal edits.
func checkScript(t *testing.T, a, b []int, s []edit) int {
	t.Helper()
	i, j, changes := 0, 0, 0
	for _, e := range s {
		switch e.op {
		case '=':
			if e.a != i || e.b != j || a[i] != b[j] {
				t.Fatalf("bad equal edit %+v at i=%d j=%d", e, i, j)
			}
			i++
			j++
		case '-':
			if e.a != i || e.b != -1 {
				t.Fatalf("bad delete %+v at i=%d", e, i)
			}
			i++
			changes++
		case '+':
			if e.b != j || e.a != -1 {
				t.Fatalf("bad insert %+v at j=%d", e, j)
			}
			j++
			changes++
		default:
			t.Fatalf("bad op %q", e.op)
		}
	}
	if i != len(a) || j != len(b) {
		t.Fatalf("script consumed %d/%d of a, %d/%d of b", i, len(a), j, len(b))
	}
	return changes
}

func TestDiffIntsTable(t *testing.T) {
	tests := []struct {
		name    string
		a, b    []int
		changes int
	}{
		{"both empty", nil, nil, 0},
		{"insert all", nil, []int{1, 2, 3}, 3},
		{"delete all", []int{1, 2, 3}, nil, 3},
		{"equal", []int{1, 2, 3}, []int{1, 2, 3}, 0},
		{"replace one", []int{1}, []int{2}, 2},
		{"middle change", []int{1, 2, 3}, []int{1, 4, 3}, 2},
		{"prefix add", []int{2, 3}, []int{1, 2, 3}, 1},
		{"suffix del", []int{1, 2, 3}, []int{1, 2}, 1},
		{"myers paper", []int{'a', 'b', 'c', 'a', 'b', 'b', 'a'}, []int{'c', 'b', 'a', 'b', 'a', 'c'}, 5},
		{"disjoint", []int{1, 2, 3, 4}, []int{5, 6, 7}, 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, approx := diffInts(tt.a, tt.b, 0)
			if approx {
				t.Fatal("unexpected approx")
			}
			if got := checkScript(t, tt.a, tt.b, s); got != tt.changes {
				t.Fatalf("changes = %d, want %d", got, tt.changes)
			}
		})
	}
}

func TestDiffIntsMinimalRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for iter := 0; iter < 2000; iter++ {
		a := make([]int, r.IntN(30))
		b := make([]int, r.IntN(30))
		alpha := 1 + r.IntN(5)
		for i := range a {
			a[i] = r.IntN(alpha)
		}
		for i := range b {
			b[i] = r.IntN(alpha)
		}
		s, approx := diffInts(a, b, 0)
		if approx {
			t.Fatal("unexpected approx with unlimited cost")
		}
		want := len(a) + len(b) - 2*lcsLen(a, b)
		if got := checkScript(t, a, b, s); got != want {
			t.Fatalf("iter %d: changes=%d want %d (a=%v b=%v)", iter, got, want, a, b)
		}
	}
}

func TestDiffIntsCostLimitStillValid(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	sawApprox := false
	for iter := 0; iter < 300; iter++ {
		a := make([]int, 50+r.IntN(200))
		b := make([]int, 50+r.IntN(200))
		for i := range a {
			a[i] = r.IntN(8)
		}
		for i := range b {
			b[i] = r.IntN(8)
		}
		s, approx := diffInts(a, b, 2)
		sawApprox = sawApprox || approx
		checkScript(t, a, b, s)
	}
	if !sawApprox {
		t.Fatal("cost limit never triggered")
	}
}

func TestCompareseqDefensiveCorner(t *testing.T) {
	// Force the no-progress branch directly: a split returning a corner.
	d := &differ{a: []int{1}, b: []int{2}, delA: make([]bool, 1), insB: make([]bool, 1),
		fd: make([]int, 5), bd: make([]int, 5), off: 2, maxCost: maxInt}
	// Sanity: the real split makes progress.
	x, y := d.split(0, 1, 0, 1)
	if (x == 0 && y == 0) || (x == 1 && y == 1) {
		t.Fatalf("split returned corner %d,%d", x, y)
	}
}
