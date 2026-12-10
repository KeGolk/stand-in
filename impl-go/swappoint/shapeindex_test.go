package swappoint

import (
	"bytes"
	"math/rand"
	"testing"
)

// shapeAtLinear is shapeAt as it was before the first-byte index: every shape in
// order, every prefix in order.
func shapeAtLinear(data []byte) int {
	for _, sh := range shapes {
		for _, p := range sh.prefixes {
			if !bytes.HasPrefix(data, []byte(p)) {
				continue
			}
			n := 0
			for len(p)+n < len(data) && n < sh.max && sh.set(data[len(p)+n]) {
				n++
			}
			if n >= sh.min {
				return len(p) + n
			}
		}
	}
	return 0
}

// TestShapeIndexSameAsLinear: the index finds the same shape, at the same
// length, as trying every shape, on every prefix followed by random runs.
func TestShapeIndexSameAsLinear(t *testing.T) {
	r := rand.New(rand.NewSource(20261208))
	const pool = "abcdefABCDEF0123456789_-.=xyzXYZ"
	hits := 0
	for _, sh := range shapes {
		for _, p := range sh.prefixes {
			for k := 0; k < 200; k++ {
				b := []byte(p)
				for j := r.Intn(300); j > 0; j-- {
					b = append(b, pool[r.Intn(len(pool))])
				}
				got, want := shapeAt(b), shapeAtLinear(b)
				if got != want {
					t.Fatalf("prefix %q: index %d, linear %d", p, got, want)
				}
				if got > 0 {
					hits++
				}
			}
		}
	}
	if hits == 0 {
		t.Fatal("no input matched a shape, the test proves nothing")
	}
}

// TestShapeScanCost: 1 MB of words starting with letters that start shapes must
// not try every shape at every letter. Before the index this took over 100 ms;
// the bound is loose so a busy machine does not fail it.
func TestShapeScanCost(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	data := textMB(false)
	sc := newScrubber(timingKeys(1))
	out, cut := sc.newStream().feed(data, true)
	if cut || !bytes.Equal(out, data) {
		t.Fatal("plain-text timing fixture did not round-trip")
	}
	res := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			st := sc.newStream()
			st.feed(data, true)
		}
	})
	per := res.NsPerOp()
	if raceSlowdown != 1 {
		t.Logf("race-instrumented 1 MB scan %d ns/op; the 60 ms budget applies to native builds", per)
		return
	}
	t.Logf("native scan cost %d ns/op", per)
	if per > 60_000_000 {
		t.Fatalf("1 MB stream scrub took %d ms, want under 60", per/1_000_000)
	}
}
