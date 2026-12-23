package swappoint

import (
	"bytes"
	"math/rand"
	"testing"
)

// replaceLinear is marked without the filter by the first eight bytes: every form that starts
// with the byte is tried at every place.
func (sc *Scrubber) replaceLinear(data []byte) []byte {
	var out []byte
	i, from := 0, 0
	formAt := func(i int) *form {
		for _, fi := range sc.byFirst[data[i]] {
			if bytes.HasPrefix(data[i:], sc.forms[fi].b) {
				return &sc.forms[fi]
			}
		}
		return nil
	}
	for i < len(data) {
		if f := formAt(i); f != nil {
			out = append(append(out, data[from:i]...), f.rep...)
			i += len(f.b)
			from = i
			continue
		}
		to := i + 1 // a shape ends where a form starts
		for to < len(data) && formAt(to) == nil {
			to++
		}
		if n := shapeAt(data[i:to]); n > 0 && !sc.fold {
			out = append(append(out, data[from:i]...), credentialMark...)
			i += n
			from = i
			continue
		}
		i++
	}
	return append(out, data[from:i]...)
}

// TestFormFilterSameAsLinear: with the filter the scrub replaces exactly what
// trying every form did, on text with every form of every key planted in it,
// cut short at random places too.
func TestFormFilterSameAsLinear(t *testing.T) {
	r := rand.New(rand.NewSource(20261209))
	keys := scrubKeys(20)
	keys = append(keys, &Key{Name: "SHORT", value: secret("abc")}, &Key{Name: "EIGHT", value: secret("q1w2e3r4")})
	sc := newScrubber(keys)
	hits := 0
	for k := 0; k < 300; k++ {
		var b []byte
		for j := r.Intn(40); j > 0; j-- {
			switch r.Intn(3) {
			case 0:
				f := sc.forms[r.Intn(len(sc.forms))].b
				b = append(b, f[:len(f)-r.Intn(2)]...) // whole, or one byte short
			case 1:
				b = append(b, "lorem ipsum "...)
			default:
				b = append(b, byte(r.Intn(256)))
			}
		}
		got := sc.scrubAll(b)
		want := sc.replaceLinear(b)
		if !bytes.Equal(got, want) {
			t.Fatalf("round %d: filter and linear differ\n got %q\nwant %q", k, got, want)
		}
		if bytes.Contains(got, []byte("[secret ")) {
			hits++
		}
		lb := lowerASCII(b)
		got = sc.lower.scrubAll(lb)
		if want := sc.lower.replaceLinear(lb); !bytes.Equal(got, want) {
			t.Fatalf("round %d: lowercase filter and linear differ", k)
		}
	}
	if hits == 0 {
		t.Fatal("no form was replaced, the test proves nothing")
	}
}

// TestScrubKeyCost: the stream scrub must not grow with the number of keys. Before
// the filter, 50 keys took about three and a half times as long as one (every
// form that starts with a byte was compared at every place that byte is). A
// ratio, so a slow or busy machine does not fail it.
func TestScrubKeyCost(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	data := textMB(false)
	cost := func(n int) int64 {
		sc := newScrubber(timingKeys(n))
		best := int64(-1)
		for round := 0; round < 3; round++ {
			res := testing.Benchmark(func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					st := sc.newStream()
					for off := 0; off < len(data); off += 32768 {
						st.feed(data[off:min(off+32768, len(data))], off+32768 >= len(data))
					}
				}
			})
			if per := res.NsPerOp(); best < 0 || per < best {
				best = per
			}
		}
		return best
	}
	one, fifty := cost(1), cost(50)
	t.Logf("key cost 1=%d ns/op, 50=%d ns/op", one, fifty)
	if raceSlowdown != 1 {
		// The race detector instruments memory accesses. It changes the relative
		// costs of a single-key scan and a scan that consults the multi-key index.
		// Keep both paths exercised here and enforce their ratio on the native run.
		return
	}
	if fifty*10 > one*16 {
		t.Fatalf("1 MB with 50 keys took %.1f ms, with 1 key %.1f ms: more than 1.6 times", float64(fifty)/1e6, float64(one)/1e6)
	}
}

// TestValueIndexSameAsContains: finding values in one pass answers exactly as
// looking for each value in turn, short values and values at the very end too.
func TestValueIndexSameAsContains(t *testing.T) {
	var values [][]byte
	for _, k := range scrubKeys(30) {
		values = append(values, []byte(k.value))
	}
	values = append(values, []byte("abc"), []byte("wxyz"), []byte("Zq"))
	for _, set := range [][][]byte{values, values[:3], values[29:]} {
		valueIndexAgrees(t, set)
	}
}

// valueIndexAgrees checks one set of values: those of eight bytes or more go
// through the index, shorter ones are looked for one by one.
func valueIndexAgrees(t *testing.T, values [][]byte) {
	r := rand.New(rand.NewSource(1209))
	vi := newValueIndex(values)
	pool := []byte("abcdwxyzq0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	yes := 0
	for k := 0; k < 3000; k++ {
		var b []byte
		for j := r.Intn(60); j > 0; j-- {
			if r.Intn(25) == 0 {
				v := values[r.Intn(len(values))]
				b = append(b, v[:len(v)-r.Intn(2)]...)
			} else {
				b = append(b, pool[r.Intn(len(pool))])
			}
		}
		want := false
		for _, v := range values {
			want = want || bytes.Contains(b, v)
		}
		if got := vi.in(b); got != want {
			t.Fatalf("%q: index says %v, Contains %v", b, got, want)
		}
		if want {
			yes++
		}
	}
	if yes == 0 || yes == 3000 {
		t.Fatalf("%d of 3000 held a value, the test proves nothing", yes)
	}
}
