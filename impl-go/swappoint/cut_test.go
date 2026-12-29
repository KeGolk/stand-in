package swappoint

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// flow is a stream in pieces of step bytes: what went out, and whether it was
// cut.
func flow(sc *Scrubber, text string, step int) (string, bool) {
	st := sc.newStream()
	var out []byte
	for i := 0; ; i += step {
		b, cut := st.feed([]byte(text[min(i, len(text)):min(i+step, len(text))]), i+step >= len(text))
		if out = append(out, b...); cut {
			return string(out), true
		}
		if i+step >= len(text) {
			return string(out), false
		}
	}
}

func oneKey(name, v string) *Scrubber { return newScrubber([]*Key{{Name: name, value: secret(v)}}) }

func each(v string, f string) string {
	var b strings.Builder
	for _, c := range []byte(v) {
		fmt.Fprintf(&b, f, c)
	}
	return b.String()
}

// A long run of NUL is held as a count and comes back at its full length,
// wherever the pieces and other runs fall (7.5).
func TestStreamNULRunsWhole(t *testing.T) {
	v := "pv_" + randBase62(32)
	sc := oneKey("K", v)
	for _, n := range []int{15, 16, 17, 31, 32, 33, 5000} {
		z := strings.Repeat("\x00", n)
		for _, step := range []int{1, 3, 16, 17, 1000} {
			for _, c := range [][3]string{{"alone", z, z}, {"at the start", z + "line", z + "line"}, {"at the end", "line" + z, "line" + z},
				{"twice", "a" + z + "b" + z + "c" + strings.Repeat("-", 700), "a" + z + "b" + z + "c" + strings.Repeat("-", 700)},
				{"around a value", z + v + z + "x", z + "[secret K]" + z + "x"},
				{"after UTF-16", "x" + each(v, "%c\x00") + z + "y", "x[secret K]" + z + "y"}} {
				if out, cut := flow(sc, c[1], step); cut || out != c[2] {
					t.Errorf("%d NULs %s, in pieces of %d: cut %v, %d bytes out, %d expected", n, c[0], step, cut, len(out), len(c[2]))
				}
			}
		}
	}
	// Two characters and 64 MiB of NUL after them wait for what follows in a few
	// bytes of memory.
	st, n, mb := sc.newStream(), 0, make([]byte, 1<<20)
	count := func(b []byte) {
		if n += len(b); len(b) > 1<<17 {
			t.Errorf("a piece of %d bytes", len(b))
		}
	}
	cut := st.feedTo([]byte("ab"), false, count)
	for range 64 {
		cut = cut || st.feedTo(mb, false, count)
	}
	if cut || n != 0 || len(st.pending) >= 100 {
		t.Errorf("64 MiB of NUL after two characters: cut %v, %d bytes went out, %d wait", cut, n, len(st.pending))
	}
	if cut = st.feedTo(nil, true, count); cut || n != 64<<20+2 {
		t.Errorf("64 MiB of NUL after two characters: cut %v, %d bytes in all", cut, n)
	}
}

// Whether a stream is cut does not depend on part of a value in it: it was, and
// told a caller that could store text at the key's host whether a guess was
// right (16.15).
func TestStreamCutSaysNothing(t *testing.T) {
	v := "pv_" + randBase62(32)
	sc := oneKey("K", v)
	for _, c := range []struct {
		nothing string
		cut     bool
	}{{"\x00", false}, {"%00", true}, {`\u0000`, true}, {"&#0;", true}} {
		pad := strings.Repeat(c.nothing, 5<<18/len(c.nothing))
		for _, n := range []int{0, 7, 8, len(v) - 1} {
			if _, cut := flow(sc, strings.Repeat("-", len(v)+20-n)+v[:n]+pad+strings.Repeat("-", 60), 1<<16); cut != c.cut {
				t.Errorf("%d characters of a value before 1.25 MiB of %q: cut %v", n, c.nothing, cut)
			}
		}
	}
	for _, n := range []int{0, 8} { // under 1 MiB
		if _, cut := flow(sc, v[:n]+strings.Repeat("%00", 1e5)+strings.Repeat("-", 60), 1<<16); cut {
			t.Errorf("%d characters of a value before 300 KB of %%00: cut", n)
		}
	}
}

// A credential shape takes nothing of a value that starts in it or right after
// it (16.15).
func TestShapeBeforeValue(t *testing.T) {
	v := "pv_" + randBase62(32)
	sc := oneKey("K", v)
	var half strings.Builder
	for i, c := range []byte(v) {
		if i%2 == 0 {
			fmt.Fprintf(&half, "%%%02x", c)
		} else {
			half.WriteByte(c)
		}
	}
	marked := regexp.MustCompile(`^x (\[credential\]|\S{1,40})\[secret K\] y-+$`)
	for _, l := range []struct {
		pre string
		n   int
	}{{"AI" + "za", 35}, {"AI" + "za", 30}, {"npm" + "_", 36}, {"npm" + "_", 20}, {"xo" + "xb-", 400}, {"gh" + "p_", 10}} {
		lead := l.pre + strings.Repeat("1", l.n)
		for _, step := range []int{1, 2, 7, 64, 5000} {
			what := fmt.Sprintf("%s and %d more in pieces of %d", l.pre, l.n, step)
			if out, cut := flow(sc, "x "+lead+v+" y"+strings.Repeat("-", 700), step); cut || !marked.MatchString(out) {
				t.Errorf("%s: the value is not marked as one", what)
			}
			out, _ := flow(sc, "x "+lead+half.String()+" y"+strings.Repeat("-", 700), step)
			if n := longestRun(decodedView([]byte(out)), []byte(v)); n >= 8 {
				t.Errorf("%s: %d characters of a value in escapes went out", what, n)
			}
			if _, ok := sc.scrubHeader("x " + lead + half.String()); ok {
				t.Errorf("%s: a header with it went out", what)
			}
		}
	}
}

// Text in which the values of two keys overlap is withheld, and one value inside
// another is not.
func TestOverlappingValues(t *testing.T) {
	a := "pv_" + randBase62(32)
	b := a[len(a)-10:] + randBase62(20)
	sc := newScrubber([]*Key{{Name: "A", value: secret(a)}, {Name: "B", value: secret(b)}})
	over := "x " + a + b[10:] + " y"
	if _, ok := sc.scrubHeader(over); ok {
		t.Error("a header went out")
	}
	for _, step := range []int{1, 9, 500} {
		if out, cut := flow(sc, over+strings.Repeat("-", 400), step); !cut || longestRun([]byte(out), []byte(b)) >= 8 {
			t.Errorf("in pieces of %d: cut %v", step, cut)
		}
	}
	sc = newScrubber([]*Key{{Name: "A", value: secret(a)}, {Name: "B", value: secret(a[4:16])}})
	if out, ok := sc.scrubHeader("x " + a + " y"); !ok || out != "x [secret A] y" {
		t.Error("one value inside another is not marked as the longer one")
	}
}

// The start of an escape before a value does not hide it, nor does what looks
// like an escape in it (16.15).
func TestEscapeBeforeValue(t *testing.T) {
	// `&#x` takes any number of zeros with its digits.
	hex, zeros, odd := fmt.Sprintf("%x", randBase62(16)), "0000010"+fmt.Sprintf("%x", randBase62(13)), `p%41\n&lt;`+randBase62(24)+`\`
	for name, v := range map[string]string{"hex": hex, "hex after zeros": zeros, "number": "000000000010-" + randBase62(24), "twelve": hex[:12], "eleven odd": "a%4&" + hex[:6] + `\`, "odd": odd} {
		sc := oneKey("K", v)
		for what, text := range map[string]string{"%xx": each(v, "%%%02x"), `\uxxxx`: each(v, `\u%04x`), "padded entities": each(v, "&#%09d;"), "NULs": each(v, "%c\x00\x00\x00")} {
			for _, lead := range []string{"", "%", "%4", `\`, `\u`, `\\u`, `\u00`, `\\\`, "&#x", "&#"} {
				for _, step := range []int{1, 7, 5000} {
					if _, cut := flow(sc, "x "+lead+text+strings.Repeat("-", 700), step); !cut {
						t.Errorf("%q before a value of %s characters as %s, in pieces of %d: not cut", lead, name, what, step)
					}
				}
				if _, ok := sc.scrubHeader("x " + lead + text); ok {
					t.Errorf("%q before a value of %s characters as %s: a header went out", lead, name, what)
				}
			}
		}
		if _, cut := flow(sc, "x "+v[max(1, len(v)-18):]+" %41 "+strings.Repeat("-", 700), 7); cut {
			t.Errorf("the last characters of a value of %s characters cut a stream", name)
		}
	}
	// A header name keeps no case, and carries no mark.
	if oneKey("K", hex).nameClean("X-%" + each(hex, "%%%02x")) {
		t.Error("a header name with a value in it went out")
	}
}

// A guess at a part of a value gets no answer: no mark, no cut, the text as it
// was (16.15).
func TestPartOfValueGetsNoAnswer(t *testing.T) {
	b64 := func(s string) string {
		return strings.ReplaceAll(base64.StdEncoding.EncodeToString([]byte(s)), "=", "%3D")
	}
	ways := map[string]func(string) string{
		"plain": func(s string) string { return s }, "%xx": func(s string) string { return each(s, "%%%02x") }, "%25xx": func(s string) string { return each(s, "%%25%02x") },
		`\uxxxx`: func(s string) string { return each(s, `\u%04x`) }, `\xxx`: func(s string) string { return each(s, `\x%02x`) }, "&#x": func(s string) string { return each(s, "&#x%x;") },
		"padded": func(s string) string { return each(s, "&#%09d;") }, "JSON": jsEscBody, "JSON in %xx": func(s string) string { return each(jsEscBody(s), "%%%02x") },
		"NULs": func(s string) string { return each(s, "%c\x00") }, "base64": b64, "hex": func(s string) string { return each(fmt.Sprintf("%x", s), "%%%02x") },
	}
	// One that starts with 3 or 6 can be the inside of an escape: `%31` is a % and
	// then 31.
	// The wrong last one differs in one of its first four bits: base64 is not
	// compared by the others (SPEC 4.4).
	for _, v := range []string{"correct-horse-battery-staple", "e" + fmt.Sprintf("%x", randBase62(16)), "pv_" + randBase62(24), "e" + fmt.Sprintf("%x", randBase62(6)), `p%41\n&lt;` + randBase62(24)} {
		sc := oneKey("K", v)
		for what, part := range map[string]string{"without its first 8": v[8:], "without its first": v[1:], "without its last": v[:len(v)-1], "with 8 wrong first ones": "qqqqqqqq" + v[8:], "with a wrong last one": v[:len(v)-1] + string(v[len(v)-1]^16)} {
			for way, enc := range ways {
				for _, lead := range []string{"", "%", "%4", `\`, `\u00`, "&#x", `\n`} {
					text := "x " + lead + enc(part) + " y" + strings.Repeat("-", 700)
					if out, ok := sc.scrubHeader(text); !ok || out != text {
						t.Errorf("a value %s, as %s, after %q: a header with it was changed", what, way, lead)
					}
					if out, cut := flow(sc, text, 9); cut || out != text {
						t.Errorf("a value %s, as %s, after %q: a stream was changed or cut", what, way, lead)
					}
				}
			}
		}
		if _, ok := sc.scrubHeader("x %4" + each(v, "%%%02x") + " y"); ok {
			t.Error("the whole value went out, so this test sees nothing")
		}
	}
}

// A value with a & or a % that ends in a letter an escape can start with: all but
// the last character right, and the wrong last one written as an escape, is a
// guess at a part of it too. The letter is not read as the value's own (16.15).
// Where the rest stands as it is, `\x71` after it holds the letter too, with a
// backslash before it: that is a guess at the whole value, and it is marked.
func TestPartBeforeAnEscape(t *testing.T) {
	for _, head := range []string{"p%41" + randBase62(24), `p%41\n&lt;` + randBase62(24), "a&b" + randBase62(24)} {
		for _, last := range "xuXU" {
			v := head + string(last)
			sc := oneKey("K", v)
			for _, esc := range []string{`\x71`, `\u0071`, `\X71`, `\U0071`} {
				for what, part := range map[string]string{`as \xxx`: each(head, `\x%02x`), `as \uxxxx`: each(head, `\u%04x`)} {
					text := "x " + part + esc + " y" + strings.Repeat("-", 700)
					if out, ok := sc.scrubHeader(text); !ok || out != text {
						t.Errorf("a value that ends in %c without it, %s, before %s: a header with it was changed", last, what, esc)
					}
					if out, cut := flow(sc, text, 9); cut || out != text {
						t.Errorf("a value that ends in %c without it, %s, before %s: a stream was changed or cut", last, what, esc)
					}
				}
			}
			// The whole one is found however deep it is in JSON.
			deep := v
			for range 4 {
				deep = jsEscBody(deep)
				if out, ok := sc.scrubHeader("x " + deep + ` \"y`); ok && strings.Contains(out, v[8:]) {
					t.Errorf("a value that ends in %c went out", last)
				}
			}
		}
		// One that ends in an escape's start of its own keeps it, and more
		// backslashes before it.
		v := head + `\x`
		if out, ok := oneKey("K", v).scrubHeader("x " + jsEscBody(jsEscBody(v)) + "71 y"); ok && strings.Contains(out, v[8:len(v)-2]) {
			t.Error(`a value that ends in \x went out`)
		}
	}
}

// Long text with nothing in it that is an escape is not cut, whatever its
// characters.
func TestLongTextNotCut(t *testing.T) {
	sc := oneKey("K", "pv_"+randBase62(24))
	for what, text := range map[string]string{"hex": fmt.Sprintf("%x", randBase62(1300000)), "digits": strings.Repeat("0123456789", 250000), "the letter a": strings.Repeat("a", 2500000), "hex in %xx": strings.Repeat("%61%62", 400000), "hex after an ampersand": "&" + strings.Repeat("a1", 1250000)} {
		if out, cut := flow(sc, text, 65536); cut || out != text {
			t.Errorf("%s: changed or cut", what)
		}
	}
}

// When text goes out, and how much of it, does not depend on part of a value in
// it (16.15).
func TestPiecesSayNothing(t *testing.T) {
	v := "pv_" + randBase62(24)
	sc := oneKey("K", v)
	// Text of the same length that is no part of the value.
	const all = "abcdefghijklmnopqrstuvwyzABCDEFGHIJKLMNOPQRSTUVWYZ0123456789-_"
	other := func(s string) string {
		b := []byte(s)
		for i, c := range b {
			if j := strings.IndexByte(all, c); j >= 0 {
				b[i] = all[(j+7)%len(all)]
			}
		}
		return string(b)
	}
	sizes := func(writes []string) string {
		st, out := sc.newStream(), ""
		for i, w := range append(writes, "") {
			b, cut := st.feed([]byte(w), i == len(writes))
			if cut {
				return out + "cut"
			}
			out += fmt.Sprint(len(b), ",")
		}
		return out
	}
	plans := []func(g string) []string{
		func(g string) []string {
			return append([]string{strings.Repeat("w", 400), "say " + g, "\n"}, strings.Split(strings.Repeat("zzzzz,", 80), ",")...)
		},
		func(g string) []string {
			return strings.SplitAfter(strings.Repeat("a line of a log, "+g+"\n", 30), "\n")
		},
		func(g string) []string {
			return append(append([]string{strings.Repeat("w", 300)}, strings.Split(g, "")...), strings.Split(strings.Repeat("~~~~~,", 80), ",")...)
		},
	}
	hex := func(s string) string { return fmt.Sprintf("%x", s) }
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for what, enc := range map[string]func(string) string{"plain text": func(s string) string { return s }, "base64": b64, "hex": hex, "UTF-16": func(s string) string { return each(s, "%c\x00") },
		"%xx": func(s string) string { return each(s, "%%%02x") }, "entities": func(s string) string { return each(s, "&#%03d;") }} {
		wrong := func(s string) string { return other(enc(s)) }
		if strings.ContainsAny(enc("a"), "%&") {
			wrong = func(s string) string { return enc(other(s)) }
		}
		for i, plan := range plans {
			for n := 1; n < len(v); n++ {
				if sizes(plan(enc(v[:n]))) != sizes(plan(wrong(v[:n]))) {
					t.Errorf("%d characters of a value as %s, plan %d: other pieces than for a wrong guess", n, what, i)
				}
			}
			if sizes(plan(enc(v))) == sizes(plan(wrong(v))) {
				t.Errorf("the whole value as %s, plan %d: no difference seen, so this test sees none", what, i)
			}
		}
	}
}

// A value with another key's value in it (`id:secret`, where `id` is a key too)
// does not go out around the mark of the inner one: in an encoding no form
// lists, only the inner one can be marked.
func TestValueInValue(t *testing.T) {
	late := func(format string) func(string) string {
		return func(s string) string {
			i := len(s) - 9
			return s[:i] + fmt.Sprintf(format, s[i]) + s[i+1:]
		}
	}
	odd := map[string]func(string) string{"one %xx": late("%%%02x"), `one \uxxxx`: late(`\u%04x`), "one entity": late("&#x%x;"), "one NUL": late("%c\x00"),
		"UTF-16 without its last NUL": func(s string) string { return strings.Join(strings.Split(s, ""), "\x00") }}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	hx := func(s string) string { return fmt.Sprintf("%x", s) }
	wrapped := func(s string) string {
		var b strings.Builder
		for i, c := range b64(s) {
			if i > 0 && i%20 == 0 {
				b.WriteString("\r\n")
			}
			b.WriteRune(c)
		}
		return b.String()
	}
	flat := strings.NewReplacer("\x00", "", "\r", "", "\n", "")
	id := "pv_" + randBase62(24)
	for where, v := range map[string]string{"at its start": id + ":" + randBase62(33), "in the middle": "user-" + id + "/" + randBase62(33), "twice": id + "." + id + "." + randBase62(33), "at its end": randBase62(33) + "@" + id, "next to a &": id + "&" + randBase62(33)} {
		inner, outer, small := &Key{Name: "INNER", value: secret(id)}, &Key{Name: "OUTER", value: secret(v)}, &Key{Name: "SMALL", value: secret(v[len(v)-14 : len(v)-4])}
		left := strings.ReplaceAll(v, id, strings.Repeat("~", len(id)))
		for _, keys := range [][]*Key{{inner, outer}, {outer, inner}, {small, inner, outer}} {
			sc := newScrubber(keys)
			for way, f := range odd {
				for of, enc := range map[string]func(string) string{"plain text": func(s string) string { return s }, "base64": b64, "hex": hx, "wrapped base64": wrapped} {
					text := "x " + f(enc(v)) + " y" + strings.Repeat("~", 700)
					if _, ok := sc.scrubHeader(text); ok {
						t.Errorf("the inner one %s, %s in %s: a header went out", where, way, of)
					}
					for _, step := range []int{1, 9, 100} {
						out, cut := flow(sc, text, step)
						if o := []byte(flat.Replace(out)); !cut || max(longestRun(o, []byte(left)), longestRun(o, []byte(b64(left))), longestRun(o, []byte(hx(left)))) >= 8 {
							t.Errorf("the inner one %s, %s in %s, in pieces of %d: cut %v", where, way, of, step, cut)
						}
					}
				}
			}
			for _, text := range []string{v, b64(v), hx(v)} {
				if out, ok := sc.scrubHeader("x " + text + " y"); !ok || out != "x [secret OUTER] y" {
					t.Errorf("the inner one %s: a value in a form was not marked whole", where)
				}
			}
		}
	}
}

// A stream lets nothing out of the hex or the base64 of a value, or of a
// credential, written in escapes and in small pieces: each is more characters
// than the value.
func TestEscapedHexInPieces(t *testing.T) {
	pct := func(s string) string { return each(s, "%%%02x") }
	ways := map[string]func(string) string{"%xx": pct, `\u00xx`: func(s string) string { return each(s, `\u%04x`) }, "&#x": func(s string) string { return each(s, "&#x%x;") }, "&#": func(s string) string { return each(s, "&#%d;") },
		"padded": func(s string) string { return each(s, "&#x%031x;") }, `\u in %xx`: func(s string) string { return pct(each(s, `\u%04x`)) }}
	marked := regexp.MustCompile(`\[(secret K|credential)\]`)
	for _, n := range []int{8, 33, 120} {
		v := "k" + randBase62(n-1)
		sc := oneKey("K", v)
		for what, h := range map[string]string{"hex": fmt.Sprintf("%x", v), "base64": base64.StdEncoding.EncodeToString([]byte(v)), "a new Linear key": "lin_oauth_" + fmt.Sprintf("%x", randBase62(32)), "a new GitHub token": "ghp_" + randBase62(36)} {
			for way, f := range ways {
				text := ": hello\n\ndata: {\"id\":1,\"text\":\"first\"}\n\ndata: {\"id\":2,\"text\":\"" + f(h) + "\"}\n\n" + strings.Repeat("data: {\"text\":\"more\"}\n\n", 40)
				for _, step := range []int{1, 7, 40} {
					o, cut := flow(sc, text, step)
					if out := max(longestRun([]byte(o), []byte(h)), longestRun(decodeRound([]byte(o)), []byte(h)), longestRun(decodedView([]byte(o)), []byte(h))); out >= 6 || !cut && !marked.MatchString(o) {
						t.Errorf("a key of %d characters, %s as %s, in pieces of %d: %d of %d characters came out, cut %v", n, what, way, step, out, len(h), cut)
					}
				}
			}
		}
	}
}

// named writes s as PHP's htmlentities does: a letter with no name stays.
func named(s string) string {
	for name, letter := range letterNames {
		s = strings.ReplaceAll(s, letter, "&"+name+";")
	}
	return s
}

// A value with letters past ASCII does not go out when a server reads its bytes
// as Latin-1 or Windows-1252 and says them back, when one answers in one of those
// two, nor when one does all of it in UTF-8, in any of the usual encodings; and the reference answers the same bytes.
func TestValuePastASCII(t *testing.T) {
	uni := func(s, f string) string {
		var b strings.Builder
		for _, r := range s {
			if r < 0x80 {
				b.WriteRune(r)
				continue
			}
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, f, u)
			}
		}
		return b.String()
	}
	runes := func(s, f string) string {
		var b strings.Builder
		for _, r := range s {
			fmt.Fprintf(&b, f, r)
		}
		return b.String()
	}
	wide := func(s string, big int) string {
		var b []byte
		for _, u := range utf16.Encode([]rune(s)) {
			b = append(b, byte(u>>(8*big)), byte(u>>(8*(1-big))))
		}
		return string(b)
	}
	later := func(s string) string { return s[:len(s)-9] + each(s[len(s)-9:len(s)-8], "%%%02x") + s[len(s)-8:] }
	ways := map[string]func(string) string{
		"as it is":              func(s string) string { return s },
		"JSON in ASCII":         func(s string) string { return uni(s, `\u%04x`) },
		"JSON in ASCII, .NET":   func(s string) string { return uni(s, `\u%04X`) },
		"JSON in ASCII, twice":  func(s string) string { return uni(s, `\\u%04x`) },
		"percent":               func(s string) string { return pctEncode([]byte(s), "-._~", true, false) },
		"every byte percent":    func(s string) string { return each(s, "%%%02x") },
		"one byte percent":      later,
		"one byte in the JSON":  func(s string) string { return later(uni(s, `\u%04x`)) },
		"percent of the JSON":   func(s string) string { return each(uni(s, `\u%04x`), "%%%02x") },
		"decimal entities":      func(s string) string { return runes(s, "&#%d;") },
		"named entities":        named,
		"padded entities":       func(s string) string { return runes(s, "&#%09d;") },
		"base64":                func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) },
		"base64 after a letter": func(s string) string { return base64.StdEncoding.EncodeToString([]byte("u:" + s)) },
		"hex":                   func(s string) string { return fmt.Sprintf("%x", s) },
		"UTF-16":                func(s string) string { return wide(s, 0) },
		"UTF-16, high first":    func(s string) string { return wide(s, 1) },
		"spread over NULs":      func(s string) string { return strings.Join(strings.Split(s, ""), "\x00") },
	}
	// In a charset with one byte a character, these write the bytes; the others write the letter, as above.
	byBytes := map[string]bool{"as it is": true, "percent": true, "every byte percent": true, "one byte percent": true, "base64": true, "base64 after a letter": true, "hex": true, "spread over NULs": true}
	for _, letter := range []string{"\u00e9", "\u010d", "\u0111", "\u0416", "\u65e5", "\U0001f600", "\u00e9\u010d", "\u00e9\u00df", "\u20ac", "\u00c3\u00a9", "\u00c9\u0160"} {
		v := "pv" + randBase62(6) + letter + randBase62(24)
		after := v[len(v)-24:]
		sc := oneKey("K0", v) // the name the oracle gives it
		said := map[string]string{"the bytes": each(v, `\x%02x`)}
		for i, s := range spellings([]byte(v)) {
			for way, f := range ways {
				if !utf8.Valid(s) && !byBytes[way] {
					continue
				}
				said[fmt.Sprintf("%s of spelling %d", way, i)] = f(string(s))
			}
		}
		for what, s := range said {
			for _, lead := range []string{"", "%4", `\u00`} {
				text := `{"got":"` + lead + s + `"} and that was all.` + strings.Repeat(" ", 700)
				for _, step := range []int{1, 9, len(text)} {
					o, cut := flow(sc, text, step)
					for _, h := range []string{after, fmt.Sprintf("%x", after), base64.StdEncoding.EncodeToString([]byte(after))[4:]} {
						if n := max(longestRun([]byte(o), []byte(h)), longestRun(decodedView([]byte(o)), []byte(h))); n >= 8 {
							t.Errorf("%+q, %s after %q, in pieces of %d: %d of %d characters came out", letter, what, lead, step, n, len(h))
						}
					}
					var want struct {
						Out *string `json:"out"`
					}
					var chunks []int
					for at := 0; at < len(text); at += step {
						chunks = append(chunks, step)
					}
					ask(t, map[string]any{"op": "scrub", "values": []string{v}, "body": b64([]byte(text)), "chunks": chunks}, &want)
					if (want.Out == nil) != cut || !cut && *want.Out != b64([]byte(o)) {
						t.Errorf("%+q, %s after %q, in pieces of %d: this cuts %v, the reference %v, or they pass different text", letter, what, lead, step, cut, want.Out == nil)
					}
				}
			}
		}
	}
}

// Every name stands for what the standard library reads it as, but for two that
// HTML 5 gave another character than HTML 4 and PHP.
func TestLetterNames(t *testing.T) {
	if len(letterNames) != 247 {
		t.Errorf("%d names, not 247", len(letterNames))
	}
	for name, letter := range letterNames {
		if want := html.UnescapeString("&" + name + ";"); letter != want && name != "lang" && name != "rang" {
			t.Errorf("&%s; is %+q, not %+q", name, letter, want)
		}
		if namedEntities[strings.ToLower(name)] != "" {
			t.Errorf("&%s; has the name of an ASCII character", name)
		}
		if s, n := decodeEntity([]byte("&" + name + ";x")); s != letter || n != len(name)+2 {
			t.Errorf("&%s; is read as %+q", name, s)
		}
	}
}

// An escape can be any length, and is read once, not again from every place in
// it: 200 KB of zeros took 5 seconds with a value of 1,000 characters. (The
// search is asked itself: leaks turns a text with 32 zeros in a row away first.)
func TestLongEscape(t *testing.T) {
	hexed := func(n int) string {
		b := make([]byte, n/2)
		rand.Read(b)
		return fmt.Sprintf("1a%x", b)
	}
	seed := make([]byte, 4)
	rand.Read(seed)
	long, short, digits := hexed(1000), hexed(20), fmt.Sprintf("0000%d", 100000+binary.BigEndian.Uint32(seed)%900000)
	var ks []*Key
	for i, v := range []string{long, short, digits} {
		ks = append(ks, &Key{Name: fmt.Sprintf("K%d", i), value: secret(v)})
	}
	sc, zeros := newScrubber(ks), strings.Repeat("0", 200000)
	for _, text := range []string{"&#" + zeros, "&#x" + zeros, "&#" + zeros + "65; and more"} {
		t0 := time.Now()
		if _, _, found := sc.inside.in([]byte(text), false); found {
			t.Errorf("%s... holds a value", text[:4])
		}
		if el := time.Since(t0); el > time.Second*raceSlowdown {
			t.Errorf("%s... took %v", text[:4], el.Round(time.Millisecond))
		}
	}
	// What the escape takes with it is still found: the first characters of a
	// value, or all of one with NULs in it.
	for _, n := range []int{0, 3, 8, 31, 32, 100, 990, 1000, 1010, 5000} {
		texts := map[string]string{"a value with NULs in it": `"&#` + zeros[:n] + strings.Join(strings.Split(digits, ""), "\x00\x00") + `;"`}
		for _, v := range []string{long, short} {
			for _, k := range []int{1, 2, 4} {
				texts[fmt.Sprintf("%d characters of a value of %d", k, len(v))] = `"&#x` + zeros[:n] + v[:k] + each(v[k:], "%%%02x") + `"`
			}
		}
		for what, text := range texts {
			if _, _, found := sc.inside.in([]byte(text), false); !found || !sc.leaks([]byte(text)) {
				t.Errorf("%d zeros, then %s: not found", n, what)
			}
		}
	}
}

// The flat view (7.5): any value in it, however deep and in whatever mixture of
// escapes, from every place it can start at, and the hold counts what it reads.
func TestFlatView(t *testing.T) {
	random := func(n int) string { return string(randBase62(n)) }
	// As most programs write JSON: Go's own writes `&` as `\u0026`, which is read
	// in two rounds only (4.4).
	quote := func(s string) string {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		e.Encode(s)
		return strings.TrimSuffix(b.String(), "\n")
	}
	nest := func(s string, depth int) string {
		for range depth {
			s = `{"said":` + quote(s) + `}`
		}
		return s
	}
	inHTML := strings.NewReplacer("&", "&amp;", `"`, "&quot;").Replace
	outer := map[string]func(string) string{
		"as it is": func(s string) string { return s }, "percent-encoded": url.QueryEscape, "in HTML": inHTML,
		"in HTML twice":            func(s string) string { return inHTML(inHTML(s)) },
		"each backslash an entity": strings.NewReplacer(`\`, "&#92;").Replace, "each backslash as %5C": strings.NewReplacer(`\`, "%5C").Replace,
	}
	account := `{` + "\n" + `  "id": "` + random(20) + `",` + "\n" + `  "key": "` + random(64) + `\n` + random(64) + `\n",` + "\n" + `  "url": "https://www.example.com/x509/name%40project.example.com"` + "\n}"
	values := map[string]string{
		"a quote": random(12) + `"` + random(12), "a backslash": random(12) + `\` + random(12), "a backslash and %41": random(12) + `\x41` + random(6) + "%41" + random(6),
		"&amp; and lines": random(20) + "\n" + random(9) + "&amp;" + random(9), "a service account": account,
		"all of it":   random(20) + "\r\n" + random(9) + "%41\t" + random(9) + `&lt;"` + random(4) + "\"\n" + random(5) + `\x41` + random(5),
		"many quotes": strings.Repeat(`"`+random(4), 8),
	}
	word := regexp.MustCompile(`[A-Za-z0-9]{4,}`)
	for what, v := range values {
		sc, first := oneKey("K", v), word.FindString(v)
		if what == "a service account" {
			first = v[13:33]
		}
		for how, w := range outer {
			for _, depth := range []int{0, 1, 2, 3, 4, 6} {
				text := w(nest("it is "+v+" now", depth)) + strings.Repeat(" ", 3000)
				for _, step := range []int{7, len(text)} {
					if out, _ := flow(sc, text, step); strings.Contains(out, first) {
						t.Errorf("a value with %s, JSON %d deep, %s, in pieces of %d: its start came out", what, depth, how, step)
					}
				}
			}
		}
	}
	// A value in one line that a program breaks into lines, and one of two lines
	// in one.
	plain, a, b := random(40), random(20), random(20)
	if !oneKey("K", plain).leaks([]byte("x " + plain[:16] + "\r\n" + plain[16:32] + "\r\n" + plain[32:] + " y")) {
		t.Error("a value broken into lines: not found")
	}
	if !oneKey("K", a+"\n"+b).leaks([]byte("x " + a + b + " y")) {
		t.Error("a value of two lines, written in one: not found")
	}
	// The letters after a backslash can be the value's own first ones, also where
	// that backslash is read from inside an escape.
	for _, start := range []string{"n", "r", "t", "nn", "u000a", "x0d", "Cn", "Cr", "Cu000a"} {
		for _, lead := range []string{`\`, `\\\`, `\\\\\\\\`, "%5", "%255", "%25%35", `\\%5`} {
			v := start + random(24)
			if start[0] == 'C' && !strings.Contains(lead, "5") {
				continue
			}
			if !oneKey("K", v).leaks([]byte("it is " + lead + v[:12] + `\\n` + v[12:])) {
				t.Errorf("a value that starts with %s after %s: not found", start, lead)
			}
		}
	}
	// What a caller learns: nothing, however many line ends stand after a guess.
	// More than 1 MiB of them is cut, right or wrong.
	sc := oneKey("K", plain)
	run := func(text string) (string, bool) {
		out, cut := flow(sc, text, 65536)
		if cut {
			return fmt.Sprintf("cut after %d", len(out)), true
		}
		return fmt.Sprintf("the same: %v", out == text), false
	}
	for _, end := range []string{`\n`, `\\n`, `\\\\u000a`, "%0A", `\`} {
		for _, size := range []int{300_000, 2_600_000} {
			for _, n := range []int{8, 39} {
				pad, right := strings.Repeat(end, size/len(end)), plain[:n]
				wrong := right[:n-1] + "A"
				if wrong == right {
					wrong = right[:n-1] + "B"
				}
				r, cut := run("x " + right + pad + " y")
				if w, _ := run("x " + wrong + pad + " y"); r != w || cut != (size > 1e6) {
					t.Errorf("%d characters of a value, then %d bytes of %s: %s, a wrong guess: %s", n, size, end, r, w)
				}
			}
		}
	}
	if r, _ := run(strings.Repeat("\n", 3_000_000)); r != "the same: true" {
		t.Error("3 MB of bare line ends:", r)
	}
}

// A short value that holds escapes itself, given back with those of one kind
// undone. Once all of them are, less than eight characters are left, which are
// not looked for. So each round is also read from the left: `\u0025` and then
// `6e` is `%6e`, and not yet an n.
func TestShortValueHalfUndone(t *testing.T) {
	for _, c := range [][3]string{
		{"percent undone", `%6e&#65;1xY2`, `n&#65;1xY2`},
		{"entity undone", `%6e&#65;1xY2`, `%6eA1xY2`},
		{"entity undone, in JSON", `%6e&#65;1xY2`, `\u00256eA1xY2`},
		{"the backslash in percent", `4t/\8xYz`, `4t/%5C8xYz`},
		{"an escape in JSON, a backslash as an entity", `4t8\u0041/t`, `4t8\u005c\\&#92;u0041/t`},
	} {
		if line, ok := oneKey("K", c[1]).scrubHeader("it is " + c[2] + " now"); ok {
			t.Errorf("%s: %q came through", c[0], line)
		}
	}
	// Half of such a value is no value.
	for _, s := range []string{`n&#65;1xY`, `%6eA1xY`, `\u00256eA1xY`} {
		if line, ok := oneKey("K", `%6e&#65;1xY2`).scrubHeader("it is " + s + " now"); !ok || line != "it is "+s+" now" {
			t.Errorf("%q: %q, %v", s, line, ok)
		}
	}
}
