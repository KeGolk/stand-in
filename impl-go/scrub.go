package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type form struct {
	b   []byte
	rep []byte
}

type Scrubber struct {
	forms   []form
	byFirst [256][]int
	maxLen  int
	values  [][]byte
	names   []string
	lower   *Scrubber // every form and value lowercased, for header names
	fold    bool      // this is the lowercase set: compare in any case
}

func jsEscBody(s string) string { q := jsString(s); return q[1 : len(q)-1] }

func uEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
	}
	return b.String()
}

func pctEncode(v []byte, keep string, upper, plus bool) string {
	var b strings.Builder
	for _, c := range v {
		switch {
		case isAlnum(c) || strings.IndexByte(keep, c) >= 0:
			b.WriteByte(c)
		case plus && c == ' ':
			b.WriteByte('+')
		default:
			h := hex.EncodeToString([]byte{c})
			if upper {
				h = strings.ToUpper(h)
			}
			b.WriteString("%" + h)
		}
	}
	return b.String()
}

func htmlSpecial(s, quote string) string {
	r := strings.NewReplacer("&", "&amp;", `"`, "&quot;", "'", quote, "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

func entityAll(s string, fmtS string) string {
	var b strings.Builder
	for _, r := range s {
		fmt.Fprintf(&b, fmtS, r)
	}
	return b.String()
}

func b64Aligned(enc *base64.Encoding, v []byte, k int) string {
	buf := append(make([]byte, k), v...)
	e := enc.EncodeToString(buf)
	start := (8*k + 5) / 6
	end := (8*k + 8*len(v)) / 6
	if end > len(e) {
		end = len(e)
	}
	if start >= end {
		return ""
	}
	return e[start:end]
}

// formsOf lists the forms of a value that the scrub replaces (section 7.5).
func formsOf(v []byte) []string {
	s := string(v)
	var out []string
	add := func(x string) { out = append(out, x) }
	add(s)
	escs := []func(string) string{
		jsEscBody,
		func(x string) string { return strings.ReplaceAll(jsEscBody(x), "/", `\/`) },
		func(x string) string { return uEscape(jsEscBody(x)) },
		func(x string) string { return strings.ReplaceAll(uEscape(jsEscBody(x)), "/", `\/`) },
	}
	for _, e := range escs {
		add(e(s))
		add(e(e(s)))
	}
	for _, keep := range []string{"-._~", "-_.!~*'()"} {
		for _, up := range []bool{true, false} {
			for _, plus := range []bool{false, true} {
				add(pctEncode(v, keep, up, plus))
			}
		}
	}
	for _, q := range []string{"&#039;", "&#39;", "&#x27;", "&apos;"} {
		add(htmlSpecial(s, q))
	}
	for _, f := range []string{"&#%d;", "&#x%x;", "&#x%X;", "&#X%x;", "&#X%X;"} {
		add(entityAll(s, f))
	}
	add(hex.EncodeToString(v))
	add(strings.ToUpper(hex.EncodeToString(v)))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		add(enc.EncodeToString(v))
		raw := enc.WithPadding(base64.NoPadding)
		add(raw.EncodeToString(v))
		for k := 0; k < 3; k++ {
			add(b64Aligned(raw, v, k))
		}
	}
	if utf8.Valid(v) {
		u := utf16.Encode([]rune(s))
		le := make([]byte, 0, 2*len(u))
		be := make([]byte, 0, 2*len(u))
		for _, c := range u {
			le = append(le, byte(c), byte(c>>8))
			be = append(be, byte(c>>8), byte(c))
		}
		add(string(le))
		add(string(be))
	}
	return out
}

func newScrubber(keys []*Key) *Scrubber {
	var forms []form
	var values [][]byte
	var names []string
	for _, k := range keys {
		values = append(values, []byte(k.value))
		names = append(names, k.Name)
		rep := []byte("[secret " + k.Name + "]")
		for _, f := range formsOf(k.value) {
			forms = append(forms, form{b: []byte(f), rep: rep})
		}
	}
	sc := buildScrubber(forms, values, names)
	lf := make([]form, len(forms))
	for i, f := range forms {
		lf[i] = form{b: lowerASCII(f.b), rep: f.rep}
	}
	lv := make([][]byte, len(values))
	for i, v := range values {
		lv[i] = lowerASCII(v)
	}
	sc.lower = buildScrubber(lf, lv, names)
	sc.lower.fold = true
	return sc
}

func buildScrubber(all []form, values [][]byte, names []string) *Scrubber {
	sc := &Scrubber{values: values, names: names}
	seen := map[string]bool{}
	for _, f := range all {
		if utf8.RuneCount(f.b) < 8 && len(f.b) < 8 || seen[string(f.b)] {
			continue
		}
		seen[string(f.b)] = true
		sc.forms = append(sc.forms, f)
	}
	sort.SliceStable(sc.forms, func(i, j int) bool { return len(sc.forms[i].b) > len(sc.forms[j].b) })
	for i, f := range sc.forms {
		sc.byFirst[f.b[0]] = append(sc.byFirst[f.b[0]], i)
		sc.maxLen = max(sc.maxLen, len(f.b))
	}
	return sc
}

// replace scrubs data. Unless final, it stops before the last maxLen-1 bytes,
// whose fate is not yet known. It returns the scrubbed output and how many
// input bytes it used.
func (sc *Scrubber) replace(data []byte, final bool) ([]byte, int) {
	limit := len(data)
	if !final {
		limit = max(len(data)-(sc.maxLen-1), 0)
	}
	return sc.replaceTo(data, limit)
}

// replaceTo scrubs the forms that start before limit.
func (sc *Scrubber) replaceTo(data []byte, limit int) ([]byte, int) {
	out := make([]byte, 0, limit)
	i, from := 0, 0
	for i < limit {
		var f *form
		for _, fi := range sc.byFirst[data[i]] {
			if bytes.HasPrefix(data[i:], sc.forms[fi].b) {
				f = &sc.forms[fi]
				break
			}
		}
		if f == nil {
			i++
			continue
		}
		out = append(append(out, data[from:i]...), f.rep...)
		i += len(f.b)
		from = i
	}
	return append(out, data[from:i]...), i
}

func (sc *Scrubber) scrubAll(data []byte) []byte {
	out, _ := sc.replace(data, true)
	return out
}

var namedEntities = map[string]string{"amp": "&", "lt": "<", "gt": ">", "quot": `"`, "apos": "'", "nbsp": " ", "sol": "/", "plus": "+", "equals": "=", "colon": ":", "num": "#", "percnt": "%", "bsol": `\`}

func decodeHTML(b []byte) []byte {
	if bytes.IndexByte(b, '&') < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		i := bytes.IndexByte(b, '&')
		if i < 0 {
			return append(out, b...)
		}
		out = append(out, b[:i]...)
		b = b[i:]
		n, used := decodeEntity(b)
		if used == 0 {
			out = append(out, '&')
			b = b[1:]
			continue
		}
		out = append(out, n...)
		b = b[used:]
	}
	return out
}

// decodeEntity reads one entity at the start of b ('&' first). used is 0
// when there is none.
func decodeEntity(b []byte) (string, int) {
	j := 1
	if j < len(b) && b[j] == '#' {
		j++
		hexMode := false
		if j < len(b) && (b[j] == 'x' || b[j] == 'X') {
			hexMode = true
			j++
		}
		st := j
		for j < len(b) {
			c := b[j]
			if c >= '0' && c <= '9' || hexMode && (c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				j++
				continue
			}
			break
		}
		if j == st {
			return "", 0
		}
		base := 10
		if hexMode {
			base = 16
		}
		digits := strings.TrimLeft(string(b[st:j]), "0") // any number of leading zeros
		if digits == "" {
			digits = "0"
		}
		if len(digits) > 8 {
			return "", 0 // out of range; left as it is
		}
		n, err := strconv.ParseInt(digits, base, 64)
		if err != nil || n < 0 || n > 0x10ffff {
			return "", 0
		}
		if j < len(b) && b[j] == ';' {
			j++
		}
		return string(rune(n)), j
	}
	st := j
	for j < len(b) && j-st < 8 && (b[j] >= 'a' && b[j] <= 'z' || b[j] >= 'A' && b[j] <= 'Z') {
		j++
	}
	if j < len(b) && b[j] == ';' {
		if r, ok := namedEntities[strings.ToLower(string(b[st:j]))]; ok {
			return r, j + 1
		}
	}
	return "", 0
}

func decodeBackslash(b []byte) []byte {
	if bytes.IndexByte(b, '\\') < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\\')
		if i < 0 || i+1 >= len(b) {
			return append(out, b...)
		}
		out = append(out, b[:i]...)
		b = b[i:]
		c := b[1]
		switch c {
		case 'u':
			if len(b) >= 6 {
				if n, err := strconv.ParseUint(string(b[2:6]), 16, 16); err == nil {
					r := rune(n)
					adv := 6
					if utf16.IsSurrogate(r) && len(b) >= 12 && b[6] == '\\' && b[7] == 'u' {
						if n2, err := strconv.ParseUint(string(b[8:12]), 16, 16); err == nil {
							if d := utf16.DecodeRune(r, rune(n2)); d != utf8.RuneError {
								r, adv = d, 12
							}
						}
					}
					out = utf8.AppendRune(out, r)
					b = b[adv:]
					continue
				}
			}
		case 'x':
			if len(b) >= 4 {
				if n, err := strconv.ParseUint(string(b[2:4]), 16, 8); err == nil {
					out = utf8.AppendRune(out, rune(n))
					b = b[4:]
					continue
				}
			}
		}
		if e, ok := backslashChar[c]; ok {
			c = e
		}
		out = append(out, c)
		b = b[2:]
	}
	return out
}

var backslashChar = map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f', '0': 0}

// decodeRound is one round of the decoded view: NULs dropped, then entities,
// backslash escapes and percent escapes undone.
func decodeRound(b []byte) []byte { return pctDecode(decodeBackslash(decodeHTML(stripNUL(b))), false) }

func decodedView(b []byte) []byte { return stripNUL(decodeRound(decodeRound(b))) }

// paddedEntity finds a numeric entity padded with 32 or more zeros
// (/&#x?0{32}/i). Spread one character per 60 KB of zeros, a value would fill
// more text than any window holds, so such an entity counts as a leak (7.5).
func paddedEntity(b []byte) bool {
	for {
		i := bytes.Index(b, []byte("&#"))
		if i < 0 {
			return false
		}
		b = b[i+2:]
		if len(b) > 0 && b[0]|0x20 == 'x' {
			b = b[1:]
		}
		z := 0
		for z < len(b) && z < 32 && b[z] == '0' {
			z++
		}
		if z == 32 {
			return true
		}
	}
}

// leaks says whether any value is readable in text or in its decoded view, or
// the text or its first decoding round holds a zero-padded entity.
func (sc *Scrubber) leaks(text []byte) bool {
	for _, v := range sc.values {
		if bytes.Contains(text, v) {
			return true
		}
	}
	if bytes.IndexByte(text, 0) >= 0 || bytes.ContainsAny(text, "&\\%") {
		r1 := decodeRound(text)
		if paddedEntity(stripNUL(text)) || paddedEntity(r1) {
			return true
		}
		dv := stripNUL(decodeRound(r1))
		if sc.fold {
			dv = lowerASCII(dv)
		}
		for _, v := range sc.values {
			if bytes.Contains(dv, v) {
				return true
			}
		}
	}
	return false
}

// scrubHeader scrubs one header value. ok is false when it must be withheld.
func (sc *Scrubber) scrubHeader(v string) (string, bool) {
	out := sc.scrubAll([]byte(v))
	if sc.leaks(out) {
		return "", false
	}
	return string(out), true
}

// nameClean says whether a header name may go out: no form and no value in
// it, in any letter case, plainly or in its decoded view (section 7.5). A name
// cannot carry a mark, so a header whose name fails is dropped whole.
func (sc *Scrubber) nameClean(n string) bool {
	ln := lowerASCII([]byte(n))
	if out := sc.lower.scrubAll(ln); !bytes.Equal(out, ln) {
		return false
	}
	return !sc.lower.leaks(ln)
}

// stream scrubs a body as it arrives (section 7.5).
type stream struct {
	sc      *Scrubber
	pending []byte
	window  []byte // the end of what went out, NUL bytes dropped
	need    int    // decoded characters the window must hold
	longest int    // characters in the longest value
	held    int    // len(pending) after the last release
	capped  bool   // the last hold let text go before a value's worth was held back
	runs    [][]byte
}

func (sc *Scrubber) newStream() *stream {
	longest := 0
	var runs [][]byte // any 8 bytes in a row of a value (the whole of a shorter one)
	for _, v := range sc.values {
		longest = max(longest, utf8.RuneCount(v))
		w := min(8, len(v))
		for i := 0; i+w <= len(v); i++ {
			runs = append(runs, v[i:i+w])
		}
	}
	return &stream{sc: sc, need: 2*longest + 8, longest: longest, runs: runs}
}

const maxWindow = 1 << 20

// feed takes more input and returns what may be released. cut is true when the
// decoded view found a value: the stream must stop where it stands.
func (st *stream) feed(chunk []byte, final bool) (out []byte, cut bool) {
	st.pending = append(st.pending, chunk...)
	// A large held tail (a body of mostly NUL) is looked at again only once
	// the pending bytes have grown by an eighth: a body that arrives a byte at
	// a time costs a few passes over the tail, not one per byte.
	if !final && st.held >= 4096 && len(st.pending)-st.held < st.held>>3 {
		return nil, false
	}
	limit := len(st.pending)
	if !final {
		limit -= st.hold(st.pending)
	}
	out, used := st.sc.replaceTo(st.pending, limit)
	st.pending = st.pending[:copy(st.pending, st.pending[used:])]
	st.held = len(st.pending)
	if len(out) == 0 {
		return nil, false
	}
	// The held-back bytes are read too, their forms marked as they will be: a
	// value that has arrived whole is found before any of it goes out.
	view := append(st.window, out...)
	all := append(view[:len(view):len(view)], st.sc.scrubAll(st.pending)...)
	if st.sc.leaks(all) {
		return nil, true
	}
	// A tail that reached 1 MiB before it held a value's worth of characters
	// went out anyway; then 8 characters of a value in a row are enough to
	// cut, so no more than that goes out however thinly a value is spread.
	if !final && st.capped && st.hasRun(decodedView(all)) {
		return nil, true
	}
	st.window = st.tail(view)
	return out, false
}

// hold says how many bytes at the end of p stay back: at least one less than
// the longest form, and enough that their decoded view holds the longest value
// less one character. An encoding the forms do not list but the decoded view
// reads (zero-padded entities, every other character escaped, characters
// spread over runs of NUL) is longer than any form; a tail measured in bytes
// alone would let all but the end of such a value out before the cut.
// Measured in what the decoded view reads, so NULs do not count, and without
// the leading digits of an escape the cut went through. When p holds fewer
// characters than that, the NULs before its first character go out and the
// rest waits, so a body of NULs is not held a megabyte at a time.
func (st *stream) hold(p []byte) int {
	need := st.longest - 1
	reads := func(n int) int {
		t := p[len(p)-n:]
		k := 0
		for k < len(t) && (t[k] == '#' || t[k]|0x20 == 'x' || isHex(t[k])) {
			k++
		}
		if k < len(t) && t[k] == ';' {
			k++
		}
		return utf8.RuneCount(decodedView(t[k:]))
	}
	n := st.sc.maxLen - 1
	for n < len(p) && n < maxWindow && reads(n) < need {
		n = min(2*n, len(p))
	}
	n = max(0, min(n, len(p)))
	short, lead := reads(n) < need, nulLead(p)
	st.capped = short && len(p)-n > lead
	if short {
		return min(n, len(p)-lead)
	}
	return n
}

// nulLead is how many bytes at the start of p are NULs as the decoded view
// reads them: raw, or %00, %2500, &#0;, &#x0; (any number of zeros), \u0000
// or \x00. They decode to nothing, so they may go out ahead of a hold.
func nulLead(p []byte) int {
	i := 0
	for i < len(p) {
		t := p[i:]
		switch {
		case t[0] == 0:
			i++
		case bytes.HasPrefix(t, []byte("%00")):
			i += 3
		case bytes.HasPrefix(t, []byte("%2500")):
			i += 5
		case bytes.HasPrefix(t, []byte(`\u0000`)):
			i += 6
		case bytes.HasPrefix(t, []byte(`\x00`)):
			i += 4
		case bytes.HasPrefix(t, []byte("&#")):
			j := 2
			if j < len(t) && t[j]|0x20 == 'x' {
				j++
			}
			k := j
			for k < len(t) && t[k] == '0' {
				k++
			}
			if k == j || k >= len(t) || t[k] != ';' {
				return i
			}
			i += k + 1
		default:
			return i
		}
	}
	return i
}

func (st *stream) hasRun(d []byte) bool {
	for _, r := range st.runs {
		if bytes.Contains(d, r) {
			return true
		}
	}
	return false
}

// tail keeps the end of what went out: enough that its decoded view holds at
// least twice the longest value plus 8 characters, up to 1 MiB. NUL bytes are
// dropped first; the decoded view drops them before anything else, so the
// window means the same without them, and a run of NULs keeps it small.
func (st *stream) tail(view []byte) []byte {
	v := view[:0]
	for len(view) > 0 { // drop NULs in place
		i := bytes.IndexByte(view, 0)
		if i < 0 {
			v = append(v, view...)
			break
		}
		v = append(v, view[:i]...)
		view = view[i+1:]
	}
	enough := func(t []byte) bool { return utf8.RuneCount(decodedView(t)) >= st.need+8 }
	w := len(v)
	if w > 4*st.need {
		if !enough(v[max(0, len(v)-maxWindow):]) {
			w = maxWindow // even the most it may keep is not enough: keep the most
		} else {
			for w = 4 * st.need; w < len(v) && !enough(v[len(v)-w:]); w *= 2 {
			}
		}
	}
	w = min(w, len(v), maxWindow)
	keep := v[len(v)-w:]
	if cap(st.window) >= w {
		return append(st.window[:0], keep...) // copy is a memmove: overlap is fine
	}
	return append(make([]byte, 0, 2*w+40<<10), keep...) // room for the next 32 KiB read
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'f' }
