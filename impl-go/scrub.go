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
	sc := &Scrubber{}
	seen := map[string]bool{}
	for _, k := range keys {
		sc.values = append(sc.values, []byte(k.value))
		sc.names = append(sc.names, k.Name)
		rep := []byte("[secret " + k.Name + "]")
		for _, f := range formsOf(k.value) {
			if utf8.RuneCountInString(f) < 8 && len(f) < 8 {
				continue
			}
			if seen[f] {
				continue
			}
			seen[f] = true
			sc.forms = append(sc.forms, form{b: []byte(f), rep: rep})
		}
	}
	sort.SliceStable(sc.forms, func(i, j int) bool { return len(sc.forms[i].b) > len(sc.forms[j].b) })
	for i, f := range sc.forms {
		sc.byFirst[f.b[0]] = append(sc.byFirst[f.b[0]], i)
		if len(f.b) > sc.maxLen {
			sc.maxLen = len(f.b)
		}
	}
	return sc
}

// replace scrubs data. Unless final, it stops before the last maxLen-1 bytes,
// whose fate is not yet known. It returns the scrubbed output and how many
// input bytes it used.
func (sc *Scrubber) replace(data []byte, final bool) ([]byte, int) {
	limit := len(data)
	if !final {
		limit = len(data) - (sc.maxLen - 1)
		if limit < 0 {
			limit = 0
		}
	}
	var out bytes.Buffer
	i := 0
	for i < limit {
		matched := false
		for _, fi := range sc.byFirst[data[i]] {
			f := sc.forms[fi].b
			if bytes.HasPrefix(data[i:], f) {
				out.Write(sc.forms[fi].rep)
				i += len(f)
				matched = true
				break
			}
		}
		if !matched {
			out.WriteByte(data[i])
			i++
		}
	}
	return out.Bytes(), i
}

func (sc *Scrubber) scrubAll(data []byte) []byte {
	out, _ := sc.replace(data, true)
	return out
}

var namedEntities = map[string]string{"amp": "&", "lt": "<", "gt": ">", "quot": `"`, "apos": "'", "nbsp": " ", "sol": "/", "plus": "+", "equals": "=", "colon": ":", "num": "#", "percnt": "%", "bsol": `\`}

func decodeHTML(b []byte) []byte {
	if bytes.IndexByte(b, '&') < 0 {
		return b
	}
	var out bytes.Buffer
	for i := 0; i < len(b); i++ {
		if b[i] != '&' {
			out.WriteByte(b[i])
			continue
		}
		j := i + 1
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
			if j > st {
				base := 10
				if hexMode {
					base = 16
				}
				digits := strings.TrimLeft(string(b[st:j]), "0") // any number of leading zeros
				if digits == "" {
					digits = "0"
				}
				if len(digits) > 8 {
					digits = "99999999" // out of range; left as it is
				}
				n, err := strconv.ParseInt(digits, base, 64)
				if err == nil && n >= 0 && n <= 0x10ffff {
					out.WriteRune(rune(n))
					if j < len(b) && b[j] == ';' {
						j++
					}
					i = j - 1
					continue
				}
			}
			out.WriteByte('&')
			continue
		}
		st := j
		for j < len(b) && j-st < 8 && (b[j] >= 'a' && b[j] <= 'z' || b[j] >= 'A' && b[j] <= 'Z') {
			j++
		}
		if j < len(b) && b[j] == ';' {
			if r, ok := namedEntities[strings.ToLower(string(b[st:j]))]; ok {
				out.WriteString(r)
				i = j
				continue
			}
		}
		out.WriteByte('&')
	}
	return out.Bytes()
}

func decodeBackslash(b []byte) []byte {
	if bytes.IndexByte(b, '\\') < 0 {
		return b
	}
	var out bytes.Buffer
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 >= len(b) {
			out.WriteByte(b[i])
			continue
		}
		c := b[i+1]
		switch c {
		case 'u':
			if i+6 <= len(b) {
				if n, err := strconv.ParseUint(string(b[i+2:i+6]), 16, 16); err == nil {
					r := rune(n)
					adv := 5
					if utf16.IsSurrogate(r) && i+12 <= len(b) && b[i+6] == '\\' && b[i+7] == 'u' {
						if n2, err := strconv.ParseUint(string(b[i+8:i+12]), 16, 16); err == nil {
							if d := utf16.DecodeRune(r, rune(n2)); d != utf8.RuneError {
								r = d
								adv = 11
							}
						}
					}
					out.WriteRune(r)
					i += adv
					continue
				}
			}
		case 'x':
			if i+4 <= len(b) {
				if n, err := strconv.ParseUint(string(b[i+2:i+4]), 16, 8); err == nil {
					out.WriteRune(rune(n))
					i += 3
					continue
				}
			}
		case 'n':
			out.WriteByte('\n')
			i++
			continue
		case 'r':
			out.WriteByte('\r')
			i++
			continue
		case 't':
			out.WriteByte('\t')
			i++
			continue
		case 'b':
			out.WriteByte('\b')
			i++
			continue
		case 'f':
			out.WriteByte('\f')
			i++
			continue
		case '0':
			out.WriteByte(0)
			i++
			continue
		}
		out.WriteByte(c)
		i++
	}
	return out.Bytes()
}

func decodePercent(b []byte) []byte {
	if bytes.IndexByte(b, '%') < 0 {
		return b
	}
	var out bytes.Buffer
	for i := 0; i < len(b); i++ {
		if b[i] == '%' && i+2 < len(b) {
			h, ok1 := unhex(b[i+1])
			l, ok2 := unhex(b[i+2])
			if ok1 && ok2 {
				out.WriteByte(h<<4 | l)
				i += 2
				continue
			}
		}
		out.WriteByte(b[i])
	}
	return out.Bytes()
}

func decodedView(b []byte) []byte {
	for round := 0; round < 2; round++ {
		b = bytes.ReplaceAll(b, []byte{0}, nil)
		b = decodeHTML(b)
		b = decodeBackslash(b)
		b = decodePercent(b)
	}
	return bytes.ReplaceAll(b, []byte{0}, nil)
}

// leaks says whether any value is readable in the decoded view of text, or
// any form is still present in it.
func (sc *Scrubber) leaks(text []byte) bool {
	for _, v := range sc.values {
		if bytes.Contains(text, v) {
			return true
		}
	}
	if bytes.IndexByte(text, 0) >= 0 || bytes.ContainsAny(text, "&\\%") {
		dv := decodedView(text)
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

// stream scrubs a body as it arrives (section 7.5).
type stream struct {
	sc      *Scrubber
	pending []byte
	window  []byte
	need    int // decoded characters the window must hold
}

func (sc *Scrubber) newStream() *stream {
	longest := 0
	for _, v := range sc.values {
		if n := utf8.RuneCount(v); n > longest {
			longest = n
		}
	}
	return &stream{sc: sc, need: 2*longest + 8}
}

const maxWindow = 1 << 20

// feed takes more input and returns what may be released. cut is true when the
// decoded view found a value: the stream must stop where it stands.
func (st *stream) feed(chunk []byte, final bool) (out []byte, cut bool) {
	st.pending = append(st.pending, chunk...)
	out, used := st.sc.replace(st.pending, final)
	st.pending = append([]byte(nil), st.pending[used:]...)
	if len(out) == 0 {
		return nil, false
	}
	view := append(append([]byte(nil), st.window...), out...)
	if st.sc.leaks(view) {
		return nil, true
	}
	st.window = st.tail(view)
	return out, false
}

// tail keeps the end of what went out: enough that its decoded view holds at
// least twice the longest value plus 8 characters, up to 1 MiB.
func (st *stream) tail(view []byte) []byte {
	w := 4 * st.need
	for {
		if w >= len(view) {
			if len(view) > maxWindow {
				return append([]byte(nil), view[len(view)-maxWindow:]...)
			}
			return view
		}
		t := view[len(view)-w:]
		if utf8.RuneCount(decodedView(t)) >= st.need+8 || w >= maxWindow {
			return append([]byte(nil), t...)
		}
		w *= 2
	}
}
