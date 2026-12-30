package swappoint

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// secret holds a key value. Its String, GoString and MarshalJSON never show
// the bytes, so a stray print or log cannot carry it.
type secret []byte

func (secret) String() string               { return "[redacted]" }
func (secret) GoString() string             { return "[redacted]" }
func (secret) MarshalJSON() ([]byte, error) { return nil, errors.New("secret is not serialisable") }
func (secret) Format(f fmt.State, c rune)   { f.Write([]byte("[redacted]")) }

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// b64uDec takes base64url in its one spelling: no padding, no stray bits at
// the end, and no line break, which Go's decoder skips even when strict.
func b64uDec(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("a line break in base64url")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func sha256b64u(b []byte) string {
	h := sha256.Sum256(b)
	return b64u(h[:])
}

func hmacHex(key, msg []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return hex.EncodeToString(m.Sum(nil))
}

// jsString serialises s the way ECMAScript JSON.stringify serialises a string.
func jsString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteString("�")
			i++
			continue
		}
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteString(hex.EncodeToString([]byte{byte(r)}))
			} else {
				b.WriteString(s[i : i+size])
			}
		}
		i += size
	}
	b.WriteByte('"')
	return b.String()
}

// fieldText is a header value as every implementation reads it (section 5): spaces
// and tabs removed at each end, A to Z folded. Not strings.TrimSpace or ToLower:
// they take other spaces and fold non-ASCII letters, which a reader of Latin-1
// does not.
func fieldText(v string) string { return asciiLower(strings.Trim(v, " \t")) }

// latin1 is a header value's bytes as characters, one each, for hashing in JSON
// the way an implementation that reads headers as Latin-1 does.
func latin1(v string) string {
	r := make([]rune, len(v))
	for i := 0; i < len(v); i++ {
		r[i] = rune(v[i])
	}
	return string(r)
}

func jsArray(ss ...string) string {
	parts := make([]string, len(ss))
	for i, s := range ss {
		parts[i] = jsString(s)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// ordered JSON object writer, for wire objects whose member order we choose.
type jobj struct {
	b     bytes.Buffer
	first bool
}

func newObj() *jobj { o := &jobj{first: true}; o.b.WriteByte('{'); return o }

func (o *jobj) key(k string) {
	if !o.first {
		o.b.WriteByte(',')
	}
	o.first = false
	o.b.WriteString(jsString(k))
	o.b.WriteByte(':')
}
func (o *jobj) str(k, v string) *jobj { o.key(k); o.b.WriteString(jsString(v)); return o }
func (o *jobj) num(k string, v int64) *jobj {
	o.key(k)
	o.b.WriteString(strconv.FormatInt(v, 10))
	return o
}
func (o *jobj) raw(k string, v []byte) *jobj { o.key(k); o.b.Write(v); return o }
func (o *jobj) null(k string) *jobj          { o.key(k); o.b.WriteString("null"); return o }
func (o *jobj) boolean(k string, v bool) *jobj {
	o.key(k)
	if v {
		o.b.WriteString("true")
	} else {
		o.b.WriteString("false")
	}
	return o
}
func (o *jobj) bytes() []byte { o.b.WriteByte('}'); return o.b.Bytes() }

func strArrayJSON(ss []string) []byte {
	return []byte(jsArray(ss...))
}

// parseAny decodes one JSON value with numbers kept exact.
func parseAny(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	// More is false before a stray } or ]: only the end of the input will do.
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// parseObj decodes a JSON object with numbers kept exact.
func parseObj(b []byte) (map[string]any, error) {
	v, err := parseAny(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	return m, nil
}

// strictObj reads a JSON object as a grant, a proof, a statement, an approval
// and the policy are read (section 5): valid UTF-8, no member twice in one
// object (compared after its escapes are undone) and no lone surrogate. Go
// takes the last of two members and other parsers the first, and turns a lone
// surrogate into U+FFFD, so one signed text would say two things.
func strictObj(b []byte) (map[string]any, error) {
	m, err := parseObj(b)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(b) {
		return nil, errors.New("not UTF-8")
	}
	// It is JSON, so its strings and brackets are all there is to read. open
	// holds the names of each open object, nil for an array; name says whether
	// the next string is a member's name.
	var open []map[string]bool
	name := false
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '"':
			e := i + 1
			for ; b[e] != '"'; e++ {
				if b[e] == '\\' {
					e++
				}
			}
			if loneSurrogate(b[i+1 : e]) {
				return nil, errors.New("a lone surrogate")
			}
			if name {
				var s string
				if err := json.Unmarshal(b[i:e+1], &s); err != nil {
					return nil, err
				}
				if open[len(open)-1][s] {
					return nil, errors.New("a member twice")
				}
				open[len(open)-1][s] = true
				name = false
			}
			i = e
		case '{':
			open = append(open, map[string]bool{})
			name = true
		case '[':
			open = append(open, nil)
			name = false
		case '}', ']':
			open = open[:len(open)-1]
			name = false
		case ',':
			name = open[len(open)-1] != nil
		}
	}
	return m, nil
}

// loneSurrogate says whether the inside of a valid JSON string holds a \uD8XX
// escape with no \uDCXX right after it, or a \uDCXX with none before.
func loneSurrogate(s []byte) bool {
	unit := func(i int) (uint64, bool) {
		if i+6 > len(s) || s[i] != '\\' || s[i+1] != 'u' {
			return 0, false
		}
		u, err := strconv.ParseUint(string(s[i+2:i+6]), 16, 16)
		return u, err == nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			continue
		}
		u, ok := unit(i)
		if !ok {
			i++ // a two-character escape
			continue
		}
		i += 5
		if u < 0xd800 || u > 0xdfff {
			continue
		}
		if lo, ok := unit(i + 1); u > 0xdbff || !ok || lo < 0xdc00 || lo > 0xdfff {
			return true
		}
		i += 6
	}
	return false
}

func asInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	if err != nil || f != math.Trunc(f) || math.Abs(f) > 9007199254740991 {
		return 0, false
	}
	return int64(f), true
}

// asNum is a JSON number, whole or not.
func asNum(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil && !math.IsInf(f, 0)
}

func asStr(v any) (string, bool) { s, ok := v.(string); return s, ok }

func asStrList(v any) ([]string, bool) {
	a, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(a))
	for _, x := range a {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func isAlnum(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func isTokenChar(c byte) bool {
	if isAlnum(c) {
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTokenChar(s[i]) {
			return false
		}
	}
	return true
}

const upperHex = "0123456789ABCDEF"

// pctByte appends c as %XX with uppercase hex.
func pctByte(b []byte, c byte) []byte { return append(b, '%', upperHex[c>>4], upperHex[c&15]) }

func encodeURIComponent(v []byte) string {
	const keep = "-_.!~*'()"
	out := make([]byte, 0, len(v))
	for _, c := range v {
		if isAlnum(c) || strings.IndexByte(keep, c) >= 0 {
			out = append(out, c)
		} else {
			out = pctByte(out, c)
		}
	}
	return string(out)
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// pctDecode decodes %XX; plus turns '+' into a space. Bad escapes stay as they are.
func pctDecode(b []byte, plus bool) []byte {
	if bytes.IndexByte(b, '%') < 0 && (!plus || bytes.IndexByte(b, '+') < 0) {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == '%' && i+2 < len(b) {
			h, ok1 := unhex(b[i+1])
			l, ok2 := unhex(b[i+2])
			if ok1 && ok2 {
				out = append(out, h<<4|l)
				i += 2
				continue
			}
		}
		if plus && c == '+' {
			c = ' '
		}
		out = append(out, c)
	}
	return out
}

func percentDecode(s string, plus bool) string { return string(pctDecode([]byte(s), plus)) }

// stripNUL drops NUL bytes. It returns b itself when there are none.
func stripNUL(b []byte) []byte {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return b
	}
	out := append(make([]byte, 0, len(b)), b[:i]...)
	for _, c := range b[i+1:] {
		if c != 0 {
			out = append(out, c)
		}
	}
	return out
}

func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		out[i] = c
	}
	return out
}

// containsFold says whether b holds the lowercase ASCII word w in any case.
func containsFold[T ~string | ~[]byte](b T, w string) bool {
	for i := 0; i+len(w) <= len(b); i++ {
		if b[i]|0x20 != w[0] {
			continue
		}
		k := 1
		for k < len(w) && b[i+k]|0x20 == w[k] {
			k++
		}
		if k == len(w) {
			return true
		}
	}
	return false
}

// decodeURIComponentStrict decodes like ECMAScript decodeURIComponent and fails
// where it would throw.
func decodeURIComponentStrict(s string) (string, bool) {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if i+2 >= len(s) {
				return "", false
			}
			h, ok1 := unhex(s[i+1])
			l, ok2 := unhex(s[i+2])
			if !ok1 || !ok2 {
				return "", false
			}
			b = append(b, h<<4|l)
			i += 2
			continue
		}
		b = append(b, c)
	}
	if !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}
