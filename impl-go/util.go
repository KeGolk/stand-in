package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

func b64uDec(s string) ([]byte, error) {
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

// parseObj decodes a JSON object with numbers kept exact.
func parseObj(b []byte) (map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errors.New("trailing data")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	return m, nil
}

func parseAny(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errors.New("trailing data")
	}
	return v, nil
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

func encodeURIComponent(b []byte) string {
	const keep = "-_.!~*'()"
	var sb strings.Builder
	for _, c := range b {
		if isAlnum(c) || strings.IndexByte(keep, c) >= 0 {
			sb.WriteByte(c)
		} else {
			sb.WriteString("%")
			sb.WriteString(strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return sb.String()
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

// percentDecode decodes %XX; plus turns '+' into a space. Bad escapes stay as they are.
func percentDecode(s string, plus bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			h, ok1 := unhex(s[i+1])
			l, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(h<<4 | l)
				i += 2
				continue
			}
		}
		if plus && c == '+' {
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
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
