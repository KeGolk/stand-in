package swappoint

import "bytes"

// Withheld fields (section 7.5, withhold_fields): the string value of any JSON
// member a key names is replaced by [credential] in that key's responses. The
// text is not parsed: every '"' may open a member, so a body that is not quite
// JSON is cut too. A name is 1 to 400 characters or escapes, then its closing
// quote, up to 256 of space, tab, CR or LF, a colon, up to 256 more, and the
// quote that opens the value. The name matches with its JSON escapes undone
// and A to Z in either case. A value that never closes is cut to the end.

func fieldChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func jsonWS(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func hexVal(b []byte) (int, bool) {
	n := 0
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			n = n*16 + int(c-'0')
		case c >= 'a' && c <= 'f':
			n = n*16 + int(c-'a'+10)
		case c >= 'A' && c <= 'F':
			n = n*16 + int(c-'A'+10)
		default:
			return 0, false
		}
	}
	return n, true
}

const (
	openNo   = -1
	openMore = -2
)

// opening reads the member a quote at i may open. It returns where the value
// starts and the name (ok false when it cannot be a field name), or openNo,
// or openMore when the text ends before that is known.
func opening(s []byte, i int) (at int, name string, ok bool) {
	j, units := i+1, 0
	nm := make([]byte, 0, 16)
	good := true
	for ; ; units++ {
		if j >= len(s) {
			return openMore, "", false
		}
		c := s[j]
		if c == '"' {
			break
		}
		if units == 400 {
			return openNo, "", false
		}
		if c == '\\' {
			if j+1 >= len(s) {
				return openMore, "", false
			}
			if s[j+1] == 'u' {
				if j+6 > len(s) {
					return openMore, "", false
				}
				v, hok := hexVal(s[j+2 : j+6])
				if hok && v < 128 && fieldChar(byte(v)) && good {
					nm = append(nm, byte(v))
				} else {
					good = false
				}
				if hok {
					j += 6
				} else {
					j += 2
				}
			} else {
				good = false
				j += 2
			}
		} else {
			if good && fieldChar(c) {
				nm = append(nm, c)
			} else {
				good = false
			}
			j++
		}
	}
	if units == 0 {
		return openNo, "", false
	}
	j++
	for _, want := range []byte{':', '"'} {
		ws := 0
		for j < len(s) && jsonWS(s[j]) && ws < 256 {
			j++
			ws++
		}
		if j >= len(s) {
			return openMore, "", false
		}
		if s[j] != want {
			return openNo, "", false
		}
		j++
	}
	if !good || len(nm) > 64 {
		return j, "", false
	}
	return j, asciiLower(string(nm)), true
}

// closingQuote is the index of the quote that ends the JSON string body
// starting at i: -1 if the text ends first, -2 if it ends inside an escape.
func closingQuote(s []byte, i int) int {
	for ; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			if i == len(s) {
				return -2
			}
		} else if s[i] == '"' {
			return i
		}
	}
	return -1
}

var credentialMarkBytes = []byte("[credential]")

type fieldCut struct {
	first   [256]bool // the bytes a field name can start with, either case
	fields  map[string]bool
	pending []byte
	inValue bool
	found   bool
}

func newFieldCut(fields []string) *fieldCut {
	if len(fields) == 0 {
		return nil
	}
	f := &fieldCut{fields: map[string]bool{}}
	for _, n := range fields {
		l := asciiLower(n)
		f.fields[l] = true
		f.first[l[0]] = true
		if l[0] >= 'a' && l[0] <= 'z' {
			f.first[l[0]-32] = true
		}
	}
	return f
}

func (f *fieldCut) run(final bool) []byte {
	p := f.pending
	var out []byte
	at := 0
	if f.inValue {
		c := closingQuote(p, 0)
		if c < 0 {
			f.pending = nil
			if c == -2 && !final {
				f.pending = []byte{'\\'}
			}
			f.inValue = !final
			return nil
		}
		f.inValue = false
		at = c
	}
	for i := indexFrom(p, at); i >= 0; i = indexFrom(p, i+1) {
		// A quote followed by a byte no field name starts with, and not by an
		// escape, opens no field.
		if i+1 < len(p) && p[i+1] != '\\' && !f.first[p[i+1]] {
			continue
		}
		vat, name, ok := opening(p, i)
		if vat == openMore {
			if final {
				continue
			}
			out = append(out, p[at:i]...)
			f.pending = append([]byte(nil), p[i:]...)
			return out
		}
		if vat == openNo || !ok || !f.fields[name] {
			continue
		}
		f.found = true
		out = append(out, p[at:vat]...)
		out = append(out, credentialMarkBytes...)
		c := closingQuote(p, vat)
		if c < 0 {
			f.inValue = !final
			f.pending = nil
			if c == -2 && !final {
				f.pending = []byte{'\\'}
			}
			return out
		}
		at = c
		i = c - 1
	}
	out = append(out, p[at:]...)
	f.pending = nil
	return out
}

func indexFrom(p []byte, from int) int {
	if from >= len(p) {
		return -1
	}
	if k := bytes.IndexByte(p[from:], '"'); k >= 0 {
		return from + k
	}
	return -1
}

func (f *fieldCut) push(chunk []byte) []byte {
	if len(chunk) == 0 {
		return nil
	}
	f.pending = append(f.pending, chunk...)
	return f.run(false)
}

func (f *fieldCut) end() []byte { return f.run(true) }

// cutFields cuts the fields from a whole body.
func cutFields(b []byte, fields []string) ([]byte, bool) {
	f := newFieldCut(fields)
	if f == nil {
		return b, false
	}
	out := append(f.push(b), f.end()...)
	return out, f.found
}
