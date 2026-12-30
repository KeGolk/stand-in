package swappoint

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// The fuzz targets check this implementation against the reference, piece by piece: the reference answers through
// conformance/oracle.mjs, started once per test process. Without node they are skipped.
//
//   go test -run '^$' -fuzz FuzzDenied -fuzztime 30s

var oracle struct {
	once sync.Once
	mu   sync.Mutex
	in   *json.Encoder
	out  *bufio.Reader
	err  error
}

func ask(t *testing.T, q map[string]any, into any) {
	t.Helper()
	oracle.once.Do(func() {
		if _, err := exec.LookPath("node"); err != nil {
			oracle.err = err
			return
		}
		cmd := exec.Command("node", "../../conformance/oracle.mjs")
		cmd.Stderr = os.Stderr
		w, _ := cmd.StdinPipe()
		r, _ := cmd.StdoutPipe()
		if oracle.err = cmd.Start(); oracle.err == nil {
			oracle.in, oracle.out = json.NewEncoder(w), bufio.NewReaderSize(r, 1<<20)
		}
	})
	if oracle.err != nil {
		t.Skip("no node for the reference:", oracle.err)
	}
	oracle.mu.Lock()
	defer oracle.mu.Unlock()
	if err := oracle.in.Encode(q); err != nil {
		t.Fatal(err)
	}
	line, err := oracle.out.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var a struct {
		OK    json.RawMessage `json:"ok"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(line, &a); err != nil || a.Error != "" {
		t.Fatalf("the reference failed: %v %s", err, a.Error)
	}
	if err := json.Unmarshal(a.OK, into); err != nil {
		t.Fatal(err)
	}
}

var b64 = base64.StdEncoding.EncodeToString

func FuzzDenied(f *testing.F) {
	for _, s := range [][2]string{{"/v1/tokens", "/v1/tokens"}, {"/V1/%54okens;x/y", "/v1/tokens"}, {"/a/b/c?q=/v1/tokens", "/a/*/c"},
		{"/v1/%zz", "/v1/tokens"}, {"/v1/tokens.json", "/v1/tokens"}, {"/v1/.json", "/v1/*"}, {"/v1/%20/tokens%E3%80%80.x", "/v1/tokens"}, {"/a/%09%0B/b", "/a/*"}, {"/v1/%C0%80", "/v1/x"}, {"/v1/%E2%82%AC", "/v1/x"}, {"/v1/tokens-x", "/v1/tokens"}, {"//v1//tokens/", "/v1/tokens"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, path, deny string) {
		// Only a target of printable ASCII reaches the deny check: the exact-target rule (section 7.1) refuses the rest first.
		if !denyPattern(deny) || !printable(path) {
			return
		}
		var want bool
		ask(t, map[string]any{"op": "denied", "path": b64([]byte(path)), "deny": []string{deny}}, &want)
		if got := denied(path, []string{deny}); got != want {
			t.Fatalf("denied(%q, %q): reference %v, this %v", path, deny, want, got)
		}
	})
}

func FuzzHandles(f *testing.F) {
	h := mintHandle("GITHUB_TOKEN")
	for _, s := range []string{h, "x" + h, " " + h + " ", h + "a", "sti1_A__" + h[len(h)-30:], "sti1_" + h, h[:len(h)-1] + "!", "sti1_" + "A_" + h[len(h)-30:] + "_" + h[len(h)-30:]} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		var want [][3]any
		ask(t, map[string]any{"op": "handles", "text": b64(text)}, &want)
		got := [][3]any{}
		for _, m := range findHandles(text) {
			got = append(got, [3]any{float64(m.start), float64(m.end), handleCheckOK(string(text[m.start:m.end]))})
		}
		if len(want) == 0 {
			want = [][3]any{}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("handles in %q: reference %v, this %v", text, want, got)
		}
	})
}

func FuzzFieldCut(f *testing.F) {
	for _, s := range []string{`{"value":"s3cr3t","k":1}`, `{"Value" : "a\"b\\","x":{"secret":"q"}}`, `{"value":"x"}`, `["value","x"]`, `{"value":12}`, `{"value":"x`, `{"value":"x\`} {
		f.Add([]byte(s), uint8(3), uint8(5))
	}
	f.Fuzz(func(t *testing.T, body []byte, c1, c2 uint8) {
		fields := []string{"value", "secret"}
		chunks := []int{}
		for _, n := range []int{int(c1), int(c2)} {
			if n > 0 {
				chunks = append(chunks, n)
			}
		}
		var want struct {
			Out   string `json:"out"`
			Found bool   `json:"found"`
		}
		ask(t, map[string]any{"op": "cut", "body": b64(body), "fields": fields, "chunks": chunks}, &want)
		fc := newFieldCut(fields)
		var out []byte
		at := 0
		for _, n := range chunks {
			e := min(at+n, len(body))
			out = append(out, fc.push(body[at:e])...)
			at = e
		}
		out = append(append(out, fc.push(body[at:])...), fc.end()...)
		if b64(out) != want.Out || fc.found != want.Found {
			w, _ := base64.StdEncoding.DecodeString(want.Out)
			t.Fatalf("cut %q in chunks %v: reference %q %v, this %q %v", body, chunks, w, want.Found, out, fc.found)
		}
		// However the body arrives, the cut is the same.
		whole, _ := cutFields(body, fields)
		if !bytes.Equal(whole, out) {
			t.Fatalf("cut %q: whole %q, in chunks %v %q", body, whole, chunks, out)
		}
	})
}

// FuzzScrub reads the fuzz input as a list of pieces to build a body from: two
// values whole and in part, in every form, spread, next to the starts of
// credential shapes, of escapes and of runs of NUL. The body then goes through
// both scrubbers as a stream, cut at the same places, and as a header value.
func FuzzScrub(f *testing.F) {
	f.Add(uint64(1), []byte("\x00\x10\x20\x30\x40\x50\x60\x70\x80\x90"), uint8(7))
	f.Add(uint64(2), []byte{0x31, 0x00, 0x32, 0x01, 0x33, 0x02, 0x34, 0x03, 0x35, 0x04}, uint8(1))
	f.Add(uint64(3), []byte{0x41, 0x05, 0x42, 0x06, 0x43, 0x07, 0x44, 0x08, 0x45, 0x09, 0x46, 0x0a}, uint8(50))
	f.Add(uint64(4), []byte{0x51, 0x10, 0x52, 0x11, 0x53, 0x12, 0xf0, 0x13, 0xf1, 0x14, 0x00}, uint8(0))
	// Base64 and hex in lines, and values of several lines, in JSON in JSON (case 13), after the start of an escape too.
	f.Add(uint64(5), []byte{0xd0, 0x00, 0xd1, 0x25, 0xd2, 0x4a, 0xd3, 0x6f}, uint8(9))
	f.Add(uint64(12), []byte{0x40, 0x09, 0xd4, 0x90, 0xd5, 0xb5, 0x40, 0x1a, 0xd6, 0xda}, uint8(3))
	f.Add(uint64(13), []byte{0xd7, 0xff, 0x40, 0x16, 0xd8, 0x13, 0xf5, 0x02, 0xd9, 0x38}, uint8(16))
	f.Fuzz(func(t *testing.T, seed uint64, ops []byte, step uint8) {
		vals, body, joints, whole := scrubBody(seed, ops)
		var keys []*Key
		for i, v := range vals {
			keys = append(keys, &Key{Name: fmt.Sprintf("K%d", i), value: secret(v)})
		}
		sc := newScrubber(keys)
		// Two pieces next to each other can share characters: base64 without its last character, and a value that starts
		// with that one. Its mark takes them, and what is left of the other can go out (SPEC 4.4).
		for i := 0; whole && i < len(body); i++ {
			if f := sc.formAt(body, i); f != nil {
				j, _ := slices.BinarySearch(joints, i+1)
				whole = j == len(joints) || joints[j] >= i+len(f.b)
			}
		}
		chunks := []int{}
		if step > 0 && len(body) < 1<<14 {
			for at := 0; at < len(body); at += int(step) {
				chunks = append(chunks, int(step))
			}
		} else if step > 0 {
			for at := 0; at < len(body); at += int(step) << 10 {
				chunks = append(chunks, int(step)<<10)
			}
		}
		type answer struct {
			Out   *string `json:"out"`
			Found [2]bool `json:"found"`
		}
		check := func(how string, chunks []int, out []byte, ok bool, fd found) {
			var want answer
			q := map[string]any{"op": "scrub", "values": vals, "body": b64(body)}
			if chunks != nil {
				q["chunks"] = chunks
			}
			ask(t, q, &want)
			ref := []byte(nil)
			if want.Out != nil {
				ref, _ = base64.StdEncoding.DecodeString(*want.Out)
			}
			if (want.Out != nil) != ok || !bytes.Equal(ref, out) {
				t.Fatalf("%s, values %q, body %q: reference passes it: %v, this: %v\nreference %q\nthis      %q", how, vals, short(body), want.Out != nil, ok, short(ref), short(out))
			}
			if ok && want.Found != [2]bool{fd.value, fd.credential} {
				t.Fatalf("%s, values %q, body %q: found %v, this %v", how, vals, short(body), want.Found, fd)
			}
			// Nothing in the body is a part of a value, so no part of one may come out.
			for _, v := range vals {
				for i := 0; ok && whole && i+8 <= len(v); i++ {
					if bytes.Contains(out, []byte(v[i:i+8])) || bytes.Contains(decodedView(out), []byte(v[i:i+8])) {
						t.Fatalf("%s, values %q, body %q: part of a value came out: %q", how, vals, short(body), short(out))
					}
				}
			}
		}
		st, at, cut := sc.newStream(), 0, false
		var out []byte
		for _, n := range append(chunks, len(body)) {
			e := min(at+n, len(body))
			o, c := st.feed(body[at:e], false)
			if out, at, cut = append(out, o...), e, c; cut {
				break
			}
		}
		if !cut {
			var o []byte
			o, cut = st.feed(nil, true)
			out = append(out, o...)
		}
		if cut {
			out = nil
		}
		check(fmt.Sprintf("stream in steps of %d", step), chunks, out, !cut, st.found)
		if len(body) < 1<<14 {
			var fd found
			line, ok := sc.scrubHeaderFound(string(body), &fd)
			check("header", nil, []byte(line), ok, fd)
		}
	})
}

func short(b []byte) string {
	s := string(b)
	for _, c := range []string{"\x00", "%00", "&#0;", "\\n", "%0A", "\\\\\\u000d", "\n"} {
		for n := 1 << 21; n > 8; n >>= 1 {
			s = strings.ReplaceAll(s, strings.Repeat(c, n), fmt.Sprintf("<%d %q>", n, c))
		}
	}
	return s[:min(len(s), 3000)]
}

// scrubBody makes two values and a body from ops, two bytes a piece. joints are
// the places where one piece ends and the next begins, and whole says that no
// piece is a part of a value.
func scrubBody(seed uint64, ops []byte) (vals []string, body []byte, joints []int, whole bool) {
	rnd := rand.New(rand.NewPCG(seed, 1))
	pick := func(set string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = set[rnd.IntN(len(set))]
		}
		return string(b)
	}
	const word = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	sets := []string{word, word + "-_", word + "+/=", word + "!\"&%\\'<>/ ", "0123456789abcdef"}
	for range 2 {
		n, zeros := 16+rnd.IntN(40), 0
		switch rnd.IntN(8) {
		case 0, 1:
			n = 8 + rnd.IntN(10)
		case 2:
			zeros = 1 + rnd.IntN(12)
		}
		vals = append(vals, strings.Repeat("0", zeros)+pick(sets[rnd.IntN(len(sets))], n))
	}
	if rnd.IntN(4) == 0 { // the second goes on from the end of the first
		vals[1] = vals[0][len(vals[0])-min(rnd.IntN(12)+1, len(vals[0])):] + vals[1]
	}
	if seed&3 == 3 { // letters past ASCII, in the first or in both
		for i := range 1 + rnd.IntN(2) {
			at := rnd.IntN(len(vals[i]) + 1)
			vals[i] = vals[i][:at] + []string{"\u00e9", "\u010d", "\u0416", "\u65e5", "\U0001f600"}[rnd.IntN(5)] + vals[i][at:]
		}
	}
	if seed&12 == 12 { // line ends or a tab, in the first or in both
		for i := range 1 + rnd.IntN(2) {
			for range 1 + rnd.IntN(3) {
				at := rnd.IntN(len(vals[i]) + 1)
				vals[i] = strings.ToValidUTF8(vals[i][:at], "") + []string{"\n", "\n", "\r\n", "\r", "\t"}[rnd.IntN(5)] + strings.ToValidUTF8(vals[i][at:], "")
			}
		}
	}
	leads := []string{"AIza", "ghp_", "github_pat_", "sk-ant-", "xoxb-", "eyJ", "AKIA", "glpat-", "sti1_", "hvs."}
	starts := []string{"%", "%4", "%2", "%25", "&", "&#", "&#x", "&#x4", "&#0", "\\", "\\u", "\\u00", "\\u004", "\\x", "\\x4", "\r\n", "\n", "=", "&amp;", "&a",
		"\\\\", "\\n", "\\\\\\r", "\t", "\\\\\\\\", "%5C", "%255", "\\\\\\\\u0", "\\\\x0", "%5C%5C%5C%5C"}
	whole = true
	long := 0
	for i := 0; i+1 < len(ops) && i < 80; i += 2 {
		op, arg := ops[i], int(ops[i+1])
		v := vals[arg&1]
		if s := spellings([]byte(v)); op>>4 != 9 { // as it is, or as a server reads it that takes its bytes for Latin-1
			v = string(s[(arg>>5)%len(s)])
		}
		joints = append(joints, len(body))
		switch op >> 4 {
		case 0, 1: // a form
			fs := formsOf([]byte(v))
			// `&#X` is a form here and only the decoded view reads it there.
			body = append(body, strings.ReplaceAll(fs[(arg>>1+int(op)<<4)%len(fs)], "&#X", "&#x")...)
		case 2:
			body = append(body, v...)
		case 3: // a start of a shape, and enough to fill it, or a little less
			body = append(append(body, leads[int(op&15)%len(leads)]...), pick(word, arg%64)...)
		case 4:
			body = append(body, starts[arg%len(starts)]...)
		case 5:
			body = append(body, make([]byte, arg%40)...)
		case 6:
			body = append(body, pick(word+"  \n\"", arg%64)...)
		case 7: // spread
			sep := []string{"\x00", "\x00\x00\x00", strings.Repeat("\x00", 20), "%00", "&#0;", "\r\n"}[int(op&15)%6]
			body = append(body, strings.Join(strings.Split(v, ""), sep)...)
			whole = whole && sep != "\r\n"
		case 8: // letters past ASCII by name, or every other character escaped, one of six ways
			if op&15 == 15 {
				body = append(body, named(v)...)
				break
			}
			for j, s := range strings.Split(v, "") {
				way := []string{"%%%02x", "&#%d;", "&#x%x;", "\\u%04x", "\\x%02x", "&#%08d;"}[int(op&15)%6]
				c, _ := utf8.DecodeRuneInString(s)
				if !utf8.ValidString(s) { // one byte a character: the escape names the letter
					c = rune(s[0])
				}
				switch {
				case j%2 == arg>>1&1:
					body = append(body, s...)
				case way[0] == '%':
					body = append(body, each(s, way)...)
				case way[1] == 'u' || way[1] == 'x' && c > 0xff:
					for _, u := range utf16.Encode([]rune{c}) {
						body = fmt.Appendf(body, "\\u%04x", u)
					}
				default:
					body = fmt.Appendf(body, way, c)
				}
			}
		case 9: // a part
			whole = false
			n := 1 + (arg>>1)%len(v)
			if op&1 == 0 {
				body = append(body, v[:n]...)
			} else {
				body = append(body, v[len(v)-n:]...)
			}
		case 10:
			body = append(body, " \"',;:.{}[]()<>\t\r\n"[arg%18])
		case 11:
			body = append(body, starts[arg%len(starts)]...)
			body = append(body, v...)
		case 12:
			body = append(append(body, leads[int(op&15)%len(leads)]...), pick(word, arg>>1&63)...)
			body = append(body, v...)
		case 13: // in lines, its line ends written in one of many ways
			whole = false
			in := v
			switch op & 3 {
			case 1:
				in = hex.EncodeToString([]byte(v))
			case 2, 3:
				in = b64Aligned([]*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding}[op&1], []byte(v), arg>>1%3)
			}
			nl := []string{"\n", "\r\n", "\n", "\t"}[op>>2&3]
			for w := 5 + arg>>2&31; op&3 > 0 && w < len(in); w += 6 + arg>>2&31 {
				in = in[:w] + nl + in[w:]
			}
			for n := range arg >> 5 & 3 * 2 >> (op >> 1 & 1) {
				if in = jsEscBody(in); n == 0 && arg&2 > 0 {
					in = strings.ReplaceAll(in, `\n`, `\u000A`)
				}
			}
			switch arg >> 3 & 7 {
			case 0:
				in = strings.ReplaceAll(in, `\`, "%5C")
			case 1:
				in = strings.ReplaceAll(in, `\`, "%255C")
			case 2:
				in = strings.ReplaceAll(in, `\`, "&#92;")
			case 3:
				in = strings.ReplaceAll(in, `\`, `\u005c`)
			}
			body = append(body, in...)
		case 15: // a long run of nothing, or of line ends, well under or well over 1 MiB
			if long++; long <= 2 {
				c := []string{"\x00", "%00", "&#0;", "\x00", "\\n", "%0A", "\\\\\\u000d", "\n"}[op&7]
				body = append(body, strings.Repeat(c, []int{300 << 10, 1536 << 10}[arg>>1&1]/len(c))...)
			}
		default:
			body = append(body, ' ')
		}
	}
	return vals, body, joints, whole
}

func FuzzCanonicalTarget(f *testing.F) {
	for _, s := range []string{"/bucket/key", "/b/a%20b", "/b/a%2fb", "/b/a b", "/b/k?x=1&y=", "/b/k?", "/b/k?=1", "/b/%E2%82%AC", "/b/%e2%82%ac", "/b/%C0%80", "/b/~-._"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, target string) {
		var want bool
		ask(t, map[string]any{"op": "canonical", "target": b64([]byte(target))}, &want)
		if got := canonicalTarget(target); got != want {
			t.Fatalf("canonicalTarget(%q): reference %v, this %v", target, want, got)
		}
	})
}

func FuzzBasicCredential(f *testing.F) {
	for _, s := range []string{"Basic eDp5", "basic  eC1hY2Nlc3MtdG9rZW46eQ==", "BASIC\teDp5\t", "Basic eDp5=", "Basic eDp", "Basic eDq5", "Bearer eDp5", "Basic", " Basic eDp5 ", "Basic eD p5", "Basic 4oCK"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		var want *string
		ask(t, map[string]any{"op": "basic", "value": b64([]byte(v))}, &want)
		got := basicCredential(v)
		if want == nil && got != "" || want != nil && *want != b64([]byte(got)) {
			t.Fatalf("basicCredential(%q): reference %v, this %q", v, want, got)
		}
	})
}

func FuzzGunzip(f *testing.F) {
	var one, two bytes.Buffer
	for _, b := range []*bytes.Buffer{&one, &two} {
		w := gzip.NewWriter(b)
		w.Write([]byte("0032want 0123456789012345678901234567890123456789\n0000"))
		w.Close()
	}
	both := append(append([]byte{}, one.Bytes()...), two.Bytes()...)
	zeros := append(append(append([]byte{}, one.Bytes()...), 0, 0, 0), two.Bytes()...)
	named := append([]byte{0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3, 'a', 0}, one.Bytes()[10:]...)
	for _, b := range [][]byte{one.Bytes(), both, zeros, named, one.Bytes()[:one.Len()-1], append(one.Bytes(), 0)} {
		f.Add(b, "gzip", uint16(64))
	}
	f.Add(one.Bytes(), " GZIP ", uint16(8))
	f.Add(one.Bytes(), "gzip, gzip", uint16(64))
	f.Fuzz(func(t *testing.T, body []byte, coding string, max uint16) {
		var want *string
		ask(t, map[string]any{"op": "gunzip", "codings": []string{b64([]byte(coding))}, "body": b64(body), "max": int(max)}, &want)
		got := gunzipped(&Request{Headers: []Header{{"Content-Encoding", coding}}, Body: body}, int64(max))
		if want == nil && got != nil || want != nil && (got == nil || *want != b64(got)) {
			t.Fatalf("gunzipped(%q, %x, %d): reference %v, this %x", coding, body, max, want, got)
		}
	})
}

// overrideWords are the pieces an override is spelled with, and the pieces that
// could make two readers disagree. FuzzMethodOverride builds bodies from them.
var overrideWords = []string{"_method", "method", "_", "name", "*", "0", "1", "=", `"`, "'", "utf-8''", "%5F", "%255F", "%25", "%", `\`, `\u005f`,
	" ", "\t", "\v", "\u0085", "\u00a0", "\ufeff", "\x00", "%00", "[", "]", "{", "}", ":", ",", "&", ";", "?", ".", "+", "\xc2", "%C2", "%85", "%FF", "x-http-method",
	"-override", "$http", "Headers", "_Http", "a", "\r\n", `{"`, `":1}`, `"_method"`, "name=", "name*=", "1e999", "null", "true"}

// FuzzMethodOverride: both implementations read an override in the same
// queries and bodies, whatever type the body is sent as.
func FuzzMethodOverride(f *testing.F) {
	word := func(ws ...string) (b []byte) {
		for _, w := range ws {
			for i, x := range overrideWords {
				if x == w {
					b = append(b, byte(i))
				}
			}
		}
		return b
	}
	types := []any{nil, "", "application/json", "Application/JSON", "text/plain", "multipart/form-data; boundary=b"}
	for i := range types {
		f.Add(word("_method", "="), []byte(nil), byte(i))
		f.Add(word("a", "?", "&", "_method", "="), []byte(nil), byte(i))
		f.Add(word("_method", "%00", "a", "="), []byte(nil), byte(i))
		f.Add(word("name", "*", "0", " "), []byte("x"), byte(i))
		f.Add(word("name*=", "utf-8''", "%5F", "method"), []byte(nil), byte(i))
		f.Add(word("name=", `"`, "_", `\`, "method", `"`), []byte(nil), byte(i))
		f.Add(word(`{"`, `\u005f`, "method", `":1}`), []byte(" x"), byte(i))
		f.Add(word("\xc2", "%85", "_method"), []byte("=1"), byte(i))
		f.Add(word("\ufeff", `{"`, "a", `":1}`), []byte("%"), byte(i))
		// One seed for each rule of the step: the plain test run compares them all.
		for _, b := range []string{"%255Fmethod=1", "%2525252525Fmethod=1", "a;_method=1", "?_method=1", "a?b&_method=1", "%00_method", "_me%00thod=1",
			"_HttpMethod=PATCH", "$httpMethod=PUT", "$httpHeaders=a", "%24httpheaders", "x-http-method=1", "X-HTTP-Method-Override=1", "x-method-override", "x-tunneled-method", "x-http-method-overr\u0130de", "_method \t=1", "_method\t =1", "_method\t=1", "a[_method]=1",
			`["\\\\","[[","\\"[",{"a":"%"}]`,
			"httpMethod=1", "method=1", "xmethod=1", "_method[a]=1", "[method=1", "[]_method=1", ".method=1", "+.method=1", "_method\u0085=1", "\v_method=1",
			`name="_meth\od"`, `name="\_method"`, `name="_method\"`, "name*0=x", "name*3 times", "name*1*=x", "name**=_method", "name*=%", "name*=a'b'%FF", "name*=a'b'c'_method",
			`{"_method":1}`, `{"_meth\u006fd":1} x`, `{"_method\u0000x":1}`, `{"x-http-method":1}`, `{"a":"%"`, `{"a":1e999,"b":"%"}`, "x \"_method\"\u00a0:", "\ufeff{\"a\":\"%\"}",
			strings.Repeat("[", 64) + strings.Repeat("]", 64), strings.Repeat("[", 65), "\xc2%85_method=1", "_m\x00ethod=1", "_\x00m\x00e\x00t\x00h\x00o\x00d\x00=\x00"} {
			f.Add([]byte(nil), []byte(b), byte(i))
		}
	}
	f.Fuzz(func(t *testing.T, words, raw []byte, kind byte) {
		if len(words) > 200 {
			return
		}
		var body []byte
		for _, w := range words {
			body = append(body, overrideWords[int(w)%len(overrideWords)]...)
		}
		body = append(body, raw...)
		ct := types[int(kind)%len(types)]
		req := &Request{Body: body}
		if s, ok := ct.(string); ok {
			req.Headers = []Header{{"Content-Type", s}}
		}
		var want bool
		ask(t, map[string]any{"op": "override", "type": ct, "query": "", "body": b64(body)}, &want)
		if got := methodOverride(req, ""); got != want {
			t.Fatalf("a body %q sent as %v: reference %v, this %v", body, ct, want, got)
		}
		if printable(string(body)) {
			ask(t, map[string]any{"op": "override", "type": nil, "query": b64(body), "body": ""}, &want)
			if got := methodOverride(&Request{}, string(body)); got != want {
				t.Fatalf("a query %q: reference %v, this %v", body, want, got)
			}
		}
	})
}
