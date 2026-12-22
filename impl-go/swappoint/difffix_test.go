package swappoint

// Tests for what differential fuzzing against the reference found (S8,
// conformance/diff.mjs). No test prints a value.

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rawStatus sends exactly text and returns the status and STI-Refusal. `Host: g`
// in it stands for the swap point's own address, the only one it answers to.
func rawStatus(t *testing.T, e *env, text string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(e.url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte(strings.Replace(text, "\r\nHost: g\r\n", "\r\nHost: "+c.RemoteAddr().String()+"\r\n", 1)))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, ""
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("STI-Refusal")
}

// TRACE echoes the request, value and all; CONNECT is a tunnel; a body on GET
// or HEAD is how requests get smuggled. All get 400 bad-request, never sent.
func TestNotForwardable(t *testing.T) {
	var hits atomic.Int64
	up := upstreamServer(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	e := newEnv(t, up, gkeys(), nil)
	h := e.handle("G_KEY")
	for _, c := range []struct{ method, body string }{{"TRACE", ""}, {"CONNECT", ""}, {"GET", `{"a":1}`}, {"HEAD", "x"}} {
		text := c.method + " /g.example.com/x HTTP/1.1\r\nHost: g\r\nAuthorization: Bearer " + h + "\r\nConnection: close\r\n"
		if c.body != "" {
			text += "Content-Length: " + strconv.Itoa(len(c.body)) + "\r\n"
		}
		st, code := rawStatus(t, e, text+"\r\n"+c.body)
		if st != 400 || code != "bad-request" {
			t.Errorf("%s with body %q: %d %q", c.method, c.body, st, code)
		}
	}
	if st, _ := rawStatus(t, e, "GET /g.example.com/x HTTP/1.1\r\nHost: g\r\nAuthorization: Bearer "+h+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); st != 200 {
		t.Errorf("a GET with Content-Length: 0 got %d", st)
	}
	if hits.Load() != 1 {
		t.Errorf("the upstream saw %d requests, want 1", hits.Load())
	}
}

// RFC 9112 3.2: an HTTP/1.1 request without Host gets 400. An older one names
// no address, so it is not for this swap point (SPEC 7.1).
func TestHostHeaderRequired(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), nil)
	if st, _ := rawStatus(t, e, "GET /g.example.com/x HTTP/1.1\r\nConnection: close\r\n\r\n"); st != 400 {
		t.Errorf("HTTP/1.1 without Host got %d", st)
	}
	if st, _ := rawStatus(t, e, "GET /g.example.com/x HTTP/1.0\r\n\r\n"); st != 403 {
		t.Errorf("HTTP/1.0 without Host got %d", st)
	}
}

// An empty query ("/x?") is not exact: most HTTP clients send it as "/x", so
// what goes out would not be what was checked (SPEC 7.1).
func TestEmptyQueryNotExact(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), nil)
	h := e.handle("G_KEY")
	if st, code := rawStatus(t, e, "GET /g.example.com/x? HTTP/1.1\r\nHost: g\r\nAuthorization: Bearer "+h+"\r\nConnection: close\r\n\r\n"); st != 403 || code != "path-not-plain" {
		t.Errorf("an empty query got %d %q", st, code)
	}
}

// longestRun is the longest run of v readable in the decoded view of text.
func longestRun(text, v []byte) int {
	dv := decodedView(text)
	best := 0
	for n := 1; n <= len(v); n++ {
		hit := false
		for j := 0; j+n <= len(v) && !hit; j++ {
			hit = bytes.Contains(dv, v[j:j+n])
		}
		if !hit {
			break
		}
		best = n
	}
	return best
}

// A value in an encoding only the decoded view reads (zero-padded entities,
// every other character escaped) is longer than any form. A tail held back in
// raw bytes alone lets all but its end out before the cut (SPEC 7.5).
func TestStreamHoldsDecodedTail(t *testing.T) {
	// A random value, and one that let 8 characters out double-escaped (the
	// tail counted what was left of `&amp;` as text: 16.15).
	for _, v := range [][]byte{[]byte("pv_" + randBase62(32)), []byte("pv_6YC5ulacCekEqoxstaJonvd3yDJteaSE")} {
		holdsDecodedTail(t, v)
	}
}

func holdsDecodedTail(t *testing.T, v []byte) {
	sc := newScrubber([]*Key{{Name: "K", value: secret(v)}})
	encodings := map[string]func(c byte, i int) string{
		"padded 8":  func(c byte, i int) string { return fmt.Sprintf("&#%08d;", c) },
		"padded 31": func(c byte, i int) string { return fmt.Sprintf("&#x%029d%x;", 0, c) },
		"half entities": func(c byte, i int) string {
			if i%2 == 1 {
				return fmt.Sprintf("&#%d;", c)
			}
			return string(c)
		},
		"half percent": func(c byte, i int) string {
			if i%2 == 1 {
				return fmt.Sprintf("%%%x", c)
			}
			return string(c)
		},
		"double-escaped": func(c byte, i int) string { return fmt.Sprintf("&amp;#%d;", c) },
		"double percent": func(c byte, i int) string { return fmt.Sprintf("%%25%x", c) },
	}
	for what, enc := range encodings {
		var b strings.Builder
		b.WriteString("<p>")
		for i, c := range v {
			b.WriteString(enc(c, i))
		}
		b.WriteString("</p>" + strings.Repeat(" ", 600))
		text := []byte(b.String())
		for _, piece := range []int{1, 16, 64, 1 << 20} {
			st := sc.newStream()
			var out []byte
			for i := 0; i < len(text); i += piece {
				chunk, cut := st.feed(text[i:min(i+piece, len(text))], i+piece >= len(text))
				if cut {
					break
				}
				out = append(out, chunk...)
			}
			if n := longestRun(out, v); n >= 8 {
				t.Errorf("%s in pieces of %d: %d characters of the value went out", what, piece, n)
			}
		}
	}
}

// A value whose characters are spread over runs of NUL (raw or escaped) reads
// whole in the decoded view, which drops NULs. Held back by bytes, or with NULs
// counted, it went out all but its last character before the cut. Past 1 MiB
// between characters the tail is let go, and 8 characters in a row cut.
func TestStreamHoldsNULSpread(t *testing.T) {
	v := []byte("pv_" + randBase62(32))
	sc := newScrubber([]*Key{{Name: "K", value: secret(v)}})
	for _, c := range []struct {
		sep    string
		gap    int
		pieces []int
	}{{"\x00", 64, []int{1, 7, 64}}, {"\x00", 4096, []int{1, 64, 1 << 16}}, {"\x00", 200000, []int{1 << 16}},
		{"\x00", 1500000, []int{1 << 16}}, {"%00", 30, []int{1, 7}}, {"%2500", 64, []int{1, 7}}, {"&#0;", 16, []int{1, 7}}} {
		var b strings.Builder
		b.WriteString("<p>")
		for i, ch := range v {
			if i > 0 {
				b.WriteString(strings.Repeat(c.sep, c.gap))
			}
			b.WriteByte(ch)
		}
		b.WriteString("</p>" + strings.Repeat(" ", 600))
		text := []byte(b.String())
		for _, piece := range c.pieces {
			st := sc.newStream()
			var out []byte
			cut := false
			for i := 0; i < len(text) && !cut; i += piece {
				var chunk []byte
				chunk, cut = st.feed(text[i:min(i+piece, len(text))], i+piece >= len(text))
				out = append(out, chunk...)
			}
			if !cut {
				t.Errorf("%q x %d in pieces of %d: not cut", c.sep, c.gap, piece)
			}
			if n := longestRun(out, v); n >= 8 {
				t.Errorf("%q x %d in pieces of %d: %d characters of the value went out", c.sep, c.gap, piece, n)
			}
		}
	}
}

// Text that decodes to nothing is not read again at every piece: each look
// gives what it releases, so the pieces that give any count the looks, and one
// per piece reads the whole window each time. Plain text still flows behind a
// long value, and a value that follows such text is caught.
func TestStreamLooksAtEmptyTextSeldom(t *testing.T) {
	v := []byte("pv_" + randBase62(32))
	sc := newScrubber([]*Key{{Name: "K", value: secret(v)}})
	looks := func(st *stream, text []byte) (n int) {
		for i := 0; i < len(text); i += 64 {
			if out, _ := st.feed(text[i:min(i+64, len(text))], false); len(out) > 0 {
				n++
			}
		}
		return
	}
	encodings := []func(byte, int) string{
		func(c byte, _ int) string { return string(c) },
		func(c byte, i int) string {
			if i%2 == 1 {
				return fmt.Sprintf("&#%d;", c)
			}
			return string(c)
		},
		func(c byte, i int) string {
			if i%2 == 1 {
				return fmt.Sprintf("%%%02x", c)
			}
			return string(c)
		},
	}
	for _, nothing := range []string{"%00", "%2500", "&#0;", `\u0000`, `\x00`} {
		if n := looks(sc.newStream(), []byte(strings.Repeat(nothing, 65536/len(nothing)))); n >= 100 {
			t.Errorf("64 KB of %s in 64-byte pieces was looked at %d times", nothing, n)
		}
		for _, size := range []int{3000, 4090, 4200, 9000, 40000, 140000} {
			for _, enc := range encodings {
				var b strings.Builder
				b.WriteString(strings.Repeat(nothing, size/len(nothing)))
				for i, c := range v {
					b.WriteString(enc(c, i))
				}
				b.WriteString(strings.Repeat(nothing, 300))
				text, st := []byte(b.String()), sc.newStream()
				var out []byte
				for i := 0; i < len(text); i += 64 {
					chunk, cut := st.feed(text[i:min(i+64, len(text))], i+64 >= len(text))
					if cut {
						break
					}
					out = append(out, chunk...)
				}
				if n := max(longestRun(out, v), longestRun(decodedView(out), v)); n >= 8 {
					t.Errorf("after %d bytes of %s: %d characters of the value went out", size, nothing, n)
				}
			}
		}
	}
	st := newScrubber([]*Key{{Name: "K", value: secret(randBase62(3200))}}).newStream()
	st.feed([]byte(strings.Repeat("a plain line of text\n", 12000)), false)
	for range 1000 {
		st.feed([]byte("a plain line of text, 64 bytes of it, over and over in a stream\n"), false)
		if n, most := len(st.pending), st.sc.maxLen*9/8+64; n > most {
			t.Fatalf("%d bytes of plain text waited, at most %d have to", n, most)
		}
	}
}

// Methods are case-sensitive (RFC 9110 9.1): "get" is not GET. A method that
// is not all uppercase letters gets 400 before any decision, and is never
// sent upstream with a value.
func TestLowercaseMethodRefused(t *testing.T) {
	var hits atomic.Int64
	up := upstreamServer(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	e := newEnv(t, up, gkeys(), nil)
	h := e.handle("G_KEY")
	for _, m := range []string{"get", "Post", "dElete"} {
		if st, _ := rawStatus(t, e, m+" /g.example.com/x HTTP/1.1\r\nHost: g\r\nAuthorization: Bearer "+h+"\r\nConnection: close\r\n\r\n"); st != 400 {
			t.Errorf("%s got %d", m, st)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the upstream saw %d requests", hits.Load())
	}
}

// heNamed writes v the way he.encode does with encodeEverything and
// useNamedReferences: punctuation that has an HTML named reference by that
// name, every other character as an uppercase hex entity.
func heNamed(v []byte) []byte {
	names := map[byte]string{'_': "lowbar", '.': "period", ',': "comma", '@': "commat", '!': "excl", '?': "quest", '$': "dollar",
		'(': "lpar", ')': "rpar", '[': "lsqb", ']': "rsqb", '{': "lcub", '}': "rcub", '*': "ast", ';': "semi", '^': "Hat",
		'`': "grave", '|': "vert", '%': "percnt", '/': "sol", ':': "colon", '=': "equals", '+': "plus", '#': "num"}
	var b strings.Builder
	for _, c := range v {
		if n, ok := names[c]; ok {
			b.WriteString("&" + n + ";")
		} else {
			fmt.Fprintf(&b, "&#x%X;", c)
		}
	}
	return []byte(b.String())
}

// A value whose punctuation is written as HTML named references (&lowbar;,
// &period;, &commat;) and the rest as entities read whole in a browser, but
// the decoded view knew only ten names, so the body went out with all of the
// value but one character readable (SPEC 7.5, 16.15).
func TestNamedEntitiesASCII(t *testing.T) {
	for _, v := range [][]byte{[]byte("pv_" + randBase62(32)), []byte("ya29." + randBase62(32)), []byte("user@example" + randBase62(18))} {
		sc := newScrubber([]*Key{{Name: "K", value: secret(v)}})
		text := append(append([]byte("<p>"), heNamed(v)...), "</p>"...)
		if !sc.leaks(text) {
			t.Errorf("%s...: the decoded view does not read the value", v[:3])
		}
		for _, piece := range []int{1, 16, 1 << 20} {
			st := sc.newStream()
			var out []byte
			for i := 0; i < len(text); i += piece {
				chunk, cut := st.feed(text[i:min(i+piece, len(text))], i+piece >= len(text))
				if cut {
					break
				}
				out = append(out, chunk...)
			}
			if n := longestRun(out, v); n >= 8 {
				t.Errorf("%s... in pieces of %d: %d characters of the value went out", v[:3], piece, n)
			}
		}
	}
}

// A format suffix on the last segment (Rails routes /v1/tokens.json to
// /v1/tokens; Spring MVC before 5.3 matched /v1/tokens.* by default) is read
// as the segment before it, so a deny path covers it (SPEC 5.3, 16.15).
func TestDenyFormatSuffix(t *testing.T) {
	deny := []string{"/v1/tokens", "/accounts/*/keys"}
	for _, p := range []string{"/v1/tokens.json", "/V1/Tokens.JSON;a=b", "/v1/tokens.", "/accounts/abc/keys.xml", "/v1/tokens.json?x=1"} {
		if !denied(p, deny) {
			t.Errorf("%s is not denied", p)
		}
	}
	for _, p := range []string{"/v1/models.json", "/v1/tokensjson", "/v1/.json", "/accounts/abc.keys", "/v1/tokens-list"} {
		if denied(p, deny) {
			t.Errorf("%s is denied", p)
		}
	}
}

// White space around a segment is trimmed, and a segment of white space only
// is dropped, the way Spring MVC read paths until the CVE-2016-5007 fix, so
// /v1/tokens%20 and /v1/%20/tokens are under the deny path /v1/tokens (SPEC
// 5.3, 16.15).
func TestDenyTrimmedSegment(t *testing.T) {
	deny := []string{"/v1/tokens"}
	for _, p := range []string{"/v1/tokens%20", "/v1/%20tokens", "/v1/tokens%09", "/v1%0D/tokens", "/v1/%20/tokens", "/v1/tokens%E3%80%80", "/v1/tokens%20.json"} {
		if !denied(p, deny) {
			t.Errorf("%s is not denied", p)
		}
	}
	for _, p := range []string{"/v1/to%20kens", "/v1/tokens%C2%A0", "/v1/tokens-list"} {
		if denied(p, deny) {
			t.Errorf("%s is denied", p)
		}
	}
}

// A header that rewrites the path upstream (Symfony and Zend Framework routed
// on X-Original-URL and X-Rewrite-URL, CVE-2018-14773) is refused with a
// handle: the checked path would not be the one the upstream acts on.
func TestRewritesPath(t *testing.T) {
	for _, n := range []string{"X-Original-URL", "x-rewrite-url", "X_Original_URL", "X-Original-URI", "X-Forwarded-Uri", "X-Envoy-Original-Path", "URL", "path"} {
		if !rewritesPath([]Header{{Name: n, Value: "/x"}}) {
			t.Errorf("%s passed", n)
		}
	}
	for _, n := range []string{"X-Urls", "X-Pathway", "X-Request-Id", "Content-Type", "Authorization"} {
		if rewritesPath([]Header{{Name: n, Value: "/x"}}) {
			t.Errorf("%s refused", n)
		}
	}
}
