package swappoint

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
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
