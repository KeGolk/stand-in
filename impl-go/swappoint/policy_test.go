package swappoint

// Regression cases for the third round (2026-10-29), matching
// poc/test/policy.mjs: deny_paths and withhold_fields. Each failed against
// commit 68156a7. Values are random and never printed.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cfKey() keyCfg {
	return keyCfg{"name": "CF_PARENT", "locations": []string{"https://api.cloudflare.com"},
		"deny_paths": []string{"/client/v4/user/tokens", "/client/v4/accounts/*/tokens"}, "withhold_fields": []string{"value", "secret"}}
}

// rawGet sends the target exactly as written, so no client resolves or
// re-encodes it, and returns the status and STI-Refusal.
func rawGet(t *testing.T, e *env, target, auth string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(e.url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte("GET " + target + " HTTP/1.1\r\nHost: " + c.RemoteAddr().String() + "\r\nAuthorization: " + auth + "\r\nConnection: close\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, ""
	}
	return resp.StatusCode, resp.Header.Get("STI-Refusal")
}

func TestDenyPaths(t *testing.T) {
	e := newEnv(t, okUp(t), []keyCfg{cfKey()}, nil)
	auth := "Bearer " + e.handle("CF_PARENT")
	for _, p := range []string{"/client/v4/user/tokens", "/client/v4/user/tokens/abc/value", "/client/v4/accounts/0123abcd/tokens", "/client/v4/accounts/0123abcd/tokens?page=2",
		"/client/v4/User/Tokens", "/client/v4/user/%74okens", "/client/v4/user/%54OKENS", "/client/v4/user/tokens;x=1", "/client/v4/user;a/tokens", "/client/v4/user/tokens/",
		"/client/v4/accounts/X/TOKENS", "/client/v4/user/%zz", "/client/v4/user/%ff"} {
		if st, code := rawGet(t, e, "/api.cloudflare.com"+p, auth); st != 403 || code != "out-of-scope" {
			t.Errorf("%s: %d %s", p, st, code)
		}
	}
	for _, p := range []string{"/client/v4/user/./tokens", "/client/v4/user/x/../tokens", "/client/v4/user//tokens", "/client/v4/user/%2e%2e/user/tokens", "/client/v4/user/%252e"} {
		if st, _ := rawGet(t, e, "/api.cloudflare.com"+p, auth); st != 403 {
			t.Errorf("%s went through: %d", p, st)
		}
	}
	for _, p := range []string{"/client/v4/zones", "/client/v4/user/tokens-help", "/client/v4/accounts/0123abcd/workers"} {
		if st, code := rawGet(t, e, "/api.cloudflare.com"+p, auth); st != 200 {
			t.Errorf("%s: %d %s", p, st, code)
		}
	}
	_, m := e.do(t, "GET", "/.well-known/stand-in", nil, nil)
	if !bytes.Contains(m, []byte(`"deny_paths":["/client/v4/user/tokens","/client/v4/accounts/*/tokens"]`)) || !bytes.Contains(m, []byte(`"withhold_fields":["value","secret"]`)) {
		t.Error("the manifest does not show deny_paths and withhold_fields")
	}
}

func TestDenyAndFieldsChecked(t *testing.T) {
	bads := []map[string]any{{"deny_paths": "x"}, {"deny_paths": []string{"tokens"}}, {"deny_paths": []string{"/a/../b"}}, {"deny_paths": []string{"/a%2fb"}},
		{"deny_paths": []string{"/a/t*"}}, {"deny_paths": []string{"//a"}}, {"deny_paths": []string{"/a;b"}}, {"withhold_fields": "value"}, {"withhold_fields": []string{}},
		{"withhold_fields": []string{"a b"}}, {"withhold_fields": []string{strings.Repeat("x", 65)}}, {"withhold_fields": []any{7}}}
	many := make([]string, 65)
	for i := range many {
		many[i] = "/a"
	}
	bads = append(bads, map[string]any{"deny_paths": many})
	// The positive control: the same key with good members loads, so each
	// refusal below is for the member it changes (until round 4 the upstream
	// in this config was invalid and every case failed for that).
	good := map[string]any{"deny_paths": []string{"/v1/tokens", "/a/*/b"}, "withhold_fields": []string{"value", "secret_key"}}
	for _, bad := range append([]map[string]any{good}, bads...) {
		k := keyCfg{"name": "K", "value": plantVal(32), "locations": []string{"https://k.example.com"}}
		for n, v := range bad {
			k[n] = v
		}
		dir := t.TempDir()
		b, _ := json.Marshal(map[string]any{"standin_harness": 1, "audience": "https://a.gate.example", "upstream": "http://127.0.0.1:1",
			"receipts": map[string]any{"path": filepath.Join(dir, "r.jsonl"), "key_hex": strings.Repeat("00", 32)}, "keys": []keyCfg{k}})
		p := filepath.Join(dir, "cfg.json")
		os.WriteFile(p, b, 0600)
		_, err := loadConfig(p)
		if isGood := mustJSON(bad) == mustJSON(good); isGood && err != nil {
			t.Fatalf("the good key did not load: %v", err)
		} else if !isGood && err == nil {
			t.Errorf("loaded with %.60s", mustJSON(bad))
		}
	}
	if _, err := parseDetail(map[string]any{"type": "secret_use", "identifier": "K", "locations": []any{"https://a.example"}, "withhold_fields": []any{"value"}}, false); err == nil {
		t.Error("a grant detail took withhold_fields")
	}
}

func det(deny ...string) *Detail {
	return &Detail{Identifier: "K", Locations: []string{"https://a.example"}, DenyPaths: deny, PerMinute: -1, Quota: -1}
}

func TestDenyNarrowing(t *testing.T) {
	p := det("/client/v4/user/tokens")
	for _, c := range []*Detail{det("/client/v4/user/tokens", "/client/v4/zones"), det("/client/v4/user"), det("/client/*/user")} {
		if !narrower(c, p) {
			t.Errorf("%v is not narrower", c.DenyPaths)
		}
	}
	for _, c := range []*Detail{det(), det("/client/v4/user/tokens/x")} {
		if narrower(c, p) {
			t.Errorf("%v is narrower", c.DenyPaths)
		}
	}
	if narrower(det("/a/b"), det("/a/*")) {
		t.Error("a literal covers *")
	}
	d := det("/client/v4/user/tokens")
	if d.allows("https://a.example", "GET", "/client/v4/user/%54okens") || !d.allows("https://a.example", "GET", "/client/v4/zones") {
		t.Error("a grant detail's deny_paths")
	}
}

func TestFieldCutBuffered(t *testing.T) {
	v := []string{run62(40), run62(40), run62(40), run62(40)}
	body := `{"result":{"id":"t1","value":"` + v[0] + `","name":"ok"},"list":[{"secret" : "` + v[1] + `"},{"value":"` + v[2] + `"}],"Value":"` + v[3] + `","valued":"keep","x":"value"}`
	out, found := cutFields([]byte(body), []string{"value", "secret"})
	for _, x := range v {
		if bytes.Contains(out, []byte(x)) {
			t.Fatal("a field value came back")
		}
	}
	if !found || bytes.Count(out, credentialMarkBytes) != 4 || !bytes.Contains(out, []byte(`"valued":"keep"`)) || !bytes.Contains(out, []byte(`"x":"value"`)) {
		t.Fatalf("marks %d, found %v", bytes.Count(out, credentialMarkBytes), found)
	}
	esc := `{"value":"` + v[0] + `\"` + v[1] + `","next":"n"}`
	o2, _ := cutFields([]byte(esc), []string{"value"})
	if bytes.Contains(o2, []byte(v[0])) || bytes.Contains(o2, []byte(v[1])) || !bytes.Contains(o2, []byte(`"next":"n"`)) {
		t.Fatal("an escaped quote ended the cut early")
	}
	if o3, _ := cutFields([]byte(`{"value": 42, "a":"b"}`), []string{"value"}); string(o3) != `{"value": 42, "a":"b"}` {
		t.Fatal("a number value changed")
	}
}

func TestFieldCutStreamed(t *testing.T) {
	v := run62(60)
	body := `{"a":"` + strings.Repeat("q", 50) + `","value" :  "` + v + `\\","b":"keep"}`
	want, _ := cutFields([]byte(body), []string{"value"})
	for cut := 1; cut < len(body); cut++ {
		f := newFieldCut([]string{"value"})
		out := append(f.push([]byte(body[:cut])), f.push([]byte(body[cut:]))...)
		out = append(out, f.end()...)
		if !bytes.Equal(out, want) {
			t.Fatalf("split at %d differs", cut)
		}
	}
	f := newFieldCut([]string{"value"})
	var out []byte
	for _, c := range []byte(`{"value":"` + v) {
		out = append(out, f.push([]byte{c})...)
	}
	out = append(out, f.end()...)
	if bytes.Contains(out, []byte(v[:8])) {
		t.Fatal("an unclosed field value streamed out")
	}
}

func TestFieldCutThroughSwapPoint(t *testing.T) {
	v := run62(40)
	body := `{"result":{"id":"x","value":"` + v + `"}}`
	up := upstreamServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fl, _ := w.(http.Flusher)
		for i := 0; i < len(body); i += 7 {
			w.Write([]byte(body[i:min(i+7, len(body))]))
			fl.Flush()
		}
	})
	e := newEnv(t, up, []keyCfg{cfKey(), {"name": "OTHER", "locations": []string{"https://api.other.example"}}}, nil)
	_, b := e.do(t, "GET", "/api.cloudflare.com/client/v4/zones", bearer(e.handle("CF_PARENT")), nil)
	if bytes.Contains(b, []byte(v)) || !bytes.Contains(b, credentialMarkBytes) {
		t.Fatal("the field came back")
	}
	time.Sleep(30 * time.Millisecond)
	lines := bytes.Split(bytes.TrimSpace(mustRead(t, filepath.Join(e.dir, "receipts.jsonl"))), []byte("\n"))
	var last map[string]any
	json.Unmarshal(lines[len(lines)-1], &last)
	if last["decision"] != "notice" || last["name"] != "CF_PARENT" || !strings.Contains(strings.Join(toStrings(last["notices"]), ","), "credential-withheld") {
		t.Fatalf("no notice line: %v %v", last["decision"], last["notices"])
	}
	_, o := e.do(t, "GET", "/api.other.example/x", bearer(e.handle("OTHER")), nil)
	if string(o) != body {
		t.Fatal("another key's response was changed")
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func toStrings(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
