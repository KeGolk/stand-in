package swappoint

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestV101_SystemRootsOnDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only check")
	}
	pool, err := systemRoots()
	if err != nil {
		t.Fatalf("CRIT-04: systemRoots() on darwin failed: %v", err)
	}
	if pool == nil {
		t.Fatal("CRIT-04: systemRoots() returned nil CertPool")
	}
}

func TestV101_RunnerHardening(t *testing.T) {
	// CRIT-08: symlink dir omitted from PATH
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	linkDir := filepath.Join(dir, "untrusted")
	os.MkdirAll(realDir, 0755)
	os.MkdirAll(linkDir, 0755)
	bin := filepath.Join(realDir, "deploytool")
	os.WriteFile(bin, []byte("#!/bin/sh\necho ok\n"), 0755)
	link := filepath.Join(linkDir, "deploytool")
	os.Symlink(bin, link)
	realBin, err := realPath(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("#!/bin/sh\necho ok\n"))
	keys := map[string]*runKey{
		"DEPLOY_KEY": {
			name:  "DEPLOY_KEY",
			value: secret("v101-secret-value-1234"),
			programs: []binding{{
				path: realBin,
				pin:  "sha256:" + hex.EncodeToString(sum[:]),
				name: "deploytool",
			}},
		},
	}
	plan, ref := decideRun(keys, []string{"DEPLOY_KEY"}, []string{link, "status"}, map[string]string{"PATH": "/usr/bin:/bin"}, dir)
	if ref != nil {
		t.Fatalf("unexpected refusal: %+v", ref)
	}
	var gotPath string
	for _, kv := range plan.env {
		if strings.HasPrefix(kv, "PATH=") {
			gotPath = strings.TrimPrefix(kv, "PATH=")
		}
	}
	for _, p := range strings.Split(gotPath, ":") {
		if p == linkDir {
			t.Fatalf("CRIT-08: untrusted symlink dir %s leaked into PATH=%s", linkDir, gotPath)
		}
	}

	// gh -iq cluster bypass
	for _, args := range [][]string{
		{"api", "/user", "-iq", "$ENV.GH_TOKEN"},
		{"api", "/user", "-iq$ENV.GH_TOKEN"},
		{"api", "/user", "-iXq", "env"},
	} {
		if listedRefusal("gh", args, dir) == "" {
			t.Fatalf("CRIT-08: gh %v must be refused", args)
		}
	}
	if why := listedRefusal("gh", []string{"api", "/user", "-iq", ".login"}, dir); why != "" {
		t.Fatalf("benign gh -iq .login refused: %s", why)
	}

	// mysql --loose-* and \G/\g
	for _, args := range [][]string{
		{"-e", "select 1", "--loose-pager=sh"},
		{"-e", "select 1", "--loose_plugin_dir=/tmp"},
		{"-e", "select 1", "--loose-pag=sh"},
		{"-e", `select 1\G system id`},
		{"-e", `select 1\g system id`},
	} {
		if listedRefusal("mysql", args, dir) == "" {
			t.Fatalf("CRIT-08: mysql %v must be refused", args)
		}
	}

	// psql GNU prefixes, /dev/stdin, FIFO, > 1 MiB
	evil := filepath.Join(dir, "evil.sql")
	os.WriteFile(evil, []byte("\\! id\n"), 0600)
	if listedRefusal("psql", []string{"--fil=" + evil}, dir) == "" {
		t.Fatal("CRIT-08: psql --fil=evil.sql must be refused")
	}
	if listedRefusal("psql", []string{"--fil", evil}, dir) == "" {
		t.Fatal("CRIT-08: psql --fil evil.sql must be refused")
	}
	if listedRefusal("psql", []string{"-c", "select 1", "--out=|sh"}, dir) == "" {
		t.Fatal("CRIT-08: psql --out=|sh must be refused")
	}
	if listedRefusal("psql", []string{"-f", "/dev/stdin"}, dir) == "" {
		t.Fatal("CRIT-08: psql -f /dev/stdin must be refused")
	}
	huge := filepath.Join(dir, "huge.sql")
	os.WriteFile(huge, bytes.Repeat([]byte("SELECT 1;\n"), 120000), 0600)
	if listedRefusal("psql", []string{"-f", huge}, dir) == "" {
		t.Fatal("CRIT-08: psql -f >1 MiB must be refused")
	}

	// sqlite3 value-taking options
	for _, args := range [][]string{
		{"-separator", ",", "app.db"},
		{"-nullvalue", "NULL", "app.db"},
		{"-lookaside", "100", "100", "app.db"},
	} {
		if listedRefusal("sqlite3", args, dir) == "" {
			t.Fatalf("CRIT-08: sqlite3 %v must be refused", args)
		}
	}
	if why := listedRefusal("sqlite3", []string{"-separator", ",", "app.db", "select 1"}, dir); why != "" {
		t.Fatalf("benign sqlite3 -separator , app.db 'select 1' refused: %s", why)
	}
}

func TestV101_DuplicateContentTypeAndPath3B(t *testing.T) {
	if plainPath("/v1/..%3b/admin") || plainPath("/v1/tokens%3Bfoo") {
		t.Fatal("HIGH-03: plainPath must reject %3b/%3B")
	}
	if !denied("/v1/tokens%3Bfoo", []string{"/v1/tokens"}) {
		t.Fatal("HIGH-03: denied() must match /v1/tokens%3Bfoo")
	}

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer up.Close()
	sp := newTestSP(t, up.URL)
	h := sp.currentHandle("K1")
	req := &Request{
		Method: "POST", Target: "/api.example/v1/items", Proto: "HTTP/1.1",
		Headers: []Header{
			{"Authorization", "Bearer " + h},
			{"Content-Type", "application/json"},
			{"Content-Type", "text/plain"},
		},
		Body: []byte(`{"a":1}`),
		Peer: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)},
	}
	d := &dec{req: req, method: req.Method, bodySHA: sha256hex(req.Body)}
	_, ref := sp.decide(d)
	if ref == nil || ref.code != "bad-request" {
		t.Fatalf("HIGH-02: duplicate Content-Type expected bad-request, got %+v", ref)
	}
}

func TestV101_MCPMethodAndSTIHeaders(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer up.Close()
	sp := newTestSP(t, up.URL)

	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"lowercase trace", map[string]any{"key": "K1", "url": "https://api.example/x", "method": "trace"}, "bad-request"},
		{"lowercase connect", map[string]any{"key": "K1", "url": "https://api.example/x", "method": "connect"}, "bad-request"},
		{"lowercase get with body", map[string]any{"key": "K1", "url": "https://api.example/x", "method": "get", "body": "abc"}, "bad-request"},
		{"non-alpha method", map[string]any{"key": "K1", "url": "https://api.example/x", "method": "GET-1"}, "bad-request"},
		{"spoofed STI-Reason header", map[string]any{"key": "K1", "url": "https://api.example/x", "headers": map[string]any{"STI-Reason": "spoof"}}, "site-shape"},
	} {
		body, isErr := sp.mcpHTTP(tc.args, nil)
		if !isErr {
			t.Fatalf("HIGH-04 %s: expected error, got %s", tc.name, string(body))
		}
		var p struct {
			Type string `json:"type"`
		}
		json.Unmarshal(body, &p)
		if !strings.HasSuffix(p.Type, ":"+tc.want) {
			t.Fatalf("HIGH-04 %s: expected %s, got %s", tc.name, tc.want, p.Type)
		}
	}
}

func TestV101_RawDeflateAndStripUpstreamSTI(t *testing.T) {
	secretVal := "v101-secret-value-1234"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "deflate")
		w.Header().Set("STI-Notice", "spoofed-by-upstream")
		w.Header().Set("STI-Refusal", "fake-refusal")
		w.Header().Set("X-Safe", "yes")
		var buf bytes.Buffer
		fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
		fw.Write([]byte("hello world " + secretVal + " tail"))
		fw.Close()
		w.WriteHeader(200)
		w.Write(buf.Bytes())
	}))
	defer up.Close()
	sp := newTestSP(t, up.URL)
	h := sp.currentHandle("K1")
	req := &Request{
		Method: "GET", Target: "/api.example/v1/raw", Proto: "HTTP/1.1",
		Headers: []Header{{"Authorization", "Bearer " + h}},
		Peer:    &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)},
	}
	var out bytes.Buffer
	bw := bufio.NewWriter(&out)
	sp.route(req, bw)
	bw.Flush()
	resp, err := http.ReadResponse(bufio.NewReader(&out), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(resp.Body)
	if resp.Header.Get("STI-Notice") != "" || resp.Header.Get("STI-Refusal") != "" {
		t.Fatalf("HIGH-13: upstream STI-* headers leaked: notice=%q refusal=%q", resp.Header.Get("STI-Notice"), resp.Header.Get("STI-Refusal"))
	}
	if strings.Contains(string(rb), secretVal) {
		t.Fatalf("HIGH-09: raw deflate leaked secret: %q", string(rb))
	}
	if !strings.Contains(string(rb), "hello world") || !strings.Contains(string(rb), "[secret K1]") {
		t.Fatalf("HIGH-09: raw deflate corrupted body (expected scrubbed 'hello world [secret K1] tail'), got %q", string(rb))
	}
}

func newTestSP(t *testing.T, upURL string) *SwapPoint {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.json")
	cfg := map[string]any{
		"standin_harness": 1,
		"audience":        "https://g.example",
		"upstream":        upURL,
		"receipts":        map[string]any{"path": filepath.Join(dir, "r.jsonl"), "key_hex": strings.Repeat("a", 64)},
		"keys":            []any{map[string]any{"name": "K1", "value": "v101-secret-value-1234", "locations": []string{"https://api.example"}}},
	}
	b, _ := json.Marshal(cfg)
	os.WriteFile(cfgPath, b, 0600)
	c, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := newSwapPoint(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sp.closeReceipts)
	return sp
}
