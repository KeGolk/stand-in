package swappoint

// Test helpers: an in-process swap point on a loopback listener, plain-HTTP
// upstreams, and a custodian that signs grants and proofs. Values are random and
// never printed.

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// plantVal makes a random alnum value. Never printed.
func plantVal(n int) string { return randBase62(n) }

type keyCfg map[string]any

type env struct {
	sp       *SwapPoint
	url      string // http://127.0.0.1:PORT
	ln       net.Listener
	values   map[string]string
	dir      string
	cust     *privKey
	upstream string
}

func custodianKey(t testing.TB) *privKey {
	k, err := newPrivKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jwkMap(p *pubKey) map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "x": p.x, "y": p.y}
}

// newEnv writes a config, starts a swap point in process on a loopback listener.
func newEnv(t testing.TB, upstream string, keys []keyCfg, extra map[string]any) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{values: map[string]string{}, dir: dir, upstream: upstream}
	e.cust = custodianKey(t)
	for _, k := range keys {
		if _, ok := k["value"]; !ok {
			k["value"] = plantVal(32)
		}
		e.values[k["name"].(string)] = k["value"].(string)
	}
	cfg := map[string]any{
		"standin_harness": 1, "audience": "https://a.gate.example", "relay": false, "test_control": true,
		"upstream":   upstream,
		"custodian":  map[string]any{"id": "https://custodian.example", "jwk": jwkMap(e.cust.pub)},
		"receipts":   map[string]any{"path": filepath.Join(dir, "receipts.jsonl"), "key_hex": hex.EncodeToString(make([]byte, 32))},
		"handle_ttl": 0, "keys": keys,
	}
	if upstream == "" {
		delete(cfg, "upstream") // real egress (section 7.7)
	}
	for k, v := range extra {
		cfg[k] = v
	}
	b, _ := json.Marshal(cfg)
	p := filepath.Join(dir, "cfg.json")
	os.WriteFile(p, b, 0600)
	c, err := loadConfig(p)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	sp, err := newSwapPoint(c)
	if err != nil {
		t.Fatalf("newSwapPoint: %v", err)
	}
	e.sp = sp
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.ln = ln
	e.url = "http://" + ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go sp.serveConn(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return e
}

func bearer(h string) map[string]string { return map[string]string{"Authorization": "Bearer " + h} }

func (e *env) handle(name string) string {
	e.sp.mu.Lock()
	defer e.sp.mu.Unlock()
	return e.sp.current[name]
}

var noRedirect = &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{MaxIdleConnsPerHost: 512, DisableCompression: true}}

func (e *env) request(method, target string, hdr map[string]string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(method, e.url+target, body)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return noRedirect.Do(req)
}

func (e *env) do(t testing.TB, method, target string, hdr map[string]string, body io.Reader) (*http.Response, []byte) {
	t.Helper()
	resp, err := e.request(method, target, hdr, body)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, b
}

// upstreamServer is a plain-HTTP loopback upstream.
func upstreamServer(t testing.TB, h http.HandlerFunc) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "http://" + ln.Addr().String()
}

// rawUpstream accepts TCP and runs fn on each conn.
func rawUpstream(t testing.TB, fn func(net.Conn)) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go fn(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return "http://" + ln.Addr().String()
}

func readReq(c net.Conn) *http.Request {
	r, _ := http.ReadRequest(bufio.NewReader(c))
	return r
}

func signJSON(t testing.TB, k *privKey, hdr, claims map[string]any) string {
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(claims)
	s, err := k.sign(h, c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type grantOpts struct {
	extraClaim bool
	detail     map[string]any
}

func rootGrant(t testing.TB, e *env, holder *privKey, o grantOpts) string {
	now := e.sp.now()
	det := map[string]any{"type": "secret_use", "identifier": "G_KEY", "locations": []string{"https://g.example.com"}}
	for k, v := range o.detail {
		det[k] = v
	}
	cl := map[string]any{"iss": "https://custodian.example", "sub": "agent-1", "aud": e.sp.cfg.Audience, "iat": now, "exp": now + 600,
		"jti": randBase62(16), "cnf": map[string]any{"jwk": jwkMap(holder.pub)}, "depth": 0, "max_depth": 1,
		"authorization_details": []any{det}}
	if o.extraClaim {
		cl["nbf"] = now - 1
	}
	return signJSON(t, e.cust, map[string]any{"typ": "sti-grant+jwt", "alg": "ES256"}, cl)
}

func proof(t testing.TB, e *env, holder *privKey, method, htu, rqhPath, grant string, body []byte, ct string) string {
	now := e.sp.now()
	rqh := sha256b64u([]byte(jsArray(method, rqhPath, sha256hex(body), ct)))
	cl := map[string]any{"htm": method, "htu": htu, "iat": now, "jti": randBase62(20), "ath": sha256b64u([]byte(grant)), "rqh": rqh}
	return signJSON(t, holder, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jwkMap(holder.pub)}, cl)
}

func gkeys() []keyCfg {
	return []keyCfg{{"name": "G_KEY", "locations": []string{"https://g.example.com"}}}
}

func okUp(t testing.TB) string {
	return upstreamServer(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
}
