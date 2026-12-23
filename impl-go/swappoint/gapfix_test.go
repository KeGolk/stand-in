package swappoint

// Tests for the gap review fixes (REPORT.md, 2026-10-28). Each names what it
// pins. No test prints a value: results are booleans, sizes and times.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func refusalOf(r *http.Response) string { return r.Header.Get("STI-Refusal") }

// C23: a body over max_body gets 413 too-large before any decision, by
// Content-Length or chunked, and never reaches the upstream.
func TestBodyOverMaxBody(t *testing.T) {
	var hits atomic.Int64
	up := upstreamServer(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); io.Copy(io.Discard, r.Body) })
	e := newEnv(t, up, gkeys(), map[string]any{"max_body": 1 << 20})
	if !strings.Contains(string(e.must(t, "GET", "/.well-known/stand-in")), `"max_body":1048576`) {
		t.Fatal("the manifest does not give max_body")
	}
	h := e.handle("G_KEY")
	big := bytes.Repeat([]byte("a"), 1<<20+1)
	resp, _ := e.do(t, "POST", "/g.example.com/x", bearer(h), bytes.NewReader(big))
	if resp.StatusCode != 413 || refusalOf(resp) != "too-large" {
		t.Fatalf("Content-Length over max_body: %d %q", resp.StatusCode, refusalOf(resp))
	}
	req, _ := http.NewRequest("POST", e.url+"/g.example.com/x", io.NopCloser(bytes.NewReader(big)))
	req.Header.Set("Authorization", "Bearer "+h)
	req.ContentLength = -1
	r2, err := noRedirect.Do(req)
	if err != nil || r2.StatusCode != 413 {
		t.Fatalf("chunked over max_body: err=%v", err)
	}
	r2.Body.Close()
	if resp, _ := e.do(t, "POST", "/g.example.com/x", bearer(h), bytes.NewReader(big[:1<<20])); resp.StatusCode != 200 {
		t.Fatalf("a body of exactly max_body: %d %q", resp.StatusCode, refusalOf(resp))
	}
	if hits.Load() != 1 {
		t.Fatalf("the upstream saw %d requests, want 1", hits.Load())
	}
	for _, bad := range []int{1<<20 - 1, 64<<20 + 1} {
		ft := &fakeT{TB: t}
		func() { defer func() { recover() }(); newEnv(ft, up, gkeys(), map[string]any{"max_body": bad}) }()
		if !ft.failed {
			t.Errorf("max_body %d started", bad)
		}
	}
}

type fakeT struct {
	testing.TB
	failed bool
}

func (f *fakeT) Fatalf(string, ...any) { f.failed = true; panic("fatal") }
func (f *fakeT) Helper()               {}

func (e *env) must(t *testing.T, method, target string) []byte {
	resp, b := e.do(t, method, target, nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("%s %s: %d", method, target, resp.StatusCode)
	}
	return b
}

// A Content-Length alone no longer makes the swap point allocate it.
func TestNoAllocationFromContentLength(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:9", gkeys(), nil)
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	var conns []net.Conn
	for i := 0; i < 16; i++ {
		c, err := net.Dial("tcp", e.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "POST /g.example.com/x HTTP/1.1\r\nHost: %s\r\nContent-Length: 16000000\r\n\r\n", e.ln.Addr())
		conns = append(conns, c)
	}
	time.Sleep(300 * time.Millisecond)
	runtime.ReadMemStats(&m1)
	for _, c := range conns {
		c.Close()
	}
	if grew := int64(m1.HeapAlloc) - int64(m0.HeapAlloc); grew > 32<<20 {
		t.Fatalf("16 head-only requests declaring 16 MB grew the heap by %d MiB", grew>>20)
	}
}

// C26: a value in a response header name, in any case or as a form, drops
// that header.
func TestHeaderNameWithValueDropped(t *testing.T) {
	v := "Ab" + plantVal(30)
	var name atomic.Value
	up := rawUpstream(t, func(c net.Conn) {
		readReq(c)
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nX-Ok: 1\r\n%s: 1\r\nContent-Length: 0\r\n\r\n", name.Load().(string))
		c.Close()
	})
	e := newEnv(t, up, []keyCfg{{"name": "N_KEY", "value": v, "locations": []string{"https://n.example.com"}}}, nil)
	for _, n := range []string{"X-" + v, "x-" + strings.ToLower(v), "X-" + strings.ToUpper(v), "X-" + hex.EncodeToString([]byte(v)),
		"X-" + strings.ToUpper(hex.EncodeToString([]byte(v)))} {
		name.Store(n)
		c, _ := net.Dial("tcp", e.ln.Addr().String())
		fmt.Fprintf(c, "GET /n.example.com/x HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", e.ln.Addr(), e.handle("N_KEY"))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		raw, _ := io.ReadAll(c)
		c.Close()
		low := bytes.ToLower(raw)
		if bytes.Contains(low, bytes.ToLower([]byte(v))) || bytes.Contains(low, []byte(hex.EncodeToString([]byte(v)))) {
			t.Fatal("a header name carried the value to the agent")
		}
		if !bytes.Contains(low, []byte("x-ok: 1")) {
			t.Fatal("a clean header was dropped too")
		}
	}
}

// Step 7: JSON nested deeper than 64 levels, or a JSON body that does not
// parse and may spell _method, counts as a method override.
func TestDeepAndBrokenJSON(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), nil)
	h := e.handle("G_KEY")
	post := func(body, ct string) string {
		hd := bearer(h)
		if ct != "" {
			hd["Content-Type"] = ct
		}
		resp, _ := e.do(t, "POST", "/g.example.com/v1/x", hd, strings.NewReader(body))
		return refusalOf(resp)
	}
	nest := func(n int) string { return strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n) }
	cases := []struct {
		body, ct, want string
	}{
		{nest(64), "application/json", ""},
		{nest(65), "application/json", "method-override"},
		{nest(20000), "application/json", "method-override"},
		{strings.Repeat("[", 65) + strings.Repeat("]", 65), "", "method-override"},
		{`{"_method":"DELETE",}`, "application/json", "method-override"},
		{`{"x":"y",}`, "application/json", ""}, // cannot spell _method
		{`{"payment_method":"card"}`, "application/json", ""},
		{`{"a":{"_METHOD":"PUT"}}`, "application/json", "method-override"},
		{`[note] the method is fine`, "text/plain", ""},
		{"a=1&_method=PUT", "application/x-www-form-urlencoded", "method-override"},
		{"hello world", "text/plain", ""},
	}
	for i, c := range cases {
		if got := post(c.body, c.ct); got != c.want {
			t.Errorf("case %d: got %q, want %q", i, got, c.want)
		}
	}
}

// A body of NUL bytes streams at full speed and arrives intact (C22).
func TestNULBodyStreams(t *testing.T) {
	for _, mk := range []struct {
		name string
		b    []byte
		lim  time.Duration
	}{
		{"8 MiB of NUL", make([]byte, 8<<20), time.Second},
		{"8 MiB of %00", bytes.Repeat([]byte("%00"), 8<<20/3), 10 * time.Second},
	} {
		payload := mk.b
		up := upstreamServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(payload)
		})
		e := newEnv(t, up, gkeys(), nil)
		t0 := time.Now()
		_, got := e.do(t, "GET", "/g.example.com/blob", bearer(e.handle("G_KEY")), nil)
		el := time.Since(t0)
		t.Logf("%s: %v", mk.name, el.Round(time.Millisecond))
		if !bytes.Equal(got, payload) {
			t.Errorf("%s did not arrive intact", mk.name)
		}
		if el > mk.lim*raceSlowdown {
			t.Errorf("%s took %v", mk.name, el)
		}
	}
}

// A body that decodes to little, in small pieces: every piece used to decode a
// window of 1 MiB again, so 6 MiB of %00 in 4 KiB pieces took 8 seconds, and
// the same size of %20 a tenth of one. Now it is twice the time of %20, and
// more with a letter every 8 KB (the window then holds 700 KB): the limit is
// twenty, so a busy machine does not fail it and the old code does.
func TestEscapedNULBodyInSmallPieces(t *testing.T) {
	sc := newScrubber([]*Key{{Name: "K", value: secret(randBase62(40))}})
	run := func(body []byte) time.Duration {
		st, got, t0 := sc.newStream(), []byte(nil), time.Now()
		for p := body; ; {
			n := min(4096, len(p))
			out, cut := st.feed(p[:n], n == len(p))
			if cut {
				t.Fatal("the stream was cut")
			}
			got, p = append(got, out...), p[n:]
			if len(p) == 0 {
				break
			}
		}
		if !bytes.Equal(got, body) {
			t.Fatal("the body changed")
		}
		return time.Since(t0)
	}
	plain := run(bytes.Repeat([]byte("%20"), 2<<20))
	for _, body := range [][]byte{bytes.Repeat([]byte("%00"), 2<<20), bytes.Repeat(append([]byte("a"), bytes.Repeat([]byte("%00"), 2730)...), 768)} {
		if el := run(body); el > 20*plain+500*time.Millisecond*raceSlowdown {
			t.Errorf("6 MiB starting %q took %v, the same size of %%20 %v", body[:4], el, plain)
		} else {
			t.Logf("6 MiB starting %q took %v, the same size of %%20 %v", body[:4], el, plain)
		}
	}
}

// The window still sees a value spread out by NULs or zero-padded entities
// across chunks.
func TestStreamStillCatchesSpreadValues(t *testing.T) {
	v := plantVal(24)
	sc := newScrubber([]*Key{{Name: "K", value: secret(v)}})
	var spread []byte
	for _, c := range []byte(v) {
		spread = append(spread, c, 0, 0, 0)
	}
	var ent []byte
	for _, c := range []byte(v) {
		ent = append(ent, fmt.Sprintf("&#%010d;", c)...)
	}
	for name, body := range map[string][]byte{"nul-spread": spread, "padded entities": ent} {
		data := append(append(make([]byte, 300000), body...), make([]byte, 1000)...)
		st := sc.newStream()
		var out []byte
		cut := false
		for off := 0; off < len(data) && !cut; off += 7 {
			end := min(off+7, len(data))
			var o []byte
			o, cut = st.feed(data[off:end], end == len(data))
			out = append(out, o...)
		}
		if !cut || bytes.Contains(decodedView(out), []byte(v)) {
			t.Errorf("%s: cut=%v, the value passed", name, cut)
		}
	}
}

// C24: a relay's manifest needs a grant and a proof for it, and lists only
// the keys the leaf grant names.
func TestRelayManifest(t *testing.T) {
	keys := []keyCfg{{"name": "G_KEY", "locations": []string{"https://g.example.com"}},
		{"name": "OTHER_KEY", "locations": []string{"https://o.example.com"}}}
	e := newEnv(t, okUp(t), keys, map[string]any{"relay": true})
	resp, b := e.do(t, "GET", "/.well-known/stand-in", nil, nil)
	if resp.StatusCode != 401 || refusalOf(resp) != "consumer-proof" || bytes.Contains(b, []byte("sti1_")) {
		t.Fatalf("a relay manifest without a grant: %d %q", resp.StatusCode, refusalOf(resp))
	}
	holder, _ := newPrivKey()
	g := rootGrant(t, e, holder, grantOpts{})
	aud := e.sp.cfg.Audience
	p := proof(t, e, holder, "GET", aud+"/.well-known/stand-in", "/.well-known/stand-in", g, nil, "")
	resp, b = e.do(t, "GET", "/.well-known/stand-in", map[string]string{"STI-Grant": g, "DPoP": p}, nil)
	if resp.StatusCode != 200 || !bytes.Contains(b, []byte(`"G_KEY"`)) || bytes.Contains(b, []byte("OTHER_KEY")) {
		t.Fatalf("a relay manifest with a grant: %d, lists G_KEY=%v OTHER_KEY=%v", resp.StatusCode,
			bytes.Contains(b, []byte(`"G_KEY"`)), bytes.Contains(b, []byte("OTHER_KEY")))
	}
	if resp, _ = e.do(t, "GET", "/.well-known/stand-in", map[string]string{"STI-Grant": g, "DPoP": p}, nil); resp.StatusCode != 401 {
		t.Fatalf("a replayed manifest proof: %d", resp.StatusCode)
	}
	p = proof(t, e, holder, "GET", aud+"/g.example.com/x", "/.well-known/stand-in", g, nil, "")
	if resp, _ = e.do(t, "GET", "/.well-known/stand-in", map[string]string{"STI-Grant": g, "DPoP": p}, nil); resp.StatusCode != 401 {
		t.Fatalf("a proof for another URL: %d", resp.StatusCode)
	}
}

// C25: one waiting card per consumer and key; a request not approved gives
// its quota back.
func TestOneCardAndRefunds(t *testing.T) {
	release := make(chan struct{})
	var cards atomic.Int64
	appr := upstreamServer(t, func(w http.ResponseWriter, r *http.Request) {
		cards.Add(1)
		<-release
		w.Write([]byte(`{"decision":"deny"}`))
	})
	e := newEnv(t, okUp(t), []keyCfg{{"name": "W_KEY", "locations": []string{"https://w.example.com"}, "approval": "writes",
		"limits": map[string]any{"quota": 2}}},
		map[string]any{"approver": map[string]any{"url": appr, "device_keys": []any{}}})
	h := e.handle("W_KEY")
	first := make(chan string)
	go func() {
		resp, _ := e.do(t, "POST", "/w.example.com/a", bearer(h), strings.NewReader("x"))
		first <- refusalOf(resp)
	}()
	for cards.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	resp, _ := e.do(t, "POST", "/w.example.com/b", bearer(h), strings.NewReader("y"))
	if refusalOf(resp) != "approval-timeout" {
		t.Fatalf("a second card while one waits: %q", refusalOf(resp))
	}
	close(release)
	if r := <-first; r != "approval-denied" {
		t.Fatalf("the first card: %q", r)
	}
	if cards.Load() != 1 {
		t.Fatalf("%d cards reached the approver", cards.Load())
	}
	for i := 0; i < 2; i++ { // quota 2, nothing spent by the two refused writes
		if resp, _ := e.do(t, "GET", "/w.example.com/r", bearer(h), nil); resp.StatusCode != 200 {
			t.Fatalf("read %d after refunds: %d %q", i, resp.StatusCode, refusalOf(resp))
		}
	}
	if resp, _ := e.do(t, "GET", "/w.example.com/r", bearer(h), nil); refusalOf(resp) != "quota" {
		t.Fatalf("third read: %q", refusalOf(resp))
	}
}

// 5.4: claims a grant does not name are ignored.
func TestUnknownGrantClaimIgnored(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), nil)
	holder, _ := newPrivKey()
	g := rootGrant(t, e, holder, grantOpts{extraClaim: true})
	p := proof(t, e, holder, "GET", e.sp.cfg.PublicURL+"/g.example.com/v1/x", "/g.example.com/v1/x", g, nil, "")
	resp, _ := e.do(t, "GET", "/g.example.com/v1/x", map[string]string{"Authorization": "Bearer " + e.handle("G_KEY"), "STI-Grant": g, "DPoP": p}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("a grant with nbf: %d %q", resp.StatusCode, refusalOf(resp))
	}
}

// 7.2: rqh covers the public URL's path, then /{host}, then the target.
func TestRqhWithPublicURLPath(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), map[string]any{"public_url": "https://relay.example.net/sp"})
	holder, _ := newPrivKey()
	for rqhPath, want := range map[string]int{"/sp/g.example.com/v1/x?q=1": 200, "/g.example.com/v1/x?q=1": 401} {
		g := rootGrant(t, e, holder, grantOpts{})
		p := proof(t, e, holder, "GET", "https://relay.example.net/sp/g.example.com/v1/x", rqhPath, g, nil, "")
		resp, _ := e.do(t, "GET", "/g.example.com/v1/x?q=1", map[string]string{"Authorization": "Bearer " + e.handle("G_KEY"), "STI-Grant": g, "DPoP": p}, nil)
		if resp.StatusCode != want {
			t.Errorf("rqh path %q: %d, want %d", rqhPath, resp.StatusCode, want)
		}
	}
}

// 5.6: a signed approval without its typ is not one.
func TestApprovalTypRequired(t *testing.T) {
	dev, _ := newPrivKey()
	var e *env
	var typ atomic.Value
	appr := upstreamServer(t, func(w http.ResponseWriter, r *http.Request) {
		var card map[string]any
		json.NewDecoder(r.Body).Decode(&card)
		now := e.sp.now()
		hdr := map[string]any{"alg": "ES256"}
		if s := typ.Load().(string); s != "" {
			hdr["typ"] = s
		}
		tok := signJSON(t, dev, hdr, map[string]any{"aud": e.sp.cfg.Audience, "digest": card["digest"], "decision": "allow",
			"iat": now, "exp": now + 60, "jti": randBase62(12)})
		json.NewEncoder(w).Encode(map[string]any{"jws": tok})
	})
	e = newEnv(t, okUp(t), []keyCfg{{"name": "G_KEY", "locations": []string{"https://g.example.com"}, "approval": "each"}},
		map[string]any{"approver": map[string]any{"url": appr, "device_keys": []any{jwkMap(dev.pub)}}})
	for s, want := range map[string]string{"": "approval-denied", "sti-approval+jwt": ""} {
		typ.Store(s)
		resp, _ := e.do(t, "GET", "/g.example.com/v1/x", bearer(e.handle("G_KEY")), nil)
		if refusalOf(resp) != want {
			t.Errorf("typ %q: %q, want %q", s, refusalOf(resp), want)
		}
	}
}

// 7.4 step 11: an unreachable upstream is a 502 refusal `upstream`.
func TestUpstreamDownIsARefusal(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:9", gkeys(), nil)
	resp, b := e.do(t, "GET", "/g.example.com/v1/x", bearer(e.handle("G_KEY")), nil)
	if resp.StatusCode != 502 || refusalOf(resp) != "upstream" || !bytes.Contains(b, []byte("refusal:upstream")) {
		t.Fatalf("got %d %q", resp.StatusCode, refusalOf(resp))
	}
}

// 7.4 step 8: the key first, then each link; per entity hours, rate, quota.
func TestLimitOrderPerEntity(t *testing.T) {
	e := newEnv(t, okUp(t), []keyCfg{{"name": "G_KEY", "locations": []string{"https://g.example.com"}, "limits": map[string]any{"quota": 1}}}, nil)
	h := e.handle("G_KEY")
	e.do(t, "GET", "/g.example.com/v1/x", bearer(h), nil)
	hr := time.Now().UTC().Hour()
	holder, _ := newPrivKey()
	g := rootGrant(t, e, holder, grantOpts{detail: map[string]any{"limits": map[string]any{"hours": fmt.Sprintf("%02d-%02d", (hr+2)%24, (hr+3)%24)}}})
	p := proof(t, e, holder, "GET", e.sp.cfg.PublicURL+"/g.example.com/v1/x", "/g.example.com/v1/x", g, nil, "")
	resp, _ := e.do(t, "GET", "/g.example.com/v1/x", map[string]string{"Authorization": "Bearer " + h, "STI-Grant": g, "DPoP": p}, nil)
	if refusalOf(resp) != "quota" {
		t.Fatalf("key quota spent and link outside hours: %q, want quota", refusalOf(resp))
	}
}

// 7.1: targets outside the route are 404.
func TestTargetsOutsideTheRoute(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), nil)
	for _, tg := range []string{"//g.example.com/x", "/g.example.com?x=1", "/?x"} {
		if resp, _ := e.do(t, "GET", tg, nil, nil); resp.StatusCode != 404 {
			t.Errorf("%q: %d", tg, resp.StatusCode)
		}
	}
}

// The replay cache refuses a replay and forgets from the front.
func TestReplayCache(t *testing.T) {
	rc := newReplayCache()
	if !rc.use("a", 1000) || rc.use("a", 1100) {
		t.Fatal("a replay within 300 s passed")
	}
	for i := 0; i < 10000; i++ {
		rc.use(fmt.Sprint(i), 1200)
	}
	if !rc.use("a", 1400) {
		t.Fatal("a jti older than 300 s was still refused")
	}
	rc.use("z", 1600)
	if len(rc.seen) != 2 || len(rc.q)-rc.head != 2 {
		t.Fatalf("after pruning: %d seen, %d queued", len(rc.seen), len(rc.q)-rc.head)
	}
}

// Receipts: the lines live on disk only, exports read them back, and a
// restart continues the chain.
func TestReceiptsFromDisk(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), nil)
	for i := 0; i < 5; i++ {
		e.do(t, "GET", "/g.example.com/v1/x", bearer(e.handle("G_KEY")), nil)
	}
	_, b := e.do(t, "POST", "/.sti-test/export", nil, strings.NewReader(`{"from":1,"to":3}`))
	var ex struct{ Lines []string }
	json.Unmarshal(b, &ex)
	disk, _ := os.ReadFile(e.sp.cfg.ReceiptsPath)
	all := strings.Split(strings.TrimSpace(string(disk)), "\n")
	if len(ex.Lines) != 3 || ex.Lines[0] != all[1] || ex.Lines[2] != all[3] {
		t.Fatalf("export gave %d lines, not lines 1 to 3 of the file", len(ex.Lines))
	}
	sp2, err := newSwapPoint(e.sp.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sp2.rn != 5 || sp2.rprev != e.sp.rprev {
		t.Fatalf("a restart read %d lines", sp2.rn)
	}
	os.Rename(e.sp.cfg.ReceiptsPath, e.sp.cfg.ReceiptsPath+".moved")
	if resp, _ := e.do(t, "GET", "/g.example.com/v1/x", bearer(e.handle("G_KEY")), nil); refusalOf(resp) != "audit-failed" {
		t.Fatalf("a moved receipts file: %q", refusalOf(resp))
	}
}

// A custodian's statement is a line of the log before it counts (section 5.5):
// one that cannot be written changes nothing and can be sent again.
func TestStatementIsWrittenBeforeItCounts(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), nil)
	holder := custodianKey(t)
	grant := rootGrant(t, e, holder, grantOpts{})
	links, err := e.sp.verifyChain(grant, e.sp.now())
	if err != nil {
		t.Fatal(err)
	}
	read := func() string {
		h := bearer(e.handle("G_KEY"))
		h["STI-Grant"] = grant
		h["DPoP"] = proof(t, e, holder, "GET", e.sp.cfg.Audience+"/g.example.com/v1/x", "/g.example.com/v1/x", grant, nil, "")
		resp, _ := e.do(t, "GET", "/g.example.com/v1/x", h, nil)
		return refusalOf(resp)
	}
	st := signJSON(t, e.cust, map[string]any{"typ": "sti-revocation+jwt", "alg": "ES256"},
		map[string]any{"iss": "https://custodian.example", "aud": e.sp.cfg.Audience, "iat": e.sp.now(), "seq": 1, "revoked": []string{links[0].jti}})
	send := func() (int, string) {
		resp, _ := e.do(t, "POST", "/.well-known/stand-in/statements", nil, strings.NewReader(st))
		return resp.StatusCode, refusalOf(resp)
	}
	p := e.sp.cfg.ReceiptsPath
	os.Rename(p, p+".moved")
	if c, code := send(); c != 503 || code != "audit-failed" {
		t.Fatalf("a statement that cannot be written: %d %q, want 503 audit-failed", c, code)
	}
	os.Rename(p+".moved", p)
	if code := read(); code != "" {
		t.Fatalf("a revocation that was not written down counted: %q", code)
	}
	if c, code := send(); c != 200 {
		t.Fatalf("the same statement, sent again: %d %q", c, code)
	}
	if code := read(); code != "consumer-proof" {
		t.Fatalf("a revoked grant: %q, want consumer-proof", code)
	}
	if c, code := send(); c != 400 || code != "bad-statement" {
		t.Fatalf("a statement taken twice: %d %q, want 400 bad-statement", c, code)
	}
}

// A statement waits for the disk on a local swap point too, where a receipt
// does not: fsync on /dev/null fails, so one is refused and the other is not.
func TestStatementIsSyncedOnALocalSwapPoint(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/dev/null refuses fsync on Linux")
	}
	e := newEnv(t, okUp(t), gkeys(), map[string]any{"receipts": map[string]any{"path": "/dev/null", "key_hex": strings.Repeat("00", 32)}})
	if resp, _ := e.do(t, "GET", "/g.example.com/v1/x", bearer(e.handle("G_KEY")), nil); resp.StatusCode != 200 {
		t.Fatalf("a local request, whose receipt need not wait for the disk: %d %q", resp.StatusCode, refusalOf(resp))
	}
	st := signJSON(t, e.cust, map[string]any{"typ": "sti-revocation+jwt", "alg": "ES256"},
		map[string]any{"iss": "https://custodian.example", "aud": e.sp.cfg.Audience, "iat": e.sp.now(), "seq": 1, "revoked": []string{"x"}})
	if resp, _ := e.do(t, "POST", "/.well-known/stand-in/statements", nil, strings.NewReader(st)); resp.StatusCode != 503 {
		t.Fatalf("a statement that did not reach the disk: got %d %q, want 503 audit-failed", resp.StatusCode, refusalOf(resp))
	}
}

// An upstream that dies mid-body does not look complete to the agent, and
// interim 1xx answers are skipped.
func TestUpstreamShortBodyAndInterim(t *testing.T) {
	up := rawUpstream(t, func(c net.Conn) {
		r := readReq(c)
		if r != nil && r.URL.Path == "/g.example.com/short" {
			c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n" + strings.Repeat("a", 5000)))
		} else {
			c.Write([]byte("HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"))
		}
		c.Close()
	})
	e := newEnv(t, up, gkeys(), nil)
	req, _ := http.NewRequest("GET", e.url+"/g.example.com/short", nil)
	req.Header.Set("Authorization", "Bearer "+e.handle("G_KEY"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, rerr := io.ReadAll(resp.Body); rerr == nil {
		t.Fatal("a cut upstream body ended cleanly")
	}
	resp, b := e.do(t, "GET", "/g.example.com/hints", bearer(e.handle("G_KEY")), nil)
	if resp.StatusCode != 200 || string(b) != "hello" {
		t.Fatalf("103 then 200: %d", resp.StatusCode)
	}
}

// A request head that never ends is dropped after headerTimeout.
func TestSlowHeadIsDropped(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), nil)
	c, _ := net.Dial("tcp", e.ln.Addr().String())
	defer c.Close()
	c.Write([]byte("GET /.well-known/stand-in HTTP/1.1\r\nX-A: "))
	c.SetReadDeadline(time.Now().Add(headerTimeout + 5*time.Second))
	t0 := time.Now()
	got, _ := io.ReadAll(c) // a 400, then the close
	if el := time.Since(t0); el > headerTimeout+3*time.Second || len(got) > 0 && !bytes.HasPrefix(got, []byte("HTTP/1.1 400")) {
		t.Fatalf("a head that never ends: %d bytes after %v", len(got), el)
	}
}

// Concurrent charges and clock writes stay in one rolling rate window.
func TestParallelLimits(t *testing.T) {
	e := newEnv(t, okUp(t), []keyCfg{
		{"name": "QUOTA_KEY", "locations": []string{"https://quota.example.com"}, "limits": map[string]any{"quota": 50}},
		{"name": "RATE_KEY", "locations": []string{"https://rate.example.com"}, "limits": map[string]any{"per_minute": 40}},
	}, nil)
	const requests, workers = 200, 64 // more simultaneous callers than either limit, within the loopback listen backlog
	const fixtureTime = 1_800_000_000
	for _, c := range []struct {
		name, host, refusal string
		want                int64
	}{{"QUOTA_KEY", "quota.example.com", "quota", 50}, {"RATE_KEY", "rate.example.com", "rate-limited", 40}} {
		var forwarded, refused atomic.Int64
		var wg sync.WaitGroup
		// Workers report errors to the test without calling FailNow from another goroutine.
		send := func(method, path string, headers map[string]string, body io.Reader) *http.Response {
			resp, err := e.request(method, path, headers, body)
			if err != nil {
				t.Errorf("%s transport: %v", c.name, err)
				return nil
			}
			_, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Errorf("%s reading response: %v", c.name, err)
				return nil
			}
			return resp
		}
		clock := func(now int) {
			if r := send("POST", "/.sti-test/clock", nil, strings.NewReader(fmt.Sprintf(`{"now":%d}`, now))); r != nil && r.StatusCode != 200 {
				t.Errorf("clock update status %d", r.StatusCode)
			}
		}
		clock(fixtureTime)
		h := bearer(e.handle(c.name))
		for worker := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := worker; i < requests; i += workers {
					if i%50 == 0 {
						clock(fixtureTime + i/50)
					}
					resp := send("GET", "/"+c.host+"/x", h, nil)
					if resp == nil {
						continue
					}
					switch {
					case resp.StatusCode == 200:
						forwarded.Add(1)
					case resp.StatusCode == 429 && refusalOf(resp) == c.refusal:
						refused.Add(1)
					default:
						t.Errorf("%s unexpected response %d", c.name, resp.StatusCode)
					}
				}
			}()
		}
		wg.Wait()
		if forwarded.Load() != c.want || refused.Load() != requests-c.want {
			t.Errorf("%s: %d forwarded, %d refused, want %d and %d", c.name, forwarded.Load(), refused.Load(), c.want, requests-c.want)
		}
	}
}

// C27: a value spread over entities padded with 60000 zeros each never
// streams out, and a short padding still passes.
func TestPaddedEntitiesCutTheStream(t *testing.T) {
	v := plantVal(16)
	sc := newScrubber([]*Key{{Name: "K", value: secret(v)}})
	run := func(pad int) (out []byte, cut bool) {
		var body []byte
		for _, c := range []byte(v) {
			body = append(body, "&#"...)
			body = append(body, bytes.Repeat([]byte("0"), pad)...)
			body = append(body, fmt.Sprintf("%d;", c)...)
		}
		st := sc.newStream()
		for off := 0; off < len(body) && !cut; off += 32768 {
			end := min(off+32768, len(body))
			var o []byte
			o, cut = st.feed(body[off:end], end == len(body))
			out = append(out, o...)
		}
		return out, cut
	}
	if out, cut := run(60000); !cut || bytes.Contains(decodedView(out), []byte(v)) {
		t.Fatalf("60000 zeros per character: cut=%v", cut)
	}
	once := []byte("&amp;#X" + strings.Repeat("0", 32) + "65;")
	if paddedEntity(once) || !paddedEntity(decodeRound(once)) || !sc.leaks(once) {
		t.Fatal("a padded entity after one round of decoding was not seen")
	}
	if paddedEntity([]byte("&#" + strings.Repeat("0", 31) + "65;")) {
		t.Fatal("31 zeros counted as padding")
	}
}

// C6e: an RFC 2231 multipart name that decodes to _method, or any
// continuation, is an override.
func TestRFC2231MultipartNames(t *testing.T) {
	e := newEnv(t, okUp(t), gkeys(), nil)
	h := e.handle("G_KEY")
	part := func(disp string) string {
		return "--b\r\nContent-Disposition: form-data; " + disp + "\r\n\r\nDELETE\r\n--b--\r\n"
	}
	for disp, want := range map[string]string{
		`name*=utf-8''%5Fmethod`:       "method-override",
		`name*="UTF-8'en'%5f%6Dethod"`: "method-override",
		`name*0="_met"; name*1="hod"`:  "method-override",
		`name * 0 = x`:                 "method-override",
		`name*=utf-8''comment`:         "",
		`name="title"`:                 "",
	} {
		hd := bearer(h)
		hd["Content-Type"] = "multipart/form-data; boundary=b"
		resp, _ := e.do(t, "POST", "/g.example.com/v1/x", hd, strings.NewReader(part(disp)))
		if refusalOf(resp) != want {
			t.Errorf("%s: %q, want %q", disp, refusalOf(resp), want)
		}
	}
}
