package swappoint

// Benchmarks for REPORT.md: go test -run XXX -bench . -benchtime 2s
// The before numbers came from the same benchmarks on the code before the gap
// review fixes.

import (
	"bytes"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func seedProof(e *env, j string) { e.sp.proofs.use(j, e.sp.now()) }

func runDecide(e *env, req *Request) *refusal {
	_, ref := e.sp.decide(&dec{req: req, method: req.Method, bodySHA: sha256hex(req.Body)})
	return ref
}

func tenKeys(n int) []keyCfg {
	var ks []keyCfg
	for i := 0; i < n; i++ {
		ks = append(ks, keyCfg{"name": fmt.Sprintf("KEY_%d", i), "locations": []string{fmt.Sprintf("https://api%d.example.com", i)},
			"actions": []string{"GET", "POST"}, "paths": []string{"/v1/"}, "limits": map[string]any{"per_minute": 1000000000}})
	}
	return ks
}

func localReq(e *env, body []byte) *Request {
	return &Request{Method: "POST", Target: "/api5.example.com/v1/items?limit=10", Proto: "HTTP/1.1",
		Headers: []Header{{"Host", "127.0.0.1"}, {"Authorization", "Bearer " + e.handle("KEY_5")}, {"Content-Type", "application/json"},
			{"User-Agent", "bench/1.0"}, {"Accept", "application/json"}},
		Body: body}
}

var jsonBody2K = []byte(`{"title":"` + strings.Repeat("hello world ", 160) + `","n":1,"tags":["a","b","c"]}`)

func BenchmarkDecideLocalAllowed10Keys(b *testing.B) {
	e := newEnv(b, "http://127.0.0.1:9", tenKeys(10), nil)
	req := localReq(e, jsonBody2K)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ref := runDecide(e, req); ref != nil {
			b.Fatal(ref.code)
		}
	}
}

func BenchmarkDecideLocalNoBody10Keys(b *testing.B) {
	e := newEnv(b, "http://127.0.0.1:9", tenKeys(10), nil)
	req := localReq(e, nil)
	req.Method = "GET"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ref := runDecide(e, req); ref != nil {
			b.Fatal(ref.code)
		}
	}
}

func BenchmarkDecideRefused(b *testing.B) {
	e := newEnv(b, "http://127.0.0.1:9", tenKeys(10), nil)
	req := localReq(e, nil)
	req.Target = "/evil.example/v1/items"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		runDecide(e, req)
	}
}

func BenchmarkReceiptWrite(b *testing.B) {
	e := newEnv(b, "http://127.0.0.1:9", tenKeys(10), nil)
	r := &rcpt{method: "GET", host: "api5.example.com", path: "/v1/items?limit=10", consumer: "local", name: "KEY_5", bodySHA: sha256hex(nil)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.sp.writeReceipt(r, "")
	}
}

func BenchmarkDecideRemote1Link(b *testing.B) {
	e := newEnv(b, "http://127.0.0.1:9", gkeys(), nil)
	holder, _ := newPrivKey()
	g := rootGrant(b, e, holder, grantOpts{})
	h := e.handle("G_KEY")
	proofs := make([]string, b.N)
	for i := range proofs {
		proofs[i] = proof(b, e, holder, "GET", e.sp.cfg.PublicURL+"/g.example.com/v1/x", "/g.example.com/v1/x", g, nil, "")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := &Request{Method: "GET", Target: "/g.example.com/v1/x", Headers: []Header{{"Authorization", "Bearer " + h}, {"STI-Grant", g}, {"DPoP", proofs[i]}}}
		if ref := runDecide(e, req); ref != nil {
			b.Fatal(ref.code)
		}
	}
}

func scrubKeys(n int) []*Key {
	var ks []*Key
	for i := 0; i < n; i++ {
		ks = append(ks, &Key{Name: fmt.Sprintf("K%d", i), value: secret(randBase62(40))})
	}
	return ks
}

// timingKeys gives each benchmark the same synthetic values. The one-key
// workload uses the first key in the fifty-key workload.
func timingKeys(n int) []*Key {
	const chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	r := rand.New(rand.NewSource(1))
	keys := make([]*Key, n)
	for i := range keys {
		var value [40]byte
		for j := range value {
			value[j] = chars[r.Intn(len(chars))]
		}
		keys[i] = &Key{Name: fmt.Sprintf("K%d", i), value: secret(value[:])}
	}
	return keys
}

func textMB(escDense bool) []byte {
	r := rand.New(rand.NewSource(1))
	var b bytes.Buffer
	words := []string{"lorem", "ipsum", "dolor", "sit", "amet", "consectetur", "adipiscing", "elit"}
	for b.Len() < 1<<20 {
		if escDense {
			b.WriteString(`{"k":"` + words[r.Intn(len(words))] + `\né&amp;%20"},`)
		} else {
			b.WriteString(words[r.Intn(len(words))])
			b.WriteByte(' ')
		}
	}
	return b.Bytes()[:1<<20]
}

func benchStream(b *testing.B, nkeys int, data []byte) {
	sc := newScrubber(timingKeys(nkeys))
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st := sc.newStream()
		for off := 0; off < len(data); off += 32768 {
			end := off + 32768
			if end > len(data) {
				end = len(data)
			}
			if _, cut := st.feed(data[off:end], end == len(data)); cut {
				b.Fatal("cut")
			}
		}
	}
}

func BenchmarkStream1MB_1Key(b *testing.B)           { benchStream(b, 1, textMB(false)) }
func BenchmarkStream1MB_10Keys(b *testing.B)         { benchStream(b, 10, textMB(false)) }
func BenchmarkStream1MB_50Keys(b *testing.B)         { benchStream(b, 50, textMB(false)) }
func BenchmarkStream1MB_EscDense50Keys(b *testing.B) { benchStream(b, 50, textMB(true)) }
func BenchmarkStream1MB_NUL1Key(b *testing.B)        { benchStream(b, 1, make([]byte, 1<<20)) }

func BenchmarkScrubAll1MB_10Keys(b *testing.B) {
	sc := newScrubber(timingKeys(10))
	data := textMB(false)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sc.scrubAll(data)
	}
}

func BenchmarkScrubHeader(b *testing.B) {
	sc := newScrubber(timingKeys(10))
	v := "application/json; charset=utf-8"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sc.scrubHeader(v)
	}
}

func BenchmarkDecideRemote1LinkParallel(b *testing.B) {
	e := newEnv(b, "http://127.0.0.1:9", gkeys(), nil)
	holder, _ := newPrivKey()
	g := rootGrant(b, e, holder, grantOpts{})
	h := e.handle("G_KEY")
	proofs := make([]string, b.N)
	for i := range proofs {
		proofs[i] = proof(b, e, holder, "GET", e.sp.cfg.PublicURL+"/g.example.com/v1/x", "/g.example.com/v1/x", g, nil, "")
	}
	var idx int64 = -1
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := atomic.AddInt64(&idx, 1)
			req := &Request{Method: "GET", Target: "/g.example.com/v1/x", Headers: []Header{{"Authorization", "Bearer " + h}, {"STI-Grant", g}, {"DPoP", proofs[i]}}}
			if ref := runDecide(e, req); ref != nil {
				b.Error(ref.code)
			}
		}
	})
}

func BenchmarkEndToEnd2KB(b *testing.B) {
	up := upstreamServer(b, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(jsonBody2K)
	})
	e := newEnv(b, up, tenKeys(10), nil)
	h := e.handle("KEY_5")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.do(b, "POST", "/api5.example.com/v1/items", map[string]string{"Authorization": "Bearer " + h, "Content-Type": "application/json"}, bytes.NewReader(jsonBody2K))
	}
}

func BenchmarkDirect2KB(b *testing.B) {
	up := upstreamServer(b, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(jsonBody2K)
	})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequest("POST", up+"/v1/items", bytes.NewReader(jsonBody2K))
		resp, _ := noRedirect.Do(req)
		resp.Body.Close()
	}
}

func BenchmarkDecideRemote1Link_60kProofs(b *testing.B) {
	e := newEnv(b, "http://127.0.0.1:9", gkeys(), nil)
	for i := 0; i < 60000; i++ {
		seedProof(e, fmt.Sprintf("j%d", i))
	}
	holder, _ := newPrivKey()
	g := rootGrant(b, e, holder, grantOpts{})
	h := e.handle("G_KEY")
	proofs := make([]string, b.N)
	for i := range proofs {
		proofs[i] = proof(b, e, holder, "GET", e.sp.cfg.PublicURL+"/g.example.com/v1/x", "/g.example.com/v1/x", g, nil, "")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := &Request{Method: "GET", Target: "/g.example.com/v1/x", Headers: []Header{{"Authorization", "Bearer " + h}, {"STI-Grant", g}, {"DPoP", proofs[i]}}}
		if ref := runDecide(e, req); ref != nil {
			b.Fatal(ref.code)
		}
	}
}
