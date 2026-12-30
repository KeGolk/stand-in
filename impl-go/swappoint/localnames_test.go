package swappoint

import (
	"net/http"
	"path/filepath"
	"testing"
)

// A local swap point answers only at its own address, and at the names
// local_names gives it (section 7.1, 2026-12-22).
func TestLocalNames(t *testing.T) {
	key := func() []keyCfg {
		return []keyCfg{{"name": "K", "locations": []string{"https://k.example.com"}}}
	}
	e := newEnv(t, "http://127.0.0.1:1", key(), map[string]any{"local_names": []string{"gate.test", "other.test:9000"}})
	port := e.ln.Addr().String()[len("127.0.0.1:"):]
	for _, c := range []struct {
		host, origin string
		want         int
	}{
		{"127.0.0.1:" + port, "", 200}, {"gate.test:" + port, "", 200}, {"GATE.test:" + port, "", 200}, {"other.test:9000", "", 200},
		{"gate.test:" + port, "http://gate.test:" + port, 200}, {"127.0.0.1:" + port, "http://other.test:9000", 200},
		{"gate.test", "", 403}, {"gate.test:9000", "", 403}, {"other.test:" + port, "", 403}, {"a.gate.test:" + port, "", 403}, {"gate.test.:" + port, "", 403},
		{"gate.test:" + port, "https://gate.test:" + port, 403}, {"gate.test:" + port, "http://page.example", 403},
	} {
		req, err := http.NewRequest("GET", e.url+"/.well-known/stand-in", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = c.host
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		r, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != c.want {
			t.Errorf("Host %q, Origin %q: got %d, want %d", c.host, c.origin, r.StatusCode, c.want)
		}
	}

	config := func(names any, relay bool) error {
		_, err := configFrom(map[string]any{
			"audience": "https://a.gate.example", "relay": relay, "local_names": names, "keys": []any{},
			"custodian": map[string]any{"id": "https://c.example", "jwk": jwkMap(custodianKey(t).pub)},
			"receipts":  map[string]any{"path": filepath.Join(t.TempDir(), "r.jsonl"), "key_hex": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"},
		})
		return err
	}
	many := make([]any, 17)
	for i := range many {
		many[i] = "gate.test"
	}
	if err := config([]any{"gate.test"}, false); err != nil {
		t.Fatalf("a good name does not start: %v", err)
	}
	for _, bad := range []any{"gate.test", nil, []any{7}, []any{""}, []any{"Gate.test"}, []any{"gate.test/"}, []any{"http://gate.test"}, []any{"gate.test:443"}, []any{"gate.test:0"}, []any{"gate.test:99999"}, []any{"*"}, []any{"*.test"}, []any{"gate .test"}, many} {
		if config(bad, false) == nil {
			t.Errorf("local_names %v starts", bad)
		}
	}
	if config([]any{"gate.test"}, true) == nil {
		t.Error("a relay starts with local_names")
	}
}
