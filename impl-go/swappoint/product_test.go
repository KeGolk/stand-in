package swappoint

// The product API (policy.go): a policy holds nothing secret, values come from
// the vault, every receipt is synced. Values are random and never printed.

import (
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type mapVault struct {
	vals map[string][]byte
	rk   []byte
}

func (v mapVault) Value(n string) ([]byte, error) {
	if b, ok := v.vals[n]; ok {
		return b, nil
	}
	return nil, errors.New("no such key")
}
func (v mapVault) ReceiptKey() ([]byte, error) { return v.rk, nil }

func testPolicy(t *testing.T, receipts string, edit func(map[string]any)) []byte {
	m := map[string]any{"stand_in_policy": 1, "audience": "http://127.0.0.1:8899",
		"receipts": map[string]any{"path": receipts},
		"keys":     []any{map[string]any{"name": "REAL_KEY", "locations": []string{"https://api.real.example"}}}}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func vaultFor(val string) mapVault {
	return mapVault{vals: map[string][]byte{"REAL_KEY": []byte(val)}, rk: []byte(randBase62(40))}
}

func TestPolicyTakesItsValuesFromTheVault(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real egress is built for Linux so far")
	}
	cleanEgressEnv(t)
	ca := newTestCA(t)
	addr, up := tlsUpstream(t, ca.leaf(t, "api.real.example"))
	testRoots, testAddr = ca.pool, func(string) string { return addr }
	t.Cleanup(func() { testRoots, testAddr = nil, nil })
	val := plantVal(32)
	c, err := ParsePolicy(testPolicy(t, filepath.Join(t.TempDir(), "r.jsonl"), nil), vaultFor(val))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	sp, err := New(c)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sp.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go sp.Serve(ln)
	e := &env{sp: sp, url: "http://" + ln.Addr().String()}
	resp, _ := e.do(t, "GET", "/api.real.example/v1/items", bearer(e.handle("REAL_KEY")), nil)
	if resp.StatusCode != 200 || up.count() != 1 || up.reqs[0].Header.Get("Authorization") != "Bearer "+val {
		t.Fatalf("got %d, %d requests, or the host did not get the vault's value", resp.StatusCode, up.count())
	}
}

func TestPolicyHoldsNothingSecretAndNothingOfTheHarness(t *testing.T) {
	cleanEgressEnv(t)
	r := filepath.Join(t.TempDir(), "r.jsonl")
	key := func(f func(map[string]any)) func(map[string]any) {
		return func(m map[string]any) { f(m["keys"].([]any)[0].(map[string]any)) }
	}
	for what, edit := range map[string]func(map[string]any){
		"a value in a key":         key(func(k map[string]any) { k["value"] = plantVal(32) }),
		"a receipt key":            func(m map[string]any) { m["receipts"].(map[string]any)["key_hex"] = strings.Repeat("ab", 32) },
		"the harness upstream":     func(m map[string]any) { m["upstream"] = "http://127.0.0.1:9" },
		"test routes":              func(m map[string]any) { m["test_control"] = true },
		"the harness marker":       func(m map[string]any) { m["standin_harness"] = 1 },
		"an unknown member":        func(m map[string]any) { m["proxy"] = "http://127.0.0.1:9" },
		"no policy marker":         func(m map[string]any) { delete(m, "stand_in_policy") },
		"a key the vault lacks":    key(func(k map[string]any) { k["name"] = "OTHER_KEY" }),
		"an unknown receipts part": func(m map[string]any) { m["receipts"].(map[string]any)["sync"] = false },
	} {
		if _, err := ParsePolicy(testPolicy(t, r, edit), vaultFor(plantVal(32))); err == nil {
			t.Errorf("a policy with %s was taken", what)
		}
	}
	short := vaultFor(plantVal(32))
	short.rk = short.rk[:16]
	if _, err := ParsePolicy(testPolicy(t, r, nil), short); err == nil {
		t.Error("a receipt key under 32 bytes was taken")
	}
	// The control: the same policy, as written.
	if _, err := ParsePolicy(testPolicy(t, r, nil), vaultFor(plantVal(32))); err != nil {
		t.Fatalf("a good policy: %v", err)
	}
}

func TestPolicySyncsEveryReceiptBeforeTheRequestLeaves(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/dev/null refuses fsync on Linux")
	}
	cleanEgressEnv(t)
	testRoots = newTestCA(t).pool
	t.Cleanup(func() { testRoots = nil })
	// fsync on /dev/null fails (EINVAL): a synced log stops the request.
	c, err := ParsePolicy(testPolicy(t, "/dev/null", nil), vaultFor(plantVal(32)))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	if !c.SyncReceipts {
		t.Fatal("a policy does not sync its receipts")
	}
	sp, err := New(c)
	if err != nil {
		t.Skipf("this system will not open /dev/null as a log: %v", err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go sp.Serve(ln)
	e := &env{sp: sp, url: "http://" + ln.Addr().String()}
	resp, _ := e.do(t, "GET", "/api.real.example/v1/items", bearer(e.handle("REAL_KEY")), nil)
	if resp.StatusCode != 503 {
		t.Fatalf("a receipt that could not be synced: got %d, want 503 audit-failed", resp.StatusCode)
	}
}
