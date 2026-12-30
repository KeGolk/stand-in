package swappoint

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math"
	"net/url"
	"strings"
	"testing"
)

// A token URL this implementation takes, the reference takes too; one the
// reference takes and this refuses differs only in its host (this is
// stricter on hosts).
func FuzzTokenURL(f *testing.F) {
	for _, s := range []string{"https://token.example/oauth/token", "https://t.example", "https://T.example/", "https://t.example:443/", "https://t.example:0443/",
		"https://t.example:8443/x?y=1", "https://t.example./", "https://127.1/", "https://127.0.0.1/", "https://u:p@t.example/", "https://t.example/a#b",
		"https://t.example/a/./b", "https://t.example/a/%2E%2e/b", "https://t.example/a?'", "https://t.example/a'", "https://t.example/a{", "https://t.example/a?{",
		"http://t.example/", "https://t_e.example/", "https://xn--nxasmq6b.example/", "https://xn--0/", "https://[::1]/token", "https://[::ffff:7f00:1]/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, u string) {
		var want bool
		ask(t, map[string]any{"op": "tokenurl", "url": u}, &want)
		host, target, got := tokenURL(u)
		if got && (!want || "https://"+host+target != u) {
			t.Fatalf("tokenURL(%q): this takes it as %q %q, the reference %v", u, host, target, want)
		}
		// The same both ways, hosts included: an IPv6 literal, _ or punycode
		// is refused by both (16.15, 2026-12-10).
		if want && !got {
			t.Fatalf("tokenURL(%q): the reference takes it, this refuses it", u)
		}
	})
}

// A token endpoint's answer reads the same here as in the reference, except
// a GitHub expires_at this cannot parse as RFC 3339, which it refuses.
func FuzzTokenOf(f *testing.F) {
	for _, s := range []string{`{"access_token":"mt_1","expires_in":3600}`, `{"access_token":"mt_1","expires_in":3600.0,"refresh_token":"rt_2"}`,
		`{"access_token":"mt 1"}`, `{"access_token":"mt_1","expires_in":"60"}`, `{"access_token":"mt_1","refresh_token":null}`, `{"access_token":"mt_1","expires_in":1e400}`,
		`{"token":"ghs_1","expires_at":"2026-10-29T12:00:00Z"}`, `{"token":"ghs_1","expires_at":"soon"}`, `{"success":true,"result":{"value":"cf_1"}}`,
		`{"result":[1]}`, `[]`, `"x"`, `null`, `{"access_token":"mt_1","expires_in":999999}`} {
		f.Add(s, uint8(0))
		f.Add(s, uint8(2))
		f.Add(s, uint8(4))
	}
	kinds := []string{"oauth_refresh", "oauth_client_credentials", "oauth_jwt_bearer", "github_app", "cloudflare_child"}
	f.Fuzz(func(t *testing.T, text string, kind uint8) {
		mt := &MintSite{Kind: kinds[int(kind)%len(kinds)]}
		const now = 1.7616e9
		var want *struct {
			Token   string  `json:"token"`
			Life    float64 `json:"life"`
			Refresh *string `json:"refresh"`
		}
		ask(t, map[string]any{"op": "tokenof", "kind": mt.Kind, "text": b64([]byte(text)), "now": now}, &want)
		tok, life, refresh, ok := tokenOf(mt, []byte(text), now)
		if !ok {
			var j map[string]any
			if want != nil && !(mt.Kind == "github_app" && json.Unmarshal([]byte(text), &j) == nil && j["expires_at"] != nil) {
				t.Fatalf("tokenOf(%s, %q): the reference reads %+v, this refuses", mt.Kind, text, *want)
			}
			return
		}
		if want == nil || want.Token != tok || math.Abs(want.Life-life) > 1e-3 || (refresh == nil) != (want.Refresh == nil) || refresh != nil && *refresh != *want.Refresh {
			t.Fatalf("tokenOf(%s, %q): the reference reads %+v, this %q %v %v", mt.Kind, text, want, tok, life, refresh)
		}
	})
}

func TestMintPolicy(t *testing.T) {
	good := map[string]any{"kind": "oauth_client_credentials", "token_url": "https://token.example/oauth/client", "client_id": "c"}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	if _, err := parseMint(good); err != nil {
		t.Fatal(err)
	}
	for what, m := range map[string]any{
		"an unknown kind": with("kind", "oauth_magic"), "an unknown member": with("scope", "x"), "no client_id": with("client_id", nil),
		"a long client_id": with("client_id", strings.Repeat("c", 257)), "an empty body": with("body", ""), "an http token_url": with("token_url", "http://token.example/x"),
		"a github body that is a list":        map[string]any{"kind": "github_app", "token_url": "https://t.example/x", "client_id": "1", "body": "[1]"},
		"a cloudflare body that is an object": map[string]any{"kind": "cloudflare_child", "token_url": "https://t.example/x", "body": "{}"},
		"a cloudflare body that is empty":     map[string]any{"kind": "cloudflare_child", "token_url": "https://t.example/x", "body": "[]"},
		"not an object":                       "x",
	} {
		if _, err := parseMint(m); err == nil {
			t.Fatalf("took %s", what)
		}
	}
	gh := &MintSite{Kind: "github_app"}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	for what, v := range map[string]string{
		"no PEM": "not a key at all", "a 1024-bit key": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)})),
		"a public key": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "a broken PKCS#8 key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
	} {
		if _, err := mintKeyPolicy(gh, v); err == nil {
			t.Fatalf("a GitHub App key took %s", what)
		}
	}
	if _, err := mintKeyPolicy(&MintSite{Kind: "cloudflare_child"}, "cf\r\nx-evil: 1"); err == nil {
		t.Fatal("a cloudflare_child value with a line break was taken")
	}
	if _, err := parseSite(map[string]any{"query": "key", "mint": good}, "K"); err == nil {
		t.Fatal("a query site took a mint")
	}
	if _, err := parseSite(map[string]any{"sigv4": map[string]any{"access_key_id": "AKIAIOSFODNN7EXAMPL0", "region": "r", "service": "s"}, "mint": good}, "K"); err == nil {
		t.Fatal("a SigV4 site took a mint")
	}
}

// The form values escape what encodeURIComponent keeps but a form reader may
// not: ! ' ( ) *.
func TestTokenRequestForm(t *testing.T) {
	k := &Key{Name: "K", value: secret("a b+c!'()*&=%"), Site: Site{Mint: &MintSite{Kind: "oauth_client_credentials", ClientID: "id", Body: "read write", HasBody: true}}}
	hs, body, err := tokenRequest(k, 1.7616e9)
	if err != nil || len(hs) != 1 || hs[0] != formType {
		t.Fatal(hs, err)
	}
	if strings.ContainsAny(string(body), "!'()* ") {
		t.Fatalf("unescaped: %s", body)
	}
	f, err := url.ParseQuery(string(body))
	if err != nil || f.Get("client_secret") != string(k.value) || f.Get("scope") != "read write" || f.Get("grant_type") != "client_credentials" {
		t.Fatalf("form %s reads %v", body, f)
	}
}
