package main

// Regression cases for the second research round (2026-10-29), matching
// poc/test/egress.mjs. Each failed against commit 7b00747. Credential-shaped
// strings are built at run time, so this file holds none for a scanner.

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func run62(n int) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = a[int(b[i])%62]
	}
	return string(b)
}

func mintedShapes() []string {
	return []string{"gh" + "p_" + run62(36), "gh" + "s_" + run62(36), "github" + "_pat_" + run62(22) + "_" + run62(59),
		"gl" + "pat-" + run62(20), "xo" + "xb-" + run62(12) + "-" + run62(24), "sk" + "-proj-" + run62(40),
		"sk" + "-ant-api03-" + run62(40), "sk" + "-" + run62(48), "sk" + "_live_" + run62(24), "rk" + "_test_" + run62(24),
		"wh" + "sec_" + run62(32), "AI" + "za" + run62(35), "ya" + "29." + run62(40), "np" + "m_" + run62(36), "h" + "f_" + run62(34),
		"do" + "p_v1_" + strings.Repeat("ab12", 16)}
}

func testScrubber() *Scrubber {
	return newScrubber([]*Key{{Name: "K", value: secret("pv_" + run62(30))}})
}

func TestMintedCredentialsMarked(t *testing.T) {
	sc := testScrubber()
	toks := mintedShapes()
	var fd found
	out, _ := sc.replace([]byte(`{"keys":["`+strings.Join(toks, `","`)+`"]}`), true, &fd)
	kept := 0
	for _, tk := range toks {
		if bytes.Contains(out, []byte(tk)) {
			kept++
		}
	}
	if kept != 0 || bytes.Count(out, credentialMark) != len(toks) || !fd.credential {
		t.Fatalf("%d of %d minted credentials came back; %d marks", kept, len(toks), bytes.Count(out, credentialMark))
	}
	plain := "sk-learn tutorial, ghp_short, AIza, the hf_hub library, npm_config_cache, xoxb-"
	if got := string(sc.scrubAll([]byte(plain))); got != plain {
		t.Fatalf("ordinary text changed: %q", got)
	}
}

func TestMintedCredentialStreamedAtEveryCut(t *testing.T) {
	sc := testScrubber()
	tk := "gl" + "pat-" + run62(24)
	body := []byte(`{"token":"` + tk + `","x":"` + strings.Repeat("y", 300) + `"}`)
	for cut := 1; cut < len(body); cut += 7 {
		st := sc.newStream()
		a, c1 := st.feed(append([]byte(nil), body[:cut]...), false)
		b, c2 := st.feed(append([]byte(nil), body[cut:]...), true)
		if c1 || c2 || bytes.Contains(append(a, b...), []byte(tk)) || !st.found.credential {
			t.Fatalf("cut at %d: the credential came back", cut)
		}
	}
}

func TestPrivateKeyWithheld(t *testing.T) {
	sc := testScrubber()
	body := []byte(`{"key":"-----BEGIN ` + `RSA PRIVATE KEY-----\nMIIEow` + strings.Repeat("A", 400) + `\n-----END RSA PRIVATE KEY-----"}`)
	st := sc.newStream()
	if _, cut := st.feed(body, true); !cut || !st.found.withheld {
		t.Fatal("a private key streamed out")
	}
}

func TestCredentialHeaders(t *testing.T) {
	for _, h := range []string{"set-cookie", "x-subject-token", "x-auth-token", "x-session-id", "x-api-key", "authorization"} {
		if !credentialHeader(h) {
			t.Errorf("%s passes", h)
		}
	}
	for _, h := range []string{"x-request-id", "content-type", "access-control-allow-credentials", "x-ratelimit-remaining", "www-authenticate"} {
		if credentialHeader(h) {
			t.Errorf("%s is dropped", h)
		}
	}
}

func TestUpgradeRefused(t *testing.T) {
	for _, hs := range [][]Header{{{"Upgrade", "websocket"}, {"Connection", "Upgrade"}}, {{"Connection", "keep-alive, upgrade"}}, {{"HTTP2-Settings", "AAMA"}}, {{"Upgrade", "h2c"}}} {
		if !wantsUpgrade(&Request{Headers: hs}) {
			t.Errorf("%v is not seen as an upgrade", hs)
		}
	}
	if wantsUpgrade(&Request{Headers: []Header{{"Connection", "keep-alive"}}}) {
		t.Error("keep-alive is seen as an upgrade")
	}
}

func TestShortValueHoldsLongestCredential(t *testing.T) {
	sc := newScrubber([]*Key{{Name: "K", value: secret(run62(8))}})
	tk := "sk" + "-proj-" + run62(200)
	body := []byte(`{"token":"` + tk + `"}`)
	st := sc.newStream()
	var out []byte
	for i := range body {
		o, cut := st.feed([]byte{body[i]}, i == len(body)-1)
		if cut {
			t.Fatal("cut")
		}
		out = append(out, o...)
	}
	for _, i := range []int{0, 60, 120, 160} {
		if bytes.Contains(out, []byte(tk[i:i+40])) {
			t.Fatalf("part of the credential at %d streamed out", i)
		}
	}
}
