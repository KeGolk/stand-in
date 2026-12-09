package swappoint

// SigV4 sites (section 5.2), against the botocore vectors in
// poc/test/sigv4-vectors.json (a made-up key, a fixed time).

import (
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
)

type v4Vectors struct {
	AccessKeyID string `json:"access_key_id"`
	Secret      string `json:"test_secret"`
	When        string `json:"when"`
	Cases       []struct {
		Service, Region, Method, URL, Body string
		Headers                            map[string]string
		Signed                             map[string]string
	}
}

func loadV4(t *testing.T) v4Vectors {
	b, err := os.ReadFile("../../poc/test/sigv4-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v v4Vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSigV4Vectors(t *testing.T) {
	v := loadV4(t)
	for _, c := range v.Cases {
		u, _ := url.Parse(c.URL)
		target := strings.TrimPrefix(c.URL, "https://"+u.Host)
		want := c.Signed["Authorization"]
		sh := strings.Split(strings.SplitN(strings.SplitN(want, "SignedHeaders=", 2)[1], ",", 2)[0], ";")
		sign := map[string]bool{}
		for _, s := range sh {
			sign[s] = true
		}
		var hs []Header
		for n, x := range c.Headers {
			hs = append(hs, Header{n, x})
		}
		hs = append(hs, Header{"X-Amz-Date", c.Signed["X-Amz-Date"]})
		if x, ok := c.Signed["X-Amz-Content-SHA256"]; ok {
			hs = append(hs, Header{"X-Amz-Content-SHA256", x})
		}
		got := signV4(c.Method, u.Host, target, hs, []byte(c.Body), &SigV4Site{v.AccessKeyID, c.Region, c.Service}, v.Secret, v.When, sign)
		if got != want {
			t.Errorf("%s %s: signature differs", c.Service, c.Method)
		}
		if !canonicalTarget(target) {
			t.Errorf("%s: target not canonical", c.Service)
		}
	}
	for _, p := range []string{"/b/a%2a", "/b/a*b", "/b/%7Euser", "/b/x?=1", "/b/x?a=%e2%82%ac"} {
		if canonicalTarget(p) {
			t.Errorf("%s is canonical", p)
		}
	}
	if !canonicalTarget("/b/x?a=%E2%82%AC&b=") {
		t.Error("a canonical target refused")
	}
}
