package swappoint

// Real egress (section 7.7): with no harness upstream the swap point dials the
// named host over TLS and checks its certificate for that host. Each test
// plants a random value and checks that nothing but the right host ever got
// it. Values are never printed.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "stand-in test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	p := x509.NewCertPool()
	p.AddCert(c)
	return &testCA{c, k, p}
}

// leaf makes a server certificate for the given DNS names.
func (ca *testCA) leaf(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// seen records what reached a test server, so a test can ask whether the
// value did.
type seen struct {
	mu    sync.Mutex
	reqs  []*http.Request
	bytes bytes.Buffer
}

func (s *seen) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.reqs) }
func (s *seen) holds(v string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if bytes.Contains(s.bytes.Bytes(), []byte(v)) {
		return true
	}
	for _, r := range s.reqs {
		for _, vs := range r.Header {
			for _, x := range vs {
				if strings.Contains(x, v) {
					return true
				}
			}
		}
		if strings.Contains(r.URL.String(), v) {
			return true
		}
	}
	return false
}

// tlsUpstream serves HTTPS with cert on loopback and answers "ok".
func tlsUpstream(t *testing.T, cert tls.Certificate) (string, *seen) {
	t.Helper()
	s := &seen{}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, r)
		s.mu.Unlock()
		w.Write([]byte("ok"))
	}), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, ErrorLog: log.New(io.Discard, "", 0)}
	srv.SetKeepAlivesEnabled(false)
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String(), s
}

// plainListener records every byte a client sends, speaking nothing back.
func plainListener(t *testing.T) (string, *seen) {
	t.Helper()
	s := &seen{}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				b := make([]byte, 4096)
				for {
					n, err := c.Read(b)
					s.mu.Lock()
					s.bytes.Write(b[:n])
					s.mu.Unlock()
					if err != nil {
						return
					}
					c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), s
}

// cleanEgressEnv unsets, for this test, the variables real egress refuses
// (a cloud container sets SSL_CERT_FILE for its own proxy, for one).
func cleanEgressEnv(t *testing.T) {
	for _, v := range egressEnv {
		if _, set := os.LookupEnv(v); set {
			t.Setenv(v, "")
			os.Unsetenv(v)
		}
	}
}

// realEnv starts a swap point with no harness upstream, trusting roots, with
// every connection going to addr.
func realEnv(t *testing.T, roots *x509.CertPool, addr string, location string) *env {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("real egress is built for Linux so far")
	}
	cleanEgressEnv(t)
	testRoots, testAddr = roots, func(string) string { return addr }
	t.Cleanup(func() { testRoots, testAddr = nil, nil })
	return newEnv(t, "", []keyCfg{{"name": "REAL_KEY", "locations": []string{location}}}, nil)
}

func TestRealEgressReachesTheNamedHost(t *testing.T) {
	ca := newTestCA(t)
	for _, loc := range []string{"https://api.real.example", "https://api.real.example:8443"} {
		addr, up := tlsUpstream(t, ca.leaf(t, "api.real.example"))
		e := realEnv(t, ca.pool, addr, loc)
		host := strings.TrimPrefix(loc, "https://")
		resp, body := e.do(t, "GET", "/"+host+"/v1/items?a=1", bearer(e.handle("REAL_KEY")), nil)
		if resp.StatusCode != 200 || string(body) != "ok" {
			t.Fatalf("%s: got %d", loc, resp.StatusCode)
		}
		if up.count() != 1 {
			t.Fatalf("%s: the host got %d requests", loc, up.count())
		}
		r := up.reqs[0]
		if r.URL.RequestURI() != "/v1/items?a=1" || r.Host != host {
			t.Fatalf("%s: the host got the target %q for host %q", loc, r.URL.RequestURI(), r.Host)
		}
		if r.Header.Get("Authorization") != "Bearer "+e.values["REAL_KEY"] {
			t.Fatalf("%s: the host did not get the value in the site", loc)
		}
	}
}

func TestRealEgressRefusesAnotherHostsCertificate(t *testing.T) {
	ca := newTestCA(t)
	addr, up := tlsUpstream(t, ca.leaf(t, "api.real.example"))
	e := realEnv(t, ca.pool, addr, "https://other.real.example")
	resp, _ := e.do(t, "GET", "/other.real.example/v1/items", bearer(e.handle("REAL_KEY")), nil)
	if resp.StatusCode != 502 || up.count() != 0 || up.holds(e.values["REAL_KEY"]) {
		t.Fatalf("a certificate for another host: got %d, %d requests reached it", resp.StatusCode, up.count())
	}
}

func TestRealEgressRefusesAnUntrustedCA(t *testing.T) {
	ca, other := newTestCA(t), newTestCA(t)
	addr, up := tlsUpstream(t, ca.leaf(t, "api.real.example"))
	e := realEnv(t, other.pool, addr, "https://api.real.example")
	resp, _ := e.do(t, "GET", "/api.real.example/v1/items", bearer(e.handle("REAL_KEY")), nil)
	if resp.StatusCode != 502 || up.count() != 0 {
		t.Fatalf("an untrusted CA: got %d, %d requests reached it", resp.StatusCode, up.count())
	}
}

func TestRealEgressNeverFallsBackToPlainHTTP(t *testing.T) {
	ca := newTestCA(t)
	addr, up := plainListener(t)
	e := realEnv(t, ca.pool, addr, "https://api.real.example")
	resp, _ := e.do(t, "GET", "/api.real.example/v1/items", bearer(e.handle("REAL_KEY")), nil)
	if resp.StatusCode != 502 || up.holds(e.values["REAL_KEY"]) || up.holds("GET /") {
		t.Fatalf("a plain-HTTP host: got %d, or the request went in the clear", resp.StatusCode)
	}
}

func TestRealEgressTakesNoProxyFromTheEnvironment(t *testing.T) {
	ca := newTestCA(t)
	proxy, via := plainListener(t)
	for _, v := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "ALL_PROXY"} {
		t.Setenv(v, "http://"+proxy)
	}
	addr, up := tlsUpstream(t, ca.leaf(t, "api.real.example"))
	e := realEnv(t, ca.pool, addr, "https://api.real.example")
	resp, _ := e.do(t, "GET", "/api.real.example/v1/items", bearer(e.handle("REAL_KEY")), nil)
	time.Sleep(50 * time.Millisecond)
	if resp.StatusCode != 200 || up.count() != 1 || via.bytes.Len() != 0 {
		t.Fatalf("with a proxy in the environment: got %d, the proxy got %d bytes", resp.StatusCode, via.bytes.Len())
	}
}

func TestRealEgressRefusesToStartWithTLSSettingsInTheEnvironment(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real egress is built for Linux so far")
	}
	cleanEgressEnv(t)
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(bundle, []byte("not a bundle"), 0600)
	for _, kv := range [][2]string{{"SSL_CERT_FILE", bundle}, {"SSL_CERT_DIR", filepath.Dir(bundle)}, {"GODEBUG", "standintest=1"}} {
		t.Run(kv[0], func(t *testing.T) {
			t.Setenv(kv[0], kv[1])
			defer os.Unsetenv(kv[0])
			cfg := &Config{}
			if _, err := newSwapPoint(cfg); err == nil || !strings.Contains(err.Error(), kv[0]) {
				t.Fatalf("started with %s set (err %v)", kv[0], err)
			}
		})
	}
	// The control: the same start with none of them set.
	if _, err := egressReady(); err != nil {
		t.Fatalf("a clean environment: %v", err)
	}
}
