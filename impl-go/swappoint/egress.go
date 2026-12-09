package swappoint

// Real egress (section 7.7). A config with no harness upstream makes the swap
// point dial the host each decision named, over TLS only, and check the
// certificate for that host against the system's trust roots. Nothing the
// agent can write steers that connection: no proxy is ever used (the dial is
// our own), the roots come from fixed root-owned files (systemRoots), and the
// variables Go would take a trust root or a TLS setting from stop the start.

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strings"
)

// egressEnv lists the variables the Go runtime reads a trust root or a TLS
// setting from. GODEBUG can turn back on old ciphers and signature schemes;
// SSL_CERT_FILE and SSL_CERT_DIR add roots on Linux (systemRoots does not read
// them, but one set says something tried to steer the swap point).
var egressEnv = []string{"GODEBUG", "SSL_CERT_FILE", "SSL_CERT_DIR"}

// Test hooks, set only by tests in this package: the roots to trust, and where
// a host's connection really goes.
var (
	testRoots *x509.CertPool
	testAddr  func(host string) string
)

// egressReady checks what real egress needs before the swap point starts.
func egressReady() (*x509.CertPool, error) {
	for _, v := range egressEnv {
		if _, set := os.LookupEnv(v); set {
			return nil, errors.New(v + " is set: a swap point that reaches real hosts takes no trust root or TLS setting from its environment (section 7.7)")
		}
	}
	if testRoots != nil {
		return testRoots, nil
	}
	return systemRoots()
}

// dialOrigin opens the connection for host (a decision's host, with its port
// when the location named one) and says what goes before the target on the
// request line: the harness upstream takes /{host}{target}.
func (sp *SwapPoint) dialOrigin(host string) (net.Conn, string, error) {
	if sp.cfg.Upstream != "" {
		c, err := net.DialTimeout("tcp", sp.cfg.Upstream, upstreamDial)
		return c, "/" + host, err
	}
	if sp.roots == nil {
		return nil, "", errors.New("no trust roots")
	}
	name, port := host, "443"
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, p
	}
	name = strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")
	addr := net.JoinHostPort(name, port)
	if testAddr != nil {
		addr = testAddr(host)
	}
	// The dialer's timeout covers the handshake too. No client certificate,
	// no session tickets kept between hosts, HTTP/1.1 only.
	d := &net.Dialer{Timeout: upstreamDial}
	c, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		ServerName: name, RootCAs: sp.roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		return nil, "", err
	}
	return c, "", nil
}
