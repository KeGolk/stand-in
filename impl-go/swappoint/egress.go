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
	"runtime/debug"
	"strings"
)

// egressEnv lists the variables the Go runtime reads a trust root or a TLS
// setting from. GODEBUG can turn back on old ciphers and signature schemes;
// SSL_CERT_FILE and SSL_CERT_DIR add roots on Linux (systemRoots does not read
// them, but one set says something tried to steer the swap point).
var egressEnv = []string{"GODEBUG", "SSL_CERT_FILE", "SSL_CERT_DIR"}

// oldDefaults lists the GODEBUG settings that put a TLS, certificate or URL
// behaviour back to an old one (Go's internal/godebugs table, go1.27.5 and
// go1.28rc1), each with its old value. A build gets them by default when its
// go.mod names an older Go than the toolchain that builds it, or from a godebug
// or //go:debug line: the 1.0.0 binary, built by go1.27.5 from go 1.24, ran
// with tlssha1=1 (SHA-1 signatures in TLS 1.2), no P-256 ML-KEM and lax URL
// colons; built by go1.28rc1 from go 1.26.0, the package runs with tlsupki=0
// (no revocation check), tlsechgrease=0 and tlssigalgscert=1.
var oldDefaults = map[string]string{
	"tlssha1": "1", "tlsmlkem": "0", "tlssecpmlkem": "0", "tlsrsakex": "1", "tls3des": "1", "tls10server": "1",
	"tlsunsafeekm": "1", "x509sha1": "1", "x509negativeserial": "1", "x509rsacrt": "0", "x509usepolicies": "0",
	"x509usefallbackroots": "1", "urlstrictcolons": "0", "urlmaxqueryparams": "0", "rsa1024min": "0",
	"tlsupki": "0", "tlsechgrease": "0", "tlssigalgscert": "1",
}

// buildDebug returns the GODEBUG defaults this binary was built with, or
// "?" when it holds no build information.
var buildDebug = func() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "?"
	}
	for _, s := range bi.Settings {
		if s.Key == "DefaultGODEBUG" {
			return s.Value
		}
	}
	return ""
}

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
	def := buildDebug()
	if def == "?" {
		return nil, errors.New("this build holds no build information: a swap point that reaches real hosts checks its TLS defaults (section 7.7)")
	}
	for _, kv := range strings.Split(def, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok && oldDefaults[k] == v {
			return nil, errors.New("this build runs with " + kv + " by default: a swap point that reaches real hosts runs with current TLS, certificate and URL defaults (section 7.7)")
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
