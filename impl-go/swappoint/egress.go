package swappoint

// Real egress (section 7.7). A config with no harness upstream makes the swap
// point dial the host each decision named, over TLS only, and check the
// certificate for that host against the system's trust roots. Nothing the
// agent can write steers that connection: no proxy is ever used (the dial is
// our own), the roots come from fixed root-owned files (systemRoots), and the
// variables Go would take a trust root or a TLS setting from stop the start.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"syscall"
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

// Test hooks, set only by tests in this package: the roots to trust, where a
// host's connection really goes, and optional DNS lookup override.
var (
	testRoots    *x509.CertPool
	testAddr     func(host string) string
	testLookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
)

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),     // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 link-local & cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),  // the old 6to4 relays (RFC 7526)
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved & broadcast
	netip.MustParsePrefix("2001::/23"),       // protocol assignments; Teredo carries an IPv4 address, 127.0.0.1 too
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4 carries an IPv4 address too
	netip.MustParsePrefix("3fff::/20"),       // documentation
}

// Every public IPv6 address today is in 2000::/3, so only that is taken:
// loopback, private, link-local, multicast, NAT64, IPv4-compatible (::7f00:1)
// and whatever is set aside next are outside it.
var publicIPv6 = netip.MustParsePrefix("2000::/3")

// isPublicIP reports whether ip is a globally routable unicast address.
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) are unmapped first.
func isPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.Zone() != "" || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if ip.Is6() && !publicIPv6.Contains(ip) {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// resolvePublicIPs resolves host and refuses if any returned IP is non-public
// (blocking SSRF and dual-record DNS rebinding).
func resolvePublicIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublicIP(ip) {
			return nil, errors.New("egress refused: non-public address")
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	var ips []netip.Addr
	var err error
	if testLookupIP != nil {
		ips, err = testLookupIP(ctx, host)
	} else {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("egress refused: host resolved to no addresses")
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if !isPublicIP(ip) {
			return nil, errors.New("egress refused: host resolved to non-public address")
		}
		out = append(out, ip.Unmap())
	}
	return out, nil
}

func publicAddrControl(_ string, address string, _ syscall.RawConn) error {
	h, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("egress refused: invalid dial address")
	}
	ip, err := netip.ParseAddr(h)
	if err != nil || !isPublicIP(ip) {
		return errors.New("egress refused: non-public address")
	}
	return nil
}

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
	tlsCfg := &tls.Config{
		ServerName: name, RootCAs: sp.roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
	}
	if testAddr != nil {
		d := &net.Dialer{Timeout: upstreamDial}
		c, err := tls.DialWithDialer(d, "tcp", testAddr(host), tlsCfg)
		if err != nil {
			return nil, "", err
		}
		return c, "", nil
	}
	// Resolve once, refuse any private/loopback/link-local/metadata IP, and dial
	// the validated literal IP directly with a pre-connect Control check so DNS
	// rebinding cannot redirect the connection between lookup and connect.
	ctx, cancel := context.WithTimeout(context.Background(), upstreamDial)
	defer cancel()
	ips, err := resolvePublicIPs(ctx, name)
	if err != nil {
		return nil, "", err
	}
	d := &net.Dialer{Timeout: upstreamDial, Control: publicAddrControl}
	var lastErr error
	for _, ip := range ips {
		addr := net.JoinHostPort(ip.String(), port)
		c, err := tls.DialWithDialer(d, "tcp", addr, tlsCfg)
		if err == nil {
			return c, "", nil
		}
		lastErr = err
	}
	return nil, "", lastErr
}
