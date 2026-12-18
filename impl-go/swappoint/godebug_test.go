package swappoint

import (
	"runtime/debug"
	"strings"
	"testing"
)

// The settings a build's go.mod or a //go:debug line can turn back to an old
// TLS, certificate or URL behaviour (Go's internal/godebugs table, go1.27.5 and
// go1.28rc1), each with its old value. Kept here apart from the code's own
// list, so the two check each other. Go 1.28 adds four: a build from go 1.26
// by Go 1.28 runs with tlsupki=0 (no UPKI revocation check of server
// certificates), tlsechgrease=0, tlssigalgscert=1, and rsa1024min=0 was there
// all along (RSA keys under 1024 bits accepted).
var oldTLSDefaults = []string{
	"tlssha1=1", "tlsmlkem=0", "tlssecpmlkem=0", "tlsrsakex=1", "tls3des=1", "tls10server=1", "tlsunsafeekm=1",
	"x509sha1=1", "x509negativeserial=1", "x509rsacrt=0", "x509usepolicies=0", "x509usefallbackroots=1",
	"urlstrictcolons=0", "urlmaxqueryparams=0", "rsa1024min=0",
	"tlsupki=0", "tlsechgrease=0", "tlssigalgscert=1",
}

// The 1.0.0 release binary was built by go1.27.5 from a go.mod that said
// go 1.24, so it ran with Go 1.24's defaults: tlssha1=1 (SHA-1 signatures in
// TLS 1.2), no P-256 ML-KEM, and the lax URL colons. The swap point refuses
// GODEBUG in its environment for exactly these, and the build turned them on.
func TestBuildKeepsCurrentTLSDefaults(t *testing.T) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("no build information")
	}
	var def string
	for _, s := range bi.Settings {
		if s.Key == "DefaultGODEBUG" {
			def = s.Value
		}
	}
	for _, kv := range strings.Split(def, ",") {
		for _, old := range oldTLSDefaults {
			if kv == old {
				t.Errorf("this build runs with %s by default (%s, go %s)", kv, bi.GoVersion, bi.Main.Path)
			}
		}
	}
}

// A product that builds on the package can still set one of them in its own
// go.mod; real egress then stops the start, as it does for GODEBUG.
func TestRealEgressRefusesABuildWithOldTLSDefaults(t *testing.T) {
	cleanEgressEnv(t)
	defer func(f func() string) { buildDebug = f }(buildDebug)
	for _, old := range oldTLSDefaults {
		buildDebug = func() string { return "tracebacklabels=0," + old + ",x509sslcertoverrideplatform=0" }
		if _, err := egressReady(); err == nil || !strings.Contains(err.Error(), old) {
			t.Errorf("started with %s in the build's defaults (err %v)", old, err)
		}
	}
	// The controls: the same start with today's defaults, and with a setting
	// that has nothing to do with TLS.
	for _, def := range []string{"", "tracebacklabels=0,x509sslcertoverrideplatform=0", "tlssha1=0,urlstrictcolons=1"} {
		buildDebug = func() string { return def }
		if _, err := egressReady(); err != nil && strings.Contains(err.Error(), "build") {
			t.Errorf("refused %q: %v", def, err)
		}
	}
}
