package main

import (
	"runtime/debug"
	"strings"
	"testing"
)

// The command's own build: whatever Go builds it, a swap point that reaches
// real hosts starts only with current TLS, certificate and URL defaults
// (SPEC 7.7), so the build that ships must have none of the old ones. Built by
// Go 1.28 from go 1.26.0, it had tlsupki=0, tlsechgrease=0 and
// tlssigalgscert=1 until debug_go128.go set them back to today's.
func TestCommandBuildKeepsCurrentTLSDefaults(t *testing.T) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("no build information")
	}
	old := map[string]bool{
		"tlssha1=1": true, "tlsmlkem=0": true, "tlssecpmlkem=0": true, "tlsrsakex=1": true, "tls3des=1": true,
		"tls10server=1": true, "tlsunsafeekm=1": true, "x509sha1=1": true, "x509negativeserial=1": true,
		"x509rsacrt=0": true, "x509usepolicies=0": true, "x509usefallbackroots=1": true, "urlstrictcolons=0": true,
		"urlmaxqueryparams=0": true, "rsa1024min=0": true, "tlsupki=0": true, "tlsechgrease=0": true,
		"tlssigalgscert=1": true,
	}
	for _, s := range bi.Settings {
		if s.Key != "DefaultGODEBUG" {
			continue
		}
		for _, kv := range strings.Split(s.Value, ",") {
			if old[kv] {
				t.Errorf("standin-go built by %s runs with %s by default", bi.GoVersion, kv)
			}
		}
	}
}
