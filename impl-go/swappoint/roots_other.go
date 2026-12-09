//go:build !linux

package swappoint

import (
	"crypto/x509"
	"errors"
)

// systemRoots: real egress is built for Linux so far. On macOS and Windows the
// platform verifier also trusts roots a user-level process can add, which
// section 7.7 rules out; until each has its own reader, only the harness
// upstream is offered there.
func systemRoots() (*x509.CertPool, error) {
	return nil, errors.New("real egress is built for Linux so far; this system needs the harness upstream (section 7.7)")
}
