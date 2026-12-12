//go:build !linux && !darwin && !windows

package swappoint

import (
	"crypto/x509"
	"errors"
)

// systemRoots: unsupported OS fallback (section 7.7).
func systemRoots() (*x509.CertPool, error) {
	return nil, errors.New("real egress system root loader is not implemented for this OS (section 7.7)")
}
