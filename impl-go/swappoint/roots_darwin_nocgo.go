//go:build darwin && !cgo

package swappoint

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
)

// systemRoots reads macOS's root-owned system certificate bundle when built
// without cgo (section 7.7). User trust settings and keychains are never read.
func systemRoots() (*x509.CertPool, error) {
	const f = "/etc/ssl/cert.pem"
	real, err := filepath.EvalSymlinks(f)
	if err != nil || !rootOwned(f) || !rootOwned(real) {
		return nil, errors.New("no root-owned macOS system certificate bundle (section 7.7)")
	}
	b, err := os.ReadFile(real)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New("macOS system certificate bundle held no readable roots (section 7.7)")
	}
	return p, nil
}
