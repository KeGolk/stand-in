//go:build linux

package swappoint

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
)

// rootFiles are the bundles the Linux distributions keep their trust roots
// in, the same list Go's own loader tries, in its order.
var rootFiles = []string{
	"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Gentoo, Arch
	"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL 6
	"/etc/ssl/ca-bundle.pem",                            // openSUSE
	"/etc/pki/tls/cacert.pem",                           // OpenELEC
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
	"/etc/ssl/cert.pem",                                 // Alpine
}

// systemRoots reads the first bundle that is there and that only root can
// change. A bundle a user could write (or reach through a directory a user
// could write) is skipped: the agent runs as a user.
func systemRoots() (*x509.CertPool, error) {
	for _, f := range rootFiles {
		real, err := filepath.EvalSymlinks(f)
		if err != nil || !rootOwned(f) || !rootOwned(real) {
			continue
		}
		b, err := os.ReadFile(real)
		if err != nil {
			continue
		}
		p := x509.NewCertPool()
		if p.AppendCertsFromPEM(b) {
			return p, nil
		}
	}
	return nil, errors.New("no system trust roots that only root can change (section 7.7)")
}
