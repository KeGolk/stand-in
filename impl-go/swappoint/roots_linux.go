package swappoint

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"syscall"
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

// rootOwned says whether p and every directory above it belong to root and
// are not writable by group or others. A symlink is judged by its owner; its
// target is checked on its own.
func rootOwned(p string) bool {
	p = filepath.Clean(p)
	if !filepath.IsAbs(p) {
		return false
	}
	for {
		fi, err := os.Lstat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return false
		}
		if fi.Mode()&os.ModeSymlink == 0 && fi.Mode().Perm()&0o022 != 0 {
			return false
		}
		if p == "/" {
			return true
		}
		p = filepath.Dir(p)
	}
}
