//go:build windows

package swappoint

import (
	"crypto/x509"
	"errors"
	"syscall"
	"unsafe"
)

// Win32 CryptoAPI constants for opening only the Local Machine ROOT store
// (writable only by Administrators/SYSTEM, never the current user's HKCU store).
const (
	certStoreProvSystemW         uintptr = 10
	certSystemStoreLocalMachine  uint32  = 0x00020000
	certStoreReadOnlyFlag        uint32  = 0x00008000
	certStoreOpenExistingFlag    uint32  = 0x00004000
)

// systemRoots reads the Windows Local Machine Trusted Root Certification
// Authorities store directly via CertOpenStore (section 7.7). Current-user
// roots in HKCU are never trusted.
func systemRoots() (*x509.CertPool, error) {
	name, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		return nil, err
	}
	flags := certSystemStoreLocalMachine | certStoreReadOnlyFlag | certStoreOpenExistingFlag
	store, err := syscall.CertOpenStore(certStoreProvSystemW, 0, 0, flags, uintptr(unsafe.Pointer(name)))
	if err != nil {
		return nil, errors.New("cannot open Windows Local Machine ROOT certificate store (section 7.7)")
	}
	defer syscall.CertCloseStore(store, 0)

	pool := x509.NewCertPool()
	loaded := 0
	var prev *syscall.CertContext
	for {
		cur, err := syscall.CertEnumCertificatesInStore(store, prev)
		if err != nil || cur == nil {
			break
		}
		prev = cur
		if cur.EncodedCert == nil || cur.Length == 0 {
			continue
		}
		der := append([]byte(nil), unsafe.Slice(cur.EncodedCert, cur.Length)...)
		if cert, err := x509.ParseCertificate(der); err == nil {
			pool.AddCert(cert)
			loaded++
		}
	}
	if loaded == 0 {
		return nil, errors.New("Windows Local Machine ROOT certificate store held no readable roots (section 7.7)")
	}
	return pool, nil
}
