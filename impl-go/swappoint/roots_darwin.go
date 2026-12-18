//go:build darwin && cgo

package swappoint

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

static int copySystemAnchorCount(CFArrayRef *out) {
	OSStatus st = SecTrustCopyAnchorCertificates(out);
	if (st != errSecSuccess || *out == NULL) {
		return -1;
	}
	return (int)CFArrayGetCount(*out);
}

static CFDataRef copyAnchorDER(CFArrayRef anchors, int idx) {
	SecCertificateRef cert = (SecCertificateRef)CFArrayGetValueAtIndex(anchors, idx);
	if (cert == NULL) {
		return NULL;
	}
	return SecCertificateCopyData(cert);
}
*/
import "C"

import (
	"crypto/x509"
	"errors"
	"unsafe"
)

// systemRoots reads macOS's built-in system anchor certificates via
// SecTrustCopyAnchorCertificates (section 7.7). User and admin trust settings
// and the login keychain are never consulted.
func systemRoots() (*x509.CertPool, error) {
	var anchors C.CFArrayRef
	n := int(C.copySystemAnchorCount(&anchors))
	if n <= 0 || anchors == 0 {
		return nil, errors.New("could not load macOS system anchor certificates (section 7.7)")
	}
	defer C.CFRelease(C.CFTypeRef(anchors))

	pool := x509.NewCertPool()
	loaded := 0
	for i := 0; i < n; i++ {
		data := C.copyAnchorDER(anchors, C.int(i))
		if data == 0 {
			continue
		}
		length := int(C.CFDataGetLength(data))
		ptr := C.CFDataGetBytePtr(data)
		if length > 0 && ptr != nil {
			der := C.GoBytes(unsafe.Pointer(ptr), C.int(length))
			if cert, err := x509.ParseCertificate(der); err == nil {
				pool.AddCert(cert)
				loaded++
			}
		}
		C.CFRelease(C.CFTypeRef(data))
	}
	if loaded == 0 {
		return nil, errors.New("no macOS system anchor certificates parsed (section 7.7)")
	}
	return pool, nil
}
