//go:build !windows

package swappoint

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// canExecute says whether this process may execute p (X_OK).
func canExecute(p string) bool { return syscall.Access(p, 1) == nil }

// readRegularFileBounded opens p non-blocking, confirms it is a regular file
// no larger than max bytes, and reads its contents. FIFOs, devices, and
// oversized files are rejected without blocking.
func readRegularFileBounded(p string, max int64) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, errors.New("not a regular file within size limit")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("file exceeds size limit")
	}
	return b, nil
}
