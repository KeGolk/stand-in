//go:build windows

package swappoint

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// canExecute says whether p is a program Windows runs directly. The run
// binding (SPEC 7.8) is written for Unix programs; on Windows the swap point
// builds so that its HTTP and MCP bindings can run there.
func canExecute(p string) bool { return strings.EqualFold(filepath.Ext(p), ".exe") }

// readRegularFileBounded confirms p is a regular file no larger than max bytes
// and reads its contents.
func readRegularFileBounded(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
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
