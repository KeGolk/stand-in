//go:build linux || darwin

package swappoint

import (
	"os"
	"path/filepath"
	"syscall"
)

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
