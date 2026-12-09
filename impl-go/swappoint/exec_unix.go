//go:build !windows

package swappoint

import "syscall"

// canExecute says whether this process may execute p (X_OK).
func canExecute(p string) bool { return syscall.Access(p, 1) == nil }
