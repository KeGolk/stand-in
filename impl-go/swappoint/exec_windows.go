//go:build windows

package swappoint

import (
	"path/filepath"
	"strings"
)

// canExecute says whether p is a program Windows runs directly. The run
// binding (SPEC 7.8) is written for Unix programs; on Windows the swap point
// builds so that its HTTP and MCP bindings can run there.
func canExecute(p string) bool { return strings.EqualFold(filepath.Ext(p), ".exe") }
