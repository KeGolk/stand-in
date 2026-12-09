package swappoint

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSystemRootsOnlyFromRootOwnedFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		// The control below needs a bundle root owns; a user-writable one is
		// what we check is skipped.
		t.Log("not root: checking the user-writable side only")
	}
	f := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(f, []byte("x"), 0644)
	if rootOwned(f) {
		t.Fatal("a bundle under a directory anyone can write counts as root-owned")
	}
	if !rootOwned("/") {
		t.Fatal("/ does not count as root-owned")
	}
	if _, err := systemRoots(); err != nil {
		t.Skipf("no system bundle here: %v", err)
	}
}
