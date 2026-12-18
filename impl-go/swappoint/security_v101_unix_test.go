//go:build !windows

package swappoint

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestV101_PsqlFifoRefused(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe.sql")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if listedRefusal("psql", []string{"-f", fifo}, dir) == "" {
		t.Fatal("CRIT-08: psql -f FIFO must be refused without blocking")
	}
}
