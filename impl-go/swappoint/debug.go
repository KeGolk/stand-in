package swappoint

import (
	"fmt"
	"os"
)

// debugf writes refusal reasons (never values) to the file named by
// STANDIN_DEBUG, when it is set. Off by default.
func debugf(f string, a ...any) {
	p := os.Getenv("STANDIN_DEBUG")
	if p == "" {
		return
	}
	fh, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	fmt.Fprintf(fh, f+"\n", a...)
	fh.Close()
}
