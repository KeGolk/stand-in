package swappoint

import (
	"fmt"
	"os"
)

// debugf writes refusal reasons to the file named by STANDIN_DEBUG, when it is
// set. Off by default. A reason may repeat what an agent or a grant wrote (a
// member's name, say), so each line is cleaned like a member of a receipt.
func (sp *SwapPoint) debugf(f string, a ...any) {
	p := os.Getenv("STANDIN_DEBUG")
	if p == "" {
		return
	}
	fh, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	fmt.Fprintln(fh, sp.scrub.Load().receiptText(fmt.Sprintf(f, a...)))
	fh.Close()
}
