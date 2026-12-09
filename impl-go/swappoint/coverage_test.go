package swappoint

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A secret never prints or serialises, whichever way a log line or an error reaches it.
func TestSecretNeverPrints(t *testing.T) {
	v := "planted-" + fmt.Sprint(t.Name())
	s := secret(v)
	box := struct {
		Name string
		Val  secret
	}{"k", s}
	for _, out := range []string{
		fmt.Sprint(s), fmt.Sprintf("%v %s %q %x %X %d %+v %#v", s, s, s, s, s, s, s, s),
		fmt.Sprintf("%v %+v %#v", box, box, &box), fmt.Errorf("wrap: %w", fmt.Errorf("%v", s)).Error(),
		s.String(), s.GoString(),
	} {
		if strings.Contains(out, v) || !strings.Contains(out, "[redacted]") {
			t.Fatalf("a secret printed as %q", out)
		}
	}
	for _, x := range []any{s, box, map[string]secret{"a": s}} {
		if b, err := json.Marshal(x); err == nil || strings.Contains(string(b), v) {
			t.Fatalf("a secret serialised: %s %v", b, err)
		}
	}
}

// A full store of used approval ids drops the ones past their expiry and keeps every live one, so a live approval
// can never be replayed because the store made room.
func TestApprovalIDsPruneOnlyExpired(t *testing.T) {
	sp := &SwapPoint{approvalJTIs: map[string]int64{}}
	for i := 0; i < 4096; i++ {
		exp := int64(50)
		if i%2 == 0 {
			exp = 200
		}
		sp.approvalJTIs[fmt.Sprint("j", i)] = exp
	}
	sp.useApprovalJTI("new", 300, 100)
	if len(sp.approvalJTIs) != 2048+1 || sp.approvalJTIs["new"] != 300 {
		t.Fatalf("after pruning %d ids are left", len(sp.approvalJTIs))
	}
	for i := 0; i < 4096; i += 2 {
		if sp.approvalJTIs[fmt.Sprint("j", i)] != 200 {
			t.Fatalf("a live id j%d was dropped", i)
		}
	}
}
