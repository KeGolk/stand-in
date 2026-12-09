package swappoint

import (
	"os"
	"testing"
	"time"
)

// A relay syncs each receipt before the request leaves (SPEC 9). Sync on
// /dev/null fails, so a relay's write fails there and a local one's does not.
func TestRelaySyncsReceipts(t *testing.T) {
	for _, relay := range []bool{false, true} {
		e := newEnv(t, "http://127.0.0.1:1", gkeys(), nil)
		f, err := os.OpenFile(os.DevNull, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := f.Stat()
		e.sp.cfg.Relay, e.sp.cfg.ReceiptsPath, e.sp.rf, e.sp.rfi = relay, os.DevNull, f, fi
		err = e.sp.writeReceipt(&rcpt{method: "GET", host: "g.example.com", path: "/x"}, "")
		if relay && err == nil {
			t.Error("a relay wrote a receipt without syncing it")
		}
		if !relay && err != nil {
			t.Errorf("a local swap point failed to write: %v", err)
		}
	}
}

// tz needs hours, names a zone, and narrows only by staying the same.
func TestHoursTZ(t *testing.T) {
	base := func(lim map[string]any) map[string]any {
		return map[string]any{"type": "secret_use", "identifier": "K", "locations": []any{"https://k.example.com"}, "limits": lim}
	}
	for _, bad := range []map[string]any{{"tz": "UTC"}, {"hours": "09-17", "tz": "Local"}, {"hours": "09-17", "tz": "Mars/Base"}, {"hours": "09-17", "tz": "+01:00"}, {"hours": "9-17"}} {
		if _, err := parseDetail(base(bad), false); err == nil {
			t.Errorf("took %v", bad)
		}
	}
	p, err := parseDetail(base(map[string]any{"hours": "09-17", "tz": "Europe/Belgrade"}), false)
	if err != nil {
		t.Fatal(err)
	}
	same, _ := parseDetail(base(map[string]any{"hours": "09-17", "tz": "Europe/Belgrade"}), false)
	other, _ := parseDetail(base(map[string]any{"hours": "09-17", "tz": "Pacific/Auckland"}), false)
	none, _ := parseDetail(base(map[string]any{"hours": "09-17"}), false)
	if !narrower(same, p) || narrower(other, p) || narrower(none, p) {
		t.Error("a child changed or dropped the parent's tz")
	}
	at := time.Date(2026, 10, 25, 1, 30, 0, 0, time.UTC) // 02:30 CET, the second time
	if h := at.In(p.loc).Hour(); h != 2 {
		t.Errorf("02:30 in Belgrade read as %d", h)
	}
}

// A key's quota counts the forward receipts already in the log; a log with an
// edited line, or one shorter than its head, does not start.
func TestQuotaSurvivesRestart(t *testing.T) {
	keys := []keyCfg{{"name": "Q", "locations": []any{"https://q.example.com"}, "limits": map[string]any{"quota": 3}}}
	e := newEnv(t, "http://127.0.0.1:1", keys, nil)
	for i := 0; i < 2; i++ {
		if err := e.sp.writeReceipt(&rcpt{method: "GET", host: "q.example.com", path: "/x", name: "Q"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	e.sp.writeReceipt(&rcpt{method: "GET", host: "q.example.com", path: "/x", name: "Q"}, "out-of-scope")
	cfg := *e.sp.cfg
	sp, err := newSwapPoint(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := sp.budget("key:Q", 0).used; got != 2 {
		t.Errorf("rebuilt quota %d, want 2 (two forwards, one refusal)", got)
	}
	cfg.ReceiptsHead = &receiptsHead{sp.rn + 1, sp.rprev}
	if _, err := newSwapPoint(&cfg); err == nil {
		t.Error("started on a log shorter than its head")
	}
	cfg.ReceiptsHead = nil
	b, _ := os.ReadFile(cfg.ReceiptsPath)
	os.WriteFile(cfg.ReceiptsPath, append([]byte(`{"v":"sti1","n":0,"decision":"refuse","prev":"start"}`+"\n"), b...), 0600)
	if _, err := newSwapPoint(&cfg); err == nil {
		t.Error("started on a log with a line that breaks the chain")
	}
}
