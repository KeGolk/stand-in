package swappoint

// Round 4 (2026-10-29): a stop (SIGTERM or SIGINT, as a harness or launchd
// sends) must end the process cleanly: the receipt log synced and closed, exit
// status 0. Before, the process died by the signal, so a cover build never
// wrote its counts and the suite's coverage could not be measured.

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("STANDIN_RUN_MAIN") == "1" {
		os.Args = append([]string{"standin-go"}, strings.Fields(os.Getenv("STANDIN_ARGS"))...)
		Main()
		return
	}
	os.Exit(m.Run())
}

func TestStopIsClean(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		dir := t.TempDir()
		b, _ := json.Marshal(map[string]any{"standin_harness": 1, "audience": "https://a.gate.example", "upstream": "http://127.0.0.1:1",
			"receipts": map[string]any{"path": filepath.Join(dir, "r.jsonl"), "key_hex": strings.Repeat("00", 32)},
			"keys":     []keyCfg{{"name": "K", "value": plantVal(32), "locations": []string{"https://k.example.com"}}}})
		cfg := filepath.Join(dir, "cfg.json")
		os.WriteFile(cfg, b, 0600)
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		cmd.Env = append(os.Environ(), "STANDIN_RUN_MAIN=1", "STANDIN_ARGS=--http --config "+cfg)
		out, _ := cmd.StdoutPipe()
		var stderr strings.Builder
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		line, _ := bufio.NewReader(out).ReadString('\n')
		if !strings.HasPrefix(line, "listening ") {
			cmd.Wait()
			t.Fatalf("no listening line: %q; stderr %.200s", line, stderr.String())
		}
		cmd.Process.Signal(sig)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				t.Fatalf("%v: exited %v, want status 0", sig, ee.ProcessState)
			} else if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			t.Fatalf("%v: still running after 5 s", sig)
		}
	}
}
