// standin-go is a clean-room swap point for Stand-in 1.0, written from SPEC.md.
package swappoint

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
)

// Main runs the swap point with os.Args, as the standin-go command does.
func Main() {
	var cfgPath string
	mcp, http := false, false
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 < len(args) {
				i++
				cfgPath = args[i]
			}
		case "--mcp":
			mcp = true
		case "--http":
			http = true
		case "run":
			// The run binding (section 7.8): run NAME... -- PROGRAM [ARGS...].
			rest := args[i+1:]
			dash := -1
			for j, a := range rest {
				if a == "--" {
					dash = j
					break
				}
			}
			if dash < 0 || cfgPath == "" {
				fmt.Fprintln(os.Stderr, "usage: standin-go --config FILE run NAME... -- PROGRAM [ARGS...]")
				os.Exit(64)
			}
			os.Exit(runMain(cfgPath, rest[:dash], rest[dash+1:], os.Stdout, os.Stderr))
		}
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "standin-go: refusing to start:", err.Error())
		os.Exit(2)
	}
	sp, err := newSwapPoint(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "standin-go: refusing to start:", err.Error())
		os.Exit(2)
	}
	// A stop (SIGTERM, SIGINT) ends the process cleanly: the receipt log is
	// synced and closed under its lock, so no line is cut, and the exit status
	// is 0. A request in flight already has its receipt (written first).
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-stop
		sp.closeReceipts()
		os.Exit(0)
	}()
	// Without a flag, the MCP suite's config (section 11.1: no test routes)
	// starts the MCP binding, so both suites run the same command line.
	if mcp || !http && cfg.mcpHarness {
		runMCP(sp)
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "standin-go: cannot listen")
		os.Exit(1)
	}
	fmt.Printf("listening http://%s\n", ln.Addr().String())
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go sp.serveConn(c)
	}
}
