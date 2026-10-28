// standin-go is a clean-room swap point for Stand-in 1.0, written from SPEC.md.
package main

import (
	"fmt"
	"net"
	"os"
)

func main() {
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
