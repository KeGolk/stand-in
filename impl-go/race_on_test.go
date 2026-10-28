//go:build race

package main

// The race detector slows the timing tests about tenfold.
const raceSlowdown = 10
