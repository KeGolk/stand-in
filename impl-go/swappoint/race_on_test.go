//go:build race

package swappoint

// The race detector slows the timing tests about tenfold.
const raceSlowdown = 10
