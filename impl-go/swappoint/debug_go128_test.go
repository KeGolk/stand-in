//go:build go1.28

// The package's tests run with the defaults the command ships with
// (debug_go128.go in the command), so the build checks hold under Go 1.28 too.

//go:debug tlsupki=1
//go:debug tlsechgrease=1
//go:debug tlssigalgscert=0

package swappoint
