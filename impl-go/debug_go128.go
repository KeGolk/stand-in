//go:build go1.28

// go.mod says go 1.26.0 so that Go 1.26 and 1.27 build the command. Built by
// Go 1.28 or newer, it would then run with Go 1.26's defaults for the TLS
// settings Go 1.28 changed: no UPKI revocation check of server certificates,
// no ECH GREASE, a separate signature_algorithms_cert. Real egress refuses
// such a build (SPEC 7.7), so the command sets today's values here, and only
// Go 1.28 and newer, which know these names, read this file.

//go:debug tlsupki=1
//go:debug tlsechgrease=1
//go:debug tlssigalgscert=0

package main
