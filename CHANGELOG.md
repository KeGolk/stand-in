# Changelog

## Unreleased

- The Go swap point needs Go 1.26 or newer (`go.mod`: `go 1.26.0`, `toolchain go1.27.5`). The 1.0.0 binaries were built
  by Go 1.27.5 from `go 1.24` and so ran with Go 1.24's TLS defaults, which allow SHA-1 signatures in TLS 1.2.
- Real egress (SPEC 7.7) stops the start of a Go build whose default `GODEBUG` holds an old TLS, certificate or URL
  setting, and of the reference when Node was started with any flag of its own (`--tls-keylog`, `--tls-min-v1.0`,
  `--import` and others). The wire format is unchanged.
- The same check knows the TLS settings Go 1.28 changed (`tlsupki`, `tlsechgrease`, `tlssigalgscert`) and
  `rsa1024min`, and `standin-go` built by Go 1.28 or newer sets their current values itself (`impl-go/debug_go128.go`).
- `tools/package.mjs` builds the release archives: the same bytes on every run, a binary that rebuilds bit for bit
  from the commit, and nothing of the machine that made them (the 1.0.0 archives carried macOS `._` files, extended
  attributes and the maker's owner names). `--check` says what an archive carries.

## 1.0.0 (2026-12-11)

Frozen 1.0.0 release under the Apache License 2.0.

- Wire format (`sti1_` handles, `STI-*` headers, refusal codes, receipt lines and `/.well-known/stand-in` discovery) frozen; incompatible changes require `2.0` (`sti2_`).
- Conformance suites verified across Node 22 and Go 1.27.5 on macOS, Linux and Windows: HTTP 60/60, MCP 8/8 (including stateless per-request stdio discovery), and Unix run binding 10/10, with 133 of 133 mutants caught and planted-value leak checks clean with positive controls.
- Added `IMPLEMENTING.md`, `NOTICE`, DCO sign-off in `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` and `tools/prepublic-scan.mjs`.

## 1.0 release candidate

The full history of the 1.0 candidate, review by review, is `SPEC.md` section 16. Highlights:

- 2026-12-08: minted JWT assertions carry `sub`, a fresh `jti` and a 5-minute life, and can name `audience` and
  `subject` (RFC 7523, RFC 10070, Workload Authorization Grant servers); goal G10, only the user changes where a key
  may go; credentials with escapes inside them are withheld; the Go swap point builds for Windows.
- 2026-12-02: Tailscale keys among the 42 credential shapes.
- 2026-12-01: base64 PEM private keys withheld.
- 2026-10-29: 1.0 candidate: two implementations, differential fuzzing, the mutant selftest.
