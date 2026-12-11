# Changelog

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
