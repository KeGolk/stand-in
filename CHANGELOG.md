# Changelog

## 1.0 release candidate

The full history of the 1.0 candidate, review by review, is `SPEC.md` section 16. Highlights:

- 2026-12-08: minted JWT assertions carry `sub`, a fresh `jti` and a 5-minute life, and can name `audience` and
  `subject` (RFC 7523, RFC 10070, Workload Authorization Grant servers); goal G10, only the user changes where a key
  may go; credentials with escapes inside them are withheld; the Go swap point builds for Windows.
- 2026-12-02: Tailscale keys among the 42 credential shapes.
- 2026-12-01: base64 PEM private keys withheld.
- 2026-10-29: 1.0 candidate: two implementations, differential fuzzing, the mutant selftest.
