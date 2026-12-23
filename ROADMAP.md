# Roadmap

Where Stand-in stands on 2026-12-24 (version 1.0.3) and what comes next, in order. Items marked **Ivan** wait for his decision; the rest can go ahead, each through the usual loop (fails first, both implementations, mutant, `./check.sh`, review log).

## Where it stands

- Version 1.0.0 frozen and public (2026-12-11). Every condition in SPEC section 0 is met: both implementations conform (HTTP 80/80, MCP 10/10, run binding 11/11), 0 differences in differential fuzzing, every mutant caught (279), leak check clean with its positive control, and Hushporter 1.0.0 passed the suite of its day. What is open on later Hushporter gates is in SPEC section 12.
- Versions 1.0.1 (2026-12-18), 1.0.2 (2026-12-22) and 1.0.3 (2026-12-24), security releases.
- Own public repository at `KeGolk/stand-in`, Apache-2.0, full history from Hushporter's `protocol/`.
- Research up to 2026-12-08 (SPEC section 2): nothing
  else published combines a handle in place, host and site binding, refusal elsewhere, a response scrub for new
  credentials, receipts before the request, and a conformance suite with two implementations.

## Next

1. Done 2026-12-11: froze 1.0.0. The wire format (handles, headers, refusal codes, receipt lines) only changes in a 2.0.
2. Done 2026-12-08: the daily review runs on this repository (Ivan's choice), and Hushporter's `protocol/` is a
   copy kept by `tools/sync-to-hushporter.sh`.
3. Done 2026-12-11: full `./check.sh` passed on macOS (arm64, Node 22.23.4, Go 1.27.5), including differential and Go fuzzing and all 133 mutants under default Bash 3.2. See [SPEC section 15](SPEC.md#macos-conformance-2026-12-10).
4. Proposals for 1.1, each small, failing first, both implementations:
   - A `resource` member (RFC 8707) for minted sites; the Workload Authorization Grant recommends it. That draft also wants the assertion's `typ` to be `oauth-wag+jwt`; a mint sends `JWT`.
   - An optional per-session consumer id on local requests, shown on the approval card and kept in the receipt, so
     two agents on one machine are told apart.
   - HMAC request signing profiles, one per real provider, added when a real key needs one.
   - A receipt export for the IETF AUDIT work (SCITT), once that group fixes its record shape.
   - `Via` on what a swap point forwards (RFC 9110 7.6.3 asks a gateway for one; 7.4 says that 1.0 sends none).
   - Starting on a log that is ahead of its head by lines that verify, as after a crash between the two writes.
   - Which holder a request came from, in the receipt: after a grant has run out, two holders cannot be told apart there.
   - More credential formats, once an issuer documents them (Vercel, Grafana Cloud's `glc_`, GitLab's `GR1348941`,
     Hugging Face's OAuth tokens). Google's documented none for its `AQ.` keys yet; the shape is from what was seen.
5. Done 2026-12-09: the Go scrub no longer grows with keys (50 keys 21.7 ms per MB, 1 key 14.4; SPEC section 15).
6. Done 2026-12-12: `impl-go/go.mod` says `go 1.26.0` and `toolchain go1.27.5`. The code needs it: a build from an
   older go line runs with that Go's TLS defaults (the 1.0.0 binary allowed SHA-1 signatures in TLS 1.2), and real
   egress now refuses such a build (SPEC 7.7). An older local Go fetches 1.27.5 on its own.
7. A deployable swap point (2 to 4 weeks of agent work, worth it only if people outside the Mac want it): turn
   `impl-go` into something people run, with TLS to real APIs and certificate checks, values kept in each OS's own
   store (macOS Keychain, Linux Secret Service, Windows Credential Manager), and approval through a passkey or the OS
   prompt. Today both implementations are test implementations: they read the harness config and talk to the
   harness's plain-HTTP upstream. The plan for Windows and Linux: architecture, then
   phases, tested on real machines of each kind.
8. Done 2026-12-11: added `IMPLEMENTING.md` with a worked request and one-command conformance suite invocations.

## Waiting for Ivan, nothing to do before

- Done 2026-12-11: public repository, `v1.0.0` tag, release binaries of the Go swap point.
- Decided 2026-12-14 (Ivan): the 1.0.0 archives stay as published; the next release is made with
  `node tools/package.mjs --version X.Y.Z --out DIR`, which writes clean archives and `SHA256SUMS` (added 2026-12-15).
- **IETF.** An individual draft (not chosen for now).
- **Secret scanning.** Asking GitHub's secret scanning to know the `sti1_` prefix, now that the repository is public.
- **Trademark.** A search for "Stand-in" costs money and is not needed to publish.

## Keep doing

- The daily review: new agent-credential products and drafts, incidents, a probe of both implementations, perf
  against section 15, at most two improvements a day.
- Every conformance change goes to Hushporter's GateCore queue.
