# Roadmap

Where Stand-in stands on 2026-12-08 and what comes next, in order. Items marked **Ivan** wait for his decision; the
rest can go ahead, each through the usual loop (fails first, both implementations, mutant, `./check.sh`, review log).

## Where it stands

- 1.0 release candidate. Every condition in SPEC section 0 is met: both implementations conform (HTTP 60/60, MCP 8/8,
  run binding 10/10), 0 differences in differential fuzzing, 133 of 133 mutants caught, leak check clean with its
  positive control, Hushporter's installed gate passes.
- Own private repository since 2026-12-08, Apache-2.0, full history from Hushporter's `protocol/`.
- Research up to 2026-12-08 (SPEC section 2, review doc [redacted-draft-note]): nothing
  else published combines a handle in place, host and site binding, refusal elsewhere, a response scrub for new
  credentials, receipts before the request, and a conformance suite with two implementations.

## Next

1. **Ivan: freeze 1.0.** Nothing technical is open in SPEC section 0. Freezing means the wire format (handles,
   headers, refusal codes, receipt lines) only changes in a 2.0.
2. Done 2026-12-08: the daily review runs on this repository (Ivan's choice), and Hushporter's `protocol/` is a
   copy kept by `tools/sync-to-hushporter.sh`.
3. **Finish the macOS check.** The first Mac run covered the reference and Go unit tests, all three transports,
   child-process cleanup and the normal leak check. See [SPEC section 15](SPEC.md#macos-conformance-2026-12-10)
   for the per-transport counts. The complete `check.sh` run remains open, including differential and Go fuzzing
   and mutation checks. The mutation selftest requires Bash 5. This Mac has Bash 3.2.
4. Proposals for 1.1, each small, failing first, both implementations:
   - A `resource` member (RFC 8707) for minted sites; the Workload Authorization Grant recommends it.
   - An optional per-session consumer id on local requests, shown on the approval card and kept in the receipt, so
     two agents on one machine are told apart.
   - HMAC request signing profiles, one per real provider, added when a real key needs one.
   - A receipt export for the IETF AUDIT work (SCITT), once that group fixes its record shape.
5. Done 2026-12-09: the Go scrub no longer grows with keys (50 keys 21.7 ms per MB, 1 key 14.4; SPEC section 15).
6. Build anything that ships with a supported Go (1.26 or 1.27 as of December 2026; the cloud containers have 1.24,
   which is past support). `go.mod` stays at the minimum the code needs.
7. A deployable swap point (2 to 4 weeks of agent work, worth it only if people outside the Mac want it): turn
   `impl-go` into something people run, with TLS to real APIs and certificate checks, values kept in each OS's own
   store (macOS Keychain, Linux Secret Service, Windows Credential Manager), and approval through a passkey or the OS
   prompt. Today both implementations are test implementations: they read the harness config and talk to the
   harness's plain-HTTP upstream. The plan for Windows and Linux (architecture, phases, testing on Ivan's machines):
   [redacted-draft-note]
8. Polish for outsiders before going public: a short explainer with one worked example (an agent calling an API
   with a handle), an "implementing Stand-in" guide built from section 11.1, and a way for a third party to run the
   suite against their own swap point in one command.

## Waiting for Ivan, nothing to do before

- **Public.** Making the repository public, a 1.0 tag, release binaries of the Go swap point.
- **IETF.** An individual draft (not chosen for now).
- **Secret scanning.** Asking GitHub's secret scanning to know the `sti1_` prefix, after it is public.
- **Trademark.** A search for "Stand-in" costs money and is not needed to publish.

## Keep doing

- The daily review: new agent-credential products and drafts, incidents, a probe of both implementations, perf
  against section 15, at most two improvements a day.
- Every conformance change goes to Hushporter's GateCore queue.
