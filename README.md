# Stand-in

An open protocol for AI agents that use API keys, tokens and passwords they never hold.

The agent gets a **handle**, a string such as `sti1_...` that stands where the secret would stand in a request. A
**swap point** that the user controls puts the real value in only at the one place the key's policy names, only for
the hosts it names, after any approval the policy asks for, and writes a receipt before the request leaves.
Responses come back with the value scrubbed out. The agent, its transcript, its logs and its cloud session only ever
see the handle.

Stand-in is a profile, not a new security system. It builds on RFC 9396 (authorization details), RFC 9449 (DPoP),
RFC 7515 and 7638, RFC 9457 and RFC 7523, and adds the part none of them define: how an unmodified client uses a
legacy static secret at a swap point, and what every swap point must refuse, scrub and record.

Status: Version 1.0.3 (security release 2026-12-22; wire format frozen at 1.0.0 on 2026-12-11). Open source under Apache-2.0.

## What is here

| Path | What it is |
| --- | --- |
| `SPEC.md` | The protocol: threat model, objects, discovery, the HTTP, MCP and run bindings, decision order, refusals, approval, receipts, minted credentials, conformance, benchmarks, and the review log (section 16). Section 0 says what holds today. |
| `poc/` | The reference swap point in plain Node 22 with no dependencies, plus unit, review and property tests, the leak check and benchmarks. |
| `impl-go/` | A second swap point, written clean-room in Go from the spec alone, standard library only. Builds for Linux, macOS and Windows. The swap point is the package `impl-go/swappoint`; `impl-go/main.go` only starts it. |
| `conformance/` | Black-box suites that run any swap point following the harness interface (SPEC 11.1): HTTP (73 cases), MCP (10), run binding (11), the differential fuzzer and the mutant selftest. |
| `IMPLEMENTING.md` | Worked HTTP request, harness adapter rules and one-command binding checks. |
| `check.sh` | Every check the status table rests on, in one run, with a log. |

Both swap points here are test implementations: they read the harness config and talk to the harness's plain-HTTP
upstream. A product swap point runs against the same suites: SPEC section 12 has the results of Hushporter's three gates.

SPEC.md was written inside the Hushporter repository and some of its paths still start with `protocol/`; here those
files are at the root.

## Run it

Node 22 and Go 1.26 or newer (`go.mod` asks for Go 1.27.5, which the go command fetches when yours is older; on macOS: `brew install node@22 go`). With Node 26, use 26.15.1 or newer: older ones have a critical fault in `JSON.parse` (CVE-2026-143945), and the reference refuses to reach real hosts on them.

```
./check.sh                 # everything, about an hour
./check.sh --quick         # without the mutant selftest, a few minutes

cd conformance
node run.mjs -- ./your-swap-point --config {config}   # test your own implementation
```

For a worked API request, the test adapter contract and one-command checks for each binding, see the
[implementer guide](IMPLEMENTING.md).

## Proof, not promises

- Two independent implementations, each judged `CONFORMS` by every suite.
- 6,000 random requests per run through both, compared byte for byte (decision, upstream bytes, signatures,
  responses and receipts).
- 248 deliberately broken copies of the reference, each caught by the suite.
- A planted random value never shows up on the agent side or in transcripts, with a positive control proving the
  check can see it.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as [SECURITY.md](SECURITY.md) says, never in
a public issue.
