# protocol/

Stand-in 1.0 (candidate), an open protocol for agents that use secrets they never hold. Hushporter is its product
implementation.

Stand-in has its own repository, [KeGolk/stand-in](https://github.com/KeGolk/stand-in) (private, Apache-2.0), made
from this folder's history. Until the daily review and Hushporter's gate tests run from there, this folder is the
working copy and the stand-in repository takes its changes by `git subtree split --prefix=protocol`.

- `SPEC.md`: the protocol: threat model, objects, discovery, the HTTP, MCP and run bindings, decision order,
  refusals, approval, receipts, exposure classes, conformance, benchmarks and the review log. Section 0 says what is
  left before 1.0 freezes.
- `poc/`: the reference swap point in plain Node 22, no dependencies, no keychain: HTTP binding
  (`standin-gate.mjs`), MCP binding (`mcp.mjs`), run binding (`standin-run.mjs`), unit, review and property tests,
  the leak check and benchmarks.
- `impl-go/`: a second swap point written clean-room in Go from the spec alone (`REPORT.md` has each round), no
  dependencies outside the standard library. It runs every suite the reference runs.
- `conformance/`: the black-box suites. They run any implementation that follows the harness interface (SPEC 11.1)
  and play the agent, upstream, custodian and approver around it.
- `check.sh`: every check the status table rests on, in one run, with a log.

```
./check.sh               # everything, about an hour; --quick skips the mutant selftest (about 6 minutes)

cd poc
npm test                 # 114 tests: unit cases, review cases, property tests
node bench.mjs           # decision, chain, proof, scrub and end-to-end costs (about a minute)
./leakcheck.sh           # planted value: 0 hits agent side and in transcripts, positive control at the upstream

cd ../conformance
node run.mjs             # the HTTP suite (59 cases) against the reference; or: node run.mjs -- ./yours --config {config}
node mcp.mjs             # the MCP suite (8 cases)
node cli.mjs             # the run binding suite (10 cases)
node diff.mjs --n 3000   # the reference and the Go swap point on the same random requests
./selftest.sh            # 126 broken copies of the reference must each fail the suite
```

The reference is for the protocol, not for production: it treats bodies as UTF-8 and talks plain HTTP to its
loopback test upstream. The production swap point is Hushporter's gate (`egress/`, Swift).
