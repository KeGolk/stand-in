# protocol/

Stand-in 1.0 (candidate), an open protocol for agents that use secrets they never hold. Hushporter is its product
implementation. Private with this repository until Ivan says public.

- `SPEC.md`: the protocol: threat model, objects, discovery, the HTTP and MCP bindings, decision order, refusals,
  approval, receipts, exposure classes, conformance, benchmarks and the review log. Section 0 says what is left
  before 1.0 freezes.
- `poc/`: the reference swap point in plain Node 22, no dependencies, no keychain: HTTP binding
  (`standin-gate.mjs`), MCP binding (`mcp.mjs`), unit, review and property tests, the leak check and benchmarks.
- `conformance/`: the black-box suite. It runs any implementation that follows the harness interface (SPEC 11.1)
  and plays the agent, upstream, custodian and approver around it.

```
cd protocol/poc
npm test                 # 53 tests: unit cases, review cases R1-R12, property tests P1-P4
node bench.mjs           # decision, chain, proof, scrub and end-to-end costs (about a minute)
./leakcheck.sh           # planted value: 0 hits agent side and in transcripts, positive control at the upstream
./leakcheck.sh --mutant  # copies with the whole scrub or the stream scrub off must go red

cd ../conformance
node run.mjs             # the HTTP suite against the reference; or: node run.mjs -- ./yours --config {config}
node mcp.mjs             # the MCP suite; or: node mcp.mjs -- ./yours --config {config}
./selftest.sh            # broken copies of the reference must each fail the suite
```

The reference is for the protocol, not for production: it treats bodies as UTF-8 and talks plain HTTP to its
loopback test upstream. The real swap point is `egress/` (Swift).
