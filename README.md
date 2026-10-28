# protocol/

A draft open protocol, Agent Secret Use (ASU) 0.2, for agents that use secrets they never hold. Hushporter is its
reference implementation. Private until Ivan says public.

- `SPEC.md`: the draft: threat model, objects, wire format, decision order, refusals, approval, receipts,
  exposure classes, conformance cases, benchmarks and the review log.
- `poc/`: a reference swap point in plain Node 22 with no dependencies and no keychain, and the conformance cases.

```
cd protocol/poc
npm test               # 51 tests: conformance C1-C20, review cases R1-R12, property tests P1-P4
node bench.mjs         # decision, chain, proof, scrub and end-to-end costs (about a minute)
./leakcheck.sh         # planted value: 0 hits agent side and in transcripts, positive control at the upstream
./leakcheck.sh --mutant  # the same check on a copy with the scrub turned off must go red
```

The proof of concept is for the protocol, not for production: it buffers whole responses, treats bodies as UTF-8,
and talks plain HTTP to its loopback test upstream. The real swap point is `egress/` (Swift).
