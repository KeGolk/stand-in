# Contributing

Stand-in changes are held to three rules: every claim is proven by running something, every fix fails first, and
both implementations change the same way.

Found a security problem? Do not open an issue: follow [SECURITY.md](SECURITY.md).

## Set up

Node 22, Go 1.24 or newer and bash 5 (on macOS: `brew install node@22 go bash`). Neither implementation has
dependencies.

```
./check.sh            # everything: unit tests, Go tests, the HTTP, MCP and run binding suites on both
                      # implementations, Go fuzzing against the reference, the differential fuzzer, the leak
                      # check and the mutant selftest
./check.sh --quick    # the same without the mutant selftest
```

## A change to the protocol

1. Show it failing first: a conformance case in `conformance/cases.mjs` (or `mcp.mjs`, `cli.mjs`) that fails on
   the reference and on `impl-go` before the fix.
2. Fix both implementations the same way, and say it in `SPEC.md` in plain words.
3. Add a mutant to `conformance/selftest.sh` that takes the new check out of the reference; the suite must catch it.
   After any edit to `poc/`, `tools/mutants-apply.sh` must print nothing.
4. Run `./check.sh`; it must end with `exit 0`.
5. Add a line to `SPEC.md` section 16 and, for Go, to `impl-go/REPORT.md`.

## Rules that do not move

- No value ever reaches the agent, a transcript, a log, argv or a plaintext file. Test values are random and planted;
  test output names keys, never prints values.
- An implementation refuses anything it does not fully understand (closed world).
- Prose: plain words, no em dashes.

## Licence and sign-off

Stand-in is licensed under [Apache-2.0](LICENSE); the copyright holder is named in [NOTICE](NOTICE). Contributions
are accepted under the same licence. Every commit carries a `Signed-off-by:` line (`git commit -s`), which certifies
the [Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change, or have the right
to submit it under this licence.
