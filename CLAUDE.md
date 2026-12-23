# Stand-in

An open protocol for AI agents that use API keys, tokens and passwords they never hold. The agent gets a handle
(`sti1_...`); a swap point the user controls puts the real value in only where the key's policy says, writes a
receipt first, and scrubs the value out of what comes back. Hushporter (KeGolk/hushporter, macOS) is the product
implementation; this repository is the protocol itself.

Read first: `README.md`, then `SPEC.md` section 0 (status), section 4 (threat model and goals G1 to G10), section 7.4
(decision order), section 11 (conformance) and the newest entries of section 16 (review log). `ROADMAP.md` says what
is next and what waits for Ivan.

## Layout

- `SPEC.md`: the protocol. Some paths in it start with `protocol/`, from when it lived in Hushporter; here they are at the root.
- `poc/`: the reference swap point, plain Node 22, no dependencies. HTTP binding `standin-gate.mjs`, MCP `mcp.mjs`,
  run binding `standin-run.mjs`; tests in `poc/test`, `bench.mjs`, `leakcheck.sh`.
- `impl-go/`: a second swap point, clean-room Go from the spec alone, standard library only. `REPORT.md` has every
  round. Builds for Linux, macOS and Windows. The code is the package `impl-go/swappoint` (tests and fuzz targets too);
  `impl-go/main.go` only starts it, so a product can build on the package; `swappoint/policy.go` is the product API
  (a policy with nothing secret in it, values from the product's vault).
- `conformance/`: black-box suites for any swap point that follows the harness interface (SPEC 11.1). `run.mjs`
  HTTP (80 cases), `mcp.mjs` (10), `cli.mjs` run binding (11), `diff.mjs` differential fuzzer, `oracle.mjs` for the Go
  fuzz targets, `selftest.sh` mutants (303).
- `check.sh`: every check the status table rests on, one run, one log.
- `tools/package.mjs`: makes a release (`--version X.Y.Z --out DIR`, six archives and `SHA256SUMS`) and checks one
  (`--check FILE`); tested by `tools/test/package.mjs`. Never make archives with macOS `tar` or `zip`.

## Commands

Needs Node 22, Go 1.26 or newer (`go.mod` asks for 1.27.5 and the go command fetches it; do not set
`GOTOOLCHAIN=local` on an older Go), and bash 5 (macOS ships bash 3.2: `brew install node@22 go bash`).

```
./check.sh                                   # everything (about an hour on a 4-core VM; faster on an M-series Mac)
./check.sh --quick                           # without the mutant selftest
(cd poc && npm test)                         # 157 reference tests
(cd impl-go && go test ./...)                # Go tests
(cd conformance && node run.mjs --only C38,C40 -- node ../poc/standin-gate.mjs --config {config})
(cd conformance && node run.mjs --only C38 -- ../impl-go/standin-go --http --config {config})
(cd poc && node bench.mjs); (cd impl-go && go test -run '^$' -bench . ./swappoint)
```

The check writes its log to `$STI_CHECK_DIR` (default `~/.cache/hushporter-repo`). Run one check at a time: the
suites start servers on local ports, and so does a Hushporter gate on the same Mac.

## Rules that do not move

- No value ever reaches the model, a transcript, a log, argv or a plaintext file. Test values are random and planted;
  test output names keys, never prints values. Claude never types, reads or submits a real secret.
- Every claim is verified by execution, and every fix fails first: a case, unit test or mutant that fails on the old
  code, then passes.
- Both implementations change the same way, in the same commit, and the suites decide. A behaviour only one of them
  has is a bug in one of them.
- Any change to how values are handled (scrub, swap, receipts, forwarding, logs) reruns the planted-value leak check
  with its positive control (`check.sh` does it). A leak check that cannot fail proves nothing.
- Closed world: an implementation refuses anything it does not fully understand.
- The repository is PUBLIC at `KeGolk/stand-in` under Apache-2.0 (1.0.0 frozen 2026-12-11). Never rewrite history on `main`.
- No history rewrites on `main`. Commit only your own paths: `git add -- P && git commit -m .. -- P`.
- Nothing that costs money without Ivan's explicit OK.
- Prose: plain words, no em dashes, no arrows.

## How a change goes

1. Show it failing: a case in `conformance/cases.mjs` (or `mcp.mjs`, `cli.mjs`) that fails on both implementations,
   or a unit test where HTTP cannot reach it.
2. Fix the reference and the Go swap point the same way. Say it in `SPEC.md` in plain words.
3. Add a mutant to `conformance/selftest.sh` that removes the new check from the reference; the suite must catch it.
4. After any edit to `poc/`, run `tools/mutants-apply.sh`: a mutant whose edit no longer matches counts as missed.
5. `./check.sh` ends with `exit 0`. Add an entry to SPEC 16.15 (the review log) and, for Go, to `impl-go/REPORT.md`.
   Update the counts in SPEC 0, `README.md` and this file when they change.
6. If a conformance case changed, Hushporter's gate (GateCore) must port it: append it to the hardening queue
   (see "Hushporter" below).

## Lessons that cost time

- Never edit `check.sh` or `conformance/selftest.sh` while a check is running: bash reads scripts as it goes, and the
  running check breaks.
- `selftest.sh` runs each mutant against the suite named by the `suite=` line above it: an HTTP gate mutant goes
  before `suite=cli`, or it runs against the MCP suite and shows as NOT caught (2026-12-09).
- Pieces a test sends apart arrive together on a busy machine. A row about what a stream lets out too early must fail for any
  way they arrive: choose a value of which half would go out, not a few characters (C68, 2026-12-23).
- The Go swap point started with a config that has no test routes runs in MCP mode: pass `--http` for the HTTP suite.
- Running a few cases with `--only` prints "positive control MISSING"; that is expected, the control lives in other cases.
- Some editing tools turn a `\uXXXX` escape you type into the character itself. After writing escapes into a test
  body or a doc, check the bytes with `grep`.
- No regular expression in `poc/` may backtrack on a long run: two repeats next to each other that match the same
  character (`\s*(\d*)\s*`), or a repeat before `$`, let one 4 KB body stop the reference for 28 seconds (SPEC 16.15,
  2026-12-21). Trim with `trimEnds`, and time a new pattern on 200 KB of the character it repeats.
- A case that stops waiting must fail then, not pass: C27 gave up after five seconds and so missed `padded-stream` once the
  reference was slow (SPEC 16.15, 2026-12-23).
- The HTTP fuzzer reaches a late check rarely. A check with a language of its own gets a Go fuzz target against the
  reference (`conformance/oracle.mjs`), with a seed for each rule.
- The URL parser adds a trailing slash to a bare origin (`https://a.example` becomes `https://a.example/`); compare
  origins after normalising.
- Performance is part of correctness: compare `bench.mjs` and the Go benchmarks with SPEC section 15 after any scrub
  or decision change. The Go scrub once went twelve times slower for six weeks unnoticed (SPEC 16.15, 2026-12-08).

## Hushporter

- This repository is where every change starts (Ivan, 2026-12-08). Hushporter keeps a copy in its `protocol/`
  folder because its gate tests (GateCore) run the suite from there; after a change lands on `main` here, copy it
  with `tools/sync-to-hushporter.sh ../hushporter` and commit only `protocol/` there. Never edit
  Hushporter's copy directly.
- A daily review runs in the cloud at 05:47 Belgrade on this repository (branch `claude/project-thread-rv5hls`,
  merged by PR). Pull `main` before starting work.
- New or changed cases for GateCore go at the end of `/mnt/project-files/review/gatecore-suite-queue.md` in the
  Hushporter cloud project, or in a note to Ivan for the Hushporter thread "Harden and speed up Hushporter".
- What each Hushporter release passed is in SPEC section 0.
