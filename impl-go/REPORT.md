# standin-go: clean-room report (2026-10-28)

A second Stand-in swap point written in Go 1.24 (standard library only, 3897 lines) from `protocol/SPEC.md` alone.
The implementer did not read `poc/`, `conformance/`, `native/`, `egress/`, `mcp/`, `hooks/` or their history; it
only ran the suites and read their output.

## Result

| Suite | Result |
| --- | --- |
| HTTP, `node run.mjs -- impl-go/standin-go --config {config}` | 50/50, CONFORMS, leak check 0 hits, positive control found (suite of 50 cases with C37, after the third round, SPEC 16.8) |
| Differential, `node diff.mjs` (reference against this) | 40,000 requests over eight seeds, the same decision, upstream bytes, SigV4 signature, response and receipts, again after SPEC 16.8 |
| MCP, `node mcp.mjs -- impl-go/standin-go --config {config}` | 7/7, CONFORMS (M6, M7 added in round 4) (`--mcp` still works; without it the MCP suite's config selects MCP) |

All of it runs from `protocol/check.sh`.

First run 18/28 on the original suite, then 28/28; 29/33 on the updated suite until the second review's rules were
built, then 33/33. Built from the first text: everything but `encoded-body`, PHP field names, the NUL-dropped body
view, every matching detail, dropping `Range`, and positive-integer limits, which came from the updated text.

Its own HTTP/1.1 server, so it sees the raw request target and can refuse a bad one with a receipt (Go's net/http
answers some with a bare 400 before the handler). `STANDIN_DEBUG=FILE` logs refusal reasons, never a value.

## Spec defects it found

Refuted (the text-only reading failed the suite): D1 the test clock sends fractional seconds against "integer
seconds"; D2 the members each suite's config holds are not listed (the MCP config has no custodian; device keys are
bare JWKs in the config and `{name, jwk}` in statements); D7 "comes back unchanged from the URL parser" depends on
the parser (Go's net/url keeps dot segments; WHATWG behaviour had to be copied by hand).

Pinned by the suite but not stated: D3 the manifest always holds `actions` and `paths`; D4 a refusal's receipt
`decision` is `refuse`; D5 the head's `last` is the link over the last line (`start` when empty); D6 an export's
`lines` is an array of strings.

Fixed by the second-review update: D8 which of two matching details applies; D9 `quota: 0`.

Unpinned, two implementations may differ: D10 where `{host}` ends; D11 an empty host; D12 the upstream `Host`
header in harness mode; D13 a query handle with a bad check (`unknown-handle` or `handle-outside-site`); D14 a second
query parameter with the site's name, or a second site header; D15 site defaults for `prefix` and `template`; D16
`Retry-After` on a quota 429; D17 the 502 shape; D18 what a withheld body looks like; D19 "longest form first" when
forms overlap; D20 the scrub form list (hex entity case, named entity list); D21 500 "characters" in what unit; D22
a `{jws}` answer without device keys, the approval `typ`, the approver wait; D23 the receipt `consumer` after a
failed proof, and whether the receipt `path` has the query; D24 the order of limit checks and a link budget's
identity; D25 one trailing dot or all; D26 `rqh` when `public_url` has a path; D27 closed world for grant and
statement claims; D28 a statement body is the raw JWS; D29 step 11 against 7.5 on `Range`; D30 charset aliases; D31
MCP codes for a bad URL, the consumer name, `reason`; D32 "allowed local process" outside Hushporter.

## Suite issues it found

B1 crashed with a TypeError when `actions` or `paths` were absent from the manifest; the MCP runner hid the
implementation's stderr and exit status. Passing the whole suite while wrong: fully buffered responses, the end hour
of `hours` treated as included, duplicate query-site parameters, no `Retry-After` on a quota 429, any upstream
`Host`, forwarding `DPoP` upstream. About 240 B1 requests carry no real handle (whole header values lowercased).

Resolution of each item: SPEC.md section 16.3.

## Gap review fixes (2026-10-28)

Made after a review of this implementation against the gap-review spec (6, 7.1, 7.4, 7.5, 8) and suite cases C22
to C27. This pass read SPEC.md and the suite's output, and grepped `cases.mjs` once for `max_body`, `too-large` and
`audit-failed`; it did not read the reference. New Go tests in `gapfix_test.go` pin each fix (`go test -race ./...`
passes, `go vet` and golangci-lint clean); `bench_test.go` holds the benchmarks below.

New in the suite:
- C23: `max_body` in the config (default 16 MiB, 1 MiB to 64 MiB, else no start) and the manifest. A body over it,
  by `Content-Length` or chunked, gets 413 `too-large` before any decision and no receipt; the connection closes.
  The body buffer grows as bytes arrive, never from `Content-Length`.
- C24: a relay's manifest needs `STI-Grant` and a DPoP proof for `GET {audience}/.well-known/stand-in` (htu, rqh,
  replay, revocation, empty body) and lists only the keys the leaf's details name; else 401 `consumer-proof`.
- C25: one waiting card per consumer and key, a second is `approval-timeout` at once; a request not approved, or
  refused `audit-failed`, gives back its rate and quota charge.
- C26: a response header whose name holds a form or a value in any letter case, plainly or in the decoded view, is
  dropped whole (a lowercased copy of the form set checks names).
- C27: a numeric entity padded with 32 or more zeros (`&#x?0{32}`, any case, NULs dropped), in the text or after one
  round of decoding, counts as a leak, so the stream is cut (a header withheld).
- C6e: an RFC 2231 multipart name (`name*=utf-8''%5Fmethod`) is percent-decoded after its charset and language and
  checked; a continuation (`name*0=`) is an override outright. The prefilter also lets `name` then `*` through.

Review musts: deep JSON (over 64 levels, or a JSON-looking body that does not parse while sent as JSON or with no
Content-Type) counts as a method override; parsing, the body checks and every signature check run outside `sp.mu`
(the lock covers only the replay cache, revocations, handles, budgets); deadlines everywhere: 15 s for a request head,
30 s between body reads (10 min a body), 60 s per write to the client, upstream 10 s dial, 60 s per write, 300 s for
the response head, 120 s between body reads; the test clock offset is atomic; the stream window keeps no NUL bytes
and decodes each view once, so a NUL body streams at about 70 MB/s instead of 2.5.

Perf: a prefilter skips the override parse when a body cannot spell `_method` (no `method` in any case, no `%`,
`\`, NUL); `strings.Index`/`bytes.Index` find handles, with no copy of the body; the DPoP replay cache drops from the
front of a queue; Replacers are package level; one append-mode receipt handle (each write checks the path still
names that file, else `audit-failed`); receipts stay on disk, with only line offsets in memory, and exports read the
file; decoders copy spans instead of bytes.

Spec divergences fixed: `rqh` uses the public URL's path, `/{host}`, then the target; claims and header members a
grant does not name are ignored (5.4; `authorization_details` stays closed); limits are checked per entity in order,
hours then rate then quota; a signed approval needs its `typ`; an unreachable upstream is a 502 refusal with
`STI-Refusal: upstream`; a site's `template` defaults to `Bearer {secret}` on its own (5.2); a target with an empty
host or `?` before the second `/` is 404 (7.1); the receipt `consumer` is `remote` when a grant or proof fails (9).
Also: interim 1xx answers are skipped, an upstream body that ends early ends the stream without its last chunk, a
quota keeps a counter rather than timestamps, and counters of expired links, empty rate windows and lapsed remembered
reads are swept every 1024 decisions.

Dead code removed: `respWriter`, `Detail.hasLimits`, `limitsRaw`, `hasActions`, `hasPaths`, `dec.agentSays`,
`handle`, `tpos`, `hdrIdx`, `Link.par`, `itoa`, `badGateway`, the no-op version branch in MCP `initialize`, `var _`
placeholders; duplicates merged: `parseObj` on `parseAny`, one percent decoder, one `%XX` writer, one handle-renewal
path (`issue`), `allows` and the key path check on `coversPath`.

Not done: TLS to the upstream (the harness upstream is plain HTTP, so `forward` dials TCP; a production swap point
needs a TLS client with verification, and the deadlines above apply to it unchanged); fsync of receipts (unstated in
9); a verified-chain cache (5.4 MAY); an `Upgrade` or 101 answer is not refused on purpose.

Benchmarks, `go test -run XXX -bench . -benchtime 2s -count 3`, medians, same 4-core VM, before is the code as
reviewed. The VM was shared with other runs, so scrub numbers move about 30% between runs.

| Benchmark | Before | After |
| --- | --- | --- |
| Local decision, allowed, 10 keys, 2 KB JSON body | 54.5 us | 4.0 us (4.9 us with the RFC 2231 scan) |
| Local decision, allowed, no body | 2.3 us | 1.8 us |
| Local decision, refused | 0.72 us | 0.72 us |
| Remote, 1 link | 154 us | 153 us |
| Remote, 1 link, 60,000 proofs remembered | 745 us | 150 us |
| Receipt write | 13.3 us | 6.1 us |
| Stream scrub 1 MB, 1 key | 4.1 ms | 3.5 to 5.3 ms |
| Stream scrub 1 MB, 10 keys | 10.0 ms | 8.2 ms |
| Stream scrub 1 MB, 50 keys | 29.8 ms | 25.3 ms |
| Stream scrub 1 MB escape-dense JSON, 50 keys | 68.1 ms | 60.9 ms |
| Stream scrub 1 MB of NUL | 421 ms | 13.2 ms |
| End to end, 2 KB JSON, loopback | 380 us | 346 us |
| 8 MiB NUL body end to end | 5.5 s | 0.14 s (16 MiB: 0.24 s) |
| 16 requests declaring 16 MB, head only | heap +246 MiB | +2 MiB |
| 200,000 receipts written | heap +70 MiB | +1 MiB |
| Manifest read while a 15 MiB JSON body is checked | waited 1.7 s | 0.7 ms |

## Differential fuzzing fixes (2026-10-28, SPEC 16.5)

`conformance/diff.mjs` sends the reference and this implementation the same requests byte for byte and compares
everything observable. Fixed here, each with a failing-first test in `difffix_test.go`:

- The stream's held-back tail is measured in the decoded view (`stream.hold`), and the leak check reads the held
  bytes too (`TestStreamHoldsDecodedTail`). Before, a value in 8-digit padded entities or with every other
  character escaped, fed a few bytes at a time, went out all but its last character before the cut.
- The tail counts what the decoded view reads, so NULs do not count; NULs ahead of the first character go out
  (`nulLead`); past 1 MiB, 8 characters of a value in a row cut (`stream.runs`); a large tail is looked at again
  only after it grows by an eighth (`TestStreamHoldsNULSpread`). Before, a value with its characters apart by runs
  of NUL went out all but its last character.
- A method that is not all uppercase letters gets 400 at the parser (`TestLowercaseMethodRefused`). Before, `get`
  went upstream with the value.
- `TRACE`, `CONNECT` and a body on `GET` or `HEAD` are refused `bad-request` at step 2 (`TestNotForwardable`).
- An empty query (`/x?`) is not exact (`TestEmptyQueryNotExact`).
- An HTTP/1.1 request without exactly one `Host` gets 400 (`TestHostHeaderRequired`).
- `consumer` is set from the start, so refusals before step 4 carry it in their receipts.
- The NUL timing test allows ten times longer under `-race` (`race_on_test.go`); it failed there before these
  changes too.

## Decisions of 2026-10-29 (SPEC 16.6)

Each with a test that fails without it, in `rules_test.go`:

- A relay syncs every receipt (`File.Sync`) before the request leaves; a failed sync is `audit-failed`
  (`TestRelaySyncsReceipts`).
- At start the receipt log is checked line by line (`prev` and `n`) and against `receipts.head` when the config gives
  one; a log that does not verify stops the start. Each `forward` receipt counts one against its key's quota
  (`TestQuotaSurvivesRestart`).
- `limits.tz`: an IANA name, only with `hours`, loaded from the embedded `time/tzdata` so every machine reads it the
  same; `Local` is refused; a child keeps its parent's (`TestHoursTZ`). On a case-insensitive file system Go may
  load a name in the wrong case, which the spec only says it SHOULD refuse (it names the same zone).

## Second research round (2026-10-29, SPEC 16.7)

Each failed first: `egress_test.go` did not build against 7b00747 (none of the functions existed), and C32 to C34
failed against that commit's binary.

- Credential shapes (SPEC 7.5): `shapes` in `scrub.go`, matched in `replaceTo` after the forms, each a prefix and a
  greedy run; a first-byte table (`shapeFirst`) keeps the cost off bytes no shape starts with. Without it 8 MiB of
  NUL took 1.2 s instead of 0.15 s. `maxLen` is at least 256, so a stream always holds back 255 bytes
  (`TestShortValueHoldsLongestCredential`). A PEM private key header, plain or in the decoded view, counts as a leak
  in `leaks`.
- Credential headers: `credentialHeader` in `forward.go` drops `Set-Cookie`, token, secret, session, password and
  API key headers; one `STI-Notice` now carries every notice, comma-separated, in the spec's order.
- `wantsUpgrade` refuses `Upgrade`, `Connection: upgrade` and `HTTP2-Settings` at step 2.
- `writeNotice` adds the notice line after the response, on every way out of `forward` (a `defer`), with `of` from
  the forward receipt's `n` and `name: null` for a request without a handle.

## Third round (2026-10-29, SPEC 16.8)

Each failed first: `policy_test.go` and `sigv4_test.go` did not build against 68156a7, and C35 to C37 failed against
that commit's binary. The suite is now 50 cases; this implementation passes all 50 and the MCP suite's 5.

- `deny_paths` (SPEC 5.3, 5.4): `denied` and `denyCovers` in `grant.go`. A request segment is read with
  `url.PathUnescape`, checked as UTF-8, cut at the first `;` and lowered A to Z only; one that does not decode
  matches any pattern segment. A key with deny paths needs a plain path. `narrower` asks that each parent deny path
  be covered by one of the child's.
- `withhold_fields` (SPEC 7.5): `fields.go`, a hand scanner rather than a regexp, since Go's RE2 and the
  reference's JS patterns differ on `\s` and `.`; the two now agree byte for byte under the fuzzer. A `[256]bool`
  of the bytes a field name starts with skips most quotes.
- SigV4 sites (SPEC 5.2): `sigv4.go`. `TestSigV4Vectors` signs the five botocore 1.35.0 vectors in
  `poc/test/sigv4-vectors.json` (a made-up key) and gets botocore's signature for each; the fuzzer compared 32
  signatures with the reference's and found them identical.
- Credential shapes: 41 (from 13), in the reference's order, with set functions for the new runs.

## Fourth round (2026-10-29, SPEC 16.9)

- Stop: SIGTERM and SIGINT close the receipt file (synced) and exit 0 (`TestStopIsClean` runs `main` in a child).
  With that, `go build -cover` measures the suites: 87.5% by unit tests, 83.9% by the HTTP and MCP suites.
- Gaps the coverage showed, each now tested: the Sentry shape (C32 now mints one of each of the 41 shapes; a build
  without `sntrys_` fails it), `secret` redaction through every `fmt` verb and `json.Marshal` (`coverage_test.go`),
  JSON-RPC errors (M1), approval id pruning keeping every live id.
- `TestDenyAndFieldsChecked` never loaded its config (the upstream had no scheme), so it passed without checking
  anything. It now loads a good config first, as a positive control.
- `fuzz_test.go`: `FuzzDenied`, `FuzzHandles`, `FuzzFieldCut` (in two pieces, and against the whole body),
  `FuzzCanonicalTarget`. Each input goes to the reference through `conformance/oracle.mjs` and the answers must be
  equal. The one difference found: a raw byte above 0x7E in a path that is not UTF-8, which this implementation treats as not
  decoding (matches any deny segment) and the reference reads as Latin-1. The exact-target rule refuses such a
  target before the deny check in both, so the target only fuzzes printable ASCII.
- SigV4: a query parameter that is one of SigV4's own (`X-Amz-Signature` and the rest, any case) is refused with
  `site-shape` (`queryAuth` in `sigv4.go`); a presigned URL with the handle in `X-Amz-Credential` was already
  `handle-outside-site`. C37 failed on this build first.
- The MCP suite is 7 cases; this implementation passes all 7.

## Fifth round (2026-10-29, SPEC 16.10)

Minted sites (SPEC 5.2), written from the spec text. Before them, this build refused the suite's minted keys, the
suite started it without them, and C38 to C40 failed. The suite is 53 cases; this implementation passes all 53.

- `mint.go`: `parseMint` and `mintKeyPolicy` check the policy at start (an RSA key of 2048 bits or more, PKCS#1 or
  PKCS#8, through `crypto/x509`). `tokenURL` takes a token URL only as the WHATWG parser writes it; it is stricter
  on hosts (ASCII names or a dotted quad).
- One `minter` per key: a cached token, and the mint under way. Requests that come during a mint wait on its
  channel. The mint receipt line is written before the POST, and a rotated refresh token replaces the value before
  the mint ends, so the next mint never sends the old one.
- The scrubber is an `atomic.Pointer`, rebuilt under `scrubMu` with each key's value and its last minted tokens and
  rotated-out values. `forward` takes one scrubber for the whole response.
- `FuzzTokenURL` and `FuzzTokenOf` check these against the reference. They found two gaps in the reference (an
  empty fragment and a dot segment the parser keeps were taken) and two here (an answer holding a number too large
  for a float could not be read; a punycode host the parser refuses was taken). All four are fixed.

## Sixth round (2026-10-29, SPEC 16.11)

The run binding (SPEC 7.8), as `standin-go --config FILE run NAME... -- PROGRAM [ARGS...]` (`runner.go`). The run
binding suite is 10 cases; this implementation passes all 10.

- `loadRunConfig` and `parseBinding` refuse a bad config with exit 78: a path that is not absolute or not its own
  real path, a pin that is not `sha256:` and 64 hex digits, a code runner bound at all, a listed program with no
  commands, and an `env_allow` name that may never pass.
- `decideRun` resolves the program to its real path, hashes the file and compares the pin, checks the commands and
  the program's own rules (`listedRefusal`), and gives each refusal its code. A refusal exits 77 with
  `stand-in: refused CODE: DETAIL` and a receipt line; a run writes its receipt line before the program starts.
- The environment is built from nothing: the names SPEC 7.8 passes, the system `PATH` and the program's folders,
  `env_allow`, the forced settings (git's config pairs through `GIT_CONFIG_COUNT`, mysql's `--no-defaults`,
  sqlite3's `-safe -init /dev/null`), then the values under their key names.
- stdout and stderr each go through the stream scrubber; the exit status is the program's, or 128 plus the signal.
- `FuzzListedRefusal` checks the program rules against the reference through `conformance/oracle.mjs` (op
  `listed`). It found the two folding differences (`ſ` and the Kelvin sign); both implementations now fold case in
  ASCII only.

## Seventh round (2026-10-29, SPEC 16.12)

The program rules against the real programs (MariaDB 10.11, psql 16, sqlite3 3.45, gh 2.89, AWS CLI 1.46, git
2.43), end to end through this runner and the reference. Each fix had a case that failed here first.

- mysql client commands count at the start of any line, and `delimiter` and `\d` are refused (`mysqlMeta`).
- `ruleName`: the file `mariadb` gets mysql's rules.
- psql refuses `\getenv`, `\c`, `\connect` and a backquote in a meta-command (`psqlMeta1`, `psqlMeta2`).
- gh gets `GH_CONFIG_DIR`, `GH_BROWSER` and `GH_EDITOR`, and refuses `auth`, `codespace`, `--hostname` and a jq
  filter reading the environment (`ghJqEnv`); aws gets `HOME=/var/empty` and no config or credentials file, and
  refuses `--profile`, `--endpoint-url`, `--ca-bundle`, `--no-verify-ssl` and their prefixes (`awsOpts`).
- git holds a key only for `push`, `fetch`, `ls-remote` and `clone` (`gitCommands`), with five more forced pairs,
  `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_ATTR_SOURCE` set to the empty tree. A prefix of a refused long option is
  refused (`gitLongIn`: git takes any unambiguous prefix, and `clone --confi=` ran a filter), and after `clone` so is
  any short cluster holding `c` or `u` (`gitCluster`). Run on real git against a local HTTP remote: a filter or hook
  planted in the repository or in `~/.gitconfig` ran without the runner and never through it.
- `body_handles` (`Key.PassBody`): a request whose one handle in the headers and target is a `"pass"` key's may
  carry handles in its body; the forward line counts them. C41.
- `FuzzListedRefusal` has seeds for each; 4 minutes in all against the reference, no difference.

## Eighth round (2026-10-29, SPEC 16.14)

The Basic site (SPEC 5.2), for git's HTTP login, in `basic.go`. Run with real git 2.43 against `git http-backend`
behind Basic auth: clone, fetch, push and `ls-remote` through this swap point; the value in no file git wrote, no
receipt and no output.

- `Site.Basic` (`{"basic": {"username": ...}}`, the whole site); the manifest shows the username.
- Step 3: `basicCredential` decodes a `Basic` header value (standard base64 that encodes back the same) and its
  handles count as in that header. `gunzipped` reads one gzip member with flags 0, its CRC-32 and size right and
  nothing after it, at most `max_body`; a body handle is looked for in what it decompresses to.
- Step 5: the one `Authorization` is exactly `basicOf(username, handle)`. Step 7: on a Basic site the gzip coding is
  taken and the override checks read the decompressed body. The forward sends `basicOf(username, value)`.
- `Proxy-Authorization` is never forwarded (`hopHeaders`); the reference had dropped it before looking for handles,
  and now looks first, as this one did. Found by the differential fuzzer.
- `FuzzBasicCredential` and `FuzzGunzip` check both helpers against the reference (oracle ops `basic`, `gunzip`).
- `FuzzTokenOf` found `parseAny` taking a stray `}` after the value (`Decoder.More` is false before a closing
  bracket; now the next token must be the end), and invalid UTF-8 in a token answer read differently from the
  reference; such an answer is now no answer in both. The two inputs stay in `testdata/fuzz/FuzzTokenOf`.

## Ninth round (2026-11-12, SPEC 16.15)

- `fieldText` reads a header value as section 5 says: spaces and tabs off each end, `A` to `Z` folded. It replaces
  `strings.TrimSpace` and `strings.ToLower` in step 7 (`Content-Encoding` members, every `charset`), the gzip coding
  of a Basic site, the `streaming-` check and `rqh`. `latin1` hashes the Content-Type's bytes in `rqh` as the
  reference does, one character each, where `jsString` had written a lone byte past ASCII as U+FFFD.
- A SigV4 site refuses a header it signs (`content-type`, `content-md5`, `x-amz-*`) with a byte other than a tab or
  printable ASCII (`site-shape`); `trimAll` and the hash read such bytes differently from the reference.
- C44 failed here first on a proof over `application/json; x=` and a Latin-1 capital (`consumer-proof`).

## Tenth round (2026-11-13, SPEC 16.15)

- `forThisHop` drops the hop-by-hop headers, `Expect` and every header a `Connection` header names (read with
  `fieldText`) at the start of `decide`, after `wantsUpgrade` has read them. Before, they were searched and checked
  and only dropped at the forward, where the reference sent them on. The forward's own `Connection` list is gone
  with it.
- C45 failed here first on that second handle.
- `FuzzListedRefusal` found the reference missing gh's attached `-q` form after a line break (its `/^-q./`); this
  implementation already refused it. The input stays in `testdata/fuzz/FuzzListedRefusal`.
- `TestStreamHoldsDecodedTail` failed in 61 of 2000 runs: a double-escaped value let 8 characters out before the cut
  (the reference too). `hold` now strips the end of an entity name (`mp;`) before the digits; the value is pinned.

## Eleventh round (2026-11-14, SPEC 16.15)

- The response coding is every `Content-Encoding` header joined (`Header.Values`) and read with `fieldText`.
  `Header.Get` read the first only, so `identity` then `zstd` sent a zstd body with the value in it to the agent.
  C46 and M5 failed here first on that.

## Twelfth round (2026-11-15, SPEC 16.15)

- `namedEntities` is every HTML named reference of at most 8 letters that stands for one ASCII character, plus
  `nbsp`, the same table as the reference. It had thirteen names, so `&lowbar;` and `&period;` (he.encode's
  `encodeEverything` with named references) left a value readable to a browser and not to the decoded view.
  `TestNamedEntitiesASCII` and C9's `named-entities` form failed here first.

## Thirteenth round (2026-11-16, SPEC 16.15)

- `denied` also compares the path with its last segment cut at its first `.` when something is left before it (a
  format suffix: Rails, Spring MVC before 5.3). `/v1/tokens.json` went out on a key denied `/v1/tokens`. C35 and
  `TestDenyFormatSuffix` failed here first.

## Fourteenth round (2026-11-17, SPEC 16.15)

- `readSegment` trims Java white space (`javaSpace`) after decoding, and `denied` drops a segment left empty, as
  Spring MVC read paths until the CVE-2016-5007 fix. `/v1/tokens%20` and `/v1/%20/tokens` went out on a key denied
  `/v1/tokens`. C35 and `TestDenyTrimmedSegment` failed here first.

## Fifteenth round (2026-11-18, SPEC 16.15)

- Step 6 refuses `path-not-plain` for a header that rewrites the path upstream (`rewritesPath`: a name that is
  `url`, `uri` or `path` or ends in one after `-` or `_`), on every request with a handle. `X-Original-URL` went
  through, which Symfony and Zend Framework routed on (CVE-2018-14773). C6 and `TestRewritesPath` failed here first.

## Sixteenth round (2026-11-19, SPEC 16.15)

- Nothing to change here: `decide` already notes an upgrade and drops hop-by-hop headers before step 1, so
  `http_request` gets the same rules as the HTTP binding. The new MCP case M8, which failed on the reference, passes.

## Seventeenth round (2026-11-20, SPEC 16.15)

- The `aws` rule refuses any argument that is exactly `configure`, not only the first: the CLI takes global options
  before the command (`aws --region us-east-1 configure list`). X2 failed here first; the fuzz seeds gained that form.
- C22 now times the `%00` body against 6 MiB of `%20`; this implementation takes about 0.15 s and 0.75 s, inside the
  new bound (twice the `%20` time and a second).

## Eighteenth round (2026-11-21, SPEC 16.15)

- The `gh` rule refuses a first argument that starts with `-`: gh finds its command past options, so
  `gh -h github.com auth token` ran `auth token`. X2 failed here first; the fuzz seeds gained that form.

## Nineteenth round (2026-11-22, SPEC 16.15)

- gh gets every setting of git first (`forcedEnv("gh")` starts with git's), since gh runs git with the token in
  its environment; and a `gh repo` run with `--` is refused, since `repo clone` and `repo fork` hand what follows
  to git. X4 and X2 failed here first; the fuzz seeds gained the `--` form.

## Twentieth round (2026-11-23, SPEC 16.15)

- The gh rule refuses `--` anywhere, not only in a `gh repo` run: `gh gist clone` hands what follows it to git too.
  X2 failed here first; the fuzz seeds gained the gist form.

## Twenty-first round (2026-11-24, SPEC 16.15)

- The refusal table knows `locked` (423), for a swap point whose store sits behind the device's lock (7.4). This
  implementation has no such store and never sends it.

## Twenty-second round (2026-12-01, SPEC 16.15)

- `holdsPrivateKey` also finds `PRIVATE KEY-----` as base64, standard and URL-safe, at all three alignments
  (`keyB64`): Google's `privateKeyData` and a Kubernetes `tls.key` hold a private key whose PEM header has no plain
  text. C32 and `TestPrivateKeyInBase64` failed here first.

## Twenty-third round (2026-12-02, SPEC 16.15)

- A 42nd shape, `tskey-` with 20 to 245 of letters, digits, `_` and `-`: Tailscale's API returns a new auth key as
  `key`. C32 (`all`) failed here first.

## Twenty-fourth round (2026-12-08, SPEC 16.15)

- `leaks` also withholds text whose decoded view holds a credential shape (`holdsShape`): a shape with an escape
  inside it (PHP's `\/`, .NET's `\u002B`, an escaped prefix) was not matched in the text and went out whole. C32 and
  `TestEscapedShape` failed here first.

## Twenty-fifth round (2026-12-08, SPEC 16.15)

- `oauth_jwt_bearer` assertions carry `sub` (the client, or the policy's `subject`) and a fresh 16-byte `jti`, and
  live 5 minutes; `audience` names the server's issuer identifier (`audienceOK`: https, no userinfo, query or
  fragment, a bare origin allowed, sent as written). `audience` and `subject` on another kind stop the start.
  C38 and C40 failed here first.

Later the same day (SPEC 15 and 16.15): `shapeAt` tried every shape's prefixes at every byte a shape could start
with, and most letters can, so since round 3's 28 new shapes a 1 MB stream of plain words took 140 ms instead of
4 to 5. `shapeByFirst` now lists each byte's own prefixes in shape order, and the second byte is compared inline
before `bytes.HasPrefix`. `TestShapeScanCost` (1 MB under 60 ms) failed first at 140 ms;
`TestShapeIndexSameAsLinear` checks the index against the old scan on 200 random runs after every prefix.

| Benchmark | Before | After |
| --- | --- | --- |
| Stream scrub 1 MB, 1 key | 140 ms | 11.8 ms |
| Stream scrub 1 MB, 10 keys | 147 ms | 15.3 ms |
| Stream scrub 1 MB, 50 keys | 176 ms | 33.9 ms |
| Stream scrub 1 MB escape-dense JSON, 50 keys | 190 ms | 65.8 ms |
| End to end, 2 KB JSON, loopback | 814 us | 333 us |

## Twenty-sixth round (2026-12-09, SPEC 7.7 and 16.15)

- The swap point is the package `swappoint`; `main.go` only calls `swappoint.Main`. Tests, fuzz targets and their
  corpus moved with it; `check.sh` fuzzes `./swappoint`. No behaviour change.
- Real egress: a config with no `upstream` dials the named host over TLS (`egress.go`, `dialOrigin`), for requests
  and token endpoints alike. Roots come from the first Linux bundle that only root can change (`roots_linux.go`);
  other systems refuse real egress for now (`roots_other.go`). `GODEBUG`, `SSL_CERT_FILE` and `SSL_CERT_DIR` stop
  the start. `realegress_test.go` failed first on `3594d5f` (a config without `upstream` was refused).
- `tokenOf` takes a GitHub `expires_at` only in RFC 3339 shape (`rfc3339Re`): `time.Parse` read a one-digit hour
  (`0000-10-01T0:00:00Z`) that the reference does not. `FuzzTokenOf` found it; its input is kept in `testdata`. C40
  failed here first.
- The product API (`policy.go`, outside the protocol and its suites): `ParsePolicy` reads a policy
  (`{"stand_in_policy": 1, ...}`), the harness config's shape with nothing secret in it. Values and the receipt key
  come from the product's vault through `Values`; a value, a receipt key, the harness upstream, test routes or any
  unknown member stops the start; every receipt is synced before its request leaves (`SyncReceipts`). `New`, `Serve`
  and `Close` run it. `product_test.go` covers each refusal, the vault's value reaching the host, and a log that
  cannot sync (`/dev/null`) stopping the request; each fails with its check taken out.


## Twenty-seventh round (2026-12-09, daily review, SPEC 15 and 16.15)

- The stream scrub compared each place in a body with every form that starts with its byte, and `leaks` searched
  the decoded view once per value, so 50 keys cost about three times one key. `replaceTo` now checks a bit set over
  `quadHash` (the first four bytes; every form is 8 bytes or more) before comparing, when more than two forms
  start with the byte, and `valueIndex` finds any value in one pass the same way (four values or fewer are still
  searched one by one). No behaviour change.
- `TestScrubKeyCost` (50 keys at most 1.6 times 1 key, best of three) failed first at 2.7.
  `TestFormFilterSameAsLinear` compares the scrub with the old search on text with every form planted, whole and
  one byte short, cased and lowercased; `TestValueIndexSameAsContains` compares `valueIndex` with `bytes.Contains`
  for many values, a few, and short ones.

| Benchmark (median of four, noisy VM) | Before | After |
| --- | --- | --- |
| Stream scrub 1 MB, 1 key | 14.3 ms | 14.4 ms |
| Stream scrub 1 MB, 10 keys | 22 ms | 18.4 ms |
| Stream scrub 1 MB, 50 keys | 44 ms | 21.7 ms |
| Stream scrub 1 MB escape-dense JSON, 50 keys | 96 ms | 27.6 ms |

## Twenty-eighth round (2026-12-09, SPEC 8.2, 9 and C47)

- Passes (SPEC 8.2), ported from Hushporter's rc.5 branch. `parseKey` reads `always_ask` (true or false; a grant
  detail with it is refused). `approve` takes an unsigned answer's `pass` when it is 16 lowercase hex digits
  (`passIDRe`), refuses it for an `always_ask` key (`approval-denied`), never remembers such an answer, and the
  receipt carries it (`rcpt.pass`). C47 failed first here: the config with `always_ask` was refused at start.
- Then: `parseKey` refuses `always_ask` with approval none, and `approve` never remembers an answer for an
  `always_ask` key. C47's two new checks failed first here too.

## Twenty-ninth round (2026-12-10, daily review, SPEC 5.2)

- No change to the Go code. `FuzzTokenURL` let the reference take a token URL that Go refused for its host alone;
  it now requires the same answer both ways, and the reference refuses the hosts Go does (an IPv6 literal, `_`,
  punycode, port 0, a last label starting `0x`). The fuzzer found port 0 and `https://0xx/` once the exception
  went; both inputs are kept in `testdata/fuzz/FuzzTokenURL`.

## Thirtieth round (2026-12-12, daily review, SPEC 7.7)

- `go.mod` now says `go 1.26.0` and `toolchain go1.27.5` (was `go 1.24`). The 1.0.0 release binary was built by
  go1.27.5 from the old line, so it ran with Go 1.24's defaults: `tlssha1=1` (SHA-1 signatures in TLS 1.2),
  `tlssecpmlkem=0` and `urlstrictcolons=0`. The swap point refuses `GODEBUG` in its environment for exactly these.
  `TestBuildKeepsCurrentTLSDefaults` reads the test binary's `DefaultGODEBUG` and failed first under go1.27.5 on the
  old line (go1.24.7 has none of these settings, so it passed there; the new line no longer builds on it).
- `egressReady` refuses real egress when the build's `DefaultGODEBUG` holds any of 14 old TLS, certificate or URL
  values (`oldDefaults`), or when the binary has no build information: a product that builds on the package with
  an older go line or a `godebug` line of its own stops the same way. `TestRealEgressRefusesABuildWithOldTLSDefaults`
  goes through each value with controls; before the go.mod change the existing real egress tests failed against
  this check, which is how the old defaults showed up in the test binary too.

## Thirty-first round (2026-12-15, 1.0.1 security release, SPEC 7.5, 7.7, 11)

- Real egress refuses non-public addresses: `resolvePublicIPs` resolves once, refuses the host when any answer is
  non-public, and the dialer connects only to those literal addresses, with a `Control` hook that checks the address
  again at connect time (DNS rebinding). The harness upstream (`testAddr`) is not guarded, so the suites still run on
  loopback. Test: `TestV110EgressSSRFAndDNSRebindingGuard`.
- The scrub finds JSON-escaped, percent-encoded and CRLF-wrapped base64 forms of a value (`encodedFormsOf`, the
  decoded view of `decodeRound`), buffered and streamed. Tests in `security_v110_test.go`.
- `roots_darwin.go` (system anchors through Security.framework), `roots_darwin_nocgo.go` and `roots_windows.go`
  (Local Machine ROOT store only): real egress now starts on macOS and Windows.
- The merge of this change dropped `oldDefaults` and `buildDebug` (round thirty) and the package stopped compiling;
  restored, `go vet` and `go test` green.
- psql and mysql (SPEC 7.8): `psqlScan` counts hosts, ports and `-f` files and reads connection strings
  (`psqlLocalConninfo`: every `host` an absolute socket path, no `hostaddr` or `service`, no URI); `-o` and `-L` are
  refused; `psqlPin` reads the one `-f` file once and the run gets `-f -` with those bytes on stdin. mysql refuses a
  second host or port and the TLS-off spellings. Tests `TestV101ListedDatabaseHostsTLSAndOutput` and
  `TestV101PsqlFileIsPinned` failed first on 21 cases and the pin.

## Daily review, 2026-12-18 (SPEC 7.7, Go 1.28)

- Go 1.28rc1 builds the package and passes its tests, but built from `go 1.26.0` the binary runs with Go 1.26's
  defaults for the TLS settings 1.28 changed: `tlsupki=0` (no UPKI revocation check of server certificates),
  `tlsechgrease=0` and `tlssigalgscert=1`. `oldDefaults` now holds those three and `rsa1024min=0`, 18 in all;
  `TestRealEgressRefusesABuildWithOldTLSDefaults` failed first on the four.
- `debug_go128.go` (`//go:build go1.28`, so Go 1.27 never reads names it does not know) sets the three back to
  today's values with `//go:debug` lines, and `swappoint/debug_go128_test.go` does the same for the package's tests.
  Under go1.28rc1 the new `TestCommandBuildKeepsCurrentTLSDefaults` (the command's own build) and
  `TestBuildKeepsCurrentTLSDefaults` failed first and pass now; the full Go tests pass under both go1.27.5 and
  go1.28rc1. A product with its own main package (Hushporter's gate) needs the same three lines before Go 1.28.

## Daily review, 2026-12-21 (SPEC 7.4 step 7)

- The override check reads as the reference does, by the rule now written out in step 7: names split at `&` and `;`
  after one leading `?`, a NUL in a name read both ways, backslashes in a multipart name dropped, `A` to `Z` folded and
  nothing else, a body that is not UTF-8 read with U+FFFD, and the override fields beyond `_method`. A continuation
  counts only with its `=` (`name *3 times` in a text no longer does). `/x??_method=DELETE` and `{"_method":"DELETE"} x`
  sent as text passed before; rows in C6 and C6e failed first.
- `FuzzMethodOverride` compares the two on bodies and queries built from 54 words, with a seed for each rule, so a
  plain `go test` compares them all; it is in `check.sh` with the other targets.
- `shapeMax` said 256 while `sk-svcacct-` reaches 259, so a stream that came one byte at a time let up to three characters of
  the longest credentials out. It is now taken from the list of shapes; C32 has a row at every shape's greatest length.
- The stream scrub decoded its window (up to 1 MiB) again for every piece of a body that decodes to little: 6 MiB of `%00`
  took 1.1 to 1.5 seconds, right at C22's limit, and 7.6 in 4 KB pieces. `feed` now waits until the pending bytes are half a
  window larger than 64 KB, as the reference does: 0.2 seconds, and 1.1 (5.5 before) with a letter in front, when the
  window keeps its full size. `TestEscapedNULBodyInSmallPieces` failed first.
- The reference's cubic regular expression has no counterpart here: Go's `regexp` is linear.

## Daily review, 2026-12-22 (SPEC 5.5, 8, 9)

- `changed` runs after `approve` and before the receipt: revoked and run-out links, the handle, the key, then the hours of
  every entry that limits them, by the clock at that time. `d.atMs` moves with it, so a SigV4 date is the time of
  sending. A refusal there gives the limits back. C48 failed first on every change
  it makes and on the SigV4 date.
- `recall` reads what outlives a restart from each line `openReceipts` checks: quotas as before, statements (`readStatement`
  again, then `take`), approvals that have not run out and proofs of the last 300 seconds. C49 failed first.
- `statement` writes its line with a sync before `take`; a write that fails is `audit-failed` and changes nothing.
  `TestStatementIsWrittenBeforeItCounts` and `TestStatementIsSyncedOnALocalSwapPoint` failed first.
- One writer (`appendLine`) serves receipts, notices, mint lines and statements; there were three copies of it.
- The replay cache holds base64url SHA-256 of a proof's `jti`, the mark the receipt carries as `proof`.
- `approve` reads `allow` and `deny` and nothing else (another word was a denial here, a timeout by the text), a
  `remember` or `uses` that is not a whole number is not remembered, and `approval` is on the receipt whenever a signed
  approval was taken. A statement is the compact JWS and nothing else; it used to be taken inside a JSON object too, and with
  `exp` and `jti` claims.
- A device list clears the remembered approvals.

## Daily review, 2026-12-22, after 1.0.2 (SPEC 8)

- `changed` first asks `Request.gone` whether the client still waits. Over HTTP that is `hungUp`: it peeks at the
  connection for 20 ms, so an end of input or a reset shows, and a next request that came early stays in the buffer.
  It looks past what is buffered: the first version stopped at the first byte there, so a client that sent its next
  request and left counted as waiting (C50 and `TestHungUp` failed first). More than the buffer holds counts as gone.
  Over MCP a request is marked by `notifications/cancelled` with its id, or by the end of the input. C50 and M9 failed
  first: the approved write went out.
- `feed` waits for half a window once the window is larger than twice what plain text leaves (`8*need`, 4 KB at least)
  instead of 64 KB. 64 KB of `%00` or `&#0;` in 64-byte pieces was looked at once per piece, 1,024 times, each time with the
  whole window: 122 to 980 ms, now 2 to 10. A look still comes before anything goes out.
  `TestStreamLooksAtEmptyTextSeldom` failed first.

## Review of the text, 2026-12-22, evening (SPEC 16.15)

What changed here, each with a case or a unit test that failed first on the program before it, unless it says otherwise:

- `forItself` in `httpserver.go` (7.1): `Host`, `Origin` and `Sec-Fetch-Site` of every request to a local swap point, before
  any route. `Config.LocalNames` adds names. C57 and `TestLocalNames`.
- The shapes with no greatest length: `feed` drops what goes on with one as it comes, by the bytes its last class takes, and `shapeMax` is
  taken from the bounded ones, never under 259. C32.
- Minted tokens and refresh tokens are kept in two lists of eight. C52.
- Receipts: what an agent or a grant wrote goes through the scrubber (`receiptText`), a host no key is bound to and a method
  in any letter case (C51, M10). The run binding cleans names and the program (X11).
- A remembered read is tied to `headersHash` and the holder's thumbprint; `claim` gives a consumer's name to one holder
  key; the card's place is counted by the root link. C53, C54, C58.
- `agentSays` drops U+061C and the tag characters, and an empty reason is none.
- A site with only `template` or `prefix` starts, with the defaults of 5.2 for the rest. Only this program refused it. C59.
- `http_request` with a fragment is `bad-host`; it was `path-not-plain`. M10.
- The S3 family in `sigv4.go`: `s3-outposts`, `s3-object-lambda` and `s3express` as `s3`. C37.
- `isPublicIP`: 2000::/3 only, without 2001::/23, 2002::/16, 2001:db8::/32 and 3fff::/20, and not 192.88.99.0/24.

## Ways past the response scrub, 2026-12-23 (SPEC 7.5, 16.15)

In every 1.0.x, each with a case or a unit test that failed first here. The tests are in `cut_test.go` unless named:

- The stream was cut with a full tail only when eight characters of a value stood in it. Now a tail of 1 MiB that still decodes
  to too little is a cut whatever it says (`hold`, `release`). Runs of 16 or more raw NULs are held as 16 and a count, so a file
  with a gigabyte of them passes. C62.
- `next` finds the forms first. A shape ends where a form starts, and one that is still open when its start goes out drops what
  follows only up to the next form. Where another key's form starts inside a form and ends after it, the text is withheld. C63.
- `inside` looks for a value, its base64 and its hex from every place in an escape on, whole or not at all: a hash of the first
  eight characters for each place, then one for each length. An escape of plain characters is gone over once, from its end, however
  long it is, and `within` finds a value that stands in it whole. `speller` reads a value that holds `%`, `&` or `\` itself in every
  way at every character, with one bit for each of its characters. C64, C65.
- The tail and the window hold 44 characters more than the longest value reads, the most an escape has. C64.
- They also hold the longest credential shape (`shapeRead`, 74 characters). With shorter keys the start of an escaped credential
  went out before the cut. C32, `TestEscapedHexInPieces`.
- An escape at the very end of the held text that may still go on is not read yet, so a value whose last `;` is on its way is
  marked and not cut. `FuzzScrub` found it, in the reference.
- `formAt` and `valueIndex` skip by a hash of eight bytes in a bit set, with a random multiplier in each process. The first byte
  alone told by time whether it was right: 4.8 ms for 1 MiB of it. Eight at once are 1.4 ms now and seven nothing.
- `innerScrubber`: of a value with another key's value in it, what the mark of the inner one leaves is looked for too, and the same
  for its base64 and hex. `FuzzScrub` found that the inner mark hid the outer value (seed `value-in-value`). C66.
- `spellings`: a value with a character past ASCII is looked for as a server writes it that read its UTF-8 bytes as Latin-1 or as
  Windows-1252, and as the bytes it has in those two. `formsOf` leaves out what writes a character by its number where the value
  is no UTF-8. `escapeAt` reads a surrogate pair as one character, and `decodeEntity` the names of
  HTML 4 past ASCII. C67, `TestValuePastASCII`; `FuzzScrub` has such values too.
- `flatView`: a text without CR, LF, TAB and backslashes, and without the letters that make a line end or a tab of a backslash. Every
  value (`flatVals`) and its base64 and hex are looked for there, so JSON inside JSON hides nothing however deep it is. `flatFirst`
  leaves the backslashes out before the two rounds, for JSON in JSON in HTML, and `flatValues` lists what a value with `%`, `&` or
  `\` looks like after each round. `inside` goes on in the flat view, from the letters it leaves out as well, and gives back the
  text with `\n` and the like read as letters. `characters` counts what the flat view reads, for `hold` and `tail`. `stripCRLF` is
  gone: the flat view does its work. C68, X1, M5, `TestFlatView`.
- `spellings` has a value with a line end once with LF and once with CR LF. C68, X1.
- `formsOf` lists a value written by two JSON writers of which only the inner one escapes `/`, as the reference does.
- `FuzzScrub` gives the same bytes in the same pieces to both programs and compares what goes out; it is in `check.sh`.
- Escaped text costs three to four times as much as before (SPEC 15), text without escapes the same.
