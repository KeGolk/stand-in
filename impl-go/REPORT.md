# standin-go: clean-room report (2026-10-28)

A second Stand-in swap point written in Go 1.24 (standard library only, 3897 lines) from `protocol/SPEC.md` alone.
The implementer did not read `poc/`, `conformance/`, `native/`, `egress/`, `mcp/`, `hooks/` or their history; it
only ran the suites and read their output.

## Result

| Suite | Result |
| --- | --- |
| HTTP, `node run.mjs -- impl-go/standin-go --config {config}` | 33/33, CONFORMS, leak check 0 hits, positive control found |
| MCP, `node mcp.mjs -- impl-go/standin-go --mcp --config {config}` | 5/5, CONFORMS |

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
