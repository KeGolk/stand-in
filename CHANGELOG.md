# Changelog

## 1.0.3 (2026-12-30)

Security release (details in SPEC 16.15, the entries of 2026-12-22 and 2026-12-23). Most of it comes from a review of the text
against both programs, sentence by sentence, on the day 1.0.2 came out, and from a search for ways past the response scrub the
night and the day after. The wire format is unchanged, except the text in front of the code in a refusal's `type`.

**Update if an agent can get text it chose back from an upstream** (an issue, a file, a message, an error that repeats the
request). Until this version such text could give the agent a key, whole or in parts: see the next list but one.

What can stop working:

- A client that reaches a local swap point by another name than `127.0.0.1`, `localhost` or `[::1]` (from a container, or by a
  line in `/etc/hosts`) gets 403. List the name in the new configuration member `local_names`.
- A key policy or a configuration with one of these no longer starts: methods in lower case, hosts in upper case, a location
  ending in `/` or `:443`, `{secret}` twice, a site prefix that ends in a letter or a digit or a letter or digit next to
  `{secret}` (the handle was never found there), `null` for `exp`, `note` or `site`, a member twice, a receipt key under 32
  bytes.
- A client that compares the whole `type` of a refusal must read the code after the last colon, or `STI-Refusal`.
- A read that the user allowed for a while asks again when the client changes a header the card did not show. Tracing
  headers and retry counters do not count (SPEC 8 has the list).
- A streamed answer is cut when more than 1 MiB of escaped NULs (`%00`, `&#0;`, `\u0000`), escaped line ends (`\n`) or backslashes
  stands after a few characters of other text, whatever that text is. Raw NUL bytes, as in a disk image, and line ends as such
  pass at any length.
- The reference sends a key with a letter past ASCII (`é`) as UTF-8, as `standin-go` always did and SPEC 7.4 now says. It sent
  Latin-1. An upstream that took the key only that way refuses it now.

Fixed in the response scrub. All of these are in every 1.0.x, in both implementations unless it says otherwise. The first and the
one about time need only an upstream that gives back text the agent chose. The one about new credentials needs an upstream that
hands one out, and the one about private keys in files an upstream that has such a file. The others need one that sends the key itself
back, such as a page that repeats the headers of the request:

- An agent could find out a key a few characters at a time. A stream in which more than 1 MiB of text decodes to nothing was cut
  only when eight characters in a row of a value stood before it, so what became of a stored text said whether a guess was right.
  In a test against our own upstream, 226 stored files gave 32 characters of a key, in under two minutes. Such a stream is
  now cut whatever it says, and a part of a value gets no answer anywhere (SPEC 7.5).
- Text right before a value could take the start of it along. Text that ends in the start of a credential shape (`AIza` and some
  letters) was marked `[credential]` together with the first characters of the value after it, and the rest came through: 34 of
  35 characters. Text that ends in the start of an escape (`%4`, `\u00`, `&#x`) did the same where the upstream escaped every
  character: 30 of 32 came through.
- A private key in a file that the agent reads through GitHub's contents API could come through, in a repository the user's token can
  read. GitHub sends the file as base64 in lines, and where a line ended inside the words a private key is known by, it was
  not seen: 48 of 400 made-up files in the reference, whole, and 130 in part in small pieces. `standin-go` stopped all of them.
- A key in JSON inside JSON came through when it was long enough for its base64 to have lines, when it has several lines itself (a
  certificate's key, a service account file), or when it holds a quote or a backslash. How deep the JSON had to be differs: two
  deep for most, three for the last. With `run`, a value of several lines came through whole, one line after the other, when the
  program ended its lines with CR LF. Now JSON can be as deep as it likes, and either line end is known.
- A value that itself holds a `%`, an `&` or a `\` came through whole when the upstream escaped every character of it, or every
  character but the `\`. One with an `&` or a `%` and a quote or a line end also came through, all but its first characters, when text
  that ends in the start of an escape stood right before it and it was in JSON inside JSON whose backslashes were escaped too.
- `standin-go` did not know escapes with a capital letter (`\X41`, `\U0041`): a value written in them came through whole. Nor did it see a
  short value that holds escapes itself when a text gave it back with some of them undone, in JSON.
- A value escaped twice, in entities with many zeros, came through in part when it arrived in small pieces, and whole when it was
  short. So did the hex or base64 of a value in escapes: up to half of it.
- A new credential that an upstream hands out, written in escapes and sent in small pieces, came through in part before the
  stream was cut: up to 31 of 74 characters with a key of 35 characters, more with shorter keys.
- Where one key's value begins with the characters another ends in, and both stood so in a text, the rest of the second came
  through.
- Where one key's value holds another's (`id:secret`, where `id` is a key too) and the upstream wrote it with only some
  characters escaped, the inner one was marked and the rest came through.
- A key or password with a letter past ASCII (`é`, `č`, an emoji) came through whole but for that letter, when the upstream read
  the header as Latin-1, as servers in Node and Python do, answered in Latin-1 or Windows-1252, or wrote it as PHP's
  `htmlentities` does (`&eacute;`). In the reference the first of these was so for Basic logins only. Other charsets are still
  open, and so is a `?` in place of the letter (SPEC 4.4). Keys made of ASCII only, as API tokens are, were not affected.
- In `standin-go`, a text full of guesses took about 70% longer to scrub when the first character of a value was right. Now eight
  characters have to be right at once to change anything. In the reference the first character still makes about 3%.
- The price: text with escapes takes three to four times as long to scrub as before (1 MB of JSON 54 ms in `standin-go`, 63 in the
  reference, where it took 14 and 24), text without them no longer. A megabyte of nothing but backslashes takes the reference
  three seconds (SPEC 15).

Fixed by the review of the text, some of it in one implementation only, the most serious first:

- A local swap point answers only requests sent to its own address (`127.0.0.1`, `localhost` or `[::1]` with its port), and
  none that a web page sent: another `Host`, a foreign `Origin` or a cross-site `Sec-Fetch-Site` gets 403 (SPEC 7.1).
  Before, a web page the user had open could point a name of its own at the swap point (DNS rebinding) and use the handles
  in its manifest, within their policies. It could not read a value. This was not tried in a browser.
- GitHub's new app tokens (`ghs_`, about 520 characters), Cloudflare's 2026 keys and tokens, Google's `AQ.` keys and
  Supabase's `sb_secret_` keys are cut from responses, and so are longer tokens of every format whose issuer sets no
  length. Before, a token longer than 250 characters came through, whole or its end.
- A read the user allowed for a while is asked for again when a header changed or was added.
- The name of a remote agent belongs to its key. Before, another holder could derive a grant with the same name and get
  what the user had allowed the first.
- One approval card at a time for a root grant and key, however many grants are derived from it.
- The last eight minted tokens and the last eight refresh tokens are masked, each counted on its own.
- A value the agent itself typed into its request (path, host, method, a name in a grant) no longer stands in the receipt
  log, nor in what a refusal says.
- Grants, proofs, statements, approvals and configurations that two readers would read in two ways are refused: a member
  twice, a lone surrogate, `crit`, an `nbf` ahead, another spelling of a method, host or path, a number past 2^53, a name
  with characters nobody sees.
- `STI-Grant` sent empty or twice makes a request remote and is refused; a handle in `DPoP` is found; a relay writes a
  receipt for a request with no grant. Other paths under `/.well-known/` are 404, and `Retry-After` says when there is room.
- `http_request` (MCP) takes the URL as written and only the arguments in its schema.
- SigV4 requests for `s3-outposts`, `s3-object-lambda` and `s3express` are signed as AWS expects.
- 6to4, Teredo and every IPv6 address outside `2000::/3` count as not public.
- The `type` of a refusal is `tag:ivanm.dev,2026-03:stand-in:refusal:CODE` (it was `,2026:`, a date on which the domain was not
  registered yet, against RFC 4151). The code, `STI-Refusal` and the status are the same (SPEC 7.6).

Fixed before the review, the same day:

- A write approved after its client had left is not sent, in both implementations, over HTTP and MCP (SPEC 8). Before, the
  client saw no answer and asked again, and the user could approve the same write twice. The receipt says
  `approval-timeout` with the approval that was given.
- The reference refuses to reach real hosts on Node 26 before 26.15.1 and on pre-releases of Node (CVE-2026-143945).
- The reference's MCP server answers requests side by side, and a line that holds only `null` no longer ends it.
- The reference handles one request of an HTTP connection at a time, as the Go swap point does.
- Long runs of text that decodes to nothing (`%00`, `&#0;` and the like), sent in small pieces, no longer slow the stream
  scrub down: 64 KB in 64-byte pieces takes 2 to 10 ms in `standin-go` (122 to 980 before) and 12 to 52 in the reference
  (258 to 1,252 before).

The suites (an implementation that passed before may fail them):

- New cases C50 to C60, C62 to C68, M9, M10 and X11, and rows in C10d, C11, C16, C18, C21, C28, C32, C37, M1, M5 and X1.
- The suite looks for a value after every step of undoing escapes, not only after the last: one that is whole after a step can be
  gone after the next.
- What a stream let out before it was cut is judged too, by the cases and by the leak check. The suite's client threw it away.
- C32 tries every prefix in the table of 7.5 on each run, and sends a private key whose end is missing.
- `selftest.sh` names the case that caught each broken copy.

## 1.0.2 (2026-12-22)

Security release (details in SPEC 16.15, 2026-12-21 and 2026-12-22). The wire format is unchanged; receipts gain the
optional member `proof` and the line `statement`.

Approvals and restarts (SPEC 5.5, 8 and 9), both implementations:

- After an approval card is answered, the swap point checks again that the grant is not revoked or run out, that the
  handle and the key still hold, and that the hours have not ended. Before, a request approved after one of these had
  changed was still sent.
- A restart no longer forgets revoked links, the custodian's device list, or approvals and proofs already used. They
  are read back from the receipt log. A custodian statement is on disk before it counts; one that cannot be written is
  answered 503 `audit-failed` and can be sent again.
- A device list also ends the reads that a removed device had approved for later.
- An approver's answer is only `allow` or `deny`, with whole numbers in `remember` and `uses`; a custodian statement
  with a claim or a device member it cannot have is refused.
- A SigV4 request is signed for the time it is sent, and a signed approval is judged by the time it arrives, so a
  person may take longer than two minutes (the reference refused that).
- New conformance cases C48 and C49, and rows in C11, C16 and C18.

Method override (SPEC 7.4 step 7) and the scrub:

- The reference (`poc/`) could be stopped for everyone it serves by one request: a 4 KB body of `name*` and spaces, sent
  with a valid handle, held it for 28 seconds, and the time grew with the cube of the length. `standin-go`, the binary in
  the releases, is not affected.
- The reference read a query only up to a second `?`, so `POST /x?a=1?&_method=DELETE` passed as a POST. The Go swap point
  missed `/x??_method=DELETE`.
- Both now refuse a method carried in `_HttpMethod` (Salesforce), `$httpMethod`, `$httpHeaders`, `x-tunneled-method` and
  the override headers' names sent as fields; in a name with a NUL or a backslash in it, encoded twice, or after `;`;
  and in a body sent as JSON that does not parse.
- A stream that arrived a few bytes at a time could let the last one to three characters of a new OpenAI service account or
  admin key out after its `[credential]` mark, in both implementations. The swapped value itself was not affected.
- `standin-go` no longer slows down on a long response of escaped NULs that arrives in small pieces (6 MiB of `%00` in 4 KB
  pieces: 7.6 seconds, now 0.2; with a letter in front, 5.5 and now 1.1).
- New conformance rows in C6, C6e and C32. An implementation that passed the suite before may fail them.
- SPEC 7.7 states the refusal of addresses that are not public, checked on the address the connection uses. 1.0.1 did
  this already.

## 1.0.1 (2026-12-18)

Security release. The wire format (`sti1_` handles, `STI-*` headers, refusal codes, receipt lines, discovery) is
unchanged; SPEC 16.15 has the details.

- Real egress refuses non-public addresses (loopback, private, link-local, cloud metadata, CGNAT, documentation,
  NAT64, IPv4-mapped forms) and checks the address the connection really uses, which closes DNS rebinding. Both
  implementations. A swap point that must reach a private host gets no exception in this release.
- The scrub catches a value written as JSON-escaped, percent-encoded or line-wrapped base64, buffered and streamed.
- Run binding: a child's `PATH` holds only the directory of the program's real file, and more psql, mysql, sqlite3
  and gh forms that read a file, a pipe or an environment value are refused.
- psql and mysql runs take one host and one port; a connection string or URI that names a network host, psql `-o` and
  `-L`, and every mysql form that turns TLS off are refused, and psql runs the `-f` file it checked (read once, given
  on its standard input).
- Duplicate `Content-Type` headers and `;` or `%3b` path segments can no longer split what is checked from what is
  sent.
- Real egress now starts on macOS and Windows, with the system's own trust roots only.
- A receipt or notice that fails to reach the disk is rolled back whole; `STI-*` headers from an upstream are dropped.
- The Go swap point needs Go 1.26 or newer (`go.mod`: `go 1.26.0`, `toolchain go1.27.5`). The 1.0.0 binaries were built
  by Go 1.27.5 from `go 1.24` and so ran with Go 1.24's TLS defaults, which allow SHA-1 signatures in TLS 1.2.
- Real egress (SPEC 7.7) stops the start of a Go build whose default `GODEBUG` holds an old TLS, certificate or URL
  setting, and of the reference when Node was started with any flag of its own (`--tls-keylog`, `--tls-min-v1.0`,
  `--import` and others). The wire format is unchanged.
- The same check knows the TLS settings Go 1.28 changed (`tlsupki`, `tlsechgrease`, `tlssigalgscert`) and
  `rsa1024min`, and `standin-go` built by Go 1.28 or newer sets their current values itself (`impl-go/debug_go128.go`).
- `tools/package.mjs` builds the release archives: the same bytes on every run, a binary that rebuilds bit for bit
  from the commit, and nothing of the machine that made them (the 1.0.0 archives carried macOS `._` files, extended
  attributes and the maker's owner names). `--check` says what an archive carries.

## 1.0.0 (2026-12-11)

Frozen 1.0.0 release under the Apache License 2.0.

- Wire format (`sti1_` handles, `STI-*` headers, refusal codes, receipt lines and `/.well-known/stand-in` discovery) frozen; incompatible changes require `2.0` (`sti2_`).
- Conformance suites verified across Node 22 and Go 1.27.5 on macOS, Linux and Windows: HTTP 60/60, MCP 8/8 (including stateless per-request stdio discovery), and Unix run binding 10/10, with 133 of 133 mutants caught and planted-value leak checks clean with positive controls.
- Added `IMPLEMENTING.md`, `NOTICE`, DCO sign-off in `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` and `tools/prepublic-scan.mjs`.

## 1.0 release candidate

The full history of the 1.0 candidate, review by review, is `SPEC.md` section 16. Highlights:

- 2026-12-08: minted JWT assertions carry `sub`, a fresh `jti` and a 5-minute life, and can name `audience` and
  `subject` (RFC 7523, RFC 10070, Workload Authorization Grant servers); goal G10, only the user changes where a key
  may go; credentials with escapes inside them are withheld; the Go swap point builds for Windows.
- 2026-12-02: Tailscale keys among the 42 credential shapes.
- 2026-12-01: base64 PEM private keys withheld.
- 2026-10-29: 1.0 candidate: two implementations, differential fuzzing, the mutant selftest.
