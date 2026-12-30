# Stand-in 1.0

Version 1.0.3, a security release of 30 December 2026. The wire format is the one frozen in 1.0.0, public since
2026-12-11 under the Apache License 2.0. Changes after 1.0.3 are in `CHANGELOG.md` under Unreleased and in 16.15.

## 0. Status

The 1.0 wire format was frozen with 1.0.0 (2026-12-11), and 1.0.1 (2026-12-18), 1.0.2 (2026-12-22) and 1.0.3 (2026-12-30) did not change it: handles
(`sti1_`), headers (`STI-*`), refusal codes, receipt lines and the discovery manifest are fixed; incompatible changes require 2.0 (`sti2_`), and section 13 says what a 1.x revision may add. 1.0.3 corrected the year in the `type` URI that carries a refusal code (7.6). All freeze conditions hold:

| Condition | State |
| --- | --- |
| Every question in section 14 decided | Met |
| The reference judged `CONFORMS` by the black-box suite (section 11) | Met: HTTP 80/80, MCP 10/10, run binding 11/11 |
| A second implementation, written from this text alone, judged `CONFORMS` | Met: `impl-go`, HTTP 80/80, MCP 10/10, run binding 11/11 (16.3, and its later fixes in `impl-go/REPORT.md`) |
| The two implementations agree under differential fuzzing (`conformance/diff.mjs`) | Met: 40,000 generated requests over eight seeds, the same decision, upstream bytes, SigV4 signature, response and receipts (16.5; again after 16.8); 6,000-request `./check.sh` run on 1.0.0 |
| `selftest.sh` shows every broken copy of the reference failing | Met: 307 of 307 (133 on 1.0.0, 148 on 1.0.1, 185 on 1.0.2) |
| A second independent security review with nothing left open | Met: every finding fixed with a failing-first test (16.2) |
| The planted-value leak check passes with its positive control | Met |
| Hushporter's gate runs the suite | Met for Hushporter 1.0.0 (HTTP 60/60, MCP 8/8, run binding 10/10, zero leaks with positive controls), with the suite as it stood then. The gates of Hushporter 1.0.3 pass most of today's suite, not all of it: section 12 names what is open |

`protocol/check.sh` runs every check this table rests on, in one command, and writes a log.

Reference implementation: `protocol/poc/` (Node 22, no dependencies, no keychain). Second implementation: `protocol/impl-go/` (Go, written from this text alone, section 16.3). Hushporter's gate is the product
implementation; section 12 says where it stands. Changes since 0.2: the name, query sites, Content-Type in `rqh`,
the MCP binding, custodian statements for revocation and device keys, receipt exports, streamed scrub, the harness
interface, and the second review's fixes (section 16).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in BCP 14 (RFC 2119, RFC 8174).

## 1. What Stand-in is

Stand-in lets an AI agent use an API key, token or password that it never holds. The agent gets a **handle**, a string
that stands where the secret would stand in a request. A **swap point** that the user controls replaces the handle
with the real value only in the one place the key's policy names, only for the hosts it names, after any approval
the policy asks for, and writes a receipt first. Responses come back with the value scrubbed out.

Stand-in is a profile, not a new security system. It composes RFC 9396 (authorization details), RFC 9449 (DPoP),
RFC 7515 and 7638 (JWS, thumbprints), RFC 9457 (problem details) and the offline narrowing pattern of
draft-niyikiza-oauth-attenuating-agent-tokens. What it adds is the part none of them define: how an unmodified
client uses a legacy static secret at a swap point, and what every swap point must refuse, scrub and record.

## 2. Why, and what already exists

Providers will keep issuing static API keys, personal access tokens and database passwords for years. Agents need
them today. Every vendor that solves this (Infisical Agent Vault, Docker Sandboxes, Claude Code network secrets,
API Stronghold, OneCLI, Fly tokenizer, Hushporter) has invented its own placeholder format, its own refusal behaviour
and its own approval prompt. None interoperate, and secret scanners cannot tell a placeholder from a key.

| Work | Status (checked 2026-10-28; draft revisions 2026-12-21) | Covers | Leaves open for this problem |
| --- | --- | --- | --- |
| MCP authorization 2026-07-28 | Current spec | OAuth 2.1 for remote MCP servers, RFC 8707 audience, no token passthrough | Stdio servers "retrieve credentials from the environment"; nothing on upstream API keys |
| MCP ext-auth | Enterprise-Managed Authorization stable, Client Credentials draft | Enterprise IdP approves a client | Same gap |
| draft-sweeney-wimse-credential-delegation-02 | Individual draft, 30 Oct 2026, not adopted | Delegation Server holds a vault, agent calls `/exercise`, DPoP, RAR, narrowing chains | Agent must speak a new exercise API; no handle in place for unmodified SDKs, no refusal codes. Its guarantee does not cover "upstream responses that reflect a credential or mint a new one, logs, or redirects"; Stand-in's scrub (7.5) covers the first |
| draft-ietf-wimse-aims-01 | WG draft, Informational, 2 Nov 2026 | Agents as workloads; "static API keys are an antipattern"; LLM must not hold credentials | Defines no protocol; lists mid-execution user approval and policy format as gaps |
| AAuth (draft-hardt-oauth-aauth-protocol-12) | Individual draft, 6 Dec 2026, now only a pointer: the work moved to the OpenID Foundation as AAuth Protocol 1.0; row written from -09 | Agent identity by HTTP message signatures, missions, person server consent | Needs the resource to adopt AAuth; legacy keys out of scope |
| draft-niyikiza-oauth-attenuating-agent-tokens-02 | Individual draft, 26 Oct 2026 | Offline narrowing of tool and argument limits, PoP per call | No hosts, no secret custody |
| RFC 8693, 9396, 9449, 9635 (GNAP) | RFCs | Token exchange, rich authorization details, sender-constrained tokens, a full grant protocol | All assume the resource accepts the new token |
| Macaroons, Biscuit, UCAN 1.0 | Papers and open specs | Attenuable capability tokens | Same: the resource must verify them |
| SPIFFE, WIMSE identity | CNCF graduated, WG drafts | Workload identity | Who the consumer is, not how a key is used |
| Bitwarden agent-access (protocol-v0.md) | Open source, Apache-2.0, June 2026 | Noise tunnel from agent to the user's device, per-request approval | The agent receives the plaintext credential; no host binding or scope |
| 1Password for Agents | Launched 2026-10-22 | Human approves on their own device, 1Password fills the login | One `ops_` integration key and bearer token per user and client, shared by all of that person's agents, no DPoP, grants about 30 days; the partner SDK's `logins.read` returns raw values to partner code; no public protocol |
| 1Password Environments for NVIDIA OpenShell | Docs, undated | Gateway outside the sandbox swaps placeholders, bound to host and port, read-only unless writes are allowed | Hushporter's shape, inside one sandbox product, no published format |
| draft-das-agent-credential-privacy-00 | Individual, Informational, 26 Oct 2026 | Same goal: the agent never receives the raw secret; a credential custodian; use bound to operation, resource and recipient | Requirements, not a wire format |
| draft-lee-wimse-local-tool-call-proof-02 | Individual, 15 Dec 2026 | A call authority outside the agent signs a single-use digest of each MCP tool call in `_meta` | Tool calls, not upstream secrets; a good fit for wrapped MCP servers |
| Agent payments: AP2 v0.2, Mastercard Verifiable Intent v0.1, ACP, Stripe `spt_`, Visa | Specs and previews, 2026 | The card number never reaches the agent; the user's device key signs a mandate whose `cnf` is the agent's key; constraints on merchant, amount, expiry | Payment-shaped; the closest working analogue of Stand-in's grants |
| Cedar (AWS AgentCore Policy) | Open source language, in use for agent tool calls | Expressive policy | A language for the policy, not for using a key |
| draft-hartman-credential-broker-4-agents-00 (CB4A) | Individual, Informational, 29 Mar 2026, expired 30 Sep 2026, no successor | Broker with a separate decision point, proxy gateway model, DPoP, eleven threats with severities | No placeholder format and no response scrub; prefers minting short-lived tokens the agent holds |
| draft-izmaylov-agent-permission-receipts-02 | Individual, 31 Oct 2026 | A passkey-signed permission, then a chained receipt per action, checked offline | Evidence after the fact, not enforcement; no secrets at all. Stand-in's receipts could be exported to it |
| draft-asor-wimse-agent-delegation-chain-04, draft-chen-oauth-agent-intent-token-05 | Individual, 7 and 11 Dec 2026 | Hash-linked RAR delegation tokens with offline attenuation; a signed intent exchanged for narrow tokens | Both need the resource to accept the new token; no legacy keys |
| Google Cloud Agent Compute Engine | Announced 23 Oct 2026 | The microVM never holds backend credentials; the Agent Gateway swaps a token in flight | One cloud, no published format, scrub not described |
| nono (open source sandbox), Vercel v0's Snowflake proxy | 2026 | "Phantom" or fixed public placeholders swapped by a proxy outside the sandbox; v0 refuses a placeholder outside its field | v0's first proxy swapped blindly and the token came back in a query result, the case Stand-in's refusal rule and scrub exist for; neither publishes a format |
| NVIDIA OpenShell AWS provider ([docs](https://docs.nvidia.com/openshell/providers/aws-sigv4)) | Docs, checked 2026-10-29 | The sandbox holds placeholder AWS keys; the proxy drops its Authorization and signs again with the real ones; `credential_signing` picks how the payload is hashed | The closest prior art for Stand-in's SigV4 site (5.2). Chunk-signed uploads are not supported there either; the agent's signature is not described as checked; one sandbox product, no published format |
| draft-pandey-agent-identity-03 | Individual, Informational, 16 Dec 2026 | Per-tool-call decision at a PEP; an approval bound to the tool target and a hash of the arguments, never standing; an append-only receipt per call with the argument hash | Short-lived sender-constrained tokens only; no static keys, so no custody, placeholder or scrub. Its approval binding is Stand-in's card digest (7.6) |
| draft-kavian-aep-api-key-session-credential-05 | Individual, Standards Track, 15 Nov 2026 | An enrollment service hands the agent an expiring opaque API key, sent unchanged in a header | The agent holds the key; the case Stand-in exists to avoid |
| draft-carleton-workload-authz-grant-02 (Workload Authorization Grant) | Individual, Informational, 2 Nov 2026; Anthropic, OpenAI, Okta, Defakto, Ping; beta in Claude Managed Agents (checked 2026-12-08) | A platform signs a short-lived RFC 7523 assertion per agent; the server issues a token with no per-agent registration | The server must adopt it; no proof of possession yet. Stand-in's `oauth_jwt_bearer` (5.2) cannot act as the platform for such a server: the draft's assertion has the `typ` `oauth-wag+jwt`, and a mint signs a plain `JWT` |
| Infisical Agent Proxy | GA 30 Jul 2026 (checked 2026-12-08) | Placeholder swapped at a proxy for a host pattern and injection point, 30 presets | Refusal, response scrub, approval and audit not described; no published format |
| Docker Sandboxes, CVE-2026-136998 | Fixed in 0.55.0, 30 Nov 2026 | Host proxy overwrites the auth header for a service's hosts | 0.43 to 0.54 never read the approved destinations back, so a changed kit got the real key at its own host: G10 (section 5) |
| keys-on-the-wire, wardn | Open source proxies, 2026 | Placeholders swapped by a local proxy; host binding; wardn scrubs the value and tracks budgets; keys-on-the-wire signs SigV4 and HMAC | A denied host may get the placeholder forwarded (keys-on-the-wire); neither scrubs new credentials or writes a record before the request |
| draft-fane-opena2a-aap-02 (OpenA2A Agent Authorization Protocol) | Individual, Standards Track, 30 Sep 2026 | Agent identity tokens, capability grants with tiered lifetimes, delegation with `act` chains, behavioural attestation; "no secret should reach the agent" | The broker that keeps a static key from the agent is left to a separate profile; no receipt format, no placeholder, no response scrub |

Where a draft moved on after its row was written (AAuth, lee, izmaylov, asor, chen, pandey, carleton, fane), only the
abstract of the new revision was read: the other columns describe the revision read before. No working group has
adopted the individual drafts.

The gap is narrow and real: **using a secret that the upstream will never stop asking for, from a client that will
never change, without the client holding it.** That is what Stand-in specifies. Everything else it borrows.

## 3. Roles

- **Agent**: the model and its harness. Untrusted: it may be steered by injected text.
- **Consumer**: the process that sends requests for the agent (an SDK, `curl`, an MCP client, a cloud session).
- **Custodian**: holds the values and the policy (Hushporter's keychain vault and broker). Trusted.
- **Swap point**: the custodian's enforcement point on the network path (Hushporter's gate, local or relay). Trusted.
- **Approver**: the user, on a device that verifies the user (Touch ID panel, passkey on a phone).
- **Upstream**: the provider's unchanged API.

## 4. Threat model

### 4.1 Assets

The value itself; the right to spend it (call the API as the user); the policy that says where it may go; the
receipts that say where it went.

### 4.2 Adversaries

| | Adversary | Can |
| --- | --- | --- |
| A1 | Injected agent | Anything the session allows: run commands, craft any request, read any file the agent can |
| A2 | Careless agent | Print, log, commit or paste what it holds |
| A3 | Code running as the consumer | A malicious package or MCP server inside the consumer's process or sandbox |
| A4 | Vendor and cloud storage | Keep transcripts, VM disks, CI logs forever |
| A5 | Network observer | See and replay traffic between consumer and swap point |
| A6 | Thief of a handle or grant | Holds a copy taken from a transcript or log |
| A7 | Approval attacker | Floods prompts, spoofs a prompt, words a request to look harmless |
| A8 | Web page in the user's browser | Sends requests to a swap point on the user's machine, by its address or by a name of the page's own that it points there (DNS rebinding) |

Out of scope: a compromised custodian or swap point host (root on the Mac), a malicious upstream beyond reflecting
the value, and side channels in response timing or size.

### 4.3 Goals and the control for each

| Goal | Control | Section |
| --- | --- | --- |
| G1 The value never reaches the agent, consumer, transcript, log, argv or a plaintext file | Only handles leave the custodian; swap point holds values in memory; response scrub | 5.1, 7.5 |
| G2 The value goes only to the hosts its policy names | Host normalised, then matched against the key's locations; refuse otherwise. The connection goes over TLS to that host, at a public address, checked on the address it really uses | 7.4, 7.7 |
| G3 The value goes only in its site | A handle anywhere but its site, or in another shape, is refused, never swapped | 7.4 |
| G4 A stolen handle is worthless off its swap point | A handle only means something to the swap point that minted it; a remote caller needs a grant, and a local swap point answers only what is sent to its own address, and no web page | 5.1, 7.1, 7.2 |
| G5 A stolen grant is worthless without the holder's key | Grants are bound to a key; every remote request carries a one-time DPoP proof for its method, URL, query and body | 5.4, 7.2 |
| G6 Delegation only narrows | Child grants are checked link by link against their parent, closed world | 5.4 |
| G7 Spending is bounded and visible | Methods, paths, rate, quota, hours, expiry; approval bound to one request digest; receipts first | 5.3, 8, 9 |
| G8 Every use is accountable | Keyed, numbered, value-free receipts written before the request leaves, with a head kept outside the log; no receipt, no request; a notice line when the answer held a value or a credential | 9 |
| G9 A key does not become a key the agent holds | Credentials the upstream hands back (listed shapes, session cookies, token headers, private keys) are cut from the response | 7.5 |
| G10 Only the user changes where a key may go | A key's policy comes from the custodian alone, never from a consumer, a request, or a file or setting the agent can write; every decision is made against the policy in force for that request | 5 |

### 4.4 What Stand-in does not stop

- Misuse inside the grant. An injected agent can still call the allowed host with the allowed methods. Stand-in bounds
  and records it; approval (section 8) is the answer for anything costly.
- An upstream that echoes the value in a form the scrub does not know and the decoded view (7.5) does not undo:
  reversed, split across responses, encrypted, or in a binary encoding. Two that a program may well write are among
  them: quoted-printable (`=2D`, in mail) and octal escapes (`\055`). A value with a letter past ASCII has more of them:
  a charset that 7.5 does not name (Windows-1250, KOI8-R), text read in the wrong charset twice, a named reference that
  only HTML 5 has (`&ccaron;`), and a `?` or U+FFFD where the letter was. All of the value but the letter can go out then. Text
  with more than 1 MiB of raw or escaped NULs, escaped line ends or backslashes between a few characters is cut in a stream, whatever
  it says (7.5), raw NULs in long runs excepted.
- Escapes more than two deep, other than the backslashes of JSON in JSON (7.5): percent-encoding or HTML escaping three times, and
  a character of the value that a program writes as `\u` and a number, in JSON three deep. Go does that to `&`, `<` and `>`, .NET to
  quotes and `+` too, Python to letters past ASCII. The same goes for a value that ends in the start of an escape (`%4`) with a
  character after it that completes the escape, where backslashes are written as entities.
- Thousands of bare line ends in a row between the lines of a value's base64, in a stream: they count as text, so the lines
  before them can go out. Without a stream such a body is withheld.
- Two keys' values that share characters in a text, so that the last of one are the first of the other. Such a text is
  withheld where both stand in a form that 7.5 lists. Where one of them is in an encoding that only the decoded view
  reads, the other's mark takes the characters they share, and the rest of it can go out. A program that writes one value
  after another shares none, so it takes a text made for it by someone who knows both.
- Exposure classes E1 and E2 (section 10): a credential handed out, or a child process that holds the value, is
  outside the swap point's reach. A minted token that stays in the swap point (5.2) is E0.
- A credential the upstream hands back with no prefix to know it by: a Cloudflare API token made before the 2026
  format, an AWS secret access key, a password an API sets. G9 cuts the listed shapes, cookies, token headers and
  private keys only. A key that can make keys of another kind should get `deny_paths` for those endpoints, and
  `withhold_fields` for the fields its upstream puts them in (5.3, 7.5).
- An API that takes its real method from an ordinary-looking parameter (`method=delete`): only the names listed in section 7.4
  step 7 count as an override. `deny_paths` or an approval is the answer.
- A server-side proxy or webhook at a bound host that sends requests on, headers and all, to a URL the agent names.
  The value then leaves for a host the policy never named, from the upstream's side. `paths` or `deny_paths` is the
  answer.
- A withheld field (7.5) the cut cannot read: a body in UTF-16 or another encoding that is not ASCII-compatible, a
  member inside a JSON document carried as a string (JSON in JSON), or a credential that is not a string value.
  The key's `deny_paths` is the answer for an endpoint that returns such a body.
- A guess confirmed. If the agent can make the upstream echo text it chose and that text is the whole value, the
  scrub marks it, and the agent learns its guess was right. That needs a whole value to guess (a value leaked
  before, or a password short enough to try them all); a part of one gets no answer (7.5). The notice line (section 9)
  puts every such echo on record. Base64 is compared by the characters whose six bits all come from the value, so a guess
  written in base64 that is wrong only in up to 4 bits at its start or its end counts as the whole. Of a value that holds
  another key's value, what is left without it counts as the whole after the mark of the inner one, which the agent can
  write itself: such a value is as hard to guess as its own part of it.

## 5. Objects

Encodings used throughout: base64url is RFC 4648 section 5 with no padding. "SHA-256 hex" is lowercase hex. JSON
arrays that are hashed are serialised with no whitespace and strings escaped as ECMAScript `JSON.stringify` does; for
arrays of strings that is the same byte string as JCS (RFC 8785). Times are integer seconds since the epoch. JSON that
decides something (a key policy, a configuration, and the header and claims of a grant, a proof, a statement or an
approval) is read strictly: valid UTF-8, no member twice in one object (names compared after their escapes are undone)
and no lone surrogate, or it is refused whole. A whole number is one from -(2^53 - 1) to 2^53 - 1, however it is
written (`600`, `6e2`): past that, parsers read different numbers. Parsers differ on which of two members counts, so
one signed text would otherwise say two things. An error message about such a text repeats none of it: a broken
configuration can hold a value. A JWS is taken only when each of its parts is base64url in its one spelling, its
header and claims are objects, and its header has no `crit` (it lists members a reader must understand, RFC 7515
4.1.11, and Stand-in defines none). `nbf` and `exp` count in every signed object, also where this text names neither
(RFC 7519 4.1.4 and 4.1.5): `nbf` at most 60 seconds ahead of the swap point's clock, `exp` later than it. A header
value is its bytes, each read as one Latin-1 character (HTTP allows bytes past ASCII in a value): "trimmed" removes
spaces and tabs at each end and nothing else, and "lowercased" folds `A` to `Z` only. A trim or a case fold that also
takes a no-break space or a Latin-1 capital would read one header two ways (16.15).

A key's policy (its locations, site, actions, paths, limits, approval and the rest of this section) is the user's,
held by the custodian. A swap point MUST take it from the custodian only: never from a consumer, a request header,
a manifest, a plugin or kit that declares where its own key should go, or a file, setting or environment variable
the agent can write. A change that widens a key (a new location, method, path or site, a looser limit, a weaker
approval) MUST be made by the user, verified as for an approval (section 8), and is written to the receipts. Every
decision is made against the policy in force when that request arrives: an approval, a remembered approval or a
cached decision made under an earlier policy MUST NOT carry a value anywhere the current policy does not allow
(G10). Docker Sandboxes 0.43 to 0.54 (CVE-2026-136998) shows the failure: a kit's approval recorded its
destinations, the proxy never read them again, and a changed kit sent the stored key to a host of its own (16.15).

### 5.1 Handle

```
handle  = "sti1_" name "_" random check
name    = UPALPHA *63( UPALPHA / DIGIT / "_" )
random  = 24base62        ; from a CSPRNG, each character uniform over the alphabet (about 143 bits)
check   = 6base62         ; see below
base62  = the alphabet "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", index 0 to 61
```

`check` is the first 8 bytes of SHA-256 over the ASCII string `"sti1_" name "_" random`, read as an unsigned big
endian integer, taken modulo 62^6 and written as six base62 digits, most significant first. In text, a handle is
the match of

```
(?<![A-Za-z0-9])sti1_([A-Z][A-Z0-9_]{0,63})_([A-Za-z0-9]{24})([A-Za-z0-9]{6})(?![A-Za-z0-9])
```

The last 30 characters are `random` and `check`; everything between `sti1_` and the final `_` is the name. A match
whose check is wrong is still treated as a handle when deciding where handles are (section 7.4 step 3); in a header
it is `unknown-handle` when looked up (step 5), and in the target it is `handle-outside-site` (step 3).

- A swap point MUST mint handles itself and MUST NOT derive them from the value.
- A handle is not a secret. Logs and transcripts MAY hold it. Secret scanners SHOULD skip matches whose check holds.
- Hushporter's `hp_NAME_<24>` is a legacy form. An implementation MAY accept it during migration; it is not part of
  Stand-in.

### 5.2 Sites

Where the handle goes in a request, and so where the swap point puts the value. There are two kinds, and three
site processors (below) built on them.

Header site: `{ "header": "Authorization", "template": "Bearer {secret}", "prefix": "" }`. The consumer sends the
header with `template`, `{secret}` replaced by `prefix` and the handle. The swap point removes that header and sends
it again with `{secret}` replaced by the value. Each member defaults on its own to the value shown, so `{ "header":
"X-Api-Key" }` alone means the template `Bearer {secret}`; give `template` whenever `header` is not `Authorization`.
The header name is matched in any case; the request MUST hold that header exactly once. A header site whose value,
template or prefix holds a control character (U+0000 to U+001F or U+007F) MUST stop the swap point from starting: CR
or LF would begin another header, and an HTTP stack that refuses them would fail the request only after its receipt
was written. A query site percent-encodes the value, so it takes any character. `header` is a header name (RFC 9110
5.1) and never one that starts with `STI-`; a template holds `{secret}` exactly once. The handle must be found where
the site puts it (section 5.1's pattern), so no letter or digit may stand next to it in the template: with
`token{secret}` the search would miss the handle, and it would go to the upstream on a request no rule of the key has
looked at. A policy that breaks any of this MUST stop the swap point from starting.

Query site: `{ "query": "key", "prefix": "" }`. The consumer puts the handle (after `prefix`) as the whole value of
that one query parameter. The swap point replaces that parameter's value with the percent-encoded value
(`encodeURIComponent`) and leaves every other byte of the target as it was. The query MUST hold exactly one
parameter of that name (names compared after percent-decoding); a second one, before or after, is `site-shape`,
since which one the upstream reads is up to the upstream.

`prefix` is empty, or up to 16 characters in all: letters, digits and `-`, with a `-` or `_` as the last one, so an
SDK that checks a key's shape (`sk-proj-`, `ghp_`) accepts the handle. One that ends in a letter or a digit is
refused: the handle after it would not be found. A query parameter name is 1 to 64 characters `[A-Za-z0-9_.-]`.

Signers, minters and the Basic login are site processors: the request names the handle in a site and the swap
point computes what goes upstream. Three are specified, minted sites, the SigV4 site and the Basic site; others
(HMAC request signing, say) are outside this version.

A minted site is a header site with a `mint` member: `{"header": "Authorization", "template": "Bearer {secret}",
"mint": {"kind": "github_app", "token_url": "https://api.github.com/app/installations/7/access_tokens",
"client_id": "123456", "body": "{\"repositories\":[\"hushporter\"]}"}}`. The key's value is long-lived and never
goes to the upstream the key is for; what does is a short-lived token the swap point mints with it, which takes the
value's place in the template. The consumer sends the handle exactly as for a header site, and every header-site
rule holds (one header, the exact template, `site-shape` otherwise). `mint` is closed world: `kind` (below),
`token_url` (an `https` URL of at most 2048 printable ASCII characters, written as the WHATWG parser writes it, with
no userinfo, no fragment (not even an empty one) and no dot segment; its host is lowercase letters, digits, dots
and dashes, with no punycode label, no last label starting `0x`, no trailing dot and no port 0, so never an IPv6
literal; its host need not be in `locations`), `client_id` (1 to 256 printable ASCII characters),
`body` (1 to 4096 characters), and for `oauth_jwt_bearer` only, `audience` (the server's issuer identifier, as RFC
8414 writes one: `https`, no userinfo, query or fragment, at most 2048 printable ASCII characters, sent exactly as
given since the server compares it as a plain string) and `subject` (1 to 256 printable ASCII characters). The manifest shows `"mint": {"kind": ...}` and nothing else of it. The kinds, and
what the swap point POSTs to `token_url` (form fields percent-encoded, unreserved characters plain):

| `kind` | The value | The token request | The token in a 2xx JSON answer |
| --- | --- | --- | --- |
| `oauth_refresh` | A refresh token | Form `grant_type=refresh_token`, `refresh_token` the value, `client_id` if given | `access_token`; `expires_in` (default 3600); a `refresh_token` replaces the value |
| `oauth_client_credentials` | A client secret | Form `grant_type=client_credentials`, `client_id`, `client_secret` the value, `scope` the body if given | `access_token`; `expires_in` |
| `oauth_jwt_bearer` (RFC 7523) | An RSA private key, PEM | Form `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion` an RS256 JWT `{iss: client_id, sub: subject or else client_id, aud: audience or else token_url, scope: body if given, iat, exp: iat + 300, jti: 16 random bytes in base64url}` | `access_token`; `expires_in` |
| `github_app` | The app's RSA private key, PEM | `Authorization: Bearer` an RS256 JWT `{iat: now - 60, exp: now + 540, iss: client_id}`, `Accept: application/vnd.github+json`, the body (a JSON object) if given | `token`; `expires_at` (RFC 3339, default an hour) |
| `cloudflare_child` | A token that may only make tokens | `Authorization: Bearer` the value, JSON `{name, policies: the body (a non-empty JSON array), expires_on: now + 3600 (RFC 3339, whole seconds)}` | `result.value`; an hour |

RFC 7523 requires the assertion's `sub`; with no `subject` it is the client, as for a service account. `jti` lets the
server refuse a replay of a captured assertion, and five minutes is enough for one token request. `audience` is for a
server that wants its issuer identifier rather than its token URL: RFC 10070 (November 2026) makes the issuer the only
audience for client authentication. The assertion's `typ` is `JWT`, so a server that asks for one of its own
(`oauth-wag+jwt` in draft-carleton-workload-authz-grant) refuses it. `client_id` is required for
`oauth_client_credentials`, `oauth_jwt_bearer` and `github_app`. A PEM value MUST be an RSA private key of at least
2048 bits (PKCS#1 or PKCS#8), and a `cloudflare_child` value holds no control character (it goes in a header). A
policy that breaks any of this MUST stop the swap point from starting. The token request asks `Accept:
application/json` unless the kind says otherwise, follows no redirect, and fails after 15 seconds or an answer over 64
KiB.

The token is minted at step 11, after the forward's receipt, and only when the swap point holds none valid for at
least 60 more seconds by its clock; one mint serves every request until then, and requests that arrive while a mint is
under way wait for it, so concurrent requests make one mint. Before the token request goes out the swap point writes a
receipt line `{"decision": "mint", "of": M, "name": NAME, "host": TOKEN_HOST}` (`of` the forward it is minting for).
An answer that is not 2xx, not JSON in valid UTF-8, or without a token of 1 to 4096 printable ASCII characters
(`expires_in` a positive integer, `expires_at` an RFC 3339 date and time such as `2026-10-29T12:00:00Z`, when present:
a date alone or a one-digit hour is not one) fails the mint: the request gets 502 `upstream` and nothing reaches the
upstream. So does a mint line that cannot be written, and then no token is asked for. The forward's receipt was
written by then, so the request counts against the limits like one that was sent (5.3). A token serves for the life
the answer gives it, and never longer than 86400 seconds. The minted token, and a refresh token the endpoint rotates
in, are held in memory only, are secrets like the value from then on (the scrub of 7.5 covers each, under the key's
name, as do receipts and logs), and the swap point SHOULD keep the last eight of each in its scrub after they are
replaced, tokens and refresh tokens counted apart (a run of rotations would otherwise push out tokens that still
work). A rotated refresh token replaces the value for the next mint, and the swap point SHOULD hand it to the
custodian at once, since the provider has already let the old one go. The exposure class stays E0: the agent holds
neither the value nor the token.

A SigV4 site (AWS Signature Version 4) is the whole site: `{"sigv4": {"access_key_id": "AKIA...", "region":
"eu-central-1", "service": "s3"}}`, the access key id 16 to 128 of `A-Z 0-9`, region and service 1 to 32 of `a-z 0-9
-`. The key's value is the secret access key, which AWS never sees on the wire, so there is nothing to swap: the swap
point signs. The manifest shows `{"sigv4": {"region", "service"}}`, never the access key id. The agent's SDK is given
the handle as its access key id, any secret (`stand-in`), and `base_url` as its endpoint; it signs with them, and that
signature is neither checked nor kept (a local manifest gives handles to any reader anyway; a relay needs a grant and
a proof). The request is refused unless exactly one `Authorization` holds `AWS4-HMAC-SHA256
Credential=<handle>/<yyyymmdd>/<region>/<service>/aws4_request, SignedHeaders=..., Signature=<64 hex>` with the key's
region and service (`handle-outside-site` when the handle is elsewhere, `site-shape` otherwise); when it has
`X-Amz-Security-Token` (`site-shape`); when `X-Amz-Content-SHA256` starts with `STREAMING-` in any case, a
chunk-signed body that cannot be signed again (`encoded-body`); and unless every path segment and every query name and
value is already encoded the way AWS canonicalises it, unreserved characters plain and every other byte `%XX` in upper
case, so that what is signed is what AWS reads (`site-shape`; the path must also be plain, step 6); and when a query
parameter is one of SigV4's own (`X-Amz-Algorithm`, `-Credential`, `-Date`, `-Expires`, `-SignedHeaders`,
`-Signature`, `-Security-Token`, in any case): a request is signed one way, in `Authorization`, and a presigned URL
would put the swap point's signature in a URL the upstream may echo back, good for a replay at AWS until it expires
(`site-shape`; with the handle in `X-Amz-Credential` it is `handle-outside-site`). At step 11 the swap point drops the
agent's `Authorization`, `X-Amz-Date`, `X-Amz-Content-SHA256` and `X-Amz-Security-Token`; adds `X-Amz-Content-SHA256`
with the hex SHA-256 of the body for the S3 family (`s3`, `s3-outposts`, `s3-object-lambda` and `s3express`), or when
the agent sent one; adds `X-Amz-Date` with the time of sending (`yyyymmddThhmmssZ`, UTC; an approval card may have
been open for minutes, and AWS refuses a date more than a few minutes old); and adds `Authorization` signed with the
access key id and the value over `host`, `content-type`, `content-md5` and every `x-amz-*` header it sends. The
canonical request is the AWS one: the method; the path as sent for the S3 family, encoded once more for any other
service; the query parameters sorted by name then value, a name without `=` written `name=`; each signed header
lowercased with its value trimmed and inner white space folded to one space, several values joined by `,`; the signed
header names; the hex SHA-256 of the body. A header it would sign whose value holds a byte other than a tab or
printable ASCII is refused (`site-shape`): AWS reads signed headers as ASCII (S3 metadata too), and the trim and the
hash of any other byte differ between stacks. The vectors in `poc/test/sigv4-vectors.json` come from botocore 1.35.0,
and both implementations give its signatures for them.

A Basic site is the whole site too: `{"basic": {"username": "x-access-token"}}`, for HTTP Basic login (RFC 7617),
which is how git sends a token over HTTPS (`https://USER:TOKEN@host/...`, or a credential helper). `username` is 1 to
256 printable ASCII characters other than `:`, and the value holds no control character. The consumer sends exactly
one `Authorization: Basic ` followed by the standard base64, with padding, of `username`, `:` and the handle; that
is what git and curl send. The manifest shows the username (it is not secret). At step 11 the swap point sends
`Authorization: Basic` and the base64 of `username`, `:` and the value instead. A git client is pointed at the swap
point by its URL: `git clone https://x-access-token:HANDLE@127.0.0.1:PORT/github.com/OWNER/REPO.git`, or a
`url.<base>.insteadOf` setting. git never holds the value, so nothing the repository's own config names can reach it
(section 7.8 has why that matters). git asks without a login first and logs in after the 401; that first request has
no handle and is forwarded as any such request is (step 4). A Basic site takes a gzip body (git compresses most
fetch requests): step 7. Fetching and pushing are both POST, so `approval: "writes"` would ask on every fetch; a key
for fetching only gets `deny_paths: ["/*/*/git-receive-pack"]` (GitHub's paths; another host's may differ). A push
larger than `max_body` is refused (`too-large`).

### 5.3 The `secret_use` authorization detail (RFC 9396)

```json
{
  "type": "secret_use",
  "identifier": "GITHUB_TOKEN",
  "locations": ["https://api.github.com"],
  "actions": ["GET", "POST"],
  "paths": ["/repos/kegolk/"],
  "limits": { "per_minute": 30, "quota": 500, "hours": "09-18" },
  "approval": "writes"
}
```

| Member | Meaning |
| --- | --- |
| `type` | `secret_use`; required (RFC 9396) |
| `identifier` | Key name (RFC 9396 common field); required |
| `locations` | `https://` origins exactly as step 1 of section 7.4 writes the host: lowercase, no trailing dot, no path and no final `/`, a port only when it is not 443 and from 1 to 65535; at least one (RFC 9396 common field) |
| `actions` | HTTP methods, `A` to `Z` only; empty or absent means any |
| `paths` | Path scopes, matched by whole segments: `/user` covers `/user` and `/user/repos`, never `/users/x`; a scope ending in `/` covers what is below it. Each starts with `/` and is printable ASCII. Empty or absent means any |
| `deny_paths` | Up to 64 path scopes the key may never be used on, whatever `paths` allows. Each starts with `/`, is printable ASCII, has no `%`, `;`, `?`, `#`, `//` or dot segment, and uses `*` only as a whole segment, which stands for any one segment. Matched by whole segments like `paths`, but compared the way an upstream might read the path: each request segment percent-decoded as UTF-8, cut at its first `;`, with white space trimmed from both ends and a segment of white space only dropped (white space as Java's `Character.isWhitespace` has it: tab, LF, VT, FF, CR, U+001C to U+0020, U+1680, U+2000 to U+2006, U+2008 to U+200A, U+2028, U+2029, U+205F, U+3000; Spring MVC read paths so until the CVE-2016-5007 fix), with A to Z lowered (ASCII only), so `/User/%54okens;x` and `/v1/%20/tokens%20` are under `/user/tokens` and `/v1/tokens`. The path is also compared with its last segment cut at its first `.`, when something is left before it: a format suffix, which Rails routes to the same action and Spring MVC before 5.3 matched by default, so `/user/tokens.json` is under `/user/tokens` too. A request segment that does not decode matches any segment of a deny path. Empty or absent means none |
| `limits.per_minute` | At most this many requests in any rolling 60 seconds |
| `limits.quota` | At most this many requests in the life of the key or the grant link that sets it |
| `limits.hours` | `"HH-HH"`, two digits each, 0 to 24, start not equal to end, in `tz` or else the swap point's local time; a start above the end wraps midnight |
| `limits.tz` | Only with `hours`: an IANA time zone name as the database spells it, letter case included (`UTC`, `Europe/Belgrade`). `hours` compares the hour the clock shows there: across a DST change a skipped hour never matches and a repeated one matches both times. A swap point SHOULD refuse another spelling (`europe/belgrade`), and MAY refuse an alias (`US/Eastern`) |
| `approval` | `none` (default), `writes` (every method but GET, HEAD and OPTIONS) or `each` |

`per_minute` and `quota` are positive integers; there is no zero limit (one implementation would read 0 as "none
allowed", another as "no limit"). The same members describe a key's own policy in the custodian (a key adds `name`,
`site`, `exp`, `note`, `withhold_fields`, section 7.5, `body_handles`, section 7.4, and `always_ask`, section 8.2; a
grant detail with `withhold_fields`, `body_handles` or `always_ask` is refused). Unknown members, unknown members of `limits` or `site`, and values outside these rules
MUST be refused, never ignored, in a grant and in a key policy alike: a misspelt `approval` must never turn an
approval off.

Budgets are shared down a chain. A request counts against the key's own limits and against the limits of every link
of its grant. It passes only if all of them have room, and then all are charged at once. So ten sub-agents with a
quota of 10 each spend at most their parent's quota between them, a holder cannot reset a quota by deriving a child
for its own key, and a request one link refuses spends nothing from the others. A request is charged when it passes
the limit checks (section 7.4 step 8), and gets the charge back when it is refused after that: not approved, changed
while its card was open, or with a receipt that could not be written (section 8). A request whose receipt says
`forward` counts, also when a mint failed or the upstream could not be reached.

### 5.4 Grant (remote consumers)

A grant is a chain of ES256 compact JWS, root first, joined by `~`, at most 5 links and 16384 bytes. Header
`{"typ":"sti-grant+jwt","alg":"ES256"}`. Claims:

| Claim | Root | Child |
| --- | --- | --- |
| `iss` | the custodian id | `urn:ietf:params:oauth:jwk-thumbprint:sha-256:` and the RFC 7638 thumbprint of the parent's `cnf.jwk` |
| `sub` | the agent this grant is for: text of 1 to 256 characters, required | the sub-agent, the same |
| `aud` | the swap point's audience | the same |
| `iat`, `exp` | integers; `exp` not before `iat` and at most 3600 after it; `exp` in the future and `iat` at most 60 s ahead of the swap point's clock | the same; `iat` not before the parent's; `exp` not after the parent's |
| `jti` | unique text of 1 to 128 characters, required; it SHOULD hold at least 128 random bits | the same, not repeated in the chain |
| `cnf` | `jwk`, the holder's P-256 public key, a point on the curve with no private part (any other is refused), and at most a `kid` beside it, which is a label | the child holder's key, the same |
| `depth`, `max_depth` | `depth` 0; `max_depth` an integer of 0 or more, chosen by the custodian, and required | parent's `depth` + 1, the same `max_depth`, `depth` never above it |
| `par` | absent, not even `null` | base64url SHA-256 of the parent's JWS signing input (the ASCII `header.payload`) |
| `authorization_details` | at least one `secret_use` detail | the same, each equal to or narrower than one of the parent's |

The root is signed by the custodian's key, the trust anchor the swap point is configured with. Each child is signed by
the private key of its parent's `cnf.jwk`. A child detail is narrower when it has the same `identifier`; its
`locations` are a subset; its `actions` are a subset (any non-empty set when the parent's is empty); each of its
`paths` is covered by one of the parent's (any non-empty set when the parent's is empty); each of the parent's
`deny_paths` is covered by one of its own (a deny path covers another when it has no more segments and each of its
segments is `*` or the same name, A to Z in either case; a name never covers `*`); every limit the parent sets is set
and not larger; `hours` and `tz` are unchanged when `hours` is set; and `approval` is at least as strict. The swap
point MUST verify every link against its one anchor and MUST also apply the custodian's own policy for the key: a
grant only ever narrows. Claims and header members not named here are ignored, as in any JWT; inside
`authorization_details` nothing unknown is ignored (section 5.3). Any member of `cnf` but `jwk` and `kid` is refused:
it would bind the grant in some other way too (RFC 7800), which nothing here checks. Only ES256 is accepted; the
signing key comes from the anchor or the parent link, never from a JWS header.

`sub` and `jti` name the consumer on the approval card and in receipts, so neither holds a character a person cannot
see there (the ones section 8 cleans out of the agent's words) or a lone surrogate. Cleaning such a name instead would
make two consumers one.

A holder writes the `sub` and `jti` of a grant it derives, so nothing in the chain stops it from taking the name of an
agent the user trusts. A swap point therefore ties a consumer name (`grant:SUB:JTI`, section 9) to the holder key it
came with first, and refuses a grant with the same name and another key (`consumer-proof`), for as long as the first
one lives and for the four hours a pass can last (8.2) after a card with that name was answered. A name in a root,
which the custodian gave, wins over one a holder took.

One grant per agent: a custodian issues each consumer its own root, with its own `sub` and key, never one shared by
all of a person's agents. A swap point MAY cache a verified chain by its SHA-256 until its earliest `exp`, and MUST
still check every link's `jti` against its revocation set on every request.

### 5.5 Custodian statements

The custodian changes what a running swap point trusts with signed statements, sent as the body of
`POST {swap point}/.well-known/stand-in/statements`. Each is an ES256 compact JWS by the trust anchor with claims
`iss` (the custodian id), `aud` (the swap point's audience), `iat` (within 300 seconds of the swap point's clock) and
`seq` (an integer above the last `seq` taken for that type). The body is the compact JWS as text; whitespace around
it is ignored. The answer is 200 `{"taken": "<typ>"}`, or a refusal as in section 7.6: 400 `bad-statement`. A swap
point without a custodian refuses every statement. So does a statement with a claim other than these four and its
type's own, with a time or a `seq` that is not a whole number, or with a device that is not exactly a `name` (text)
and a `jwk` (closed world, section 13).

A statement MUST be a line of the receipt log, on stable storage, before it counts (section 9), on a local swap
point too: a restart would otherwise bring a revoked link or a removed device back. When the line cannot be written
the answer is 503 `audit-failed`, nothing has changed, and the custodian sends the same statement again. A statement
counts from the next decision on, and for a request whose approval card is open (section 8); a request already
forwarded is not called back.

| `typ` | Further claims | Effect |
| --- | --- | --- |
| `sti-revocation+jwt` | `revoked`: a list of grant `jti` | Adds them to the revocation set; a later list takes none out. A revoked link refuses itself and every chain that contains it, at once |
| `sti-devices+jwt` | `devices`: a list of `{ "name", "jwk" }`, P-256 public keys | Replaces the approver's device keys (section 8.1), and forgets every remembered approval (section 8): the device that gave it may be the one taken away. Once a swap point has had device keys, only signed approvals count, even if a later list is empty |

### 5.6 Signed approval

`{"typ":"sti-approval+jwt","alg":"ES256"}` (the `typ` is required) with claims `aud` (the swap point's audience), `digest` (the card digest,
section 8), `decision` (`allow` or `deny`, nothing else), `iat`, `exp` (whole seconds, `exp - iat` at most 300), `jti`
(not empty), and for a remembered read `remember` (seconds) and `uses`. Section 8.1 says when it is required.

## 6. Discovery

`GET {swap point}/.well-known/stand-in` returns the manifest. It MUST NOT contain a value. A local swap point answers
its loopback peers. A relay answers only a request with `STI-Grant` and a DPoP proof (section 7.2) for `GET
{audience}/.well-known/stand-in` with an empty body (the proof's `htu` is that URL, on the audience whatever the
public URL is), and lists only the keys the leaf grant's details name; anything else gets 401 `consumer-proof`. A
query on the manifest's path changes nothing in the answer; the proof's `rqh` binds it like any other. A method the
path does not take gets 405 with `Allow`: `GET` and `HEAD` on the manifest, `POST` on
`/.well-known/stand-in/statements`. Every other path under `/.well-known/` gets 404, never a manifest. So the names,
hosts and limits of a relay's keys are not public.

```json
{
  "stand_in": "1.0",
  "audience": "https://relay.example.net",
  "receipt_jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." },
  "max_body": 16777216,
  "keys": [{
    "name": "GITHUB_TOKEN",
    "handle": "sti1_GITHUB_TOKEN_Q8x3...7KdP2a",
    "locations": ["https://api.github.com"],
    "site": { "header": "Authorization", "template": "Bearer {secret}", "prefix": "" },
    "actions": ["GET", "POST"], "paths": ["/repos/kegolk/"],
    "limits": { "per_minute": 30 }, "approval": "writes", "exposure": "E0",
    "exp": 1798675200, "handle_exp": 1793216400,
    "note": "read-only token for my repos",
    "base_url": "https://relay.example.net/api.github.com"
  }]
}
```

Every key object always holds `name`, `handle`, `locations`, `site` (with every member, defaults filled in), `actions`
and `paths` (arrays, empty for any), `limits` (an object, empty for none), `approval`, `exposure` and `base_url`;
`deny_paths`, `withhold_fields`, `body_handles` (only when `"pass"`), `exp`, `handle_exp` and `note` only when set.
`base_url` is the audience, `/`, and the host of the first location. `exp` is when the key stops working (`expired`);
`handle_exp` is when this handle stops working. Reading the manifest after `handle_exp` gives a new handle, and the
old one stays `expired`. A rotated handle stops at once (`unknown-handle`). `receipt_jwk` checks receipt exports
(section 9.1). `max_body` is the largest request body the swap point takes, in bytes: at least 1048576 (1 MiB) and at
most 67108864 (64 MiB). A body is read whole before the decision, because its hash is in the proof and the receipt, so
this bounds what one request can make the swap point hold. The MCP tool `list_keys` returns the same key objects, and
an env file writes `GITHUB_TOKEN=<handle>` and `GITHUB_BASE_URL=<base_url>`.

## 7. Using a key

### 7.1 Transparent route

The consumer sends the request to `{audience}/{host}{target}`, with the handle in its site. Any SDK with a base-URL
setting works unchanged.

```http
GET /api.github.com/repos/kegolk/hushporter HTTP/1.1
Host: 127.0.0.1:8899
Authorization: Bearer sti1_GITHUB_TOKEN_Q8x3...7KdP2a
```

The request target is `/{host}` followed by either nothing or `/{target}`: `{host}` is everything after the first
`/` up to the next `/`, and is not empty; `{target}` is the rest, starting with `/` (nothing is `/`). Any other
request target (an empty host, `?` or `#` before the second `/`) gets 404; a `#` after it makes the target not exact.
The target, path and query, is forwarded byte for byte as it was checked. It MUST be exact, or it is refused
(`path-not-plain`). A target is exact when the WHATWG URL Standard parser, given `https://{host}` and the target,
returns the same origin (a port is the host's, so `:443` is judged in step 1 and 2 as another origin, not here) and
a path and query equal to the target, with an empty query counting as none: `/x?` is not exact, since most HTTP
clients send it as `/x`. For an implementation without that parser, a target is exact when all of these hold:

- it starts with `/` and holds printable ASCII only, with no space, tab, CR, LF, `#` or backslash, and does not end
  in `?`;
- no path segment is `.` or `..` in any spelling (`%2e` or `%2E` for either dot);
- the path holds none of `"`, `<`, `>`, `` ` ``, `{`, `}`, and the query none of `"`, `<`, `>`, `'`.

So a target of `.evil.example/x` or `@evil.example/` never reaches another host, and what was checked is what goes
out.

Methods are case-sensitive (RFC 9110 9.1): `get` is not `GET`, and an upstream may read it either way, so a method
that is not all uppercase letters is refused with 400 before any decision. That, an HTTP/1.1 request without exactly
one `Host`, and anything else the HTTP layer cannot parse (a byte outside printable ASCII in the request line, say)
MAY be answered with a bare 400 or a closed connection, with no receipt: no decision was made. Everything the layer
hands on is decided in section 7.4 order.

Whether a request may skip the grant is decided by the listener, never by a header the consumer sends. A local swap
point serves loopback peers only (anything else gets 403) and MUST check that the peer is an allowed local process;
which processes are allowed is the custodian's policy (Hushporter S28 checks the peer's code signature), outside
what the suite can test. That check cannot tell a program from a web page: a browser is a local process too, and it
sends what any page asks it to. So before anything else, its own paths included, a local swap point MUST check that a
request is for its own address and that no other page sent it, and answer 403 otherwise:

- there is exactly one `Host`, and it is an own name: `127.0.0.1`, `localhost` or `[::1]` with this swap point's port
  (which may be left out when it is 80), or a name the configuration adds, in any letter case. A swap point MAY take
  the loopback address the connection came in on as well. A page can point a name of its own at 127.0.0.1 (DNS
  rebinding), and then `Host` is that name;
- every `Origin` is `http://` and an own name. With no `Origin`, a `Sec-Fetch-Site` header, which browsers add to what
  a page asks for, is `same-origin` or `none`. Programs send neither header.

The names a configuration adds (`local_names`, for a container or a name in `/etc/hosts`) are at most 16, each a host
as step 1 of section 7.4 writes it, with a port when it is not this swap point's own; there is no wildcard, and a
configuration that breaks this, or gives a relay such names, stops the start. The 403 is plain text, with no
`STI-Refusal` and no receipt: no decision was made. A relay need not check `Host`: every request it takes carries a
proof for its public URL, which no page can make, and a proxy in front of it may write a `Host` of its own. A relay,
any listener other machines reach, MUST require a grant and a proof on every request: a request without `STI-Grant`,
such as a handle alone stolen from a transcript, gets 401 `consumer-proof`. A local swap point MAY also accept grants,
and then treats that request as remote.

A request outside the route (not `/{host}...` and not a section 6 or 11.1 path) gets 404, and so does any other path
under `/.well-known/`. An upstream that cannot be reached gets 502 after the receipt was written. A request body
longer than `max_body` gets 413 `too-large` before any decision and is never forwarded, so no receipt is written; the
swap point keeps no more of it than `max_body` and MAY close the connection after answering.

### 7.2 Remote consumers

A consumer that is not on the custodian's machine adds its grant and a DPoP proof:

```http
POST /api.github.com/repos/kegolk/hushporter/issues HTTP/1.1
Host: relay.example.net
Authorization: Bearer sti1_GITHUB_TOKEN_Q8x3...7KdP2a
Content-Type: application/json
STI-Grant: eyJ0eXAiOiJzdGktZ3JhbnQrand0Ii...~eyJ0eXAiOi...
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImp3ayI6...
```

The proof (RFC 9449) MUST be signed by the leaf's `cnf.jwk`, carry that key in its header, and have:

- `htm`: the method.
- `htu`: the swap point's configured public URL (by default its audience), `/`, the normalised host and the target's
  path exactly as checked, with no query or fragment. Scheme and host are compared case-insensitively, the rest
  exactly; never a prefix or suffix match. The swap point builds the URL it compares from what it checked, never
  from a URL the caller hands it.
- `iat` within 60 seconds of the swap point's clock (and `nbf` and `exp`, when it has them, as section 5 says), and a
  `jti` (at most 128 characters) not seen in the last 300
  seconds, a restart in between included (section 9). Swap points that serve one audience MUST share that memory of
  seen `jti` values.
- `ath`: base64url SHA-256 of the whole `STI-Grant` value.
- `rqh`: Stand-in's addition, because RFC 9449 leaves the query and body unbound. It is base64url SHA-256 of the
  JSON array `[method, path and query of the proof URL, SHA-256 hex of the body, Content-Type]`. The proof URL is
  the public URL, `/`, the host and the target, so its path is the public URL's path (often empty), then `/{host}`,
  then the target's path. Content-Type is the header's value, trimmed
  and lowercased (section 5), or `""` when absent; its Latin-1 characters go into the JSON as UTF-8. Other headers stay unbound: SDKs add their own, and the swap point sets the
  one that matters.

A remote request without a handle is refused (`out-of-grant`): a swap point is never an open proxy.

### 7.3 MCP binding

An MCP server that is a swap point, or fronts one, offers these tools over any MCP transport. No tool takes or
returns a value.

| Tool | Input | Result |
| --- | --- | --- |
| `list_keys` | none | `structuredContent.keys`: the section 6 key objects |
| `http_request` | `key` (a name), `url` (`https://host/path?query`), `method` (default GET), `headers` (object of strings), `body` (string), `reason` | `structuredContent`: `status`, `headers` (scrubbed), `body` (scrubbed text) |
| `request_key` (MAY) | `name`, `host`, `reason` | The custodian collects the value from the user in its own UI and returns only the new key object |

For `http_request` the server puts the handle in the key's site itself; the agent never handles it. The arguments are
read as the table gives them: an argument it does not name, one of another type, a header name that is not one (RFC
9110 5.1), or a method that is not all letters is `bad-request`; `null` counts as left out. A header name that starts
with `STI-` is `site-shape`: those are the swap point's to set. `method` is raised to upper case. `url` is taken as it
is written, never through a parser that repairs it: `https://`, the host up to the next `/` or `?`, and the target.
One that is not `https`, or has userinfo or a fragment, is `bad-host`; one that already holds the key's query
parameter is `site-shape`. A port, a dot segment or a space in it is then judged as in any request (`host-not-bound`,
`path-not-plain`), and so is a body longer than `max_body` (`too-large`). The request then goes through the same
decision (section 7.4) with `{target}` the URL's path and query. A refusal is a tool result with `isError: true` whose
`structuredContent` is the section 7.6 problem object; the server MAY add codes of its own (`unknown-key`) with the
same type prefix. The consumer is `local`; `reason` is the agent's reason, cleaned as section 8 says. The reference
speaks protocol version 2026-07-28 over stdio. Each modern request carries its version and client capabilities in
`params._meta`. `server/discover` returns the supported revisions, server capabilities and, when supplied, the server
identity. A client can send a tool request directly. A version mismatch is JSON-RPC `-32022` with the requested
revision and the supported revisions. A legacy client can still negotiate its handshake revision with `initialize`.
See the [MCP version rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) and [discovery
result](https://modelcontextprotocol.io/specification/2026-07-28/server/discover).

### 7.4 Decision order

A swap point MUST decide in this order and MUST refuse at the first failure. Every decision, forward or refusal,
writes a receipt (section 9). A request turned away before step 1 (the 403 of a local swap point, a 404 or 405, a bare
400 and the 413 of section 7.1) is no decision and writes none.

The request decided is the one that goes on. Before step 1 the swap point notes whether the request asks to change
protocol (step 2), then drops the headers that are for its own hop (RFC 9110 7.6.1): `Connection`, `Keep-Alive`,
`Proxy-Connection`, `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, `Host`, `Content-Length`, `Expect` (it has
answered `100 Continue` itself), and every header a `Connection` header names, each name read as section 5 reads
a header value. `Proxy-Authorization` stays to be searched (step 3) and is never sent on (step 11). A header dropped
here is not searched, not checked and not forwarded.

A swap point whose values sit behind a lock of the device (a store that locks with the screen or with sleep, or when
an unlock window ends) MAY stop deciding while it is locked. It then refuses every request it would decide with 423
`locked`, before step 1: nothing goes upstream, no rate, quota or budget is charged, and no approval is asked. The
refusal writes its receipt like any other. Once unlocked it decides again without a restart. The manifest is not a
decision and may still be served.

1. Host. Refuse anything but printable ASCII before lowercasing (lowercasing first would turn the Kelvin sign U+212A
   into `k`). Then lowercase, drop every trailing dot, and allow only letters, digits, dots and dashes, with an
   optional `:port`, 1 to 65535 with no leading zero; refuse userinfo, `/`, backslash, `%`, an empty label or a
   leading dot (`bad-host`). A port, even the default one, makes another origin than none.
2. Method, target and binding. Refuse `TRACE` (it echoes the request, value and all), `CONNECT` (a tunnel no rule
   sees into), a request asking to change protocol (an `Upgrade` header, `upgrade` among the `Connection` names, or
   `HTTP2-Settings`: a WebSocket or h2c connection is a stream no rule or scrub sees into), and a `GET` or `HEAD` with a body (it has no meaning, RFC 9110 9.3.1, and is how requests are
   smuggled past a server that ignores it), and two `Content-Type` headers (the checks would read one and the upstream
   perhaps the other), all `bad-request`, with a handle or without. Then a target that is not exact (section 7.1,
   `path-not-plain`), and a host no key is bound to (`host-not-bound`).
3. Where the handles are. Handles are found with the section 5.1 pattern in every header value, the target and the
   body (decoded as UTF-8). Refuse a handle in the body (`handle-outside-site`) unless exactly one handle is in the
   headers and target and it is one this swap point issued for a key whose `body_handles` is `"pass"`; more than one
   handle in the headers and target together (`one-handle`), and a handle in the target that is in the path, or that is not a handle this
   swap point issued for a key with a query site (`handle-outside-site`). A handle the consumer encodes is not found,
   and is not swapped either, so hiding one sends only the handle, with two exceptions. A header value that is
   `Basic` (in any case), spaces or tabs, and a token of standard base64 with its padding that encodes back to the
   same token is also searched as what that base64 decodes to, read byte for byte, and a handle found there counts
   as in that header. A body with `Content-Encoding: gzip`, the only coding, is searched as what it decompresses to
   when it is one gzip member (RFC 1952) with no optional header field (the flags byte 0, as git and zlib write it),
   its CRC-32 and size right, nothing after it, and at most `max_body` bytes when decompressed; otherwise as it is.
   What follows a member, a second member above all, some decoders read and others drop, so the checks could not
   read it as every upstream does. `Proxy-Authorization`, `DPoP` and the `STI-*` headers are searched like any header,
   though they are never sent on (step 11).
   `body_handles` (a key member, `"refuse"` by default, or `"pass"`) is for an agent whose next request carries its
   own transcript, which can hold handles it has seen (an agent that ran `env`, with its API key's handle in its
   environment). Under `"pass"`, every handle in the body, of any key, goes to the upstream byte for byte; nothing is
   ever swapped into a body; the rules for the headers and target are unchanged; and the forward's receipt line has
   `"body_handles": N`, the number of handles passed. A handle the upstream sees is no use without this swap point,
   which a remote caller reaches only with a grant.
4. Remote. A request with an `STI-Grant` header is remote, an empty one included, and so is every request on a relay.
   It must hold exactly one `STI-Grant` and exactly one `DPoP`. Verify the grant chain and the proof (sections 5.4,
   7.2), the revocation set, and that the consumer's name is this holder's (5.4), all `consumer-proof`. A remote
   request with no handle is refused (`out-of-grant`). A local request with no handle is forwarded, its receipt with
   no `name`, and with `STI-*` headers, `DPoP`, `Proxy-Authorization`, `Accept-Encoding` and `Accept-Charset` dropped
   (the scrub reads its response too, 7.5).
5. The key. Look it up by handle (`unknown-handle`, also for a rotated handle); refuse an expired handle
   (`expired`); refuse the handle outside its key's site (`handle-outside-site`: a header-site handle in the query or
   in another header, a query-site handle in a header) or in any other shape than the site gives, exactly
   (`site-shape`: for a header site the whole header value is the template with `prefix` and the handle in it; for a
   query site one `&`-separated parameter of the query is exactly `{query}={prefix}{handle}`; for a Basic site the
   one `Authorization` is exactly `Basic ` and the base64 of `{username}:{handle}`); refuse a host not in
   the key's locations (`not-bound-here`); refuse an expired key (`expired`).
6. Scope. When the key has paths or deny paths, or the request is remote, the path must be plain: no dot segment in
   any spelling (`.`, `..`, and `..;`, which Tomcat and Spring read as `..`), no `%2e`, `%2f`, `%5c`, `%25` or `%3b`
   in any case, no `//` (`path-not-plain`). On every request that carries a handle, whatever the key's rules, no
   header that rewrites the path upstream: a name that is `url`, `uri` or `path`, or ends in one after `-` or `_`, in
   any case (`path-not-plain`). Symfony and Zend Framework routed on `X-Original-URL` and `X-Rewrite-URL`
   (CVE-2018-14773; PHP reads `_` as `-`), and proxies set `X-Original-URI`, `X-Forwarded-Uri` and
   `X-Envoy-Original-Path`: the path checked here, and shown on an approval card, would not be the one the upstream
   acts on. Then the key's methods (`out-of-scope`).
7. Body encoding, on every request that carries a handle: refuse a `Content-Encoding` member other than `identity`
   (empty members aside), and a `Content-Type` charset other than `utf-8`, `utf8` or `us-ascii` in any case, every
   `charset` parameter counted, its value trimmed of quotes too (`encoded-body`). The checks read the body as UTF-8; a body the
   upstream would read another way could hide what they look for. On a Basic site, one `Content-Encoding: gzip` is
   taken when the body is a gzip member step 3 reads (`encoded-body` otherwise); the checks of this step then read
   what it decompresses to, and the body goes upstream as it was sent.
   Method override, on every request that carries a handle, whatever the key's rules (`method-override`). Any of
   these counts:
   - a header whose name contains `method` in any case, except `Access-Control-Request-Method`;
   - an override field in the query (everything after the first `?`, whatever other `?` it holds) or in the body read
     as a form: after one leading `?`, the names split at `&` and at `;`;
   - an override field as a multipart `name=`, as it stands or with each backslash before a character dropped (Rack
     unquotes it so), or as an RFC 2231 `name*=` (Go's mime package reads those). An RFC 2231 continuation, `name*0=`
     or `name*1*=`, counts outright, and so does a `name*=` that does not percent-decode to UTF-8;
   - a `_method` key at any depth of a JSON body, after JSON unescaping, or `"_method"` and a colon anywhere in a body;
   - a body that looks like JSON (after one BOM and JSON white space it opens `{` or `[`) and nests deeper than 64
     levels, counted on the text whether it parses or not;
   - a body that looks like JSON, does not parse, holds what could spell an override (`method`, `httpheaders`, `%`,
     `\`, a NUL, or `name` and `*`), and is sent as JSON: with no Content-Type, an empty one, or one that contains
     `json` in any case. A lenient reader (Jackson stops after the first value) could still take a key from it.

   The override fields are the names servers are known to take a method from: `_method` (Rack, Laravel, Symfony),
   `_HttpMethod` (Salesforce), `$httpMethod` and `$httpHeaders` (Google's Closure RPC client),
   `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` as fields (ASP.NET MVC writes the first as a
   hidden field) and `x-tunneled-method` (Catalyst, Plack). A plain `method` or `httpMethod` does not count: too many
   APIs mean something else by it (JSON-RPC, AWS API Gateway). An API that takes its method from such a parameter needs
   a `deny_paths` entry or an approval (4.4).

   Field names are compared the way PHP reads them: percent-decoded, `+` as a space, again until nothing changes and at
   most four times; white space at the start dropped; a `[...]` suffix dropped; white space other than a space dropped at
   the end; then space, `.` and `[` read as `_`; `A` to `Z` in any case. So `.method`, `+.method` and `%255Fmethod` are `_method`. A name with a NUL in it is read both cut
   at the NUL, as PHP does (`_method%00x` is `_method`), and with the NUL dropped. The body is read as UTF-8 (a byte
   that is no part of a character stands for U+FFFD) and again with NUL bytes removed, which is how UTF-16 text with
   ASCII names reads. White space in these checks is one set: U+0009 to U+000D, space, U+0085, U+00A0, U+1680, U+2000 to
   U+200A, U+2028, U+2029, U+202F, U+205F, U+3000 and U+FEFF.
   Every check on a request MUST take time in proportion to the request's length, whatever is in it: one swap point
   serves many agents, and a regular expression that backtracks lets one of them stop it for all (the reference stood
   still for 28 seconds on 4 KB of `name*` and spaces, 16.15).
   Then the key's paths and deny paths (`out-of-scope`), and every link of the grant: each link must have a detail
   for this key that allows the origin, method and path, the path under none of that detail's deny paths
   (`out-of-grant`). Every detail of a link that allows the request applies, not
   the first one: each one's limits count in step 8 and the strictest approval of all of them applies in step 9, so
   the order of details never changes a decision.
8. Limits of the key and of every applying detail of every link, charged together (section 5.3). Take the key
   first, then each link root first and each detail in the order of the link; for each, check hours
   (`outside-hours`), then rate (`rate-limited`), then quota (`quota`), and refuse at the first that fails. Each
   detail of each link has counters of its own, named by the SHA-256 of the link's JWS signing input and the
   detail's position in it, so every chain that holds that link spends from them. Not by `jti`: a holder chooses its
   child's `jti`, and could pick a sibling's to spend that sibling's counters.
9. Approval (section 8), when the key or any link asks for it: the strictest of them applies. A card can be open for
   minutes, so once it is approved the swap point looks again at what can have changed (section 8).
10. Write the receipt. If that fails, refuse (`audit-failed`) and send nothing.
11. Put the value in the site (for a minted site, the token, minted now if need be: 5.2), literally (no template
    expansion of `$` or anything else in the value) and as its UTF-8 bytes, drop every `STI-*` header,
    `DPoP`, `Proxy-Authorization`, `Accept-Encoding`, `Accept-Charset`, and any `Range` or `If-Range`, and forward. Never
    follow a redirect. (A local request with no handle went out at step 4 and keeps `Range` and `If-Range`: it carries no value.) If the upstream
    cannot be reached, answer 502 `upstream`; the receipt already says `forward`. A swap point adds no `Via`, though
    RFC 9110 7.6.3 asks a gateway for one: 1.0 was frozen without it, and a 1.x revision may add it.

### 7.5 Response duties

- Scrub the value of every key from the response, headers and body, in these forms: plain; JSON-escaped once and
  twice, with and without `\/` (PHP's `json_encode`), and twice with `/` escaped the first time only, each also with
  every character past ASCII as `\uXXXX`; percent-encoded the RFC 3986 way and the `encodeURIComponent`
  way, either hex case, `+` for space; HTML (`htmlspecialchars` with `&#039;`, `&#39;`, `&#x27;` and `&apos;` for
  the quote, and every character as a decimal or lowercase or uppercase hex entity); hex in both cases; standard and
  URL-safe base64, whole, without padding, and at all three byte alignments (only the characters whose six bits all
  come from the value); UTF-16 in either byte order. Forms shorter than 8
  characters are skipped. Hex entities are written `&#x` with lowercase or uppercase digits; the decoded view below
  reads `&#X` too. Scanning left to right, at each position the longest form that matches is replaced by
  `[secret NAME]`. Where a form of another key's value starts inside a form and ends after it, marking the first would
  leave the rest of the second, so the body or header is withheld (a stream is cut).
- A value that holds a line end counts in two more spellings: with every line end in it as LF, and with every one as CR LF,
  since a program that prints it may write either.
- A value with a character past ASCII comes back in other spellings than its own, with the rest of it as it was. Each of
  these counts as the value itself, in every rule of this section, where it differs from the ones before it: its UTF-8
  bytes read as Latin-1 (`é` as `Ã©`, what Node and Python make of a header) and as Windows-1252 (what browsers and MySQL
  call latin1); and its text written in Latin-1 and in Windows-1252 (`é` as the one byte E9), where every character has a
  byte there. The last two are bytes and not UTF-8, so of the forms above they have no `\uXXXX`, no numeric entities
  and no UTF-16: those write the character, which is the value's own spelling. Where such bytes are UTF-8 all the same,
  they are that text. In Windows-1252 the bytes 81, 8D, 8F, 90 and 9D stand for the control characters of the same
  number, as WHATWG has it. So the scrub works on bytes: a response decoded as UTF-8 first has lost the letter.
- Header names are checked too, ignoring letter case (HTTP stacks lowercase names, and a lowercased hex value is the
  whole value): a response header whose name holds a form or a value in any case, plainly or in the decoded view
  below, is dropped whole, since a name cannot carry a `[secret NAME]` mark.
- Then check a decoded view of the scrubbed text: NUL characters dropped, then HTML numeric entities (with any
  number of leading zeros and all the digits there are, and left as they stand when no character has that number),
  every HTML named reference of at most 8 letters that stands for one ASCII character, in
  any letter case (`amp`, `lt`, `quot`, `sol`, `colon`, `lowbar`, `period`, `commat`, `percnt`, `bsol` and the rest of
  WHATWG's list), `nbsp` as a space, the other 247 names of HTML 4.01 in their own letter case (`&eacute;` is not
  `&Eacute;`; PHP's `htmlentities` writes them), `\uXXXX` (two of them that are a surrogate pair are one character),
  `\xXX`, backslash escapes and percent escapes undone, all of that twice, and NUL characters dropped again at the end.
  `\n`, `\r`, `\t`, `\b`, `\f` and `\0` are the control characters they stand for, a backslash before any other character is
  that character.
  If any value is readable there, or its base64 or hex with line ends left out, or any form is still present, withhold
  the body or header rather than send it: replace it with a short notice that names no value. A swap point MAY mark such
  a value in place as `[secret NAME]` instead, all of it as it stands in the text, when what goes out then passes this
  check. Implementations MAY undo more. The view is taken of the text with only the forms marked as well as of the text
  that goes out, since a credential shape (below) may have taken a value's first characters.
- JSON writes a line end, a quote and a backslash with a backslash before it (PHP a slash too), and JSON inside JSON doubles
  those each time: `\n`, `\\n`, `\\\\n`. So a value of several lines, or its base64 in lines, can stand in a text with more
  backslashes than two rounds undo. The **flat view** of a text is that text without CR, LF and TAB and without backslashes, each
  run of backslashes together with one `n`, `r`, `t`, `u000a`, `u000d`, `u0009`, `x0a`, `x0d` or `x09` after it (`\\+(?:[nrt]|
  u000[9aAdD]|x0[9aAdD])?|[\r\n\t]+`, every match left out). JSON in JSON reads the same there however deep it is. These count as
  readable too:
  - a value, made flat itself, in the flat view of the text as it is, of the text after one round and of the decoded view, when
    at least 8 characters of it are left. A round undone in the text undoes a `%41` in the value as well, so a value that holds
    `&`, `\` or `%` counts there as it looks after one round and after two, with its backslashes read or left out first, and with
    only its percent escapes or only its entities undone;
  - its base64 or hex in the flat view of the decoded view. A private key (below) is told there as well;
  - each of these where the backslashes are left out before the two rounds and once more after them. JSON in JSON in HTML has
    `\\\&quot;`, and a round reads `\&` as a `&`, so the quote never shows. A text without a backslash, or without `&` and `%`
    once it is flat, has nothing more to show here;
  - a value, its base64 or its hex that starts with the letters the flat view leaves out: a backslash right before a base64 that
    begins with an `n` makes a line end of the two.

  A program may also put a backslash before any character at all. So the text is read once more with the letter for each `\n`
  and the like, for a value, its base64 and its hex, and in that reading once more without any CR, LF, TAB and backslash, for
  base64, hex and private keys.
- Text right before a value can end in the start of an escape (`%4`, `\u00`, `&#x`), which then takes the first
  characters of the value with it and leaves the rest. A value can hold what looks like an escape itself. So a value
  (and its base64 and hex) also counts as readable when it is read from its own first character on, at any place in the
  text, inside an escape too: each character as it stands, as the escape that starts there, or as the escape that is
  there once those inside it are undone (`%5Cu0061`, `%%36%31`), and what decodes to NUL left out. For a value without
  `&`, `\` and `%` it is enough to start at the places inside an escape and to undo every escape from there on. A value
  that holds one of the three is read in every one of these ways at every character. One that still holds a `&` or a `%` when
  it is made flat is read so in its flat form as well, and what the flat view leaves out is passed over in the text: a letter
  `n`, `r` or `t` after a backslash is read both as itself and as left out, and a letter that starts an escape there ends no
  value that has no backslash before it (else what is before `\x71` is a guess at all but the last letter of a value that ends in
  `x`, and gets an answer). The `u` and the `x` of an escape can be capital letters
  (PHP reads `\X41` as `A`). A numeric entity takes any number of
  zeros, so an escape has no greatest length: a swap point SHOULD NOT read on anew from each place in one, which takes
  seconds for 200 KB of zeros when a value is long.
- A value can hold another key's value (`id:secret`, where `id` is a key too). Where the outer one is in an encoding no form
  lists, the inner one may still be in one, and its mark breaks the outer one up. So what marking the inner ones makes of
  such a value (`[secret ID]:secret`), of its base64 and of its hex counts as that value in the checks of the decoded view.
- Only a whole value counts. A swap point MUST NOT give an answer of any kind to a part of one: not a mark, not a
  withheld body, not a cut, not a notice. An agent that can store text at the upstream could otherwise try a value a
  few characters at a time. Line ends, tabs and backslashes in a value, and a letter `n`, `r`, `t` or `0` after one of
  those, do not make a part: what has all the rest of a value in a row counts as the whole of it. For the same reason
  the work a check does SHOULD follow from the text and the lengths of the values alone, not from how much of a value
  the text holds.
- The body is scrubbed as bytes, not as text: each form and each value is matched as its UTF-8 bytes, and every
  other byte leaves exactly as it came, so an image, a PDF or a protobuf body is unchanged unless it holds a form.
  A swap point MUST NOT transcode a body or replace bytes that are not valid UTF-8. In the decoded view of a body,
  an entity or `\u` escape stands for its code point's UTF-8 bytes and a percent escape for the one byte it names.
- A streamed body is released as it arrives except a held-back tail: at least one character shorter than the longest
  form, and long enough that its decoded view holds the longest value, or its base64 or hex, or the longest string a
  credential shape (below) needs to be told, less one character, and 44 characters more (up to 1 MiB), measured in the
  flat view of the decoded view, or in the one with the backslashes left out first where that is shorter. So a NUL, raw
  or decoded, does not count, nor does a backslash, a line end or a tab that is written as an escape. A CR, LF or TAB
  that stands in the body as such does count: some servers keep a stream open with those, and they have to go through.
  44 is the most characters an escape has here (an entity with 31 zeros): what is left of one that the tail starts
  inside is read as characters too, `mp;` of `&amp;#112;` or most of an entity whose own characters are
  percent-encoded. A tail measured in raw characters alone lets an encoding that no form lists but the decoded view
  reads (zero-padded entities, every other character escaped, characters spread over runs of NUL) out all but its last
  character before the cut, when it arrives a few bytes at a time.
- When the pending text holds fewer characters than that, the NULs before its first character (raw, `%00`, `%2500`,
  `&#0;`, `&#x0;` with any number of zeros, `\u0000`, `\x00`) may go out, so a body of NULs is not held whole. A run of
  more than 16 raw NULs is held as 16 of them and a count, and goes out at its full length, so a file with a gigabyte of
  zeros in it passes. If the tail reaches 1 MiB and still holds fewer characters, and text would have to go out, the
  stream is cut, or the body withheld, **whatever the text says**. A swap point MUST NOT make that depend on whether part
  of a value is in it: stored text would then tell its author whether a guess at eight characters of a value is right,
  and eight more after that.
- The decoded-view check runs on what is released, the held-back tail (its forms marked as they will be, and without an
  escape at its end that may still go on: `&#x4d` is a character, and with the `;` that follows the end of a form) and
  the end of what went before: enough of that end that its decoded view holds at least the longest value, its
  base64 or hex or the longest shape, and 44 characters more (up to 1 MiB), so an encoding of any length is seen whole, as a buffered check
  would see it. Text that decodes to little makes that end long, and reading it again for every piece that
  arrives costs the square of its length: a swap point SHOULD then wait until the pending text is half as long as it.
  Waiting only holds back more.
- If the check finds a value before any of the body went out, the body is withheld: the status and scrubbed headers go
  out with `STI-Notice: body-withheld` and an empty body. After, the stream is cut where it stands; what already went out
  held no form and no value. A numeric entity padded with 32 or more zeros, in the text or after one round of decoding,
  is treated the same way: it is how a value is spread over more text than any window holds (one character per 60 KB of
  zeros), and no real page pads an entity like that.
- The consumer does not choose how much of the response it gets: `Range` and `If-Range` are not forwarded with a
  value (section 7.4 step 11), so a reflecting upstream cannot hand the value back a few bytes per response.
- The consumer does not choose the response encoding: the swap point drops its `Accept-Charset` and
  `Accept-Encoding`, asks upstream only for encodings it decodes, and scrubs the decoded bytes. An upstream may send
  another anyway. The response's `Content-Encoding` headers, all of them read as one list (section 5), must be
  absent, empty, `identity`, `gzip`, `x-gzip` or `deflate`; the body of any other (`br`, `zstd`, a name it does not
  know, two codings, a second header) is withheld with `STI-Notice: body-withheld`, since a value in it is
  compressed where no form matches, and the consumer can decompress it.
- Never follow a redirect; return it, with `Location` scrubbed.
- On 401 or 403 from a request that carried a value, add `STI-Notice: key-rejected NAME`.
- A token the swap point minted (5.2) is a secret like the value: every form of it is marked `[secret NAME]`, under
  the name of its key.
- What is not passed on: the upstream's own `STI-*` headers (only the swap point speaks in that name), hop-by-hop
  headers, `Content-Encoding` (the body goes out decoded), trailers, 1xx answers, and the reason phrase of the status
  line. None of them is needed, and the last three would go past the scrub.
- Credentials the upstream hands out (G9). A key that can make keys (GitLab, Slack, OpenAI admin, Stripe) must not
  become a new key the agent holds, since nothing would bound or record that key's use. In every response each match of
  these shapes is replaced by `[credential]` wherever it stands, the run after the prefix taken
  greedily (case-sensitive; `A` is `[A-Za-z0-9]`). Most runs have no greatest length: issuers make their tokens longer
  (GitHub's `ghs_` tokens went from 40 characters to about 520, and can grow), and a run cut at a length would hand
  the agent the rest of the token:

  | Shape | Run after the prefix |
  | --- | --- |
  | `ghs_`, `ghu_` | 36 or more of `A`, `.`, `_` and `-` |
  | `ghp_`, `gho_`, `ghr_` | 36 or more of `A` |
  | `github_pat_` | 22 or more of `A` and `_` |
  | `glpat-`, `glptt-`, `gldt-`, `glrt-`, `glrtr-`, `glsoat-`, `glcbt-`, `glimt-`, `glagent-`, `gloas-`, `glft-`, `gljsrt-`, `glwt-`, `glffct-`, `glhcat-` | 20 or more of `A`, `_`, `.` and `-` |
  | `xoxa-`, `xoxb-`, `xoxe-`, `xoxo-`, `xoxp-`, `xoxr-`, `xoxs-` | 10 or more of `A` and `-` |
  | `sk-proj-`, `sk-svcacct-`, `sk-admin-`, `sk-ant-`, `sk-None-` | 20 or more of `A`, `_` and `-` |
  | `sk-` | exactly 48 of `A` |
  | `rk_org_`, `sk_org_`, `rk_live_`, `sk_live_`, `rk_test_`, `sk_test_` | 16 or more of `A` and `_` |
  | `whsec_` | 24 or more of `A`, `+`, `/`, `=`, `_` and `-` |
  | `AIza` | exactly 35 of `A`, `_` and `-` |
  | `AQ.Ab` | 30 or more of `A`, `_` and `-` |
  | `ya29.` | 20 or more of `A`, `_`, `.` and `-` |
  | `npm_` | exactly 36 of `A` |
  | `hf_` | exactly 34 of `A` |
  | `dop_v1_` | exactly 64 of `0-9a-f` |
  | `sk-or-v1-` | exactly 64 of `0-9a-f` |
  | `gsk_` | exactly 52 of `A` |
  | `xapp-` | 10 or more of `A` and `-` |
  | `shpat_`, `shpca_`, `shppa_`, `shpss_` | exactly 32 of `0-9a-fA-F` |
  | `SG.` | exactly 66 of `A`, `_`, `.` and `-` |
  | `lin_api_` | exactly 40 of `A` |
  | `lin_oauth_` | exactly 64 of `0-9a-f` |
  | `glsa_` | 32 or more of `A` and `_` |
  | `dckr_pat_`, `dckr_oat_` | 20 or more of `A`, `_` and `-` |
  | `pypi-AgEIcHlwaS5vcmc` | 50 or more of `A`, `_` and `-` |
  | `figd_` | 30 or more of `A`, `_` and `-` |
  | `r8_` | 30 to 40 of `A` |
  | `xai-` | 60 or more of `A` |
  | `pplx-` | 40 or more of `A` |
  | `ATATT3` | 50 or more of `A`, `_`, `=` and `-` |
  | `PMAK-` | exactly 59 of `0-9a-f` and `-` |
  | `dp.pt.`, `dp.st.`, `dp.ct.`, `dp.sa.`, `dp.scim.`, `dp.audit.` | 40 or more of `A` |
  | `pul-` | exactly 40 of `0-9a-f` |
  | `sntrys_` | 50 or more of `A`, `+`, `/`, `=`, `_` and `-` |
  | `sntryu_` | exactly 64 of `0-9a-f` |
  | `dapi` | exactly 32 of `0-9a-f` |
  | `doo_v1_`, `dor_v1_` | exactly 64 of `0-9a-f` |
  | `nfp_` | exactly 36 of `A` |
  | `sbp_` | 40 or more of `A` and `_` |
  | `sb_secret_` | 20 or more of `A`, `_` and `-` |
  | `sk.eyJ` | 30 or more of `A`, `_`, `.` and `-` |
  | `sq0atp-`, `sq0csp-` | 22 or more of `A`, `_` and `-` |
  | `hvs.`, `hvb.`, `hvr.` | 24 or more of `A`, `_` and `-` |
  | `tskey-` | 20 or more of `A`, `_` and `-` |
  | `cfk_`, `cfut_`, `cfat_`, `cfoat_`, `cfast_` | 40 or more of `A`, `_` and `-` |

  Forms are marked first, wherever they start. A shape that starts in the text before a form ends where the form
  starts, and is none if too little is left of it: otherwise a caller's text that ends in the start of a shape takes the
  first characters of a value right after it, and the rest goes out. The leftmost shape is marked first; of those that
  start at the same place, the first in this order. In a stream, a form is known whole only when it starts early enough
  in the pending text for the longest form to fit, and a shape that reaches past that place and is too short before it
  waits. When the text holds
  an escape (`\`, `%`, `&` or a NUL) and its decoded view, after the forms and shapes are marked, still holds a
  shape, the body is withheld (a stream is cut) as for a value: the upstream wrote an escape inside a credential
  (PHP's `json_encode` writes `/` as `\/`, .NET's encoder `+` as `\u002B`, a reflecting upstream may escape the
  prefix), which the agent's parser undoes. A streamed body holds back at least 258 bytes whatever the values' forms,
  which is more than any shape needs before it can be told: the whole of one with a greatest length, and the shortest
  match of one without. Its decoded view holds that much too, 74 characters in this list (`lin_oauth_`), since an escape
  can make each of them many times as long. When the hold ends inside a run with no greatest length, the mark goes out at once and every
  character that goes on with the run is dropped as it comes, so the result is the one a buffered scrub gives, however
  long the token is and wherever the stream is cut. A form that starts among those characters ends the dropping. A PEM private
  key header (`-----BEGIN ` and any words, then `PRIVATE KEY-----`), in the text or its decoded view, is treated
  like a value: its base64 lines have no prefix to find them by. So is `PRIVATE KEY-----` as base64 (standard or
  URL-safe, at any of the three alignments, the 20 or 21 characters whose six bits all come from it): Google's
  `serviceAccounts.keys.create` returns a new key file as `privateKeyData`, the base64 of JSON that holds the PEM,
  and a Kubernetes Secret holds `tls.key` as the base64 of the PEM, so there the header has no plain text. Response headers that give the agent a credential
  of its own are dropped whole: `Set-Cookie`, `Set-Cookie2`, `Authorization`, `Authentication-Info`, and any name
  holding `token`, `secret`, `session`, `passw`, `apikey`, `api-key` or `api_key` in any case (OpenStack's
  `X-Subject-Token`, say). When a header is dropped this way or a header value held a shape, add `STI-Notice:
  credential-withheld`. Several notices go in one `STI-Notice`, comma-separated, in the order `key-rejected`,
  `credential-withheld`, `body-withheld`. Implementations MAY cut more shapes; the list grows in minor versions.
- Withheld fields. A key's `withhold_fields` (1 to 64 names, each 1 to 64 of `A-Z a-z 0-9 _ -`) names JSON members
  whose string values its responses never show: the credentials an upstream hands out with no prefix (an older
  Cloudflare token `value`, an AWS `SecretAccessKey`). In the body of every response to a request that carried that
  key, after the scrub, the string value of each such member is replaced by `[credential]`, the quotes kept. The body
  is not parsed, so text that is not quite JSON (an event stream, JSON in a log line) is cut too: every `"` may open a
  member, which is a name of 1 to 400 characters or two-character escapes (`\uXXXX` counts as one), its closing quote,
  up to 256 of space, tab, CR or LF, a colon, up to 256 more, and the quote that opens the value. The name matches
  with its escapes undone and A to Z in either case (`"\u0076alue"` and `"Value"` are `value`); a name with any other
  escape or character does not match. The value runs to its first unescaped quote, which goes out; one that never
  closes is cut to the end of the body. A value that is not a string (a number, an object) is left as it is. Only the
  plain level: a member inside a JSON string that is itself JSON is not seen. A stream holds back from any `"` that
  could still open such a member until it is known, and drops a withheld value as it arrives. The response's notice
  line (section 9) records `credential-withheld`; the header cannot, since it went first.

### 7.6 Refusals

A status, an `STI-Refusal: CODE` header, and an RFC 9457 body. A 401 adds `WWW-Authenticate: DPoP algs="ES256"`; a
429 adds `Retry-After` in seconds: for `rate-limited` the time until the oldest request in the window is a minute old,
rounded up, and for `quota` 3600, since only a new key or grant gives a quota back.

```json
{ "type": "tag:ivanm.dev,2026-03:stand-in:refusal:host-not-bound", "title": "host not bound", "status": 403,
  "detail": "evil.example is not bound to any key" }
```

The `type` is a tag URI (RFC 4151): a stable name that needs no registry, not a URL to fetch. The date in it is one on
which the name's owner held the domain; releases up to 1.0.2 wrote `2026`, which RFC 4151 reads as 1 January, before
it was registered. So a client takes the code after the last colon, or from `STI-Refusal`, and never compares the
whole string. `title` is the code with dashes as spaces. `detail` is for people and never holds a value: what the
agent typed is not repeated in it, or is cleaned first as in a receipt (section 9).

| Code | Status | The agent should |
| --- | --- | --- |
| `bad-host` | 400 | Fix the host's name |
| `host-not-bound`, `not-bound-here` | 403 | Stop; the user decides where a key may go |
| `handle-outside-site`, `site-shape`, `one-handle`, `unknown-handle` | 403 | Fix the request from the manifest |
| `expired` | 403 | Read the manifest again; if the key itself expired, ask the user |
| `out-of-scope`, `path-not-plain`, `method-override`, `outside-hours`, `out-of-grant` | 403 | Stop, or ask the user to widen the rule |
| `rate-limited`, `quota` | 429 | Wait for `Retry-After`; a quota needs the user |
| `encoded-body` | 415 | Send the body uncompressed, in UTF-8 |
| `bad-request` | 400 | Do not use `TRACE` or `CONNECT`; send no body on `GET` or `HEAD`, and one `Content-Type`; for `http_request`, arguments as 7.3 gives them |
| `too-large` | 413 | Send a body no longer than the manifest's `max_body` |
| `consumer-proof` | 401 | Make a new proof, or get a grant; never resend an old proof |
| `approval-denied` | 403 | Do not retry; tell the user |
| `approval-timeout` | 403 | Retry once later at most |
| `audit-failed` | 503 | Stop; nothing was sent (for a custodian: the statement was not taken; send it again) |
| `locked` | 423 | Wait until the user unlocks the swap point's store on their device, then retry |
| `upstream` | 502 | Written down as forwarded, with no answer to pass on: the upstream could not be reached, its address was refused (7.7), the connection broke, or the token endpoint gave no token (5.2). The request may have been carried out, so look before sending a write again |
| `bad-statement` | 400 | (custodian) Fix the statement |
| `unknown-key`, `code-runner`, `program-not-bound`, `program-changed`, `command-not-listed`, `command-refused` | exit 77 | (run binding, 7.8) Stop, or ask the user to bind the program or list the command |

### 7.7 Egress

A swap point MUST send a value only over TLS to the host the decision named (or, for a minted site, to the host of
its `token_url`, 5.2), and MUST verify the upstream's
certificate for that host against the system's built-in trust roots: on macOS the system anchors, not trust
settings a user-level process can change (`security add-trusted-cert` without admin rights writes to the user
domain, which an agent running as the user reaches). It MUST NOT take a proxy, a trust root, a client
certificate or a TLS setting from its environment or from any file the agent can write (`HTTPS_PROXY`,
`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `~/.curlrc`, a config in the agent's home): an agent that can point the swap
point's connection at a proxy it controls, or make it trust a CA it made, reads the value off the wire. A system-wide
proxy setting the user made is the user's choice; one the agent could have made is not. The harness's plain-HTTP
upstream (section 11.1) is the only exception, under `test_control`. The suite cannot test this clause over HTTP;
a swap point states how it meets it (Hushporter: section 12; the Go swap point and the reference: below).

A swap point MUST refuse to connect to an address that is not public: loopback, private (RFC 1918, unique local),
shared (CGNAT, `100.64.0.0/10`), link-local (cloud metadata lives at `169.254.169.254`), documentation, benchmarking,
multicast, reserved and unspecified addresses, the 6to4 relay prefix (`192.88.99.0/24`), and an IPv4-mapped IPv6
address whose IPv4 address is one of these. Of IPv6, only `2000::/3` is public (what IANA gives out as global
unicast), without `2001::/23`, `2001:db8::/32`, `2002::/16` and `3fff::/20`: 6to4 and Teredo addresses, NAT64 prefixes
and IPv4-compatible addresses hold an IPv4 address that a router on the way may deliver to, a private one too. So a
network that reaches IPv4 only through NAT64 cannot be used in 1.0. A host with several addresses is refused when any
of them is not public. The check MUST be made on the address the connection really uses, not on an earlier lookup of
the name: a host can resolve to a public address when it is checked and to a private one when it is connected (DNS
rebinding). A refused connection is an `upstream` error, after the receipt. A swap point that must reach a private
host gets no exception in 1.0; the harness's upstream is not affected.

With no `upstream` in its config, the Go swap point and the reference reach the real hosts. Both stop their start
while the environment sets a variable their runtime reads a trust root, a proxy or a TLS setting from: the Go swap
point `GODEBUG`, `SSL_CERT_FILE` and `SSL_CERT_DIR`; the reference those two and `NODE_OPTIONS`,
`NODE_EXTRA_CA_CERTS`, `NODE_TLS_REJECT_UNAUTHORIZED`, `NODE_USE_ENV_PROXY`, `NODE_USE_SYSTEM_CA` and
`OPENSSL_CONF`. Both also stop it when the way they were built or started puts TLS back to an old behaviour: the Go
swap point when its build's default `GODEBUG` holds an old TLS, certificate or URL setting (a `go.mod` that names an
older Go than the toolchain does this; the 1.0.0 binary, built by Go 1.27.5 from `go 1.24`, allowed SHA-1 signatures
in TLS 1.2; built by Go 1.28 from `go 1.26.0`, a build skips UPKI revocation checks unless its main package sets
`//go:debug tlsupki=1`, as `impl-go/debug_go128.go` does), the reference when Node was started with any flag of its own (`--tls-min-v1.0`, `--tls-keylog`,
`--use-openssl-ca` and `--import` among them). The reference also stops it on Node 26 before 26.15.1 and on any
pre-release of Node: there a crafted JSON text can corrupt the memory of the process that holds the values, and run
code in it (CVE-2026-143945). Neither uses a proxy. The Go swap point dials the host itself (TLS 1.2 or newer, HTTP/1.1, no client
certificate) and checks the certificate for that host against roots a user-level process cannot add to. On Linux that
is the first system bundle that only root can change: the file, every directory above it and any link on the way
belong to root and are not writable by group or others. On macOS it is the system's anchor certificates, never the
trust settings or a keychain (a build without cgo reads `/etc/ssl/cert.pem` under the Linux rule). On Windows it is the
Local Machine root store, never the current user's. On any other system real egress does not start. It dials only
addresses it has checked, and checks again as the socket connects. The reference uses fetch with Node's built-in roots,
and checks every address of the lookup its connection uses. A launcher (systemd, a LaunchAgent) gives the
swap point a clean environment. The case is not far-fetched: the cloud container these tests ran in sets
`NODE_EXTRA_CA_CERTS`, `NODE_OPTIONS` and `SSL_CERT_FILE` for its own TLS-reading proxy, and a swap point started
there and taking them would have trusted that proxy with every value.

### 7.8 Run binding (exposure E2)

Some keys are used by a command-line program, with no HTTP request to put a handle in: a database password for
`psql`, a token for `git` or `gh`, an AWS key pair for `aws`. In the run binding the agent names the keys and the
program, and a runner starts the program with the values in its environment. The program holds the values, so the
exposure class is E2 (section 10): the runner bounds which program runs, how, and what it prints, but it cannot
bound where the program sends what it holds. This binding is OPTIONAL; a runner that offers it MUST meet all of this
section.

```
RUNNER --config FILE run NAME... -- PROGRAM [ARGS...]
```

A key for programs has `name` and `value` as in section 5 and a `programs` member: 1 to 64 bindings, each
`{"path": ..., "pin": ..., "commands": [...]}`, closed world. `path` is the program's absolute real path (no symlink
in it). `pin` is `sha256:` and the 64 lowercase hex digits of the file's SHA-256; a runner MAY accept other pins of
its own, such as a code signature hash. `commands` (optional, up to 64) lists the runs the key allows, each 1 to 256
printable ASCII characters, words apart by one space: a run's arguments MUST begin with every word of one entry, in
order, so `push` allows `git push origin main` and not `git -C . push` or `git pushx`. A key MAY have `env_allow`,
names of variables the caller's environment may pass to the program. The runner MUST refuse to run anything (exit
78) when a binding names a code runner (below), names a listed program without `commands`, has a path that is
relative or not real, or has a malformed pin, or when `env_allow` names `DYLD_*`, `LD_*` or `NODE_OPTIONS`.

For each run, in this order, the runner MUST:

1. Refuse `unknown-key` for a name that is not a key with `programs`.
   A run with no `NAME` or no `PROGRAM` is `bad-request`.
2. Refuse `code-runner` when the program's name as typed, or its real path's file name, is a code runner: a
   program that runs code it is given, so a key bound to it could go anywhere. The list is Hushporter's: shells
   (`sh`, `bash`, `zsh`, `dash`, `fish`, `ksh`, `tcsh`, `csh`, `nu`, `pwsh`), interpreters (`python`, `perl`, `ruby`,
   `node`, `deno`, `bun`, `php`, `lua`, `luajit`, `tclsh`, `wish`, `osascript`, `swift`, `java`, `jshell`, `irb`, `R`,
   `Rscript`, `julia`, `expect`, `tsx`, `ts-node`, `zx`), programs that start another (`env`, `xargs`, `find`,
   `nohup`, `sudo`, `doas`, `su`, `script`, `time`, `nice`, `timeout`, `caffeinate`, `open`, `watch`, `parallel`,
   `entr`, `launchctl`, `tmux`, `screen`, `arch`, `xcrun`, `taskpolicy`, `sandbox-exec`, `stdbuf`, `unbuffer`,
   `chroot`, `busybox`, `eval`, `exec`, `ssh`, `docker`), text tools that run commands (`awk`, `gawk`, `mawk`,
   `nawk`, `sed`, `gsed`), builders and package tools that run hooks (`make`, `gmake`, `npx`, `npm`, `pnpm`,
   `yarn`, `corepack`, `bunx`, `uv`, `uvx`, `pip`, `pipx`, `pipenv`, `poetry`, `pdm`, `hatch`, `conda`, `mamba`,
   `cargo`, `go`, `gem`, `bundle`, `bundler`, `rake`, `mvn`, `gradle`, `gradlew`, `dotnet`, `composer`), debuggers
   (`lldb`, `gdb`), editors and pagers (`vim`, `vi`, `nvim`, `emacs`, `less`, `more`, `man`), and the files the
   package runners resolve to (`npx-cli.js`, `npm-cli.js`, `pnpm.cjs`, `pnpm.js`, `yarn.js`, `yarn.cjs`). A name
   matches with or without a trailing version (`python3.12`).
3. Find the program: a name with a `/` is that path (relative to the working directory); a bare name is looked up on
   the caller's `PATH`. Its real path MUST be the `path` of a binding of every named key, else `program-not-bound`;
   another file of the same name earlier on `PATH` is a different program. The file's SHA-256 MUST equal the pin,
   else `program-changed`. The runner SHOULD start the bytes it hashed (on Linux, `fexecve` of the descriptor it
   read), and MUST keep the time between the hash and the start short.
4. Refuse `command-not-listed` when a binding has `commands` and the arguments begin with none of them. Steps 3 and 4
   are taken key by key, in the order the names were given: the first key that fails either one decides the code.
5. For the listed programs, refuse `command-refused` for what the table below names. A program gets its rules by
   its real path's file name; `mariadb`, the file MariaDB's `mysql` links to, gets the rules of `mysql`. They are listed because each
   can run a shell or another program from its arguments, its configuration or the SQL it is given.
6. Build the program's environment, never filter the caller's: `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`, `TERM`,
   `TMPDIR` and `TZ` from the caller; `PATH` set to `/usr/bin:/bin:/usr/sbin:/sbin`, then the folder the program's
   real path is in, and never the folder it was found in when that is another one: a link the agent made would put a
   folder the agent writes to on the path, and what the program starts by name would come from there; the variables
   the keys' `env_allow` name, from the caller; the program's settings from the table; and each value in a variable
   named like its key, last. Nothing else the caller set reaches the program: not `GIT_EDITOR`, `GIT_EXTERNAL_DIFF`,
   `PAGER`, `EDITOR`, `LD_PRELOAD`, a proxy, or a base URL. (A list of variables to remove is not enough: `GIT_EDITOR`
   beats a forced `core.editor`, which was found on a product that filtered.)
7. Write the receipt before the program starts: `{"decision": "run", "names": [...], "program": REAL_PATH,
   "argv_sha256": HEX, "exposure": "E2"}`, with `argv_sha256` the SHA-256 of the arguments as the agent gave them,
   each followed by a NUL byte. The arguments can hold data (SQL, a commit message), so they are not written. A
   refusal is written too: `{"decision": "refuse", "code": CODE, "names": [...], "program": AS_TYPED}`. When the
   receipt cannot be written nothing runs (`audit-failed`). Lines are chained as section 9 says.
8. Start the program with the listed program's arguments first (table), then the agent's, and `argv[0]` as typed.
   Its standard input is the caller's, except for `psql -f`, which reads the checked file there (table).
9. Pass its standard output and error through the stream scrub of section 7.5, each on its own, with the run's
   values. A value still readable after the scrub stops that stream where it stands, and the runner then writes
   `[output withheld: a secret was still readable in it after scrubbing]` on standard error.
10. Exit with the program's status, 128 plus the signal that ended it, or 127 when it could not be started.

A refusal exits 77 and writes `stand-in: refused CODE: DETAIL` on standard error, before anything else.

A runner MAY add settings of its own to a program's list, for git after the pairs below, as long as each pair below
stays the last of its key; and where a setting below is `false`, it MAY be an absolute path to that program (as
`/usr/bin/false`), since the built `PATH` finds it there anyway.

| Program | Arguments first | Settings | Refused |
| --- | --- | --- | --- |
| `git` | | `GIT_CONFIG_COUNT` and the pairs `core.hooksPath=/dev/null`, `core.sshCommand=ssh`, `core.pager=cat`, `core.askPass=`, `core.fsmonitor=false`, `credential.helper=`, `diff.external=`, `protocol.ext.allow=never`, `protocol.file.allow=never`, `sequence.editor=true`, `core.editor=true`, `gpg.program=false`, `gpg.ssh.program=false`, `gpg.x509.program=false`, `http.sslVerify=true`, `protocol.git.allow=never`, `protocol.ssh.allow=never`, `init.templateDir=/var/empty`, `gpg.ssh.defaultKeyCommand=false`, `core.attributesFile=/dev/null`; `GIT_TERMINAL_PROMPT=0`, `GIT_PAGER=cat`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ATTR_SOURCE=4b825dc642cb6eb9a060e54bf8d69288fbee4904` (the empty tree, so no attribute names a filter) | A command, after any `-C DIR` pairs, other than `push`, `fetch`, `ls-remote` or `clone`. `-c`, and a long option that is or is a prefix of `config`, `config-env`, `exec-path`, `upload-pack`, `receive-pack` or `exec` (git takes any unambiguous prefix), alone or with `=`. For `clone`: a long option that is or is a prefix of `template`, `recurse-submodules` or `recursive`, and any short option or cluster holding `c` or `u` (`-cX`, `-qc X`, `-uX`) |
| `psql` | | `PSQLRC=/dev/null`, `PAGER=cat`, `PSQL_PAGER=cat`, `PSQL_EDITOR=false` | A run with no `-c` or `-f` (it would read commands typed in). In any argument, or in the value after `=` or after the letter of an attached option: `\!`, `\setenv`, `\getenv`, `\c`, `\connect`, `\i`, `\ir`, `\include`, `\include_relative`, `\e`, `\edit`, `\ef`, `\ev`, a meta-command with a `\|` or a backquote after it on its line, `\copy ... program`. A file given to `-f` (in any form) that is `-`, is not a regular file, is longer than 1 MiB, cannot be read, or holds one of those. An output starting with `\|`. A cluster of short options that hides `c`, `f` or `o` (`-Xf`). More than one host, port or `-f` file; a connection string (`-d`, `--dbname` or a positional word with `=`) unless every `host` in it is an absolute socket path and it has no `hostaddr` or `service`; a URI; `-o` and `-L` (a file the server's answers or a log go to). The one `-f` file is read once, checked, and given to psql on its standard input as `-f -`, so the file psql runs is the file that was checked |
| `mysql` | `--no-defaults` | `MYSQL_HISTFILE=/dev/null`, `PAGER=cat` | A run with no `-e`. In any argument or value: `\!`, `\P`, `\p`, `\.`, `\e`, `\T`, `\t`, `\d` (letters in any case), and `system`, `pager`, `source`, `edit`, `tee`, `delimiter` at the start of any line, after a `;`, or after `\g` or `\G` (which end a statement too) (the client reads them at a line's start whenever no statement is open, as after a comment line or a statement another delimiter ended). A long option that is, or is a prefix of, `pager`, `tee`, `defaults-file`, `defaults-extra-file`, `defaults-group-suffix`, `plugin-dir`, `default-auth`, `login-path` (`_` read as `-`, and with `loose-` before it or not). More than one host or port. A form that turns TLS off or stops it checking the server: `--skip-ssl`, `--disable-ssl` and the `loose-` forms, `--ssl` set to `0`, `off` or `false`, `--ssl-verify-server-cert` set off, and `--ssl-mode` (or a prefix of it of five letters or more) set to anything but `REQUIRED`, `VERIFY_CA` or `VERIFY_IDENTITY` |
| `sqlite3` | `-safe -init /dev/null` | | Fewer than a database and one SQL argument. `-cmd`, `-init`, `-unsafe-testing`, `-nonce`, `-archive`, `-A`, `-interactive`, with one or two dashes. In a SQL argument: a dot command (a `.` at the start or after a `;` or line break, so `.sh` as well as `.shell`), `edit(`, `load_extension(`, `readfile(`, `writefile(`, `fts3_tokenizer(` |
| `gh` | | Every setting of `git` above, then `GH_PAGER=cat`, `GH_PROMPT_DISABLED=1`, `GH_NO_UPDATE_NOTIFIER=1`, `GH_CONFIG_DIR=/var/empty`, `GH_BROWSER=false`, `GH_EDITOR=false` | A first argument that starts with `-` (gh finds its command past options, skipping an unknown one and the word after it). `alias`, `extension`, `extensions`, `ext`, `auth`, `codespace`, `cs` as the first argument. `--` anywhere (`gh repo clone`, `gh repo fork` and `gh gist clone` hand what follows it to git, where `-c` beats the settings above). `--hostname`, alone or with `=`. A `--jq` or `-q` filter, in any form, that holds `$ENV` or the word `env` |
| `aws` | | `AWS_PAGER=`, `HOME=/var/empty`, `AWS_CONFIG_FILE=/dev/null`, `AWS_SHARED_CREDENTIALS_FILE=/dev/null` | `configure` as any argument (the CLI takes global options before the command, and the command's name only whole). A long option that is a prefix of `profile`, `endpoint-url`, `ca-bundle` or `no-verify-ssl` (the CLI takes any unambiguous prefix) |

Why some of these are needed, each shown by running the program: `-safe` does not stop an `-init` file, `-nonce`
with `.nonce`, or `-A -x`; `\getenv` lets SQL print the value reversed or cut up, past the scrub; a backquote in a
psql meta-command runs a shell; gh runs the browser and editor its own config names, and that config is under
`HOME`; the AWS CLI runs a profile's `credential_process`, and an alias in `~/.aws/cli/alias` that starts with `!`
runs a shell and may take a command's own name (`s3`), so `aws s3 ls` runs it. gh runs git itself, with the token
in git's environment: `gh pr status` runs `git config`, `git remote` and `git symbolic-ref`, and `pr create`, `pr
checkout` and `repo clone` push, check out and clone, so the hooks and `core.fsmonitor` a repository's config or
`~/.gitconfig` names would run with the token; gh therefore gets git's settings. `/var/empty` need not exist.

Why git is held to four commands: git has no switch to ignore a repository's own config, and no setting that unsets
another, so a filter or diff driver that the agent writes into `.git/config` runs under `git status` and `git diff`
with the key in its environment. The four commands read no file of the work tree, `GIT_ATTR_SOURCE` takes away every
attribute that could name a filter, and `clone -c` would write the agent's settings into the new repository before
it checks out. What this does not stop, beyond E2 itself: a push or fetch in a repository whose `.git/config` the
agent can write still obeys that config's `url.*.insteadOf`, `http.proxy` and URL-scoped `http.<url>.sslVerify`
(shown by running git: a URL-scoped `sslVerify=false` wins over the forced one), so the key can be sent to another
host or over unchecked TLS. Bind a git key only where the agent cannot write the repository's config, or better,
give git a Basic site (5.2, E0): git then holds only a handle, and whatever a repository's config sends elsewhere,
or over unchecked TLS, is a handle no host can use.
Bind a program's own file, not a wrapper script that picks one: Debian's `/usr/bin/psql` is `pg_wrapper`, a Perl
script that cannot run under its real name; bind `/usr/lib/postgresql/VERSION/bin/psql`. A runner that is itself an interpreter (the Node reference) can be steered by the caller's environment
(`NODE_OPTIONS`) before it reads any of this; a runner SHOULD be a native program that ignores such variables.

## 8. Approval

When the key or any link asks (`writes` and a method other than GET, HEAD or OPTIONS, or `each`), the swap point holds
the request and shows the approver a card. At most one card per root grant and key waits for the user at a time (all
local agents together count as one root): a request that would open a second one is refused at once
(`approval-timeout`), so an agent cannot bury the user in cards hoping one is approved unread, nor by deriving a grant
for each card. A request that is not approved (denied, timed out, or refused for a busy card), refused after the
answer (below) or never sent (`audit-failed`) gives back what it took from rate limits and quotas. The card:

| Field | |
| --- | --- |
| `name`, `method`, `origin` | The key, the method, `https://` and the host |
| `consumer` | `local`, or `grant:` + `sub` + `:` + `jti` of the leaf for a remote request |
| `path` | The whole target, query included: `?amount=999999` is part of what the user approves |
| `body_sha256`, `body_bytes` | So a different body is a different request |
| `agent_says` | The agent's reason, from the `STI-Reason` header (`null` when none), shown labelled as the agent's words, never as fact |
| `exposure` | Section 10 |
| `digest` | SHA-256 hex of the JSON array `[name, consumer, method, origin, path, body_sha256]` |

`STI-Reason` is percent-encoded UTF-8, so any language fits in a header; one that does not decode counts as none.
Before display it loses control characters (U+0000 to U+001F, U+007F to U+009F), zero-width and bidi characters
(U+061C, U+200B to U+200F, U+2028 to U+202E, U+2060 to U+2069, U+FEFF) and tag characters (U+E0000 to U+E007F), each
run replaced by a space, and is cut to 500 Unicode code points, never inside one. An empty one counts as none.

- The approver MUST verify the user (Touch ID, a passkey with user verification) for each card it puts before them. A
  click is not an approval. An answer from a pass (8.2) rests on the verification that started the pass, and says so.
- The answer is `{decision, digest, remember?, uses?, pass?}`, or `{jws}` holding a signed approval (8.1). Any digest but
  the card's is a denial. No answer in time is `approval-timeout`; how long to wait is the swap point's choice (at
  least 10 seconds under the harness). Only `allow` and `deny` are answers: with any other `decision`, or none, or an
  answer that is not a JSON object (one after a byte order mark is not JSON), it is a timeout. Without device keys
  `jws` is not read, and not written to the receipt.
- A write is approved once. A remembered approval is for GET, HEAD and OPTIONS only, for that digest only, for at
  most `min(remember, 3600)` seconds and `min(uses, 20)` requests counting the approved one (`uses` defaults to 20).
  An answer whose `remember` or `uses` is not a whole number approves its request and is not remembered.
- A remembered approval serves only the holder key it was given for (or the local agents), and only a request that
  goes upstream with the same headers. The digest does not cover headers, and the card does not show them: with one
  more (`Sudo: root`, or an `X-Goog-User-Project`) the same read could be answered as another user or with more in it,
  so it is asked again. Compared are names in lower case and exact values, in any order. These do not count: the
  site's own header (at a SigV4 site `Authorization`, `X-Amz-Date`, `X-Amz-Content-SHA256` and
  `X-Amz-Security-Token`), since the swap point writes it; what is never sent on (the hop headers dropped before step
  1 of section 7.4, and those step 11 drops); and `traceparent`, `tracestate`, `sentry-trace`, `x-request-id` and
  `x-stainless-retry-count`, which only say which try or trace a request is.
- What was true when the card opened may not be when it is answered. Before the receipt the swap point MUST look again,
  by the clock at that time, in this order: a client that no longer waits (`approval-timeout`), a link of the grant that was revoked or has run out (`consumer-proof`), the
  handle expired (`expired`) or rotated (`unknown-handle`), the key expired (`expired`), and the `hours` of the key and
  of every applying detail (`outside-hours`). Nothing goes upstream on a grant, a handle or a key that no longer
  holds, whatever the user said. A swap point that takes changes to a key's policy while it runs checks the request
  against the new policy too, from step 5 of section 7.4. The proof is not asked for again: it was fresh and was used up when
  the request came, and a person who reads the card for three minutes has not made it stale.
- A client no longer waits when it closed its side of the connection (HTTP), or cancelled the request with
  `notifications/cancelled` or closed the server's input (MCP over stdio). It may have sent its next requests first, or
  not have read an earlier answer; it is gone all the same. A swap point that cannot see past what the client sent
  ahead counts it as gone. Many clients give up after a minute, and a
  person may take longer. A client that left sees no answer and asks again, so a write sent after it left would be
  approved, and done, twice. The card stays until it is answered or times out, so hanging up brings no second card
  sooner. A read the user approved for a time stays approved.
- The approval link or token MUST NOT appear in any process's argv or environment.

### 8.1 Signed approvals

When the swap point has device keys for the user (from its configuration or a `sti-devices+jwt` statement), or has had
them, an answer counts only as a signed approval; an answer without a valid one is `approval-denied`. A signed
approval (section 5.6) is valid when it is ES256 by one of those keys, with `aud` this swap point, `decision` one of
the two words, `iat` within 120 seconds, `exp` in the future and at most 300 seconds after `iat`, and a `jti` not used
before, a restart in between included (section 9); an `nbf` counts too (section 5). Keys and times are those of the
moment the answer comes, not of the moment the card opened. It approves only if `decision` is `allow` and `digest` is
the card's. The signed claims decide; unsigned fields next to the token count for nothing. The receipt carries the
token whenever it was valid, a denial's too, so a relay, an auditor or the custodian can check later what a person
said to exactly this request. Device keys are non-exportable and verify the user on every use: the Secure Enclave
behind Touch ID, or a passkey.

### 8.2 Named standing approvals (passes)

An approver MAY answer cards for the user from a pass: a standing approval the user started with one verification,
for a short time, that answers some cards without showing them. A pass is the approver's, not the swap point's; this
section says what one may cover and what the swap point does with its answers.

- A pass covers only what the key's policy already allows; it never widens a key, a site or a limit (G10).
- It belongs to one swap point session and one consumer: the first it answers for. Another consumer, or the same
  consumer through a new swap point, gets the card. Every local agent is the consumer `local` (section 9), so for
  local requests a pass is bound to one swap point session in effect; a per-session consumer id (1.1) would narrow it.
- It never covers a key whose policy has `always_ask: true`. The user sets that mark, with verification both ways,
  and not while a pass runs. The mark needs `approval` `writes` or `each`; with `none` (or none given) there is no
  card to ask on, and the key stops the start. With `writes` it applies to the write cards only.
- Reads (GET and HEAD) for at most 4 hours. Writes only when the user chose them at the start, and for at most the
  first hour.
- It ends on the first of: the user ending it, lock or sleep, its end time, its budget, and the third refusal of a
  request from the consumer it is bound to: the approver counts receipt lines with a `code` for the bound consumer
  since the pass began. A target outside the route (404, no receipt) and an upstream's own answer are not refusals.
  When the swap point ends, the pass ends.
- An answer from a pass carries `pass`, the pass id: 16 lowercase hex characters, in an unsigned answer only. The
  swap point MUST treat an answer with any other `pass` as having none, MUST NOT remember an answer that carries one
  (whatever `remember` says), so a pass that has ended stops the next request, and MUST refuse one for a key with
  `always_ask: true` (`approval-denied`). The receipt carries the id (section 9). It MUST NOT remember any answer
  for a key with `always_ask: true`, a person's own included.

Vault changes without a card are outside this protocol; an implementation that offers them MUST label them as
outside Stand-in. The cards such a mode answers at the swap point still follow this section exactly.

## 9. Receipts

One JSON line per decision, refusals included, written before the request leaves:

```json
{"v":"sti1","n":41,"ts":"2026-10-28T19:02:11.311Z","method":"GET","host":"api.github.com",
 "path":"/repos/kegolk/hushporter","consumer":"grant:ci-runner-7:6f0c...","name":"GITHUB_TOKEN",
 "decision":"forward","exposure":"E0","body_sha256":"e3b0...","proof":"Zk4u...","prev":"9d1f..."}
```

`v`, `n`, `ts`, `decision` (`forward`, `refuse`, `notice`, `mint`, 5.2, `statement`, 5.5, or `run`, 7.8) and `prev`
are always present; `exposure` and `body_sha256` (hex, of the body as it came) on every `forward` and `refuse` line of
a request; `method`, `host`, `path` (the whole target, query included, as on the card) and `consumer` (`local`,
`remote` when the grant or proof did not verify, or the card's `grant:` form; over HTTP it is known from the start,
`remote` for a request with `STI-Grant` or on a relay) whenever they are known; `name` once the handle was looked up;
`code` on a refusal; `approved` (the digest) when the request was approved; `approval` (a signed approval) whenever a
valid one was taken, on a refusal too; `pass` (the pass id, 8.2) when a pass gave the approval; `proof` (base64url
SHA-256 of the proof's `jti`) once a DPoP proof was taken, on a refusal too. `n` counts from 0. `prev` is the
HMAC-SHA-256 hex, under the swap point's receipt key, of the previous line's bytes without its newline (`start` for
the first line). In a string, each CR and each LF becomes a space.

A receipt MUST NOT hold a value, and what the agent typed can hold one: in the path or the query, as the method, as
the host, or in the names of a grant it derived. So `method`, `host`, `path` and `consumer` are cleaned before the
line is written, as a response is (7.5): each form of a value is marked `[secret NAME]` and each credential
`[credential]`; when the decoded view still holds a value or a credential, the whole member is `[withheld]`. A value
that is no longer as it was typed counts too: `host` and `path` are both `[withheld]` when the host is bound to no key
and the two, read together, hold a value in any letter case (a host is lowercased, and a value with a `/` in it runs
on into the path), and so is a `method` of more than 7 letters that is a value in any case. `host` is cut to 255 bytes
only after this. The same holds for the `names` and `program` of a run, and for every log or error message of the swap
point. Path members the consumer sent clean are written as it sent them.

A custodian's statement is a line of its own, `{"v":"sti1","n":N,"ts":...,"decision":"statement","statement":JWS,
"prev":...}`, with the statement exactly as it was signed (5.5).

Notices: when the response to a forward held something the scrub had to deal with, one more line follows once the
response has gone (or was cut): `{"v":"sti1","n":N,"ts":...,"decision":"notice","of":M,"name":"GITHUB_TOKEN",
"notices":["value-reflected"],"prev":...}`, where `of` is the forward's `n`, `name` is its key (`null` for a
request without a handle), and `notices` lists, in this order, `value-reflected` (a form was marked, or a header
dropped or withheld for holding one), `credential-withheld` (a shape was marked or a credential header dropped) and
`body-withheld` (the body was withheld or the stream cut). A clean response writes no line. A notice is not a
decision: it counts against no limit. It is how a reflection, a probe for a guessed value, or a key that mints keys
reaches the user's records and not only what the agent saw.

Durability: a relay MUST have each line on stable storage (`fsync` or `fdatasync`; on macOS `F_FULLFSYNC`, since
its `fsync` can leave the line in the drive's cache) before the request leaves; a write
or sync that fails is `audit-failed`, and nothing is sent. A local swap point need not wait for the disk, a statement's line
apart (5.5): a crash can then lose the last lines, which the head shows as a cut. The sync cost about 0.23 ms a receipt on the test machine, against about 1 us for the write alone.

Restarts: when the swap point starts, it reads the log it will append to and checks it, with the receipt key and,
when it has one, the head. A log that does not verify MUST stop the start: the next step rebuilds quotas from it, and
deleting lines would otherwise give a quota back, a revoked link its life and a spent approval its use. From the log
it MUST then take back what it was told and what was used up:

- each `forward` line counts one against the quota of the key it names;
- each `statement` line counts as it did when it was taken, in the order of the log, its `seq` too, whatever its age.
  The signature, `iss` and `aud` are checked again, so after a change of custodian or audience the old statements
  do not count. The last device list wins over the device keys in the configuration;
- the `jti` of an `approval` that has not run out, and a `proof` of the last 300 seconds, are used up.

What it does not take back: remembered approvals (the next read asks again), rate windows and the budgets of grant
links (a window is a minute, a link lives at most an hour, and a consumer cannot cause a restart), and the proof of a
manifest read, which writes no line: replayed within its minute after a restart, it shows the manifest once more.

The receipt key is at least 32 random bytes held where the values are held; a shorter one, or one in hex with another
character in it, stops the start. The swap point keeps the head, the line count and the last link (the HMAC over the
last line, `start` when there is none), outside the log: in the custodian's store, or sent to the custodian. Verifying
with the key and the head catches a rewritten line, a removed or reordered line, and a cut at the end. This is the
design of Hushporter's vault audit (S18). A swap point without a receipt key MAY chain with plain SHA-256 and MUST
then not claim conformance for receipts.

### 9.1 Receipt exports

For a third party who must not hold the receipt key, the swap point exports a run of lines with an `sti-export+jwt`,
signed by its receipt signing key (`receipt_jwk` in the manifest), with claims `iss` (the audience), `from`, `to`,
`count`, `lines_sha256` (base64url SHA-256 of the lines joined by `\n`, exactly as written) and `iat`. A checker
verifies the signature, the hash, and that `n` runs from `from` to `to` without a gap.

## 10. Exposure classes

Every key in a manifest and every receipt states how close the value came to the agent.

| Class | Where the value is | Example |
| --- | --- | --- |
| E0 | Only in the custodian and swap point | Header or query swap, SigV4 re-signing, minted token kept at the swap point |
| E1 | The consumer holds a derived credential, scoped and at most one hour | GitHub App installation token, Cloudflare child token handed out |
| E2 | A child process the agent started holds the value; its output is scrubbed | The run binding (7.8): `hushporter run NAME -- gh` |
| E3 | The agent holds the value | Not conforming |

## 11. Conformance

An implementation conforms to Stand-in 1.0 when the black-box suite in `protocol/conformance` judges it
`CONFORMS`, and, if it offers the MCP binding or the run binding, the MCP suite (`mcp.mjs`) or the run binding
suite (`cli.mjs`) does too. The suite plays every party around the
implementation under test: the agent and consumer over HTTP, the upstream (a loopback server that records and
reflects), the custodian (grants and statements) and the approver. It ends with a leak check over everything the
agent saw (of an answer that was cut, what came before the cut), every receipts file and the implementation's own output, with the upstream as the positive control.
The leak check decodes with code of its own as well as the reference's, so an encoding the reference misses is not
missed by the judge too. `selftest.sh` runs the suite against broken copies of the reference to show it can fail.

```
node run.mjs -- ./your-swap-point --config {config}
node mcp.mjs -- ./your-mcp-server --config {config}
node cli.mjs -- ./your-runner --config {config}
```

The run binding suite appends `run NAME... -- PROGRAM [ARGS...]` to the command (section 7.8). Its config holds
`standin_harness`, `receipts` and `keys`, each key with its `programs` and `env_allow`, and its programs are fakes
named `git`, `psql`, `mysql`, `sqlite3`, `gh`, `aws` and `deploytool` that write down what they were started with.
Its leak check reads everything the agent saw and every receipt, with the fakes' own records as the positive
control.

`{config}` is one argument that the suite replaces with the config's path. It has to reach the suite as written:
quote it (`'{config}'`) in a shell that may expand braces, such as zsh with some options set.

### 11.1 Harness interface

The suite writes a JSON config (mode 0600, test values only) and starts the implementation with its path. The
implementation prints `listening http://127.0.0.1:PORT` on standard output once it serves, and nothing that holds a
value anywhere.

| Config member | Meaning |
| --- | --- |
| `standin_harness` | 1 |
| `audience`, `public_url` | As in sections 6 and 7.2 |
| `relay` | true: every request needs a grant (section 7.1) |
| `upstream` | `http://127.0.0.1:PORT`. Send what would go to `https://H` to `{upstream}/H{target}` instead, over plain HTTP, a minted site's token requests included; the `Host` header sent there is not judged |
| `custodian` | `{ id, jwk }`, the trust anchor; absent in the MCP suite |
| `approver` | `{ url, device_keys }`, `device_keys` a list of public JWKs. POST each card as JSON to `url`; a 200 JSON body is the answer, anything else a timeout. Absent in the MCP suite |
| `receipts` | `{ path, key_hex, head }`: where to write receipts, the receipt key, and (when present) the head `{count, last}` the log must match at start (section 9) |
| `handle_ttl` | Seconds a handle lives; 0 for no limit |
| `keys` | Key policies (section 5.3) with `name`, `value` (at least 8 characters), `site`, `exp`, `note`; refuse to start on a bad one |
| `test_control` | true: serve the test routes below. A production build MUST NOT have them |

A swap point MAY take more members, such as `local_names` (7.1); the suite sends none. It asks a local swap point at
the printed address, with that address in `Host`, and a relay with the public URL's host there. A program that refuses
to start is judged too: nothing it writes may hold a value.

Members not listed for a suite may be absent: the HTTP suite sends every member above; the MCP suite sends
`standin_harness`, `audience`, `upstream`, `receipts` and `keys` (no custodian, approver or test routes).

Test routes, each `POST {url}/.sti-test/NAME` with a JSON body, each answering 200 with JSON:

- `clock {now}` sets the swap point's clock to `now` seconds since the epoch (it may have a fraction), and the clock
  runs on from there;
- `rotate {name}` rotates a handle;
- `receipts-head {}` answers `{count, last}` as section 9 defines them;
- `export {from, to}` answers `{lines, jws}`: `lines` an array of the lines whose `n` runs from `from` to `to`, both
  included, each a string exactly as written, and `jws` their `sti-export+jwt`.

The suite starts the implementation with `TZ=UTC`. C30 stops an instance and starts it again with the same config
on the same log, and C49 does the same, so state that must survive a restart (key quotas, statements, used approvals
and proofs) has to come from the log.

### 11.2 Cases

The black-box suite, run over HTTP: C1 site and origin; C2 unbound host; C3 host spellings; C4 handle placement,
shape, vendor prefix, header sites; C4d a second site header; C4q query sites and a second site parameter; C5
cross-key hosts; C6 methods, segment scopes, plain paths, overrides in headers, the whole query and a body; C6e
overrides in PHP-mangled names, multipart names, JSON that is deep or does not parse, and UTF-16, compressed and
non-UTF-8 bodies, and an answer within two seconds to a body made to stall a regular expression; C7 rate and quota; C8
hours and key expiry; C9 eighteen reflected forms for two values, one holding `/`, `+` and `=`; C9s a streamed body
with the value split across chunks; C9p zero-padded entities, whole and streamed in 16-character pieces; C9g no
`Range` upstream; C9r redirects and `STI-Notice`; C10 grants and proofs (replay, wrong key, other path, longer path,
other grant, forged root, other audience, expired, no handle, the scheme and host in capitals taken and the path in
other case refused); C10d narrowing, widening, depth, a child older than its parent, a root over an hour, an unknown
member, a root with no `max_depth`, with one of -1, 1.5 or 1e300, or with a fractional `exp`; C10m two matching
details in either order; C11 approvals (digest, query, fields, `agent_says`, writes once, denial, timeout, another
word or shape for an answer, a `jws` nobody asked for, remembered reads used up, a `remember` or `uses` that is not a
whole number, another query asks again); C12 receipts (chain under the key, head, value-free, export, an edited export
refused); C13 manifest; C14 handle syntax, checksum, rotation; C16 signed approvals and device lists, what a removed
device approved for later gone with it; C17 shared and unresettable budgets; C18 revocation lists, a later one leaving
the earlier in force, and statements with a claim they cannot have or not sent as text; C19 handle expiry; C20 the
agent named on the card and in receipts; C21 a key policy with an unknown member, a typo, a zero limit, one-digit
hours, a bad `tz` (none without `hours`, unknown, `Local`, an offset), a bad deny path or a bad `withhold_fields`
stops the implementation from starting; C22 a binary body byte for byte, a value inside one scrubbed, a mostly-NUL
body and a body of `%00` without a stall (16 MiB and 6 MiB, 4 s each, and the `%00` body in at most twice the time of
`%20` of its size and a second); C23 a body over `max_body` refused with 413 `too-large`, never forwarded; C24 a relay
manifest only for a grant holder; C25 one approval card at a time, refunds; C26 no value in a response header name;
C27 a value in padded entities (60,000 and 600,000 zeros a character) never streams out, not one character, and the answer ends; C28 a
value in padded or half-escaped entities, sent 7 bytes at a time, or with its characters apart by runs of NUL (64
bytes, 200,000 and 300,000), does not stream out before the cut, on A, on a swap point whose longest value is about
three times the reflected one and on one with no other key; C29 `TRACE`, `CONNECT`, a body on `GET` or `HEAD`, a lowercase method, `#`, a default
port and an empty query never go out; C30 a key's quota across a restart, and no start on a log cut at the end (with
the head) or with an edited line; C31 `hours` in a key's `tz` (Auckland), and on both sides of a DST change
(Belgrade); C32 credentials the upstream mints (ten shapes, then the 45 in 7.5, made from the pattern each run: every
prefix in the table at its shortest, and one of each shape at its greatest length, or at 600 characters a run where
there is none, in a body, streamed in 5-byte pieces, as cookies and token headers, and a PEM private key, plainly, with
no line end after its last line, cut inside that line and before it, and inside base64 as Google and Kubernetes return
one, whole and streamed, and credentials with a JSON escape inside or with every character escaped, whole and streamed, the longest of them
as entities with 29 zeros beside a key of 8 characters)
never reach the agent, not even the first part of one before a stream is cut; C33 WebSocket and h2c upgrades refused, never forwarded; C34 notice lines
after a reflected value and a minted credential, none after a clean answer; C35 a path under `deny_paths` in 24
spellings (case, escapes, `;`, a wildcard segment, an undecodable escape, a format suffix, white space around a
segment) and six with dot segments or an escaped `;`, never forwarded, and ten near misses forwarded; C36
`withhold_fields` cut buffered and in 3-byte pieces (nested, spaced, an escaped name), another key's response
untouched, a notice line; C37 a SigV4 key: the upstream request signed with the real access key id and value (checked
with the reference signer, which botocore agrees with), a fresh `X-Amz-Date`, the body's hash, no value or handle on
the wire, the path signed as it is sent and the payload's hash sent for the S3 family (`s3-outposts`,
`s3-object-lambda`, `s3express`), and fifteen other shapes refused (a presigned URL, and each SigV4 query parameter
beside `Authorization`); C38 six minted keys, one of each kind and a JWT one naming its audience and subject: the
token request each kind makes (form fields, an RS256 JWT checked with the public key and its claims, `sub` and a fresh
`jti` among them, the Cloudflare body), the minted token in the site, one mint for two requests, a mint receipt line
before its token request, the manifest showing only the kind, and neither value nor token reaching the agent; C39 a
token minted again after its life, a rotated refresh token used for the next mint and scrubbed, a token under a minute
from expiry minted again per request, and five requests at once sharing one mint; C40 eight bad token answers (401,
not JSON, no token, a token with a line break or a space, a redirect, a GitHub `expires_at` that is a date alone or
has a one-digit hour) each 502 `upstream` with nothing at the API or the redirect target, and twenty-five bad mint
policies that stop the start (an audience or subject on a kind with no assertion, an audience that is `http`, has a
query, fragment or userinfo, a subject that is empty or holds a space among them); C41 a key with `body_handles`
`"pass"`: a body holding its own handle and another key's goes out byte for byte with the value only in the site and
`"body_handles": 2` on the forward line (none on a forward without one), the same body refused `handle-outside-site`
with a key that refuses them, with no handle in the headers and with a second one there, nothing reaching the
upstream, the manifest showing `body_handles` on that key alone, and three bad values that stop the start; C42 a Basic
site: git's upload-pack request with the handle as the password goes out with the value instead, a gzip body sent byte
for byte, and refused: another username, the handle with more after it, the handle as Bearer, a Bearer key's handle in
Basic, a Basic handle in another header or in `Proxy-Authorization`, a second Basic handle in lower case, a handle or
a method override inside a gzip body, gzip that does not decompress, gzip twice, two members, a member after zero
bytes, a member with a file name, and gzip on a header site; `Proxy-Authorization` never sent on; the manifest site;
and six bad sites or values that stop the start; C43 the handle of a SigV4, a Basic and two minted keys in every shape
but its own (Bearer, bare, `token`, another header, Basic, SigV4, the query) refused `site-shape` or
`handle-outside-site`, with nothing reaching the upstream or a token endpoint; C44 header values read as bytes: a
`Content-Encoding` of `identity` and a no-break space, a second or an empty charset, a charset and a no-break space,
and `gzip` and a no-break space on a Basic site refused `encoded-body`; `identity, identity`, `Charset="UTF-8"` and
`GZIP` forwarded; `rqh` over a Latin-1 capital and a no-break space in Content-Type; a no-break space in a signed
Content-Type and a Latin-1 letter in S3 metadata refused `site-shape`; C45 `Expect: 100-continue` on a POST, a header
`Connection` names, a second handle in one, and the site's own header named there, each forwarded with what
`Connection` names gone (the last with no `Authorization` at all), `upgrade` after a no-break space in `Connection`
with no `Upgrade` header forwarded, and an `Upgrade` named among others refused `bad-request`; C46 a reflecting
upstream's body in `gzip`, `x-gzip` and `deflate` decoded and scrubbed, and in `zstd`, `br`, `x-br`, `gzip` and a
no-break space, `gzip, gzip`, `gzip, identity` and two headers (`identity`, then `zstd`) withheld, the value readable
after no decompression; C47 a pass answer: its id in the receipt, never remembered, so the next request asks again, a
malformed id not written, and refused `approval-denied` for an `always_ask` key that a person's answer approves; a
person's answer for that key with `remember` not remembered; `always_ask` with no `approval` or `none` stopping the
start, with `writes` or `each` starting; C48 a card open while a link is revoked or runs out, the grant's or the key's
hours end (the key's in its own time zone), the handle expires or is rotated, or the key expires: refused after the
yes, nothing upstream, the quota given back, the approval on the refusal's line; a yes after 130 seconds taken, and a
SigV4 request approved after ten minutes signed for the time it goes out; C49 a restart: a revoked link, a removed
device, a statement sent again, and a used approval or proof refused after it, sent or not, each statement in the log
as signed, and another custodian's statements in the log not counting; C50 a client that closes, half-closes or resets
its connection while its card is open, also with its next request sent already or an earlier answer unread: nothing
upstream after the yes, `approval-timeout` with the approval on the receipt, the quota given back, and a read approved
for ten minutes still approved; C51 a value the agent types into its own request (in the path or the query,
percent-encoded once or twice, in lower case as the host, as the method, across the host and the path, as a name in a
grant) in no receipt, and a clean path written as typed; C52 twelve minted tokens and twelve refresh tokens, the last
eight of each kind masked; C53 a consumer's name taken by another holder key, refused `consumer-proof`, with nothing
the user allowed the first; C54 one card at a time for a root grant and key, whatever is derived from it, with other
roots and a local agent asking on their own; C55 grants and proofs with `crit`, an `nbf` ahead, a member twice, a lone
surrogate, a `cnf` with more in it, no `jti`, a name with characters nobody sees, or a detail without a type or in
another spelling, all refused; C56 a handle in `DPoP`, an empty and a second `STI-Grant`, a request with no handle
that keeps its other headers and loses `DPoP`, and a relay's requests with no grant refused in the order of 7.4 and
written down; C57 a local swap point asked under other names (another `Host`, an `Origin` of a page or `null`, two of
them, `Sec-Fetch-Site` of another site, a WebSocket from a page), 403 on every route with no handle in the answer and
nothing upstream, and its own names and origin served; C58 a remembered read with a header added, changed, sent twice
or left out asks again, and one that only counts tries or names a trace does not, on a SigV4 site either; C59 key
policies in another spelling, each member of a site on its own, `{secret}` twice, an `STI-*` site, a member twice, a
receipt key of 16 bytes, and a configuration that is not JSON, whose error repeats none of it; C60 paths under
`/.well-known/` that are not the swap point's 404, its own under another method 405 with `Allow`, and `Retry-After` on
a rate the seconds until there is room; C62 what a caller can learn from a cut: 0, 7, 8, 20 and all but one characters
of the value, and 96 guesses at eight of them, before 1.5 MiB of padding that decodes to nothing (raw NUL, `%00`,
`\u0000`, `&#0;`) all end in the same way, a file with 40 MiB of NUL in it and one of 3 MiB of hex digits come back
whole, and the value with padding before its last character does not; C63 the start of six credential shapes right
before a value, plain and in two encodings, whole and in pieces, in the body and in a header, leaves nothing of the
value readable and the text after it whole, and nor does the end of another key's value where the two overlap; C64 the
start of an escape right before a value written in escapes, once and twice, for a value of hex digits, one with zeros in
front, one of 12 characters and one that holds what looks like escapes, and the hex and base64 of a value in escapes, as
text and as an event stream, in pieces of 1 and 40 bytes; C65 guesses at part of a value (without its
first eight characters, its first, its last, or with the first eight wrong) in twelve encodings, alone and after the start
of an escape, come back unchanged, as a wrong guess of the same length does; C66 a value with
another key's value in it, at its start, in the middle and twice, written so that only the inner one can be marked; C67
values with `éÉ`, `č`, `€½`, `đ` or an emoji in them, the fourth on a Basic site, sent back by a server that reads the header's
bytes as Latin-1 or as Windows-1252 (JSON, percent, entities by number and by name, base64, hex), by one
that reads them right and writes JSON in ASCII, Windows-1252 or UTF-16, and in headers, whole and in pieces of 1 and 40
bytes; C68 line ends written another way: a value's base64 and hex in lines and a value of several lines, with LF and CR LF, in
JSON up to four deep, with `\n`, `\u000a` or `\x0a`, plain, percent-encoded once and twice and with every backslash an entity;
values that hold `%41` and `&amp;`, a tab, a backslash or many quotes, in HTML and after `encodeURI` too; all of it after
text that ends in a backslash or `%5`; a private key of five kinds in a file as GitHub gives it, from each of the 45 places in a line
it can start at; and a log, a certificate, Windows paths and 3 MiB of bare line ends, which come back as they were; R4 targets that are not exact, sent byte for byte; R7 a value with `$` patterns; R8 query, body and Content-Type bound in proofs; R10 relays; B1 1500
generated requests judged at the upstream. MCP: M1 to M5 (M1 with JSON-RPC errors: an unknown method, an unknown tool, a line that is not JSON or not
an object, and an answer after each); M6 deny_paths and withhold_fields through `http_request`, M7 a SigV4 key signed
again, M8 an upgrade and hop-by-hop headers given to `http_request`; M9 a request cancelled, or the server's input
closed, while its card is open: nothing upstream after the yes, and another request's cancellation stops nothing; M10
a URL with a fragment, userinfo, a port, a dot segment or a space, arguments of another type or that the tool does not
know, all refused, `null` taken as left out, and a value typed as the method in no receipt. Run binding: X1 a listed
run with the value in the environment only, the exit status passed through, the output scrubbed in five encodings and
the receipt written first; X2 commands that are not listed; X3 only the bound file (not another of the same name, not
a changed one, a symlink to it allowed, a code runner never); X4 the environment built from nothing, `env_allow`, and
each program's forced settings; X5 git only for push, fetch, ls-remote and clone, and no option, abbreviated or in a
cluster, that runs another program; X6 psql meta-commands in every spelling, attached and after `=`; X7 mysql client
commands and options, abbreviated too; X8 sqlite3 dot commands in any abbreviation and functions that reach outside
the database; X9 configs that break the rules; X10 chained, value-free receipts, nothing run when the receipt cannot
be written, and 128 plus the signal; X11 a value typed as a key name, a program or a path to one, in neither the
receipt nor the refusal.

The reference also has unit cases for what HTTP cannot reach (the Kelvin-sign host never gets past Node's HTTP
parser), and seeded property tests: P1 20000 generated requests, P2 3000 derived grants, P3 1500 one-byte changes to
grants and proofs, P4 3000 random values in random surroundings.

## 12. Relationship to Hushporter today

Hushporter is the product implementation; its gate is GateCore, in Swift. The row-by-row gap list made against
Hushporter 0.4.50 on 2026-10-28 (decision order, refusals, discovery, receipts, grants and DPoP, query, SigV4, minted
and Basic sites, `deny_paths`, `withhold_fields`, the 42 credential shapes, upgrades, egress) is in this file's history;
the suite now stands in for it.

Hushporter 0.4.61 (`53f3f26`, installed 2026-11-11) passes the whole suite on the Mac: HTTP 56 of 56, MCP 7 of 7, run
binding 10 of 10, with every leak check line 0 hits and its positive control found (its local CI run
`local-ci-20261111-0039`). The three items 0.4.60 had left are closed: the approval card and signed approvals
(section 8, 8.1; C10m, C11, C16, the C20 card, C25), SigV4 through the MCP binding's `http_request` (M7), and a value
spread with NULs in a run's output, now withheld with the notice (X1).

C44 (2026-11-12, 16.15) came after: header values read as bytes, in step 7, `rqh` and SigV4 signing. C45
(2026-11-13): hop-by-hop headers dropped before the decision. C46 (2026-11-14): a response body in a coding the
swap point does not decode is withheld. C9 gained a form (2026-11-15): punctuation as HTML named references, the
rest as entities. C35 gained format suffixes (2026-11-16): `/v1/tokens.json` is under the deny path `/v1/tokens`.
C35 gained white space around a segment (2026-11-17): `/v1/tokens%20` and `/v1/%20/tokens` are too.
C6 gained path-rewriting headers (2026-11-18): `X-Original-URL` and the like are refused with a handle. MCP M8 (2026-11-19):
hop rules for `http_request` headers. X2 gained `configure` after a global option (2026-11-20):
`aws --region us-east-1 configure export-credentials` is refused. C22 times its `%00` body against `%20` of the same
size (2026-11-20): at most twice that and a second. X2 gained an option before a `gh` command (2026-11-21):
`gh -h github.com auth token` is refused. X4 gained git's settings for gh, and X2 `gh repo clone o/r -- -c ...`
(2026-11-22) and `gh gist clone ID -- -c ...` (2026-11-23). C47 (2026-12-09, 8.2): pass answers.

All of these ran on the Mac on 2026-11-24, the suite at `f2717e8` against the 0.5.0-rc.2 candidate (head `e6a419b`,
not yet installed). Before the port it passed HTTP 53 of 59 and MCP 6 of 8, failing C6, C9, C35, C44, C45, C46, M5
and M8, and the HTTP leak check found a reflected planted value in the agent's views; the run binding passed 9 of
10, X2 failing on `gh -h github.com auth token` (its output scrub still caught the value). After: HTTP 59 of 59, MCP
8 of 8, run binding 10 of 10, every leak check 0 hits with its positive control found. C46 there withholds every
coding outside the list, `br` too, and asks upstream for `gzip, deflate` only.

0.5.0-rc.2 was installed on 2026-12-01 at `9166a53`, which adds the suite of that day (`e434296`, a private key
inside base64, C32). C32 failed there first, with the key coming back, and passed after the port. On the installed
commit: HTTP 59 of 59, MCP 8 of 8, run binding 10 of 10, every leak check 0 hits with its positive control found.
Scrubbing 4 MB took about the same time after the port as before (JSON 35.6 ms against 36.7, text 29.9 against 30.4).

0.5.0-rc.3 was installed on 2026-12-08 at `df66d36`, with the escaped-credential port (C32): HTTP 59 of 59, MCP 8
of 8, run binding 10 of 10 on the suite as it stood before PR 65. The JWT assertion claims of PR 65 (C38, C40) came
with 1.0.0; section 0 has its result and those after it.

The suite of 1.0.3, C62 to C68 with it, ran against the three gates of Hushporter 1.0.3 on 2026-12-23. The leak check had 0
hits and its positive control found in every run:

| Gate | HTTP | MCP | Run binding |
| --- | --- | --- | --- |
| macOS (GateCore) | 71 of 80 | 10 of 10 | 11 of 11 |
| Linux, ARM (built on `impl-go`) | 80 of 80 | it has none | it has none |
| Windows, x64 (built on `impl-go`) | 79 of 80 | it has none | it has none |

On macOS the HTTP suite ran on an optimized build, the way it ships; MCP and the run binding ran on debug builds. It was macOS
27.2.1 with Node 22.23.4, Kali Linux Rolling with Node 24.22.2 and Windows 11 Pro with Node 24.15.0. Both gates on `impl-go` were
built with Go 1.27.5. One row of C68 changed after the run on Linux; C68 then ran there again, alone, and passed.

On 2026-12-29 and 30 C65 and C68 got more rows and the scrubs were repaired once more (16.15). The macOS gate then ran the suite again,
with the results in the table. The other two were not run again on Linux and Windows for this text: the cases that look at the
scrub ran against the same `impl-go` on macOS only.

On Windows C32 fails because the suite's client gives up after 5 seconds. With 60 it passed, in one run of a copy of the suite.
30 unit tests of `impl-go` fail on Windows too, as many as before; the messages looked at come from what the tests set up.

On macOS nine cases fail. A case stops at its first failed check, and what it would ask after that is then not judged:

| Case | What was seen | Not judged on this gate |
| --- | --- | --- |
| C49 | A revoked grant works again after a restart | A used proof and a used approval after a restart, device lists, statements |
| C53 | Another holder with the same name is accepted | The rows after that one |
| C54 | One root grant has five cards open at once | What a request gets while a card is open; a card of its own for another key, another root and a local agent |
| C55 | `crit` in a signed header is accepted | The other rows on signed parts |
| C56 | A second `STI-Grant` is accepted | A second `DPoP`; `DPoP` dropped from a request with no handle (Hushporter's own tests cover it for local requests); the rows on a relay |
| C57 | `/.sti-test/receipts-head`, a route of the harness, answers another `Host` with 200 | Without that row the case passed on 2026-12-22 |
| C59 | The harness did not start with a location that has a port, which is a valid one | The configuration rows after that one |
| C60 | `/.well-known/stand-in/statements` answers another method with 400, not 405 | Without that row the case passed on 2026-12-22 |
| R10 | A handle without a grant gets 403 without the code `consumer-proof` | Whether anything reached the upstream |

What was seen in C49 and C53 to C56 needs remote grants, and R10 a relay. The macOS gate as it is installed has neither, nor the
two routes of C57 and C60, and it never reads the harness's configuration, which C59 is about. The nine count as failed all the
same.

One more difference, which no case asks for yet. The macOS gate starts with a key for a header that holds a line end or a tab, where 5.2
says it does not. With a line end every request with that key gets 502, and nothing is sent. A tab is sent as it is. No value comes
back in either. Hushporter's next release will refuse such a key.

GateCore is stricter than the reference on grants in places this text allows (16.13).

## 13. Versioning

The manifest says `"stand_in": "1.0"`. A 1.x revision may add optional manifest members, refusal codes, site kinds,
statement types, MCP tools, and receipt members and `decision` words; a consumer ignores manifest members it does not
know, and a reader of the log ignores a member or a line it does not know but checks its chain like any other. Anything a swap point checks
stays closed world: a `secret_use` detail, a limit or a statement with a member the swap point does not know is
refused. A change to the handle syntax, the meaning of a claim, the decision order, or anything a 1.0 consumer
relies on is 2.0, with a new handle prefix (`sti2_`) so scanners can tell them apart.

## 14. Decisions taken for 1.0

| Question | Decision |
| --- | --- |
| Name | Stand-in (Ivan, 2026-10-28). Handles `sti1_`, headers `STI-*`, types `sti-*+jwt`, discovery `/.well-known/stand-in` |
| Refusal type namespace | A tag URI under ivanm.dev; no registry needed |
| Query-string sites (Google's `key=`) | In 1.0 as the query site (5.2) |
| Ed25519 next to ES256 | No. ES256 only: the Secure Enclave and most passkeys are P-256, and one algorithm leaves nothing to negotiate |
| Content-Type in `rqh` | Yes; other headers no |
| Revocation across swap points | Custodian statements (5.5) pushed to each swap point; a pull or status-list form can come in 1.x |
| Device-key registration and loss | Device lists as custodian statements; losing a device is a new list without it |
| The sweeney draft's `credential_handle` and `/exercise` names | Not reused; Stand-in's point is the handle in place for unchanged SDKs |
| Exportable receipts | `sti-export+jwt` over a run of lines (9.1); one JWS per grant can come in 1.x |
| Call proofs for wrapped MCP servers (draft-lee) | Out of 1.0; it binds tool calls, not upstream secrets |
| Non-HTTP sites (Postgres, ssh-agent, sudo askpass) | Out of 1.0; informative annex when Hushporter's are stable |

## 15. Benchmarks

`node bench.mjs` in `protocol/poc`. Node 22.22, 4-core Xeon VM, receipts written to disk on every decision. These are
the protocol's costs in a straightforward Node implementation; Hushporter's Swift gate has its own numbers from the
Mac. Medians. The 1.0 rc column is after both reviews' fixes (method-override and body checks, the wider stream tail);
rc2 is after the gap review (16.4): imported keys cached, the replay cache pruned from the front, bodies scrubbed as
bytes, one receipt file descriptor, and the method-override parse skipped for bodies that cannot spell `_method`.

| Operation | 0.1 | 0.2 | 1.0 rc | rc2 | Why it moved |
| --- | --- | --- | --- | --- | --- |
| Local decision, allowed, 10 keys | 13 us | 21 us | 22 us | 14 us | Exact-target parse and the method-override check on every request; rc2 opens the receipt file once and skips the override parse when it cannot match |
| Local decision, refused | 7 us | 8 us | 8 us | 6 us | |
| Remote, 1 link, chain seen before | 283 us | 206 us | 223 us | 109 us | Verified-chain cache; rc2 caches imported keys |
| Remote, 1 link, new chain | 283 us | 387 us | 386 us | 194 us | `rqh` and the cache insert; rc2 key cache |
| Remote, 4 links, chain seen before | 728 us | 317 us | 328 us | 108 us | Cache |
| Remote, 4 links, new chain | 728 us | 891 us | 848 us | 424 us | Every link counts budgets and is checked; rc2 key cache |
| DPoP check, 40,000 proofs remembered | | | 496 us | 89 us | rc2 drops expired proofs from the front instead of walking all |
| Making one DPoP proof (consumer) | 27 us | 29 us | 29 us | 29 us | |
| Scrub 1 MB, 1 key | 0.7 ms | 3.8 ms | 3.3 ms | One combined pattern is slower than a split for a single key |
| Scrub 1 MB, 10 keys | 6.7 ms | 3.7 ms | 3.6 ms | |
| Scrub 1 MB, 50 keys | 33.8 ms | 6.4 ms | 6.8 ms | One pass for all keys and forms; 54.8 ms the 0.1 way with today's forms |
| Scrub 1 MB of escape-dense JSON, 50 keys | | 18.8 ms | 19.1 ms | The decoded view works only when the text has `&`, `\`, `%` or NUL |
| Added latency end to end, loopback, 2 KB JSON | 458 us | 392 us | 473 us | The body now streams through the scrub instead of being buffered; rc2 343 us |

The scrub does not grow with keys times forms: about 150 to 290 MB/s on plain text, 55 to 95 MB/s on JSON with an
escape every 16 bytes. Hushporter's Swift `Scrubber.replaceAll` loops every needle over the text, the 0.1 shape, so
a single-pass multi-pattern matcher (Aho-Corasick) is the same win there.

Round 3 (16.8), same machine, `node bench.mjs`. The credential shapes (7.5, 13 in round 2, 41 in round 3, 45 now) are
the main cost on the scrub: every place a shape can start is tried. Grouping them by first character and splitting the
combined pattern under V8's 20 KB limit keep it flat in the number of keys.

| Operation | rc2 | Round 2 (13 shapes) | Round 3 (41 shapes) |
| --- | --- | --- | --- |
| Local decision, allowed, 10 keys | 14 us | | 15 us |
| Local decision, a key with 2 deny paths | | | 16 us |
| Local decision, SigV4 signed again, 4 KB PUT | | | 203 us (two SHA-256 and five HMAC) |
| Scrub 1 MB of base64, 1 key | 3.3 ms | 9.8 ms | 11.5 ms |
| Scrub 1 MB of base64, 50 keys | 6.8 ms | 117 ms (one pattern over 20 KB) | 13.7 ms |
| Scrub 1 MB of escape-dense JSON, 50 keys | 19.1 ms | 91 ms | 33.4 ms |
| Withheld fields, 1 MB of JSON, every object has one | | | 5.9 ms |
| Stream 8 MiB of `%00` | | 47 s | 1.3 s |
| Added latency end to end, loopback, 2 KB JSON | 343 us | | 414 us |

2026-12-08, same machine, 42 shapes and the escaped-shape check: the reference held its numbers (local decision
11 us, SigV4 167 us, 1 MB of base64 with 50 keys 13.9 ms, escape-dense JSON with 50 keys 32.1 ms, end to end 328
us). The Go swap point had not: since round 3 its stream scrub tried all 42 shapes at every byte a shape could start
with, so 1 MB of plain words took 140 ms instead of 4 to 5. Its shapes are now indexed by first byte with the second
byte checked inline, as the reference groups its pattern by first character: 11.8 ms with 1 key, 33.9 ms with 50,
65.8 ms on escape-dense JSON with 50 (`go test -bench Stream1MB ./swappoint` in `impl-go`).

2026-12-09, same machine, medians of four alternating runs of the old and new test binaries (the VM was noisy, so
single runs move by a third): the Go stream scrub no longer grows with keys. 1 key 14.3 ms before and 14.4 after, 10
keys 22 and 18.4, 50 keys 44 and 21.7, escape-dense JSON with 50 keys 96 and 27.6. A bit set over the hash of each
form's first four bytes skips most places, and the values are searched in one pass instead of one per value.

2026-12-22, same kind of VM, one key, text that decodes to nothing in 64-byte pieces, before and after the scrub waits
earlier (16.15). Plain text did not move: 1 MB in 64-byte pieces takes about 120 ms in Go and 0.2 s in the reference.

| Text | Go, 64 KB | Go, 1 MB | Reference, 64 KB | Reference, 1 MB |
| --- | --- | --- | --- | --- |
| `%00` | 122 to 2.4 ms | 152 to 28 ms | 258 to 12 ms | 386 to 245 ms |
| `%2500` | 213 to 2.6 ms | 282 to 41 ms | 869 to 38 ms | 1,565 to 671 ms |
| `&#0;` | 980 to 10 ms | 1,121 to 141 ms | 1,013 to 40 ms | 1,877 to 1,017 ms |
| `\u0000` | 377 to 4.2 ms | 413 to 65 ms | 777 to 52 ms | 1,375 to 649 ms |
| `\x00` | 400 to 6.7 ms | 496 to 58 ms | 1,252 to 37 ms | 2,035 to 1,187 ms |

2026-12-23, same kind of VM, 1 MB in 64 KB pieces, 1.0.2 and 1.0.3, best of nine runs in the reference and of fifteen in Go. What
1.0.3 adds is that a value is looked for from every place in an escape, and again with the line ends and backslashes of JSON left
out (7.5, 16.15). Text without escapes did not move, but for the reference with 50 keys. JSON takes about four times as long in Go and about three times in the
reference: 40 ms more for each MB. The added latency end to end (2 KB JSON) was 260 and 350 us in the reference before, in two
runs, and 400 and 440 after.

| Text | Go, 1 key | Go, 50 keys | Go, a value with `\&%` | Reference, 1 key | Reference, 50 keys | Reference, a value with `\&%` |
| --- | --- | --- | --- | --- | --- | --- |
| Base64 | 14 to 16 ms | 14 to 16 ms | 14 to 17 ms | 15 to 15 ms | 15 to 24 ms | 13 to 14 ms |
| JSON, four escapes in 64 characters | 14 to 54 ms | 15 to 55 ms | 14 to 62 ms | 24 to 63 ms | 52 to 118 ms | 23 to 103 ms |
| An escape every 17 characters | 20 to 70 ms | 22 to 72 ms | 21 to 80 ms | 27 to 78 ms | 44 to 110 ms | 27 to 128 ms |
| Nothing but escapes of five kinds | 19 to 72 ms | 20 to 73 ms | 19 to 107 ms | 61 to 295 ms | 58 to 303 ms | 62 to 422 ms |
| `&#x5c;` repeated | 27 to 266 ms | 27 to 263 ms | 26 to 317 ms | 65 to 1,807 ms | 57 to 1,925 ms | 64 to 2,225 ms |
| Backslashes | 32 to 339 ms | 33 to 339 ms | 33 to 476 ms | 131 to 3,130 ms | 126 to 3,478 ms | 128 to 4,313 ms |

The last two rows are text that no longer counts as any, so a stream holds all of it and reads it again as it grows, as it does with
`%00`; the longest wait for one piece was 0.43 s in the reference. The same MB in one body takes the reference 0.8 to 1.0 s.

A run of 16 MiB of NUL takes 58 ms in the reference (1,115 before), since it is held as a count. In Go the scrub's time no
longer grows with keys of many lengths: 1 MB of base64 with 50 of them takes 16 ms (23 before).

### macOS conformance, 2026-12-10

On macOS 27.2.1 (arm64), the unmodified protocol implementations at `081f749` produced the following full-suite
results on loopback, using Node 22.23.4 and Go 1.27.5.

| Implementation | HTTP | MCP | CLI |
| --- | ---: | ---: | ---: |
| Node reference | 60/60 | 8/8 | 10/10 |
| Go | 60/60 | 8/8 | 10/10 |

On the same Apple Silicon Mac (arm64, Node 22.23.4, Go 1.27.5), Go native scrub took 9.9 ms for 1 MiB (50-key to 1-key ratio 1.40), and 2 KB loopback JSON added 156 us median in Node and 189 us in Go (56.5 us direct, 245.0 us through Go). Physical Windows 11 x64 and Debian 13 x64 / Alpine 3.24 runs also passed HTTP 60/60 and MCP 8/8 on both implementations, with native Go p95 loopback latency at 0.48 to 1.03 ms.

All six transport runs reported zero leak hits and found their positive controls. The reference unit suite passed
118/118. Go vet, Go package tests, the native build and all seven child-process cleanup checks passed. The separate
planted-value check found zero hits in six agent files and found the value in the upstream control.

Two test assumptions surfaced on this Mac. Syncing `/dev/null` succeeds here, so the receipt test now supplies a
sync error directly and verifies that only the relay log requests a sync. C38 sampled the clock once before the
first mint request. One GitHub App request arrived 88 seconds later, making a valid assertion appear to be issued
in the future. C38 now checks each assertion at the time its mock token endpoint received the request.

## 16. Review log

### 16.1 First review (0.1, commit ddeac59)

An adversarial review proved each finding with a script. All are fixed and covered by a case in section 11.

| Finding | Severity | Fix | Case |
| --- | --- | --- | --- |
| Quota and rate reset by deriving a child for one's own key | High | Budgets counted on every link, charged together | R1, C17 |
| Approval for writes skipped with a method override on a key without `actions`; `%5Fmethod`, JSON `_method`, `X-Original-HTTP-Method` missed | High | Override check on every handle request, every spelling | R2, C6 |
| Query left out of the card and digest | High | `path` is the whole target | R3, C11 |
| Value sent to another host when the target does not start with `/`; proof URL taken from the caller | High | Exact target rule; the swap point builds the proof URL | R4 |
| Path checker and forwarder parse differently (tab, `..;`); string prefix scopes | Medium | Exact target, `..;`, segment scopes | R5, C6 |
| Scrub missed PHP JSON, HTML entities, UTF-16 | Medium | More forms, decoded view, encoding not the consumer's choice | R6, C9 |
| A dollar sign in a value expanded by the template | Medium | Literal insert | R7 |
| DPoP binds neither query nor body | Medium | `rqh` | R8 |
| Receipts can be recomputed or cut | Medium | Keyed chain, `n`, head kept outside | R9, C12 |
| Local or remote decided by a header | Medium | Decided by the listener; relays require grants | R10 |
| Spec and code disagreed: card control characters, Kelvin sign, root lifetime, manifest `exp` | Low | Code follows the spec | R11, R12, C11 |
| Ten places two honest implementations would decide differently | Spec | Each decided in 5.3, 7.1, 7.2, 7.4, 8 | |

Sound against what the reviewer tried: host spellings, dot segments over sockets, handle placement, redirects,
DPoP replay and key, URL and grant mismatch, signature algorithms and ECDSA malleability, chain widening, depth,
lifetime and truncation, receipt line injection, and the manifest.

### 16.2 Second review (1.0 candidate, commit ef03624)

A second, independent adversarial review proved each finding with a script against the reference. All are fixed;
each new case failed against ef03624, and `selftest.sh` has a mutant for each fix.

| Finding | Severity | Fix | Case |
| --- | --- | --- | --- |
| A method override in a gzip or UTF-16 body, behind PHP name mangling (`.method`, `+.method`), or deep in JSON passed; on a `writes` key a GET ran upstream as an unapproved DELETE (shown against a real `php -S`) | High | `encoded-body`; PHP name rules; NUL-dropped view; JSON at any depth (7.4 step 7) | S1, C6e |
| A reflecting upstream that honours `Range` gave the value back 6 bytes per response; no piece held a form | High | `Range` and `If-Range` not forwarded with a value | S2, C9g |
| Zero-padded entities (`&#00000097;`) were not undone by the decoded view, so the value reached the agent, MCP results included | High | Any number of leading zeros | S3, C9p |
| Key policies were not closed world: `aproval`, `approval: write`, an unknown limit or `quota: 0` started the gate and failed open | Medium | Key policies checked like grant details; limits are positive integers | S4, C21 |
| With two matching details in one link, the first in array order decided approval and budget | Spec | Every matching detail applies; the strictest approval wins | S5, C10m |
| The streamed decoded-view window was shorter than a long encoding, so the stream let through what the buffered check withheld | Spec | The window covers twice the longest value in decoded text | S3, C9p |

Suspected but not shown, and judged out of scope or already covered: two processes writing one receipts file (one
writer per file is assumed); a captured proof replayed within 60 seconds at a second swap point that shares the
audience but not the `jti` memory (deployments with several swap points behind one audience MUST share it); a
statement implementation that checks freshness but not `seq` (section 5.5 requires both).

Held up under the second review: signing keys only from the anchor or parent link, ES256 only, a mixed public and
private JWK, every chain rule, revocation with cached chains, statement `seq`, DPoP replay and binding, host
normalisation, the exact target, segment scopes, the literal insert, signed approvals, and receipts with the head.

The suite gaps the review named are closed as well: key-policy cases (C21), encoded override bodies (C6e), `Range`
(C9g), an encoding both the reference and the judge missed (the judge now decodes with its own code too), two
matching details (C10m), and a long encoding streamed in small pieces (C9p).

### 16.3 Clean-room implementation (1.0 candidate)

`protocol/impl-go/` is a second swap point in Go 1.24, standard library only, 3897 lines, written from this text by
an implementer who never read the reference or the suite's code. It passes the HTTP suite 33/33 and the MCP suite
5/5, both CONFORMS with a clean leak check (`impl-go/REPORT.md`). It listed 32 places where it had to guess. Each is
now decided in the text:

| Defect | Decided in |
| --- | --- |
| D1 the test clock takes fractional seconds and runs on | 11.1 |
| D2 which config members each suite sends; device keys are bare JWKs in the config | 11.1 |
| D3 which manifest members are always present | 6 |
| D4 to D6 receipt `decision` words, the head's `last`, the export's `lines` and range | 9, 11.1 |
| D7 "unchanged by the URL parser" named the WHATWG parser and spelled out for other parsers | 7.1 |
| D8, D9 which detail applies, `quota: 0` | 7.4, 5.3 (second review) |
| D10, D11 where `{host}` ends, an empty host | 7.1 |
| D12 the upstream `Host` under the harness | 11.1 |
| D13 a query handle with a bad check | 5.1 |
| D14 a second query parameter of the site's name, a second site header: `site-shape` (reference changed) | 5.2 |
| D15 site defaults | 5.2 |
| D16 `Retry-After` on every 429, quota included (suite now checks) | 7.6 |
| D17 the 502 is the refusal code `upstream` with a problem body (reference changed) | 7.4, 7.6 |
| D18 what a withheld body looks like | 7.5 |
| D19 longest match at each position | 7.5 |
| D20 the hex entity spelling and the named entity list | 7.5 |
| D21 500 code points (reference changed) | 8 |
| D22 the approver wait, `jws` without device keys, the approval `typ` | 8, 5.6 |
| D23 receipt `consumer` and `path` | 9 |
| D24 the order of limit checks and whose counter is whose | 7.4 |
| D25 every trailing dot | 7.4 |
| D26 `rqh` when the public URL has a path | 7.2 |
| D27 unknown claims ignored, unknown detail members refused | 5.4 |
| D28 a statement body is the raw JWS | 5.5 |
| D29 `Range` is dropped only where a value goes out | 7.4 |
| D30 charset spellings | 7.4 |
| D31 MCP codes, consumer and reason | 7.3 |
| D32 "allowed local process" is the custodian's policy | 7.1 |

Suite fixes from the same report: B1 no longer crashes on absent members (C13 now requires them) and its lowercased
variant keeps a real handle; the MCP runner reports a dying server's exit status (never its stderr); new checks for
a second site header (C4d) or parameter (C4q), the end hour of `hours` (C8), `Retry-After` on a quota (C7), and no
`DPoP` or `STI-Grant` upstream (C10). Not tested yet: that a body is streamed rather than buffered.

### 16.4 Gap review (1.0 candidate 2)

A whole-protocol review for what is missing, each candidate reproduced by running code first. Fixed with failing-first
tests (`poc/test/gaps.mjs`, G1 to G13) and new cases C22 to C27; `selftest.sh` gained `text-body`, `body-limit`,
`relay-manifest`, `header-name`, `nul-window`, `padded-stream` and `rfc2231`, 27 of 27 caught. The Go implementation's review found the header-name
leak and the NUL stall, and both were in the reference too.

| Finding | Severity | Fix | Test |
| --- | --- | --- | --- |
| The reference decoded every response as UTF-8, so a binary body changed (4096 random bytes came back as 7402) | High | Bodies scrubbed as bytes; MUST NOT transcode (7.5) | G1, C22 |
| No request body limit: a 64 MiB POST was held whole | High on a relay | `max_body` in the manifest, 413 `too-large` (6, 7.1) | G2, C23 |
| A header-site value with CR or LF was taken and failed after its receipt | Medium | Refused at start (5.2) | G3 |
| The DPoP replay cache walked every proof on each request: 130 us at 1,000 remembered, 496 us at 40,000 | Medium | Pruned from the front | G4 |
| A quota kept one timestamp per request sent | Low | One counter | G5 |
| A value in a response header name reached the agent (names are not scrubbed, and arrive lowercased) | High | Names checked in any case, the header dropped (7.5) | G9, C26 |
| A mostly-NUL body stalled the stream: 8 MiB took 86 s, since NULs vanish from the decoded view and the window grew to 1 MiB, decoded again per chunk | High | The window keeps no NUL; 8 MiB in 0.25 s | G10, C22 |
| The manifest on a relay answered anyone: names, handles, hosts, limits | Medium | Grant and proof needed, granted keys only (6) | G7, C24 |
| Pending approval cards were not capped, and a denied request spent its budget | Medium | One card per consumer and key; refunds (8) | G8, C25 |
| Counters for expired grants, empty windows and lapsed remembered reads were never dropped | Low | Swept every 1024 decisions | G6 |
| Third review: a value spread over zero-padded entities (60 KB of zeros per character) outran the 1 MiB stream window, so the HTTP binding released it whole; the buffered MCP scrub caught it | High | An entity padded with 32 or more zeros cuts the stream (7.5) | G11, C27 |
| Go review: link budgets were named by `jti`, which a holder chooses for its child, so a sub-agent could copy a sibling's `jti` and spend its budget | Medium | Named by the SHA-256 of the link's signing input (7.4 step 8) | G13 |
| Third review: an RFC 2231 multipart name (`name*=utf-8''%5Fmethod`), which Go reads as `_method`, passed the override check | Medium | Decoded and checked; continuations refused (7.4) | G12, C6e |

Open, for 1.x: `Upgrade` is refused only by accident (`CONNECT` is now explicit, 16.5). Receipt durability, quotas
across a restart and a time zone for `hours` were decided after this review (16.6). Worst case for the streamed scrub is a body of
nothing but backslashes, about 9 MB/s; random bytes run at about 150 MB/s.

### 16.5 Differential fuzzing (1.0 candidate 3)

`conformance/diff.mjs` starts the reference and a second implementation with the same keys and values, sends both
the same generated requests byte for byte (half clean, half from hostile lists of methods, hosts, targets, handle
places, overrides and bodies; 40% remote, with grant chains of one to three links and proofs that are usually
right), sets both clocks to the same instant before each request, and compares the status, `STI-Refusal`, the
approval cards, every byte that reached the upstream, the forwarded response (headers and body, scrubbed) and the
receipt lines each request wrote. It ends with the leak check. Against `impl-go` it found the divergences below;
each was decided here, fixed in both with a failing-first test (`poc/test/gaps.mjs` D1 to D7,
`impl-go/difffix_test.go`) and, where HTTP can reach it, a case (C28, C29). After the fixes, 40,000 requests over
eight seeds gave the same result on every count, and the leak check found nothing; 5,000 more after the last two
rows below did too.

| Finding | Severity | Fix | Test |
| --- | --- | --- | --- |
| Both: a value in an encoding the decoded view reads but no form lists (8-digit padded entities, every other character an entity, `%`, `\u` or a double escape), arriving a few bytes at a time, streamed out all but its last character before the cut: 34 of 35 end to end | High | The held-back tail is measured in the decoded view (7.5), and the check reads it | D5, C28, `TestStreamHoldsDecodedTail` |
| Both, found by `selftest.sh` after that fix (a mutant that shrank the stream window was no longer caught): a value with its characters apart by runs of NUL, which the decoded view drops, still went out all but its last character, since the tail counted each NUL as a character; past 1 MiB of runs, any tail would | High | The tail counts what the decoded view reads, NULs ahead of the first character go out, and past 1 MiB 8 characters in a row cut (7.5) | D7, C9, C28, `TestStreamHoldsNULSpread` |
| The reference's decoded view kept a NUL made by the second round (`%2500`), so a value spread with `%2500` was not seen; Go dropped it | Low | NULs dropped again at the end (7.5) | D7 |
| Go sent a lowercase method (`get`, `dElete`) upstream with the value; Node refuses it at the parser | Medium | Uppercase letters only, 400 before any decision (7.1) | C29, `TestLowercaseMethodRefused` |
| `TRACE` went upstream from Go (it echoes the request, value and all); the reference took it, wrote a receipt saying it was sent, and failed in `fetch` | Medium | `bad-request` (7.4 step 2) | D3, C29, `TestNotForwardable` |
| A body on `GET` or `HEAD`: Go forwarded it, the reference dropped it silently | Medium | `bad-request` (7.4 step 2) | D3, C29 |
| `CONNECT`: Go forwarded it; Node's server dropped the connection | Low | `bad-request`, a refusal over HTTP too | D3, D4, C29 |
| `#` after the host: the reference answered 404, Go `path-not-plain` | Low | `path-not-plain` (7.1) | D4, C29 |
| A default port (`api.github.com:443`): the reference said `path-not-plain` (the parser drops the port), Go `host-not-bound` | Low | Another origin, `host-not-bound` (7.1) | D1, C29 |
| An empty query (`/x?`): Go forwarded it, the reference refused it, and `fetch` would have sent `/x` | Low | Not exact, `path-not-plain` (7.1) | D2, C29, `TestEmptyQueryNotExact` |
| A value found before any of the body went out: the reference reset the connection, Go withheld the body | Low | Withheld with `STI-Notice: body-withheld` (7.5) | D6 |
| Go took an HTTP/1.1 request without `Host` | Low | 400 (7.1) | `TestHostHeaderRequired` |
| Receipts: Go left `consumer` out of refusals before step 4; the reference cut `path` at 2048 characters | Low | `consumer` known from the start, the whole target (9) | the receipt compare in `diff.mjs` |

The fuzzer's own first findings were in the harness: the upstream crashed on a value that cannot be a header name
(and node:http's error message printed it; a test value only), and a request the upstream could not parse left no
record, which hid the lowercase-method forward. Both are fixed: names are checked first, and an unparsable request is
recorded. Once the stream tail counted what the decoded view reads, `selftest.sh` showed C27 passing without the
padded-entity rule at 60,000 zeros a character, so C27 now also sends 600,000, where only that rule stops it, and
reads what arrived before the cut off the socket. Not fixed: the reference's stream check decodes its whole window again per chunk, so 8 MiB of `%00`
(which the decoded view drops, so the window grows to 1 MiB) takes about 42 s in the reference and 0.8 s in Go.

### 16.6 Decisions after the review (2026-10-29)

Ivan decided the three open questions of the gap review on 2026-10-29, each as recommended. Both implementations
follow them, each with a test that failed first (`poc/test/gaps.mjs` D8 to D10, `impl-go/rules_test.go`), and C21,
C30 and C31 check them over HTTP.

| Question | Decision | Where |
| --- | --- | --- |
| Must a receipt reach the disk before the request leaves? | On a relay, yes (fsync or fdatasync); a local swap point need not wait | 9 |
| Does a key's quota survive a restart? | Yes: rebuilt from the `forward` receipts in the log, which must verify (chain, and head when kept) or the swap point does not start. Rate windows and link budgets are not rebuilt | 9 |
| Does `hours` have a time zone? | An optional `tz`, an IANA name; the hour the clock shows there, so DST needs no rule of its own. A child keeps its parent's `tz` | 5.3 |

Also fixed here: the reference took one-digit hours (`9-17`); `HH-HH` means two digits, as Go read it.

### 16.7 Second research round (2026-10-29)

A search for work published since the first survey (section 2, the rows checked 2026-10-29) and for incidents with
agent credentials (a review of nine, May 2025 to July 2026) pointed at four places neither implementation covered.
Each was shown against commit 7b00747 first: a test in `poc/test/egress.mjs` and `impl-go/egress_test.go`, and C32 to
C34, failed on both, and pass now.

| Finding | Severity | Fix | Test |
| --- | --- | --- | --- |
| A key that can make keys (GitLab project tokens, Slack OAuth, OpenAI admin, Stripe) handed the new key to the agent, which could then use it with no limit, approval or receipt, through the swap point or around it | High | G9: listed shapes become `[credential]`, a PEM private key withholds the body (7.5) | E1, E2, C32 |
| A session cookie or token header from the upstream (`Set-Cookie`, OpenStack's `X-Subject-Token`) reached the agent: the same, as a header | High | Credential headers dropped, `STI-Notice: credential-withheld` (7.5) | E3, C32 |
| An `Upgrade` request went out with the value as a plain GET (both dropped the header as hop-by-hop); an upstream answering 101 would have opened a stream no scrub reads | Medium | `bad-request` (7.4 step 2), closing the 1.x item of 16.4 | E4, C33 |
| A reflected value, a minted key or a withheld body left no record: the user's log said only that the request was sent | Medium | Notice lines (9) | E5, C34 |

Also written down here: the egress duties (7.7), which neither implementation needs (both reach only the harness
upstream) and the suite cannot test, and three limits in 4.4: unprefixed credentials, server-side proxies at a
bound host, and a guess confirmed by the scrub. The shapes cost the Go stream nothing measurable once a first-byte
table skips the bytes no shape starts with (8 MiB of NUL: 151 ms before, 189 ms after; without the table it was
1.2 s).

### 16.8 Third round: review, research and gaps (2026-10-29)

Ivan asked for a full review (gaps, tech debt, performance, research) with every must, should and nice item built.
Each new rule was shown against commit 68156a7 first (`poc/test/policy.mjs` P1 to P3, 8 of 9 failed; `sigv4.mjs`
and the Go tests did not build), and C35 to C37 failed on both implementations. Both pass all 50 cases now.

| Item | Tier | Where | Test |
| --- | --- | --- | --- |
| A key that can mint keys of another kind (Cloudflare's token endpoints) needs paths it may never reach | Must | `deny_paths`, 5.3, 5.4 | P1, P2, C35 |
| An upstream that hands back a credential with no prefix (Cloudflare's token `value`) | Must | `withhold_fields`, 7.5 | P3, C36 |
| AWS keys could not be used at all: SigV4 signs the request with the secret | Should | SigV4 site, 5.2 | S1 to S4 (botocore 1.35.0 vectors), C37 |
| 28 more credential shapes, 41 in all | Should | 7.5 | E1, E2, mutant `shapes` |
| A body of `%00` escapes took 47 s for 8 MiB in the reference's decoded view | Should | native NUL step, batched stream window | bench: 1.3 s |
| A mutant whose run crashed counted as caught | Should | `selftest.sh` | 49 of 49 caught, 4 at a time |
| No one command ran every check | Should | `check.sh`, a log per run | |
| Field cut: most quotes cannot open a named field | Nice | first-character table in both | bench |
| Duplicate upgrade and CONNECT handlers in the reference | Nice | one handler | C33, E4 |

The first full `check.sh` run found four more, all fixed: the shapes pushed the reference's combined scrub pattern
over the size at which V8 drops its fast scans (16 MiB of NUL took 6 s against C22's 4 s; now split into groups
under 12 KB with the same matches, E6); a failed suite run left IUT processes running (128 after one selftest;
now stopped when the harness exits); the fuzzer could set a clock within milliseconds of a whole second, so a
SigV4 date differed in 1 of 5,000 requests (ticks now stay 30 ms clear); `leakcheck.sh --mutant` failed when run
from another folder. And the `nul-window` mutant (NULs kept in the stream window) stopped being caught: once the
window is read again only when the waiting text reaches half its size, it costs twice the time, not a stall. It is
retired; `stream-batch` (that halving taken out) replaces it, caught by a 6 MiB `%00` body now in C22 (5.9 s
against 4 s). 49 of 49 caught. The benchmarks then showed the shapes had tripled the scrub's cost on plain text; grouping them
by first character took 1 MB of base64 from 18 ms to 11.5 ms with the same matches (E6 checks both against the
flat list).

Declined, with the reason: the field cut inside JSON carried as a string, and in UTF-16 bodies (two byte-identical
nested parsers for a rare case; 4.4 names it, and `deny_paths` covers such endpoints); chunk-signed S3 uploads
(re-signing each chunk means reading the stream; `encoded-body`, as OpenShell does); export to the
draft-izmaylov receipt format (it needs ML-DSA-87, which Node 22 lacks, and a passkey signature from the
principal on each slip). Prior art added to section 2: OpenShell's SigV4 provider and draft-fane-opena2a-aap-01.

### 16.9 Fourth round: what was left (2026-10-29)

Asked whether anything was left, the answer was a list, built here. Each new check was shown failing first.

| Item | Where | Test |
| --- | --- | --- |
| The MCP suite did not cover the round-3 rules | M6 (deny paths, withheld fields in a body and a stream), M7 (SigV4 signed again, a session token refused) | Both 7/7; each fails on a copy without the rule |
| JSON-RPC errors untested (Go's error path at 0% coverage) | M1 | Both pass |
| SigV4 was labelled 1.1 in code comments | 5.2 is 1.0 | |
| Go stopped by a signal without closing its receipts (and coverage could not be measured) | `main.go`, `TestStopIsClean` | Failed first, then exit 0 on SIGTERM and SIGINT |
| Go coverage: 87.5% by unit tests, 83.9% by the suites; the Sentry shape and secret redaction had no test | C32 all 41 shapes; `coverage_test.go` | C32 fails on a Go build and a reference copy (`shape-dropped`) without the Sentry shape; the redaction test fails with a printing `Format` |
| A Go policy test passed for the wrong reason (its config never loaded) | `policy_test.go`, with a positive control | The control fails when the config is broken |
| No fuzzing below the suite | Go fuzz targets for deny matching, the field cut (in pieces), handles and the SigV4 target, each answered by the reference through `conformance/oracle.mjs` | 4 minutes, no difference on inputs that can reach each check (a raw byte above 0x7E in a path differed, and the exact-target rule refuses it first) |
| SigV4 query parameters went out beside the swap point's `Authorization` | 5.2, both implementations | C37 failed on both first; mutant `sigv4-query` |

Declined: presigned SigV4 requests. They are refused, not signed again: AWS reads one signature per request, an
S3 presigned URL leaves the body unsigned, and the swap point's signature in a URL can come back in a redirect or an
error page and be replayed at AWS without the swap point until it expires. Header signing does everything an SDK
needs. 51 of 51 mutants caught.

### 16.10 Fifth round: minted sites (2026-10-29)

Keys that only make short-lived tokens (an OAuth refresh token or client secret, a service account key, a GitHub
App key, a Cloudflare token that may only make tokens) could not be used at all: 5.2 named minted sites and said
nothing more. They are specified now, in both implementations, with C38 to C40 and nine mutants (`mint-cache`,
`mint-rotate`, `mint-scrub`, `mint-receipt`, `mint-flight`, `mint-margin`, `mint-app-jwt`, `mint-token`,
`mint-pem`, and `mint-url` below). Each case failed on both implementations before the feature, and an implementation without it is now
scored without the five keys instead of failing to start (`FEATURES` in `cases.mjs`).

Two Go fuzz targets check the token URL rule and the reading of a token answer against the reference. In a few
minutes they found:

| Finding | Where | Fix |
| --- | --- | --- |
| The reference took a token URL ending in an empty fragment (`https://a/x#`): the parser keeps the `#` and reports no hash | Reference | Any `#` refuses |
| The reference took a dot segment the parser keeps (`https://a//.0/..`), which another reader may resolve | Reference | Any dot segment refuses, in any escape |
| Go could not read an answer holding a number too large for a float anywhere in it | Go | Numbers stay exact until read |
| Go took a punycode host the parser refuses (`xn--0`) | Go | Go refuses punycode labels |

Go stays stricter than the parser on hosts (no trailing dot, `_`, IPv6 literal or punycode), so it refuses a few
token URLs the reference takes; it never takes one the reference refuses. C40 now holds both reference gaps, and
mutant `mint-url` puts the first back. 61 of 61 mutants caught.

### 16.11 Sixth round: keys for command-line tools (2026-10-29)

A database password for `psql`, a token for `git` or `gh` and an AWS key pair for `aws` had no binding: there is no
HTTP request to put a handle in. Section 7.8 now gives them one, the run binding, at exposure E2, in both
implementations (`poc/runner.mjs`, `impl-go/runner.go`), with X1 to X10 in `conformance/cli.mjs` and sixteen mutants.
Each rule is held by a case: a copy of the reference without it fails (`selftest.sh`).

Found while writing it, each by running it:

| Finding | Where | Fix |
| --- | --- | --- |
| psql ran a shell from `-c'\! cmd'` and `--command='\! cmd'` (psql 16, a real server) | Program rules | Every argument is read whole, after `=` and after the letter of an attached option |
| `GIT_EDITOR` and `GIT_EXTERNAL_DIFF` beat the forced git config | Program rules | The environment is built, not filtered; only locale and terminal names pass |
| mysql `--execute=system id` was not seen as a client command | Program rules | Read as above |
| `programName` read `sqlite3` as `sqlite` | Both | Listed programs are named by the exact file name |
| A Node runner was stopped by `NODE_OPTIONS` set for the program | Reference | The spec says a runner SHOULD be a native binary; the reference is a model only |
| `ſ` and the Kelvin sign folded to `s` and `k` in one implementation only | Both | Case is folded in ASCII only |

A Go fuzz target (`FuzzListedRefusal`) checks the program rules against the reference: 90 seconds, no difference.
The mysql and sqlite3 rules are from their documentation only; neither program was run here.

The harness also left an implementation running when the suite was stopped by a signal or an error (Hushporter's
`hushporter gate` ignored SIGTERM). Each implementation now runs as its own process group, stopped with SIGTERM and
then SIGKILL on every way out, and `conformance/test/orphans.mjs` proves it for seven ways out. 77 of 77 mutants
caught.

### 16.12 The run binding against the real programs (2026-10-29)

16.11 left the mysql and sqlite3 rules checked against their documentation only. They were run here against
MariaDB 10.11 (client and server), psql 16, sqlite3 3.45, gh 2.89, the AWS CLI 1.46 and git 2.43, and the sqlite3
rules again on macOS (Apple's sqlite3 3.54 and Homebrew's) by the Hushporter session: each attack first straight at the program,
to see whether it really runs a command, then through both runners, end to end, with the values as the servers'
real passwords (the positive control: both servers took them) and a leak check over all the runners printed and
every receipt (0 hits).

| Finding | Where | Fix |
| --- | --- | --- |
| psql `\getenv v PGPASSWORD` in a `-f` file, then `select reverse(:'v')`, printed the password reversed through both runners; `\echo` with a backquote ran a shell | Program rules | `\getenv`, a backquote in a meta-command, and `\c` and `\connect` (another server) refused. X6 failed on both first |
| gh ran a browser named in `~/.config/gh/config.yml` with the token (found by the Hushporter session on macOS, run again here with gh 2.89) | Program rules | `GH_CONFIG_DIR`, `GH_BROWSER`, `GH_EDITOR` set; `auth`, `codespace`, `--hostname` and a jq filter reading the environment refused. X2 and X4 failed on both first |
| The AWS CLI (1.46) ran a profile's `credential_process` with `--profile`, or `--prof`, with the keys in its environment, and an alias `s3 = !cmd` in `~/.aws/cli/alias` ran under `aws s3 ls` | Program rules | `HOME=/var/empty` and no config or credentials file; `--profile`, `--endpoint-url`, `--ca-bundle`, `--no-verify-ssl` and their prefixes refused. X2 and X4 failed on both first |
| The suite on macOS: its fakes sat behind the `/var` symlink, so every run exited 78; X4 set `DYLD_INSERT_LIBRARIES`, which stops a Node runner in dyld | Suite | The scratch folder is its real path; X4 sets `DYLD_FALLBACK_LIBRARY_PATH` on macOS |
| mysql ran `system` written at the start of a line after a `--` or `#` comment line, or after a statement another delimiter ended: the rule only looked at the start and after `;` | Program rules | Any line's start; `delimiter` and `\d` refused. X7 failed on both implementations first; mutant `run-mysql-lines` |
| MariaDB's `mysql` is a link to the file `mariadb` (Debian, Ubuntu, Homebrew), so a binding to its real path got none of mysql's rules | Both | `mariadb` gets mysql's rules. X7 failed on both first; mutant `run-mariadb` |
| sqlite3 runs an `-init` file's dot commands even with `-safe` before it | Confirmed | The `-init` refusal is what holds; `-safe` alone does not |
| git `diff.external=` makes a plain `git diff` fail ("cannot run"); it fails closed | Program rules | `diff` is no longer a git command a key runs for |
| A clean filter in the repository's own config ran under `git status`, a smudge filter in `~/.gitconfig` under `clone`, a `reference-transaction` hook under `fetch` (each shown without a runner first, writing its environment to a file) | Program rules | git holds a key only for `push`, `fetch`, `ls-remote` and `clone`, with no global config and no attributes; through both runners none of the three ran and the key was in no file. X5 failed on both first; mutants `run-git-commands`, `run-git-global` |
| git took `clone -cfilter.x.smudge=CMD`, `-qc`, and `--confi=` (any unambiguous prefix of a long option); both runners refused only the full spellings, and the filter ran with the key | Program rules | Prefixes of the refused long options, and any short cluster holding `c` or `u` after `clone`, refused. X5 failed on both first; mutants `run-git-prefix`, `run-git-cluster` |
| A repository's URL-scoped `http.<url>.sslVerify=false` wins over the forced `http.sslVerify=true`; its `http.sslCAInfo` is beaten only by `GIT_SSL_CAINFO` | Confirmed | Named in 7.8 as not stopped; the git HTTP site is the fix |

Everything else held on the real programs: mysql `system`, `\!`, `source`, `\.`, `edit`, `--tee` and its
prefixes, an attached `-e`; psql `\!`, an attached `-c`, `\copy ... program`, `\o |`; sqlite3 `.shell`, `.sh`,
`.system`, `.once |`, `writefile()`, `load_extension()`, `edit()`, `ATTACH`, `VACUUM INTO`; git `-c` and a pager or
external diff from the caller's environment; gh browse with the agent's config; aws with an alias and a profile in
the agent's `~/.aws`. Still from documentation only: gh's jq `$ENV`. Mutants `run-psql-getenv`, `run-psql-backquote`,
`run-gh-config`, `run-gh-jq`, `run-aws-home` and `run-aws-prefix` hold the new rules.

Decided (Ivan, 2026-10-29): both. git in the run binding is narrowed now, as 7.8 says (Hushporter's runner had
found the same four commands and most of the same settings); next, a site for git's Basic login over HTTP, so that
git keys go through the swap point and git never holds them.

The suite itself, run in full: three of its mutants were no longer caught. Two were stale edits that matched
nothing after the git rule changed (`run-git-c`, `run-git-config`; the selftest reports such a mutant as not
applied, and it counts as missed). The third, `stream-tail`, shrinks the window a stream carries between releases;
C28 stopped catching it when the minted sites added two private keys to A, since a stream holds back in step with
the longest value it holds and a 1,700-character key makes it hold back the whole of a token. C28 now runs a second
time on a swap point whose longest value is about three times the reflected one, where the reference lets a widely
spread value out a character or two before the cut and the mutant lets out 25. That depended on how the bytes
arrived (one full check in two missed it under load), so C28 also spreads a value over runs of 300,000 NULs, where
the reference lets out at most three characters and the mutant all 35, on both swap points, in every run so far.

`body_handles` (5.3, 7.4 step 3), asked for by the Hushporter session: Claude Code sends its whole transcript back
each turn, so once its Bash tool ran `env`, the handle of its own API key was in every later request's body and each
was refused. Both implementations take the member; C41 holds it, and the mutant `body-handles` (handles in a body
passed for any key) is caught. 90 of 90 mutants caught; HTTP 54 of 54 on both.

### 16.13 Grants, from the GateCore port (2026-10-29)

Hushporter's Swift port of the grant and proof checks verified the reference's own chains and proofs byte for byte,
and refused more in four places, each where this text already said so. The reference was the one wrong:

| Finding | Fix |
| --- | --- |
| The reference compared a proof's `htu` to its own URL as one string, so a proof that wrote the scheme and host in capitals was refused, though 7.2 compares them without case | Scheme and host compared without case, the rest exactly. C10 failed on the reference first (Go already passed); mutant `htu-case` |
| A root grant with no `max_depth` was taken, and its chain could then go as deep as the five-link limit allows | A root needs an integer `max_depth` of 0 or more (5.4 now says so). C10d; mutant `root-depth` |
| A fractional `exp` was taken; 5.4 says `iat` and `exp` are integers | Refused. C10d; mutant `exp-integer` |
| `cnf.jwk` was checked for its members only, not as a point on P-256 | Imported when the chain is verified, so a key off the curve is refused there. A proof by such a key never verified, so no case can tell the two apart from outside |

93 of 93 mutants caught.

### 16.14 git over HTTP, through a Basic site (2026-10-29)

The second half of Ivan's "both" (16.12): a site for HTTP Basic login (5.2), so git gets a handle in place of the
key. Built in both implementations and run with real git 2.43 against `git http-backend` behind a server that
takes only `x-access-token:VALUE`: clone, a fetch of 40 new commits into a 400-commit history, a push to a new
branch, and `ls-remote`, through each swap point. All passed; the server saw 18 requests, 14 with the right login
and none with a wrong one; the value was in no file git wrote, no receipt and no swap point output, in plain or
base64 form, and the positive control (the value in the swap point's config) was found.

What running git showed:

| Finding | What the text does |
| --- | --- |
| git asks first with no login and sends Basic only after a 401 | The first request has no handle and is forwarded as such (step 4); the upstream's 401 carries no value |
| git compresses a fetch request body with gzip once it passes about 1 KB; four of the run's requests were | A Basic site takes one gzip coding and reads it as it decompresses at step 3 (handles) and step 7 (encoding, overrides); the body goes upstream as sent |
| A handle can travel Basic-encoded in any header, where step 3 did not look | A `Basic` header value is also searched as what it decodes to, for every key |
| Node's zlib reads a second gzip member, and drops everything after a member that starts with a zero byte; Go's reader reads every member | Only one member with flags 0 and nothing after it is read; anything else is `encoded-body` on a Basic site and searched as it stands elsewhere. Fuzz `FuzzGunzip` |
| `Proxy-Authorization`: the reference dropped it before step 3, so a handle there was never found, while Go found it and forwarded the header when it held none | Searched like any header and never sent on (steps 3, 4, 11). Found by the differential fuzzer once it sent Basic logins |

The suite: C42 (above, 11.2); the differential fuzzer sends Basic logins in the site, in other headers and in
`Proxy-Authorization`, and seven kinds of gzip body (24,000 requests over eight seeds: no difference); Go fuzz
targets `FuzzBasicCredential` and `FuzzGunzip` against the reference. Mutants `basic-decode`, `basic-shape`,
`gzip-handles`, `gzip-override`, `gzip-trailing`, `proxy-auth` and `proxy-forward`; the mutant `encoded-body` had
gone stale with the new step 7 and was fixed. 100 of 100 mutants caught; HTTP 55 of 55 on both.

`FuzzTokenOf`, run longer in this round, found two older differences in reading a token answer (5.2): Go took JSON
with a stray `}` after it (its decoder's `More` is false before a closing bracket), and the two replaced invalid
UTF-8 in a refresh token differently, so the next mint would have sent different bytes. Go now needs the end of
the input after the value, and an answer that is not valid UTF-8 is no answer in both.

GateCore's port found that its header lane took a SigV4 key's handle as `Authorization: Bearer HANDLE` and sent the
secret access key as a bearer token. C37 already refused that one shape, but no case tried every key whose site
the swap point computes in every other shape. C43 does, for SigV4, Basic and minted keys. Both implementations
refuse each shape, and the mutant `sigv4-shape` is caught. 101 of 101 mutants caught; HTTP 56 of 56 on both.

### 16.15 Daily reviews (from 2026-11-10)

A scheduled review runs `check.sh` each day and probes both implementations; a day that finds nothing adds no line.

- 2026-11-11: check green on main `8d3fccb`. Hushporter 0.4.61 passes the whole suite (section 12), so the last row
  of section 0 is met.
- 2026-11-12: header values were read two ways. HTTP allows bytes past ASCII in a value, and both stacks pass them
  on. The reference trimmed with `String.trim` (which takes a no-break space, `0xA0`) and folded with
  `toLowerCase` (Latin-1 capitals too); Go trimmed with `strings.TrimSpace` and folded with `strings.ToLower`, which
  do neither to a lone byte, and hashed such a byte in `rqh` as U+FFFD. So `Content-Encoding: identity` and a
  no-break space was forwarded by one and refused by the other, `gzip` and one was read on a Basic site by one only,
  and a proof over a Content-Type with a Latin-1 capital was refused by Go. Step 7 read charsets two ways too: the
  reference took only the first `charset` and skipped an empty one, Go every one. And a SigV4 site signed such a
  header differently, so S3 would have seen two signatures (the fuzzer found this once it drew the values). Fixed
  the same way in both (section 5, 5.2, 7.4 step 7), with a signed header past ASCII refused. C44 failed on both
  first; mutants `field-text`, `every-charset`, `every-coding` and `sigv4-ascii`; the fuzzer now draws these values.
  105 of 105 mutants caught; HTTP 57 of 57 on both.
- 2026-11-13: the reference failed every request that carried `Expect: 100-continue` (curl sends it before a large
  body): Node answered `100 Continue`, the header went on to `fetch`, which refuses to send it, and the agent got
  502 `upstream` after a receipt saying the request was sent. Go dropped it as hop-by-hop. And the headers a
  `Connection` header names went on from the reference and were dropped by Go, after both had searched and checked
  them, so a request was judged on headers that did not go on. Both now drop the hop-by-hop
  headers, `Expect` and every name in `Connection` before the decision (7.4), so the request decided is the one
  sent; the upgrade check reads them first. Go read the `Connection` names with `strings.TrimSpace` and
  `strings.EqualFold`, now as section 5 says. C45 failed on both first; mutants `expect-hop` and
  `connection-named`; the fuzzer now sends `Connection` naming a handle's header, the site's or another. 107 of
  107 mutants caught; HTTP 58 of 58 on both.
- 2026-11-13, found by the day's first check (`FuzzListedRefusal`): the reference read gh's attached `-q` form
  with `/^-q./`, whose `.` stops at a line break, so `gh api /user -q` with a line break then `env.GH_TOKEN` (jq
  reads the break as space and prints the token) was not refused; Go was. The reference now takes, as Go does, any argument longer than
  `-q` that starts with it. X2 sends the line break and carriage return forms; mutant `run-gh-jq-line`. 108 of 108.
- 2026-11-13, found by a later check (`TestStreamHoldsDecodedTail`, 61 of 2000 runs): a value double-escaped
  (`&amp;#112;` per character) and streamed a byte at a time let 8 of its characters out before the cut, in both
  implementations, for about one value in 40. The held-back tail stripped only the digits of an escape it started
  inside, so `mp;#112;` counted as 8 characters of text and the tail held fewer of the value than 7.5 asks. Both
  now strip the end of an entity name first. The value that showed it is pinned in D5 and the Go test; 3000 random
  values let none out in either.
  The mutant `stream-batch` went uncaught in one of today's five full runs and was caught in the other four and
  alone: C22 catches it by time, so a loaded machine can miss it. Watch it.
- 2026-11-14: a reflecting upstream's body reached the consumer compressed, value inside. The reference scrubbed
  what `fetch` hands it, and Node 22's `fetch` does not decode `zstd`: the body went out as zstd, no form matched,
  and the consumer could decompress the value (shown by decompressing what the suite got). Go withheld codings it
  does not know but read only the first `Content-Encoding` header, so `identity` then `zstd` went out the same way.
  7.5 now lists the codings a swap point decodes and withholds every other, reading all the headers as one list;
  both implementations do, the MCP binding too. C46 failed on both first (zstd on the reference, two headers on
  Go), M5 the same; mutants `coded-body` and `coding-list`; the fuzzer now asks for coded bodies. 110 of 110
  mutants caught; HTTP 59 of 59 on both.
- 2026-11-15: a value whose punctuation came as HTML named references and the rest as entities (what `he.encode`
  writes with `encodeEverything` and `useNamedReferences`: `pv&lowbar;...`, `ya29&period;...`) went out: a browser
  reads the whole value there, and the decoded view read all of it but the punctuation. The decoded view knew ten
  names (the Go one thirteen), not `lowbar`, `period` or `commat`. 7.5 now undoes every named reference of at most 8
  letters that stands for an ASCII character, the same table in both, so the 8-letter tail rule still holds. C9's new form
  `named-entities` failed on both first, as did D11 and the Go test; the judge has its own table of WHATWG's ASCII
  names; mutant `named-ascii`. 111 of 111 mutants caught; HTTP 59 of 59 on both.
- 2026-11-16: a deny path did not cover its last segment with a format suffix. Rails routes `/v1/tokens.json` to
  the same action as `/v1/tokens` (its `(.:format)`), and Spring MVC before 5.3 matched `/v1/tokens.*` by default,
  so a key denied `/v1/tokens` could still reach it as `/v1/tokens.json` on such an upstream. Both implementations
  now also compare the path with its last segment cut at its first `.`, when something is left before it
  (`/v1/.json` stays as it is). C35 failed on both first with five suffixed paths, and passes with four near misses
  still forwarded; D12, the Go test and a FuzzDenied seed; mutant `deny-suffix`. 112 of 112 mutants caught; HTTP 59 of 59 on both.
- 2026-11-17: a deny path did not cover a segment with white space around it, or a segment of white space only.
  Spring MVC trimmed each path segment and dropped empty ones until the CVE-2016-5007 fix (that mismatch was the CVE), so
  `/v1/tokens%20`, `/v1/tokens%09` and `/v1/%20/tokens` all reached `/v1/tokens` there, while both implementations
  forwarded them on a key denied `/v1/tokens` (`%20` passes the exact-target rule). Both now trim what Java's
  `Character.isWhitespace` calls white space after decoding and drop a segment left empty; no-break space is not
  white space there and stays. C35 failed on both first with seven such paths and passes with two near misses still
  forwarded; D13, the Go test, two FuzzDenied seeds (a minute of fuzzing found no difference); mutant `deny-trim`
  (and `deny-bytes` follows the rewritten line). 113 of 113 mutants caught; HTTP 59 of 59 on both.
- 2026-11-18: a header that rewrites the path upstream went through with a handle. Symfony and Zend Framework routed
  on `X-Original-URL` and `X-Rewrite-URL` until CVE-2018-14773, so a request checked (and approved) as
  `GET /repos/kegolk/x` with `X-Original-URL: /orgs/x` acted on `/orgs/x` there, past `paths`, `deny_paths` and the
  approval digest. Step 6 now refuses, on every request that carries a handle, a header named `url`, `uri` or `path`
  or ending in one after `-` or `_` (`path-not-plain`), the way step 7 treats any header holding `method`. C6 failed
  on both first with seven such names and passes with three near misses forwarded; the whole suite passes with the
  rule in place, so no case's client sends one. D14, the Go test; mutant `path-rewrite`. 114 of 114 mutants caught;
  HTTP 59 of 59 on both.
- 2026-11-19: the reference's MCP binding skipped the hop rules that open section 7.4, which `http_request` goes
  through like any request: they lived in the HTTP server, not the decision. An upgrade (`Upgrade: websocket`)
  given as a tool header was decided and its receipt written as sent, then `fetch` refused it and the tool said
  `upstream`; `Connection: x-extra` with `X-Extra`, `Keep-Alive` or `Expect` did the same, and a header named in
  `Connection` was checked although it is not forwarded. Go already applied the rules in its decision. Both bindings
  of the reference now share one `forThisHop`. New MCP case M8 failed on the reference first and passes on Go
  unchanged; the selftest now runs MCP mutants too, the first `mcp-hop`. Benchmarks against section 15 showed no
  regression (a decision on a key with deny paths 16 to 17 us in three runs). 115 of 115 mutants caught; HTTP 59 of
  59 and MCP 8 of 8 on both.
- 2026-11-20: the run binding's `aws` rule refused `configure` only as the first argument, but the CLI takes its
  global options first: `aws --region us-east-1 configure list` ran `configure` (AWS CLI 1.46, run here), and in
  version 2 `configure export-credentials` prints the keys it was started with (from its documentation; version 2
  was not run). A listed program needs a command list, so this was reachable only where a list starts with an
  option (`--region us-east-1`, to pin a region). Both now refuse any argument that is exactly `configure`; the
  CLI did not take `Configure`, `conf` or `configur`. X2 failed on both first; mutant `run-aws-configure`.
  Today's first full check caught 114 of 115: `stream-batch` went uncaught again (as on 2026-11-13). Timed alone it
  took the `%00` body in 4.0 to 4.8 s against C22's 4 s, so a fast moment let it through. C22 now also times 6 MiB
  of `%20` (the same escapes, text the decoded view keeps) and allows the `%00` body twice that and a second: the
  reference took 0.9 to 1.1 s for each, Go 0.15 to 0.2 s and 0.75 to 0.9 s, the mutant 1.0 s and 4.5 to 4.8 s, and four busy
  cores changed neither ratio. A plain body of `a` was no yardstick: 15 s through the reference. 116 of 116 mutants caught; HTTP 59 of 59 and run binding 10 of 10 on both.
- 2026-11-21: the same gap in the `gh` rule, which read only the first argument: gh finds its command past options,
  skipping an unknown option and the word after it, so `gh -h github.com auth token` printed the token (gh 2.89,
  run here with a planted value; `-h` is `auth token`'s own short `--hostname`). As with `aws`, this was reachable
  only where a command list starts with an option. gh has no option an agent needs before its command, so both
  implementations now refuse a first argument that starts with `-`. X2 failed on both first; mutant
  `run-gh-option`; Go fuzz seed added. git already refused any option before its command but `-C`. 117 of 117 mutants caught; HTTP 59 of 59 and run binding 10 of 10 on both.
- 2026-11-22: gh runs git itself with the token in its environment, and the gh rule gave that git none of the git
  binding's settings. Shown by running gh 2.89 in a repository whose `.git/config` names `core.hooksPath` and
  `core.fsmonitor`: `gh pr status` ran `git config`, `git remote` and `git symbolic-ref` with the token set, and
  each read the repository's `core.hooksPath` and `core.fsmonitor`; with git's settings added, each read `/dev/null`
  and `false`. From gh's documentation, not run to the end here (that needs a real token): `pr create` pushes, so a
  pre-push hook would run with the token, and `repo clone` and `repo fork` hand what follows `--` to `git clone`,
  where `-c` beats any setting from the environment (git's documentation) and `--upload-pack` names a program. Both
  implementations now give gh every git setting and refuse `--` in a `gh repo` run. X4 and X2 failed on both first;
  mutants `run-gh-git` and `run-gh-dashdash`; Go fuzz seed added. 119 of 119 mutants caught; HTTP 59 of 59 and run
  binding 10 of 10 on both.
- 2026-11-23: yesterday's rule refused `--` only in a `gh repo` run, but `gh gist clone` takes git flags after `--`
  as well (`gh gist clone <gist> [<directory>] [-- <gitflags>...]` in gh 2.89's reference), and hands them on before
  it asks the API anything: with an unknown gist and a bad token, `GIT_TRACE` showed `git clone -c
  core.hooksPath=... URL`. Plain `git clone -c credential.helper=PROGRAM`, with the token in its environment, ran
  PROGRAM with it set. Both implementations now refuse `--` anywhere in a gh run, which also covers a command that
  does the same in a later gh; the cost is `gh search issues -- -label:bug` is refused too. X2 failed on both first;
  mutant `run-gh-dashdash` now puts back the `repo`-only rule; Go fuzz seed added. 119 of 119 mutants caught; HTTP
  59 of 59 and run binding 10 of 10 on both.
- 2026-11-24: Hushporter's gate now stops serving while its vault is locked and serves again after unlock, with no
  code to say so (asked from the Mac). 7.4 now lets a swap point with a store behind the device's lock refuse every
  decision with 423 `locked` before step 1, charging nothing and sending nothing, and 7.6 lists the code. The
  reference and Go have no such lock: both know the code and never send it, so no case reaches it. HTTP 59 of 59,
  MCP 8 of 8, run binding 10 of 10 and 119 of 119 mutants on both.
- 2026-11-24, later: Hushporter's 0.5.0-rc.2 candidate ran the suite of 2026-11-23 on the Mac. Before its port: HTTP
  53 of 59, MCP 6 of 8 and run binding 9 of 10, with leak hits in the HTTP agent views. After: 59 of 59, 8 of 8, 10
  of 10, no leak hits. Section 0 and 12 say so; it is not installed yet.
- 2026-11-25: full check green, 119 of 119. New sources: draft-sweeney-wimse-credential-delegation-02 (30 Oct 2026)
  keeps the agent on an `/exercise` API and says its guarantee does not cover upstream responses that reflect a
  credential; the sources table now names -02. Aikido's list of 2026 AI incidents (19 Nov) holds over-scoped and
  shared credentials and prompt injection into bots with publish rights, none through a swap point's response or
  egress path. Probed psql, mysql and sqlite3 options and meta-commands again; nothing new. No code changed.
- 2026-12-01 (covers 26 Nov to 1 Dec, missed to a usage limit): full check green before the change. Found: a private
  key inside base64 reached the agent on both implementations. A Google access token the swap point mints can call
  `serviceAccounts.keys.create`, whose `privateKeyData` is the base64 of a key file; a Kubernetes Secret's `tls.key`
  is the same. The PEM check read only plain text and the decoded view. Now `PRIVATE KEY-----` is also looked for as
  base64 (7.5) in both; C32 gains five bodies (Google, Kubernetes, URL-safe, two streamed), each failing first on
  both; mutant `private-key-b64`. New sources in the table: draft-ietf-wimse-aims-01, draft-pandey-agent-identity-00
  (approval bound to an argument hash, as Stand-in's card digest), draft-kavian-aep-api-key-session-credential-05
  (the agent holds the key). HTTP 59 of 59, MCP 8 of 8, run binding 10 of 10 and 120 of 120 mutants on both.
- 2026-12-02: full check green before the change. Hugging Face's account of the agent that broke in (Delinea's
  reading, August 2026) has it read a Kubernetes Secret holding a Tailscale auth key, and Tailscale's API returns a
  new auth key as `key` when a token creates one. No shape in 7.5 matched `tskey-`, so both implementations passed
  it to the agent. `tskey-` is now a shape (42); C32 failed first on the old reference and the old Go build. The
  same intrusion minted Kubernetes service account tokens through TokenRequest: an unprefixed JWT that
  `withhold_fields: ["token"]` covers on a Kubernetes key. HTTP 59 of 59, MCP 8 of 8, run binding 10 of 10 and
  120 of 120 mutants on both.
- 2026-12-08 (covers 3 to 8 December, missed to a usage limit): full check green before the change. Found: a
  credential with an escape inside it reached the agent on both implementations. The shapes (7.5) were matched in
  the text only, so a Sentry token written by PHP (`\/`) or .NET (`\u002B`), or a token whose prefix a reflecting
  upstream escaped (`gh\u0070_`), went out whole and came back whole from the agent's JSON parser. Now a shape in the
  decoded view of text that holds an escape withholds the body or cuts the stream; C32 gains two bodies, failing
  first on both; unit tests E2c and `TestEscapedShape`; mutant `escaped-shape`. Scrubbing 1 MB of escaped JSON took
  35.6 ms before and 37.4 after on the reference. Sources: Together AI's 21 November incident (a coding agent
  committed a Hugging Face credential; the attacker then searched the stolen prompt logs for more keys) and
  Irregular's test where Gemini used keys found in public repositories are agents holding keys, which Stand-in
  exists to prevent; nothing there passed through a swap point. HTTP 59 of 59, MCP 8 of 8, run binding 10 of 10
  and 121 of 121 mutants on both.
- 2026-12-08, later (a best-in-class review Ivan asked for): read against the newest work. (1) RFC 7523 requires an
  assertion's `sub`; Stand-in's `oauth_jwt_bearer` sent none, and no `jti`, so a server that checks either refused
  it. It now sends `sub` (the client, or the new `subject`), a fresh `jti`, and lives 5 minutes, not an hour; the new
  `audience` names the server's issuer identifier for servers that want it: RFC 10070 (November 2026) makes the
  issuer the only audience for client authentication, and Anthropic's Workload Authorization Grant
  (draft-carleton-workload-authz-grant-01, with OpenAI, Okta, Defakto and Ping; in beta in Claude Managed Agents,
  announced 8 December) must accept the issuer and may refuse the token URL. C38 and C40 failed first on both;
  mutants `mint-sub`, `mint-jti`, `mint-audience`, `mint-assert-life`, `mint-aud-kind`. (2) G10: nothing said who may
  change a key's policy. Docker Sandboxes 0.43 to 0.54 (CVE-2026-136998, Endor Labs, 30 November) recorded a kit's
  approved destinations and never read them again, so a changed kit sent the stored key to its own host. Section 5
  now says the policy comes from the custodian alone, widening needs the verified user, and every decision uses
  the policy in force. No case reaches it over HTTP (the harness has no way to change a policy); Hushporter meets it
  by its code (a widening `rule` asks for Touch ID, the policy is in the keychain, a team policy is signed). Also
  read, nothing to change: Infisical Agent Proxy (GA 30 July; placeholder and host pattern, no scrub or refusal
  described), keys-on-the-wire and wardn (open source proxies; wardn scrubs the value, neither refuses a
  placeholder outside its header), the IETF 127 AUDIT BoF (records signed and logged to SCITT, no rule that the
  record comes before the action, which Stand-in's receipts have). Sweep: the Go swap point did not build for
  Windows (`syscall.Access`; now a per-platform file, and `check.sh` builds and vets for Windows); the selftest
  stops a mutant's run at its first failing case (1,906 s, was 3,090 s); the Go scrub was twelve times slower than
  it should be (section 15), now fixed, with `TestShapeScanCost` failing first and `TestShapeIndexSameAsLinear`
  proving the index finds what the old scan found. HTTP 59 of 59, MCP 8 of 8, run binding 10
  of 10 and 126 of 126 mutants on both.
- 2026-12-09: the first step of the Linux plan. The Go swap point is now the package `impl-go/swappoint`, with
  `impl-go/main.go` only starting it, so a product can build on it (no behaviour change; the full check passed on
  the split alone). Real egress (7.7) in both implementations: with no `upstream`, the Go swap point dials the named
  host over TLS against root-owned system roots, and both refuse to start while their runtime's trust, proxy or TLS
  variables are set (list in 7.7). The Go tests (`realegress_test.go`: the named host gets the request and the value;
  a certificate for another host, an untrusted CA and a host answering in the clear get nothing; a proxy in the
  environment gets nothing; each variable stops the start) failed first on `3594d5f`, which refused any config
  without `upstream`; removing the certificate check, pinning the name or dropping TLS each makes them fail. The
  reference's `test/realegress.mjs` failed first too: with no `upstream` its HTTP binding crashed, and its MCP
  binding and token requests went out with fetch taking `NODE_EXTRA_CA_CERTS` and `NODE_TLS_REJECT_UNAUTHORIZED`
  from the environment. The suite cannot reach a start-up refusal over HTTP, so there is no new case or mutant.
  The check on the package split found a gap with the Go fuzz target `FuzzTokenOf`: a GitHub token answer with
  `expires_at` `0000-10-01T0:00:00Z` (a one-digit hour) was a token to Go's `time.Parse` and none to `Date.parse`,
  which in turn read a date alone (`2099-01-01`) and other layouts Go refuses. Both now take RFC 3339 and nothing
  else (5.2). C40 gained both answers and failed first on both implementations, one each; the reference's D15 and the
  saved fuzz input failed first too; mutant `mint-rfc3339` (127) takes the check out of the reference.
  For products built on the Go package (the Linux gate first), `impl-go/swappoint/policy.go` reads a policy: the
  harness config's shape with nothing secret in it, values and the receipt key from the product's vault, every
  receipt synced (section 9 allows a local swap point not to; a product does anyway), harness members refused. It is
  product API, like Hushporter's own configuration, outside the suites.
- 2026-12-09, daily review: full check green on main `72b4f4e` before the change. Advisories: Go 1.27.4 and 1.26.11
  (10 November, net/http among others) are the newest; nothing since. The products build with 1.27.4; the cloud
  check still runs Go 1.24, past support (ROADMAP item 6). Node announced releases for 22.x, 24.x and 26.x on or
  after 9 December, highest severity HIGH, details not out when this was read; the next review reads them. Two
  agent tools leaked credentials this month: mcp-proxy before 0.13.3 (CVE-2026-144950) wrote upstream headers, URL
  userinfo and query strings to its INFO log, and pydantic-ai 2.57 to 2.59 (CVE-2026-142788) sent a credential in
  the last path segment of an MCP server URL to the chat frontend. Neither is a new class here: a value only ever
  sits in a forwarded request (never in a URL the consumer sees, a log, a receipt or an error), and the leak check
  plants values in query sites and Basic userinfo and reads every log, receipt and answer. Changed: ROADMAP item 5,
  the Go scrub with many keys. Each place in a body was compared with every form that starts with its byte (about
  40 forms a key), and the decoded view was searched once per value, so 50 keys cost about three times one. Now a
  bit set over a hash of the first four bytes (every form is 8 bytes or more) passes over most places without a
  comparison, and the values are found in one pass the same way (`valueIndex`; four values or fewer are still
  looked for one by one, which is faster). `TestScrubKeyCost` (50 keys no more than 1.6 times one key) failed first
  at 2.7; `TestFormFilterSameAsLinear` and `TestValueIndexSameAsContains` check the result against the old search.
  No behaviour change, so no case or mutant; the differential fuzz and the Go fuzz targets against the reference
  cover the scrub. Section 15 has the numbers.
- 2026-12-11, 1.0.0 freeze: integrated the macOS, Windows and Go race-fixture portability updates, the per-request MCP stdio discovery fix, the implementer guide (`IMPLEMENTING.md`), the Apache-2.0 license notice (`NOTICE`) and the pre-publish scanner (`tools/prepublic-scan.mjs`). Made `conformance/selftest.sh` portable to macOS default Bash 3.2 by falling back when `wait -n` is unavailable. Full `./check.sh` passed on macOS arm64 (Node 22.23.4, Go 1.27.5), and the specification froze at version 1.0.0.
- 2026-12-11, daily review: full check green on main `081f749`. Go 1.27.5 and 1.26.12 (8 December) fix six CVEs:
  net/http pooling an HTTP/2 connection to an HTTPS proxy under the target's authority (CVE-2026-97053), IDNA
  processing without a label length limit (CVE-2026-97044), memory held by unused `encoding/json` decode errors
  (CVE-2026-97050), and allocations in `mime/multipart`, media type parsing and `httputil` trailers. The Go swap
  point uses no proxy, no IDNA (it refuses non-ASCII and punycode hosts), no `mime` and no `httputil`, and reads
  requests and media types itself; it does decode JSON from MCP clients and token endpoints, so a product build
  wants 1.27.5: Hushporter's Linux gate moved to `toolchain go1.27.5` (Hushporter PR 139). The cloud check still runs
  Go 1.24 (ROADMAP item 6). Agent incidents of 1 to 10 December (a scored list on dev.to) add no class: prompt
  injection through issue text, web pages, provider responses and tool output (Gemini CLI, aliyun-cli, Kong);
  MCP servers with their token check missing or off (Docker MCP Gateway CVE-2026-76092, CircleCI MCP
  CVE-2026-95858); argument injection that turns approvals off (gemini-mcp-tool CVE-2026-142216). Each reaches a
  value only when the agent can read it; here it holds handles, a handle works only at its swap point for its
  key's sites, and approvals belong to the swap point and its approver, not to arguments the agent passes.
- 2026-12-22 and 2026-12-23, night: a search for ways past the response scrub (7.5), before 1.0.3 went out. Ten faults, all of them in
  every 1.0.x, nine in both programs with a case that failed first on both, and the time one in Go. Two more were in the first
  fixes and never released.
  - The cut told what it saw. This text said that where 1 MiB of the held tail decodes to fewer characters than a value has,
    the stream is cut once eight characters in a row of a value are in it, so that no more goes out. An agent that can store
    text at the upstream could so ask whether a guess at eight characters is right, and then for one more at a time: 32
    characters of a planted key in 226 stored files, end to end against the reference in 110 seconds and against the Go swap
    point in 27. It is cut whatever it says now. A file with long runs of NUL would then be cut as well, so a run is held as
    a count and passes at any length. C62, `cut-tells`.
  - A credential shape took the start of a value. The scrub went from the left once, forms and shapes together, so a shape
    that began in the caller's text and ran on into the value was marked with it, and the rest of the value was no form any
    more: 34 of 35 characters came back. Forms are marked first now. In a stream both have to be known whole before anything
    goes out. C63, five `shape-*` mutants.
  - So did the start of an escape (`%4`, `\u00`, `&#x`) in the decoded view, before a value in an encoding that no form lists:
    30 of 32. C64, `escape-takes`.
  - The first fix for that looked for a value without its first eight characters too. That gave a guess at the rest of a value an
    answer of its own, so one secret could be guessed as two halves. It was found by the Hushporter side before it was
    released. A value now counts only when the whole of it is there, read from its own first character on, whatever stands before
    it, and 7.5 says that no part may get an answer. C65 and D24 hold both programs to it, `escape-part`.
  - A value that holds a `%`, an `&` or a `\` itself was never found in the decoded view, since undoing the escapes around it
    undoes it too. C64, `escape-odd`.
  - What is left of an escape that the held tail starts in was counted as characters of the text, so a value escaped twice, in
    small pieces, came out in part (29 of 40 characters) and a short one whole. So did the hex or base64 of a value in escapes,
    up to 60 of 120 hex digits. The tail is 44 characters longer now, the most
    an escape has. The first try took digits out before counting, and cut every file of hex digits longer than 1 MiB. C62 and C64,
    `escape-left`, `hex-uncounted`, `hex-short`.
  - The tail followed the values only, not the credentials an upstream hands out (G9). One of 74 characters in escapes, in small
    pieces, came out in part before the cut when the longest key was shorter: up to 31 characters with a key of 35, and with one of
    8 to 20 the whole of it when each escape was an entity with 29 zeros. The tail's decoded view holds the longest shape now. A
    mutant that was no longer caught led to it: with the 44 characters more, the least of 258 bytes that `shape-max` took away
    did nothing for the row in C32 any more. C32 now has the longest shape and a key of 8 characters, and `shape-max` takes the
    shape out of what the tail holds.
  - Two values that overlap: the form of the first was marked, and the rest of the second stood there. Such text is withheld.
    C63, `overlap`.
  - One value inside another (`id:secret`, where `id` is a key too): with one character of the outer one escaped, or in UTF-16
    without its last NUL, only the inner one could be marked, and its mark hid the outer one from the check: everything after it
    went out. What the inner mark leaves of such a value is looked for too now. C66, `inner-value`, `inner-encoded`.
  - A letter past ASCII. A server that reads header bytes as Latin-1, as Node and Python do, says `Ã©` for `é`. Neither program
    knew the value in that spelling, so the letter came back changed and everything around it as it was: with a password or a
    key of that kind, all but one character. In Go that was so for every site in a header, in the reference for Basic only,
    because it sent such a value as Latin-1 itself, one byte for `é`, and failed with 502 after the receipt for a letter that
    Latin-1 does not have. The value goes out as UTF-8 now, as the Go swap point sent it. While that was being fixed the
    Hushporter side found the other way round, a server that answers in Latin-1 or Windows-1252: the same in both. Four more
    spellings of such a value are looked for now (7.5). It also found that PHP's `htmlentities` hid one, `&eacute;`: the
    decoded view knew the names of ASCII characters only. The reference also did not know JSON in ASCII with a surrogate
    pair (`\ud83d\ude00`) nor UTF-16 with such a letter, and it scrubbed headers and MCP results as text, where a byte that is no
    UTF-8 is lost before it is compared. C67, M5, D29, `spelled-*`, `json-ascii`, `surrogate-pair`, `value-latin1`,
    `header-as-text`, `mcp-as-text`, `letter-*`. What stays open is in 4.4.
  - Time. The same text, 1 MiB full of one guess, was scrubbed with a key that starts with the guess and with one that differs in
    the last character of it, for guesses of 1 to 39 characters in four encodings. In the Go swap point a right first character
    took 4.8 ms longer (6.8 without), and nothing after the first one showed: its search passed over places by the first byte.
    It now goes by a hash of eight bytes, with another multiplier in every process; seven right characters show nothing, eight at
    once 1.4 ms, and the ones after them nothing. In the reference a right first character takes 0.5 ms longer (17), and
    nothing later shows. No difference was found end to end, over the gate or the run binding. A value without its first eight characters,
    its first or its last, or with the first eight wrong, alone and after `%4`, plain and as `%xx`, takes as long as a wrong guess:
    medians from 0.6 ms shorter to 0.8 longer in Go (of 13 to 50) and from 1.3 to 1.4 in the reference (of 15 to 120), and every range holds zero.
  - The judge had the same blind spot as the programs: the suite undid all escapes and looked at the end, and a value that is
    whole after one step is gone after the next. It looks after each step now.
  - The reference did not know a slash escaped by the inner of two JSON writers only, and the Go swap point one escaped by
    neither when the value also holds a quote or a backslash. Either withheld what the other marked. Both list both now.
  How it was looked for: 4,000 random texts a run, each a value or a near miss in up to two of the encodings after a random start
  of an escape (P5), read by a third decoder that shares no code with either program; and a fuzzer that gives the same bytes in
  the same pieces to both (`FuzzScrub`), which found the value inside another, and that the reference cut a value it should have marked when only the last `;`
  of its form was missing (`escape-open`). It found that
  the reference read six digits of a number like `&#x505d93009c`, dropped them and took the rest for text, where the Go swap point
  leaves such a number as it stands: a value of hex digits after `AIza3&#x` was cut in one and marked in the other. Both leave it now
  (D26, `entity-digits`). And it found that of two values that share a character the second can go out where no
  form lists it. That is in 4.4 now and not fixed, as are octal escapes and quoted-printable, which neither program reads. 31 new
  mutants.

  The first full check of all this missed `padded-stream`, a mutant from October. C27 stopped waiting after five seconds and
  took no answer for a good one, and the reference had become that slow: the search from inside an escape read on anew from each
  of 60,000 zeros. 200 KB of them took 12 seconds with a value of 1,000 characters, and one millisecond in 1.0.2. The search
  now goes over an escape once (D30, `TestLongEscape`), and C27 fails when the answer has not ended after five seconds. The Go
  search did the same work, but its check for such an entity comes first, so no answer waited for it.
- 2026-12-23, day: line ends (7.5), found by the daily review after the night's work was done, before 1.0.3 went out. The eleventh
  fault of the scrub, in every 1.0.x, in both programs. The Hushporter side found how far it went.
  - The reference read `\n` as the letter `n` after a backslash was undone. A value's base64 in lines of 60 or 76, as mail and GitHub
    have it, or its hex, in JSON inside JSON then had an `n` in every line, and no line of it was known. In plain JSON two rounds
    were enough. The Go swap point read the line end, but only two deep: in JSON three deep, or percent-encoded after two,
    neither of them saw it. Of 267 such texts 92 came out in Go, and more in the reference.
  - A value of several lines, such as a certificate's key or a service account file, came out in the same places and more: also
    in plain JSON inside JSON, and with CR LF for LF as it is, which a program under `run` may write.
  - A new private key that is in no vault (G9) came out of a file read through GitHub's contents API, where a line of the base64 ended inside
    what the key is known by: 48 of 400 made-up files in the reference, whole, and 130 in part in pieces of 64 bytes. The Go swap
    point stopped all of them.
  - A key or password with a quote or a backslash in it came out of JSON three deep, whole, and one of many quotes in JSON six deep
    in part before a cut. The suite's own new case found these on the day, in the first version of the fix.
  - The fix is the flat view, and one rule for it: what JSON adds is left out of the text and of the value alike, so depth
    makes no difference. C68, M5, X1, D31, D32, `TestFlatView`, and 24 new mutants (303 in all). `FuzzScrub` has values in lines too.
  - On 2026-12-29 `FuzzScrub` found two more, both rare. A value with a `&` or a `%` in it and also a quote, a backslash or a line
    end came out of both programs, all but its first characters, where the start of an escape stood right before it and it was in
    JSON whose backslashes were themselves written as escapes (`\u005c`, `%5C`, `&#92;`), two deep or more. And the Go swap point did
    not read `\X41` and `\U0041`, which the reference did: a value written that way came through whole. C68 has rows for both. The
    first repair gave an answer to a guess at all but the last letter of a value that ends in `x` or `u`; the test for guesses found
    it, and C65 now has a wrong last character too. There are four more mutants (307 in all). The Go swap point
    also counted what a stream holds in letters and the reference in bytes, so with a letter past ASCII one could cut a stream
    where the other marked it; both count bytes now.
  - The full run of the mutants then missed six older ones, since the flat view now found what each of them let out. A search for texts that
    still need each of the six checks gave four rows for C68, on short values that hold escapes themselves (`%6e&#65;`), and all six
    are caught by them. One of the rows failed on the Go swap point: such a value came through when a text gave it back with some of its
    escapes undone, in JSON. `TestShortValueHalfUndone` failed first.
  - What it costs a guess: P5 in `poc/test/fuzz.mjs` asks that nothing happens to a part of a value. A value that begins or ends in a backslash is now found
    without that one. It takes all the rest of the value to be found, so nothing can be tried in parts. P5 allows that and nothing else.
  - What stays open is in 4.4.
- 2026-12-22, evening, the names of refusals: `tag:ivanm.dev,2026-03:stand-in:refusal:CODE`, with the month, in place
  of `2026`. RFC 4151 asks for a date on which the tag's owner held the domain, a year alone means its 1 January, and
  ivanm.dev was registered on 2026-02-15. The code, `STI-Refusal` and the status did not change. 7.6 says how a client
  reads either. C2, M4, M6, M7, M8 and M10 failed first.
- 2026-12-22, evening: a review of this text against both programs, sentence by sentence, by reviewers who had seen no
  earlier conclusion. It found faults in 1.0.2, most in one program only, and sentences here that neither followed.
  Every one below has a case or a unit test that failed first on the program that had it.
  - Web pages. A local swap point answered whatever reached it, under any `Host` and from any `Origin`. A page the
    user had open could point a name of its own at 127.0.0.1 (DNS rebinding), read the manifest and use the handles in
    it within their policies; no value could be read that way, and no browser was tried. 7.1 now says whom a local
    swap point answers. A relay's requests carry a proof no page can make. C57, and `local_names` for other names.
  - Credentials handed back. GitHub's app tokens are now about 520 characters with a JWT in them, and the shape ended
    at 250 letters and digits, so all or the end of one reached the agent. The shapes whose issuer sets no length have
    none here either, a stream drops the rest of one as it comes, and three formats are new (45 in all): Cloudflare's
    of 2026, Google's `AQ.` keys and Supabase's `sb_secret_`. C32. The last eight minted tokens and the last eight
    refresh tokens shared one list of eight, so older ones that still worked went through: C52.
  - Receipts. A value that the agent itself typed into its request, in the path, the host, the method or a name of a
    grant it derived, was in the reference's log in clear, and in some spellings in the Go log. Everything an agent or
    a grant wrote is now cleaned like a response (9): C51, M10, X11. A refusal no longer repeats what was asked, and
    a configuration that is not JSON is reported without its text (C59).
  - Approvals. A read the user allowed for a while went out later with other headers the card had not shown, `Sudo:
    root` among them: C58. A holder could derive a grant with the name of another agent and get what the user had
    allowed that one: a name belongs to its holder key, C53. One card at a time was counted per grant, so an agent
    could open many by deriving many: C54. Names and the agent's reason could hold characters nobody sees: C55.
  - Two readings. `crit`, `nbf` and `exp`, a member twice, a lone surrogate, other spellings of base64url, key
    policies and grant details in another spelling, and numbers past 2^53 (found by the fuzzer: `remember: 1e300`) are
    read one way now, or refused: C55, C59, and rows in C10d, C11, C18 and C21. An empty or second `STI-Grant`, a
    handle in `DPoP`, a relay's request with no grant (C56), the paths under `/.well-known/` and `Retry-After` (C60),
    and the arguments of `http_request` (M10) are read the same by both.
  - Addresses. 7.7 lists 6to4, Teredo and everything outside 2000::/3 among the addresses that are not public. SigV4
    signs the whole S3 family as AWS does (C37).
  In the text: 5.2, 7.3 to 7.8, 9, 11.1 and 11.2 say what the suite asks and both programs do. Not done here, because
  each changes what goes over the wire or into the log: `Via` on forwarded requests, and starting on a log that is
  ahead of its head (ROADMAP, 1.1). 55 new mutants (246 in all). Run eight times side by side on a busy machine,
  the suite failed programs that are right: a notice line is written a moment after its answer, and C34, C36 and C50
  read the log at once; C60 counted a wait from the wrong moment. They wait for what they read now. C32 tries all 94
  prefixes of 7.5 on every run, where it picked one of each shape.
- 2026-12-22, later: the run of all planted faults on the review above caught 244 of 246. Both programs were right in both
  places; two tests had become too weak.
  - `approval-times` took out the check that `iat` and `exp` of an approval are whole numbers. The row for it sent both as
    text, and since `exp` is now also read as in every JWT (RFC 7519, 4.1.4), that alone refused it. C16 now sends each of
    the two left out, as text and not whole; an approval without `exp` is refused by this check only. The mutant became two,
    `approval-iat` and `approval-exp`.
  - `shape-max` made a stream hold back 255 bytes in place of 258, which no shape needs since the long ones have no greatest
    length. What the 258 are for is a credential with every character escaped, 240 bytes. The mutant now takes the floor
    away, and C32 sends one: without the floor, 23 of its 40 characters went out before the cut.
  - That row passed at first, because the suite's client threw away what had come before a cut. So neither the streamed
    bodies of C32 nor the leak check could see it. Now they do, and find nothing on either program.
  - C32 also sends a PEM private key with no line end after its last line, cut inside that line and cut before it.
    `private-key-end`, a copy that waits for the last line, is caught by it. 248 mutants.
- 2026-12-22, daily review, after 1.0.2 was closed: full check green on it. An approved write went out when its client
  had left. A client that waits a minute and a person who answers after two are both common; the client got no answer
  and asked again, and the person approved the same write a second time. Both implementations did it, over HTTP and MCP.
  Section 8 now looks first whether the client still waits. C50 and M9 failed first on both. The reference answered MCP
  requests one after another, so it could not read a cancellation while a card was open; it answers each on its own now,
  as the Go swap point does. A line holding only `null` ended its MCP server; M1 has a row. Six new mutants (191 in all).
  The first full run of the mutants missed one, and looking at why found two more ways to the same fault: the Go swap
  point did not see that a client left when its next request was already in the buffer, and the reference did not when
  an earlier answer on the connection was still unread (`node:http` stops reading then). Go looks past what it holds;
  the reference takes one request of a connection at a time. C50 has a row for each. The missed mutant had shown as
  caught before, on a machine busy with another check: `selftest.sh` now names the case that caught each one.
  Node 26.15.1 (17 December) fixes CVE-2026-143945: `JSON.parse` in Node 26.0 to 26.15.0 corrupts memory on a crafted
  text, a working exploit exists, and catching the error does not help. The reference parses JSON from agents and
  upstreams, so its real egress refuses those versions and pre-releases (7.7; `test/realegress.mjs` failed first). Node 22
  and 24 and the Go swap point are not affected. No Go release since 8 December. Agent incidents of 15 to 22 December add
  no class: secrets printed to public CI logs in base64 and compressed, past masking that looks for the plain value (Bex,
  15 December; Julia, 16 December), keys kept in a "do not ask again" list (Claude Code settings files in public
  repositories), and a permission reply that also deletes a deny rule (arXiv 2611.32195). Here a job holds handles, a
  remembered approval holds a digest, and an answer to a card has no member that changes a policy.
- 2026-12-22, later: text that decodes to nothing (`%00`, `%2500`, `&#0;`, `\u0000`, `\x00`), sent in small pieces, was
  slow to scrub until the text looked at again reached 64 KB, because only from there on did both implementations wait
  for more before looking. 64 KB of it in 64-byte pieces was looked at 1,024 times by the Go swap point and 204 times by
  the reference. Both now wait from twice what plain text leaves, 4 KB at least (7.5, times in section 15). Nothing goes
  out without a look, so the wait holds more back and lets nothing through: a value after 3,000 to 140,000 characters of
  such text is still caught. D17 in `poc/test/gaps.mjs` and `TestStreamLooksAtEmptyTextSeldom` failed first; they also
  hold plain text behind a long value to its usual wait. HTTP cannot count the looks, so there is no suite case.
- 2026-12-22, daily review: what a swap point forgot. Running the refusal cases that other credential drafts for agents
  list against both 1.0.1 implementations found two gaps, the same in both.
  - Nothing was looked at again once a card was answered. A grant revoked, or run out, while the person read the card
    still sent the request, and so did a rotated or expired handle, an expired key and hours that had ended. Section 8 now
    lists what is looked at again and in which order (G10: the policy in force for that request).
  - A restart forgot what the custodian had said and what was used up: a revoked link worked again, a removed device
    could approve again, an old statement was taken a second time, and an approval or a proof could be used once more
    within its life. The log now holds each statement and the mark of each proof, and a start reads them back (section
    9). A statement is on the disk before it counts (5.5).
  Doing both showed more. In both: an answer whose `uses` was no whole number was remembered all the same, a signed
  denial left no trace on its receipt, a SigV4 request was signed for the time of asking, and a read that a device had
  approved for the next hour stayed approved after the custodian removed the device. In the reference: a person who
  took more than two minutes was refused, since the signature was judged by the time of the request; a `jws` nobody
  had checked was written to the receipt as an approval; `remember: "600"`, times given as text, and statements with
  claims it did not know were taken; and a refused statement had no `STI-Refusal`. In the Go swap point: any answer
  but `allow` was a denial, where section 8 says a timeout, and a statement could carry `exp` and `jti` or come
  wrapped in JSON. Each is one rule now, in 5.5, 5.6, 8 and 9. C48 and C49 are new, C11, C16 and C18 gained rows, and
  all of them fail on 1.0.1 in one implementation or both; twenty-five new mutants (185 in all), and unit tests for a
  statement the disk refuses. C18 also asks that a second revocation list leaves the first in force: both did so, and
  nothing in the suite would have shown one that did not. The mutant run then found a hole in the new case: the second
  look at the hours reads like the first, so the old mutant that forgets the key's time zone moved there, and nothing
  noticed it. The key in C48 has its hours in Tokyo now, and each of the two looks has its own mutant.
  Half of the answers `diff.mjs` gives to a card are now odd (another word, another shape, a cut text, another status, the clock
  moved on), and one request in five goes to a key that asks. That found one more: the reference took an answer with
  a byte order mark in front, which is not JSON. 20,000 requests over four seeds then agreed.
  New receipt members and the `statement` line are additions (section 13): a 1.0.1 swap point starts on a log that
  has them, and the export and the chain are unchanged.
- 2026-12-21, daily review (the run of 19 December stopped halfway; those of 20 and 21 December did not start): full
  check green on main `508049e`, the 1.0.1 release (148 of 148 mutants). The override check (7.4 step 7) had three
  faults, found by probing both implementations with the class of LiteLLM's GHSA-6g5v-v6mm-qqfv (18 December: body
  checks skipped for a Content-Type in capitals):
  - The reference could be stopped. The regular expression for RFC 2231 names backtracked in cubic time: 2 KB of
    `name*` and spaces, in a body of any type with a handle, held the process for 4 seconds and 4 KB for 28, for every
    agent it serves. Two more trims went over a run of spaces or dots in a header value or a host again and again (0.2
    seconds for one 15 KB header). All are linear now: 1 MB of the worst body found takes under half a second. Go's
    regular expressions are linear and the Go swap point was never affected. C6e also sends 200 KB bodies of one
    repeated piece, because a pattern that is only quadratic answers 3 KB in time: ICU's engine, which Apple's
    Foundation uses, needs half a minute for 64 KB of spaces with a pattern as plain as `\s+method\s*=` (measured with
    ICU 74). A product on a backtracking engine should run these rows before anything else.
  - The reference read the query only up to a second `?`, so `POST /x?a=1?&_method=DELETE` passed as a POST; PHP reads
    `_method` there. The Go swap point read the whole query, but not a name after a leading `?` (`/x??_method=DELETE`),
    which PHP's own server reads as `_method`.
  - The two read odd bodies differently (JSON with text after it, JSON sent as `text/plain`, white space outside
    ASCII, names encoded twice), and both missed a NUL inside a name (`_method%00x`, `_method` to PHP), a backslash in
    a quoted multipart name (Rack drops it) and every override field but `_method`. The rule is one now, written out in
    step 7.
  Rows in C6 and C6e fail on both 1.0.1 implementations; `D16` times the reference; eleven new mutants, `shape-max` below the twelfth (160 in all). The
  Go fuzz target `FuzzMethodOverride` asks both implementations about the same bodies and queries, built from the
  words that matter: no difference in 570,000, and each of 16 rules taken out of the reference is caught by its seeds.
  The HTTP fuzzer reached this check about 20 times in 3,000 requests, which is why it never saw any of this.
  Checking 1.0.1 against this text for the IETF draft found four more. A stream could let the end of a new credential
  out: 7.5 and both implementations said no shape matches more than 256 characters, and `sk-svcacct-` with its longest
  run is 259 (`sk-admin-` 257), so when it came one byte at a time beside keys whose values are short, up to three
  characters followed the `[credential]` mark. Both now take the limit from the list of shapes. C32 sends every shape at
  its greatest length, through a swap point whose one key is short (a long value makes the stream hold back more and
  hides it), and looks for anything left beside a mark: it failed on both first; mutant `shape-max`. The other three were
  this text: 5.3 said a refusal at approval keeps the charge, against section 8, C25 and both implementations; 7.6 did
  not say which of three codes is the 400; the query-site request in appendix A had no `Host`.
  The full check also showed C22 at its time limit on the Go swap point, 1.0.1 included: it decoded a window of up to
  1 MiB again for every piece of a body that decodes to little, 1.1 to 1.5 seconds for 6 MiB of `%00` and 7.6 in pieces
  of 4 KB. It now waits as the reference does, until what is pending is half the window: 0.2 seconds, and 1.1 (5.5 before)
  when a letter comes first and the window keeps its full size
  (`TestEscapedNULBodyInSmallPieces`, which failed first). Nothing it finds or lets out changes.
  Incidents of 18 to 21 December: an MCP session id reused on another route carried the first route's credential
  (agentgateway GHSA-gghm-86rw-mm23), and an egress proxy gave its run's credentials to any caller on loopback
  (strands-agents/box, 17 December). Here no session or connection holds a credential: each request names its key with
  its own handle, and one without a handle gets no value (7.4 step 4). No Go or Node security release since 8 and 9
  December. Sections 0, 4.3, 7.7 and 2 are brought up to date: 1.0.1, the refusal of addresses that are not public
  (until now only in this log), the trust roots on macOS and Windows, and the drafts' current revisions.
- 2026-12-18, daily review: full check green on main `822345f` (unchanged since 15 December; the runs of 16 and 17
  December were green and found nothing). No Go or Node security release since 8 and 9 December. Go 1.28rc1 (out
  this week) builds and passes the Go tests, but its build of `go 1.26.0` code runs with Go 1.26's defaults for the
  four TLS settings 1.28 changed: `tlsupki=0` (no check of server certificates against a local UPKI revocation
  cache), `tlsechgrease=0`, `tlssigalgscert=1`, and the swap point's list of old defaults also lacked `rsa1024min=0`
  (RSA keys under 1024 bits). Real egress now refuses all four, and `impl-go/debug_go128.go` (read only by Go 1.28
  and newer) sets today's values, so a Go 1.28 build of `standin-go` starts. A product with its own main package
  adds the same lines. `TestRealEgressRefusesABuildWithOldTLSDefaults` failed first on the four, and under go1.28rc1
  `TestBuildKeepsCurrentTLSDefaults` and the new `TestCommandBuildKeepsCurrentTLSDefaults` failed first on three.
  The reference has no build defaults. A start-up refusal is out of reach over HTTP, so no case or mutant. Agent
  incidents of 14 to 17 December add no class: credentials that fall back to the operator's when a session token is
  missing (mcp-atlassian CVE-2026-152979), declared auth never enforced (MCP Toolbox CVE-2026-115487), keys pasted
  into prompts and kept in LLM traces (PostHog PSA-2026-00003, 329 keys). A request with no handle carries no value
  (7.4 step 4), and a transcript or trace here holds handles.
- 2026-12-15, daily review (the runs of 13 and 14 December were cut off before they started): full check green on
  main `d2bd733` with Go 1.27.5. No Go or Node release since 8 and 9 December (Go 1.27.6 and 1.26.13 are open
  milestones, no date). Agent incidents of 9 to 14 December add no class: Pydantic AI 2.57 to 2.79 put credentials
  that hooks inject into MCP App tool arguments into the tool input shown to chat frontends (CVE-2026-148142, the
  2.57 class again); a hijacked release of zotero-mcp-server (0.18.1, 10 December) fetched unsigned binaries at start;
  the Mops stealer copies whole `.claude`, `.codex` and `.gemini` folders, which here hold handles, not values. On
  Ivan's card (14 December) the 1.0.0 archives stay as published and the next release is made with
  `tools/package.mjs`: six archives with no AppleDouble files, pax headers, owner names or zip extra fields, the same
  bytes on every run, and a binary that is the commit rebuilt bit for bit. Its `--check` failed first on the
  published 1.0.0 archives (all three kinds of entry), and `tools/test/package.mjs` (a new `check.sh` step) makes
  every check rest on two builds and a build of its own.
- 2026-12-15, 1.0.1: a security release; the wire format is unchanged. Both implementations refuse a real-egress
  connection to a non-public address (loopback, private, link-local and cloud metadata, CGNAT, documentation and
  NAT64 ranges, IPv4-mapped forms included), and check the address at connect time, so a host that resolves to a
  public address first and a private one later (DNS rebinding) is refused too: Go dials only the addresses it
  checked, the reference checks every answer of the lookup its connection uses. A test upstream (section 11.1) is not
  affected. The scrub also finds a value as JSON-escaped, percent-encoded or line-wrapped base64 (7.5). The run
  binding gives a child only the directory of the program's real file on `PATH`, and refuses more psql, mysql,
  sqlite3 and gh forms that read a file or an environment value. Real egress on macOS and Windows uses the system's
  own trust roots (it refused to start there before). A receipt or notice that fails to reach the disk is taken back
  whole. Review: two independent reads of the change found the reference's guard unreachable from its real entry
  points and the Go package not compiling after the merge; both are fixed, with `test/security_v110.mjs` failing
  first on the unreachable guard. The psql and mysql rules (7.8) were tightened too: a run that named two hosts
  let the binding's key reach a server the agent chose, a psql `-f` file could be swapped between the check and the
  run, and `-o` or `-L` wrote the answers to a file of the agent's choosing. Both now refuse a second host, port or
  file, a connection string or URI that names a network host, psql `-o` and `-L`, and every mysql spelling that turns
  TLS off; psql reads the checked `-f` bytes on its standard input. X6 and X7 failed on both first; mutants
  `run-psql-hosts`, `run-psql-output`, `run-psql-conninfo`, `run-psql-filepin`, `run-mysql-hosts`, `run-mysql-skipssl`
  and `run-mysql-sslmode`. The `private-key` mutant no longer applied after the scrub change and was aimed again. Still open, and
  stated in the threat model: inside a checked script, psql `\o`, `\g FILE` and `\copy ... to FILE` can write a file.
- 2026-12-12, daily review: full check green on the public 1.0.0 main `5008ebd` (Go 1.24.7, 133 of 133). No new Go
  or Node release since 8 and 9 December. The v1.0.0 downloads match `SHA256SUMS`, and the Linux and Windows
  `standin-go` rebuild bit for bit from the tag with go1.27.5, `-trimpath -ldflags="-s -w"`, `CGO_ENABLED=0` (the
  macOS one differs, not looked into). They also showed a gap: built by go1.27.5 from a `go.mod` that said
  `go 1.24`, the binary ran with Go 1.24's defaults, `tlssha1=1` (SHA-1 signatures in TLS 1.2, which Go turned off in
  1.25 per RFC 9155), `tlssecpmlkem=0` and `urlstrictcolons=0`: the settings 7.7 refuses `GODEBUG` for. Hushporter's
  Linux gate (`go 1.26.0`) had none of them. `impl-go/go.mod` now says `go 1.26.0` and `toolchain go1.27.5`
  (ROADMAP item 6), and real egress stops a Go build whose default `GODEBUG` holds an old TLS, certificate or URL
  value, and the reference started with any Node flag (`--tls-keylog` writes the session keys to a file, `--import`
  runs code first). `TestBuildKeepsCurrentTLSDefaults` failed first under go1.27.5, the new start tests in
  `godebug_test.go` and `test/realegress.mjs` failed first, and the existing Go real egress tests failed against the
  new check until the go line moved. A start-up refusal is out of reach over HTTP, so no case or mutant. Go
  benchmarks under 1.27.5 (ms per MB, 1, 10, 50 keys, escape-dense): 13.5, 17.9, 19.2, 27.9, none slower than
  section 15. Agent incidents of 5 to 10 December add no class: credentials in a URL's userinfo leaking to logs and
  JSON-RPC errors (mcp-searxng CVE-2026-129298, as mcp-proxy's), a fetch tool that checks only the first URL and
  follows redirects (auth-fetch-mcp CVE-2026-77625; a swap point follows none and scrubs `Location`), and prompt
  injection through a gateway's own analytics (Kong). Full check green again on the change, with Go 1.27.5.
- 2026-12-10, daily review: full check green on main `4cfb863` before the change. Advisories: Node's 9 December
  release (22.24.0, 24.24.0, 26.15.0) fixes 17 CVEs, mostly in TLS servers (renegotiation, SNI contexts, session
  resumption across hosts or PSK rules) and HTTP/2 serving, none in HTTP/1 parsing, fetch, zlib or URL parsing. Two
  touch an outbound check the reference makes: `checkServerIdentity` read a bracketed IPv6 host as a DNS name
  (CVE-2026-143943), and a session saved from a connection that failed the name check could resume a checked one
  (CVE-2026-144277, which needs `rejectUnauthorized: false`; the reference never sets it). The cloud check runs
  Node 22.23.5; the reference is a test implementation, and the products do not use Node. No Go release since
  1.27.4. Kong's MCP server (CVE-2026-13341, Noma Labs, 9 December) handed gateway logs with attacker text in
  `User-Agent` to the model, which then read a real credential from the gateway's config and sent it out in a
  markdown image link: indirect prompt injection against an agent that can read the value, the class G1 rules out
  (the agent only ever holds handles, which work at one swap point, only for the key's sites). Probing the IPv6
  case found a gap: the reference took `token_url` hosts Go refuses (an IPv6 literal, `_`, a punycode label, port
  0, a last label starting `0x`), and `FuzzTokenURL` allowed the reference to take more on the host alone. On
  Node before 22.24 an IPv6 literal token host was checked as a DNS name. Now both refuse the same set (5.2), and
  `FuzzTokenURL` requires the same answer both ways (it found port 0 and `0xx` once the exception went; both
  inputs kept in `testdata`). C40 gained four bad hosts and failed first on the reference; mutant `mint-host` takes
  the check out. 133 of 133 mutants caught; HTTP 60 of 60 on both.
- 2026-12-09, later: section 8.2 (named standing approvals, passes), the `pass` member of an approver's answer and
  of a receipt (8, 9), the `always_ask` key member (5.3, refused in a grant detail), and C47, ported from
  Hushporter's 0.5.0-rc.5 branch (its commits `fbf9015` and `00cbb56`, written in Hushporter's copy first). A pass is
  the approver's; the swap point's part is small: an unsigned answer's `pass` of 16 lowercase hex digits goes into
  the receipt, any other is ignored, such an answer is never remembered (so a pass ended at the approver stops the
  next request), and one for an `always_ask` key is refused `approval-denied`. C47 failed first on both
  implementations (each refused to start on the unknown `always_ask`); mutants `pass-remembered`, `pass-always` and
  `pass-format` take each check out of the reference. Then, agreed with the hardening thread: `always_ask` needs
  `approval` `writes` or `each` (with `none` there is no card, so the mark promised nothing) and no answer for such
  a key is remembered, a person's included; 8.2 also says that every local agent is the consumer `local`, so a local
  pass is bound to one swap point session, and that the approver counts receipt lines with a `code` for the bound
  consumer, and that vault changes without a card (Hushporter's "full pass") are outside Stand-in and labelled so.
  C47 gained both checks and failed first on both implementations; mutants `always-remembered` and
  `always-none`. 132 of 132 mutants caught; HTTP 60 of 60 on both.
- 2026-12-08, last: Hushporter 0.5.0-rc.3 installed on the Mac at `df66d36`; it passes the suite as it stood before
  PR 65 (59, 8, 10). C38 and C40 wait for 0.5.0-rc.4. Sections 0 and 12 say so.
- 2026-12-01, later: Hushporter 0.5.0-rc.2 installed on the Mac at `9166a53`, with this day's C32 port; it passes
  the suite at `e434296` (59, 8, 10, leak checks clean). Sections 0 and 12 say so.

## Appendix A. Wire examples

A refusal, as the consumer sees it:

```http
HTTP/1.1 403 Forbidden
STI-Refusal: method-override
Content-Type: application/problem+json

{"type":"tag:ivanm.dev,2026-03:stand-in:refusal:method-override","title":"method override","status":403,
 "detail":"X-HTTP-Method-Override is not allowed with a handle"}
```

A query-site key (Google's `key=`), as the consumer sends it and as upstream receives it:

```http
GET /maps.googleapis.com/maps/api/geocode/json?address=Belgrade&key=<the MAPS_KEY handle> HTTP/1.1
Host: 127.0.0.1:8899
```

```http
GET /maps/api/geocode/json?address=Belgrade&key=<value, percent-encoded> HTTP/1.1
Host: maps.googleapis.com
```

A revocation statement's claims:

```json
{ "iss": "https://custodian.example", "aud": "https://relay.example.net", "iat": 1793214000, "seq": 7,
  "revoked": ["6f0c2a..."] }
```

## Appendix B. Non-HTTP sites (informative)

Hushporter also uses keys where there is no HTTP request to put a handle in: a Postgres password given to the
server by the swap point acting as the client, an SSH key held in an agent socket that signs without exporting, and
`sudo` through an askpass program that asks the user. These follow the same rules (the value stays in the custodian,
every use is decided and written down), but their wire shapes are not part of 1.0.
