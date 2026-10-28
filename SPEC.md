# Stand-in 0.2

Draft, private, 2026-10-28. Working name. 0.2 adds signed approvals, one grant per agent, revocation, shared
budgets and handle expiry, and closes the findings of the 0.1 adversarial review (section 16). Reference implementation: Hushporter (gate, relay, MCP server). Proof of
concept and conformance cases: `protocol/poc/` (Node 22, no dependencies, no keychain).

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

| Work | Status (checked 2026-10-28) | Covers | Leaves open for this problem |
| --- | --- | --- | --- |
| MCP authorization 2026-07-28 | Current spec | OAuth 2.1 for remote MCP servers, RFC 8707 audience, no token passthrough | Stdio servers "retrieve credentials from the environment"; nothing on upstream API keys |
| MCP ext-auth | Enterprise-Managed Authorization stable, Client Credentials draft | Enterprise IdP approves a client | Same gap |
| draft-sweeney-wimse-credential-delegation-01 | Individual draft, 13 Oct 2026, not adopted | Delegation Server holds a vault, agent calls `/exercise`, DPoP, RAR, narrowing chains | Agent must speak a new exercise API; no handle in place for unmodified SDKs, no scrub duty, no refusal codes |
| draft-ietf-wimse-aims-00 | WG draft, Informational, 15 Sep 2026 | Agents as workloads; "static API keys are an antipattern"; LLM must not hold credentials | Defines no protocol; lists mid-execution user approval and policy format as gaps |
| draft-hardt-oauth-aauth-protocol-09 | Individual draft, 4 Jul 2026 | Agent identity by HTTP message signatures, missions, person server consent | Needs the resource to adopt AAuth; legacy keys out of scope |
| draft-niyikiza-oauth-attenuating-agent-tokens-02 | Individual draft, 26 Oct 2026 | Offline narrowing of tool and argument limits, PoP per call | No hosts, no secret custody |
| RFC 8693, 9396, 9449, 9635 (GNAP) | RFCs | Token exchange, rich authorization details, sender-constrained tokens, a full grant protocol | All assume the resource accepts the new token |
| Macaroons, Biscuit, UCAN 1.0 | Papers and open specs | Attenuable capability tokens | Same: the resource must verify them |
| SPIFFE, WIMSE identity | CNCF graduated, WG drafts | Workload identity | Who the consumer is, not how a key is used |
| Bitwarden agent-access (protocol-v0.md) | Open source, Apache-2.0, June 2026 | Noise tunnel from agent to the user's device, per-request approval | The agent receives the plaintext credential; no host binding or scope |
| 1Password for Agents | Launched 2026-10-22 | Human approves on their own device, 1Password fills the login | One `ops_` integration key and bearer token per user and client, shared by all of that person's agents, no DPoP, grants about 30 days; the partner SDK's `logins.read` returns raw values to partner code; no public protocol |
| 1Password Environments for NVIDIA OpenShell | Docs, undated | Gateway outside the sandbox swaps placeholders, bound to host and port, read-only unless writes are allowed | Hushporter's shape, inside one sandbox product, no published format |
| draft-das-agent-credential-privacy-00 | Individual, Informational, 26 Oct 2026 | Same goal: the agent never receives the raw secret; a credential custodian; use bound to operation, resource and recipient | Requirements, not a wire format |
| draft-lee-wimse-local-tool-call-proof-01 | Individual, 12 Oct 2026 | A call authority outside the agent signs a single-use digest of each MCP tool call in `_meta` | Tool calls, not upstream secrets; a good fit for wrapped MCP servers |
| Agent payments: AP2 v0.2, Mastercard Verifiable Intent v0.1, ACP, Stripe `spt_`, Visa | Specs and previews, 2026 | The card number never reaches the agent; the user's device key signs a mandate whose `cnf` is the agent's key; constraints on merchant, amount, expiry | Payment-shaped; the closest working analogue of Stand-in's grants |
| Cedar (AWS AgentCore Policy) | Open source language, in use for agent tool calls | Expressive policy | A language for the policy, not for using a key |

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

Out of scope: a compromised custodian or swap point host (root on the Mac), a malicious upstream beyond reflecting
the value, and side channels in response timing or size.

### 4.3 Goals and the control for each

| Goal | Control | Section |
| --- | --- | --- |
| G1 The value never reaches the agent, consumer, transcript, log, argv or a plaintext file | Only handles leave the custodian; swap point holds values in memory; response scrub | 5.1, 7.5 |
| G2 The value goes only to the hosts its policy names | Host normalised, then matched against the key's locations; refuse otherwise | 7.4 |
| G3 The value goes only in its site | A handle anywhere but its site, or in another shape, is refused, never swapped | 7.4 |
| G4 A stolen handle is worthless off its swap point | A handle only means something to the swap point that minted it; loopback or a grant is needed | 5.1, 7.2 |
| G5 A stolen grant is worthless without the holder's key | Grants are bound to a key; every remote request carries a one-time DPoP proof for its method, URL, query and body | 5.4, 7.2 |
| G6 Delegation only narrows | Child grants are checked link by link against their parent, closed world | 5.4 |
| G7 Spending is bounded and visible | Methods, paths, rate, quota, hours, expiry; approval bound to one request digest; receipts first | 5.3, 8, 9 |
| G8 Every use is accountable | Keyed, numbered, value-free receipts written before the request leaves, with a head kept outside the log; no receipt, no request | 9 |

### 4.4 What Stand-in does not stop

- Misuse inside the grant. An injected agent can still call the allowed host with the allowed methods. Stand-in bounds
  and records it; approval (section 8) is the answer for anything costly.
- An upstream that echoes the value in a form the scrub does not know and the decoded view (7.5) does not undo:
  reversed, split across responses, encrypted, or in a binary encoding.
- Exposure classes E2 and E3 (section 10): a child process or a minted token is outside the swap point's reach.

## 5. Objects

### 5.1 Handle

```
handle  = "sti1_" name "_" random check
name    = UPALPHA *63( UPALPHA / DIGIT / "_" )
random  = 24base62        ; from a CSPRNG, unbiased (about 143 bits)
check   = 6base62         ; base62 of (first 8 bytes of SHA-256("sti1_" name "_" random), big endian) mod 62^6
base62  = UPALPHA / LOALPHA / DIGIT
```

- A swap point MUST mint handles itself, per run or per grant, and MUST NOT derive them from the value.
- A handle is not a secret. Logs and transcripts MAY hold it. Scanners SHOULD skip it:
  `(?<![A-Za-z0-9])sti1_[A-Z][A-Z0-9_]{0,63}_[A-Za-z0-9]{30}(?![A-Za-z0-9])`, with the check verified.
- Hushporter's current form `hp_NAME_<24>` is Stand-in's legacy form. A conforming Hushporter accepts both during
  migration.

### 5.2 Site

Where the handle goes and what the swap point puts there. 0.1 defines one kind, a header:

```json
{ "header": "Authorization", "template": "Bearer {secret}", "prefix": "sk-proj-" }
```

The consumer sends `template` with `{secret}` replaced by `prefix` + handle, exactly. The swap point sends
`template` with `{secret}` replaced by the value. `prefix` (up to 16 characters) exists only so an SDK that checks a
key's shape accepts the handle. Signers and minters (SigV4, HMAC, OAuth refresh, GitHub App, Cloudflare child
tokens) are site processors: the consumer's request names the handle in the same site and the swap point computes
what goes upstream. Their details follow Hushporter's grant fields and are not normative in 0.1.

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
| `identifier` | Key name (RFC 9396 common field) |
| `locations` | `https://` origins, no path; required, at least one (RFC 9396 common field) |
| `actions` | HTTP methods; empty means any (RFC 9396 common field) |
| `paths` | Path scopes, matched by whole segments: `/user` covers `/user` and `/user/repos`, never `/users/x`; a scope ending in `/` covers what is below it; empty means any; requests to a scoped key must have plain paths |
| `limits.per_minute`, `limits.quota` | Rolling minute rate, and total requests for the life of the key or link that sets them |
| `limits.hours` | Local hours `HH-HH`, may wrap midnight |
| `approval` | `none`, `writes` (every non-safe method) or `each` |

Unknown members MUST be refused, never ignored (closed world), so a widening cannot be smuggled in.

Budgets are shared down a chain. A request is counted against the key's own limits and against the limits of
every link of its grant, and only if all of them have room; then all are charged at once. So ten sub-agents with a
quota of 10 each spend at most their parent's quota between them, a holder cannot reset a quota by deriving a child
for its own key, and a request one link refuses spends nothing from the others.

### 5.4 Grant (remote consumers)

A grant is a chain of ES256 compact JWS, root first, joined by `~`, at most 5 links and 16 KiB. Header
`{"typ":"sti-grant+jwt","alg":"ES256"}`. Claims:

| Claim | Root | Child |
| --- | --- | --- |
| `iss` | custodian id | `urn:ietf:params:oauth:jwk-thumbprint:sha-256:` + thumbprint of the parent's `cnf.jwk` |
| `sub` | the agent this grant is for, required | the sub-agent, required; shown on approval cards and in receipts |
| `aud` | the swap point's public URL | same as parent |
| `iat`, `exp`, `jti` | integer `iat`; `exp - iat` at most 3600 | the same, `iat` not before the parent's, `exp` not after it |
| `cnf.jwk` | the holder's P-256 public key | the child holder's key |
| `depth`, `max_depth` | 0, chosen by the custodian | parent + 1, same `max_depth`, never above it |
| `par` | absent | base64url SHA-256 of the parent's JWS signing input |
| `authorization_details` | `secret_use` details | each one equal to or narrower than one of the parent's |

The root is signed by the custodian's key; each child by the private key of its parent's `cnf.jwk`. A holder
narrows offline. A child detail is narrower when it has the same `identifier`, its `locations` are a subset, its
`actions` are a subset (any non-empty set when the parent's is empty), each of its `paths` is covered by one of the
parent's (segment match), each limit the parent sets is set and not larger, `hours` is unchanged when set, and `approval` is at least
as strict. The swap point MUST verify every link against its one trust anchor and MUST also apply the custodian's own
policy for the key: a grant only ever narrows.

One grant per agent: a custodian issues each consumer its own root with its own `sub` and key, never one shared by
all of a person's agents. Revocation is by `jti`: a revoked link refuses itself and every chain that contains it, at
once. A swap point MAY cache a verified chain by its SHA-256 until its earliest `exp`, but MUST check every link's
`jti` against the revocation list on every request.

## 6. Discovery

`GET {swap point}/.well-known/stand-in` returns the manifest. It MUST NOT contain a value.

```json
{
  "stand_in": "1.0",
  "audience": "https://relay.example.net",
  "keys": [{
    "name": "GITHUB_TOKEN",
    "handle": "sti1_GITHUB_TOKEN_Q8x3...7KdP2a",
    "locations": ["https://api.github.com"],
    "site": { "header": "Authorization", "template": "Bearer {secret}", "prefix": "" },
    "actions": ["GET", "POST"], "paths": ["/repos/kegolk/"],
    "limits": { "per_minute": 30 }, "approval": "writes", "exposure": "E0",
    "note": "read-only token for my repos",
    "exp": 1798675200, "handle_exp": 1761680400,
    "base_url": "https://relay.example.net/api.github.com"
  }]
}
```

`exp` is when the key itself stops working (refused as `expired`). `handle_exp` is when this handle stops working;
the consumer reads the manifest again for the new one. A rotated handle stops at once.

The same objects are what the MCP tool `list_keys` returns, and what the env file writes as
`GITHUB_TOKEN=<handle>` and `GITHUB_BASE_URL=<base_url>`.

## 7. Using a key

### 7.1 Transparent route

The consumer sends the request to `{audience}/{host}{path}` with the handle in its site. Any SDK with a base-URL
setting works unchanged.

```http
GET /api.github.com/repos/kegolk/hushporter HTTP/1.1
Host: 127.0.0.1:8899
Authorization: Bearer sti1_GITHUB_TOKEN_Q8x3...7KdP2a
```

Whether a request is local or remote is decided by the listener, never by a header the consumer sends. A local swap
point serves loopback peers only and MUST check that the peer is an allowed local process (Hushporter S28). A relay
(any listener other machines reach) MUST require a grant and a proof on every request: a handle alone, stolen from a
transcript, gets `consumer-proof`.

The target (path and query) is forwarded byte for byte as it was checked. It MUST start with `/`, hold printable
ASCII only (no space, tab, CR, LF, `#` or backslash), and come back unchanged from the swap point's URL parser
joined to the checked origin; otherwise it is refused (`path-not-plain`). This closes every gap between the parser
that checks and the parser that forwards: a target of `.evil.example/x` or `@evil.example/` never reaches another
host.

### 7.2 Remote consumers

A consumer that is not on the custodian's machine adds its grant and a DPoP proof:

```http
GET /api.github.com/repos/kegolk/hushporter HTTP/1.1
Host: relay.example.net
Authorization: Bearer sti1_GITHUB_TOKEN_Q8x3...7KdP2a
STI-Grant: eyJ0eXAiOiJhc3UtZ3JhbnQrand0Ii...~eyJ0eXAiOi...
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImp3ayI6...
```

The proof (RFC 9449) MUST be signed by the leaf's `cnf.jwk`, with `htm` the method, `htu` equal to the swap point's
configured public URL, `/`, the normalised host and the path exactly as checked (scheme and host compared
case-insensitively, no query; never a suffix match), `iat` within 60 seconds, a `jti` not seen in the last 300
seconds, and `ath` the base64url SHA-256 of the whole `STI-Grant` value. The swap point builds the URL it compares
from what it checked, never from a URL the caller hands it.

Stand-in adds one claim, `rqh`, because RFC 9449 leaves the query and body unbound: a proof captured in flight could
otherwise carry `?state=closed` or another body within its 60 seconds. `rqh` is the base64url SHA-256 of the JSON
array `[method, path with query, hex SHA-256 of the body]`. Headers stay unbound: SDKs add their own, and the swap
point sets the one that matters. A remote request without a handle is refused: a swap point is never an open proxy.

### 7.3 MCP binding

An MCP server that fronts a swap point offers `list_keys` (section 6 objects), `http_request` (`key`, `url`,
`method`, `headers`, `body`, `reason`), `request_key` (`name`, `host`, `reason`: the custodian collects the value
from the user in its own UI and returns only a handle) and MAY offer `run_with_keys` (exposure E2). No tool returns a
value. Refusals come back as the section 7.6 problem object.

### 7.4 Decision order

A swap point MUST decide in this order and MUST refuse at the first failure:

1. Normalise the host: refuse anything but printable ASCII first (lowercasing first would turn the Kelvin sign
   U+212A into `k`), then lowercase, drop trailing dots, ASCII letters, digits, dots and dashes only, optional port;
   userinfo, `/`, `\`, `%` refused (`bad-host`). A port equal to the scheme default is not the same origin as none:
   write the host without it.
2. Refuse a host no key is bound to (`host-not-bound`), and a target that is not exact (section 7.1, `path-not-plain`).
3. Refuse a handle in the body, path or query (`handle-outside-site`), and more than one handle (`one-handle`). The
   body is searched as UTF-8 text. A handle the consumer encodes is not found, and is not swapped either, so hiding
   one sends only the handle.
4. Remote: verify the grant chain and the proof (`consumer-proof`).
5. Find the key by handle (`unknown-handle`); refuse it outside its site header (`handle-outside-site`) or in any
   other shape (`site-shape`); refuse a host not in its locations (`not-bound-here`); refuse when expired.
6. Scopes: a scoped or remote request must have a plain path: no dot segment in any spelling (`.`, `..`, and `..;`,
   which Tomcat and Spring read as `..`), no `%2e`, `%2f`, `%5c` or `%25`, no `//` (`path-not-plain`); methods
   (`out-of-scope`); path scopes by segment (`out-of-scope`); then every link of the grant (`out-of-grant`).
   On every request that carries a handle, whatever the key's rules, refuse a method override (`method-override`):
   any header whose name contains `method` (except `Access-Control-Request-Method`), or a `_method` field in the
   query, a form body (names percent-decoded), a multipart part or a JSON body (keys unescaped).
7. Limits of the key and of every link: hours, rate, quota, checked together and charged together (section 5.3).
8. Approval (section 8). The safe methods are GET, HEAD and OPTIONS. Every other method, TRACE included, is a write.
9. Write the receipt; if that fails, refuse (`audit-failed`).
10. Replace the site with the value (literally: no template expansion of `$` or anything else in the value), drop
    every `STI-*` header, forward.

### 7.5 Response duties

- Replace the value of every key in responses, headers included, in these forms: plain; JSON-escaped once and
  twice, with and without an escaped `/` (PHP's `json_encode`); percent-encoded the RFC 3986 way and the
  `encodeURIComponent` way, either hex case, `+` for space; HTML (`htmlspecialchars` with each quote style, and every
  character as a decimal or hex entity); hex in both cases; standard and URL-safe base64, whole and at all three byte
  alignments; UTF-16 in either byte order. Longest form first, in one pass over the text.
- Then look at a decoded view of the scrubbed text (NUL bytes dropped; HTML, JSON, JavaScript and percent escapes
  undone, twice). If any value is readable there, as with half the characters escaped, withhold the whole response
  body or header rather than send it.
- The consumer does not choose the response encoding: drop its `Accept-Charset` and `Accept-Encoding`, ask upstream
  only for encodings the swap point decodes, and scrub the decoded text.
- A streamed response holds back a tail one byte shorter than the longest form.
- Never follow a redirect upstream; return it to the consumer.
- On 401 or 403 from a bound host, add `STI-Notice: key-rejected NAME`.
- A token a minter receives MUST be replaced by a new handle before any response reaches the consumer.

### 7.6 Refusals

Status, an `STI-Refusal: CODE` header and an RFC 9457 body:

```json
{ "type": "tag:ivanm.dev,2026:stand-in:refusal:host-not-bound", "title": "host not bound", "status": 403,
  "detail": "evil.example is not bound to any key" }
```

| Code | Status | The agent should |
| --- | --- | --- |
| `bad-host`, `host-not-bound`, `not-bound-here` | 400, 403 | Stop; the user decides where a key may go |
| `handle-outside-site`, `site-shape`, `one-handle`, `unknown-handle` | 403 | Fix the request from the manifest |
| `expired`, `out-of-scope`, `path-not-plain`, `method-override`, `outside-hours`, `out-of-grant` | 403 | Stop, or ask the user to widen the rule |
| `rate-limited`, `quota` | 429 | Wait for `Retry-After`; quota needs the user |
| `consumer-proof` | 401 | Make a new proof; never resend an old one |
| `approval-denied` | 403 | Do not retry; tell the user |
| `approval-timeout` | 403 | Retry once later at most |
| `audit-failed` | 503 | Stop; nothing was sent |

## 8. Approval

When the key or the grant asks (`writes` and a non-safe method, or `each`), the swap point holds the request and
shows the approver a card:

| Field | |
| --- | --- |
| `name`, `consumer`, `method`, `origin` | What and where; `consumer` is `grant:` + `sub` + `:` + `jti` for remote requests |
| `path` | The whole target, query included: `?amount=999999` is part of what the user approves |
| `body_sha256`, `body_bytes` | So a different body is a different request |
| `agent_says` | The agent's stated reason, shown labelled as the agent's words, never as fact |
| `exposure` | Section 10 |
| `digest` | Hex SHA-256 of the JSON array `[name, consumer, method, origin, path, body_sha256]`, all strings, no whitespace, escaped as ECMAScript `JSON.stringify` does (the same bytes as JCS, RFC 8785, for an array of strings) |

- The approver MUST verify the user (Touch ID, passkey with user verification). A click is not an approval.
- The answer MUST carry the digest it was shown; any other digest is a denial.
- A write is approved once. A remembered approval is for safe methods only, for that digest only, at most 3600
  seconds and 20 uses.
- The approval link or token MUST NOT appear in any process's argv or environment.
- Card strings an agent controls MUST lose control, bidi and zero-width characters before display, and
  `agent_says` is at most 500 characters.

### 8.1 Signed approvals (0.2)

When the custodian has registered device keys for the user (P-256, non-exportable, user verification on every use:
the Secure Enclave behind Touch ID, or a passkey on a phone), an approval counts only as a signed
`sti-approval+jwt`:

```json
{ "aud": "https://gate.example", "digest": "4be1...", "decision": "allow", "remember": 600, "uses": 20,
  "iat": 1761678000, "exp": 1761678120, "jti": "c7e0..." }
```

It MUST be ES256 from one of the registered keys, `aud` this swap point, `iat` within 120 seconds, `exp - iat` at
most 300, a `jti` not used before, and `digest` the card's. The signed claims decide; unsigned fields next to the
token count for nothing. The receipt carries the token, so a relay, an auditor or the custodian can check later that
a person said yes to exactly this request. This is how AP2 mandates and Mastercard Verifiable Intent make consent
portable.

## 9. Receipts

One JSON line per decision, refusals included, written before the request leaves:

```json
{"v":"sti1","n":41,"ts":"2026-10-28T19:02:11.311Z","method":"GET","host":"api.github.com",
 "path":"/repos/kegolk/hushporter","consumer":"grant:ci-runner-7:6f0c...","name":"GITHUB_TOKEN",
 "decision":"forward","exposure":"E0","body_sha256":"e3b0...","prev":"9d1f..."}
```

`n` counts from 0. `prev` is the hex HMAC-SHA-256 of the previous line under a receipt key the swap point holds
where it holds the values (`start` for the first). Strings lose CR and LF. A receipt MUST NOT hold a value.

A plain SHA-256 chain is not enough: anyone who can write the file can recompute it, and a cut at the end leaves a
valid chain. So the swap point MUST key the chain (Hushporter's vault audit, S18, already works this way), and MUST keep the head (line count and last link) outside the
log, in the custodian's store or sent to the custodian. Verifying with the key and the head catches a rewritten
line, a removed or reordered line, and a cut. A swap point without a receipt key MAY use plain SHA-256 and MUST say
so in its manifest.

## 10. Exposure classes

Every key in a manifest and every receipt states how close the value came to the agent.

| Class | Where the value is | Example |
| --- | --- | --- |
| E0 | Only in the custodian and swap point | Header swap, SigV4 re-signing, minted token kept at the swap point |
| E1 | The consumer holds a derived credential, scoped and at most one hour | GitHub App installation token, Cloudflare child token handed out |
| E2 | A child process the agent started holds the value; its output is scrubbed | `hushporter run NAME -- gh` |
| E3 | The agent holds the value | Not conforming |

## 11. Conformance

A swap point conforms when it passes these cases. The proof of concept runs all of them (`npm test` in
`protocol/poc`, 51 tests) and the planted-value leak check (`./leakcheck.sh`, plus `--mutant` to prove the check
can fail). Each review case (R) was shown to catch its bug: with the fix taken out again, its test fails.

| Case | What |
| --- | --- |
| C1 | Value only in the bound site, for the bound origin |
| C2 | Unbound host refused |
| C3 | Host normalisation; userinfo, `%`, `\`, non-ASCII, empty labels refused |
| C4 | Handle in body, path, query or another header refused; two handles; wrong shape; unknown handle; vendor prefix |
| C5 | Handle for one key sent to another key's host refused |
| C6 | Methods, path prefixes, dot segments, encoded dots and slashes, method override |
| C7 | Rate and quota answer 429 |
| C8 | Expiry and hours |
| C9 | Scrub of every form at every alignment |
| C10 | Grant chain and DPoP: valid call, replay, wrong key, suffix URL, other grant, forged root, other audience, expired, offline narrowing, widening refused, depth cap |
| C11 | Approval bound to the digest; write approved once; remembered read scoped and used up; denial and timeout |
| C12 | Receipts chained, value-free, written for refusals, edit detected, failure stops the request |
| C13 | Manifest has no value |
| C14 | Handle syntax, checksum, uniqueness, scanner pattern |
| C15 | End to end over sockets with a reflecting upstream; planted value absent from everything the agent saw; positive control at the upstream |
| C16 | Signed approvals: unsigned, wrong device, other swap point, other digest, stale, a lying unsigned field and a replay are all refused; the receipt carries the token |
| C17 | Budgets shared down a chain: two sub-agents cannot spend more than the parent quota |
| C18 | Revoking a link stops it and every chain below it at once |
| C19 | A rotated handle stops at once; an expired handle is refused until the manifest is read again |
| C20 | A grant names its agent; the card and the receipt say which agent spent the key |
| R1 | A self-derived child cannot reset quota or rate; a refused request spends no budget |
| R2 | Method override in every spelling (headers, `%5Fmethod`, JSON, an escaped underscore, multipart, query) on any key |
| R3 | The query is in the card and the digest, for writes and remembered reads |
| R4 | Targets that are not exact (`.evil.example/x`, `@evil.example/`, `/a/./b`, tab, space, `#`, backslash) refused; a proof for one path refused on another |
| R5 | Segment-wise scopes; `..;`, control characters and double encoding refused |
| R6 | Scrub of PHP JSON, HTML entities, UTF-16 both orders, and half-escaped values; ordinary text untouched |
| R7 | A value holding the replacement patterns `$&`, `$'`, `$$`, `$1` or a dollar and backtick goes out unchanged |
| R8 | A captured proof cannot carry another query or body (`rqh`) |
| R9 | Keyed receipts with a head: rewrite and cut detected; reopening continues the chain |
| R10 | A relay refuses a handle without a grant |
| R11 | Non-ASCII hosts refused before lowercasing (Kelvin sign) |
| R12 | Grant lifetimes at most an hour on every link; a child never older than its parent |
| P1 | 20000 generated requests: no value attached outside policy |
| P2 | 3000 derived grants: an accepted child never allows what its parent does not |
| P3 | 1500 one-byte changes to a grant or proof: all refused |
| P4 | 3000 random values in random surroundings: every form scrubbed |

## 12. Relationship to Hushporter today

| Stand-in | Hushporter 0.4.49 | Change needed |
| --- | --- | --- |
| Handle `sti1_` with check | `hp_NAME_<24>`, no check | Accept both; mint `sti1_` |
| Site with prefix | `header`, `format`, `placeholderPrefix` | Rename only |
| `secret_use` detail | `hosts`, `methods`, `pathPrefixes`, `perMinute`, `quota`, `hours`, `expiresAt`, `approve` | Map; add per-key expiry to handles |
| Grant chain plus DPoP | Relay consumer tokens (S15) plus DPoP by thumbprint (S20) | Issue grants with `sub`; exact `htu`; `ath`; `rqh` |
| Review cases R2 to R7 | Read against GateCore on 2026-10-28: override checked only with a method scope, query missing from the card and remembered scope, prefix scopes and `..;`, no HTML or UTF-16 scrub forms; exact target and literal insert probably fine | Being fixed with failing-first tests in the hardening thread |
| Refusal codes | Status plus a free-text reason | Add `STI-Refusal` and the problem body |
| `/.well-known/stand-in` | `manifest.json` in the state folder | Serve it |
| Receipts | Vault audit (S18) already uses an HMAC under a keychain key, a head and a line check; the gate's `audit.log` has no chain | Give the gate log the S18 design |
| Exposure class | Implicit | State it in `list_keys` and receipts |

## 13. Candidates for 0.3

Done in 0.2: signed approvals (8.1), one grant per agent (5.4), handle expiry and rotation (6), revocation and
shared budgets (5.3, 5.4). Still open, from the vendor and standards sweep of 2026-10-28
(`/mnt/project-files/research/research-G3-vendors-standards.md`):

1. The MCP 2026-07-28 binding: discovery in `_meta`, approvals and `request_key` as multi round-trip
   `input_required` instead of server-initiated elicitation.
2. Exportable receipts: a JWS per grant over the JCS form, pointing at the chain line (as in
   draft-nelson-agent-delegation-receipts and draft-izmaylov-agent-permission-receipts).
3. Call proofs for wrapped MCP servers, after draft-lee-wimse-local-tool-call-proof.
4. Revocation that reaches other swap points: a short signed list from the custodian, or status lists.
5. Device-key registration and loss: how a custodian learns the approver's keys, and how one is retired.

## 14. Open questions

1. Name. "Stand-in" is a working name and collides with other uses of the letters.
2. A registered namespace for the refusal `type` URIs (an owned domain, or IANA if this goes to the IETF).
3. Query-string sites (Google's `key=`). 0.1 refuses handles in URLs.
4. Ed25519 next to ES256 (the attenuating-tokens draft requires Ed25519; Hushporter's DPoP is ES256).
5. Whether grants should reuse the sweeney draft's `credential_handle` and `/exercise` names for the MCP binding.
6. Non-HTTP sites (Postgres password, ssh-agent, sudo askpass) as informative annexes from Hushporter N12, N2, M-rows.
7. Whether `rqh` should also cover a short list of headers (`Content-Type`), since some servers read the same body
   differently by type.

## 15. Benchmarks

`node bench.mjs` in `protocol/poc`. Node 22.22, 4-core Xeon VM, receipts written to disk on every decision. These are
the protocol's costs in a straightforward Node implementation; Hushporter's Swift gate has its own numbers from the
Mac. Medians unless noted.

| Operation | 0.1 | 0.2 | Why it moved |
| --- | --- | --- | --- |
| Local decision, allowed, 10 keys | 13 us | 21 us | Exact-target parse and the method-override check on every request |
| Local decision, refused | 7 us | 8 us | |
| Remote, 1 link, chain seen before | 283 us | 206 us | Verified-chain cache; one DPoP signature left to check |
| Remote, 1 link, new chain | 283 us | 387 us | `rqh` and the cache insert |
| Remote, 4 links, chain seen before | 728 us | 317 us | Cache |
| Remote, 4 links, new chain | 728 us | 891 us (p99 3.3 ms) | Every link counts budgets and is checked against the request |
| Making one DPoP proof (consumer) | 27 us | 29 us | |
| Scrub 1 MB, 1 key | 0.7 ms | 3.8 ms | One combined pattern is slower than one split for a single key |
| Scrub 1 MB, 10 keys | 6.7 ms | 3.7 ms | |
| Scrub 1 MB, 50 keys | 33.8 ms | 6.4 ms | One pass for all keys instead of one per form; 59.7 ms with the 0.2 form list done the 0.1 way |
| Scrub 1 MB of escape-dense JSON, 50 keys | | 18.8 ms | The decoded view does real work only when the text has an ampersand, backslash, percent or NUL |
| Added latency end to end, loopback, 2 KB JSON | 458 us | 392 us | |

The scrub no longer grows with keys times forms: about 150 to 270 MB/s on plain text, 50 to 60 MB/s on JSON with an
escape every 16 bytes. Hushporter's Swift `Scrubber.replaceAll` loops every needle over the text, the 0.1 shape, so
a single-pass multi-pattern matcher (Aho-Corasick) is the same win there.

## 16. Review log

An adversarial review of 0.1 (commit ddeac59, 2026-10-28) proved each finding with a script. All are fixed in the
proof of concept and covered by a case in section 11.

| Finding | Severity | Fix | Case |
| --- | --- | --- | --- |
| Quota and rate reset by deriving a child for one's own key | High | Budgets counted on every link, charged together | R1, C17 |
| Approval for writes skipped with a method override on a key without `actions`; `%5Fmethod`, JSON `_method`, `X-Original-HTTP-Method` missed | High | Override check on every handle request, every spelling | R2 |
| Query left out of the card and digest | High | `path` is the whole target | R3 |
| Value sent to another host when the target does not start with `/`; proof URL taken from the caller | High | Exact target rule; the swap point builds the proof URL | R4 |
| Path checker and forwarder parse differently (tab, `..;`); string prefix scopes | Medium | Exact target, `..;`, segment scopes | R5 |
| Scrub missed PHP JSON, HTML entities, UTF-16 | Medium | More forms, decoded view, encoding not the consumer's choice | R6 |
| A dollar sign in a value expanded by the template | Medium | Literal insert | R7 |
| DPoP binds neither query nor body | Medium | `rqh` | R8 |
| Receipts can be recomputed or cut | Medium | Keyed chain, `n`, head kept outside | R9 |
| Local or remote decided by a header | Medium | Decided by the listener; relays require grants | R10 |
| Spec and code disagreed: card control characters, Kelvin sign, root lifetime, manifest `exp` | Low | Code follows the spec; `exp` defined in 6 | R11, R12, C11 |
| Ten places two honest implementations would decide differently | Spec | Each now decided in 5.3, 7.1, 7.2, 7.4, 8 | |

Sound against what the reviewer tried: host spellings, dot segments over sockets, handle placement, redirects,
DPoP replay and key, URL and grant mismatch, signature algorithms and ECDSA malleability, chain widening, depth,
lifetime and truncation, receipt line injection, and the manifest.
