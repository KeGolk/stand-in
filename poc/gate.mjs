// The reference swap point (Stand-in section 7). Holds values in memory only, decides every request fail closed, and
// writes a receipt before anything leaves. Mirrors Hushporter's GateCore decisions; the codes are Stand-in's.
import { createHash } from 'node:crypto'
import { inflateRawSync, crc32 } from 'node:zlib'
import { find, mint } from './handle.mjs'
import { verifyChain, allowing, under, denied, detail, zone, normalizeHost, UNSEEN } from './grant.mjs'
import { ProofChecker, fieldText, trimEnds } from './dpop.mjs'
import { verifyJWS, peekJWS, publicKey, newKey, thumbprint, inTime } from './jose.mjs'
import { Scrubber, FIELD_NAME, RECEIPT_WITHHELD, asBytes } from './scrub.mjs'
import { signV4, canonicalTarget, amzDate, AGENT_AUTH, S3_FAMILY } from './sigv4.mjs'
import { Minter, mintPolicy } from './mint.mjs'

export const REFUSALS = {
  'bad-host': 400, 'host-not-bound': 403, 'handle-outside-site': 403, 'unknown-handle': 403, 'site-shape': 403,
  'one-handle': 403, 'not-bound-here': 403, 'expired': 403, 'out-of-scope': 403, 'path-not-plain': 403,
  'method-override': 403, 'outside-hours': 403, 'rate-limited': 429, 'quota': 429, 'consumer-proof': 401,
  'out-of-grant': 403, 'approval-denied': 403, 'approval-timeout': 403, 'audit-failed': 503, 'encoded-body': 415,
  'upstream': 502, 'too-large': 413, 'bad-request': 400, 'bad-statement': 400,
  // 7.4: a swap point whose values sit behind the device's lock; the reference has no such lock and never sends it.
  'locked': 423,
}
const SAFE = new Set(['GET', 'HEAD', 'OPTIONS'])
const sha = b => createHash('sha256').update(b).digest('hex')

// `retry`: the seconds of Retry-After on a 429 (7.6).
export function refusal(code, detail, retry) {
  return { refuse: { status: REFUSALS[code], code, ...(retry ? { retry } : {}), problem: { type: `tag:ivanm.dev,2026-03:stand-in:refusal:${code}`, title: code.replaceAll('-', ' '), status: REFUSALS[code], detail } } }
}

export { normalizeHost }

// The request target the gate forwards byte for byte: it starts with "/", holds printable ASCII only (no space, tab,
// CR, LF, "#" or "\\"), and the URL parser gives it back unchanged, so what was checked is what goes out.
export function exactTarget(origin, target) {
  if (typeof target !== 'string' || !target.startsWith('/') || /[^\x21-\x7e]|[#\\]/.test(target)) return false
  try {
    // The parser drops a default port from the origin: a port is the host's business (another origin), not the
    // target's. An empty query ("/x?") is not exact: fetch and most HTTP clients send it as "/x".
    const u = new URL(origin + target)
    return u.origin === new URL(origin).origin && u.pathname + u.search === target
  } catch { return false }
}

// No dot segments in any spelling (including `..;`, which Tomcat and Spring read as `..`), no encoded dot, slash or
// backslash, no empty segment.
export function plainPath(p) {
  const l = p.toLowerCase()
  if (l.includes('//') || /%2e|%2f|%5c|%25|%3b/.test(l)) return false
  return !p.split('/').some(s => { const seg = s.split(';')[0]; return seg === '.' || seg === '..' })
}

// Any way a server might take another method than the request line says. Checked on every request that carries a
// handle: header names with "method" in them (CORS preflight aside), and a `_method` field in the query, a form
// body, a multipart part or a JSON body at any depth. Field names are read the way PHP reads them (leading spaces
// dropped, space, dot and an unclosed `[` turned into `_`, `name[...]` taken as `name`), so `.method` counts. The body
// is read as UTF-8 and again with NUL bytes dropped, which is how UTF-16 text with ASCII names reads.
// White space in these checks is one set in both implementations: JavaScript's \s and Go's unicode.IsSpace together
// (\s has U+FEFF, IsSpace has U+0085), so neither reads `name\v*0=` or `"_method"\u00a0:` differently from the other.
const WS = '\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff'
const IS_WS = new RegExp(`^[${WS}]$`)
const MAY_HOLD = new RegExp(`method|httpheaders|%|\\\\|name[${WS}]*\\*`, 'i')
const VALUE = `[${WS}]*=[${WS}]*(?:"([^"]*)"|([^;${WS}]+))`
const NAME = new RegExp(`name${VALUE}`, 'gi')
const NAME_EXT = new RegExp(`name[${WS}]*\\*${VALUE}`, 'gi')
const NAME_CONT = new RegExp(`name[${WS}]*\\*[${WS}]*[0-9]+(?:[${WS}]*\\*)?[${WS}]*=`, 'i')
const METHOD_KEY = new RegExp(`"_method"[${WS}]*:`, 'i')
// The fields a server is known to take a method from: `_method` (Rack, Laravel, Symfony), `_HttpMethod` (Salesforce),
// `$httpMethod` and `$httpHeaders` (Google's Closure RPC client), and the header names some servers read as a field too
// (ASP.NET MVC and Catalyst write a hidden field).
const OVERRIDES = new Set(['_method', '_httpmethod', '$httpmethod', '$httpheaders', 'x-http-method-override', 'x-http-method', 'x-method-override', 'x-tunneled-method'])
// Percent-decoded, `+` as a space, until nothing changes and at most four times: an upstream behind a proxy may decode
// a name that was encoded twice. On bytes, so an escape split over two rounds reads the same in both implementations.
function decodeName(s) {
  if (!/[%+]/.test(s)) return s
  let b = Buffer.from(s).toString('latin1')
  for (let i = 0; i < 4; i++) {
    const n = b.replace(/\+|%[0-9a-f]{2}/gi, m => (m === '+' ? ' ' : String.fromCharCode(parseInt(m.slice(1), 16))))
    if (n === b) break
    b = n
  }
  return Buffer.from(b, 'latin1').toString('utf8')
}
const LONGEST = Math.max(...[...OVERRIDES].map(n => n.length))
const isWS = c => IS_WS.test(c)
const phpName = k => {
  let a = 0
  while (a < k.length && isWS(k[a])) a++
  let n = k.slice(a)
  const b = n.indexOf('[')
  if (b >= 0 && n.indexOf(']', b) > b) n = n.slice(0, b)
  // A space at the end reads as `_`, any other white space there is dropped. What is still longer than every name on
  // the list is none of them, so a body is not rewritten to be compared with a word.
  n = trimEnds(n, c => c !== ' ' && isWS(c), { start: false })
  return n.length > LONGEST ? '' : n.replace(/[ .[]/g, '_').replace(/[A-Z]+/g, c => c.toLowerCase())
}
// PHP ends a name at a NUL (`_method%00x` is `_method`), and other readers drop the NUL: both readings count.
const readsAs = (n, hit) => hit(phpName(n)) || (n.includes('\0') && (hit(phpName(n.slice(0, n.indexOf('\0')))) || hit(phpName(n.replaceAll('\0', '')))))
const isOverride = n => readsAs(decodeName(n), x => OVERRIDES.has(x))
const isMethodKey = k => readsAs(k, x => x === '_method')
// The names of a query or a form body: after one leading `?`, split at `&` and at `;`, which HTML 4.01 told servers to
// take as well and some still do.
const formOverride = t => (t.startsWith('?') ? t.slice(1) : t).split(/[&;]/).some(p => isOverride(p.split('=', 1)[0]))
function jsonKeys(v, depth = 0) {
  if (!v || typeof v !== 'object') return false
  if (depth > 64) return true
  return Object.entries(v).some(([k, x]) => isMethodKey(k) || jsonKeys(x, depth + 1))
}
// A body looks like JSON when, after one BOM and JSON white space, it opens an object or an array.
const looksJSON = t => /^[ \t\r\n]*[{[]/.test(t.startsWith('\ufeff') ? t.slice(1) : t)
// Deeper than 64 levels counts as an override: too deep to search is too deep to trust. Counted on the text, so a
// body that does not parse is measured too.
function tooDeep(t) {
  let depth = 0
  for (let i = 0; i < t.length; i++) {
    const c = t.charCodeAt(i)
    if (c === 0x22) {
      // To the end of the string: the next quote with an even number of backslashes before it.
      for (let from = i + 1; ; from = i + 1) {
        i = t.indexOf('"', from)
        if (i < 0) return false
        let k = i
        while (k > from && t.charCodeAt(k - 1) === 0x5c) k--
        if ((i - k) % 2 === 0) break
      }
    } else if (c === 0x7b || c === 0x5b) { if (++depth > 64) return true }
    else if ((c === 0x7d || c === 0x5d) && depth > 0) depth--
  }
  return false
}
// A header that rewrites the path upstream, on every request that carries a handle: a name that is `url`, `uri` or
// `path`, or ends in one after `-` or `_`, in any case. Symfony and Zend Framework routed on X-Original-URL and
// X-Rewrite-URL (CVE-2018-14773; PHP reads `_` as `-`), and proxies set X-Original-URI, X-Forwarded-Uri and
// X-Envoy-Original-Path: the path the rules checked would not be the one the upstream acts on.
export const rewritesPath = headers => headers.some(([k]) => /(?:^|[-_])(?:url|uri|path)$/i.test(k))
export function overridesMethod(headers, path, body) {
  if (headers.some(([k]) => /method/i.test(k) && k.toLowerCase() !== 'access-control-request-method')) return true
  // The whole query: `a=1?&_method=DELETE` is a second parameter to every server, whatever its `?`.
  const q = path.indexOf('?')
  if (q >= 0 && formOverride(path.slice(q + 1))) return true
  const utf8 = body.toString('utf8'), bare = utf8.replace(/\0/g, ''), texts = [...new Set([utf8, bare])]
  if (texts.some(t => looksJSON(t) && tooDeep(t))) return true
  // Every spelling of `_method` that a form, multipart or JSON reader would take holds "method" in some case, or an
  // escape (`%5F`, `\u005f`) or NUL that could make it, or is an RFC 2231 name (`name*0=`, which splits the word): a
  // body with none of these cannot override, and most bodies skip the parsing (and the exception JSON.parse throws).
  if (!utf8.includes('\0') && !MAY_HOLD.test(bare)) return false
  const type = headers.find(([h]) => h.toLowerCase() === 'content-type')?.[1] ?? ''
  const jsonType = type === '' || /json/i.test(type)
  for (const text of texts) {
    if (formOverride(text)) return true
    // A multipart name as it stands and with its backslashes dropped, which is how Rack unquotes it.
    for (const m of text.matchAll(NAME)) { const n = m[1] ?? m[2]; if (isOverride(n) || (n.includes('\\') && isOverride(n.replace(/\\(.)/gs, '$1')))) return true }
    // RFC 2231 parameter names, which Go's mime package decodes: `name*=utf-8''%5Fmethod` is a field named _method.
    // Continuations (`name*0=`, `name*1*=`) are refused outright: no form needs them, and reassembling them is a
    // second parser to get right. So is a name that does not decode as UTF-8.
    if (NAME_CONT.test(text)) return true
    for (const m of text.matchAll(NAME_EXT)) {
      const v = (m[1] ?? m[2]).replace(/^[^']*'[^']*'/, '')
      try { decodeURIComponent(v) } catch { return true }
      if (isOverride(v)) return true
    }
    if (METHOD_KEY.test(text)) return true
    // A body that looks like JSON and does not parse counts when it is sent as JSON (no Content-Type, an empty one or
    // one with `json` in it, in any case): a lenient reader upstream (Jackson stops at the end of the first value)
    // could still take a _method key in it.
    if (looksJSON(text)) {
      let v
      try { v = JSON.parse(text) } catch { if (jsonType) return true; continue }
      if (jsonKeys(v)) return true
    }
  }
  return false
}

// The checks read the body as UTF-8. A body the upstream would read another way (compressed, or in another charset)
// could hide an override or a handle from them, so a request that carries a handle may not have one.
function encodedBody(headers) {
  // Every member of every Content-Encoding, and every charset parameter of every Content-Type: an upstream may read
  // any one of them.
  const get = n => headers.filter(([h]) => h.toLowerCase() === n).map(([, v]) => String(v))
  if (get('content-encoding').some(v => v.split(',').map(fieldText).some(c => c !== '' && c !== 'identity'))) return true
  const cs = get('content-type').flatMap(v => v.split(';').slice(1).map(p => p.split(/=(.*)/s)).filter(([k]) => fieldText(k) === 'charset'))
  return cs.some(([, c = '']) => !['utf-8', 'utf8', 'us-ascii'].includes(trimEnds(fieldText(c), x => x === '"')))
}

// A Basic credential is searched as what it decodes to (section 7.4 step 3): git and curl send a handle that way.
// Read byte for byte, and only standard base64 that encodes back the same, so every implementation reads one string.
const BASIC = /^[ \t]*basic[ \t]+([A-Za-z0-9+/]+={0,2})[ \t]*$/i
export function basicCredential(v) {
  const m = BASIC.exec(v)
  if (!m || m[1].length % 4) return null
  const b = Buffer.from(m[1], 'base64')
  return b.toString('base64') === m[1] ? b.toString('latin1') : null
}
const basicOf = (user, secret) => 'Basic ' + Buffer.from(`${user}:${secret}`, 'utf8').toString('base64')
// A body sent with Content-Encoding gzip, the only coding, as it decompresses; else null. Only one gzip member with no
// optional header field (as git writes it), its CRC and size right, nothing after it, and at most `max` bytes: what
// comes after a member, or a second one, some upstreams read and others drop, so the checks could not read it as all do.
export function gunzipped(headers, body, max) {
  const ce = headers.filter(([h]) => h.toLowerCase() === 'content-encoding').map(([, v]) => fieldText(v))
  if (ce.length !== 1 || ce[0] !== 'gzip') return null
  if (body.length < 18 || body[0] !== 0x1f || body[1] !== 0x8b || body[2] !== 8 || body[3] !== 0) return null
  try {
    const { buffer, engine } = inflateRawSync(body.subarray(10), { maxOutputLength: Math.max(1, max), info: true })
    const end = 10 + engine.bytesWritten
    if (buffer.length > max || end + 8 !== body.length || body.readUInt32LE(end) !== crc32(buffer) || body.readUInt32LE(end + 4) !== buffer.length) return null
    return buffer
  } catch { return null }
}

// Key policies are closed world like grant details (section 5.3): a member, a limit or a value the swap point does
// not know stops it from starting, so a typo can never turn an approval or a limit off.
const KEY_MEMBERS = new Set(['name', 'value', 'locations', 'site', 'actions', 'paths', 'deny_paths', 'withhold_fields', 'body_handles', 'limits', 'approval', 'always_ask', 'exp', 'note'])
// SigV4 query signing parameters. A request with any of them is refused: AWS takes one way of signing per request,
// and the swap point's signature would sit in a URL an upstream may echo back (section 5.2).
const QUERY_AUTH = /^x-amz-(?:algorithm|credential|date|expires|signedheaders|signature|security-token)$/i
const SITE_MEMBERS = new Set(['header', 'template', 'prefix', 'query', 'sigv4', 'mint', 'basic'])
const SIGV4_MEMBERS = ['access_key_id', 'region', 'service']
function keyPolicy(k) {
  const bad = Object.keys(k).filter(m => !KEY_MEMBERS.has(m))
  if (bad.length) throw new Error(`${k.name}: unknown member ${bad[0]}`)
  if (k.site !== undefined && (k.site === null || typeof k.site !== 'object' || Object.keys(k.site).some(m => !SITE_MEMBERS.has(m)) || (k.site.query !== undefined && (k.site.header !== undefined || k.site.template !== undefined || k.site.mint !== undefined)))) throw new Error(`${k.name}: bad site`)
  for (const m of ['header', 'template', 'prefix', 'query']) if (k.site?.[m] !== undefined && typeof k.site[m] !== 'string') throw new Error(`${k.name}: site.${m} is text`)
  // The header goes on after every STI-* header was dropped (section 7.4 step 11), so it cannot be one of them.
  if (k.site?.header !== undefined && (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(k.site.header) || /^sti-/i.test(k.site.header))) throw new Error(`${k.name}: site.header is the name of a header, not of an STI-* one`)
  if (k.site?.template !== undefined && k.site.template.split('{secret}').length !== 2) throw new Error(`${k.name}: the site template holds {secret} once`)
  // A SigV4 site is the whole site: the access key id (not secret), the region and the service it signs for.
  const v4 = k.site?.sigv4
  if (v4 !== undefined && (Object.keys(k.site).length !== 1 || typeof v4 !== 'object' || Object.keys(v4).length !== 3 || !SIGV4_MEMBERS.every(m => typeof v4[m] === 'string') ||
    !/^[A-Z0-9]{16,128}$/.test(v4.access_key_id) || !/^[a-z0-9-]{1,32}$/.test(v4.region) || !/^[a-z0-9-]{1,32}$/.test(v4.service))) throw new Error(`${k.name}: bad sigv4 site`)
  // A Basic site is the whole site: the username (not secret) the value is sent with.
  const basic = k.site?.basic
  if (basic !== undefined && (Object.keys(k.site).length !== 1 || typeof basic !== 'object' || basic === null || Object.keys(basic).length !== 1 || typeof basic.username !== 'string' ||
    !/^[\x20-\x39\x3b-\x7e]{1,256}$/.test(basic.username))) throw new Error(`${k.name}: bad basic site`)
  if (k.exp !== undefined && !Number.isSafeInteger(k.exp)) throw new Error(`${k.name}: exp is an integer`)
  if (k.note !== undefined && typeof k.note !== 'string') throw new Error(`${k.name}: note is text`)
  // `always_ask` (section 8.2): the user marked the key so that no pass answer approves it.
  if (k.always_ask !== undefined && typeof k.always_ask !== 'boolean') throw new Error(`${k.name}: always_ask is true or false`)
  // With no card to show (approval none) the mark would promise what it cannot keep.
  if (k.always_ask === true && (k.approval ?? 'none') === 'none') throw new Error(`${k.name}: always_ask needs approval writes or each`)
  // `withhold_fields` (section 7.5) is the key's own: names of JSON fields whose values its responses never show.
  if (k.withhold_fields !== undefined && !(Array.isArray(k.withhold_fields) && k.withhold_fields.length >= 1 && k.withhold_fields.length <= 64 && k.withhold_fields.every(f => typeof f === 'string' && FIELD_NAME.test(f)))) throw new Error(`${k.name}: withhold_fields is 1 to 64 field names`)
  // `body_handles` (section 7.4) is the key's own too: whether a request using it may carry handles in its body.
  if (k.body_handles !== undefined && k.body_handles !== 'refuse' && k.body_handles !== 'pass') throw new Error(`${k.name}: body_handles is "refuse" or "pass"`)
  // The rest is exactly a secret_use detail's rules.
  detail({ type: 'secret_use', identifier: k.name, locations: k.locations, actions: k.actions, paths: k.paths, deny_paths: k.deny_paths, limits: k.limits, approval: k.approval })
}

// What the approval card shows the user as the agent's words: no control, zero-width, bidi or tag character, 500 at most.
const UNSEEN_RUN = new RegExp(`[${UNSEEN}]+`, 'gu')
const plainWords = s => [...String(s).replace(UNSEEN_RUN, ' ')].slice(0, 500).join('')

// The hour is the wall-clock hour at `at` in `tz` (section 5.3), or in the swap point's local time without one. Across
// a DST change that is simply the hour the clock shows: a skipped hour never matches, a repeated one matches twice.
function withinHours(hours, at, tz) {
  const p = String(hours).split('-').map(Number)
  if (p.length !== 2 || p.some(n => !Number.isInteger(n) || n < 0 || n > 24) || p[0] === p[1]) return false
  const h = tz ? Number(zone(tz)?.formatToParts(at).find(x => x.type === 'hour')?.value ?? NaN) : at.getHours()
  return p[0] < p[1] ? h >= p[0] && h < p[1] : h >= p[0] || h < p[1]
}

// What a remembered read is tied to besides its card (section 8): the headers as they go upstream, which the card does not
// show. With one more or another one (`Sudo: root`, say) the same read can be answered as another user or with more in it,
// so it is asked again. Left out are the ones the swap point writes itself (the site's header, SigV4's four), the ones it
// never sends on, and those that only say which try or trace this is. Exact names, in no order.
const PER_REQUEST = new Set(['traceparent', 'tracestate', 'sentry-trace', 'x-request-id', 'x-stainless-retry-count'])
const SIGV4_WRITES = new Set(['authorization', 'x-amz-date', 'x-amz-content-sha256', 'x-amz-security-token'])
const NOT_SENT = /^(?:sti-.*|dpop|range|if-range|accept-encoding|accept-charset|proxy-authorization)$/
function headersHash(headers, site, siteHeader) {
  const lines = headers.map(([h, v]) => [h.toLowerCase(), v])
    .filter(([h]) => !NOT_SENT.test(h) && !PER_REQUEST.has(h) && !(site.sigv4 ? SIGV4_WRITES.has(h) : h === siteHeader?.toLowerCase()))
    .map(([h, v]) => `${h}:${v}\n`)
  return sha(lines.sort().join(''))
}

export class Gate {
  #keys = new Map()      // by name, each with its value
  #handles = new Map()   // { name, exp } by handle
  #recent = new Map()    // per-minute windows: request times by counter id, oldest first, never more than the limit
  #sent = new Map()      // quotas: { n: requests sent, until: when the counter can go (its grant link's expiry, ms) }
  #decisions = 0
  #pending = new Set()   // root grant (or local) and key of each card waiting for the user
  #remembered = new Map() // by digest, the headers sent on and, for a remote consumer, its holder key
  #names = new Map()     // the holder key behind each remote consumer name: { holder, root, until }
  #revoked = new Set()   // grant jti values
  #approvals = new Map() // approval jti values seen, with when
  #chains = new Map()    // verified grant chains by SHA-256, so a busy agent's chain is checked once, not per request
  #seq = {}              // highest statement seq accepted, by type

  // `approverKeys`: public P-256 keys of the user's devices (0.2). When set, an approval counts only as a signed
  // `sti-approval+jwt` from one of them. `handleTTL`: seconds a handle lives before `rotate` must mint a new one.
  // `publicURL`: where remote consumers reach this swap point; DPoP proofs must name it. Defaults to the audience.
  // `maxBody`: the largest request body taken, in bytes (section 7.1); a larger one gets 413 `too-large`.
  // `post(url, { headers, body })`: how minted sites (section 5.2) reach a token endpoint; returns { status, text }.
  constructor({ audience, publicURL = audience, keys, anchor = null, approver = null, approverKeys = [], handleTTL = 0, receipts, clock = () => new Date(), maxBody = 16 << 20, post = null }) {
    if (!Number.isInteger(maxBody) || maxBody < 1 << 20 || maxBody > 64 << 20) throw new Error('maxBody is 1 MiB to 64 MiB')
    Object.assign(this, { audience, publicURL, anchor, approver, approverKeys, handleTTL, receipts, clock, maxBody, proofs: new ProofChecker() })
    // Once device keys are in use, only signed approvals count, even if a later device list is empty: removing the
    // last device must never fall back to unsigned answers.
    this.signedOnly = approverKeys.length > 0
    for (const k of keys) {
      keyPolicy(k)
      if (typeof k.value !== 'string' || k.value.length < 8) throw new Error(`${k.name}: value missing or shorter than 8 characters`)
      // Two kinds of site (section 5.2): a header with a template, or one query parameter (Google's `key=`).
      // A minted site (section 5.2) is a header site whose secret is a token minted with the value; the manifest shows
      // only its kind.
      const site = k.site?.basic ? { basic: { username: k.site.basic.username } } : k.site?.sigv4 ? { sigv4: { region: k.site.sigv4.region, service: k.site.sigv4.service } }
        : k.site?.query ? { query: k.site.query, prefix: k.site.prefix ?? '' } : { header: 'Authorization', template: 'Bearer {secret}', prefix: '', ...k.site, ...(k.site?.mint ? { mint: { kind: k.site.mint?.kind } } : {}) }
      if (k.site?.mint !== undefined) mintPolicy(k.name, k.site.mint, k.value)
      if ((site.sigv4 || site.basic) && /[\x00-\x1f\x7f]/.test(k.value)) throw new Error(`${k.name}: a value holds a control character`)
      if (site.query !== undefined && !/^[A-Za-z0-9_.-]{1,64}$/.test(site.query)) throw new Error(`${k.name}: a query site names one plain parameter`)
      // A header carries no control character: CR or LF would start another header, and HTTP stacks that refuse them
      // would fail the request only after its receipt was written. A query site percent-encodes the value instead.
      if (site.query === undefined && !site.sigv4 && !site.basic && /[\x00-\x1f\x7f]/.test((site.mint ? '' : k.value) + site.template + site.prefix)) throw new Error(`${k.name}: a header-site value holds a control character`)
      if (!site.sigv4 && !site.basic && !/^(?:[A-Za-z0-9-]{0,15}[_-])?$/.test(site.prefix)) throw new Error(`${k.name}: a prefix is up to 16 letters, digits or -, the last one - or _`)
      // The search (section 7.4 step 3) must find the handle where this site puts it. One it does not find would go out
      // as it is, on a request no rule of the key has looked at.
      if (!site.sigv4 && !site.basic) {
        const h = mint(k.name), at = find(site.query !== undefined ? `/?${site.query}=${site.prefix}${h}` : site.template.replace('{secret}', () => site.prefix + h))
        if (at.length !== 1 || at[0].handle !== h) throw new Error(`${k.name}: a handle in this site would not be found; put no letter or digit next to {secret}`)
      }
      const key = { accessKeyId: k.site?.sigv4?.access_key_id, mint: k.site?.mint, minted: [], retired: [], approval: 'none', actions: [], paths: [], deny_paths: [], withhold_fields: [], limits: {}, ...Object.fromEntries(Object.entries(k).filter(([, v]) => v !== undefined)), site }
      this.#keys.set(k.name, key)
      if (key.mint) {
        if (!post) throw new Error(`${k.name}: a minted site needs a way to reach its token endpoint`)
        // A minted token, and a refresh token the endpoint rotated in, are scrubbed like the value from then on; the
        // last eight of each are kept for that (section 7.5), each in its own list: in one, a run of rotations pushed
        // out tokens that still work.
        key.minter = new Minter(key, { post, clock: this.clock, log: e => this.#log(e), onToken: ({ token, refresh }) => {
          key.minted = [...key.minted, token].slice(-8)
          if (refresh) { key.retired = [...key.retired, key.value].slice(-8); key.value = refresh }
          this.scrubber = new Scrubber(this.secrets())
        } })
      }
      this.rotate(k.name)
    }
    // What a swap point was told and has used outlives a restart (section 9). The log holds it, and the receipts
    // checked the log against its chain (and head) when they opened it.
    const started = this.clock().getTime() / 1000
    for (const e of receipts?.entries?.() ?? []) {
      // One against the key's quota for each `forward` receipt with its name.
      const k = e.decision === 'forward' && this.#keys.get(e.name)
      if (k?.limits?.quota > 0) this.#sent.set(e.name, { n: (this.#sent.get(e.name)?.n ?? 0) + 1, until: Infinity })
      // The custodian's statements, taken again in their order; one that is not by this custodian, or not for this
      // swap point, does not count.
      if (e.decision === 'statement') { let s = null; try { s = this.#readStatement(e.statement) } catch { /* another custodian's */ } if (s) this.#take(s) }
      // Approvals and proofs that could still be fresh are used up.
      if (typeof e.approval === 'string') { let c = {}; try { c = peekJWS(e.approval).claims } catch { /* not one: nothing to use up */ } if (c.exp > started) this.#approvals.set(c.jti, started * 1000) }
      if (typeof e.proof === 'string') { const at = Math.min(Date.parse(e.ts) / 1000, started); if (started - at <= this.proofs.remember) this.proofs.used(e.proof, at) }
    }
    this.scrubber = new Scrubber(this.secrets())
    // Signs receipt exports (section 9.1). On a Mac this key would live in the keychain next to the values.
    this.receiptSigner = newKey()
  }

  // Custodian statements (section 5.5): signed by the trust anchor, for this swap point, fresh, each type's `seq`
  // higher than the last one taken. A revocation list adds to the revoked set; a device list replaces the approver
  // keys. The statement is a line of the log, on the disk, before it counts, so a restart finds it there. Returns the
  // type taken; throws the reason otherwise, with `code` when it is not the statement's fault.
  statement(jws) {
    const s = this.#readStatement(jws)
    const now = this.clock().getTime() / 1000
    if (!(Math.abs(now - s.iat) <= 300)) throw new Error('statement is stale')
    if (s.seq <= (this.#seq[s.typ] ?? -Infinity)) throw new Error('statement is older than one already taken')
    try { this.receipts.write({ decision: 'statement', statement: jws }, { sync: true }) } catch { throw Object.assign(new Error('the statement could not be written down, so it was not taken; send it again'), { code: 'audit-failed' }) }
    this.#take(s)
    return s.typ
  }

  // Everything about a statement but its time and its place in the order. Closed world: a claim or a device member
  // this does not know refuses it (section 13).
  #readStatement(jws) {
    if (!this.anchor) throw new Error('this swap point has no custodian')
    const { header, claims } = verifyJWS(jws, this.anchor.jwk)
    const member = { 'sti-revocation+jwt': 'revoked', 'sti-devices+jwt': 'devices' }[header.typ]
    if (!member) throw new Error('not a custodian statement')
    if (claims.iss !== this.anchor.id || claims.aud !== this.audience) throw new Error('statement is for another swap point')
    if (Object.keys(claims).some(c => !['iss', 'aud', 'iat', 'seq', member].includes(c))) throw new Error('a statement with a claim it cannot have')
    if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.seq)) throw new Error('iat and seq are whole numbers')
    const list = claims[member]
    if (!Array.isArray(list)) throw new Error(`${member} is a list`)
    if (member === 'revoked') { if (list.some(j => typeof j !== 'string')) throw new Error('revoked is a list of jti') }
    else for (const d of list) {
      if (typeof d?.name !== 'string' || Object.keys(d).some(m => m !== 'name' && m !== 'jwk')) throw new Error('a device is a name and a jwk')
      publicKey(d.jwk)   // a point on P-256
    }
    return { typ: header.typ, iat: claims.iat, seq: claims.seq, [member]: list }
  }

  // Puts a statement into force. A device list also forgets the remembered approvals: the device that gave one may be the
  // one taken away.
  #take({ typ, seq, revoked, devices }) {
    for (const j of revoked ?? []) this.#revoked.add(j)
    if (devices) { this.approverKeys = devices.map(d => d.jwk); this.signedOnly = true; this.#remembered.clear() }
    this.#seq[typ] = seq
  }

  // A new handle for `name`; the old one stops working at once. Returns the new handle.
  rotate(name) {
    const k = this.#keys.get(name)
    if (!k) throw new Error(`no key ${name}`)
    if (k.handle) this.#handles.get(k.handle).rotated = true
    return this.#issue(k)
  }

  // A handle this swap point issued stays known, so an old one is answered for what it is: rotated, or expired.
  #issue(k) {
    const { name } = k
    k.handle = mint(name)
    k.handleExp = this.handleTTL > 0 ? Math.floor(this.clock().getTime() / 1000) + this.handleTTL : null
    this.#handles.set(k.handle, { name, exp: k.handleExp })
    return k.handle
  }

  // Revoking a grant link revokes every grant derived from it, at once.
  revoke(jti) { this.#revoked.add(jti) }

  // What any agent may read (Stand-in section 6): names, handles, where they go and the limits. Never a value.
  // Reading it mints a new handle for any key whose handle has expired.
  manifest() {
    const now = this.clock().getTime() / 1000
    for (const k of this.#keys.values()) if (k.handleExp && now >= k.handleExp) this.#issue(k)
    return {
      stand_in: '1.0', audience: this.audience, receipt_jwk: this.receiptSigner.jwk, max_body: this.maxBody,
      keys: [...this.#keys.values()].map(k => ({
        name: k.name, handle: k.handle, locations: k.locations, site: k.site, actions: k.actions, paths: k.paths,
        ...(k.deny_paths.length ? { deny_paths: k.deny_paths } : {}), ...(k.withhold_fields.length ? { withhold_fields: k.withhold_fields } : {}),
        ...(k.body_handles === 'pass' ? { body_handles: 'pass' } : {}), limits: k.limits, approval: k.approval, exposure: 'E0', ...(k.exp !== undefined ? { exp: k.exp } : {}), ...(k.handleExp ? { handle_exp: k.handleExp } : {}),
        ...(k.note ? { note: k.note } : {}),
        base_url: `${this.audience}/${k.locations[0].slice('https://'.length)}`,
      })),
    }
  }

  // The manifest a relay gives a remote consumer (section 6): only with a grant and a proof for
  // `GET {audience}/.well-known/stand-in`, and only the keys the grant's leaf names. Throws the reason otherwise.
  // `query`: what follows the path in the request, as it stands; the proof's rqh binds it.
  manifestFor({ grant, proof, query = '', contentType = '' }) {
    const now = this.clock().getTime() / 1000
    const leaf = this.#verified(grant, now)
    this.proofs.check(proof, { holder: leaf.cnf.jwk, method: 'GET', url: `${this.audience}/.well-known/stand-in${query}`, chain: grant, body: Buffer.alloc(0), contentType, now })
    const named = new Set(leaf.authorization_details.map(d => d.identifier))
    const m = this.manifest()
    return { ...m, keys: m.keys.filter(k => named.has(k.name)) }
  }

  secrets() { return [...this.#keys.values()].flatMap(k => [k.value, ...k.minted, ...k.retired].map(value => ({ name: k.name, value }))) }

  // What a forward still needs before it goes out: a minted site's token (section 5.2), minted now unless one is
  // still good for a minute. Throws when the token endpoint gives none; the caller answers 502 upstream.
  async prepare(forward) {
    if (!forward.mint) return forward
    const k = this.#keys.get(forward.name)
    const token = await k.minter.current(forward.receipt)
    return { ...forward, headers: [...forward.headers, [k.site.header, k.site.template.replace('{secret}', () => asBytes(token))]] }
  }

  // Every line but a statement (exactly as it was signed) goes through here. What an agent or a grant wrote is cleaned
  // of values first (section 9), and a host that is no host name is cut only then: a cut before could leave most of one.
  #log(entry) {
    const e = { ...entry }
    for (const m of ['method', 'host', 'path', 'consumer']) if (typeof e[m] === 'string') e[m] = this.scrubber.receiptText(e[m])
    // http_request raises a method to upper case, so a value typed there is one in any case.
    if (e.method?.length > 7 && this.scrubber.holdsAnyCase(e.method)) e.method = RECEIPT_WITHHELD
    if (typeof e.host === 'string') e.host = e.host.slice(0, 255)
    this.receipts.write(e)
  }

  // A line after the response (section 9): what the scrub found in the answer to forward receipt `of`. Not a
  // decision, so it counts against no quota; it is chained like every other line.
  notice({ of, name, notices }) { this.#log({ decision: 'notice', of, name, notices }) }

  // The words go to the agent and may repeat what it typed: cleaned like the receipt.
  #refuse(code, detail, ctx, retry) {
    detail = this.scrubber.receiptText(detail)
    try { this.#log({ ...ctx, decision: 'refuse', code }) } catch { /* the refusal stands either way */ }
    return refusal(code, detail, retry)
  }

  // Is there room for one more request this minute? Drops times older than a minute from the front; records nothing.
  #roomThisMinute(id, limit, now) {
    if (!(limit > 0)) return true
    const list = this.#recent.get(id) ?? []
    let old = 0
    while (old < list.length && now - list[old] >= 60_000) old++
    if (old) list.splice(0, old)
    this.#recent.set(id, list)
    return list.length < limit
  }

  // How many timestamps and counters the limits hold, for tests: it must not grow with the number of requests.
  counterEntries() { return this.#sent.size + [...this.#recent.values()].reduce((n, l) => n + l.length, 0) }

  // 0.2 signed approval: an ES256 JWS from one of the user's device keys over the card digest, for this swap point,
  // fresh and used once. Its claims decide; unsigned fields next to it count for nothing. Returns the answer or why not.
  #signedApproval(jws, now) {
    if (typeof jws !== 'string') return 'the approval is not signed'
    for (const jwk of this.approverKeys) {
      let v
      try { v = verifyJWS(jws, jwk) } catch { continue }
      const c = v.claims
      if (v.header.typ !== 'sti-approval+jwt' || !['allow', 'deny'].includes(c.decision)) return 'not an approval'
      if (c.aud !== this.audience) return 'the approval is for another swap point'
      if (!Number.isSafeInteger(c.iat) || !Number.isSafeInteger(c.exp) || !(Math.abs(now / 1000 - c.iat) <= 120) || c.exp - c.iat > 300) return 'the approval is stale'
      try { inTime(c, now / 1000) } catch { return 'the approval is stale' }
      // Oldest first, by insertion: stop at the first one still fresh instead of walking them all.
      for (const [j, t] of this.#approvals) { if (now - t <= 600_000) break; this.#approvals.delete(j) }
      if (typeof c.jti !== 'string' || !c.jti || this.#approvals.has(c.jti)) return 'the approval was already used'
      this.#approvals.set(c.jti, now)
      return { decision: c.decision, digest: c.digest, remember: c.remember, uses: c.uses }
    }
    return 'the approval is not signed by a device of the user'
  }

  // A chain verified before is reused until its earliest link expires. Revocation is still checked on every request,
  // against every link, so a cached chain stops the moment any of its links is revoked.
  #verified(chain, now) {
    const id = typeof chain === 'string' && chain.length <= 16384 ? sha(chain) : null
    let leaf = id && this.#chains.get(id)
    if (!leaf || !(leaf.until > now)) {
      leaf = verifyChain(chain, { anchor: this.anchor, audience: this.audience, revoked: this.#revoked, now })
      leaf.until = Math.min(...leaf.links.map(l => l.exp))
      if (this.#chains.size >= 1024) this.#chains.delete(this.#chains.keys().next().value)
      if (id) this.#chains.set(id, leaf)
    }
    if (leaf.links.some(l => this.#revoked.has(l.jti))) throw new Error('grant revoked')
    return leaf
  }

  // req: { method, host, path, headers: [[name, value]], body: Buffer, reason?, remote?: { grant, proof, url }, gone? }
  // `gone()` says whether the client stopped waiting for the answer (section 8).
  // Counters for expired grant links, empty minute windows and lapsed remembered reads are dropped every 1024
  // decisions, so a long-running relay holds state for live grants only. A key's own quota stays for the process.
  #sweep(now) {
    for (const [id, c] of this.#sent) if (c.until <= now) this.#sent.delete(id)
    for (const [id, l] of this.#recent) if (!l.length || now - l.at(-1) >= 60_000) this.#recent.delete(id)
    for (const [d, r] of this.#remembered) if (!(r.until > now) || !(r.uses > 0)) this.#remembered.delete(d)
    for (const [c, n] of this.#names) if (!(n.until > now)) this.#names.delete(c)
  }

  // A remote consumer's name is its leaf's `sub` and `jti`, and a holder writes both itself in a grant it derives. So a
  // name belongs to the holder key it came with first: with another key it is refused, or an agent could take the name of
  // one the user trusts, and with it that one's place on the card, in the receipts and in a pass (section 5.4). A name
  // the custodian gave (a root) wins over one a holder took. Kept while the grant lives, and four hours, the life of a
  // pass, after a card with it was answered.
  #claim(consumer, leaf, now) {
    const holder = thumbprint(leaf.cnf.jwk), root = leaf.links.length === 1, had = this.#names.get(consumer)
    if (had && had.until > now && had.holder !== holder && (had.root || !root)) throw new Error('another holder has a grant with this sub and jti')
    const same = had?.holder === holder
    this.#names.set(consumer, { holder, root: root || (same && had.root), until: Math.max(leaf.exp * 1000, same ? had.until : 0) })
    return consumer
  }

  // Asks the approver about one card. Returns a refusal, or null when the user approved this digest. The answer can
  // take minutes, so it is judged by the clock at the time it comes.
  async #ask(card, digest, rememberAs, method, ctx, alwaysAsk) {
    let answer = this.approver ? await this.approver({ ...card, digest }) : null
    const now = this.clock().getTime(), named = this.#names.get(ctx.consumer)
    if (named) named.until = Math.max(named.until, now + 4 * 3600_000)
    if (!answer) return this.#refuse('approval-timeout', 'no answer from the user', ctx)
    if (this.signedOnly || this.approverKeys.length) {
      const signed = this.#signedApproval(answer.jws, now)
      if (typeof signed === 'string') return this.#refuse('approval-denied', signed, ctx)
      // On the receipt whatever it says: its jti is used up, and a restart reads that from the log (section 9).
      ctx.approval = answer.jws
      answer = signed
    }
    if (answer.decision === 'deny') return this.#refuse('approval-denied', 'the user did not approve this request', ctx)
    if (answer.decision !== 'allow') return this.#refuse('approval-timeout', 'no answer from the user', ctx)
    if (answer.digest !== digest) return this.#refuse('approval-denied', 'the approval was for another request', ctx)
    // Section 8.2: an unsigned answer may name the pass (16 lowercase hex digits) that gave it. A pass never approves
    // an "always ask" key, and its answer is never remembered, so a pass revoked at the approver stops the next request.
    // No answer for an "always ask" key is remembered either.
    const pass = typeof answer.pass === 'string' && /^[0-9a-f]{16}$/.test(answer.pass) ? answer.pass : undefined
    if (pass && alwaysAsk) return this.#refuse('approval-denied', 'a pass cannot approve a key marked always ask', ctx)
    if (pass) ctx.pass = pass
    ctx.approved = digest
    // Writes are approved once. A remembered read is this method and path only, an hour and 20 uses at most; an answer
    // whose `remember` or `uses` is not a whole number is not remembered.
    const { remember, uses = 20 } = answer
    if (SAFE.has(method) && Number.isSafeInteger(remember) && remember > 0 && Number.isSafeInteger(uses) && !pass && !alwaysAsk) this.#remembered.set(rememberAs, { until: now + Math.min(remember, 3600) * 1000, uses: Math.min(uses, 20) - 1 })
    return null
  }

  // What can change while a card is open, looked at again when the answer is in and before the receipt (section 8): the
  // request goes out under what is in force then (G10). The proof was fresh and used when the request came, and the
  // limits have counted it, so neither is asked twice. First whether the client still waits: one that left sees no
  // answer and asks again, and the user would approve the same write twice. Returns a refusal, or null.
  #changed(gone, h, k, leaf, budgets, ctx) {
    const at = this.clock(), now = at.getTime() / 1000
    if (gone?.()) return this.#refuse('approval-timeout', 'the client left while the card was open, so nothing was sent', ctx)
    if (leaf?.links.some(l => this.#revoked.has(l.jti))) return this.#refuse('consumer-proof', 'the grant was revoked while the card was open', ctx)
    if (leaf && !(leaf.until > now)) return this.#refuse('consumer-proof', 'the grant ran out while the card was open', ctx)
    if (h.exp && now >= h.exp) return this.#refuse('expired', `this handle for ${k.name} expired while the card was open; read the manifest again`, ctx)
    if (h.rotated) return this.#refuse('unknown-handle', 'the handle was rotated while the card was open', ctx)
    if (k.exp !== undefined && now >= k.exp) return this.#refuse('expired', `${k.name} expired while the card was open`, ctx)
    for (const [lim] of budgets) if (lim.hours && !withinHours(lim.hours, at, lim.tz)) return this.#refuse('outside-hours', `${k.name} only between ${lim.hours} ${lim.tz ?? 'local time'}`, ctx)
    return null
  }

  // Gives back what a request that never went out took from its limits.
  #refund(budgets, now) {
    for (const [lim, id] of budgets) {
      if (lim.per_minute > 0) { const l = this.#recent.get(id), i = l?.lastIndexOf(now) ?? -1; if (i >= 0) l.splice(i, 1) }
      if (lim.quota > 0) { const c = this.#sent.get(id); if (c) c.n-- }
    }
  }

  async decide(req) {
    const at = this.clock(), now = at.getTime()
    if ((++this.#decisions & 1023) === 0) this.#sweep(now)
    const method = req.method.toUpperCase(), body = req.body ?? Buffer.alloc(0)
    const host = normalizeHost(req.host), hash = sha(body)
    const ctx = { method, host: host ?? String(req.host), path: String(req.path), consumer: req.remote ? 'remote' : 'local', exposure: 'E0', body_sha256: hash }
    // A host no key is bound to can be a value the agent typed, in lower case by now, or the part of one before its
    // first `/`: neither member of the receipt says it then (section 9).
    const bound = host !== null && [...this.#keys.values()].some(k => k.locations.includes(`https://${host}`))
    if (!bound && this.scrubber.holdsAnyCase(String(req.host) + String(req.path))) ctx.host = ctx.path = RECEIPT_WITHHELD
    if (!host) return this.#refuse('bad-host', 'the host is not a plain DNS name', ctx)
    const origin = `https://${host}`
    // TRACE echoes the request, value and all; CONNECT opens a tunnel no rule can see into; a body on GET or HEAD has
    // no meaning (RFC 9110 9.3.1) and is how requests get smuggled past a server that ignores it.
    if (method === 'TRACE' || method === 'CONNECT') return this.#refuse('bad-request', 'TRACE and CONNECT are not forwarded', ctx)
    // An upgrade (WebSocket, h2c) turns the connection into a stream no rule or scrub sees into.
    if (req.upgrade) return this.#refuse('bad-request', 'an upgrade is not forwarded', ctx)
    if ((method === 'GET' || method === 'HEAD') && body.length) return this.#refuse('bad-request', `a ${method} request has no body`, ctx)
    if (req.headers.filter(([h]) => h.toLowerCase() === 'content-type').length > 1) return this.#refuse('bad-request', 'Content-Type is sent more than once', ctx)
    if (!exactTarget(origin, req.path)) return this.#refuse('path-not-plain', 'the target must start with / and survive URL parsing unchanged', ctx)
    if (!bound) return this.#refuse('host-not-bound', `${ctx.host} is not bound to any key`, ctx)

    // A handle belongs in exactly one place, the site of its key. Anywhere else, something is steering the request;
    // in the body only when the one handle in the headers and target is a key's whose body_handles is "pass" (an
    // agent's own transcript, sent back each turn), and then those go out as they are.
    const placed = req.headers.flatMap(([h, v]) => [...find(v), ...find(basicCredential(v) ?? '')].map(f => ({ header: h, value: v, ...f })))
    const inURL = find(req.path)
    // A gzip body is read as it decompresses, here and at step 7; it goes upstream as it was sent.
    const plain = gunzipped(req.headers, body, this.maxBody)
    const bodyHandles = find((plain ?? body).toString('utf8')).length
    if (bodyHandles) {
      const one = placed.length + inURL.length === 1 ? (placed[0] ?? inURL[0]).handle : null
      if (!one || this.#keys.get(this.#handles.get(one)?.name)?.body_handles !== 'pass') return this.#refuse('handle-outside-site', 'a handle is in the body', ctx)
    }
    if (placed.length + inURL.length > 1) return this.#refuse('one-handle', 'one handle per request', ctx)
    if (inURL.length) {
      // In the URL only as one whole query parameter, and only for a key whose site is that parameter.
      const [pathPart, query = ''] = req.path.split(/\?(.*)/s)
      const params = query.split('&'), at = params.findIndex(x => find(x).length)
      const qk = this.#keys.get(this.#handles.get(inURL[0].handle)?.name)
      if (!qk?.site.query || find(pathPart).length || at < 0) return this.#refuse('handle-outside-site', 'a handle is in the URL', ctx)
      placed.push({ query: true, param: params[at], at, params, pathPart, ...inURL[0] })
    }

    let leaf = null
    if (req.remote) {
      try {
        if (!req.remote.grant || !req.remote.proof) throw new Error('this request needs one STI-Grant and one DPoP header')
        leaf = this.#verified(req.remote.grant, now / 1000)
        // The URL the proof must name is the gate's own, built from what it checked, never one the caller passes.
        const contentType = req.headers.find(([h]) => h.toLowerCase() === 'content-type')?.[1] ?? ''
        ctx.proof = this.proofs.check(req.remote.proof, { holder: leaf.cnf.jwk, method, url: `${this.publicURL}/${host}${req.path}`, chain: req.remote.grant, body, contentType, now: now / 1000 })
        ctx.consumer = this.#claim(`grant:${leaf.sub}:${leaf.jti}`, leaf, now)
      } catch (e) { return this.#refuse('consumer-proof', e.message, ctx) }
    }
    if (!placed.length) {
      // Nothing to attach. A remote consumer may not use the swap point as an open proxy even to bound hosts.
      if (leaf) return this.#refuse('out-of-grant', 'a remote request must use a handle', ctx)
      this.#log({ ...ctx, decision: 'forward' })
      return { forward: { url: origin + req.path, headers: req.headers.filter(([h]) => !/^(?:sti-.*|dpop)$/i.test(h)), name: null, receipt: this.receipts.n - 1 } }
    }

    const p = placed[0]
    const h = this.#handles.get(p.handle)
    const name = h?.name
    const k = name && !h.rotated && this.#keys.get(name)
    if (!k) return this.#refuse('unknown-handle', 'this swap point did not issue that handle, or it was rotated', ctx)
    ctx.name = name
    if (h.exp && now / 1000 >= h.exp) return this.#refuse('expired', `this handle for ${name} expired; read the manifest again`, ctx)
    if (k.site.query !== undefined) {
      if (!p.query) return this.#refuse('handle-outside-site', `${name} goes only in the query parameter ${k.site.query}`, ctx)
      if (p.param !== `${k.site.query}=${k.site.prefix}${k.handle}`) return this.#refuse('site-shape', `the query must hold exactly ${k.site.query}=<handle>`, ctx)
      // One parameter of that name, in any spelling an upstream may decode to it: with a second one, which the upstream
      // reads is up to the upstream.
      if (p.params.filter(x => decodeName(x.split('=', 1)[0]) === k.site.query).length !== 1) return this.#refuse('site-shape', `the query holds ${k.site.query} more than once`, ctx)
    } else if (k.site.sigv4) {
      // The handle stands as the access key id in the agent's own SigV4 Authorization; its signature is not checked
      // (the agent signed with a made-up secret) and is replaced (section 5.2).
      const { region, service } = k.site.sigv4
      if (p.query || p.header.toLowerCase() !== 'authorization') return this.#refuse('handle-outside-site', `${name} goes only in Authorization, as the SigV4 access key id`, ctx)
      const m = p.value.match(AGENT_AUTH)
      if (!m || m[1] !== k.handle || m[3] !== region || m[4] !== service) return this.#refuse('site-shape', `Authorization must be AWS4-HMAC-SHA256 with the handle as the access key id, for ${region} and ${service}`, ctx)
      if (req.headers.filter(([x]) => x.toLowerCase() === 'authorization').length !== 1) return this.#refuse('site-shape', 'Authorization is sent more than once', ctx)
      if (req.headers.some(([x]) => x.toLowerCase() === 'x-amz-security-token')) return this.#refuse('site-shape', 'no session token: the swap point signs with its own key', ctx)
      if (req.headers.some(([x, v]) => x.toLowerCase() === 'x-amz-content-sha256' && /^streaming-/i.test(fieldText(v)))) return this.#refuse('encoded-body', 'a chunk-signed body cannot be signed again; send the body whole', ctx)
      // AWS reads a signed header as ASCII (S3 metadata too): a byte past it is trimmed and hashed one way here, another there.
      if (req.headers.some(([x, v]) => /^(?:x-amz-|content-type$|content-md5$)/i.test(x) && /[^\t\x20-\x7e]/.test(v))) return this.#refuse('site-shape', 'a header the swap point signs holds printable ASCII only', ctx)
      if (!canonicalTarget(req.path)) return this.#refuse('site-shape', 'a SigV4 target is URI-encoded as AWS reads it: letters, digits and -._~ plain, every other byte %XX in upper case', ctx)
      if ((req.path.split(/\?(.*)/s)[1] ?? '').split('&').some(x => QUERY_AUTH.test(x.split('=')[0]))) return this.#refuse('site-shape', 'a SigV4 request is signed in Authorization only, never in the query (no presigned URL)', ctx)
    } else if (k.site.basic) {
      if (p.query || p.header.toLowerCase() !== 'authorization') return this.#refuse('handle-outside-site', `${name} goes only in Authorization, as a Basic login`, ctx)
      if (p.value !== basicOf(k.site.basic.username, k.handle)) return this.#refuse('site-shape', `Authorization must be exactly Basic and the base64 of ${k.site.basic.username}:<handle>`, ctx)
      if (req.headers.filter(([x]) => x.toLowerCase() === 'authorization').length !== 1) return this.#refuse('site-shape', 'Authorization is sent more than once', ctx)
    } else {
      if (p.query || p.header.toLowerCase() !== k.site.header.toLowerCase()) return this.#refuse('handle-outside-site', `${name} goes only in ${k.site.header}`, ctx)
      if (p.value !== k.site.template.replace('{secret}', () => k.site.prefix + k.handle)) return this.#refuse('site-shape', `${k.site.header} must be exactly ${k.site.template}`, ctx)
      if (req.headers.filter(([x]) => x.toLowerCase() === k.site.header.toLowerCase()).length !== 1) return this.#refuse('site-shape', `${k.site.header} is sent more than once`, ctx)
    }
    if (!k.locations.includes(origin)) return this.#refuse('not-bound-here', `${name} is not bound to ${host}`, ctx)
    if (k.exp !== undefined && now / 1000 >= k.exp) return this.#refuse('expired', `${name} expired`, ctx)
    const pathOnly = req.path.split('?')[0]
    if ((k.paths.length || k.deny_paths.length || k.site.sigv4 || leaf) && !plainPath(pathOnly)) return this.#refuse('path-not-plain', 'dot segment, encoded dot or slash, or //', ctx)
    if (rewritesPath(req.headers)) return this.#refuse('path-not-plain', 'a header that rewrites the path upstream (X-Original-URL, say)', ctx)
    if (k.actions.length && !k.actions.includes(method)) return this.#refuse('out-of-scope', `${name} does not allow this method`, ctx)
    // A Basic site takes one gzip coding (git compresses its fetch requests), read as it decompresses.
    const gz = k.site.basic && plain !== null
    if (encodedBody(gz ? req.headers.filter(([h]) => h.toLowerCase() !== 'content-encoding') : req.headers)) return this.#refuse('encoded-body', 'a request with a handle sends its body uncompressed, in UTF-8', ctx)
    if (overridesMethod(req.headers, req.path, gz ? plain : body)) return this.#refuse('method-override', 'method override headers or fields', ctx)
    if (k.paths.length && !k.paths.some(q => under(pathOnly, q))) return this.#refuse('out-of-scope', `${name} does not allow this path`, ctx)
    if (denied(pathOnly, k.deny_paths)) return this.#refuse('out-of-scope', `${name} may never be used on this path`, ctx)

    // The grant only narrows what the custodian's own policy for the key already allows.
    // Every link must allow the request, and every link's limits count it: children share their parents' budget,
    // so ten sub-agents with a quota of 10 each still spend at most the parent's quota between them.
    const linked = []
    if (leaf) {
      for (const link of leaf.links) {
        // Every detail of the link that allows the request applies, not the first: its limits count and the strictest
        // approval wins, so the order of the details never decides anything.
        const lds = allowing(link, { name, origin, method, path: pathOnly })
        if (!lds.length) return this.#refuse('out-of-grant', `the grant does not allow this request with ${name}`, ctx)
        for (const [ld, i] of lds) linked.push([ld, `${link.link_sha256}:${i}`, link.exp * 1000])
      }
    }
    // All counters are checked first and charged together, so a request refused by one link spends no other budget.
    const budgets = [[k.limits, name, Infinity], ...linked.map(([ld, jti, until]) => [ld.limits, `${jti}:${name}`, until])]
    for (const [lim, id] of budgets) {
      if (lim.hours && !withinHours(lim.hours, at, lim.tz)) return this.#refuse('outside-hours', `${name} only between ${lim.hours} ${lim.tz ?? 'local time'}`, ctx)
      if (!this.#roomThisMinute(id, lim.per_minute, now)) return this.#refuse('rate-limited', `${name} rate limit`, ctx, Math.max(1, Math.ceil((this.#recent.get(id)[0] + 60_000 - now) / 1000)))
      // A quota comes back only with a new key or grant; an hour keeps an agent that waits from asking all day.
      if (lim.quota > 0 && (this.#sent.get(id)?.n ?? 0) >= lim.quota) return this.#refuse('quota', `${name} used its quota`, ctx, 3600)
    }
    for (const [lim, id, until] of budgets) {
      if (lim.per_minute > 0) this.#recent.get(id).push(now)
      if (lim.quota > 0) this.#sent.set(id, { n: (this.#sent.get(id)?.n ?? 0) + 1, until })
    }

    // Approval is bound to this one request: the approver signs off the digest it was shown, nothing wider.
    const ranks = ['none', 'writes', 'each']
    const need = ranks[Math.max(ranks.indexOf(k.approval), ...linked.map(([ld]) => ranks.indexOf(ld.approval)))]
    if (need === 'each' || (need === 'writes' && !SAFE.has(method))) {
      const card = {
        // `path` is the whole target, query included: `?amount=999999` is part of what the user approves.
        name, consumer: ctx.consumer, method, origin, path: req.path, body_sha256: hash, body_bytes: body.length,
        agent_says: req.reason ? plainWords(req.reason) : null, exposure: 'E0',
      }
      const digest = sha(JSON.stringify([card.name, card.consumer, card.method, card.origin, card.path, card.body_sha256]))
      const rememberAs = SAFE.has(method) ? `${digest} ${headersHash(req.headers, k.site, p.header)} ${leaf ? thumbprint(leaf.cnf.jwk) : 'local'}` : null, rem = this.#remembered.get(rememberAs)
      if (SAFE.has(method) && rem && rem.until > now && rem.uses > 0) rem.uses--
      else {
        // One card at a time per root grant (or for all local agents) and key (section 8): an agent cannot bury the user
        // in cards hoping one is approved without reading, nor by deriving a grant for each. A request that is not
        // approved gives its place in the limits back.
        const slot = `${leaf ? leaf.links[0].link_sha256 : 'local'}\n${name}`
        if (this.#pending.has(slot)) { this.#refund(budgets, now); return this.#refuse('approval-timeout', `a card for ${name} is already waiting for the user`, ctx) }
        this.#pending.add(slot)
        let refused
        try { refused = await this.#ask(card, digest, rememberAs, method, ctx, k.always_ask === true) ?? this.#changed(req.gone, h, k, leaf, budgets, ctx) } finally { this.#pending.delete(slot) }
        if (refused) { this.#refund(budgets, now); return refused }
      }
      ctx.approved = digest
    }

    try { this.#log({ ...ctx, decision: 'forward', ...(bodyHandles ? { body_handles: bodyHandles } : {}) }) } catch { this.#refund(budgets, now); return refusal('audit-failed', 'the receipt could not be written, so nothing was sent') }
    // A request that carries a value asks for the whole response: with Range, a reflecting upstream could hand the
    // value back a few bytes at a time, no piece holding a form the scrub knows.
    const kept = req.headers.filter(([h]) => !/^(?:sti-.*|dpop|range|if-range)$/i.test(h))
    if (p.query) {
      const params = [...p.params]
      params[p.at] = `${k.site.query}=${encodeURIComponent(k.value)}`
      return { forward: { url: `${origin}${p.pathPart}?${params.join('&')}`, headers: kept, name, fields: k.withhold_fields, receipt: this.receipts.n - 1 } }
    }
    if (k.site.sigv4) {
      // Signed again with the real key: the agent's date, payload hash and token go; S3 (and any request that had one)
      // gets the payload hash header; host, content-type, content-md5 and every x-amz-* header are signed.
      const { region, service } = k.site.sigv4
      const hs = kept.filter(([h]) => !SIGV4_WRITES.has(h.toLowerCase()))
      if (S3_FAMILY.has(service) || kept.some(([h]) => h.toLowerCase() === 'x-amz-content-sha256')) hs.push(['X-Amz-Content-SHA256', hash])
      const when = amzDate(this.clock())   // now: a card may have been open for minutes
      hs.push(['X-Amz-Date', when])
      const sign = hs.map(([h]) => h.toLowerCase()).filter(l => l.startsWith('x-amz-') || l === 'content-type' || l === 'content-md5')
      hs.push(['Authorization', signV4({ method, host: new URL(origin).host, target: req.path, headers: hs, body, accessKeyId: k.accessKeyId, secret: k.value, region, service, amzDate: when, sign })])
      return { forward: { url: origin + req.path, headers: hs, name, fields: k.withhold_fields, receipt: this.receipts.n - 1 } }
    }
    const headers = kept.filter(([h]) => h.toLowerCase() !== p.header.toLowerCase())
    if (k.site.basic) {
      headers.push(['Authorization', basicOf(k.site.basic.username, k.value)])
      return { forward: { url: origin + req.path, headers, name, fields: k.withhold_fields, receipt: this.receipts.n - 1 } }
    }
    if (k.mint) return { forward: { url: origin + req.path, headers, name, fields: k.withhold_fields, receipt: this.receipts.n - 1, mint: true } }
    // A function, not a string: a value holding `$&` or `` $` `` must not be expanded by String.replace.
    headers.push([k.site.header, k.site.template.replace('{secret}', () => asBytes(k.value))])
    return { forward: { url: origin + req.path, headers, name, fields: k.withhold_fields, receipt: this.receipts.n - 1 } }
  }
}
