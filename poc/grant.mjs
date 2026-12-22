// Use grants (Stand-in section 5.3): what a consumer far from the custodian may do with a key, as RFC 9396
// authorization_details of type "secret_use", in an ES256 JWS bound to the holder's key. A holder can narrow a grant
// offline for a sub-agent (the shape of draft-niyikiza-oauth-attenuating-agent-tokens); it can never widen one.
import { signJWS, verifyJWS, peekJWS, thumbprint, sha256u, publicKey, inTime } from './jose.mjs'
import { randomUUID } from 'node:crypto'

export const TYP = 'sti-grant+jwt'
const MAX_LINKS = 5, MAX_BYTES = 16384
const APPROVAL = ['none', 'writes', 'each']
const tpURI = jwk => `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${thumbprint(jwk)}`

const KNOWN = new Set(['type', 'identifier', 'locations', 'actions', 'paths', 'deny_paths', 'limits', 'approval'])
const LIMITS = new Set(['per_minute', 'quota', 'hours', 'tz'])

// Lowercase, no trailing dots, ASCII letters, digits, dots and dashes only, optional port 1 to 65535. null = refuse.
// ASCII is checked before lowercasing: JavaScript lowercases the Kelvin sign U+212A to "k".
export function normalizeHost(raw) {
  const m = /^([A-Za-z0-9.-]+)(:[1-9][0-9]{0,4})?$/.exec(String(raw))
  if (!m || Number(m[2]?.slice(1) ?? 1) > 65535) return null
  let end = m[1].length
  while (end > 0 && m[1][end - 1] === '.') end--
  const h = m[1].slice(0, end).toLowerCase()
  return !h || h.startsWith('.') || h.includes('..') ? null : h + (m[2] ?? '')
}
// A location (section 5.3): `https://` and a host exactly as the swap point writes one, with no path and no default port.
const isLocation = l => typeof l === 'string' && l.startsWith('https://') && normalizeHost(l.slice(8)) === l.slice(8) && !l.endsWith(':443')
const listOf = (v, ok) => Array.isArray(v) && v.every(ok)

// Closed world: a member this version does not know is refused, never ignored, so nobody can smuggle in a widening, and
// so is a value outside the rules: another reader could take it another way.
export function detail(d) {
  if (d === null || typeof d !== 'object' || Array.isArray(d)) throw new Error('a secret_use detail is an object')
  const { type, identifier, locations, actions = [], paths = [], deny_paths = [], limits = {}, approval = 'none' } = d
  if (limits === null || typeof limits !== 'object' || Array.isArray(limits)) throw new Error('limits is an object')
  if (Object.keys(d).some(k => !KNOWN.has(k)) || Object.keys(limits).some(k => !LIMITS.has(k))) throw new Error('unknown member in a secret_use detail')
  if (type !== 'secret_use') throw new Error('not a secret_use detail')
  if (typeof identifier !== 'string' || !identifier) throw new Error('a secret_use detail names its key (identifier)')
  if (!listOf(locations, isLocation) || !locations.length) throw new Error('locations is one or more https origins: lowercase host, no path, no default port')
  if (!listOf(actions, a => typeof a === 'string' && /^[A-Z]+$/.test(a))) throw new Error('actions is a list of methods in upper case')
  if (!listOf(paths, x => typeof x === 'string' && /^\/[\x21-\x7e]*$/.test(x))) throw new Error('paths is a list of paths that start with /, in printable ASCII')
  if (!listOf(deny_paths, denyPattern) || deny_paths.length > 64) throw new Error('deny_paths is a list of up to 64 plain paths, * only as a whole segment')
  if (!APPROVAL.includes(approval)) throw new Error('approval is none, writes or each')
  const out = { type, identifier, locations: [...locations], actions: [...actions], paths: [...paths], deny_paths: [...deny_paths], limits: { ...limits }, approval }
  // A limit is a positive integer: 0 would read as "no limit" in one implementation and "nothing" in another.
  for (const m of ['per_minute', 'quota']) if (m in out.limits && !(Number.isSafeInteger(out.limits[m]) && out.limits[m] > 0)) throw new Error(`${m} is a positive integer`)
  if ('hours' in out.limits) {
    const h = String(out.limits.hours).match(/^(\d{2})-(\d{2})$/)
    if (typeof out.limits.hours !== 'string' || !h || +h[1] > 24 || +h[2] > 24 || +h[1] === +h[2]) throw new Error('hours is "HH-HH", 0 to 24, start and end different')
  }
  if ('tz' in out.limits && !('hours' in out.limits && zone(out.limits.tz))) throw new Error('tz is an IANA time zone name, and only with hours')
  return out
}
const made = d => detail({ type: 'secret_use', ...d })

// `sub` and `jti` name the consumer on the approval card and in receipts (sections 8 and 9), so they hold nothing a
// person cannot see there: no control, zero-width, bidi or tag character. Cleaning such a name instead would make two
// consumers one.
export const UNSEEN = '\\u0000-\\u001f\\u007f-\\u009f\\u061c\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\ufeff\\u{e0000}-\\u{e007f}'
const HAS_UNSEEN = new RegExp(`[${UNSEEN}]`, 'u')
const isName = (s, max) => typeof s === 'string' && s !== '' && s.length <= 2 * max && [...s].length <= max && s.isWellFormed() && !HAS_UNSEEN.test(s)

// A time zone for `hours` (section 5.3): an IANA name as the database spells it, letter case included ("UTC",
// "Europe/Belgrade"). Intl takes any case and some aliases, so a name counts only if Intl gives it back unchanged or
// lists it. The formatter is kept: it is what `hours` reads the hour with.
const zones = new Map()
export function zone(tz) {
  if (typeof tz !== 'string' || !/^[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+)*$/.test(tz)) return null
  if (!zones.has(tz)) {
    let f = null
    try {
      const g = new Intl.DateTimeFormat('en-US', { timeZone: tz, hour: 'numeric', hourCycle: 'h23' })
      if (g.resolvedOptions().timeZone === tz || Intl.supportedValuesOf('timeZone').includes(tz)) f = g
    } catch { /* not a zone */ }
    zones.set(tz, f)
  }
  return zones.get(tz)
}

// Path scopes match whole segments: "/user" covers "/user" and "/user/repos", never "/users/someone". A scope that
// ends in "/" covers what is below it.
export const under = (path, scope) => path === scope || path.startsWith(scope.endsWith('/') ? scope : scope + '/')

// Deny paths (section 5.3) are compared the way an upstream might read the path, not byte for byte: each segment
// percent-decoded as UTF-8, cut at its first `;` (a matrix parameter), with A to Z in lower case (ASCII only, so every
// implementation lowers the same way). So `/User/%54okens;x` is under the deny path `/user/tokens`. A `*` segment
// stands for any one segment. A segment that does not decode matches any segment of a deny path: how the upstream
// reads it is anyone's guess. A format suffix on the last segment is cut too (`unsuffixed`). Callers check the path is plain first (no dot segment, no encoded dot, slash or percent,
// no `//`).
const denyPattern = x => typeof x === 'string' && x.length <= 1024 && /^[\x21-\x7e]+$/.test(x) && x.startsWith('/') && plainPathShape(x) && !/[%;?#]/.test(x) &&
  x.split('/').every(s => s === '*' || !s.includes('*'))
const plainPathShape = x => !x.includes('//') && !x.split('/').some(s => s === '.' || s === '..')
const segments = p => p.split('?')[0].split('/').filter(Boolean)
const lower = s => s.replace(/[A-Z]+/g, m => m.toLowerCase())
// White space as Java's Character.isWhitespace has it: Spring MVC trimmed it from each segment and dropped
// a segment left empty (CVE-2016-5007), so `/v1/tokens%20` and `/v1/%20/tokens` were `/v1/tokens` there.
const JAVA_WS = '[\\t\\n\\v\\f\\r\\x1c-\\x20\\u1680\\u2000-\\u2006\\u2008-\\u200a\\u2028\\u2029\\u205f\\u3000]'
const trimWS = s => s.replace(new RegExp(`^${JAVA_WS}+|${JAVA_WS}+$`, 'gu'), '')
function readSegment(s) { try { return lower(trimWS(decodeURIComponent(s).split(';')[0])) } catch { return null } }
const matches = (pat, segs) => pat.length <= segs.length && pat.every((x, i) => x === '*' || segs[i] === null || segs[i] === x)
// The path is also read with its last segment cut at its first `.`, when something is left before it: a format suffix,
// which Rails routes to the same action (`/v1/tokens.json` is `/v1/tokens`) and Spring MVC before 5.3 matched by default.
const unsuffixed = segs => { const t = segs.at(-1), i = t?.indexOf('.') ?? -1, c = i > 0 ? trimWS(t.slice(0, i)) : ''; return c ? [...segs.slice(0, -1), c] : null }
export const denied = (path, deny) => {
  if (!deny.length) return false
  const segs = segments(path).map(readSegment).filter(x => x !== ''), cut = unsuffixed(segs)
  return deny.some(x => { const pat = segments(lower(x)); return matches(pat, segs) || (cut !== null && matches(pat, cut)) })
}
// Does deny path `c` deny at least what `p` denies? A `*` in `c` covers anything in `p`; a name covers only itself.
const denyCovers = (c, p) => { const a = segments(lower(c)), b = segments(lower(p)); return a.length <= b.length && a.every((x, i) => x === '*' || x === b[i]) }

function limitOK(p, c) {
  if (!(p > 0)) return true
  return c > 0 && c <= p
}

// Is `c` (child) equal to or narrower than `p` (parent)? Both are normalised details.
export function narrower(p, c) {
  if (c.identifier !== p.identifier) return false
  if (!c.locations.length || !c.locations.every(l => p.locations.includes(l))) return false
  if (p.actions.length && (!c.actions.length || !c.actions.every(a => p.actions.includes(a)))) return false
  if (p.paths.length && (!c.paths.length || !c.paths.every(x => p.paths.some(q => under(x, q))))) return false
  // A child denies at least what its parent denies; it may deny more.
  if (!p.deny_paths.every(x => c.deny_paths.some(y => denyCovers(y, x)))) return false
  if (!limitOK(p.limits.per_minute, c.limits.per_minute) || !limitOK(p.limits.quota, c.limits.quota)) return false
  if (p.limits.hours && (c.limits.hours !== p.limits.hours || c.limits.tz !== p.limits.tz)) return false
  return APPROVAL.indexOf(c.approval) >= APPROVAL.indexOf(p.approval)
}

const covered = (parents, children) => children.length > 0 && children.every(c => parents.some(p => narrower(p, c)))

// The custodian issues the root. `holder` is the consumer's public jwk; it signs any child and every DPoP proof.
// `agent` names the one consumer this grant is for (0.2: one grant per agent, never shared); it shows on approval
// cards and in receipts.
export function issue({ custodian, audience, holder, agent, details, ttl = 900, maxDepth = 2, now = Date.now() / 1000 }) {
  const iat = Math.floor(now)
  if (!agent) throw new Error('a grant names the agent it is for')
  return signJWS({ typ: TYP }, {
    iss: custodian.id, sub: agent, aud: audience, iat, exp: iat + Math.min(ttl, 3600), jti: randomUUID(),
    cnf: { jwk: holder }, depth: 0, max_depth: maxDepth, authorization_details: details.map(made),
  }, custodian.privateKey)
}

// A holder narrows its grant for a sub-agent: signed with the holder's own key, linked to the parent by hash.
export function derive({ chain, holderKey, child, agent, details, ttl = 900, now = Date.now() / 1000, jti = randomUUID() }) {
  const links = chain.split('~')
  const parent = peekJWS(links.at(-1)).claims
  const iat = Math.floor(now)
  if (!agent) throw new Error('a grant names the agent it is for')
  const jws = signJWS({ typ: TYP }, {
    iss: tpURI(parent.cnf.jwk), sub: agent, aud: parent.aud, iat, exp: Math.min(iat + ttl, parent.exp), jti,
    cnf: { jwk: child }, depth: parent.depth + 1, max_depth: parent.max_depth,
    par: sha256u(links.at(-1).split('.').slice(0, 2).join('.')), authorization_details: details.map(made),
  }, holderKey)
  return `${chain}~${jws}`
}

// Checks every link offline against one trust anchor. Returns the leaf's claims, with `links` holding every link's
// claims root first; throws a reason on any doubt. `revoked` holds jti values: revoking a link revokes all below it.
export function verifyChain(chain, { anchor, audience, revoked = new Set(), now = Date.now() / 1000 }) {
  if (typeof chain !== 'string' || chain.length > MAX_BYTES) throw new Error('grant missing or too large')
  const links = chain.split('~')
  if (links.length > MAX_LINKS) throw new Error('grant chain too long')
  let parent = null, parentInput = null
  const seen = new Set(), all = []
  for (const link of links) {
    const signer = parent ? parent.cnf.jwk : anchor.jwk
    const { header, claims, input } = verifyJWS(link, signer)
    if (header.typ !== TYP) throw new Error('not a grant')
    if (!isName(claims.jti, 128)) throw new Error('a grant has a jti: text of 1 to 128 characters a person can see')
    if (seen.has(claims.jti)) throw new Error('grant chain repeats a link')
    if (revoked.has(claims.jti)) throw new Error('grant revoked')
    if (!isName(claims.sub, 256)) throw new Error('a grant names its agent (sub): text of 1 to 256 characters a person can see')
    seen.add(claims.jti)
    inTime(claims, now)
    if (claims.aud !== audience) throw new Error('grant is for another swap point')
    if (!(claims.exp > now) || !(claims.iat <= now + 60)) throw new Error('grant expired or not yet valid')
    if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) || claims.exp < claims.iat || !(claims.exp - claims.iat <= 3600)) throw new Error('a grant lives an hour at most, in whole seconds')
    // `kid` is a label; any other member of `cnf` would bind the grant some other way too (RFC 7800), which nothing here checks.
    if (typeof claims.cnf !== 'object' || !claims.cnf?.jwk || Object.keys(claims.cnf).some(m => m !== 'jwk' && m !== 'kid')) throw new Error('a grant is bound to one key (cnf.jwk)')
    try { publicKey(claims.cnf.jwk) } catch { throw new Error('grant is bound to a key that is not a P-256 public key') }
    if (!Array.isArray(claims.authorization_details) || !claims.authorization_details.length) throw new Error('a grant says what it is for (authorization_details)')
    const details = claims.authorization_details.map(detail)
    if (!parent) {
      if (claims.iss !== anchor.id || claims.depth !== 0 || Object.hasOwn(claims, 'par')) throw new Error('root grant not from this custodian')
      if (!Number.isSafeInteger(claims.max_depth) || claims.max_depth < 0) throw new Error('a root grant says its max_depth, a whole number of 0 or more')
    } else {
      if (claims.iss !== tpURI(parent.cnf.jwk)) throw new Error('child grant not signed by the parent holder')
      if (claims.par !== sha256u(parentInput)) throw new Error('child grant does not name its parent')
      if (claims.depth !== parent.depth + 1 || claims.max_depth !== parent.max_depth || claims.depth > claims.max_depth) throw new Error('grant depth')
      if (claims.exp > parent.exp) throw new Error('child grant outlives its parent')
      if (claims.iat < parent.iat) throw new Error('child grant is older than its parent')
      if (!covered(parent.authorization_details.map(detail), details)) throw new Error('child grant is wider than its parent')
    }
    parent = claims; parentInput = input
    // Budgets are keyed by the link itself, not its `jti`: a holder chooses its child's `jti`, and could otherwise
    // pick a sibling's to spend that sibling's counters.
    all.push({ ...claims, link_sha256: sha256u(input) })
  }
  return { ...parent, links: all }
}

// Every detail of a link that allows this request, each with its index in the link: [[detail, index]].
export function allowing(leaf, { name, origin, method, path }) {
  const p = path.split('?')[0]
  return (leaf.authorization_details ?? []).map(detail).map((d, i) => [d, i]).filter(([d]) =>
    d.identifier === name && d.locations.includes(origin) &&
    (!d.actions.length || d.actions.includes(method.toUpperCase())) &&
    (!d.paths.length || d.paths.some(q => under(p, q))) && !denied(p, d.deny_paths))
}

// The first detail that allows the request, or null.
export const allows = (leaf, r) => allowing(leaf, r)[0]?.[0] ?? null
