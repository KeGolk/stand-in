// Use grants (Stand-in section 5.3): what a consumer far from the custodian may do with a key, as RFC 9396
// authorization_details of type "secret_use", in an ES256 JWS bound to the holder's key. A holder can narrow a grant
// offline for a sub-agent (the shape of draft-niyikiza-oauth-attenuating-agent-tokens); it can never widen one.
import { signJWS, verifyJWS, peekJWS, thumbprint, sha256u } from './jose.mjs'
import { randomUUID } from 'node:crypto'

export const TYP = 'sti-grant+jwt'
const MAX_LINKS = 5, MAX_BYTES = 16384
const APPROVAL = ['none', 'writes', 'each']
const tpURI = jwk => `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${thumbprint(jwk)}`

const KNOWN = new Set(['type', 'identifier', 'locations', 'actions', 'paths', 'limits', 'approval'])
const LIMITS = new Set(['per_minute', 'quota', 'hours', 'tz'])

// Closed world: a member this version does not know is refused, never ignored, so nobody can smuggle in a widening.
export function detail(d) {
  if (Object.keys(d).some(k => !KNOWN.has(k)) || Object.keys(d.limits ?? {}).some(k => !LIMITS.has(k))) throw new Error('unknown member in a secret_use detail')
  if ((d.type ?? 'secret_use') !== 'secret_use') throw new Error('not a secret_use detail')
  const out = {
    type: 'secret_use', identifier: d.identifier, locations: [...(d.locations ?? [])], actions: (d.actions ?? []).map(a => a.toUpperCase()),
    paths: [...(d.paths ?? [])], limits: { ...(d.limits ?? {}) }, approval: d.approval ?? 'none',
  }
  if (!out.identifier || !out.locations.length) throw new Error('a secret_use detail needs an identifier and at least one location')
  if (!APPROVAL.includes(out.approval)) throw new Error('approval is none, writes or each')
  // A limit is a positive integer: 0 would read as "no limit" in one implementation and "nothing" in another.
  for (const m of ['per_minute', 'quota']) if (m in out.limits && !(Number.isInteger(out.limits[m]) && out.limits[m] > 0)) throw new Error(`${m} is a positive integer`)
  if ('hours' in out.limits) {
    const h = String(out.limits.hours).match(/^(\d{2})-(\d{2})$/)
    if (typeof out.limits.hours !== 'string' || !h || +h[1] > 24 || +h[2] > 24 || +h[1] === +h[2]) throw new Error('hours is "HH-HH", 0 to 24, start and end different')
  }
  if ('tz' in out.limits && !('hours' in out.limits && zone(out.limits.tz))) throw new Error('tz is an IANA time zone name, and only with hours')
  if (!out.actions.every(a => /^[A-Z]+$/.test(a)) || !out.paths.every(x => typeof x === 'string' && x.startsWith('/'))) throw new Error('actions are methods and paths start with /')
  return out
}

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
    cnf: { jwk: holder }, depth: 0, max_depth: maxDepth, authorization_details: details.map(detail),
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
    par: sha256u(links.at(-1).split('.').slice(0, 2).join('.')), authorization_details: details.map(detail),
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
    if (seen.has(claims.jti)) throw new Error('grant chain repeats a link')
    if (revoked.has(claims.jti)) throw new Error('grant revoked')
    if (typeof claims.sub !== 'string' || !claims.sub) throw new Error('grant names no agent')
    seen.add(claims.jti)
    if (claims.aud !== audience) throw new Error('grant is for another swap point')
    if (!(claims.exp > now) || !(claims.iat <= now + 60)) throw new Error('grant expired or not yet valid')
    if (!Number.isInteger(claims.iat) || !(claims.exp - claims.iat <= 3600)) throw new Error('a grant lives an hour at most')
    if (!claims.cnf?.jwk) throw new Error('grant is not bound to a key')
    thumbprint(claims.cnf.jwk)
    const details = (claims.authorization_details ?? []).map(detail)
    if (!parent) {
      if (claims.iss !== anchor.id || claims.depth !== 0 || claims.par) throw new Error('root grant not from this custodian')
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
    (!d.paths.length || d.paths.some(q => under(p, q))))
}

// The first detail that allows the request, or null.
export const allows = (leaf, r) => allowing(leaf, r)[0]?.[0] ?? null
