// Minted sites (Stand-in section 5.2): the key's value is long-lived (a refresh token, a client secret, a private
// key, a token that may only make tokens), and what goes upstream is a short-lived token the swap point mints with it
// at the key's token URL. The minted token is kept in memory only, put in the site in place of the handle, and
// scrubbed from responses like the value. The agent never sees either.
import { createSign, createPrivateKey, randomBytes } from 'node:crypto'
import { b64u } from './jose.mjs'

export const MINT_KINDS = ['oauth_refresh', 'oauth_client_credentials', 'oauth_jwt_bearer', 'github_app', 'cloudflare_child']
const MINT_MEMBERS = new Set(['kind', 'token_url', 'client_id', 'body', 'audience', 'subject'])
const NEEDS_CLIENT = new Set(['oauth_client_credentials', 'oauth_jwt_bearer', 'github_app'])
const PEM_KEY = new Set(['oauth_jwt_bearer', 'github_app'])
// A minted token goes in a header: printable ASCII only.
export const TOKEN = /^[\x21-\x7e]{1,4096}$/
// A token valid for less than this much longer is minted again.
export const MARGIN = 60

// A token URL is an https URL with no userinfo or fragment (an empty one included), written exactly as the URL parser
// writes it.
export function tokenURLOK(s) {
  if (typeof s !== 'string' || s.length > 2048 || !/^[\x21-\x7e]+$/.test(s)) return false
  let u
  try { u = new URL(s) } catch { return false }
  // A dot segment is refused even where the parser keeps one ("https://a//.0/.."): another reader may not.
  if (u.pathname.split('/').some(x => /^(?:\.|%2e){1,2}$/i.test(x))) return false
  // The host is letters, digits, dots and dashes as the Go swap point has it: no IPv6 literal (Node before 22.24
  // checked a bracketed one as a DNS name, CVE-2026-143943), no _, no punycode label, no last label
  // starting 0x (read as a number by some parsers), and no port 0.
  const h = u.hostname
  if (!/^[a-z0-9.-]+$/.test(h) || h.startsWith('.') || h.endsWith('.') || h.includes('..') || h.split('.').some(l => l.startsWith('xn--')) || h.split('.').at(-1).startsWith('0x') || u.port === '0') return false
  return u.protocol === 'https:' && !u.username && !u.password && !s.includes('#') && u.href === s
}

// An assertion's audience is the server's issuer identifier as the server writes it (RFC 8414: https, no query, no
// fragment; compared as a plain string, so it is sent exactly as given), often with no path at all.
export function audienceOK(s) {
  if (typeof s !== 'string' || /[?#]/.test(s)) return false
  return tokenURLOK(/^https:\/\/[^/]*$/.test(s) ? s + '/' : s)
}

// The `mint` member of a site, checked as the swap point starts. Throws the reason.
export function mintPolicy(name, m, value) {
  if (typeof m !== 'object' || m === null || Object.keys(m).some(x => !MINT_MEMBERS.has(x))) throw new Error(`${name}: bad mint`)
  if (!MINT_KINDS.includes(m.kind)) throw new Error(`${name}: unknown mint kind`)
  if (!tokenURLOK(m.token_url)) throw new Error(`${name}: token_url is an https URL, written as the URL parser writes it`)
  if (m.client_id !== undefined && !(typeof m.client_id === 'string' && /^[\x21-\x7e]{1,256}$/.test(m.client_id))) throw new Error(`${name}: client_id is 1 to 256 printable ASCII characters`)
  if (NEEDS_CLIENT.has(m.kind) && m.client_id === undefined) throw new Error(`${name}: ${m.kind} needs client_id`)
  // Only an assertion grant has an audience and a subject to name; elsewhere they would be ignored, so they are refused.
  if ((m.audience !== undefined || m.subject !== undefined) && m.kind !== 'oauth_jwt_bearer') throw new Error(`${name}: audience and subject are for oauth_jwt_bearer`)
  if (m.audience !== undefined && !audienceOK(m.audience)) throw new Error(`${name}: audience is an https issuer identifier, with no query or fragment`)
  if (m.subject !== undefined && !(typeof m.subject === 'string' && /^[\x21-\x7e]{1,256}$/.test(m.subject))) throw new Error(`${name}: subject is 1 to 256 printable ASCII characters`)
  if (m.body !== undefined && !(typeof m.body === 'string' && m.body.length >= 1 && m.body.length <= 4096)) throw new Error(`${name}: body is 1 to 4096 characters`)
  if (m.kind === 'github_app' && m.body !== undefined) { let j; try { j = JSON.parse(m.body) } catch { /* below */ } if (typeof j !== 'object' || j === null || Array.isArray(j)) throw new Error(`${name}: a github_app body is a JSON object`) }
  if (m.kind === 'cloudflare_child') {
    let j
    try { j = JSON.parse(m.body ?? '') } catch { /* below */ }
    if (!Array.isArray(j) || !j.length) throw new Error(`${name}: a cloudflare_child body is a non-empty JSON array of policies`)
    if (/[\x00-\x1f\x7f]/.test(value)) throw new Error(`${name}: a cloudflare_child value goes in a header and holds a control character`)
  }
  if (PEM_KEY.has(m.kind)) {
    let k
    try { k = createPrivateKey(value) } catch { throw new Error(`${name}: ${m.kind} needs an RSA private key in PEM`) }
    if (k.asymmetricKeyType !== 'rsa' || k.asymmetricKeyDetails.modulusLength < 2048) throw new Error(`${name}: ${m.kind} needs an RSA key of 2048 bits or more`)
  }
}

const enc = s => encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase())
const form = pairs => pairs.filter(([, v]) => v !== undefined).map(([k, v]) => `${k}=${enc(v)}`).join('&')
const rs256 = (claims, pem) => {
  const input = `${b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))}.${b64u(JSON.stringify(claims))}`
  return `${input}.${b64u(createSign('RSA-SHA256').update(input).sign(pem))}`
}
const iso = s => new Date(s * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')

// The token request for a kind: { headers: [[name, value]], body }. `value` is the key's current long-lived value.
export function tokenRequest(m, value, keyName, now) {
  const t = Math.floor(now)
  switch (m.kind) {
    case 'oauth_refresh': return { headers: [['Content-Type', 'application/x-www-form-urlencoded']], body: form([['grant_type', 'refresh_token'], ['refresh_token', value], ['client_id', m.client_id]]) }
    case 'oauth_client_credentials': return { headers: [['Content-Type', 'application/x-www-form-urlencoded']], body: form([['grant_type', 'client_credentials'], ['client_id', m.client_id], ['client_secret', value], ['scope', m.body]]) }
    case 'oauth_jwt_bearer': {
      // RFC 7523: the client is the issuer and, unless the policy names another, the subject; the audience is the
      // token URL unless the policy names the server's issuer identifier (which RFC 10070 and a Workload
      // Authorization Grant server want). Five minutes is enough for one token request, and a fresh jti lets the
      // server refuse a replay of a captured assertion.
      const assertion = rs256({ iss: m.client_id, sub: m.subject ?? m.client_id, aud: m.audience ?? m.token_url, ...(m.body !== undefined ? { scope: m.body } : {}), iat: t, exp: t + 300, jti: b64u(randomBytes(16)) }, value)
      return { headers: [['Content-Type', 'application/x-www-form-urlencoded']], body: form([['grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer'], ['assertion', assertion]]) }
    }
    case 'github_app': {
      // GitHub takes an app JWT of at most 10 minutes; iat a minute back allows for clock drift.
      const jwt = rs256({ iat: t - 60, exp: t + 540, iss: m.client_id }, value)
      return { headers: [['Authorization', `Bearer ${jwt}`], ['Accept', 'application/vnd.github+json'], ...(m.body !== undefined ? [['Content-Type', 'application/json']] : [])], body: m.body ?? '' }
    }
    case 'cloudflare_child':
      return { headers: [['Authorization', `Bearer ${value}`], ['Content-Type', 'application/json']], body: JSON.stringify({ name: `stand-in-${keyName.toLowerCase()}-${t}`, policies: JSON.parse(m.body), expires_on: iso(t + 3600) }) }
  }
}

// The token in a token endpoint's answer: { token, life (seconds), refresh (a rotated refresh token, or null) }, or
// null when there is none the swap point can use.
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/
export function tokenOf(m, json, now) {
  if (typeof json !== 'object' || json === null) return null
  let token, life = 3600, refresh = null
  if (m.kind === 'github_app') {
    token = json.token
    // RFC 3339 and nothing else: Date.parse also reads dates alone, other layouts and one-digit hours, as other parsers do not.
    if (json.expires_at !== undefined) { if (typeof json.expires_at !== 'string' || !RFC3339.test(json.expires_at)) return null; const at = Date.parse(json.expires_at); if (!Number.isFinite(at)) return null; life = at / 1000 - now }
  } else if (m.kind === 'cloudflare_child') token = json.result?.value
  else {
    token = json.access_token
    if (json.expires_in !== undefined) { if (!Number.isInteger(json.expires_in) || json.expires_in < 1) return null; life = json.expires_in }
    if (m.kind === 'oauth_refresh' && json.refresh_token !== undefined) { if (typeof json.refresh_token !== 'string' || !json.refresh_token.length) return null; refresh = json.refresh_token }
  }
  if (typeof token !== 'string' || !TOKEN.test(token)) return null
  return { token, life: Math.min(life, 86400), refresh }
}

// One key's minter. `post(url, { headers, body })` returns { status, text }; `log(entry)` writes a receipt line and
// throws when it cannot; `clock()` gives the time. Concurrent callers share one mint.
export class Minter {
  constructor(key, { post, log, clock, onToken }) { Object.assign(this, { key, post, log, clock, onToken }); this.token = null; this.until = 0; this.inflight = null }
  async current(of) {
    const now = this.clock().getTime() / 1000
    if (this.token && this.until - MARGIN > now) return this.token
    if (!this.inflight) this.inflight = this.#mint(of, now).finally(() => { this.inflight = null })
    return this.inflight
  }
  async #mint(of, now) {
    const m = this.key.mint
    const req = tokenRequest(m, this.key.value, this.key.name, now)
    // Receipt first (section 9): the long-lived value is about to go to the token endpoint.
    this.log({ decision: 'mint', of, name: this.key.name, host: new URL(m.token_url).host })
    const r = await this.post(m.token_url, req)
    let json = null
    try { json = JSON.parse(r.text) } catch { /* not JSON */ }
    const got = r.status >= 200 && r.status < 300 ? tokenOf(m, json, now) : null
    if (!got) throw new Error(`the token endpoint for ${this.key.name} answered ${r.status} without a token`)
    this.token = got.token
    this.until = now + got.life
    this.onToken(got)
    return got.token
  }
}
