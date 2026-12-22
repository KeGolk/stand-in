// DPoP (RFC 9449) for remote consumers: each request carries a one-time proof signed by the grant holder's key, for
// this exact method and URL, tied to the grant chain by `ath`. A chain copied out of a transcript is useless alone.
import { randomUUID, createHash } from 'node:crypto'
import { signJWS, verifyJWS, peekJWS, thumbprint, sha256u, inTime } from './jose.mjs'

// RFC 9449 section 4.3: scheme and host compared case-insensitively, no query, no fragment. Nothing else is folded:
// a proof for /user is not a proof for /evil/user (Hushporter's relay accepts either path as a suffix of the other).
export function htu(url) {
  const u = new URL(url)
  return `${u.protocol.toLowerCase()}//${u.host.toLowerCase()}${u.pathname}`
}

// The proof's htu against the URL the swap point built: scheme and host without case, the rest exactly, as written.
const htuParts = u => /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/]*)(.*)$/s.exec(u)
function sameHtu(claim, mine) {
  const a = typeof claim === 'string' && htuParts(claim), b = htuParts(mine)
  return !!a && a[1].toLowerCase() === b[1].toLowerCase() && a[2].toLowerCase() === b[2].toLowerCase() && a[3] === b[3]
}

// Stand-in's addition to RFC 9449 (after the 0.1 review): `rqh` binds the rest of the request, so a proof captured in
// flight cannot carry another query or body. It is base64url SHA-256 of the JSON array
// [method, path with query, hex SHA-256 of the body, Content-Type as `fieldText` reads it, or ""]. Content-Type is in
// because a server reads the same bytes differently by it; other headers stay unbound: SDKs add their own, and the
// gate sets the one that matters.
// A header value as every implementation reads it (section 5): its bytes as Latin-1, spaces and tabs removed at each
// end, A to Z folded. Not String.trim or toLowerCase: they also take a no-break space and fold Latin-1 capitals,
// which a byte-wise reader does not, so a proof or a check would read one value two ways.
export const fieldText = v => trimEnds(String(v), c => c === ' ' || c === '\t').replace(/[A-Z]+/g, c => c.toLowerCase())
// Drops characters from both ends, or from the end only. By hand: a regular expression for the end of a string
// (`/ +$/`) goes over a long run in the middle again and again, and 4 KB of one held this process for seconds (16.15).
export function trimEnds(s, drop, { start = true } = {}) {
  let a = 0, b = s.length
  if (start) while (a < b && drop(s[a])) a++
  while (b > a && drop(s[b - 1])) b--
  return s.slice(a, b)
}

export function requestHash(method, url, body = Buffer.alloc(0), contentType = '') {
  const u = new URL(url)
  return sha256u(JSON.stringify([method.toUpperCase(), u.pathname + u.search, createHash('sha256').update(body ?? Buffer.alloc(0)).digest('hex'), fieldText(contentType)]))
}

export function prove({ key, method, url, chain, body, contentType = '', now = Date.now() / 1000 }) {
  return signJWS({ typ: 'dpop+jwt', jwk: key.jwk }, { htm: method.toUpperCase(), htu: htu(url), rqh: requestHash(method, url, body, contentType), iat: Math.floor(now), jti: randomUUID(), ath: sha256u(chain) }, key.privateKey)
}

// Proofs are remembered by the mark a receipt holds (section 9): base64url SHA-256 of the `jti`, which the consumer
// chose and which may be anything up to 128 characters.
export class ProofChecker {
  #seen = new Map()
  constructor({ window = 60, remember = 300 } = {}) { this.window = window; this.remember = remember }
  get size() { return this.#seen.size }

  // A proof a receipt from before the start names, taken at `at` (seconds): it is used up here too (section 9).
  used(mark, at) { this.#seen.set(mark, at) }

  // Throws the reason unless the proof is fresh, unused, for this request, and signed by `holder`. Returns its mark.
  check(proof, { holder, method, url, chain, body, contentType = '', now = Date.now() / 1000 }) {
    const { header } = peekJWS(proof)
    if (header.typ !== 'dpop+jwt' || !header.jwk) throw new Error('not a DPoP proof')
    if (thumbprint(header.jwk) !== thumbprint(holder)) throw new Error('DPoP key is not the grant holder')
    const { claims } = verifyJWS(proof, header.jwk)
    inTime(claims, now)
    if (claims.htm !== method.toUpperCase()) throw new Error('DPoP proof is for another method')
    if (!sameHtu(claims.htu, htu(url))) throw new Error('DPoP proof is for another URL')
    if (claims.ath !== sha256u(chain)) throw new Error('DPoP proof is for another grant')
    if (claims.rqh !== requestHash(method, url, body, contentType)) throw new Error('DPoP proof is for another query, body or content type')
    if (typeof claims.iat !== 'number' || Math.abs(now - claims.iat) > this.window) throw new Error('DPoP proof too old or from the future')
    if (typeof claims.jti !== 'string' || !claims.jti || claims.jti.length > 128) throw new Error('DPoP proof has no jti')
    // Oldest first, by insertion: stop at the first one still remembered instead of walking them all on every proof.
    for (const [j, t] of this.#seen) { if (now - t <= this.remember) break; this.#seen.delete(j) }
    const mark = sha256u(claims.jti)
    if (this.#seen.has(mark)) throw new Error('DPoP proof was already used')
    this.#seen.set(mark, now)
    return mark
  }
}
