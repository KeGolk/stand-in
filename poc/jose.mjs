// The few JOSE pieces Stand-in needs, on node:crypto only: ES256 compact JWS and RFC 7638 thumbprints.
import { createHash, createPublicKey, sign, verify, generateKeyPairSync } from 'node:crypto'

export const b64u = buf => Buffer.from(buf).toString('base64url')
export const unb64u = s => Buffer.from(s, 'base64url')
export const sha256u = s => b64u(createHash('sha256').update(s).digest())

export function newKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const { kty, crv, x, y } = publicKey.export({ format: 'jwk' })
  return { privateKey, jwk: { kty, crv, x, y } }
}

// RFC 7638: members in lexical order, no spaces.
export function thumbprint(jwk) {
  if (jwk?.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') throw new Error('not a P-256 jwk')
  return sha256u(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
}

// Importing a JWK costs more than the signature check it serves, and the same few keys (the custodian, each holder)
// sign everything, so imported keys are kept, by thumbprint, up to 1024 of them.
const KEYS = new Map()
// Also how a key is checked to be a point on P-256: one that is not does not import.
// Its two coordinates are 32 bytes each in the one base64url spelling they have (another spelling of the same key would
// have another thumbprint), and it holds no private part.
export function publicKey(jwk) {
  const id = thumbprint(jwk)
  if (Object.hasOwn(jwk, 'd')) throw new Error('a private key where a public one belongs')
  let key = KEYS.get(id)
  if (!key) {
    if ([jwk.x, jwk.y].some(c => decoded(c).length !== 32)) throw new Error('not a P-256 jwk')
    key = createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, format: 'jwk' })
    if (KEYS.size >= 1024) KEYS.delete(KEYS.keys().next().value)
    KEYS.set(id, key)
  }
  return key
}

// JSON as a grant, a proof, a statement, an approval and the policy are read (section 5): valid UTF-8, no member twice in
// one object (compared after its escapes are undone) and no lone surrogate. JSON.parse takes the last of two members
// and other parsers the first, so one signed text would say two things. Takes text or bytes; throws on anything else.
export function strictJSON(input) {
  const text = typeof input === 'string' ? input : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input)
  // Its own message, not the parser's: that one repeats some of the text, and a config or a grant can hold a value.
  let v
  try { v = JSON.parse(text) } catch { throw new Error('not JSON') }
  // It is JSON, so its strings and brackets are all there is to read. `open` holds a Set of names for each open
  // object and null for each open array; `name` says whether the next string is a member's name.
  const open = []
  let name = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (c === '"') {
      let e = i + 1
      while (text[e] !== '"') e += text[e] === '\\' ? 2 : 1
      const s = JSON.parse(text.slice(i, e + 1))
      if (!s.isWellFormed()) throw new Error('a lone surrogate')
      if (name) { if (open.at(-1).has(s)) throw new Error('a member twice'); open.at(-1).add(s); name = false }
      i = e
    } else if (c === '{') { open.push(new Set()); name = true }
    else if (c === '[') { open.push(null); name = false }
    else if (c === '}' || c === ']') { open.pop(); name = false }
    else if (c === ',') name = open.at(-1) !== null
  }
  return v
}
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)

export function signJWS(header, claims, privateKey) {
  const input = `${b64u(JSON.stringify({ ...header, alg: 'ES256' }))}.${b64u(JSON.stringify(claims))}`
  return `${input}.${b64u(sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' }))}`
}

// base64url in its one spelling: no padding, no other character, no stray bits at the end.
function decoded(s) {
  const b = unb64u(s)
  if (b64u(b) !== s) throw new Error('not base64url')
  return b
}

// A compact JWS taken apart, its signature not checked. Two JSON objects, read strictly; ES256 only; and no `crit`: it
// lists header members a reader must understand or refuse the JWS (RFC 7515 4.1.11), and Stand-in defines none.
export function peekJWS(jws) {
  const parts = String(jws).split('.')
  if (parts.length !== 3) throw new Error('not a compact JWS')
  let header, claims
  try { header = strictJSON(decoded(parts[0])); claims = strictJSON(decoded(parts[1])) } catch { throw new Error('unreadable JWS') }
  if (!isObject(header) || !isObject(claims)) throw new Error('unreadable JWS')
  if (header.alg !== 'ES256') throw new Error('only ES256 is accepted')
  if (Object.hasOwn(header, 'crit')) throw new Error('a JWS with crit is not taken')
  return { header, claims, input: `${parts[0]}.${parts[1]}`, signature: parts[2] }
}

// Takes it apart and checks the signature with `jwk`. Throws on anything else.
export function verifyJWS(jws, jwk) {
  const { header, claims, input, signature } = peekJWS(jws)
  const key = publicKey(jwk)
  if (!verify('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' }, decoded(signature))) throw new Error('bad signature')
  return { header, claims, input }
}

// `nbf` and `exp` are the two times a JWT must not be used outside of (RFC 7519 4.1.4, 4.1.5), so they count wherever a
// signer put them, also where Stand-in names neither (a proof's `exp`). Throws when `now` is outside.
export function inTime({ nbf, exp }, now) {
  if (nbf !== undefined && !(Number.isFinite(nbf) && nbf <= now + 60)) throw new Error('not valid yet (nbf)')
  if (exp !== undefined && !(Number.isFinite(exp) && exp > now)) throw new Error('expired (exp)')
}
